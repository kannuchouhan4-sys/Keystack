package com.example

import android.content.Context
import android.content.Intent
import android.util.Base64
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.backup.BackupDriveFile
import com.example.backup.BackupPreferences
import com.example.backup.BackupPreferencesStore
import com.example.backup.BackupSchedule
import com.example.backup.BackupStateRepository
import com.example.backup.BackupCrypto
import com.example.backup.BackupVersionSummary
import com.example.backup.DriveAccountInfo
import com.example.backup.DriveAppDataClient
import com.example.backup.DriveAuthOutcome
import com.example.backup.DriveAuthTokenProvider
import com.example.backup.EncryptedBackupRepository
import com.example.backup.RestoreExpectedFile
import com.example.backup.RestoreFileOps
import com.example.backup.RestoreJournalCodec
import com.example.backup.RestoreJournalConstants
import com.example.backup.RestoreJournalEntry
import com.example.backup.RestoreJournalState
import com.example.data.local.EncryptedDocumentEntity
import com.example.data.local.KeyStackDatabase
import com.example.domain.auth.ProfileAuthRepository
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.security.HardwareSecurityLevel
import com.example.security.JceMasterKeyCipher
import com.example.security.JcePinHardwareKeyCipher
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoEngine
import com.example.viewmodel.BackupViewModel
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Milestone 10.1.1 — Failure-injection regression tests for restore ordering,
 * directory fsync failures, cancellation propagation, DB/FS reconciliation,
 * startup recovery idempotency, and non-sensitive blocking recovery UI state.
 *
 * Uses injectable [ConfigurableRestoreFileOps] that exercises BOTH successful
 * directory sync calls and explicit [IOException] / [CancellationException]
 * sync failures.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Milestone1011RestoreReconciliationTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var vaultRoot: File
    private lateinit var stageRoot: File
    private lateinit var db: KeyStackDatabase
    private lateinit var keyManager: ProfileKeyManager
    private lateinit var authRepo: ProfileAuthRepository
    private lateinit var hwCipher: JcePinHardwareKeyCipher

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m1011_${System.nanoTime()}").apply { mkdirs() }
        vaultRoot = File(tempRoot, "vault").apply { mkdirs() }
        stageRoot = File(tempRoot, "stage").apply { mkdirs() }
        db = Room.databaseBuilder(
            context,
            KeyStackDatabase::class.java,
            File(tempRoot, "m1011.db").absolutePath
        ).allowMainThreadQueries().build()
        val masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        keyManager = ProfileKeyManager(db.profileDao(), JceMasterKeyCipher(masterKey))
        hwCipher = JcePinHardwareKeyCipher(reportedLevel = HardwareSecurityLevel.TEE)
        authRepo = ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            pinHardwareKeyCipher = hwCipher
        )
    }

    @After
    fun tearDown() {
        keyManager.lockAll()
        db.close()
        tempRoot.deleteRecursively()
    }

    private suspend fun setupProfileWithEncryptedDoc(
        docId: String = "doc_1",
        fileName: String = "orig_file.enc",
        plaintext: String = "original-secret-content"
    ): Triple<String, String, File> {
        val reg = authRepo.registerProfile(
            details = RegisteredProfileDetails(
                firstName = "Alice",
                lastName = "Verifier",
                email = "alice@example.com",
                countryCode = "+91",
                mobileNumber = "9876543210",
                dateOfBirthMillis = null,
                gender = "Prefer not to say",
                photoUriString = null,
                securityMethod = ProfileSecurityMethod.PIN
            ),
            secretChars = "123456".toCharArray()
        ).getOrThrow()
        val profileDir = File(vaultRoot, reg.profileId).apply { mkdirs() }
        val encFile = File(profileDir, fileName)
        val metaEnc = keyManager.withProfileKey(reg.profileId) { dek ->
            encFile.outputStream().use { out ->
                VaultCryptoEngine.encryptStream(
                    keyBytes = dek,
                    input = plaintext.toByteArray(StandardCharsets.UTF_8).inputStream(),
                    output = out,
                    profileId = reg.profileId,
                    documentId = docId
                )
            }
            VaultCryptoEngine.encryptBytes(
                keyBytes = dek,
                plaintext = """{"name":"Doc","category":"ID","type":"PDF","docNumber":"1","notes":""}"""
                    .toByteArray(StandardCharsets.UTF_8),
                associatedData = VaultCryptoEngine.metadataAad(reg.profileId, docId)
            )
        }
        db.documentDao().upsertDocument(
            EncryptedDocumentEntity(
                documentId = docId,
                profileId = reg.profileId,
                encryptedMetadataBase64 = Base64.encodeToString(metaEnc, Base64.NO_WRAP),
                encryptedFileName = fileName,
                createdAtMillis = 1_750_000_000_000L,
                updatedAtMillis = 1_750_000_000_000L,
                encryptionVersion = VaultCryptoEngine.ENCRYPTION_VERSION
            )
        )
        return Triple(reg.profileId, reg.formattedRecoveryKey, encFile)
    }

    private fun newRepo(
        driveClient: DriveAppDataClient,
        fileOps: RestoreFileOps = ConfigurableRestoreFileOps(),
        transactionRunner: suspend (suspend () -> Unit) -> Unit = { block -> block() },
        nowMillis: () -> Long = { System.currentTimeMillis() }
    ): EncryptedBackupRepository = EncryptedBackupRepository(
        database = db,
        profileDao = db.profileDao(),
        documentDao = db.documentDao(),
        credentialDao = db.credentialDao(),
        keyManager = keyManager,
        pinHardwareKeyCipher = hwCipher,
        vaultRootDir = vaultRoot,
        restoreStageRootDir = stageRoot,
        driveClient = driveClient,
        authProvider = FakeAuthProvider(),
        preferencesStore = InMemoryPrefsStore(),
        kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
        transactionRunner = transactionRunner,
        restoreFileOps = fileOps,
        nowMillis = nowMillis
    )

    private suspend fun createBackupSummary(
        repo: EncryptedBackupRepository,
        profileId: String
    ): BackupVersionSummary {
        val result = repo.performBackup(profileId).getOrThrow()
        return repo.listBackups(profileId).getOrThrow().single { it.backupId == result.backupId }
    }

    private fun rollbackDirs(): List<File> =
        vaultRoot.listFiles().orEmpty()
            .filter { it.isDirectory && it.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX) }

    private fun newStageDirs(): List<File> =
        vaultRoot.listFiles().orEmpty()
            .filter { it.isDirectory && it.name.startsWith(RestoreJournalConstants.NEW_STAGE_PREFIX) }

    private fun journalFile(): File = File(vaultRoot, RestoreJournalConstants.JOURNAL_FILE_NAME)

    private fun snapshotOf(file: File): RestoreExpectedFile =
        RestoreExpectedFile(file.name, file.length(), BackupCrypto.sha256Hex(file))

    // ---- 1. Old rename succeeds -> syncDirectory throws IOException -> rollback succeeds when sync recovers ----
    @Test
    fun oldRenameSucceeds_syncFailsOnce_rollsBackOriginalVaultCleanly() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "backup_v1.enc")
        val drive = FakeDriveClient()
        val summary = createBackupSummary(newRepo(drive), profileId)

        val localMarker = File(origFile.parentFile!!, "local_only.enc").apply { writeText("must-survive-sync-fail") }
        var failNextVaultSync = false
        val syncSuccessCount = AtomicInteger(0)
        val syncFailureCount = AtomicInteger(0)

        val ops = ConfigurableRestoreFileOps(
            onRename = { src, dst ->
                val ok = src.renameTo(dst)
                if (ok && src.name == profileId && dst.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX)) {
                    failNextVaultSync = true
                }
                ok
            },
            onSyncDirectory = { dir ->
                if (failNextVaultSync && dir.canonicalPath == vaultRoot.canonicalPath) {
                    failNextVaultSync = false
                    syncFailureCount.incrementAndGet()
                    throw IOException("Injected parent directory fsync failure after old rename")
                }
                syncSuccessCount.incrementAndGet()
            }
        )

        val result = newRepo(drive, ops).restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )

        assertTrue("Restore must fail when directory fsync fails", result.isFailure)
        assertEquals(1, syncFailureCount.get())
        assertTrue("Expected successful sync calls during staging/rollback", syncSuccessCount.get() > 0)
        assertTrue("Original local file must be restored", localMarker.exists())
        assertEquals("must-survive-sync-fail", localMarker.readText())
        assertTrue(rollbackDirs().isEmpty())
        assertFalse(journalFile().exists())
    }

    // ---- 2. Old rename succeeds -> syncDirectory keeps failing -> rollback dir preserved & RECOVERY_REQUIRED ----
    @Test
    fun oldRenameSucceeds_syncKeepsFailing_preservesRollbackDirAndBlocks() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "backup_v1.enc")
        val drive = FakeDriveClient()
        val summary = createBackupSummary(newRepo(drive), profileId)

        val localMarker = File(origFile.parentFile!!, "precious_old.enc").apply { writeText("never-lose-me") }
        var oldRenamed = false
        val ops = ConfigurableRestoreFileOps(
            onRename = { src, dst ->
                val ok = src.renameTo(dst)
                if (ok && src.name == profileId && dst.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX)) {
                    oldRenamed = true
                }
                ok
            },
            onSyncDirectory = { dir ->
                if (oldRenamed && dir.canonicalPath == vaultRoot.canonicalPath) {
                    throw IOException("Persistent directory fsync failure")
                }
            }
        )

        val repo = newRepo(drive, ops)
        val result = repo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )

        assertTrue(result.isFailure)
        assertTrue("Blocking recovery state must be active", repo.hasBlockingRestoreRecovery(profileId))
        val preserved = File(vaultRoot, "$profileId/precious_old.enc")
        val inRollback = rollbackDirs().map { File(it, "precious_old.enc") }.firstOrNull { it.exists() }
        assertTrue(
            "Original precious_old.enc must exist either in dest or preserved rollback dir",
            preserved.exists() || inRollback != null
        )
        assertEquals("never-lose-me", (if (preserved.exists()) preserved else inRollback!!).readText())
        assertTrue(repo.pendingRestoreIssues.value.any { it.durabilityUncertain })
        assertTrue(repo.performBackup(profileId).isFailure)
        // Verify original localMarker variable matches one of the preserved locations
        assertTrue(localMarker.exists() || inRollback != null)
    }

    // ---- 3. Old rename succeeds -> journal persistence (atomicReplaceFile) fails -> rolls back from disk+DB ----
    @Test
    fun oldRenameSucceeds_journalPersistFails_preservesPreviousJournalAndRollsBack() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "backup_v1.enc")
        val drive = FakeDriveClient()
        val summary = createBackupSummary(newRepo(drive), profileId)

        val localMarker = File(origFile.parentFile!!, "journal_fail_safe.enc").apply { writeText("keep-on-journal-fail") }
        var failNextJournalReplace = false
        var failedJournalCount = 0

        val ops = ConfigurableRestoreFileOps(
            onRename = { src, dst ->
                val ok = src.renameTo(dst)
                if (ok && src.name == profileId && dst.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX)) {
                    failNextJournalReplace = true
                }
                ok
            },
            onAtomicReplace = { src, dst ->
                if (failNextJournalReplace) {
                    failNextJournalReplace = false
                    failedJournalCount++
                    throw IOException("Injected atomicReplaceFile failure for OLD_DATA_STAGED")
                }
                EncryptedDocumentRepository.atomicReplaceJournalFile(src, dst)
            }
        )

        val repo = newRepo(drive, ops)
        val result = repo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )

        assertTrue(result.isFailure)
        assertEquals(1, failedJournalCount)
        assertTrue("Original file must be rolled back despite journal write failure", localMarker.exists())
        assertEquals("keep-on-journal-fail", localMarker.readText())
        assertTrue(rollbackDirs().isEmpty())
        assertFalse(journalFile().exists())
    }

    // ---- 4. Old rename succeeds -> post-rename verification fails -> rollback dir preserved, RECOVERY_REQUIRED ----
    @Test
    fun oldRenameSucceeds_postRenameVerifyFails_preservesRollbackDirAndMarksRecoveryRequired() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "backup_v1.enc")
        val drive = FakeDriveClient()
        val summary = createBackupSummary(newRepo(drive), profileId)

        val localMarker = File(origFile.parentFile!!, "verify_me.enc").apply { writeText("original-before-corrupt") }
        val ops = ConfigurableRestoreFileOps(
            onRename = { src, dst ->
                val ok = src.renameTo(dst)
                if (ok && src.name == profileId && dst.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX)) {
                    // Simulate torn/corrupted file immediately after rename before verification runs.
                    File(dst, localMarker.name).writeText("CORRUPTED-AFTER-RENAME")
                }
                ok
            }
        )

        val repo = newRepo(drive, ops)
        val result = repo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )

        assertTrue(result.isFailure)
        assertEquals(1, rollbackDirs().size)
        assertTrue("Corrupted rollback dir must be preserved for inspection, never deleted", File(rollbackDirs().single(), "verify_me.enc").exists())
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, RestoreJournalCodec.parse(journalFile().readText()).single().state)
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 5. New dir install rename succeeds -> syncDirectory throws on EXISTING profile -> rolls back original ----
    @Test
    fun newInstallRenameSucceeds_syncFailsOnExistingProfile_rollsBackOriginalVault() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "backup_v1.enc")
        val drive = FakeDriveClient()
        val summary = createBackupSummary(newRepo(drive), profileId)

        val localMarker = File(origFile.parentFile!!, "existing_keep.enc").apply { writeText("original-existing-data") }
        var failNextVaultSync = false
        val ops = ConfigurableRestoreFileOps(
            onRename = { src, dst ->
                val ok = src.renameTo(dst)
                if (ok && src.name.startsWith(RestoreJournalConstants.NEW_STAGE_PREFIX) && dst.name == profileId) {
                    failNextVaultSync = true
                }
                ok
            },
            onSyncDirectory = { dir ->
                if (failNextVaultSync && dir.canonicalPath == vaultRoot.canonicalPath) {
                    failNextVaultSync = false
                    throw IOException("Injected fsync failure after new dir rename")
                }
            }
        )

        val repo = newRepo(drive, ops)
        val result = repo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )

        assertTrue(result.isFailure)
        assertTrue("Original vault must be restored when new-dir sync fails", localMarker.exists())
        assertEquals("original-existing-data", localMarker.readText())
        assertTrue(rollbackDirs().isEmpty())
        assertTrue(newStageDirs().isEmpty())
    }

    // ---- 6. New dir install rename succeeds -> syncDirectory throws on NEW profile -> NEVER deletes installed dest ----
    @Test
    fun newInstallRenameSucceeds_syncFailsOnNewProfile_preservesInstalledDestination() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "new_prof_doc.enc")
        val expectedBytes = origFile.readBytes()
        val drive = FakeDriveClient()
        val summary = createBackupSummary(newRepo(drive), profileId)

        // Wipe local profile completely to simulate brand-new device restore (hadExistingDir == false).
        db.documentDao().deleteAllDocumentsForProfile(profileId)
        db.credentialDao().deleteAllCredentialsForProfile(profileId)
        db.profileDao().deleteProfileById(profileId)
        File(vaultRoot, profileId).deleteRecursively()
        assertFalse(File(vaultRoot, profileId).exists())

        var failNextVaultSync = false
        val ops = ConfigurableRestoreFileOps(
            onRename = { src, dst ->
                val ok = src.renameTo(dst)
                if (ok && src.name.startsWith(RestoreJournalConstants.NEW_STAGE_PREFIX) && dst.name == profileId) {
                    failNextVaultSync = true
                }
                ok
            },
            onSyncDirectory = { dir ->
                if (failNextVaultSync && dir.canonicalPath == vaultRoot.canonicalPath) {
                    failNextVaultSync = false
                    throw IOException("Injected fsync failure after new-profile install")
                }
            }
        )

        val repo = newRepo(drive, ops)
        val result = repo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = false
        )

        assertTrue("Restore must NOT report success when fsync failed", result.isFailure)
        val installedFile = File(vaultRoot, "$profileId/new_prof_doc.enc")
        assertTrue("Installed new-profile destination MUST NOT be deleted after fsync failure", installedFile.exists())
        assertTrue(expectedBytes.contentEquals(installedFile.readBytes()))
        val entries = RestoreJournalCodec.parse(journalFile().readText())
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, entries.single().state)
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 7. Old copy fallback -> post-copy verification fails -> original dest untouched ----
    @Test
    fun oldCopyFallback_postCopyVerifyFails_preservesOriginalDestUntouched() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "orig_copy.enc")
        val drive = FakeDriveClient()
        val summary = createBackupSummary(newRepo(drive), profileId)

        val origBytes = origFile.readBytes()
        val ops = ConfigurableRestoreFileOps(
            onRename = { src, dst ->
                !(src.name == profileId && dst.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX)) &&
                    src.renameTo(dst)
            },
            onCopyFile = { src, dst ->
                src.copyTo(dst, overwrite = true)
                if (dst.parentFile?.name?.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX) == true) {
                    // Corrupt copied byte to trigger SHA-256 verification failure.
                    val bytes = dst.readBytes()
                    bytes[0] = (bytes[0].toInt() xor 0xFF).toByte()
                    dst.writeBytes(bytes)
                }
            }
        )

        val result = newRepo(drive, ops).restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )

        assertTrue(result.isFailure)
        assertTrue("Original dest file must remain untouched", origFile.exists())
        assertTrue(origBytes.contentEquals(origFile.readBytes()))
    }

    // ---- 8. Rollback rename fails -> copy fallback succeeds -> original verified & rollback removed ----
    @Test
    fun rollbackRenameFails_copyFallbackSucceeds_restoresOriginalVault() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "rb_fallback.enc")
        val drive = FakeDriveClient()
        val summary = createBackupSummary(newRepo(drive), profileId)

        val localMarker = File(origFile.parentFile!!, "survive_rb_copy.enc").apply { writeText("copy-fallback-ok") }
        val ops = ConfigurableRestoreFileOps(
            onRename = { src, dst ->
                if (src.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX) && dst.name == profileId) {
                    false // Force copy fallback during rollback.
                } else {
                    src.renameTo(dst)
                }
            }
        )

        val result = newRepo(
            driveClient = drive,
            fileOps = ops,
            transactionRunner = { throw IOException("DB fail triggering rollback") }
        ).restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )

        assertTrue(result.isFailure)
        assertTrue(localMarker.exists())
        assertEquals("copy-fallback-ok", localMarker.readText())
        assertTrue(rollbackDirs().isEmpty())
        assertFalse(journalFile().exists())
    }

    // ---- 9. Rollback verification fails -> oldRollbackDir preserved, RECOVERY_REQUIRED ----
    @Test
    fun rollbackVerifyFails_preservesRollbackDirAndQuarantine() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "rb_corrupt.enc")
        val drive = FakeDriveClient()
        val summary = createBackupSummary(newRepo(drive), profileId)

        val localMarker = File(origFile.parentFile!!, "keep_rb.enc").apply { writeText("rb-source-intact") }
        val ops = ConfigurableRestoreFileOps(
            onRename = { src, dst ->
                if (src.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX) && dst.name == profileId) {
                    false // Use copy fallback so we can corrupt the destination copy.
                } else {
                    src.renameTo(dst)
                }
            },
            onCopyFile = { src, dst ->
                src.copyTo(dst, overwrite = true)
                if (src.parentFile?.name?.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX) == true &&
                    dst.parentFile?.name == profileId
                ) {
                    dst.writeText("CORRUPTED-ROLLBACK-TARGET")
                }
            }
        )

        val repo = newRepo(
            driveClient = drive,
            fileOps = ops,
            transactionRunner = { throw IOException("DB fail") }
        )
        val result = repo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )

        assertTrue(result.isFailure)
        assertEquals(1, rollbackDirs().size)
        val preserved = File(rollbackDirs().single(), localMarker.name)
        assertTrue(preserved.exists())
        assertEquals("rb-source-intact", preserved.readText())
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, RestoreJournalCodec.parse(journalFile().readText()).single().state)
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 10. Journal delete fsync fails -> blocks with durabilityUncertain; retry clears cleanly ----
    @Test
    fun journalDeleteSyncFails_recordsDurabilityWarning_andRetryClearsIt() = runBlocking {
        val (profileId, recoveryKey, _) = setupProfileWithEncryptedDoc(fileName = "del_sync.enc")
        val drive = FakeDriveClient()
        val summary = createBackupSummary(newRepo(drive), profileId)

        var failSyncOnJournalDelete = false
        val ops = ConfigurableRestoreFileOps(
            onAtomicReplace = { src, dst ->
                EncryptedDocumentRepository.atomicReplaceJournalFile(src, dst)
                val parsed = RestoreJournalCodec.parse(dst.readText())
                if (parsed.any { it.state == RestoreJournalState.RESTORE_COMMITTED }) {
                    // Next sync after RESTORE_COMMITTED will be the deleteJournalDurably() fsync.
                    failSyncOnJournalDelete = true
                }
            },
            onSyncDirectory = { dir ->
                if (failSyncOnJournalDelete && !journalFile().exists() && dir.canonicalPath == vaultRoot.canonicalPath) {
                    failSyncOnJournalDelete = false
                    throw IOException("Injected fsync failure after journal delete")
                }
            }
        )

        val repo = newRepo(drive, ops)
        val result = repo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )

        assertTrue("Restore must NOT report success when journal delete fsync failed", result.isFailure)
        assertTrue(repo.pendingRestoreIssues.value.any { it.durabilityUncertain })
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))

        // Retry startup recovery now that fsync succeeds -> warning clears cleanly.
        val report = repo.recoverInterruptedRestores()
        assertTrue(report.unresolved.isEmpty())
        assertFalse(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 11. CancellationException after old rename -> NonCancellable rollback + CE propagated ----
    @Test
    fun cancellationAfterOldRename_rollsBackAndPropagatesCancellation() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "cancel_old.enc")
        val drive = FakeDriveClient()
        val summary = createBackupSummary(newRepo(drive), profileId)

        val localMarker = File(origFile.parentFile!!, "cancel_old_safe.enc").apply { writeText("keep-on-cancel") }
        var cancelNextVaultSync = false
        val ops = ConfigurableRestoreFileOps(
            onRename = { src, dst ->
                val ok = src.renameTo(dst)
                if (ok && src.name == profileId && dst.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX)) {
                    cancelNextVaultSync = true
                }
                ok
            },
            onSyncDirectory = { dir ->
                if (cancelNextVaultSync && dir.canonicalPath == vaultRoot.canonicalPath) {
                    cancelNextVaultSync = false
                    throw CancellationException("cancel after old rename")
                }
            }
        )

        var caught = false
        try {
            newRepo(drive, ops).restoreBackup(
                summary = summary,
                recoveryKeyInput = recoveryKey,
                newMethod = ProfileSecurityMethod.PIN,
                newSecretChars = "654321".toCharArray(),
                allowOverwriteExisting = true
            )
        } catch (_: CancellationException) {
            caught = true
        }
        assertTrue("CancellationException must propagate unchanged", caught)
        assertTrue("Original file must be restored under NonCancellable", localMarker.exists())
        assertEquals("keep-on-cancel", localMarker.readText())
        assertFalse(journalFile().exists())
    }

    // ---- 12. CancellationException after new dir install (existing & new profile) ----
    @Test
    fun cancellationAfterNewInstall_existingRollsBack_newPreservesDest() = runBlocking {
        // Part A: Existing profile -> rolls back original
        val (existingId, existingKey, existingFile) = setupProfileWithEncryptedDoc(fileName = "cancel_new_ex.enc")
        val drive = FakeDriveClient()
        val existingSummary = createBackupSummary(newRepo(drive), existingId)
        val marker = File(existingFile.parentFile!!, "ex_keep.enc").apply { writeText("ex-safe") }

        var cancelNext = false
        val existingOps = ConfigurableRestoreFileOps(
            onRename = { src, dst ->
                val ok = src.renameTo(dst)
                if (ok && src.name.startsWith(RestoreJournalConstants.NEW_STAGE_PREFIX) && dst.name == existingId) {
                    cancelNext = true
                }
                ok
            },
            onSyncDirectory = { dir ->
                if (cancelNext && dir.canonicalPath == vaultRoot.canonicalPath) {
                    cancelNext = false
                    throw CancellationException("cancel after new rename on existing")
                }
            }
        )
        var caughtEx = false
        try {
            newRepo(drive, existingOps).restoreBackup(
                summary = existingSummary,
                recoveryKeyInput = existingKey,
                newMethod = ProfileSecurityMethod.PIN,
                newSecretChars = "654321".toCharArray(),
                allowOverwriteExisting = true
            )
        } catch (_: CancellationException) {
            caughtEx = true
        }
        assertTrue(caughtEx)
        assertTrue(marker.exists())
        assertEquals("ex-safe", marker.readText())

        // Part B: New profile -> preserves installed destination, NEVER deletes it
        val (newId, newKey, newFile) = setupProfileWithEncryptedDoc(fileName = "cancel_new_fresh.enc")
        val expectedBytes = newFile.readBytes()
        val freshSummary = createBackupSummary(newRepo(drive), newId)
        db.documentDao().deleteAllDocumentsForProfile(newId)
        db.credentialDao().deleteAllCredentialsForProfile(newId)
        db.profileDao().deleteProfileById(newId)
        File(vaultRoot, newId).deleteRecursively()

        var cancelFresh = false
        val freshOps = ConfigurableRestoreFileOps(
            onRename = { src, dst ->
                val ok = src.renameTo(dst)
                if (ok && src.name.startsWith(RestoreJournalConstants.NEW_STAGE_PREFIX) && dst.name == newId) {
                    cancelFresh = true
                }
                ok
            },
            onSyncDirectory = { dir ->
                if (cancelFresh && dir.canonicalPath == vaultRoot.canonicalPath) {
                    cancelFresh = false
                    throw CancellationException("cancel after new rename on fresh")
                }
            }
        )
        var caughtFresh = false
        try {
            newRepo(drive, freshOps).restoreBackup(
                summary = freshSummary,
                recoveryKeyInput = newKey,
                newMethod = ProfileSecurityMethod.PIN,
                newSecretChars = "654321".toCharArray(),
                allowOverwriteExisting = false
            )
        } catch (_: CancellationException) {
            caughtFresh = true
        }
        assertTrue(caughtFresh)
        val installed = File(vaultRoot, "$newId/cancel_new_fresh.enc")
        assertTrue("Fresh installed destination must NOT be deleted on cancellation", installed.exists())
        assertTrue(expectedBytes.contentEquals(installed.readBytes()))
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, RestoreJournalCodec.parse(journalFile().readText()).single().state)
    }

    // ---- 13. Process death after DB commit while journal still says OLD_DATA_STAGED (same filenames!) ----
    @Test
    fun processInterruption_dbCommittedWithSameFilenames_commitsForwardUsingTimestampFingerprint() = runBlocking {
        val (profileId, _, origFile) = setupProfileWithEncryptedDoc(fileName = "same_name.enc")
        val profile = db.profileDao().getProfileById(profileId)!!
        val oldTs = profile.lastActiveAtMillis
        val newTs = oldTs + 1L

        val destDir = File(vaultRoot, profileId)
        val newBytes = "restored-new-content".toByteArray()
        origFile.writeBytes(newBytes)
        val oldDir = File(vaultRoot, "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}${profileId}_b1").apply { mkdirs() }
        val oldFile = File(oldDir, "same_name.enc").apply { writeBytes("old-content".toByteArray()) }

        // Simulate DB already committed with new timestamp while journal on disk still says OLD_DATA_STAGED.
        db.profileDao().updateProfile(profile.copy(lastActiveAtMillis = newTs))

        val entry = RestoreJournalEntry(
            profileId = profileId,
            backupId = "b1",
            state = RestoreJournalState.OLD_DATA_STAGED,
            destProfileDirName = destDir.name,
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}${profileId}_b1",
            oldRollbackDirName = oldDir.name,
            hadExistingDir = true,
            expectedNewFiles = listOf(snapshotOf(origFile)),
            expectedOldFiles = listOf(snapshotOf(oldFile)),
            expectedOldDocFileNames = listOf("same_name.enc"),
            expectedNewDocFileNames = listOf("same_name.enc"),
            expectedOldCredCount = 0,
            expectedNewCredCount = 0,
            expectedOldProfileLastActiveMillis = oldTs,
            expectedNewProfileLastActiveMillis = newTs
        )
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val report = newRepo(FakeDriveClient()).recoverInterruptedRestores()
        assertTrue(report.unresolved.isEmpty())
        assertTrue(report.completedCommits.contains("b1"))
        assertFalse(oldDir.exists())
        assertEquals("restored-new-content", origFile.readText())
        assertFalse(journalFile().exists())
    }

    // ---- 14. Case D: dest matches new & old matches old -> rolls back when DB=OLD, preserves both when DB=AMBIGUOUS ----
    @Test
    fun startupRecovery_caseD_preDbCommitRollsBack_ambiguousDbPreservesBoth() = runBlocking {
        // Sub-case 1: DB definitively MATCHES_OLD -> roll back cleanly
        val (p1, _, f1) = setupProfileWithEncryptedDoc(fileName = "d1.enc")
        val prof1 = db.profileDao().getProfileById(p1)!!
        val oldDir1 = File(vaultRoot, "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}${p1}_d1").apply { mkdirs() }
        val oldF1 = File(oldDir1, "d1.enc").apply { writeBytes("old-d1".toByteArray()) }
        f1.writeBytes("new-d1".toByteArray())
        val entry1 = RestoreJournalEntry(
            profileId = p1,
            backupId = "b_d1",
            state = RestoreJournalState.OLD_DATA_STAGED,
            destProfileDirName = p1,
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}${p1}_d1",
            oldRollbackDirName = oldDir1.name,
            hadExistingDir = true,
            expectedNewFiles = listOf(snapshotOf(f1)),
            expectedOldFiles = listOf(snapshotOf(oldF1)),
            expectedOldDocFileNames = listOf("d1.enc"),
            expectedNewDocFileNames = listOf("d1.enc"),
            expectedOldCredCount = 0,
            expectedNewCredCount = 0,
            expectedOldProfileLastActiveMillis = prof1.lastActiveAtMillis,
            expectedNewProfileLastActiveMillis = prof1.lastActiveAtMillis + 5L
        )
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry1)))
        val r1 = newRepo(FakeDriveClient()).recoverInterruptedRestores()
        assertTrue(r1.completedRollbacks.contains("b_d1"))
        assertEquals("old-d1", f1.readText())
        assertFalse(oldDir1.exists())

        // Sub-case 2: DB is AMBIGUOUS (unexpected timestamp) -> preserve BOTH dirs
        val (p2, _, f2) = setupProfileWithEncryptedDoc(fileName = "d2.enc")
        val prof2 = db.profileDao().getProfileById(p2)!!
        val oldDir2 = File(vaultRoot, "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}${p2}_d2").apply { mkdirs() }
        val oldF2 = File(oldDir2, "d2.enc").apply { writeBytes("old-d2".toByteArray()) }
        f2.writeBytes("new-d2".toByteArray())
        val entry2 = RestoreJournalEntry(
            profileId = p2,
            backupId = "b_d2",
            state = RestoreJournalState.OLD_DATA_STAGED,
            destProfileDirName = p2,
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}${p2}_d2",
            oldRollbackDirName = oldDir2.name,
            hadExistingDir = true,
            expectedNewFiles = listOf(snapshotOf(f2)),
            expectedOldFiles = listOf(snapshotOf(oldF2)),
            expectedOldDocFileNames = listOf("d2.enc"),
            expectedNewDocFileNames = listOf("d2.enc"),
            expectedOldCredCount = 0,
            expectedNewCredCount = 0,
            expectedOldProfileLastActiveMillis = prof2.lastActiveAtMillis + 100L,
            expectedNewProfileLastActiveMillis = prof2.lastActiveAtMillis + 200L
        )
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry2)))
        val r2 = newRepo(FakeDriveClient()).recoverInterruptedRestores()
        assertEquals(1, r2.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, r2.unresolved.single().state)
        assertTrue(f2.exists())
        assertTrue(oldF2.exists())
        assertEquals("new-d2", f2.readText())
        assertEquals("old-d2", oldF2.readText())
    }

    // ---- 15. Case F: NEW_DATA_VERIFIED with rollback dir delete failure -> RECOVERY_REQUIRED, no unlock ----
    @Test
    fun restore_postCommitRollbackDeleteFails_throwsAndPreservesRollbackDir() = runBlocking {
        val (profileId, recoveryKey, _) = setupProfileWithEncryptedDoc(fileName = "case_f.enc")
        val drive = FakeDriveClient()
        val summary = createBackupSummary(newRepo(drive), profileId)

        val ops = ConfigurableRestoreFileOps(
            onDeleteRecursively = { target ->
                if (target.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX)) {
                    false
                } else {
                    target.deleteRecursively()
                }
            }
        )
        val repo = newRepo(drive, ops)
        val result = repo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )

        assertTrue("Post-commit rollback delete failure MUST fail restore", result.isFailure)
        assertEquals(1, rollbackDirs().size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, RestoreJournalCodec.parse(journalFile().readText()).single().state)
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 16. Terminal entries verified + corrupt journal + repeated startup recovery idempotency ----
    @Test
    fun startupRecovery_verifiesTerminalEntries_andHandlesCorruptJournal() = runBlocking {
        // Mismatched RESTORE_COMMITTED with leftover oldRollbackDir must escalate to RECOVERY_REQUIRED
        val oldLeftover = File(vaultRoot, "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}term_1").apply { mkdirs() }
        File(oldLeftover, "keep.enc").writeText("leftover")
        val badCommitted = RestoreJournalEntry(
            profileId = "term_p",
            backupId = "term_b",
            state = RestoreJournalState.RESTORE_COMMITTED,
            destProfileDirName = "term_p",
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}term_1",
            oldRollbackDirName = oldLeftover.name,
            hadExistingDir = true
        )
        // Valid ROLLBACK_COMPLETED with missing dest & missing newDir (new-profile rollback) -> cleaned
        val goodRollback = RestoreJournalEntry(
            profileId = "clean_p",
            backupId = "clean_b",
            state = RestoreJournalState.ROLLBACK_COMPLETED,
            destProfileDirName = "clean_p",
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}clean_1",
            hadExistingDir = false
        )
        // Existing RECOVERY_REQUIRED stays untouched across repeated invocations
        val existingReq = RestoreJournalEntry(
            profileId = "req_p",
            backupId = "req_b",
            state = RestoreJournalState.RECOVERY_REQUIRED,
            destProfileDirName = "req_p",
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}req_1",
            detail = "manual inspection"
        )
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(badCommitted, goodRollback, existingReq)))

        val repo = newRepo(FakeDriveClient())
        val r1 = repo.recoverInterruptedRestores()
        assertTrue(r1.cleanedStaleEntries.contains("clean_b"))
        assertEquals(2, r1.unresolved.size)
        assertTrue(r1.unresolved.all { it.state == RestoreJournalState.RECOVERY_REQUIRED })
        assertTrue(oldLeftover.exists())

        // Idempotent second run
        val r2 = repo.recoverInterruptedRestores()
        assertEquals(2, r2.unresolved.size)
        assertTrue(r2.cleanedStaleEntries.isEmpty())
        assertTrue(oldLeftover.exists())

        // Corrupt journal preserves everything
        journalFile().writeText("{not-valid-json")
        val r3 = repo.recoverInterruptedRestores()
        assertTrue(r3.unresolved.any { it.state == RestoreJournalState.RECOVERY_REQUIRED })
        assertEquals("{not-valid-json", journalFile().readText())
        assertTrue(oldLeftover.exists())
    }

    // ---- 17. BackupViewModel blocking recovery state: non-sensitive, non-dismissible, guards actions ----
    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun backupViewModel_blockingRecovery_isNonSensitiveAndGuardsActions() = runTest {
        val testDispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(testDispatcher)
        try {
            val journal = journalFile()
            val sensitiveDetail = "secret_passport.pdf user@private.example 123456"
            val entry = RestoreJournalEntry(
                profileId = "p_ui",
                backupId = "b_ui",
                state = RestoreJournalState.RECOVERY_REQUIRED,
                destProfileDirName = "p_ui",
                newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}p_ui_1",
                detail = sensitiveDetail
            )
            journal.writeText(RestoreJournalCodec.serialize(listOf(entry)))

            val repo = newRepo(FakeDriveClient())
            repo.recoverInterruptedRestores()

            val vm = BackupViewModel(
                backupRepository = repo,
                authProvider = FakeAuthProvider(),
                preferencesStore = InMemoryPrefsStore(),
                stateRepository = BackupStateRepository(db.backupStateDao()),
                scheduler = null
            )
            advanceUntilIdle()

            assertTrue(vm.uiState.value.hasBlockingRestoreRecovery)
            assertNull(vm.uiState.value.bannerMessage)
            // Must NOT copy raw detail text into errorMessage.
            assertFalse(vm.uiState.value.errorMessage.orEmpty().contains("secret_passport"))
            assertFalse(vm.uiState.value.errorMessage.orEmpty().contains("user@private.example"))

            // dismissMessages() must NOT clear blocking recovery issues.
            vm.dismissMessages()
            assertTrue(vm.uiState.value.hasBlockingRestoreRecovery)

            // Guarded manual backup & restore must fail immediately with non-sensitive blocking message.
            vm.runManualBackup("p_ui")
            assertEquals(BackupViewModel.BLOCKING_RECOVERY_USER_MESSAGE, vm.uiState.value.errorMessage)

            var restoreErr: String? = null
            vm.restoreBackup(
                summary = BackupVersionSummary(
                    backupId = "b_ui",
                    profileId = "p_ui",
                    remoteManifestFileId = "m1",
                    createdAtMillis = 1L,
                    status = com.example.backup.BackupStatus.VERIFIED,
                    documentCount = 1,
                    credentialCount = 0,
                    objectCount = 1,
                    totalSizeBytes = 10L,
                    formatVersion = 1,
                    schemaVersion = 1
                ),
                recoveryKey = "XXXX",
                newMethod = ProfileSecurityMethod.PIN,
                newSecret = "123456",
                allowOverwriteExisting = true,
                onRestored = { throw AssertionError("Must not restore while recovery is pending") },
                onError = { restoreErr = it }
            )
            assertEquals(BackupViewModel.BLOCKING_RECOVERY_USER_MESSAGE, restoreErr)
        } finally {
            Dispatchers.resetMain()
        }
    }

    // =========================================================================
    // MILESTONE 10.1.1.1 — STRICT TERMINAL RESTORE JOURNAL DB VERIFICATION
    // =========================================================================

    private suspend fun setupCommittedEntryFixture(
        fileName: String = "term_new.enc",
        oldTsOffset: Long = -10L
    ): Triple<String, File, RestoreJournalEntry> {
        val (profileId, _, file) = setupProfileWithEncryptedDoc(fileName = fileName)
        val profile = db.profileDao().getProfileById(profileId)!!
        val entry = RestoreJournalEntry(
            profileId = profileId,
            backupId = "b_${UUID.randomUUID().toString().take(6)}",
            state = RestoreJournalState.RESTORE_COMMITTED,
            destProfileDirName = profileId,
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}${profileId}_term",
            oldRollbackDirName = "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}${profileId}_term",
            hadExistingDir = true,
            expectedNewFiles = listOf(snapshotOf(file)),
            expectedOldFiles = listOf(snapshotOf(file)),
            expectedOldDocFileNames = listOf(fileName),
            expectedNewDocFileNames = listOf(fileName),
            expectedOldCredCount = 0,
            expectedNewCredCount = 0,
            expectedOldProfileLastActiveMillis = profile.lastActiveAtMillis + oldTsOffset,
            expectedNewProfileLastActiveMillis = profile.lastActiveAtMillis
        )
        return Triple(profileId, file, entry)
    }

    private suspend fun setupRollbackEntryFixture(
        fileName: String = "term_old.enc",
        newTsOffset: Long = 10L
    ): Triple<String, File, RestoreJournalEntry> {
        val (profileId, _, file) = setupProfileWithEncryptedDoc(fileName = fileName)
        val profile = db.profileDao().getProfileById(profileId)!!
        val entry = RestoreJournalEntry(
            profileId = profileId,
            backupId = "b_${UUID.randomUUID().toString().take(6)}",
            state = RestoreJournalState.ROLLBACK_COMPLETED,
            destProfileDirName = profileId,
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}${profileId}_rb",
            oldRollbackDirName = "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}${profileId}_rb",
            hadExistingDir = true,
            expectedNewFiles = listOf(snapshotOf(file)),
            expectedOldFiles = listOf(snapshotOf(file)),
            expectedOldDocFileNames = listOf(fileName),
            expectedNewDocFileNames = listOf(fileName),
            expectedOldCredCount = 0,
            expectedNewCredCount = 0,
            expectedOldProfileLastActiveMillis = profile.lastActiveAtMillis,
            expectedNewProfileLastActiveMillis = profile.lastActiveAtMillis + newTsOffset
        )
        return Triple(profileId, file, entry)
    }

    // ---- 18. RESTORE_COMMITTED: MATCHES_NEW + valid dest + clean terminal FS -> accepted ----
    @Test
    fun restoreCommitted_matchesNewAndValidTerminalState_isAcceptedAndCleared() = runBlocking {
        val (profileId, file, entry) = setupCommittedEntryFixture()
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertTrue(report.unresolved.isEmpty())
        assertTrue(report.cleanedStaleEntries.contains(entry.backupId))
        assertFalse(journalFile().exists())
        assertTrue(file.exists())
        assertFalse(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 19. RESTORE_COMMITTED: MATCHES_OLD -> RECOVERY_REQUIRED + journal preserved ----
    @Test
    fun restoreCommitted_matchesOld_returnsRecoveryRequiredAndPreservesJournal() = runBlocking {
        val (profileId, file, entry) = setupCommittedEntryFixture()
        val profile = db.profileDao().getProfileById(profileId)!!
        // Point DB to OLD timestamp so observeDbRestoreState returns MATCHES_OLD.
        db.profileDao().updateProfile(profile.copy(lastActiveAtMillis = entry.expectedOldProfileLastActiveMillis!!))
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertEquals(1, report.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
        assertEquals(RestoreJournalState.RESTORE_COMMITTED, report.unresolved.single().pendingTerminalState)
        assertTrue(journalFile().exists())
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, RestoreJournalCodec.parse(journalFile().readText()).single().state)
        assertTrue(file.exists())
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 20. RESTORE_COMMITTED: AMBIGUOUS DB -> RECOVERY_REQUIRED + journal preserved ----
    @Test
    fun restoreCommitted_ambiguousDb_returnsRecoveryRequiredAndPreservesJournal() = runBlocking {
        val (profileId, file, entry) = setupCommittedEntryFixture()
        val profile = db.profileDao().getProfileById(profileId)!!
        // Unexpected timestamp yields AMBIGUOUS.
        db.profileDao().updateProfile(profile.copy(lastActiveAtMillis = profile.lastActiveAtMillis + 999L))
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertEquals(1, report.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
        assertTrue(journalFile().exists())
        assertTrue(file.exists())
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 21. RESTORE_COMMITTED: MISSING DB -> RECOVERY_REQUIRED + journal preserved ----
    @Test
    fun restoreCommitted_missingDb_returnsRecoveryRequiredAndPreservesJournal() = runBlocking {
        val (profileId, file, entry) = setupCommittedEntryFixture()
        db.documentDao().deleteAllDocumentsForProfile(profileId)
        db.credentialDao().deleteAllCredentialsForProfile(profileId)
        db.profileDao().deleteProfileById(profileId)
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertEquals(1, report.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
        assertTrue(journalFile().exists())
        assertTrue(file.exists())
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 22. RESTORE_COMMITTED: invalid destination fingerprint -> RECOVERY_REQUIRED ----
    @Test
    fun restoreCommitted_invalidDestFingerprint_returnsRecoveryRequiredAndPreservesJournal() = runBlocking {
        val (profileId, file, entry) = setupCommittedEntryFixture()
        file.writeBytes("corrupted-after-commit".toByteArray())
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertEquals(1, report.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
        assertTrue(journalFile().exists())
        assertTrue(file.exists())
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 23. RESTORE_COMMITTED: unexpected remaining recovery dir -> preserved & RECOVERY_REQUIRED ----
    @Test
    fun restoreCommitted_leftoverRecoveryDir_returnsRecoveryRequiredAndPreservesArtifacts() = runBlocking {
        val (profileId, file, entry) = setupCommittedEntryFixture()
        val leftoverNew = File(vaultRoot, entry.newStageDirName).apply { mkdirs() }
        val sentinel = File(leftoverNew, "keep.enc").apply { writeText("preserve-artifact") }
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertEquals(1, report.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
        assertTrue(journalFile().exists())
        assertTrue(file.exists())
        assertTrue(sentinel.exists())
        assertEquals("preserve-artifact", sentinel.readText())
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 24. RESTORE_COMMITTED: legacy journal missing DB fingerprints -> RECOVERY_REQUIRED ----
    @Test
    fun restoreCommitted_missingLegacyDbFingerprint_returnsRecoveryRequiredAndPreservesJournal() = runBlocking {
        val (profileId, file, fullEntry) = setupCommittedEntryFixture()
        val legacyEntry = fullEntry.copy(
            expectedNewDocFileNames = null,
            expectedNewCredCount = null,
            expectedNewProfileLastActiveMillis = null
        )
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(legacyEntry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertEquals(1, report.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
        assertTrue(journalFile().exists())
        assertTrue(file.exists())
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 25. ROLLBACK_COMPLETED: existing profile + MATCHES_OLD + valid dest -> accepted ----
    @Test
    fun rollbackCompleted_existingProfileMatchesOldAndValidDest_isAcceptedAndCleared() = runBlocking {
        val (profileId, file, entry) = setupRollbackEntryFixture()
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertTrue(report.unresolved.isEmpty())
        assertTrue(report.cleanedStaleEntries.contains(entry.backupId))
        assertFalse(journalFile().exists())
        assertTrue(file.exists())
        assertFalse(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 26. ROLLBACK_COMPLETED: existing profile + MATCHES_NEW -> RECOVERY_REQUIRED ----
    @Test
    fun rollbackCompleted_existingProfileMatchesNew_returnsRecoveryRequiredAndPreservesJournal() = runBlocking {
        val (profileId, file, entry) = setupRollbackEntryFixture()
        val profile = db.profileDao().getProfileById(profileId)!!
        db.profileDao().updateProfile(profile.copy(lastActiveAtMillis = entry.expectedNewProfileLastActiveMillis!!))
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertEquals(1, report.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
        assertEquals(RestoreJournalState.ROLLBACK_COMPLETED, report.unresolved.single().pendingTerminalState)
        assertTrue(journalFile().exists())
        assertTrue(file.exists())
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 27. ROLLBACK_COMPLETED: existing profile + AMBIGUOUS -> RECOVERY_REQUIRED ----
    @Test
    fun rollbackCompleted_existingProfileAmbiguousDb_returnsRecoveryRequiredAndPreservesJournal() = runBlocking {
        val (profileId, file, entry) = setupRollbackEntryFixture()
        val profile = db.profileDao().getProfileById(profileId)!!
        db.profileDao().updateProfile(profile.copy(lastActiveAtMillis = profile.lastActiveAtMillis + 777L))
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertEquals(1, report.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
        assertTrue(journalFile().exists())
        assertTrue(file.exists())
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 28. ROLLBACK_COMPLETED: existing profile + MISSING -> RECOVERY_REQUIRED ----
    @Test
    fun rollbackCompleted_existingProfileMissingDb_returnsRecoveryRequiredAndPreservesJournal() = runBlocking {
        val (profileId, file, entry) = setupRollbackEntryFixture()
        db.documentDao().deleteAllDocumentsForProfile(profileId)
        db.credentialDao().deleteAllCredentialsForProfile(profileId)
        db.profileDao().deleteProfileById(profileId)
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertEquals(1, report.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
        assertTrue(journalFile().exists())
        assertTrue(file.exists())
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 29. ROLLBACK_COMPLETED: invalid old destination fingerprint -> RECOVERY_REQUIRED ----
    @Test
    fun rollbackCompleted_existingProfileInvalidOldDestFingerprint_returnsRecoveryRequiredAndPreservesJournal() = runBlocking {
        val (profileId, file, entry) = setupRollbackEntryFixture()
        file.writeBytes("corrupted-old-dest".toByteArray())
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertEquals(1, report.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
        assertTrue(journalFile().exists())
        assertTrue(file.exists())
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 30. ROLLBACK_COMPLETED: new-profile rollback requires MISSING DB & no old/new/dest dirs ----
    @Test
    fun rollbackCompleted_newProfileUsesMissingDb_andRejectsExistingProfileOrUnexpectedOldDir() = runBlocking {
        val freshEntry = RestoreJournalEntry(
            profileId = "fresh_rb_ok",
            backupId = "b_fresh_ok",
            state = RestoreJournalState.ROLLBACK_COMPLETED,
            destProfileDirName = "fresh_rb_ok",
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}fresh_rb_ok",
            oldRollbackDirName = "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}fresh_rb_ok",
            hadExistingDir = false
        )
        // Unexpected oldRollbackDir must escalate to RECOVERY_REQUIRED even when DB is MISSING.
        val unexpectedOld = File(vaultRoot, freshEntry.oldRollbackDirName!!).apply { mkdirs() }
        val sentinel = File(unexpectedOld, "stray.enc").apply { writeText("keep-me") }
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(freshEntry)))
        val repo = newRepo(FakeDriveClient())
        val rBad = repo.recoverInterruptedRestores()
        assertEquals(1, rBad.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, rBad.unresolved.single().state)
        assertTrue(sentinel.exists())
        assertTrue(journalFile().exists())

        // Once stray dir is gone and DB is confirmed MISSING, new-profile rollback clears cleanly.
        unexpectedOld.deleteRecursively()
        val rGood = repo.recoverInterruptedRestores()
        assertTrue(rGood.unresolved.isEmpty())
        assertTrue(rGood.cleanedStaleEntries.contains("b_fresh_ok"))
        assertFalse(journalFile().exists())
    }

    // ---- 31. ROLLBACK_COMPLETED: existing DB profile without prior local dir requires positive MATCHES_OLD ----
    @Test
    fun rollbackCompleted_existingDbWithoutLocalDir_requiresPositiveMatchesOld() = runBlocking {
        val (profileId, file, baseEntry) = setupRollbackEntryFixture()
        // Simulate profile existed in Room DB without a local storage directory.
        file.parentFile!!.deleteRecursively()
        val entryNoDir = baseEntry.copy(hadExistingDir = false)

        // With DB matching OLD and !destExists -> accepted.
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entryNoDir)))
        val repo = newRepo(FakeDriveClient())
        val rOk = repo.recoverInterruptedRestores()
        assertTrue(rOk.unresolved.isEmpty())
        assertTrue(rOk.cleanedStaleEntries.contains(entryNoDir.backupId))
        assertFalse(journalFile().exists())

        // With DB MISSING despite having old DB fingerprints -> MUST NOT accept; preserve journal!
        db.documentDao().deleteAllDocumentsForProfile(profileId)
        db.credentialDao().deleteAllCredentialsForProfile(profileId)
        db.profileDao().deleteProfileById(profileId)
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entryNoDir)))
        val rMissing = repo.recoverInterruptedRestores()
        assertEquals(1, rMissing.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, rMissing.unresolved.single().state)
        assertTrue(journalFile().exists())
    }

    // ---- 32. ROLLBACK_COMPLETED: legacy journal missing old DB fingerprints -> RECOVERY_REQUIRED ----
    @Test
    fun rollbackCompleted_missingLegacyOldDbFingerprint_returnsRecoveryRequiredAndPreservesJournal() = runBlocking {
        val (profileId, file, fullEntry) = setupRollbackEntryFixture()
        val legacyEntry = fullEntry.copy(
            expectedOldDocFileNames = null,
            expectedOldCredCount = null,
            expectedOldProfileLastActiveMillis = null
        )
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(legacyEntry)))

        val repo = newRepo(FakeDriveClient())
        val report = repo.recoverInterruptedRestores()

        assertEquals(1, report.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
        assertTrue(journalFile().exists())
        assertTrue(file.exists())
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 33. Recovery retry: later valid DB + FS verification completes safely ----
    @Test
    fun terminalRecoveryRetry_laterValidDbAndFsVerification_completesCleanly() = runBlocking {
        val (profileId, file, entry) = setupCommittedEntryFixture()
        val profile = db.profileDao().getProfileById(profileId)!!
        val expectedNewTs = entry.expectedNewProfileLastActiveMillis!!

        // First attempt: DB temporarily inconsistent (AMBIGUOUS timestamp) -> escalates to RECOVERY_REQUIRED.
        db.profileDao().updateProfile(profile.copy(lastActiveAtMillis = expectedNewTs + 500L))
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        val r1 = repo.recoverInterruptedRestores()
        assertEquals(1, r1.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, r1.unresolved.single().state)
        assertEquals(RestoreJournalState.RESTORE_COMMITTED, r1.unresolved.single().pendingTerminalState)
        assertTrue(journalFile().exists())
        assertTrue(file.exists())
        assertTrue(repo.hasBlockingRestoreRecovery(profileId))

        // Second attempt: DB now matches expected NEW state positively -> retry completes recovery cleanly.
        db.profileDao().updateProfile(profile.copy(lastActiveAtMillis = expectedNewTs))
        val r2 = repo.recoverInterruptedRestores()
        assertTrue(r2.unresolved.isEmpty())
        assertTrue(r2.cleanedStaleEntries.contains(entry.backupId))
        assertFalse(journalFile().exists())
        assertTrue(file.exists())
        assertFalse(repo.hasBlockingRestoreRecovery(profileId))
    }

    // ---- 34. Repeated ambiguous verification never deletes recovery artifacts or clears journal ----
    @Test
    fun terminalRecoveryRetry_repeatedAmbiguousVerification_neverDeletesArtifactsOrClearsJournal() = runBlocking {
        val (profileId, file, entry) = setupRollbackEntryFixture()
        val profile = db.profileDao().getProfileById(profileId)!!
        val strayStage = File(vaultRoot, entry.newStageDirName).apply { mkdirs() }
        val sentinel = File(strayStage, "artifact.enc").apply { writeText("never-delete") }
        db.profileDao().updateProfile(profile.copy(lastActiveAtMillis = profile.lastActiveAtMillis + 4242L))
        journalFile().writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val repo = newRepo(FakeDriveClient())
        repeat(3) {
            val report = repo.recoverInterruptedRestores()
            assertEquals(1, report.unresolved.size)
            assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
            assertTrue(journalFile().exists())
            assertTrue(file.exists())
            assertTrue(sentinel.exists())
            assertEquals("never-delete", sentinel.readText())
            assertTrue(repo.hasBlockingRestoreRecovery(profileId))
            assertTrue(repo.performBackup(profileId).isFailure)
        }
    }

    // ---- Test Fakes ----

    private class ConfigurableRestoreFileOps(
        private val onRename: (File, File) -> Boolean = { src, dst -> src.renameTo(dst) },
        private val onCopyFile: (File, File) -> Unit = { src, dst ->
            src.inputStream().use { input ->
                FileOutputStream(dst).use { output ->
                    input.copyTo(output)
                    output.flush()
                    output.fd.sync()
                }
            }
        },
        private val onDeleteRecursively: (File) -> Boolean = { target ->
            if (!target.exists()) true else target.deleteRecursively()
        },
        private val onAtomicReplace: (File, File) -> Unit = { src, dst ->
            EncryptedDocumentRepository.atomicReplaceJournalFile(src, dst)
        },
        private val onSyncDirectory: (File) -> Unit = { _ -> }
    ) : RestoreFileOps {
        override fun renameDirectory(source: File, target: File): Boolean = onRename(source, target)
        override fun copyFile(source: File, target: File) = onCopyFile(source, target)
        override fun deleteRecursively(target: File): Boolean = onDeleteRecursively(target)
        override fun atomicReplaceFile(source: File, target: File) = onAtomicReplace(source, target)
        override fun syncDirectory(directory: File) = onSyncDirectory(directory)
    }

    private class FakeAuthProvider : DriveAuthTokenProvider {
        override suspend fun authorize(): DriveAuthOutcome = DriveAuthOutcome.Authorized("tok")
        override fun handleResolutionResult(data: Intent?): DriveAuthOutcome = DriveAuthOutcome.Authorized("tok")
        override fun getValidAccessTokenOrNull(): String = "tok"
        override fun clearToken() = Unit
        override suspend fun disconnect() = Unit
    }

    private class InMemoryPrefsStore : BackupPreferencesStore {
        private val flow = MutableStateFlow(BackupPreferences())
        override val preferencesFlow: Flow<BackupPreferences> = flow
        override suspend fun getPreferences(): BackupPreferences = flow.value
        override suspend fun setSchedule(schedule: BackupSchedule) {
            flow.value = flow.value.copy(schedule = schedule)
        }
        override suspend fun setRetentionCount(count: Int) {
            flow.value = flow.value.copy(retentionCount = count)
        }
        override suspend fun recordCompletedBackup(
            createdAtMillis: Long,
            totalSizeBytes: Long,
            documentCount: Int,
            credentialCount: Int
        ) {
            flow.value = flow.value.copy(
                lastBackupAtMillis = createdAtMillis,
                lastBackupSizeBytes = totalSizeBytes,
                lastBackupDocCount = documentCount,
                lastBackupCredCount = credentialCount
            )
        }
    }

    private open class FakeDriveClient : DriveAppDataClient {
        data class Entry(val file: BackupDriveFile, val bytes: ByteArray)
        val files = ConcurrentHashMap<String, Entry>()

        override suspend fun fetchAccountInfo(accessToken: String): DriveAccountInfo =
            DriveAccountInfo("user@example.com", "User")

        override suspend fun listFiles(accessToken: String, namePrefix: String?): List<BackupDriveFile> =
            files.values.map { it.file }.filter { namePrefix.isNullOrBlank() || it.name.startsWith(namePrefix) }

        override suspend fun uploadFile(
            accessToken: String,
            fileName: String,
            mimeType: String,
            appProperties: Map<String, String>,
            sourceFile: File,
            expectedSizeBytes: Long,
            onBytesWritten: (Long) -> Unit
        ): BackupDriveFile {
            val id = "f_${UUID.randomUUID().toString().take(8)}"
            val bytes = sourceFile.readBytes()
            onBytesWritten(bytes.size.toLong())
            val meta = BackupDriveFile(id, fileName, bytes.size.toLong(), 1_750_000_000_000L, appProperties)
            files[id] = Entry(meta, bytes)
            return meta
        }

        override suspend fun uploadBytes(
            accessToken: String,
            fileName: String,
            mimeType: String,
            appProperties: Map<String, String>,
            content: ByteArray
        ): BackupDriveFile {
            val id = "f_${UUID.randomUUID().toString().take(8)}"
            val meta = BackupDriveFile(id, fileName, content.size.toLong(), 1_750_000_000_000L, appProperties)
            files[id] = Entry(meta, content.copyOf())
            return meta
        }

        override suspend fun updateFileMetadataAndContent(
            accessToken: String,
            fileId: String,
            mimeType: String,
            appProperties: Map<String, String>,
            content: ByteArray
        ): BackupDriveFile {
            val existing = files[fileId] ?: throw IOException("Not found")
            val meta = existing.file.copy(sizeBytes = content.size.toLong(), appProperties = appProperties)
            files[fileId] = Entry(meta, content.copyOf())
            return meta
        }

        override suspend fun downloadFile(
            accessToken: String,
            fileId: String,
            destinationFile: File,
            onBytesRead: (Long) -> Unit
        ): Long {
            val bytes = files[fileId]?.bytes ?: throw IOException("Not found")
            destinationFile.parentFile?.mkdirs()
            destinationFile.writeBytes(bytes)
            onBytesRead(bytes.size.toLong())
            return bytes.size.toLong()
        }

        override suspend fun downloadBytes(accessToken: String, fileId: String, maxBytes: Long): ByteArray =
            files[fileId]?.bytes?.copyOf() ?: throw IOException("Not found")

        override suspend fun getFileMetadata(accessToken: String, fileId: String): BackupDriveFile =
            files[fileId]?.file ?: throw IOException("Not found")

        override suspend fun deleteFile(accessToken: String, fileId: String) {
            files.remove(fileId)
        }
    }
}
