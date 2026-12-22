package com.example

import android.content.Context
import android.content.Intent
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.backup.BACKUP_FORMAT_VERSION
import com.example.backup.BACKUP_SCHEMA_VERSION
import com.example.backup.BackupCrypto
import com.example.backup.BackupDriveFile
import com.example.backup.BackupPreferences
import com.example.backup.BackupPreferencesStore
import com.example.backup.BackupStatus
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
import com.example.security.VaultCryptoException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Milestone101ProductionReadinessTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var vaultRoot: File
    private lateinit var viewerCache: File
    private lateinit var stageRoot: File
    private lateinit var db: KeyStackDatabase
    private lateinit var keyManager: ProfileKeyManager
    private lateinit var authRepo: ProfileAuthRepository
    private lateinit var hwCipher: JcePinHardwareKeyCipher

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m101_${System.nanoTime()}").apply { mkdirs() }
        vaultRoot = File(tempRoot, "vault").apply { mkdirs() }
        viewerCache = File(tempRoot, "viewer").apply { mkdirs() }
        stageRoot = File(tempRoot, "stage").apply { mkdirs() }
        db = Room.databaseBuilder(
            context,
            KeyStackDatabase::class.java,
            File(tempRoot, "m101.db").absolutePath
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
                lastName = "Tester",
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
                encryptedMetadataBase64 = android.util.Base64.encodeToString(metaEnc, android.util.Base64.NO_WRAP),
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
        fileOps: RestoreFileOps = NoOpFsyncFileOps(),
        transactionRunner: suspend (suspend () -> Unit) -> Unit = { block -> block() }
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
        restoreFileOps = fileOps
    )

    private suspend fun createBackupSummary(
        repo: EncryptedBackupRepository,
        profileId: String
    ): Pair<BackupVersionSummary, String> {
        val result = repo.performBackup(profileId).getOrThrow()
        val summary = repo.listBackups(profileId).getOrThrow().single { it.backupId == result.backupId }
        return summary to result.remoteManifestFileId
    }

    // 1. Existing directory rename fails -> verified copy fallback succeeds cleanly
    @Test
    fun restore_renameFailsForOldAndNew_fallsBackToVerifiedCopy() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc()
        val origBytes = origFile.readBytes()
        val drive = FakeDriveClient()
        val ops = NoOpFsyncFileOps(failRename = true)
        val repo = newRepo(drive, ops)
        val (summary, _) = createBackupSummary(repo, profileId)

        // Mutate local file content before restoring so we confirm replacement occurred
        val localReplacement = File(origFile.parentFile!!, "orig_file.enc")
        localReplacement.writeBytes("tampered-or-newer".toByteArray())

        val restored = repo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )
        assertTrue("Restore should succeed via verified copy fallback: ${restored.exceptionOrNull()}", restored.isSuccess)
        assertTrue(origBytes.contentEquals(localReplacement.readBytes()))
        assertFalse(File(vaultRoot, RestoreJournalConstants.JOURNAL_FILE_NAME).exists())
        assertTrue(vaultRoot.listFiles().orEmpty().none { it.name.startsWith(RestoreJournalConstants.RESTORING_DIR_PREFIX) })
    }

    // 2. Existing directory rename AND copy fail -> original vault untouched, zero deletion
    @Test
    fun restore_oldRenameAndCopyBothFail_preservesOriginalVaultIntact() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc()
        val origBytes = origFile.readBytes()
        val drive = FakeDriveClient()
        val baseRepo = newRepo(drive)
        val (summary, _) = createBackupSummary(baseRepo, profileId)

        val ops = NoOpFsyncFileOps(
            renamePredicate = { src, dst ->
                // Let download->newStage copy succeed; fail rename of existing profile dir to oldRollbackDir
                !(src.name == profileId && dst.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX))
            },
            copyPredicate = { _, dst ->
                !dst.parentFile!!.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX)
            }
        )
        val repo = newRepo(drive, ops)
        val restored = repo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )
        assertTrue(restored.isFailure)
        assertTrue("Original encrypted file must remain intact", origFile.exists())
        assertTrue(origBytes.contentEquals(origFile.readBytes()))
    }

    // 3. DB transaction failure triggers verified rollback restoring original files
    @Test
    fun restore_dbTransactionFails_rollsBackAndVerifiesOriginalVault() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "backup_v1.enc")
        val drive = FakeDriveClient()
        val backupRepo = newRepo(drive)
        val (summary, _) = createBackupSummary(backupRepo, profileId)

        // Add a local-only file representing newer state before restore attempt fails in DB
        val localExtra = File(origFile.parentFile!!, "local_newer.enc").apply { writeBytes("keep-me-safe".toByteArray()) }
        val expectedExtraBytes = localExtra.readBytes()

        val failingRepo = newRepo(
            driveClient = drive,
            transactionRunner = { throw IOException("Simulated Room transaction failure") }
        )
        val result = failingRepo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )
        assertTrue(result.isFailure)
        assertTrue("Rollback must restore local_newer.enc", localExtra.exists())
        assertTrue(expectedExtraBytes.contentEquals(localExtra.readBytes()))
        assertFalse(File(vaultRoot, RestoreJournalConstants.JOURNAL_FILE_NAME).exists())
    }

    // 4. Rollback rename AND copy both fail -> oldRollbackDir is NOT deleted by finally, journal records RECOVERY_REQUIRED
    @Test
    fun restore_rollbackRenameAndCopyFail_preservesRollbackDirAndMarksRecoveryRequired() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "backup_v1.enc")
        val drive = FakeDriveClient()
        val backupRepo = newRepo(drive)
        val (summary, _) = createBackupSummary(backupRepo, profileId)

        val localMarker = File(origFile.parentFile!!, "critical_old.enc").apply { writeBytes("must-never-vanish".toByteArray()) }
        val expectedMarker = localMarker.readBytes()

        val ops = NoOpFsyncFileOps(
            renamePredicate = { src, _ ->
                // Fail moving oldRollbackDir back to destProfileDir
                !src.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX)
            },
            copyPredicate = { src, _ ->
                // Fail copying oldRollbackDir back to destProfileDir
                !src.parentFile!!.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX)
            }
        )
        val failingRepo = newRepo(
            driveClient = drive,
            fileOps = ops,
            transactionRunner = { throw IOException("DB boom") }
        )
        val result = failingRepo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )
        assertTrue(result.isFailure)

        val preservedOldDirs = vaultRoot.listFiles().orEmpty()
            .filter { it.isDirectory && it.name.startsWith(RestoreJournalConstants.OLD_ROLLBACK_PREFIX) }
        assertEquals("Rollback dir MUST survive finally block on failed rollback", 1, preservedOldDirs.size)
        val preservedMarker = File(preservedOldDirs.single(), "critical_old.enc")
        assertTrue(preservedMarker.exists())
        assertTrue(expectedMarker.contentEquals(preservedMarker.readBytes()))

        val journalFile = File(vaultRoot, RestoreJournalConstants.JOURNAL_FILE_NAME)
        assertTrue(journalFile.exists())
        val entries = RestoreJournalCodec.parse(journalFile.readText())
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, entries.single().state)
        assertTrue(failingRepo.hasBlockingRestoreRecovery(profileId))

        // Subsequent backup must refuse to overwrite good backups while recovery is required
        assertTrue(failingRepo.performBackup(profileId).isFailure)
    }

    // 5. CancellationException during DB transaction performs NonCancellable rollback and rethrows CancellationException
    @Test
    fun restore_cancelledDuringDbTransaction_rollsBackAndRethrowsCancellation() = runBlocking {
        val (profileId, recoveryKey, origFile) = setupProfileWithEncryptedDoc(fileName = "backup_v1.enc")
        val drive = FakeDriveClient()
        val backupRepo = newRepo(drive)
        val (summary, _) = createBackupSummary(backupRepo, profileId)

        val localMarker = File(origFile.parentFile!!, "cancel_safe.enc").apply { writeBytes("survive-cancel".toByteArray()) }

        val cancelingRepo = newRepo(
            driveClient = drive,
            transactionRunner = { throw CancellationException("user cancelled") }
        )
        var caught = false
        try {
            cancelingRepo.restoreBackup(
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
        assertTrue("Original local marker must be restored under NonCancellable", localMarker.exists())
        assertEquals("survive-cancel", localMarker.readText())
    }

    // 6. Startup recovery handles OLD_DATA_STAGED, DATABASE_UPDATED, NEW_DATA_STAGED, RESTORE_COMMITTED, and is idempotent
    @Test
    fun startupRecovery_recoversInterruptedStatesAndIsIdempotent() = runBlocking {
        val drive = FakeDriveClient()
        val repo = newRepo(drive)

        // Case A: OLD_DATA_STAGED with dest absent -> verified rollback restores original dir
        val destA = File(vaultRoot, "prof_a")
        val oldA = File(vaultRoot, "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}prof_a_1").apply { mkdirs() }
        val fileA = File(oldA, "a.enc").apply { writeBytes("hello-a".toByteArray()) }
        val snapA = listOf(RestoreExpectedFile("a.enc", fileA.length(), BackupCrypto.sha256Hex(fileA)))
        val entryA = RestoreJournalEntry(
            profileId = "prof_a",
            backupId = "bkp_a",
            state = RestoreJournalState.OLD_DATA_STAGED,
            destProfileDirName = destA.name,
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}prof_a_1",
            oldRollbackDirName = oldA.name,
            hadExistingDir = true,
            expectedNewFiles = emptyList(),
            expectedOldFiles = snapA
        )

        // Case B: DATABASE_UPDATED with verified dest -> completes commit & cleans oldRollbackDir
        val destB = File(vaultRoot, "prof_b").apply { mkdirs() }
        val fileB = File(destB, "b.enc").apply { writeBytes("new-b".toByteArray()) }
        val snapB = listOf(RestoreExpectedFile("b.enc", fileB.length(), BackupCrypto.sha256Hex(fileB)))
        val oldB = File(vaultRoot, "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}prof_b_1").apply { mkdirs() }
        File(oldB, "old_b.enc").writeBytes("old-b".toByteArray())
        val entryB = RestoreJournalEntry(
            profileId = "prof_b",
            backupId = "bkp_b",
            state = RestoreJournalState.DATABASE_UPDATED,
            destProfileDirName = destB.name,
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}prof_b_1",
            oldRollbackDirName = oldB.name,
            hadExistingDir = true,
            expectedNewFiles = snapB,
            expectedOldFiles = emptyList()
        )

        // Case C: NEW_DATA_STAGED with no oldRollbackDir -> removes incomplete newStageDir cleanly
        val newC = File(vaultRoot, "${RestoreJournalConstants.NEW_STAGE_PREFIX}prof_c_1").apply { mkdirs() }
        File(newC, "c.enc").writeBytes("partial".toByteArray())
        val entryC = RestoreJournalEntry(
            profileId = "prof_c",
            backupId = "bkp_c",
            state = RestoreJournalState.NEW_DATA_STAGED,
            destProfileDirName = "prof_c",
            newStageDirName = newC.name,
            hadExistingDir = false
        )

        // Case D: RESTORE_COMMITTED leftover entry with positively verified destination + Room DB -> cleans journal entry
        val (profD, _, fileD) = setupProfileWithEncryptedDoc(docId = "doc_d", fileName = "d.enc", plaintext = "done-d")
        val destD = fileD.parentFile!!
        val profileRowD = db.profileDao().getProfileById(profD)!!
        val snapD = listOf(RestoreExpectedFile(fileD.name, fileD.length(), BackupCrypto.sha256Hex(fileD)))
        val entryD = RestoreJournalEntry(
            profileId = profD,
            backupId = "bkp_d",
            state = RestoreJournalState.RESTORE_COMMITTED,
            destProfileDirName = destD.name,
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}${profD}_1",
            expectedNewFiles = snapD,
            expectedNewDocFileNames = listOf(fileD.name),
            expectedNewCredCount = 0,
            expectedNewProfileLastActiveMillis = profileRowD.lastActiveAtMillis
        )

        File(vaultRoot, RestoreJournalConstants.JOURNAL_FILE_NAME)
            .writeText(RestoreJournalCodec.serialize(listOf(entryA, entryB, entryC, entryD)))

        val report1 = repo.recoverInterruptedRestores()
        assertTrue(report1.unresolved.isEmpty())
        assertTrue(report1.completedRollbacks.contains("bkp_a"))
        assertTrue(report1.completedCommits.contains("bkp_b"))
        assertTrue(report1.cleanedStaleEntries.containsAll(listOf("bkp_c", "bkp_d")))
        assertEquals("hello-a", File(destA, "a.enc").readText())
        assertFalse(oldA.exists())
        assertFalse(oldB.exists())
        assertFalse(newC.exists())
        assertFalse(File(vaultRoot, RestoreJournalConstants.JOURNAL_FILE_NAME).exists())

        // Repeat recovery is idempotent
        val report2 = repo.recoverInterruptedRestores()
        assertTrue(report2.unresolved.isEmpty())
        assertTrue(report2.completedCommits.isEmpty())
        assertTrue(report2.completedRollbacks.isEmpty())
        assertEquals("hello-a", File(destA, "a.enc").readText())
    }

    // 7. Corrupt restore journal preserves all .restoring_* artifacts untouched
    @Test
    fun startupRecovery_corruptJournal_preservesAllArtifactsAndEmitsRecoveryRequired() = runBlocking {
        val repo = newRepo(FakeDriveClient())
        val journal = File(vaultRoot, RestoreJournalConstants.JOURNAL_FILE_NAME).apply {
            writeText("{corrupt-json")
        }
        val oldDir = File(vaultRoot, "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}p1_1").apply { mkdirs() }
        val sentinel = File(oldDir, "keep.enc").apply { writeText("precious") }

        val report = repo.recoverInterruptedRestores()
        assertTrue(journal.exists())
        assertEquals("{corrupt-json", journal.readText())
        assertTrue(sentinel.exists())
        assertEquals("precious", sentinel.readText())
        assertTrue(report.unresolved.any { it.state == RestoreJournalState.RECOVERY_REQUIRED })
        assertTrue(repo.hasBlockingRestoreRecovery("p1"))
    }

    // 8. Ambiguous state (both dest and old exist with unrecognized files) preserves both untouched
    @Test
    fun startupRecovery_ambiguousRollbackState_preservesBothDirectories() = runBlocking {
        val repo = newRepo(FakeDriveClient())
        val dest = File(vaultRoot, "prof_amb").apply { mkdirs() }
        val destFile = File(dest, "unknown.enc").apply { writeText("unknown-dest") }
        val oldDir = File(vaultRoot, "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}amb_1").apply { mkdirs() }
        val oldFile = File(oldDir, "orig.enc").apply { writeText("orig-old") }
        val entry = RestoreJournalEntry(
            profileId = "prof_amb",
            backupId = "bkp_amb",
            state = RestoreJournalState.ROLLBACK_REQUIRED,
            destProfileDirName = dest.name,
            newStageDirName = "${RestoreJournalConstants.NEW_STAGE_PREFIX}amb_1",
            oldRollbackDirName = oldDir.name,
            hadExistingDir = true,
            expectedNewFiles = listOf(RestoreExpectedFile("new.enc", 3L, "a".repeat(64))),
            expectedOldFiles = listOf(RestoreExpectedFile("orig.enc", oldFile.length(), BackupCrypto.sha256Hex(oldFile)))
        )
        File(vaultRoot, RestoreJournalConstants.JOURNAL_FILE_NAME)
            .writeText(RestoreJournalCodec.serialize(listOf(entry)))

        val report = repo.recoverInterruptedRestores()
        assertEquals(1, report.unresolved.size)
        assertEquals(RestoreJournalState.RECOVERY_REQUIRED, report.unresolved.single().state)
        assertTrue(destFile.exists())
        assertTrue(oldFile.exists())
    }

    // 9. Priority 2: duplicate IDs / unreferenced blobs in encrypted manifest are rejected
    @Test
    fun restore_rejectsDuplicateIdsAndUnreferencedBlobs() = runBlocking {
        val (profileId, recoveryKey, _) = setupProfileWithEncryptedDoc(docId = "doc_1", fileName = "one.enc")
        val drive = FakeDriveClient()
        val repo = newRepo(drive)
        val (summary, manifestId) = createBackupSummary(repo, profileId)

        // Decrypt manifest, inject an extra unreferenced blob in objects + update expectedBlobs + re-encrypt
        val rawManifest = JSONObject(String(drive.files[manifestId]!!.bytes, StandardCharsets.UTF_8))
        val dek = ProfileKeyEnvelopes.unwrapDekWithRecoveryKey(
            profileId = profileId,
            userRecoveryInput = recoveryKey,
            envelopeJson = rawManifest.getString("recoveryKeyEnvelopeBase64")
        )
        val plainBytes = BackupCrypto.decryptManifest(
            dekBytes = dek,
            profileId = profileId,
            backupId = summary.backupId,
            encryptedManifestBase64 = rawManifest.getString("encryptedManifestBase64"),
            formatVersion = BACKUP_FORMAT_VERSION,
            schemaVersion = BACKUP_SCHEMA_VERSION
        )
        val sensitive = JSONObject(String(plainBytes, StandardCharsets.UTF_8))
        val objs = sensitive.getJSONArray("objects")
        val extra = JSONObject(objs.getJSONObject(0).toString()).apply {
            put("documentId", "doc_unreferenced")
            put("encryptedFileName", "extra.enc")
            put("remoteFileId", "blob_extra_123")
        }
        objs.put(extra)
        val reencrypted = BackupCrypto.encryptManifest(
            dekBytes = dek,
            profileId = profileId,
            backupId = summary.backupId,
            plaintextJsonBytes = sensitive.toString().toByteArray(StandardCharsets.UTF_8),
            formatVersion = BACKUP_FORMAT_VERSION,
            schemaVersion = BACKUP_SCHEMA_VERSION
        )
        rawManifest.put("encryptedManifestBase64", reencrypted)
        rawManifest.put("manifestSha256Hex", BackupCrypto.sha256Hex(reencrypted.toByteArray(StandardCharsets.UTF_8)))
        rawManifest.put("objectCount", 2)
        rawManifest.put("verifiedBlobCount", 2)
        val expectedArr = rawManifest.getJSONArray("expectedBlobs")
        expectedArr.put(JSONObject().put("remoteFileId", "blob_extra_123").put("sizeBytes", extra.getLong("sizeBytes")))
        drive.putBytes(manifestId, rawManifest.toString().toByteArray(StandardCharsets.UTF_8))

        val res = repo.restoreBackup(
            summary = summary,
            recoveryKeyInput = recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )
        assertTrue(res.isFailure)
        assertTrue(res.exceptionOrNull() is VaultCryptoException)
    }

    // 10. Priority 2 & 6: cleanupOrphanedTempFiles preserves .restoring_* dirs and .restore_recovery_journal* files
    @Test
    fun cleanupOrphanedTempFiles_preservesRestoreArtifactsAndDeletesNormalTempFiles() {
        val docRepo = EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            keyManager = keyManager,
            vaultRootDir = vaultRoot,
            viewerCacheDir = viewerCache,
            database = db
        )
        val restoreDir = File(vaultRoot, "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}p1_1").apply { mkdirs() }
        val restoreInnerTmp = File(restoreDir, "nested.tmp").apply { writeText("keep") }
        val restoreJournal = File(vaultRoot, RestoreJournalConstants.JOURNAL_FILE_NAME).apply { writeText("{}") }
        val restoreJournalTmp = File(vaultRoot, "${RestoreJournalConstants.JOURNAL_FILE_NAME}.abc.tmp").apply { writeText("{}") }
        val staleNormalTmp = File(vaultRoot, "stale_import.tmp").apply { writeText("delete-me") }

        docRepo.cleanupOrphanedTempFiles()

        assertTrue(restoreInnerTmp.exists())
        assertTrue(restoreJournal.exists())
        assertTrue(restoreJournalTmp.exists())
        assertFalse(staleNormalTmp.exists())
    }

    // 11. Priority 2: CancellationException in retention/listFiles propagates unchanged
    @Test
    fun performBackup_cancellationDuringRetention_propagatesUnchanged() = runBlocking {
        val (profileId, _, _) = setupProfileWithEncryptedDoc()
        val listCalls = AtomicInteger(0)
        val drive = object : FakeDriveClient() {
            override suspend fun listFiles(accessToken: String, namePrefix: String?): List<BackupDriveFile> {
                val n = listCalls.incrementAndGet()
                if (n >= 3) {
                    throw CancellationException("retention cancelled")
                }
                return super.listFiles(accessToken, namePrefix)
            }
        }
        val repo = newRepo(drive)
        var caught = false
        try {
            repo.performBackup(profileId)
        } catch (_: CancellationException) {
            caught = true
        }
        assertTrue("CancellationException during retention must propagate", caught)
    }

    // ---- Test Fakes ----

    private class NoOpFsyncFileOps(
        private val failRename: Boolean = false,
        private val renamePredicate: (File, File) -> Boolean = { _, _ -> !failRename },
        private val copyPredicate: (File, File) -> Boolean = { _, _ -> true }
    ) : RestoreFileOps {
        override fun renameDirectory(source: File, target: File): Boolean =
            if (renamePredicate(source, target)) source.renameTo(target) else false

        override fun copyFile(source: File, target: File) {
            if (!copyPredicate(source, target)) {
                throw IOException("Injected copy failure for ${target.name}")
            }
            source.inputStream().use { input ->
                FileOutputStream(target).use { output ->
                    input.copyTo(output)
                    output.flush()
                    output.fd.sync()
                }
            }
        }

        override fun deleteRecursively(target: File): Boolean =
            if (!target.exists()) true else target.deleteRecursively()

        override fun atomicReplaceFile(source: File, target: File) {
            EncryptedDocumentRepository.atomicReplaceJournalFile(source, target)
        }

        override fun syncDirectory(directory: File) {
            // Skip Linux Os.fsync in Robolectric JVM sandbox where /tmp directory fsync may differ by FS.
        }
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
        override suspend fun setSchedule(schedule: com.example.backup.BackupSchedule) {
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

        fun putBytes(fileId: String, bytes: ByteArray) {
            val existing = files[fileId] ?: return
            files[fileId] = Entry(existing.file.copy(sizeBytes = bytes.size.toLong()), bytes)
        }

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
