package com.example

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Looper
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.backup.BACKUP_FORMAT_VERSION
import com.example.backup.BACKUP_SCHEMA_VERSION
import com.example.backup.BackupCrypto
import com.example.backup.BackupDriveFile
import com.example.backup.BackupPreferences
import com.example.backup.BackupPreferencesStore
import com.example.backup.BackupSchedule
import com.example.backup.BackupScheduler
import com.example.backup.BackupStateRepository
import com.example.backup.BackupStatus
import com.example.backup.DriveAccountInfo
import com.example.backup.DriveAppDataClient
import com.example.backup.DriveAuthOutcome
import com.example.backup.DriveAuthTokenProvider
import com.example.backup.DriveConnectionState
import com.example.backup.DriveNetworkException
import com.example.backup.DriveNotFoundException
import com.example.backup.DriveUnauthorizedException
import com.example.backup.EncryptedBackupRepository
import com.example.backup.MANIFEST_FILE_PREFIX
import com.example.data.local.KeyStackDatabase
import com.example.domain.auth.ProfileAuthRepository
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.vault.CredentialCategory
import com.example.domain.vault.CredentialDraft
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentType
import com.example.domain.vault.EncryptedCredentialRepository
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.domain.vault.PickedDocumentDraft
import com.example.security.HardwareSecurityLevel
import com.example.security.JceMasterKeyCipher
import com.example.security.JcePinHardwareKeyCipher
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoEngine
import com.example.security.VaultCryptoException
import com.example.viewmodel.BackupViewModel
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import org.robolectric.Shadows.shadowOf
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone7BackupSecurityTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var fakeDrive: FakeDriveAppDataClient
    private lateinit var fakeAuth: FakeDriveAuthProvider
    private lateinit var prefsStore: InMemoryBackupPrefsStore
    private lateinit var clockMillis: java.util.concurrent.atomic.AtomicLong

    private lateinit var sourceStack: LocalVaultStack
    private val extraStacks = mutableListOf<LocalVaultStack>()

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m7_backup_${System.nanoTime()}").apply { mkdirs() }
        fakeDrive = FakeDriveAppDataClient()
        fakeAuth = FakeDriveAuthProvider("test_drive_token_in_memory")
        prefsStore = InMemoryBackupPrefsStore()
        clockMillis = java.util.concurrent.atomic.AtomicLong(1_750_000_000_000L)
        sourceStack = createVaultStack("device_a")
    }

    @After
    fun tearDown() {
        (extraStacks + sourceStack).forEach { stack ->
            runCatching { stack.keyManager.lockAll() }
            runCatching { stack.db.close() }
        }
        runCatching { tempRoot.deleteRecursively() }
    }

    private fun createVaultStack(
        label: String,
        transactionInterceptor: (suspend (suspend () -> Unit) -> Unit)? = null
    ): LocalVaultStack {
        val dir = File(tempRoot, label).apply { mkdirs() }
        val db = Room.databaseBuilder(context, KeyStackDatabase::class.java, File(dir, KeyStackDatabase.DATABASE_NAME).absolutePath)
            .addMigrations(
                KeyStackDatabase.MIGRATION_1_2,
                KeyStackDatabase.MIGRATION_2_3,
                KeyStackDatabase.MIGRATION_3_4,
                KeyStackDatabase.MIGRATION_4_5
            )
            .allowMainThreadQueries()
            .build()
        val masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val hwCipher = JcePinHardwareKeyCipher(reportedLevel = HardwareSecurityLevel.TEE)
        val keyManager = ProfileKeyManager(db.profileDao(), JceMasterKeyCipher(masterKey))
        val authRepo = ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            pinHardwareKeyCipher = hwCipher
        )
        val vaultDir = File(dir, "encrypted_vault")
        val viewerDir = File(dir, "viewer_cache")
        val stageDir = File(dir, "restore_stage")
        val docRepo = EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            keyManager = keyManager,
            vaultRootDir = vaultDir,
            viewerCacheDir = viewerDir,
            onDeleteHardwarePinKey = { hwCipher.deleteKey(it) },
            onDeleteBiometricKey = { com.example.security.BiometricKeyDeletionResult.AlreadyAbsent },
            journalDirectorySyncer = {}
        )
        val credRepo = EncryptedCredentialRepository(
            credentialDao = db.credentialDao(),
            keyManager = keyManager
        )
        val backupRepo = EncryptedBackupRepository(
            database = db,
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            credentialDao = db.credentialDao(),
            keyManager = keyManager,
            pinHardwareKeyCipher = hwCipher,
            vaultRootDir = vaultDir,
            restoreStageRootDir = stageDir,
            driveClient = fakeDrive,
            authProvider = fakeAuth,
            preferencesStore = prefsStore,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            nowMillis = { clockMillis.getAndAdd(1_000L) },
            transactionRunner = transactionInterceptor ?: { block ->
                db.runInTransaction { runBlocking { block() } }
            },
            restoreFileOps = object : com.example.backup.RestoreFileOps by com.example.backup.DefaultRestoreFileOps {
                override fun syncDirectory(directory: File) = Unit
            }
        )
        val stack = LocalVaultStack(db, hwCipher, keyManager, authRepo, docRepo, credRepo, backupRepo, vaultDir)
        if (::sourceStack.isInitialized) extraStacks += stack
        return stack
    }

    private suspend fun seedSecuredProfile(
        stack: LocalVaultStack,
        firstName: String = "Aarav",
        lastName: String = "Patel",
        pin: String = "258046",
        docPayload: ByteArray = "SECRET_PASSPORT_PDF_CONTENT_12345".toByteArray(StandardCharsets.UTF_8),
        docName: String = "Passport Copy",
        credSecret: String = "SuperSecretCard9999"
    ): SeededVault {
        val reg = stack.authRepo.registerProfile(
            details = RegisteredProfileDetails(
                firstName = firstName,
                lastName = lastName,
                email = "$firstName.secret@example.com".lowercase(),
                countryCode = "+91",
                mobileNumber = "9876543210",
                dateOfBirthMillis = 631152000000L,
                gender = "Male",
                photoUriString = null,
                securityMethod = ProfileSecurityMethod.PIN
            ),
            secretChars = pin.toCharArray()
        ).getOrThrow()

        // Attach a synthetic biometric envelope to verify strict exclusion from backups.
        stack.authRepo.enableBiometricEnvelope(
            reg.profileId,
            """{"ver":1,"ivB64":"AAAA","ctB64":"BBBB"}"""
        )

        val srcFile = File(tempRoot, "src_${UUID.randomUUID()}.pdf").apply { writeBytes(docPayload) }
        val doc = stack.docRepo.importAndSaveDocument(
            profileId = reg.profileId,
            name = docName,
            category = DocumentCategory.IDENTITY,
            type = DocumentType.PASSPORT,
            documentNumber = "P9876543",
            issueDateMillis = 1_700_000_000_000L,
            expiryDateMillis = 2_000_000_000_000L,
            notes = "Top secret renewal note",
            contentResolver = context.contentResolver,
            attachment = PickedDocumentDraft(
                uri = Uri.fromFile(srcFile),
                displayName = "passport_secret.pdf",
                mimeType = "application/pdf",
                sizeBytes = docPayload.size.toLong()
            )
        ).getOrThrow()

        val cred = stack.credRepo.saveCredential(
            profileId = reg.profileId,
            draft = CredentialDraft(
                category = CredentialCategory.OTHER,
                title = "Primary Bank Login",
                username = "aarav_login_id",
                secretValue = credSecret,
                website = "https://bank.example",
                notes = "Private credential note"
            )
        ).getOrThrow()

        val originalDek = stack.keyManager.copyUnlockedDekOrNull(reg.profileId)!!
        return SeededVault(reg.profileId, reg.formattedRecoveryKey, pin, originalDek, doc.id, cred.id, docPayload)
    }

    @Test
    fun backupPackage_containsOnlyEncryptedPayloads_andZeroPlaintext() = runBlocking {
        val seeded = seedSecuredProfile(sourceStack)
        val result = sourceStack.backupRepo.performBackup(seeded.profileId).getOrThrow()

        assertEquals(1, result.documentCount)
        assertEquals(1, result.credentialCount)
        assertEquals(1, result.objectCount)
        assertTrue(fakeDrive.files.size == 2)

        // Inspect every byte uploaded to Drive to confirm zero plaintext leakage.
        val allUploadedText = fakeDrive.files.values.joinToString("\n") {
            String(it.content, StandardCharsets.UTF_8)
        }
        assertFalse(allUploadedText.contains("SECRET_PASSPORT_PDF_CONTENT_12345"))
        assertFalse(allUploadedText.contains("Passport Copy"))
        assertFalse(allUploadedText.contains("P9876543"))
        assertFalse(allUploadedText.contains("SuperSecretCard9999"))
        assertFalse(allUploadedText.contains("aarav.secret@example.com"))
        assertFalse(allUploadedText.contains("Aarav"))
        assertFalse(allUploadedText.contains(seeded.pin))
        assertFalse(allUploadedText.contains(seeded.recoveryKey))

        val manifestJson = fakeDrive.manifestJsonFor(result.remoteManifestFileId)
        assertEquals(BACKUP_FORMAT_VERSION, manifestJson.getInt("formatVersion"))
        assertEquals(BACKUP_SCHEMA_VERSION, manifestJson.getInt("schemaVersion"))
        assertEquals(BackupStatus.VERIFIED.storageKey, manifestJson.getString("status"))
        assertTrue(manifestJson.getString("recoveryKeyEnvelopeBase64").isNotBlank())
        assertTrue(manifestJson.getString("manifestSha256Hex").length == 64)
    }

    @Test
    fun backupPackage_excludesPinBiometricAndWrappedDekEnvelopes_andRejectsInjection() = runBlocking {
        val seeded = seedSecuredProfile(sourceStack)
        val result = sourceStack.backupRepo.performBackup(seeded.profileId).getOrThrow()

        val manifestRaw = String(fakeDrive.files[result.remoteManifestFileId]!!.content, StandardCharsets.UTF_8)
        assertFalse(manifestRaw.contains("pinKeyEnvelopeBase64"))
        assertFalse(manifestRaw.contains("biometricKeyEnvelopeBase64"))
        assertFalse(manifestRaw.contains("wrappedDekBase64"))
        assertFalse(manifestRaw.contains("hwIvB64"))
        BackupCrypto.assertNoForbiddenFields(manifestRaw)

        // Inject each forbidden key and confirm strict rejection.
        listOf(
            """{"pinKeyEnvelopeBase64":"evil"}""",
            """{"nested":{"biometricKeyEnvelopeBase64":"evil"}}""",
            """{"items":[{"wrappedDekBase64":"evil"}]}""",
            """{"recoveryKey":"ABC"}""",
            """{"password":"secret"}"""
        ).forEach { badJson ->
            val thrown = runCatching { BackupCrypto.assertNoForbiddenFields(badJson) }.exceptionOrNull()
            assertTrue("Expected rejection for $badJson", thrown is VaultCryptoException)
        }
    }

    @Test
    fun manifestEncryption_rejectsTamperedAadOrSwappedBackupId() = runBlocking {
        val dek = VaultCryptoEngine.generateDataKey()
        val plaintext = """{"documents":[],"credentials":[]}""".toByteArray(StandardCharsets.UTF_8)
        val encrypted = BackupCrypto.encryptManifest(
            dekBytes = dek,
            profileId = "profile_a",
            backupId = "bkp_1",
            plaintextJsonBytes = plaintext
        )

        // Exact AAD succeeds.
        assertArrayEquals(
            plaintext,
            BackupCrypto.decryptManifest(dek, "profile_a", "bkp_1", encrypted)
        )
        // Swapped backupId fails.
        assertTrue(runCatching {
            BackupCrypto.decryptManifest(dek, "profile_a", "bkp_2", encrypted)
        }.exceptionOrNull() is VaultCryptoException)
        // Swapped profileId fails.
        assertTrue(runCatching {
            BackupCrypto.decryptManifest(dek, "profile_b", "bkp_1", encrypted)
        }.exceptionOrNull() is VaultCryptoException)
        // Swapped formatVersion fails.
        assertTrue(runCatching {
            BackupCrypto.decryptManifest(dek, "profile_a", "bkp_1", encrypted, formatVersion = 2)
        }.exceptionOrNull() is VaultCryptoException)
    }

    @Test
    fun streamingSha256_matchesAndDetectsModification() {
        val sample = ByteArray(150_000) { (it * 31).toByte() }
        val file = File(tempRoot, "sha_test.bin").apply { writeBytes(sample) }
        val streamDigest = BackupCrypto.sha256Hex(file)
        val memDigest = BackupCrypto.sha256Hex(sample)
        assertTrue(BackupCrypto.verifySha256Hex(memDigest, streamDigest))
        assertFalse(BackupCrypto.verifySha256Hex(memDigest, "0".repeat(64)))
        assertFalse(BackupCrypto.verifySha256Hex(memDigest, "short"))
    }

    @Test
    fun corruptedBlob_singleByteFlip_rejectedOnRestore_leavingExistingVaultIntact() = runBlocking {
        val seeded = seedSecuredProfile(sourceStack, docPayload = "ORIGINAL_SAFE_BYTES".toByteArray())
        sourceStack.backupRepo.performBackup(seeded.profileId).getOrThrow()
        val backup = sourceStack.backupRepo.listBackups(seeded.profileId).getOrThrow().first()

        // Flip 1 byte in the uploaded encrypted blob on Drive.
        val blobEntry = fakeDrive.files.values.first { it.name.endsWith(".enc") }
        blobEntry.content[blobEntry.content.size / 2] =
            (blobEntry.content[blobEntry.content.size / 2].toInt() xor 0xFF).toByte()

        val restoreResult = sourceStack.backupRepo.restoreBackup(
            summary = backup,
            recoveryKeyInput = seeded.recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "135790".toCharArray(),
            allowOverwriteExisting = true
        )
        assertTrue(restoreResult.isFailure)
        assertTrue(restoreResult.exceptionOrNull()?.message.orEmpty().contains("SHA-256", ignoreCase = true))

        // Existing vault remains intact and readable.
        val doc = sourceStack.docRepo.decryptForViewing(seeded.profileId, seeded.docId).getOrThrow()
        assertArrayEquals("ORIGINAL_SAFE_BYTES".toByteArray(), doc.file.readBytes())
    }

    @Test
    fun wrongRecoveryKey_failsFastBeforeDownloadingAnyBlobs() = runBlocking {
        val seeded = seedSecuredProfile(sourceStack)
        sourceStack.backupRepo.performBackup(seeded.profileId).getOrThrow()
        val backup = sourceStack.backupRepo.listBackups(seeded.profileId).getOrThrow().first()
        fakeDrive.blobDownloadCount.set(0)

        val wrongKey = ProfileKeyEnvelopes.generateRecoveryKey()
        val restoreResult = sourceStack.backupRepo.restoreBackup(
            summary = backup,
            recoveryKeyInput = wrongKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "112233".toCharArray(),
            allowOverwriteExisting = true
        )
        assertTrue(restoreResult.isFailure)
        assertEquals(0, fakeDrive.blobDownloadCount.get())
    }

    @Test
    fun newDeviceRestore_recoversExactDek_documentsCredentialsAndProfile_withFreshV2PinEnvelope() = runBlocking {
        val seeded = seedSecuredProfile(sourceStack, docPayload = "NEW_DEVICE_PDF_DATA".toByteArray())
        sourceStack.backupRepo.performBackup(seeded.profileId).getOrThrow()

        // Brand-new device with empty database, different master key, and different hardware key cipher.
        val deviceB = createVaultStack("device_b")
        val backups = deviceB.backupRepo.listBackups(profileIdFilter = null).getOrThrow()
        assertEquals(1, backups.size)

        val restored = deviceB.backupRepo.restoreBackup(
            summary = backups.first(),
            recoveryKeyInput = seeded.recoveryKey,
            newMethod = ProfileSecurityMethod.PASSWORD,
            newSecretChars = "FreshDevicePass!2026".toCharArray(),
            allowOverwriteExisting = false
        ).getOrThrow()

        assertEquals(seeded.profileId, restored.profileId)
        assertEquals(1, restored.documentCount)
        assertEquals(1, restored.credentialCount)

        // Exact DEK recovered.
        val restoredDek = deviceB.keyManager.copyUnlockedDekOrNull(seeded.profileId)!!
        assertArrayEquals(seeded.originalDek, restoredDek)

        // New device stores fresh v2 hardware-bound envelope and disables device-bound biometrics.
        val restoredEntity = deviceB.db.profileDao().getProfileById(seeded.profileId)!!
        assertTrue(ProfileKeyEnvelopes.isHardwareBoundEnvelope(restoredEntity.pinKeyEnvelopeBase64))
        assertFalse(restoredEntity.biometricEnabled)
        assertNull(restoredEntity.biometricKeyEnvelopeBase64)
        assertEquals("", restoredEntity.wrappedDekBase64)

        // Old PIN no longer works; new device password unlocks cleanly.
        deviceB.keyManager.lockAll()
        val oldPinResult = deviceB.authRepo.unlockWithSecret(seeded.profileId, seeded.pin.toCharArray())
        assertFalse(oldPinResult is com.example.domain.auth.LocalUnlockResult.Unlocked)
        val newPassResult = deviceB.authRepo.unlockWithSecret(seeded.profileId, "FreshDevicePass!2026".toCharArray())
        assertTrue(newPassResult is com.example.domain.auth.LocalUnlockResult.Unlocked)

        // Verify documents, credentials, and encrypted profile metadata match.
        val viewed = deviceB.docRepo.decryptForViewing(seeded.profileId, seeded.docId).getOrThrow()
        assertArrayEquals("NEW_DEVICE_PDF_DATA".toByteArray(), viewed.file.readBytes())
        val cred = deviceB.credRepo.getDecryptedCredential(seeded.profileId, seeded.credId).getOrThrow()
        assertEquals("SuperSecretCard9999", cred.secretValue)
        val details = deviceB.authRepo.getDecryptedProfileDetails(seeded.profileId).getOrThrow()!!
        assertEquals("Aarav", details.firstName)
        assertEquals("aarav.secret@example.com", details.email)
    }

    @Test
    fun multiProfileIsolation_listsAndPrunesPerProfileOnly() = runBlocking {
        val profileA = seedSecuredProfile(sourceStack, firstName = "Alpha", docName = "Alpha Doc")
        val profileB = seedSecuredProfile(sourceStack, firstName = "Beta", docName = "Beta Doc")

        sourceStack.keyManager.unlockWithDek(profileA.profileId, profileA.originalDek)
        sourceStack.backupRepo.performBackup(profileA.profileId).getOrThrow()

        sourceStack.keyManager.unlockWithDek(profileB.profileId, profileB.originalDek)
        sourceStack.backupRepo.performBackup(profileB.profileId).getOrThrow()

        val listA = sourceStack.backupRepo.listBackups(profileA.profileId).getOrThrow()
        val listB = sourceStack.backupRepo.listBackups(profileB.profileId).getOrThrow()
        assertEquals(1, listA.size)
        assertEquals(1, listB.size)
        assertEquals(profileA.profileId, listA.first().profileId)
        assertEquals(profileB.profileId, listB.first().profileId)
    }

    @Test
    fun interruptedUpload_cleansUpPartialRemoteFiles() = runBlocking {
        val seeded = seedSecuredProfile(sourceStack)
        // Fail on manifest upload after blob upload succeeded.
        fakeDrive.failOnUploadManifestOnce = true

        val res = sourceStack.backupRepo.performBackup(seeded.profileId)
        assertTrue(res.isFailure)
        assertEquals("Expected all partial uploaded files to be cleaned up", 0, fakeDrive.files.size)
    }

    @Test
    fun versioningAndRetention_prunesOldest_andProtectsLastVerifiedBackup() = runBlocking {
        prefsStore.setRetentionCount(2)
        val seeded = seedSecuredProfile(sourceStack)

        val b1 = sourceStack.backupRepo.performBackup(seeded.profileId).getOrThrow()
        val b2 = sourceStack.backupRepo.performBackup(seeded.profileId).getOrThrow()
        val b3 = sourceStack.backupRepo.performBackup(seeded.profileId).getOrThrow()
        assertEquals(1, b3.prunedBackupsCount)

        val remaining = sourceStack.backupRepo.listBackups(seeded.profileId).getOrThrow()
        assertEquals(2, remaining.size)
        assertEquals(setOf(b2.backupId, b3.backupId), remaining.map { it.backupId }.toSet())
        assertFalse(remaining.any { it.backupId == b1.backupId })

        // Deleting b2 succeeds; attempting to delete last remaining verified backup b3 is blocked.
        assertTrue(sourceStack.backupRepo.deleteBackup(remaining.first { it.backupId == b2.backupId }).isSuccess)
        val lastBackup = sourceStack.backupRepo.listBackups(seeded.profileId).getOrThrow().single()
        val deleteLast = sourceStack.backupRepo.deleteBackup(lastBackup)
        assertTrue(deleteLast.isFailure)
        assertEquals(1, sourceStack.backupRepo.listBackups(seeded.profileId).getOrThrow().size)
    }

    @Test
    fun duplicateConcurrentBackup_isPreventedByMutex() = runBlocking {
        val seeded = seedSecuredProfile(sourceStack)
        val uploadEntered = CompletableDeferred<Unit>()
        val releaseUpload = CompletableDeferred<Unit>()
        fakeDrive.uploadGate = {
            uploadEntered.complete(Unit)
            releaseUpload.await()
        }

        val first = async { sourceStack.backupRepo.performBackup(seeded.profileId) }
        uploadEntered.await()
        val second = sourceStack.backupRepo.performBackup(seeded.profileId)
        assertTrue(second.isFailure)
        assertTrue(second.exceptionOrNull() is IllegalStateException)

        releaseUpload.complete(Unit)
        assertTrue(first.await().isSuccess)
    }

    @Test
    fun restoreTransactionFailure_rollsBackFilesAndPreservesExistingVault() = runBlocking {
        val seeded = seedSecuredProfile(sourceStack, docPayload = "KEEP_ME_SAFE".toByteArray())
        sourceStack.backupRepo.performBackup(seeded.profileId).getOrThrow()
        val backup = sourceStack.backupRepo.listBackups(seeded.profileId).getOrThrow().first()

        // Rebuild a stack pointing at the same DB & files whose transaction runner throws after file swap.
        val failingRepo = EncryptedBackupRepository(
            database = sourceStack.db,
            profileDao = sourceStack.db.profileDao(),
            documentDao = sourceStack.db.documentDao(),
            credentialDao = sourceStack.db.credentialDao(),
            keyManager = sourceStack.keyManager,
            pinHardwareKeyCipher = sourceStack.hwCipher,
            vaultRootDir = sourceStack.vaultDir,
            restoreStageRootDir = File(tempRoot, "rollback_stage"),
            driveClient = fakeDrive,
            authProvider = fakeAuth,
            preferencesStore = prefsStore,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            transactionRunner = { throw IllegalStateException("Simulated SQLite failure") },
            restoreFileOps = object : com.example.backup.RestoreFileOps by com.example.backup.DefaultRestoreFileOps {
                override fun syncDirectory(directory: File) = Unit
            }
        )

        val result = failingRepo.restoreBackup(
            summary = backup,
            recoveryKeyInput = seeded.recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "998877".toCharArray(),
            allowOverwriteExisting = true
        )
        assertTrue(result.isFailure)

        // Original encrypted file and DB rows remain completely intact.
        val viewed = sourceStack.docRepo.decryptForViewing(seeded.profileId, seeded.docId).getOrThrow()
        assertArrayEquals("KEEP_ME_SAFE".toByteArray(), viewed.file.readBytes())
    }

    @Test
    fun largeMultiChunkFile_over2MiB_streamsBackupAndRestoresByteForByte() = runBlocking {
        val largeBytes = ByteArray(2 * 1024 * 1024 + 137_421) { ((it * 13) xor (it ushr 7)).toByte() }
        val seeded = seedSecuredProfile(sourceStack, docPayload = largeBytes, docName = "Large Scan PDF")

        val backupRes = sourceStack.backupRepo.performBackup(seeded.profileId).getOrThrow()
        assertTrue(backupRes.totalSizeBytes > largeBytes.size.toLong())

        val deviceB = createVaultStack("device_large_restore")
        val backup = deviceB.backupRepo.listBackups(null).getOrThrow().single()
        deviceB.backupRepo.restoreBackup(
            summary = backup,
            recoveryKeyInput = seeded.recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "445566".toCharArray(),
            allowOverwriteExisting = false
        ).getOrThrow()

        val viewed = deviceB.docRepo.decryptForViewing(seeded.profileId, seeded.docId).getOrThrow()
        assertArrayEquals(largeBytes, viewed.file.readBytes())
    }

    @Test
    fun http401ExpiredAuth_setsNeedsReauthAndClearsInMemoryToken() = runBlocking {
        val vm = BackupViewModel(
            backupRepository = sourceStack.backupRepo,
            authProvider = fakeAuth,
            preferencesStore = prefsStore,
            stateRepository = BackupStateRepository(sourceStack.db.backupStateDao()),
            scheduler = null
        )
        fakeDrive.throwUnauthorizedOnce = true
        vm.refreshBackups(null)
        repeat(20) {
            delay(25)
            shadowOf(Looper.getMainLooper()).idle()
            if (vm.uiState.value.connectionState is DriveConnectionState.NeedsReauth) return@repeat
        }

        assertTrue(vm.uiState.value.connectionState is DriveConnectionState.NeedsReauth)
        assertNull(fakeAuth.getValidAccessTokenOrNull())
    }

    @Test
    fun workManagerScheduler_configuresConstraintsAndIntervalsCorrectly() {
        assertNull(BackupScheduler.scheduleSpec(BackupSchedule.MANUAL_ONLY))
        assertNull(BackupScheduler.buildPeriodicRequest("profile_test", BackupSchedule.MANUAL_ONLY))

        val dailySpec = BackupScheduler.scheduleSpec(BackupSchedule.DAILY)!!
        assertEquals(1L, dailySpec.intervalDays)
        assertTrue(dailySpec.requiresNetwork)
        assertTrue(dailySpec.requiresBatteryNotLow)
        assertNotNull(BackupScheduler.buildPeriodicRequest("profile_test", BackupSchedule.DAILY))

        val weeklySpec = BackupScheduler.scheduleSpec(BackupSchedule.WEEKLY)!!
        assertEquals(7L, weeklySpec.intervalDays)
        assertTrue(weeklySpec.requiresNetwork)
        assertTrue(weeklySpec.requiresBatteryNotLow)
        assertNotNull(BackupScheduler.buildPeriodicRequest("profile_test", BackupSchedule.WEEKLY))
    }

    // ---- Test Doubles ----

    private data class SeededVault(
        val profileId: String,
        val recoveryKey: String,
        val pin: String,
        val originalDek: ByteArray,
        val docId: String,
        val credId: String,
        val docPayload: ByteArray
    )

    private data class LocalVaultStack(
        val db: KeyStackDatabase,
        val hwCipher: JcePinHardwareKeyCipher,
        val keyManager: ProfileKeyManager,
        val authRepo: ProfileAuthRepository,
        val docRepo: EncryptedDocumentRepository,
        val credRepo: EncryptedCredentialRepository,
        val backupRepo: EncryptedBackupRepository,
        val vaultDir: File
    )

    private class InMemoryBackupPrefsStore : BackupPreferencesStore {
        private val state = MutableStateFlow(BackupPreferences())
        override val preferencesFlow: Flow<BackupPreferences> = state.asStateFlow()
        override suspend fun getPreferences(): BackupPreferences = state.value
        override suspend fun setSchedule(schedule: BackupSchedule) {
            state.value = state.value.copy(schedule = schedule)
        }
        override suspend fun setRetentionCount(count: Int) {
            state.value = state.value.copy(retentionCount = count.coerceAtLeast(1))
        }
        override suspend fun recordCompletedBackup(
            createdAtMillis: Long,
            totalSizeBytes: Long,
            documentCount: Int,
            credentialCount: Int
        ) {
            state.value = state.value.copy(
                lastBackupAtMillis = createdAtMillis,
                lastBackupSizeBytes = totalSizeBytes,
                lastBackupDocCount = documentCount,
                lastBackupCredCount = credentialCount
            )
        }
    }

    private class FakeDriveAuthProvider(private var token: String?) : DriveAuthTokenProvider {
        override suspend fun authorize(): DriveAuthOutcome =
            token?.let { DriveAuthOutcome.Authorized(it) } ?: DriveAuthOutcome.Failed("No token")
        override fun handleResolutionResult(data: Intent?): DriveAuthOutcome =
            DriveAuthOutcome.Failed("Unused")
        override fun getValidAccessTokenOrNull(): String? = token
        override fun clearToken() { token = null }
        override suspend fun disconnect() { token = null }
    }

    private class StoredDriveObject(
        val id: String,
        val name: String,
        val content: ByteArray,
        val modifiedTimeMillis: Long,
        val appProperties: Map<String, String>
    )

    private class FakeDriveAppDataClient : DriveAppDataClient {
        val files = ConcurrentHashMap<String, StoredDriveObject>()
        val blobDownloadCount = AtomicInteger(0)
        var failOnUploadManifestOnce = false
        var throwUnauthorizedOnce = false
        var uploadGate: (suspend () -> Unit)? = null
        private var idSeq = AtomicInteger(1)

        fun manifestJsonFor(fileId: String): JSONObject =
            JSONObject(String(files[fileId]!!.content, StandardCharsets.UTF_8))

        private fun checkAuth(accessToken: String) {
            if (throwUnauthorizedOnce) {
                throwUnauthorizedOnce = false
                throw DriveUnauthorizedException()
            }
            if (accessToken.isBlank()) throw DriveUnauthorizedException()
        }

        override suspend fun fetchAccountInfo(accessToken: String): DriveAccountInfo {
            checkAuth(accessToken)
            return DriveAccountInfo("tester@example.com", "KeyStack Tester")
        }

        override suspend fun listFiles(accessToken: String, namePrefix: String?): List<BackupDriveFile> {
            checkAuth(accessToken)
            return files.values
                .filter { namePrefix.isNullOrBlank() || it.name.startsWith(namePrefix) }
                .map {
                    BackupDriveFile(
                        id = it.id,
                        name = it.name,
                        sizeBytes = it.content.size.toLong(),
                        modifiedTimeMillis = it.modifiedTimeMillis,
                        appProperties = it.appProperties
                    )
                }
        }

        override suspend fun uploadFile(
            accessToken: String,
            fileName: String,
            mimeType: String,
            appProperties: Map<String, String>,
            sourceFile: File,
            expectedSizeBytes: Long,
            onBytesWritten: (Long) -> Unit
        ): BackupDriveFile {
            checkAuth(accessToken)
            uploadGate?.invoke()
            val bytes = sourceFile.readBytes()
            onBytesWritten(bytes.size.toLong())
            val id = "drive_file_${idSeq.getAndIncrement()}"
            val obj = StoredDriveObject(id, fileName, bytes, System.currentTimeMillis(), appProperties)
            files[id] = obj
            return BackupDriveFile(id, fileName, bytes.size.toLong(), obj.modifiedTimeMillis, appProperties)
        }

        override suspend fun uploadBytes(
            accessToken: String,
            fileName: String,
            mimeType: String,
            appProperties: Map<String, String>,
            content: ByteArray
        ): BackupDriveFile {
            checkAuth(accessToken)
            if (failOnUploadManifestOnce && fileName.startsWith(MANIFEST_FILE_PREFIX)) {
                failOnUploadManifestOnce = false
                throw DriveNetworkException("Simulated interrupted manifest upload")
            }
            val id = "drive_file_${idSeq.getAndIncrement()}"
            val obj = StoredDriveObject(id, fileName, content.copyOf(), System.currentTimeMillis(), appProperties)
            files[id] = obj
            return BackupDriveFile(id, fileName, content.size.toLong(), obj.modifiedTimeMillis, appProperties)
        }

        override suspend fun updateFileMetadataAndContent(
            accessToken: String,
            fileId: String,
            mimeType: String,
            appProperties: Map<String, String>,
            content: ByteArray
        ): BackupDriveFile {
            checkAuth(accessToken)
            val existing = files[fileId] ?: throw DriveNotFoundException()
            val updated = StoredDriveObject(
                id = existing.id,
                name = existing.name,
                content = content.copyOf(),
                modifiedTimeMillis = System.currentTimeMillis(),
                appProperties = existing.appProperties + appProperties
            )
            files[fileId] = updated
            return BackupDriveFile(
                id = updated.id,
                name = updated.name,
                sizeBytes = updated.content.size.toLong(),
                modifiedTimeMillis = updated.modifiedTimeMillis,
                appProperties = updated.appProperties
            )
        }

        override suspend fun downloadFile(
            accessToken: String,
            fileId: String,
            destinationFile: File,
            onBytesRead: (Long) -> Unit
        ): Long {
            checkAuth(accessToken)
            val obj = files[fileId] ?: throw DriveNotFoundException()
            blobDownloadCount.incrementAndGet()
            destinationFile.parentFile?.mkdirs()
            destinationFile.writeBytes(obj.content)
            onBytesRead(obj.content.size.toLong())
            return obj.content.size.toLong()
        }

        override suspend fun downloadBytes(accessToken: String, fileId: String, maxBytes: Long): ByteArray {
            checkAuth(accessToken)
            val obj = files[fileId] ?: throw DriveNotFoundException()
            return obj.content.copyOf()
        }

        override suspend fun getFileMetadata(accessToken: String, fileId: String): BackupDriveFile {
            checkAuth(accessToken)
            val obj = files[fileId] ?: throw DriveNotFoundException()
            return BackupDriveFile(obj.id, obj.name, obj.content.size.toLong(), obj.modifiedTimeMillis, obj.appProperties)
        }

        override suspend fun deleteFile(accessToken: String, fileId: String) {
            checkAuth(accessToken)
            files.remove(fileId)
        }
    }
}
