package com.example

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.backup.BACKUP_FORMAT_VERSION
import com.example.backup.BACKUP_SCHEMA_VERSION
import com.example.backup.BLOB_FILE_PREFIX
import com.example.backup.BackupDriveFile
import com.example.backup.BackupJobStatus
import com.example.backup.BackupNotificationSink
import com.example.backup.BackupPreferences
import com.example.backup.BackupPreferencesStore
import com.example.backup.BackupSchedule
import com.example.backup.BackupScheduler
import com.example.backup.BackupStateRepository
import com.example.backup.BackupStatus
import com.example.backup.BackupWorker
import com.example.backup.BackupWorkerDependencies
import com.example.backup.BackupWorkerFactory
import com.example.backup.DriveAccountInfo
import com.example.backup.DriveAppDataClient
import com.example.backup.DriveAuthOutcome
import com.example.backup.DriveAuthTokenProvider
import com.example.backup.DriveNetworkException
import com.example.backup.DriveNotFoundException
import com.example.backup.EncryptedBackupRepository
import com.example.backup.MANIFEST_FILE_PREFIX
import com.example.backup.NetworkConnectivityChecker
import com.example.data.local.KeyStackDatabase
import com.example.data.local.PendingRemoteUploadEntity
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
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.workDataOf
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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

/**
 * Milestone 7.1.1 regression suite verifying the two-phase IN_PROGRESS -> VERIFIED backup
 * completion protocol, independent remote blob listing checks, safe orphan discovery, and
 * protection of verified backups.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Milestone711VerificationTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var fakeDrive: RecordingFakeDriveClient
    private lateinit var fakeAuth: FakeAuthProvider
    private lateinit var prefsStore: InMemoryPrefsStore
    private lateinit var clockMillis: AtomicLong
    private lateinit var masterKey: ByteArray
    private lateinit var stack: VaultStack
    private val extraStacks = mutableListOf<VaultStack>()

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m711_test_${System.nanoTime()}").apply { mkdirs() }
        fakeDrive = RecordingFakeDriveClient()
        fakeAuth = FakeAuthProvider("token_m711")
        prefsStore = InMemoryPrefsStore()
        clockMillis = AtomicLong(1_760_000_000_000L)
        masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        stack = createStack("primary")
    }

    @After
    fun tearDown() {
        runCatching { stack.db.close() }
        extraStacks.forEach { runCatching { it.db.close() } }
        extraStacks.clear()
        runCatching { tempRoot.deleteRecursively() }
    }

    // 1. Manifest initially uploads as IN_PROGRESS (both JSON body and Drive appProperties).
    @Test
    fun case01_manifestInitiallyUploadsAsInProgress() = runBlocking {
        val seeded = seedVault(stack)

        val result = stack.backupRepo.performBackup(seeded.profileId)
        assertTrue(result.isSuccess)

        val initialUpload = fakeDrive.initialManifestUploads.single()
        assertEquals(BackupStatus.IN_PROGRESS.storageKey, initialUpload.appProperties[EncryptedBackupRepository.PROP_STATUS])
        assertNull(initialUpload.appProperties[EncryptedBackupRepository.PROP_VERIFIED_AT])
        assertEquals(BackupStatus.IN_PROGRESS.storageKey, initialUpload.json.getString("status"))
        assertEquals(0L, initialUpload.json.optLong("verifiedAtMillis", -1L))
        assertEquals(0, initialUpload.json.optInt("verifiedBlobCount", -1))

        // Only AFTER verification does the remote manifest transition to VERIFIED via PATCH update.
        val update = fakeDrive.manifestUpdates.single()
        assertEquals(BackupStatus.VERIFIED.storageKey, update.appProperties[EncryptedBackupRepository.PROP_STATUS])
        assertTrue((update.appProperties[EncryptedBackupRepository.PROP_VERIFIED_AT]?.toLongOrNull() ?: 0L) > 0L)
        assertEquals(1, update.appProperties[EncryptedBackupRepository.PROP_VERIFIED_BLOB_COUNT]?.toIntOrNull())
        assertEquals(BackupStatus.VERIFIED.storageKey, update.json.getString("status"))
        assertTrue(update.json.getLong("verifiedAtMillis") > 0L)
        assertEquals(1, update.json.getInt("verifiedBlobCount"))
    }

    // 2. Blob verification failure never produces VERIFIED.
    @Test
    fun case02_blobVerificationFailureNeverProducesVerified() = runBlocking {
        val seeded = seedVault(stack)
        fakeDrive.corruptBlobMetadataSizeOnce = true

        val result = stack.backupRepo.performBackup(seeded.profileId)

        assertTrue(result.isFailure)
        assertTrue(fakeDrive.manifestUpdates.isEmpty())
        assertNull(prefsStore.getPreferences().lastBackupAtMillis)
        assertTrue(
            fakeDrive.files.values.none {
                it.appProperties[EncryptedBackupRepository.PROP_STATUS] == BackupStatus.VERIFIED.storageKey
            }
        )
    }

    // 3. Manifest verification failure never produces VERIFIED.
    @Test
    fun case03_manifestVerificationFailureNeverProducesVerified() = runBlocking {
        val seeded = seedVault(stack)
        fakeDrive.corruptManifestMetadataSizeOnce = true

        val result = stack.backupRepo.performBackup(seeded.profileId)

        assertTrue(result.isFailure)
        assertTrue(fakeDrive.manifestUpdates.isEmpty())
        assertNull(prefsStore.getPreferences().lastBackupAtMillis)
        assertTrue(
            fakeDrive.files.values.none {
                it.appProperties[EncryptedBackupRepository.PROP_STATUS] == BackupStatus.VERIFIED.storageKey
            }
        )
    }

    // 4. Process interruption before final verification never produces VERIFIED.
    @Test
    fun case04_processInterruptionBeforeFinalVerificationNeverProducesVerified() = runBlocking {
        val seeded = seedVault(stack)
        // First capture a realistic IN_PROGRESS manifest + blob left behind by an abrupt process kill.
        fakeDrive.snapshotAfterManifestUpload = true
        val ok = stack.backupRepo.performBackup(seeded.profileId).getOrThrow()
        val interruptedObjects = fakeDrive.capturedInterruptedSnapshot

        // Replace Drive contents with strictly the mid-flight snapshot (simulating hard kill before Phase 2).
        fakeDrive.files.clear()
        interruptedObjects.forEach { fakeDrive.files[it.id] = it }

        val listed = stack.backupRepo.listBackups(seeded.profileId).getOrThrow()
        assertEquals(1, listed.size)
        assertEquals(BackupStatus.INCOMPLETE, listed.single().status)
        assertTrue(listed.single().backupId == ok.backupId)
        assertTrue(listed.single().statusNote?.contains("interrupted", ignoreCase = true) == true)
    }

    // 5. Final status update failure never records local backup success.
    @Test
    fun case05_finalStatusUpdateFailureNeverRecordsLocalBackupSuccess() = runBlocking {
        val seeded = seedVault(stack)
        stack.stateRepo.setSchedule(seeded.profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(seeded.profileId, true)

        // First backup succeeds to confirm prior success is preserved untouched.
        val firstOk = stack.backupRepo.performBackup(seeded.profileId).getOrThrow()
        stack.stateRepo.markSuccess(seeded.profileId, firstOk.backupId, firstOk.createdAtMillis)
        val priorPrefsTime = prefsStore.getPreferences().lastBackupAtMillis

        // Second backup fails on Phase 2 PATCH status update.
        fakeDrive.failOnUpdateManifestOnce = true
        val worker = TestListenableWorkerBuilder<BackupWorker>(context)
            .setWorkerFactory(BackupWorkerFactory {
                BackupWorkerDependencies(
                    keyManager = stack.keyManager,
                    authProvider = fakeAuth,
                    backupRepository = stack.backupRepo,
                    stateRepository = stack.stateRepo,
                    networkChecker = object : NetworkConnectivityChecker {
                        override fun isNetworkAvailable(): Boolean = true
                    },
                    notifier = NoOpNotificationSink()
                )
            })
            .setInputData(workDataOf(BackupScheduler.KEY_PROFILE_ID to seeded.profileId))
            .build()
        worker.doWork()

        assertEquals(priorPrefsTime, prefsStore.getPreferences().lastBackupAtMillis)
        val durable = stack.stateRepo.getProfileState(seeded.profileId)
        assertEquals(firstOk.backupId, durable.lastSuccessfulBackupId)
        assertEquals(firstOk.createdAtMillis, durable.lastSuccessfulBackupAtMillis)
        assertTrue(durable.status != BackupJobStatus.SUCCESS)
    }

    // 6. Backup list never reports an interrupted backup as VERIFIED (even with valid manifest SHA-256).
    @Test
    fun case06_backupListNeverReportsInterruptedBackupAsVerified() = runBlocking {
        val seeded = seedVault(stack)
        fakeDrive.snapshotAfterManifestUpload = true
        stack.backupRepo.performBackup(seeded.profileId).getOrThrow()

        // Keep ONLY the Phase 1 IN_PROGRESS manifest (valid SHA-256 checksum!) and its blob.
        val interruptedManifest = fakeDrive.capturedInterruptedSnapshot.single {
            it.name.startsWith(MANIFEST_FILE_PREFIX)
        }
        val interruptedBlob = fakeDrive.capturedInterruptedSnapshot.single {
            it.name.startsWith(BLOB_FILE_PREFIX)
        }
        fakeDrive.files.clear()
        fakeDrive.files[interruptedManifest.id] = interruptedManifest
        fakeDrive.files[interruptedBlob.id] = interruptedBlob

        val listed = stack.backupRepo.listBackups(seeded.profileId).getOrThrow()
        assertEquals(1, listed.size)
        assertEquals(BackupStatus.INCOMPLETE, listed.single().status)

        // Also verify a backup whose manifest JSON claims VERIFIED but lacks completion markers is NOT VERIFIED.
        val forgedManifest = interruptedManifest.copy(
            content = JSONObject(String(interruptedManifest.content, StandardCharsets.UTF_8)).apply {
                put("status", BackupStatus.VERIFIED.storageKey)
                put("verifiedAtMillis", 0L)
                put("verifiedBlobCount", 0)
            }.toString().toByteArray(StandardCharsets.UTF_8),
            appProperties = interruptedManifest.appProperties + mapOf(
                EncryptedBackupRepository.PROP_STATUS to BackupStatus.VERIFIED.storageKey
            )
        )
        fakeDrive.files[forgedManifest.id] = forgedManifest
        val forgedListed = stack.backupRepo.listBackups(seeded.profileId).getOrThrow()
        assertEquals(BackupStatus.INCOMPLETE, forgedListed.single().status)
    }

    // 7. Missing remote blob is detected during backup listing.
    @Test
    fun case07_missingRemoteBlobIsDetected() = runBlocking {
        val seeded = seedVault(stack)
        stack.backupRepo.performBackup(seeded.profileId).getOrThrow()

        // Initially VERIFIED.
        assertEquals(BackupStatus.VERIFIED, stack.backupRepo.listBackups(seeded.profileId).getOrThrow().single().status)

        // Delete one referenced remote blob behind the scenes.
        val blobId = fakeDrive.files.values.first { it.name.startsWith(BLOB_FILE_PREFIX) }.id
        fakeDrive.files.remove(blobId)

        // Listing must independently detect the missing blob and downgrade to INCOMPLETE.
        val listed = stack.backupRepo.listBackups(seeded.profileId).getOrThrow()
        assertEquals(1, listed.size)
        assertEquals(BackupStatus.INCOMPLETE, listed.single().status)
        assertTrue(listed.single().statusNote?.contains("missing", ignoreCase = true) == true)
    }

    // 8. Pending uploads (both tracked in Room AND untracked remote orphans) are cleaned safely.
    @Test
    fun case08_pendingUploadsAreCleanedSafely() = runBlocking {
        val seeded = seedVault(stack)

        // Seed a locally tracked pending upload.
        fakeDrive.seedOrphan("tracked_orphan", "${BLOB_FILE_PREFIX}${seeded.profileId}_bkp_100_aaa_doc1.enc", seeded.profileId, "bkp_100_aaa")
        stack.db.backupStateDao().recordPendingRemoteUpload(
            PendingRemoteUploadEntity("bkp_100_aaa", "tracked_orphan", seeded.profileId, 1_700_000_000_000L)
        )
        // Seed an untracked remote orphan (simulates process death between upload & Room insert).
        fakeDrive.seedOrphan("untracked_blob", "${BLOB_FILE_PREFIX}${seeded.profileId}_bkp_200_bbb_doc2.enc", seeded.profileId, "bkp_200_bbb")
        fakeDrive.seedInProgressManifest("untracked_manifest", "${MANIFEST_FILE_PREFIX}${seeded.profileId}_bkp_200_bbb.json", seeded.profileId, "bkp_200_bbb")

        val cleaned = stack.backupRepo.cleanupOrphanedRemoteUploads("token_m711", seeded.profileId)

        assertEquals(3, cleaned)
        assertFalse(fakeDrive.files.containsKey("tracked_orphan"))
        assertFalse(fakeDrive.files.containsKey("untracked_blob"))
        assertFalse(fakeDrive.files.containsKey("untracked_manifest"))
        assertTrue(stack.db.backupStateDao().getPendingRemoteUploadsForProfile(seeded.profileId).isEmpty())
    }

    // 9. Orphan cleanup NEVER deletes a verified backup (even if erroneously referenced in pending_remote_uploads).
    @Test
    fun case09_orphanCleanupNeverDeletesVerifiedBackup() = runBlocking {
        val seeded = seedVault(stack)
        val ok = stack.backupRepo.performBackup(seeded.profileId).getOrThrow()
        val verifiedManifestId = ok.remoteManifestFileId
        val verifiedBlobId = fakeDrive.files.values.first { it.name.startsWith(BLOB_FILE_PREFIX) }.id

        // Erroneously add verified backup files to pending_remote_uploads + add a real orphan.
        stack.db.backupStateDao().recordPendingRemoteUpload(
            PendingRemoteUploadEntity(ok.backupId, verifiedManifestId, seeded.profileId, 1_700_000_000_000L)
        )
        stack.db.backupStateDao().recordPendingRemoteUpload(
            PendingRemoteUploadEntity(ok.backupId, verifiedBlobId, seeded.profileId, 1_700_000_000_000L)
        )
        fakeDrive.seedOrphan("real_orphan", "${BLOB_FILE_PREFIX}${seeded.profileId}_bkp_999_zzz_doc.enc", seeded.profileId, "bkp_999_zzz")

        val cleaned = stack.backupRepo.cleanupOrphanedRemoteUploads("token_m711", seeded.profileId)

        assertEquals(1, cleaned)
        assertTrue(fakeDrive.files.containsKey(verifiedManifestId))
        assertTrue(fakeDrive.files.containsKey(verifiedBlobId))
        assertFalse(fakeDrive.files.containsKey("real_orphan"))
        // Stale tracking rows were safely removed without deleting verified remote files.
        assertTrue(stack.db.backupStateDao().getPendingRemoteUploadsForProfile(seeded.profileId).isEmpty())
    }

    // 10. Last verified backup remains protected from deletion AND failed subsequent runs.
    @Test
    fun case10_lastVerifiedBackupRemainsProtected() = runBlocking {
        val seeded = seedVault(stack)
        stack.backupRepo.performBackup(seeded.profileId).getOrThrow()
        val onlyBackup = stack.backupRepo.listBackups(seeded.profileId).getOrThrow().single()
        assertEquals(BackupStatus.VERIFIED, onlyBackup.status)

        // Direct delete must refuse.
        val delResult = stack.backupRepo.deleteBackup(onlyBackup)
        assertTrue(delResult.isFailure)
        assertTrue(fakeDrive.files.containsKey(onlyBackup.remoteManifestFileId))

        // Failed subsequent Phase 2 update must leave the original verified backup intact and VERIFIED.
        fakeDrive.failOnUpdateManifestOnce = true
        assertTrue(stack.backupRepo.performBackup(seeded.profileId).isFailure)
        val afterFail = stack.backupRepo.listBackups(seeded.profileId).getOrThrow()
        assertEquals(1, afterFail.size)
        assertEquals(onlyBackup.backupId, afterFail.single().backupId)
        assertEquals(BackupStatus.VERIFIED, afterFail.single().status)
    }

    // 11. Existing successful backup and full new-device restore continue to work seamlessly.
    @Test
    fun case11_existingSuccessfulBackupAndRestoreContinueToWork() = runBlocking {
        val seeded = seedVault(stack)
        val backupResult = stack.backupRepo.performBackup(seeded.profileId).getOrThrow()

        val deviceB = createStack("device_b")
        val listed = deviceB.backupRepo.listBackups(null).getOrThrow()
        assertEquals(1, listed.size)
        val summary = listed.single()
        assertEquals(backupResult.backupId, summary.backupId)
        assertEquals(BackupStatus.VERIFIED, summary.status)
        assertEquals(BACKUP_FORMAT_VERSION, summary.formatVersion)
        assertEquals(BACKUP_SCHEMA_VERSION, summary.schemaVersion)

        val restored = deviceB.backupRepo.restoreBackup(
            summary = summary,
            recoveryKeyInput = seeded.recoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = false
        ).getOrThrow()

        assertEquals(seeded.profileId, restored.profileId)
        assertEquals(1, restored.documentCount)
        assertEquals(1, restored.credentialCount)
        val viewed = deviceB.docRepo.decryptForViewing(seeded.profileId, seeded.docId).getOrThrow()
        assertArrayEquals(seeded.docPayload, viewed.file.readBytes())
        val cred = deviceB.credRepo.getDecryptedCredential(seeded.profileId, seeded.credId).getOrThrow()
        assertEquals("VaultSecret#711", cred.secretValue)
    }

    // ---- Helpers & Test Doubles ----

    private data class SeededVault(
        val profileId: String,
        val recoveryKey: String,
        val docId: String,
        val credId: String,
        val docPayload: ByteArray
    )

    private data class VaultStack(
        val db: KeyStackDatabase,
        val keyManager: ProfileKeyManager,
        val authRepo: ProfileAuthRepository,
        val docRepo: EncryptedDocumentRepository,
        val credRepo: EncryptedCredentialRepository,
        val stateRepo: BackupStateRepository,
        val backupRepo: EncryptedBackupRepository
    )

    private fun createStack(label: String): VaultStack {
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
        val hwCipher = JcePinHardwareKeyCipher(reportedLevel = HardwareSecurityLevel.TEE)
        val keyManager = ProfileKeyManager(db.profileDao(), JceMasterKeyCipher(masterKey))
        val authRepo = ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            pinHardwareKeyCipher = hwCipher
        )
        val vaultDir = File(dir, "encrypted_vault")
        val docRepo = EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            keyManager = keyManager,
            vaultRootDir = vaultDir,
            viewerCacheDir = File(dir, "viewer_cache"),
            onDeleteHardwarePinKey = { hwCipher.deleteKey(it) },
            onDeleteBiometricKey = { com.example.security.BiometricKeyDeletionResult.AlreadyAbsent },
            journalDirectorySyncer = {}
        )
        val credRepo = EncryptedCredentialRepository(
            credentialDao = db.credentialDao(),
            keyManager = keyManager
        )
        val stateRepo = BackupStateRepository(db.backupStateDao(), nowMillis = { clockMillis.getAndAdd(1_000L) })
        val backupRepo = EncryptedBackupRepository(
            database = db,
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            credentialDao = db.credentialDao(),
            keyManager = keyManager,
            pinHardwareKeyCipher = hwCipher,
            vaultRootDir = vaultDir,
            restoreStageRootDir = File(dir, "restore_stage"),
            driveClient = fakeDrive,
            authProvider = fakeAuth,
            preferencesStore = prefsStore,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            nowMillis = { clockMillis.getAndAdd(1_000L) },
            transactionRunner = { block -> db.runInTransaction { runBlocking { block() } } },
            backupStateDao = db.backupStateDao(),
            restoreFileOps = object : com.example.backup.RestoreFileOps by com.example.backup.DefaultRestoreFileOps {
                override fun syncDirectory(directory: File) = Unit
            }
        )
        val s = VaultStack(db, keyManager, authRepo, docRepo, credRepo, stateRepo, backupRepo)
        if (::stack.isInitialized) extraStacks += s
        return s
    }

    private suspend fun seedVault(s: VaultStack): SeededVault {
        val reg = s.authRepo.registerProfile(
            details = RegisteredProfileDetails(
                firstName = "Kiran",
                lastName = "Dev",
                email = "kiran@example.com",
                countryCode = "+91",
                mobileNumber = "9876543210",
                dateOfBirthMillis = 900_000_000_000L,
                gender = "Other",
                photoUriString = null,
                securityMethod = ProfileSecurityMethod.PIN
            ),
            secretChars = "135790".toCharArray()
        ).getOrThrow()

        val payload = "TWO_PHASE_VERIFICATION_PDF_CONTENT".toByteArray(StandardCharsets.UTF_8)
        val srcFile = File(tempRoot, "doc_${UUID.randomUUID()}.pdf").apply { writeBytes(payload) }
        val doc = s.docRepo.importAndSaveDocument(
            profileId = reg.profileId,
            name = "Passport",
            category = DocumentCategory.IDENTITY,
            type = DocumentType.PASSPORT,
            documentNumber = "Z987654",
            issueDateMillis = null,
            expiryDateMillis = null,
            notes = "",
            contentResolver = context.contentResolver,
            attachment = PickedDocumentDraft(Uri.fromFile(srcFile), "passport.pdf", "application/pdf", payload.size.toLong())
        ).getOrThrow()
        val cred = s.credRepo.saveCredential(
            profileId = reg.profileId,
            draft = CredentialDraft(
                category = CredentialCategory.OTHER,
                title = "Main Vault Login",
                username = "kiran",
                secretValue = "VaultSecret#711"
            )
        ).getOrThrow()
        return SeededVault(reg.profileId, reg.formattedRecoveryKey, doc.id, cred.id, payload)
    }

    private class NoOpNotificationSink : BackupNotificationSink {
        override fun notifyCompleted(profileId: String) = Unit
        override fun notifyFailed(profileId: String) = Unit
        override fun notifyNeedsReauth(profileId: String) = Unit
        override fun notifyWaitingForUnlock(profileId: String) = Unit
        override fun notifyWaitingForNetwork(profileId: String) = Unit
    }

    private class FakeAuthProvider(private var token: String?) : DriveAuthTokenProvider {
        override suspend fun authorize(): DriveAuthOutcome =
            token?.let { DriveAuthOutcome.Authorized(it) } ?: DriveAuthOutcome.Failed("No token")
        override suspend fun authorizeSilent(): DriveAuthOutcome = authorize()
        override fun handleResolutionResult(data: Intent?): DriveAuthOutcome = DriveAuthOutcome.Failed("Unused")
        override fun getValidAccessTokenOrNull(): String? = token
        override fun clearToken() { token = null }
        override suspend fun disconnect() { token = null }
    }

    private class InMemoryPrefsStore : BackupPreferencesStore {
        private val flow = MutableStateFlow(BackupPreferences())
        override val preferencesFlow: Flow<BackupPreferences> = flow.asStateFlow()
        override suspend fun getPreferences(): BackupPreferences = flow.value
        override suspend fun setSchedule(schedule: BackupSchedule) { flow.value = flow.value.copy(schedule = schedule) }
        override suspend fun setRetentionCount(count: Int) { flow.value = flow.value.copy(retentionCount = count.coerceAtLeast(1)) }
        override suspend fun recordCompletedBackup(createdAtMillis: Long, totalSizeBytes: Long, documentCount: Int, credentialCount: Int) {
            flow.value = flow.value.copy(
                lastBackupAtMillis = createdAtMillis,
                lastBackupSizeBytes = totalSizeBytes,
                lastBackupDocCount = documentCount,
                lastBackupCredCount = credentialCount
            )
        }
    }

    private data class CapturedManifestWrite(
        val fileId: String,
        val appProperties: Map<String, String>,
        val json: JSONObject
    )

    private data class StoredDriveObj(
        val id: String,
        val name: String,
        val content: ByteArray,
        val modifiedTimeMillis: Long,
        val appProperties: Map<String, String>
    ) {
        override fun equals(other: Any?): Boolean = other is StoredDriveObj && id == other.id
        override fun hashCode(): Int = id.hashCode()
    }

    private class RecordingFakeDriveClient : DriveAppDataClient {
        val files = ConcurrentHashMap<String, StoredDriveObj>()
        val initialManifestUploads = mutableListOf<CapturedManifestWrite>()
        val manifestUpdates = mutableListOf<CapturedManifestWrite>()
        var capturedInterruptedSnapshot: List<StoredDriveObj> = emptyList()

        var corruptBlobMetadataSizeOnce = false
        var corruptManifestMetadataSizeOnce = false
        var failOnUpdateManifestOnce = false
        var snapshotAfterManifestUpload = false
        private val seq = AtomicInteger(1)

        fun seedOrphan(id: String, name: String, profileId: String, backupId: String) {
            files[id] = StoredDriveObj(
                id = id,
                name = name,
                content = byteArrayOf(1, 2, 3),
                modifiedTimeMillis = System.currentTimeMillis(),
                appProperties = mapOf(
                    EncryptedBackupRepository.PROP_TYPE to EncryptedBackupRepository.TYPE_BLOB,
                    EncryptedBackupRepository.PROP_PROFILE_ID to profileId,
                    EncryptedBackupRepository.PROP_BACKUP_ID to backupId
                )
            )
        }

        fun seedInProgressManifest(id: String, name: String, profileId: String, backupId: String) {
            files[id] = StoredDriveObj(
                id = id,
                name = name,
                content = """{"status":"IN_PROGRESS"}""".toByteArray(StandardCharsets.UTF_8),
                modifiedTimeMillis = System.currentTimeMillis(),
                appProperties = mapOf(
                    EncryptedBackupRepository.PROP_TYPE to EncryptedBackupRepository.TYPE_MANIFEST,
                    EncryptedBackupRepository.PROP_PROFILE_ID to profileId,
                    EncryptedBackupRepository.PROP_BACKUP_ID to backupId,
                    EncryptedBackupRepository.PROP_STATUS to BackupStatus.IN_PROGRESS.storageKey
                )
            )
        }

        override suspend fun fetchAccountInfo(accessToken: String): DriveAccountInfo =
            DriveAccountInfo("kiran@example.com", "Kiran")

        override suspend fun listFiles(accessToken: String, namePrefix: String?): List<BackupDriveFile> =
            files.values
                .filter { namePrefix.isNullOrBlank() || it.name.startsWith(namePrefix) }
                .map { BackupDriveFile(it.id, it.name, it.content.size.toLong(), it.modifiedTimeMillis, it.appProperties) }

        override suspend fun uploadFile(
            accessToken: String,
            fileName: String,
            mimeType: String,
            appProperties: Map<String, String>,
            sourceFile: File,
            expectedSizeBytes: Long,
            onBytesWritten: (Long) -> Unit
        ): BackupDriveFile {
            val bytes = sourceFile.readBytes()
            onBytesWritten(bytes.size.toLong())
            val id = "f_${seq.getAndIncrement()}"
            val obj = StoredDriveObj(id, fileName, bytes, System.currentTimeMillis(), appProperties)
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
            val id = "f_${seq.getAndIncrement()}"
            val obj = StoredDriveObj(id, fileName, content.copyOf(), System.currentTimeMillis(), appProperties)
            files[id] = obj
            if (fileName.startsWith(MANIFEST_FILE_PREFIX)) {
                initialManifestUploads += CapturedManifestWrite(
                    fileId = id,
                    appProperties = appProperties.toMap(),
                    json = JSONObject(String(content, StandardCharsets.UTF_8))
                )
                if (snapshotAfterManifestUpload) {
                    capturedInterruptedSnapshot = files.values.map { it.copy(content = it.content.copyOf()) }
                    snapshotAfterManifestUpload = false
                }
            }
            return BackupDriveFile(id, fileName, content.size.toLong(), obj.modifiedTimeMillis, appProperties)
        }

        override suspend fun updateFileMetadataAndContent(
            accessToken: String,
            fileId: String,
            mimeType: String,
            appProperties: Map<String, String>,
            content: ByteArray
        ): BackupDriveFile {
            if (failOnUpdateManifestOnce) {
                failOnUpdateManifestOnce = false
                throw DriveNetworkException("Simulated failure during final VERIFIED status update")
            }
            val existing = files[fileId] ?: throw DriveNotFoundException()
            val mergedProps = existing.appProperties + appProperties
            val updated = existing.copy(
                content = content.copyOf(),
                modifiedTimeMillis = System.currentTimeMillis(),
                appProperties = mergedProps
            )
            files[fileId] = updated
            manifestUpdates += CapturedManifestWrite(
                fileId = fileId,
                appProperties = mergedProps,
                json = JSONObject(String(content, StandardCharsets.UTF_8))
            )
            return BackupDriveFile(updated.id, updated.name, updated.content.size.toLong(), updated.modifiedTimeMillis, mergedProps)
        }

        override suspend fun downloadFile(
            accessToken: String,
            fileId: String,
            destinationFile: File,
            onBytesRead: (Long) -> Unit
        ): Long {
            val obj = files[fileId] ?: throw DriveNotFoundException()
            destinationFile.parentFile?.mkdirs()
            destinationFile.writeBytes(obj.content)
            onBytesRead(obj.content.size.toLong())
            return obj.content.size.toLong()
        }

        override suspend fun downloadBytes(accessToken: String, fileId: String, maxBytes: Long): ByteArray {
            val obj = files[fileId] ?: throw DriveNotFoundException()
            return obj.content.copyOf()
        }

        override suspend fun getFileMetadata(accessToken: String, fileId: String): BackupDriveFile {
            val obj = files[fileId] ?: throw DriveNotFoundException()
            var size = obj.content.size.toLong()
            if (corruptManifestMetadataSizeOnce && obj.name.startsWith(MANIFEST_FILE_PREFIX)) {
                corruptManifestMetadataSizeOnce = false
                size += 9L
            }
            if (corruptBlobMetadataSizeOnce && obj.name.startsWith(BLOB_FILE_PREFIX)) {
                corruptBlobMetadataSizeOnce = false
                size += 11L
            }
            return BackupDriveFile(obj.id, obj.name, size, obj.modifiedTimeMillis, obj.appProperties)
        }

        override suspend fun deleteFile(accessToken: String, fileId: String) {
            files.remove(fileId)
        }
    }
}
