package com.example

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.util.Log
import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.core.app.ApplicationProvider
import androidx.work.Configuration
import androidx.work.ListenableWorker
import androidx.work.NetworkType
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.testing.WorkManagerTestInitHelper
import androidx.work.workDataOf
import com.example.backup.BackupDriveFile
import com.example.backup.BackupErrorCategory
import com.example.backup.BackupJobStatus
import com.example.backup.BackupNotificationSink
import com.example.backup.BackupPreferences
import com.example.backup.BackupPreferencesStore
import com.example.backup.BackupSchedule
import com.example.backup.BackupScheduler
import com.example.backup.BackupStateRepository
import com.example.backup.BackupWorker
import com.example.backup.BackupWorkerDependencies
import com.example.backup.BackupWorkerFactory
import com.example.backup.DriveAccountInfo
import com.example.backup.DriveAppDataClient
import com.example.backup.DriveAuthOutcome
import com.example.backup.DriveAuthTokenProvider
import com.example.backup.DriveNetworkException
import com.example.backup.DriveNotFoundException
import com.example.backup.DriveUnauthorizedException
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
import org.junit.After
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
@Config(sdk = [34])
class Milestone71BackupReliabilityTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var fakeDrive: FakeDriveAppDataClient
    private lateinit var fakeAuth: FakeSilentAuthProvider
    private lateinit var fakeNetwork: FakeNetworkChecker
    private lateinit var fakeNotifier: FakeNotificationSink
    private lateinit var prefsStore: InMemoryPrefsStore
    private lateinit var clockMillis: AtomicLong
    private lateinit var masterKey: ByteArray
    private lateinit var stack: TestStack

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m71_test_${System.nanoTime()}").apply { mkdirs() }
        fakeDrive = FakeDriveAppDataClient()
        fakeAuth = FakeSilentAuthProvider()
        fakeNetwork = FakeNetworkChecker(available = true)
        fakeNotifier = FakeNotificationSink()
        prefsStore = InMemoryPrefsStore()
        clockMillis = AtomicLong(1_750_000_000_000L)
        masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        stack = buildStack(dbFileName = KeyStackDatabase.DATABASE_NAME)
        initWorkManager(stack)
    }

    @After
    fun tearDown() {
        runCatching { stack.db.close() }
        runCatching { tempRoot.deleteRecursively() }
    }

    // ---- Scenario 1: Worker starts after complete process recreation ----
    @Test
    fun scenario01_workerStartsAfterCompleteProcessRecreation() = runBlocking {
        val profileId = seedProfile(stack, firstName = "Reborn").profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        // Simulate process death: close DB, create completely fresh stack (locked KeyManager + empty token cache).
        stack.db.close()
        val freshStack = buildStack(dbFileName = KeyStackDatabase.DATABASE_NAME)
        stack = freshStack
        fakeAuth.inMemoryToken = null
        fakeAuth.silentOutcome = DriveAuthOutcome.Authorized("fresh_silent_token")

        val worker = buildWorker(freshStack, profileId)
        val result = worker.doWork()

        assertEquals(ListenableWorker.Result.success(), result)
        val persisted = freshStack.stateRepo.getProfileState(profileId)
        // Fresh process has no unlocked DEK in memory -> must wait for unlock safely.
        assertEquals(BackupJobStatus.WAITING_FOR_UNLOCK, persisted.status)
        assertTrue(persisted.requiresUnlock)
        assertTrue(persisted.pendingBackupRequested)
        assertEquals(0, fakeDrive.files.size)
    }

    // ---- Scenario 2: BackupWorkerFactory constructs worker with zero BackupRuntimeHolder ----
    @Test
    fun scenario02_workerFactoryConstructsWorkerWithoutRuntimeHolder() {
        var providerInvoked = false
        val factory = BackupWorkerFactory {
            providerInvoked = true
            stack.workerDeps()
        }
        val worker = TestListenableWorkerBuilder<BackupWorker>(context)
            .setWorkerFactory(factory)
            .setInputData(
                workDataOf(
                    BackupScheduler.KEY_PROFILE_ID to "prof_test",
                    BackupScheduler.KEY_TRIGGER to BackupScheduler.TRIGGER_PERIODIC
                )
            )
            .build()

        assertTrue(providerInvoked)
        assertNotNull(worker)
    }

    // ---- Scenario 3: No in-memory access token exists on worker startup ----
    @Test
    fun scenario03_noInMemoryAccessToken_usesSilentAuthRecovery() = runBlocking {
        val profileId = seedProfile(stack).profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        fakeAuth.inMemoryToken = null
        fakeAuth.silentOutcome = DriveAuthOutcome.Authorized("recovered_token_abc")

        val result = buildWorker(stack, profileId).doWork()

        assertEquals(ListenableWorker.Result.success(), result)
        assertEquals(1, fakeAuth.silentCallCount.get())
        assertEquals(BackupJobStatus.SUCCESS, stack.stateRepo.getProfileState(profileId).status)
    }

    // ---- Scenario 4: Silent authorization succeeds ----
    @Test
    fun scenario04_silentAuthorizationSucceeds() = runBlocking {
        val profileId = seedProfile(stack).profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        fakeAuth.silentOutcome = DriveAuthOutcome.Authorized("silent_ok_token")

        val result = buildWorker(stack, profileId).doWork()

        assertEquals(ListenableWorker.Result.success(), result)
        val state = stack.stateRepo.getProfileState(profileId)
        assertEquals(BackupJobStatus.SUCCESS, state.status)
        assertNotNull(state.lastSuccessfulBackupId)
        assertNotNull(state.lastSuccessfulBackupAtMillis)
        assertFalse(state.requiresReauth)
    }

    // ---- Scenario 5: Google requires interactive authorization ----
    @Test
    fun scenario05_googleRequiresInteractiveAuth_marksNeedsReauthAndNotifies() = runBlocking {
        val profileId = seedProfile(stack).profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        val consentIntent = PendingIntent.getActivity(
            context,
            0,
            Intent("android.intent.action.VIEW"),
            PendingIntent.FLAG_IMMUTABLE
        )
        fakeAuth.inMemoryToken = null
        fakeAuth.silentOutcome = DriveAuthOutcome.NeedsUserConsent(consentIntent)

        val result = buildWorker(stack, profileId).doWork()

        assertEquals(ListenableWorker.Result.success(), result)
        val state = stack.stateRepo.getProfileState(profileId)
        assertEquals(BackupJobStatus.NEEDS_REAUTHENTICATION, state.status)
        assertEquals(BackupErrorCategory.AUTH_REQUIRED, state.lastErrorCategory)
        assertTrue(state.requiresReauth)
        assertTrue(state.pendingBackupRequested)
        assertEquals(1, fakeNotifier.reauthCount.get())
    }

    // ---- Scenario 6: Google authorization revoked ----
    @Test
    fun scenario06_googleAuthRevoked_clearsGrantFlagAndMarksNeedsReauth() = runBlocking {
        val profileId = seedProfile(stack).profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        fakeAuth.inMemoryToken = "stale_token"
        fakeAuth.silentOutcome = DriveAuthOutcome.Revoked("Access revoked in Google Account settings.")

        val result = buildWorker(stack, profileId).doWork()

        assertEquals(ListenableWorker.Result.success(), result)
        assertNull(fakeAuth.inMemoryToken)
        val state = stack.stateRepo.getProfileState(profileId)
        assertEquals(BackupJobStatus.NEEDS_REAUTHENTICATION, state.status)
        assertEquals(BackupErrorCategory.AUTH_REVOKED, state.lastErrorCategory)
        assertFalse(state.driveAuthPreviouslyGranted)
        assertTrue(state.requiresReauth)
        assertEquals(1, fakeNotifier.reauthCount.get())
    }

    // ---- Scenario 7: Access token expired (HTTP 401 during upload) ----
    @Test
    fun scenario07_accessTokenExpiredHttp401_clearsTokenAndMarksNeedsReauth() = runBlocking {
        val profileId = seedProfile(stack).profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        fakeAuth.silentOutcome = DriveAuthOutcome.Authorized("expired_token")
        fakeDrive.throwUnauthorizedOnce = true

        val result = buildWorker(stack, profileId).doWork()

        assertEquals(ListenableWorker.Result.success(), result)
        assertNull(fakeAuth.getValidAccessTokenOrNull())
        val state = stack.stateRepo.getProfileState(profileId)
        assertEquals(BackupJobStatus.NEEDS_REAUTHENTICATION, state.status)
        assertEquals(BackupErrorCategory.AUTH_EXPIRED, state.lastErrorCategory)
        assertTrue(state.requiresReauth)
        assertEquals(1, fakeNotifier.reauthCount.get())
    }

    // ---- Scenario 8: Profile locked -> WAITING_FOR_UNLOCK without retry loop ----
    @Test
    fun scenario08_profileLocked_waitsForUnlockWithoutDekAccessOrRetryLoop() = runBlocking {
        val profileId = seedProfile(stack).profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        stack.keyManager.lockAll()

        val result = buildWorker(stack, profileId).doWork()

        // Must exit cleanly with success() so WorkManager doesn't drain battery retrying while locked.
        assertEquals(ListenableWorker.Result.success(), result)
        assertFalse(stack.keyManager.isProfileUnlocked(profileId))
        assertEquals(0, fakeAuth.silentCallCount.get())
        val state = stack.stateRepo.getProfileState(profileId)
        assertEquals(BackupJobStatus.WAITING_FOR_UNLOCK, state.status)
        assertEquals(BackupErrorCategory.LOCKED, state.lastErrorCategory)
        assertTrue(state.requiresUnlock)
        assertTrue(state.pendingBackupRequested)
        assertEquals(1, fakeNotifier.waitingUnlockCount.get())
    }

    // ---- Scenario 9: Profile becomes unlocked -> pending backup resumes and succeeds ----
    @Test
    fun scenario09_profileUnlocked_resumesPendingBackupAndSucceeds() = runBlocking {
        val seeded = seedProfile(stack)
        stack.stateRepo.setSchedule(seeded.profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(seeded.profileId, true)
        stack.keyManager.lockAll()

        // First run while locked records pending backup.
        buildWorker(stack, seeded.profileId).doWork()
        assertTrue(stack.stateRepo.getProfileState(seeded.profileId).requiresUnlock)

        // Unlock profile and trigger scheduler resume.
        stack.authRepo.unlockWithSecret(seeded.profileId, seeded.pin.toCharArray())
        val scheduler = BackupScheduler(context, stack.stateRepo)
        scheduler.resumePendingBackupIfNeeded(seeded.profileId)

        val enqueued = WorkManager.getInstance(context)
            .getWorkInfosForUniqueWork(BackupScheduler.resumeWorkName(seeded.profileId))
            .get()
        assertTrue(enqueued.isNotEmpty())
        assertEquals(BackupJobStatus.SCHEDULED, stack.stateRepo.getProfileState(seeded.profileId).status)

        // Execute resume worker directly and confirm full verified backup.
        fakeAuth.silentOutcome = DriveAuthOutcome.Authorized("resume_ok_token")
        val resumeResult = buildWorker(
            stack,
            seeded.profileId,
            trigger = BackupScheduler.TRIGGER_PENDING_RESUME
        ).doWork()
        assertEquals(ListenableWorker.Result.success(), resumeResult)
        val finalState = stack.stateRepo.getProfileState(seeded.profileId)
        assertEquals(BackupJobStatus.SUCCESS, finalState.status)
        assertFalse(finalState.pendingBackupRequested)
        assertFalse(finalState.requiresUnlock)
        assertNotNull(finalState.lastSuccessfulBackupId)
    }

    // ---- Scenario 10: Network unavailable -> WAITING_FOR_NETWORK + bounded retry ----
    @Test
    fun scenario10_networkUnavailable_marksWaitingAndRetriesBounded() = runBlocking {
        val profileId = seedProfile(stack).profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        fakeNetwork.available = false

        val firstAttempt = buildWorker(stack, profileId, runAttemptCount = 0).doWork()
        assertEquals(ListenableWorker.Result.retry(), firstAttempt)
        val waitingState = stack.stateRepo.getProfileState(profileId)
        assertEquals(BackupJobStatus.WAITING_FOR_NETWORK, waitingState.status)
        assertTrue(waitingState.pendingBackupRequested)
        assertEquals(1, fakeNotifier.waitingNetworkCount.get())

        val cappedAttempt = buildWorker(
            stack,
            profileId,
            runAttemptCount = BackupScheduler.MAX_RETRY_ATTEMPTS
        ).doWork()
        assertEquals(ListenableWorker.Result.success(), cappedAttempt)
    }

    // ---- Scenario 11: Network returns -> backup completes ----
    @Test
    fun scenario11_networkReturns_pendingBackupSucceeds() = runBlocking {
        val profileId = seedProfile(stack).profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        fakeNetwork.available = false
        assertEquals(ListenableWorker.Result.retry(), buildWorker(stack, profileId).doWork())
        assertEquals(BackupJobStatus.WAITING_FOR_NETWORK, stack.stateRepo.getProfileState(profileId).status)

        fakeNetwork.available = true
        fakeAuth.silentOutcome = DriveAuthOutcome.Authorized("net_back_token")
        assertEquals(ListenableWorker.Result.success(), buildWorker(stack, profileId).doWork())
        val doneState = stack.stateRepo.getProfileState(profileId)
        assertEquals(BackupJobStatus.SUCCESS, doneState.status)
        assertFalse(doneState.pendingBackupRequested)
    }

    // ---- Scenario 12: Periodic request persists with constraints and non-sensitive Data only ----
    @Test
    fun scenario12_periodicWorkPersistsWithConstraintsAndNoSensitiveInputData() {
        val req = BackupScheduler.buildPeriodicRequest("prof_reboot_1", BackupSchedule.DAILY)!!
        val spec = req.workSpec
        assertEquals(NetworkType.CONNECTED, spec.constraints.requiredNetworkType)
        assertTrue(spec.constraints.requiresBatteryNotLow())
        assertEquals(setOf(BackupScheduler.KEY_PROFILE_ID, BackupScheduler.KEY_TRIGGER), spec.input.keyValueMap.keys)
        assertEquals("prof_reboot_1", spec.input.getString(BackupScheduler.KEY_PROFILE_ID))
        assertEquals(BackupScheduler.TRIGGER_PERIODIC, spec.input.getString(BackupScheduler.KEY_TRIGGER))

        val scheduler = BackupScheduler(context, stack.stateRepo)
        scheduler.applyScheduleForProfile("prof_reboot_1", BackupSchedule.DAILY)
        val infos = WorkManager.getInstance(context)
            .getWorkInfosForUniqueWork(BackupScheduler.periodicWorkName("prof_reboot_1"))
            .get()
        assertEquals(1, infos.size)
        assertEquals(WorkInfo.State.ENQUEUED, infos.first().state)
    }

    // ---- Scenario 13: Interrupted upload leaves pending rows that are cleaned up next run ----
    @Test
    fun scenario13_interruptedUpload_orphanedRemoteFilesCleanedOnNextRun() = runBlocking {
        val profileId = seedProfile(stack).profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        fakeAuth.silentOutcome = DriveAuthOutcome.Authorized("cleanup_token")

        // Seed an orphaned incomplete remote upload as if process died mid-upload.
        fakeDrive.seedOrphan("orphan_blob_1", "keystack_blob_${profileId}_bkp_old_doc.enc")
        stack.db.backupStateDao().recordPendingRemoteUpload(
            PendingRemoteUploadEntity(
                backupId = "bkp_interrupted",
                remoteFileId = "orphan_blob_1",
                profileId = profileId,
                createdAtMillis = 1_700_000_000_000L
            )
        )
        assertTrue(fakeDrive.files.containsKey("orphan_blob_1"))

        val result = buildWorker(stack, profileId).doWork()

        assertEquals(ListenableWorker.Result.success(), result)
        assertFalse(fakeDrive.files.containsKey("orphan_blob_1"))
        assertTrue(stack.db.backupStateDao().getPendingRemoteUploadsForProfile(profileId).isEmpty())
    }

    // ---- Scenario 14: Duplicate periodic work is never created ----
    @Test
    fun scenario14_duplicatePeriodicWorkNotCreated() {
        val scheduler = BackupScheduler(context, stack.stateRepo)
        scheduler.applyScheduleForProfile("prof_dup", BackupSchedule.DAILY)
        scheduler.applyScheduleForProfile("prof_dup", BackupSchedule.DAILY)
        scheduler.applyScheduleForProfile("prof_dup", BackupSchedule.WEEKLY)

        val infos = WorkManager.getInstance(context)
            .getWorkInfosForUniqueWork(BackupScheduler.periodicWorkName("prof_dup"))
            .get()
        assertEquals(1, infos.size)
    }

    // ---- Scenario 15: Multiple profiles remain isolated ----
    @Test
    fun scenario15_multipleProfilesRemainIsolated() = runBlocking {
        val profileA = seedProfile(stack, firstName = "Alice", pin = "112233").profileId
        val profileB = seedProfile(stack, firstName = "Bob", pin = "445566").profileId

        stack.stateRepo.setSchedule(profileA, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileA, true)
        stack.stateRepo.setSchedule(profileB, BackupSchedule.WEEKLY)
        stack.stateRepo.setDriveAuthGranted(profileB, false)

        // Seed orphan strictly for profileB and confirm profileA backup does NOT touch it.
        fakeDrive.seedOrphan("orphan_for_b", "keystack_blob_${profileB}_interrupted.enc")
        stack.db.backupStateDao().recordPendingRemoteUpload(
            PendingRemoteUploadEntity("bkp_b_old", "orphan_for_b", profileB, 1_700_000_000_000L)
        )

        // Unlock A only.
        stack.keyManager.lockAll()
        stack.authRepo.unlockWithSecret(profileA, "112233".toCharArray())
        fakeAuth.silentOutcome = DriveAuthOutcome.Authorized("token_a")

        assertEquals(ListenableWorker.Result.success(), buildWorker(stack, profileA).doWork())
        assertEquals(BackupJobStatus.SUCCESS, stack.stateRepo.getProfileState(profileA).status)
        assertTrue(fakeDrive.files.containsKey("orphan_for_b"))

        // Profile B must still report WAITING_FOR_UNLOCK and its own schedule.
        assertEquals(ListenableWorker.Result.success(), buildWorker(stack, profileB).doWork())
        val stateB = stack.stateRepo.getProfileState(profileB)
        assertEquals(BackupSchedule.WEEKLY, stateB.schedule)
        assertEquals(BackupJobStatus.WAITING_FOR_UNLOCK, stateB.status)
    }

    // ---- Scenario 16: Last verified backup never deleted after failed operation ----
    @Test
    fun scenario16_lastVerifiedBackupNeverDeletedAfterFailedOperation() = runBlocking {
        val profileId = seedProfile(stack).profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        fakeAuth.silentOutcome = DriveAuthOutcome.Authorized("token_ok")

        assertEquals(ListenableWorker.Result.success(), buildWorker(stack, profileId).doWork())
        val firstManifest = fakeDrive.files.values.single { it.name.startsWith(MANIFEST_FILE_PREFIX) }
        val firstSuccessTime = stack.stateRepo.getProfileState(profileId).lastSuccessfulBackupAtMillis

        // Second backup fails during manifest upload.
        fakeDrive.failOnUploadManifestOnce = true
        buildWorker(stack, profileId).doWork()

        assertTrue(fakeDrive.files.containsKey(firstManifest.id))
        val afterFailure = stack.stateRepo.getProfileState(profileId)
        assertEquals(firstSuccessTime, afterFailure.lastSuccessfulBackupAtMillis)
        assertEquals(BackupJobStatus.RETRY_PENDING, afterFailure.status)
    }

    // ---- Scenario 17: Backup succeeds and integrity verification passes ----
    @Test
    fun scenario17_backupSucceedsAndIntegrityVerified_updatesStateAndNotifies() = runBlocking {
        val profileId = seedProfile(stack).profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        fakeAuth.silentOutcome = DriveAuthOutcome.Authorized("verify_ok_token")

        val result = buildWorker(stack, profileId).doWork()

        assertEquals(ListenableWorker.Result.success(), result)
        val state = stack.stateRepo.getProfileState(profileId)
        assertEquals(BackupJobStatus.SUCCESS, state.status)
        assertNotNull(state.lastAttemptedAtMillis)
        assertNotNull(state.lastSuccessfulBackupAtMillis)
        assertNotNull(state.lastSuccessfulBackupId)
        assertEquals(BackupErrorCategory.NONE, state.lastErrorCategory)
        assertNull(state.lastErrorMessage)
        assertTrue(stack.db.backupStateDao().getPendingRemoteUploadsForProfile(profileId).isEmpty())
        assertEquals(1, fakeNotifier.completedCount.get())
    }

    // ---- Scenario 18: Backup fails -> preserves last success, updates attempted, notifies ----
    @Test
    fun scenario18_backupFails_preservesLastSuccessAndRecordsFailure() = runBlocking {
        val profileId = seedProfile(stack).profileId
        stack.stateRepo.setSchedule(profileId, BackupSchedule.DAILY)
        stack.stateRepo.setDriveAuthGranted(profileId, true)
        fakeAuth.silentOutcome = DriveAuthOutcome.Authorized("fail_test_token")

        // First run succeeds.
        assertEquals(ListenableWorker.Result.success(), buildWorker(stack, profileId).doWork())
        val okState = stack.stateRepo.getProfileState(profileId)
        val okBackupId = okState.lastSuccessfulBackupId
        val okTime = okState.lastSuccessfulBackupAtMillis

        // Second run fails remote size verification (integrity mismatch -> terminal FAILED).
        fakeDrive.corruptMetadataSizeOnce = true
        val failResult = buildWorker(stack, profileId).doWork()

        assertEquals(ListenableWorker.Result.success(), failResult)
        val failedState = stack.stateRepo.getProfileState(profileId)
        assertEquals(BackupJobStatus.FAILED, failedState.status)
        assertEquals(BackupErrorCategory.INTEGRITY, failedState.lastErrorCategory)
        assertEquals(okBackupId, failedState.lastSuccessfulBackupId)
        assertEquals(okTime, failedState.lastSuccessfulBackupAtMillis)
        assertTrue((failedState.lastAttemptedAtMillis ?: 0L) > (okTime ?: 0L))
        assertEquals(1, fakeNotifier.failedCount.get())
    }

    // ---- Room MIGRATION_4_5 preserves existing data and adds durable backup tables ----
    @Test
    fun roomMigration4To5_preservesExistingDataAndCreatesBackupTables() = runBlocking {
        val migDbFile = File(tempRoot, "migration_v4_to_v5.db")
        val callback = object : SupportSQLiteOpenHelper.Callback(4) {
            override fun onCreate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `profiles` (
                        `profileId` TEXT NOT NULL,
                        `displayLabel` TEXT NOT NULL,
                        `wrappedDekBase64` TEXT NOT NULL,
                        `keyVersion` INTEGER NOT NULL,
                        `createdAtMillis` INTEGER NOT NULL,
                        `lastActiveAtMillis` INTEGER NOT NULL,
                        `encryptedProfileInfoBase64` TEXT,
                        `securityMethod` TEXT NOT NULL DEFAULT 'UNSET',
                        `pinKeyEnvelopeBase64` TEXT,
                        `recoveryKeyEnvelopeBase64` TEXT,
                        `biometricKeyEnvelopeBase64` TEXT,
                        `biometricEnabled` INTEGER NOT NULL DEFAULT 0,
                        `recoveryVerified` INTEGER NOT NULL DEFAULT 0,
                        `failedAttempts` INTEGER NOT NULL DEFAULT 0,
                        `lockoutUntilMillis` INTEGER NOT NULL DEFAULT 0,
                        `autoLockTimeoutSeconds` INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY(`profileId`)
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `documents` (
                        `documentId` TEXT NOT NULL,
                        `profileId` TEXT NOT NULL,
                        `encryptedMetadataBase64` TEXT NOT NULL,
                        `encryptedFileName` TEXT NOT NULL,
                        `createdAtMillis` INTEGER NOT NULL,
                        `updatedAtMillis` INTEGER NOT NULL,
                        `encryptionVersion` INTEGER NOT NULL,
                        PRIMARY KEY(`documentId`),
                        FOREIGN KEY(`profileId`) REFERENCES `profiles`(`profileId`) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_documents_profileId` ON `documents` (`profileId`)")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `credentials` (
                        `credentialId` TEXT NOT NULL,
                        `profileId` TEXT NOT NULL,
                        `encryptedPayloadBase64` TEXT NOT NULL,
                        `createdAtMillis` INTEGER NOT NULL,
                        `updatedAtMillis` INTEGER NOT NULL,
                        `encryptionVersion` INTEGER NOT NULL,
                        PRIMARY KEY(`credentialId`),
                        FOREIGN KEY(`profileId`) REFERENCES `profiles`(`profileId`) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_credentials_profileId` ON `credentials` (`profileId`)")
            }

            override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
        }
        val helper = FrameworkSQLiteOpenHelperFactory().create(
            SupportSQLiteOpenHelper.Configuration.builder(context)
                .name(migDbFile.absolutePath)
                .callback(callback)
                .build()
        )
        helper.writableDatabase.apply {
            execSQL(
                "INSERT INTO profiles VALUES ('p_mig', 'Vault #ABCD', '', 1, 1000, 2000, 'enc_info', 'PIN', 'pin_env', 'rec_env', NULL, 0, 1, 0, 0, 0)"
            )
            execSQL("INSERT INTO documents VALUES ('d_mig', 'p_mig', 'meta', 'doc.enc', 1000, 2000, 1)")
            execSQL("INSERT INTO credentials VALUES ('c_mig', 'p_mig', 'cred', 1000, 2000, 1)")
            close()
        }
        helper.close()

        val upgraded = Room.databaseBuilder(context, KeyStackDatabase::class.java, migDbFile.absolutePath)
            .addMigrations(
                KeyStackDatabase.MIGRATION_1_2,
                KeyStackDatabase.MIGRATION_2_3,
                KeyStackDatabase.MIGRATION_3_4,
                KeyStackDatabase.MIGRATION_4_5
            )
            .allowMainThreadQueries()
            .build()
        try {
            assertNotNull(upgraded.profileDao().getProfileById("p_mig"))
            assertEquals(1, upgraded.documentDao().getDocumentsForProfile("p_mig").size)
            assertEquals(1, upgraded.credentialDao().getCredentialsForProfile("p_mig").size)
            assertTrue(upgraded.backupStateDao().getAll().isEmpty())
            assertTrue(upgraded.backupStateDao().getPendingRemoteUploadsForProfile("p_mig").isEmpty())

            val repo = BackupStateRepository(upgraded.backupStateDao())
            repo.setSchedule("p_mig", BackupSchedule.DAILY)
            assertEquals(BackupSchedule.DAILY, repo.getProfileState("p_mig").schedule)
        } finally {
            upgraded.close()
        }
    }

    // ---- Helpers & Test Doubles ----

    private fun initWorkManager(s: TestStack) {
        val config = Configuration.Builder()
            .setMinimumLoggingLevel(Log.DEBUG)
            .setExecutor(SynchronousExecutor())
            .setWorkerFactory(BackupWorkerFactory { s.workerDeps() })
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, config)
    }

    private fun buildWorker(
        s: TestStack,
        profileId: String,
        trigger: String = BackupScheduler.TRIGGER_PERIODIC,
        runAttemptCount: Int = 0
    ): BackupWorker {
        val factory = BackupWorkerFactory { s.workerDeps() }
        return TestListenableWorkerBuilder<BackupWorker>(context)
            .setWorkerFactory(factory)
            .setRunAttemptCount(runAttemptCount)
            .setInputData(
                workDataOf(
                    BackupScheduler.KEY_PROFILE_ID to profileId,
                    BackupScheduler.KEY_TRIGGER to trigger
                )
            )
            .build()
    }

    private fun buildStack(dbFileName: String): TestStack {
        val dbDir = File(tempRoot, "stack").apply { mkdirs() }
        val db = Room.databaseBuilder(context, KeyStackDatabase::class.java, File(dbDir, dbFileName).absolutePath)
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
        val vaultDir = File(dbDir, "encrypted_vault")
        val viewerDir = File(dbDir, "viewer_cache")
        val stageDir = File(dbDir, "restore_stage")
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
        val stateRepo = BackupStateRepository(db.backupStateDao(), nowMillis = { clockMillis.getAndAdd(1_000L) })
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
            transactionRunner = { block -> db.runInTransaction { runBlocking { block() } } },
            backupStateDao = db.backupStateDao()
        )
        return TestStack(db, keyManager, authRepo, docRepo, credRepo, stateRepo, backupRepo)
    }

    private data class SeededProfile(val profileId: String, val pin: String)

    private suspend fun seedProfile(
        s: TestStack,
        firstName: String = "Maya",
        pin: String = "258046"
    ): SeededProfile {
        val reg = s.authRepo.registerProfile(
            details = RegisteredProfileDetails(
                firstName = firstName,
                lastName = "Rao",
                email = "${firstName.lowercase()}@example.com",
                countryCode = "+91",
                mobileNumber = "9876543210",
                dateOfBirthMillis = 946_684_800_000L,
                gender = "Female",
                photoUriString = null,
                securityMethod = ProfileSecurityMethod.PIN
            ),
            secretChars = pin.toCharArray()
        ).getOrThrow()

        val tempSrc = File(tempRoot, "src_${UUID.randomUUID()}.pdf").apply {
            writeBytes("ENCRYPTED_TEST_PDF_${firstName}".toByteArray(StandardCharsets.UTF_8))
        }
        s.docRepo.importAndSaveDocument(
            profileId = reg.profileId,
            name = "ID Card",
            category = DocumentCategory.IDENTITY,
            type = DocumentType.PASSPORT,
            documentNumber = "X123456",
            issueDateMillis = null,
            expiryDateMillis = null,
            notes = "",
            contentResolver = context.contentResolver,
            attachment = PickedDocumentDraft(
                uri = Uri.fromFile(tempSrc),
                displayName = tempSrc.name,
                mimeType = "application/pdf",
                sizeBytes = tempSrc.length()
            )
        ).getOrThrow()

        s.credRepo.saveCredential(
            profileId = reg.profileId,
            draft = CredentialDraft(
                category = CredentialCategory.OTHER,
                title = "Bank Portal",
                username = "user@bank.test",
                secretValue = "SecretPass#99"
            )
        ).getOrThrow()

        return SeededProfile(reg.profileId, pin)
    }

    private inner class TestStack(
        val db: KeyStackDatabase,
        val keyManager: ProfileKeyManager,
        val authRepo: ProfileAuthRepository,
        val docRepo: EncryptedDocumentRepository,
        val credRepo: EncryptedCredentialRepository,
        val stateRepo: BackupStateRepository,
        val backupRepo: EncryptedBackupRepository
    ) {
        fun workerDeps() = BackupWorkerDependencies(
            keyManager = keyManager,
            authProvider = fakeAuth,
            backupRepository = backupRepo,
            stateRepository = stateRepo,
            networkChecker = fakeNetwork,
            notifier = fakeNotifier
        )
    }

    private class FakeNetworkChecker(var available: Boolean) : NetworkConnectivityChecker {
        override fun isNetworkAvailable(): Boolean = available
    }

    private class FakeNotificationSink : BackupNotificationSink {
        val completedCount = AtomicInteger(0)
        val failedCount = AtomicInteger(0)
        val reauthCount = AtomicInteger(0)
        val waitingUnlockCount = AtomicInteger(0)
        val waitingNetworkCount = AtomicInteger(0)

        override fun notifyCompleted(profileId: String) { completedCount.incrementAndGet() }
        override fun notifyFailed(profileId: String) { failedCount.incrementAndGet() }
        override fun notifyNeedsReauth(profileId: String) { reauthCount.incrementAndGet() }
        override fun notifyWaitingForUnlock(profileId: String) { waitingUnlockCount.incrementAndGet() }
        override fun notifyWaitingForNetwork(profileId: String) { waitingNetworkCount.incrementAndGet() }
    }

    private class FakeSilentAuthProvider : DriveAuthTokenProvider {
        var inMemoryToken: String? = null
        var silentOutcome: DriveAuthOutcome = DriveAuthOutcome.Authorized("default_silent_token")
        val silentCallCount = AtomicInteger(0)

        override suspend fun authorize(): DriveAuthOutcome = authorizeSilent()

        override suspend fun authorizeSilent(): DriveAuthOutcome {
            silentCallCount.incrementAndGet()
            val outcome = silentOutcome
            if (outcome is DriveAuthOutcome.Authorized) {
                inMemoryToken = outcome.accessToken
            }
            return outcome
        }

        override fun handleResolutionResult(data: Intent?): DriveAuthOutcome = DriveAuthOutcome.Failed("Unused")
        override fun getValidAccessTokenOrNull(): String? = inMemoryToken
        override fun clearToken() { inMemoryToken = null }
        override suspend fun disconnect() { inMemoryToken = null }
    }

    private class InMemoryPrefsStore : BackupPreferencesStore {
        private val flow = MutableStateFlow(BackupPreferences())
        override val preferencesFlow: Flow<BackupPreferences> = flow.asStateFlow()
        override suspend fun getPreferences(): BackupPreferences = flow.value
        override suspend fun setSchedule(schedule: BackupSchedule) {
            flow.value = flow.value.copy(schedule = schedule)
        }
        override suspend fun setRetentionCount(count: Int) {
            flow.value = flow.value.copy(retentionCount = count.coerceAtLeast(1))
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

    private class StoredObj(
        val id: String,
        val name: String,
        val content: ByteArray,
        val modifiedTimeMillis: Long,
        val appProperties: Map<String, String>
    )

    private class FakeDriveAppDataClient : DriveAppDataClient {
        val files = ConcurrentHashMap<String, StoredObj>()
        var failOnUploadManifestOnce = false
        var throwUnauthorizedOnce = false
        var corruptMetadataSizeOnce = false
        private val seq = AtomicInteger(1)

        fun seedOrphan(id: String, name: String) {
            files[id] = StoredObj(id, name, byteArrayOf(1, 2, 3), System.currentTimeMillis(), emptyMap())
        }

        private fun checkAuth(token: String) {
            if (throwUnauthorizedOnce) {
                throwUnauthorizedOnce = false
                throw DriveUnauthorizedException()
            }
            if (token.isBlank()) throw DriveUnauthorizedException()
        }

        override suspend fun fetchAccountInfo(accessToken: String): DriveAccountInfo {
            checkAuth(accessToken)
            return DriveAccountInfo("tester@example.com", "Tester")
        }

        override suspend fun listFiles(accessToken: String, namePrefix: String?): List<BackupDriveFile> {
            checkAuth(accessToken)
            return files.values
                .filter { namePrefix.isNullOrBlank() || it.name.startsWith(namePrefix) }
                .map { BackupDriveFile(it.id, it.name, it.content.size.toLong(), it.modifiedTimeMillis, it.appProperties) }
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
            val bytes = sourceFile.readBytes()
            onBytesWritten(bytes.size.toLong())
            val id = "drive_obj_${seq.getAndIncrement()}"
            val obj = StoredObj(id, fileName, bytes, System.currentTimeMillis(), appProperties)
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
                throw DriveNetworkException("Simulated network drop during manifest upload")
            }
            val id = "drive_obj_${seq.getAndIncrement()}"
            val obj = StoredObj(id, fileName, content.copyOf(), System.currentTimeMillis(), appProperties)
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
            val updated = StoredObj(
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
            val size = if (corruptMetadataSizeOnce) {
                corruptMetadataSizeOnce = false
                obj.content.size.toLong() + 17L
            } else {
                obj.content.size.toLong()
            }
            return BackupDriveFile(obj.id, obj.name, size, obj.modifiedTimeMillis, obj.appProperties)
        }

        override suspend fun deleteFile(accessToken: String, fileId: String) {
            checkAuth(accessToken)
            files.remove(fileId)
        }
    }
}
