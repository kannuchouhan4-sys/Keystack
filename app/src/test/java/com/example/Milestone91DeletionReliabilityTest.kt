package com.example

import android.content.Context
import android.net.Uri
import android.os.Looper
import androidx.room.Room
import androidx.room.withTransaction
import androidx.test.core.app.ApplicationProvider
import androidx.work.Configuration
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.WorkManagerTestInitHelper
import com.example.backup.BackupCancellationResult
import com.example.backup.BackupSchedule
import com.example.backup.BackupScheduler
import com.example.data.local.BackupStateEntity
import com.example.data.local.KeyStackDatabase
import com.example.data.local.PendingRemoteUploadEntity
import com.example.domain.auth.LocalUnlockResult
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
import com.example.domain.vault.ProfileDeletionResult
import com.example.security.HardwareSecurityLevel
import com.example.security.JceMasterKeyCipher
import com.example.security.JcePinHardwareKeyCipher
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import com.example.viewmodel.VaultViewModel
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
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
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * Milestone 9.1 regression suite verifying recoverable two-phase document & profile deletion,
 * verified WorkManager backup cancellation prerequisites, Room transaction rollback safety,
 * honest post-commit orphan reporting, and profile isolation.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone91DeletionReliabilityTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var vaultRootDir: File
    private lateinit var viewerCacheDir: File
    private lateinit var db: KeyStackDatabase
    private lateinit var masterKey: ByteArray
    private lateinit var hwCipher: JcePinHardwareKeyCipher
    private lateinit var keyManager: ProfileKeyManager
    private lateinit var authRepo: ProfileAuthRepository
    private lateinit var credRepo: EncryptedCredentialRepository
    private lateinit var docRepo: EncryptedDocumentRepository

    private val blockFileDelete = AtomicBoolean(false)
    private val blockFileRename = AtomicBoolean(false)
    private val blockRestoreRename = AtomicBoolean(false)
    private val failRoomTransaction = AtomicBoolean(false)
    private var cancelHandler: suspend (String) -> BackupCancellationResult = {
        BackupCancellationResult(cancelled = true)
    }
    private val deletedHwKeys = mutableListOf<String>()

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m91_deletion_${System.nanoTime()}").apply { mkdirs() }
        vaultRootDir = File(tempRoot, "encrypted_vault").apply { mkdirs() }
        viewerCacheDir = File(tempRoot, "secure_viewer_cache").apply { mkdirs() }
        masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        hwCipher = JcePinHardwareKeyCipher(HardwareSecurityLevel.TEE)
        blockFileDelete.set(false)
        blockFileRename.set(false)
        blockRestoreRename.set(false)
        failRoomTransaction.set(false)
        deletedHwKeys.clear()
        cancelHandler = { BackupCancellationResult(cancelled = true) }

        WorkManagerTestInitHelper.initializeTestWorkManager(
            context,
            Configuration.Builder()
                .setExecutor(SynchronousExecutor())
                .build()
        )

        db = Room.inMemoryDatabaseBuilder(context, KeyStackDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        keyManager = ProfileKeyManager(db.profileDao(), JceMasterKeyCipher(masterKey))
        authRepo = ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            pinHardwareKeyCipher = hwCipher
        )
        credRepo = EncryptedCredentialRepository(db.credentialDao(), keyManager)
        docRepo = EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            keyManager = keyManager,
            vaultRootDir = vaultRootDir,
            viewerCacheDir = viewerCacheDir,
            database = db,
            onDeleteHardwarePinKey = { id ->
                deletedHwKeys += id
                hwCipher.deleteKey(id)
            },
            onDeleteBiometricKey = { com.example.security.BiometricKeyDeletionResult.AlreadyAbsent },
            journalDirectorySyncer = {},
            onCancelProfileBackups = { id -> cancelHandler(id) },
            fileDeleter = { target ->
                if (blockFileDelete.get()) false else target.delete()
            },
            fileRenamer = { src, dst ->
                val isRestore = src.name.startsWith(EncryptedDocumentRepository.STAGED_PROFILE_PREFIX) ||
                    src.name.endsWith(EncryptedDocumentRepository.TOMBSTONE_SUFFIX)
                when {
                    isRestore && blockRestoreRename.get() -> false
                    !isRestore && blockFileRename.get() -> false
                    else -> src.renameTo(dst)
                }
            },
            transactionRunner = { block ->
                if (failRoomTransaction.get()) {
                    throw IOException("Simulated Room transaction failure")
                }
                db.withTransaction { block() }
            }
        )
    }

    @After
    fun tearDown() {
        runCatching { keyManager.lockAll() }
        runCatching { db.close() }
        runCatching { tempRoot.deleteRecursively() }
    }

    private fun sampleDetails(first: String, last: String) = RegisteredProfileDetails(
        firstName = first,
        lastName = last,
        email = "$first.$last@example.com".lowercase(),
        countryCode = "+91",
        mobileNumber = "9000012345",
        dateOfBirthMillis = 820_000_000_000L,
        gender = "Prefer not to say",
        photoUriString = null,
        securityMethod = ProfileSecurityMethod.PIN
    )

    private suspend fun saveDoc(profileId: String, name: String, content: String = "SECRET_BYTES") =
        File(tempRoot, "${name.replace(" ", "_")}_${System.nanoTime()}.pdf").let { tmp ->
            val bytes = content.toByteArray(StandardCharsets.UTF_8)
            tmp.writeBytes(bytes)
            docRepo.importAndSaveDocument(
                profileId = profileId,
                name = name,
                category = DocumentCategory.IDENTITY,
                type = DocumentType.PASSPORT,
                documentNumber = "P-${System.nanoTime() % 10000}",
                issueDateMillis = null,
                expiryDateMillis = null,
                notes = "",
                contentResolver = context.contentResolver,
                attachment = PickedDocumentDraft(Uri.fromFile(tmp), tmp.name, "application/pdf", bytes.size.toLong())
            ).getOrThrow()
        }

    private suspend fun saveCred(profileId: String, nickname: String, account: String = "123456789012") =
        credRepo.saveCredential(
            profileId = profileId,
            draft = CredentialDraft(
                category = CredentialCategory.BANK_ACCOUNTS,
                nickname = nickname,
                bankName = "Vault Bank",
                accountNumber = account
            )
        ).getOrThrow()

    private fun waitForIdle(condition: () -> Boolean) {
        repeat(60) {
            shadowOf(Looper.getMainLooper()).idle()
            if (condition()) return
            Thread.sleep(20)
        }
    }

    private fun activeEncryptedFile(profileId: String, fileName: String): File =
        File(File(vaultRootDir, profileId.replace(Regex("[^A-Za-z0-9_-]"), "_")), fileName)

    // 1. Document file staging/deletion failure preserves its Room record and creates no false activity
    @Test
    fun test01_documentFileStagingFailure_preservesRoomRecordAndNoFalseActivity() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Doc", "Fail"), "112233".toCharArray()).getOrThrow()
        val doc = saveDoc(reg.profileId, "Passport")
        val entity = requireNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        val encFile = activeEncryptedFile(reg.profileId, entity.encryptedFileName)
        assertTrue(encFile.exists())
        docRepo.clearRecentActivity()

        blockFileRename.set(true)
        val res = docRepo.deleteDocument(reg.profileId, doc.id)
        assertTrue("deleteDocument must fail when encrypted file cannot be moved", res.isFailure)
        assertNotNull("Room row must remain intact", db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        assertTrue("Original encrypted file must remain untouched", encFile.exists())
        assertTrue("Must NOT emit false deletion activity", docRepo.recentActivity.value.isEmpty())
    }

    // 2. Document Room deletion failure restores the original encrypted file from tombstone
    @Test
    fun test02_documentRoomFailure_restoresOriginalEncryptedFileFromTombstone() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Doc", "Rollback"), "223344".toCharArray()).getOrThrow()
        val doc = saveDoc(reg.profileId, "Deed", "ORIGINAL_CONTENT")
        val entity = requireNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        val encFile = activeEncryptedFile(reg.profileId, entity.encryptedFileName)
        val originalBytes = encFile.readBytes()
        docRepo.clearRecentActivity()

        failRoomTransaction.set(true)
        val res = docRepo.deleteDocument(reg.profileId, doc.id)
        assertTrue("deleteDocument must fail when Room transaction fails", res.isFailure)
        assertTrue(res.exceptionOrNull()?.message?.contains("restored", ignoreCase = true) == true)
        assertNotNull("Room row must stay intact after failed transaction", db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        assertTrue("Encrypted file must be restored from tombstone", encFile.exists())
        assertTrue("Restored encrypted bytes must match original", originalBytes.contentEquals(encFile.readBytes()))
        assertTrue("No tombstone files should remain", encFile.parentFile?.listFiles().orEmpty().none { it.name.endsWith(EncryptedDocumentRepository.TOMBSTONE_SUFFIX) })
        assertTrue("Must NOT emit false deletion activity", docRepo.recentActivity.value.isEmpty())
    }

    // 3. Successful document deletion removes both Room record and encrypted file; post-commit tombstone cleanup failure reported honestly
    @Test
    fun test03_successfulDocumentDelete_andTombstoneCleanupFailureReportedHonestly() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Doc", "Ok"), "334455".toCharArray()).getOrThrow()
        val doc1 = saveDoc(reg.profileId, "Clean Delete")
        val entity1 = requireNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc1.id))
        val file1 = activeEncryptedFile(reg.profileId, entity1.encryptedFileName)

        assertTrue(docRepo.deleteDocument(reg.profileId, doc1.id).isSuccess)
        assertNull(db.documentDao().getDocumentForProfile(reg.profileId, doc1.id))
        assertFalse(file1.exists())
        assertTrue(file1.parentFile?.listFiles().orEmpty().none { it.name.endsWith(EncryptedDocumentRepository.TOMBSTONE_SUFFIX) })
        assertTrue(docRepo.recentActivity.value.any { it.title.contains("Deleted Clean Delete") })

        // Post-commit tombstone delete failure reports honest failure without false success activity
        val doc2 = saveDoc(reg.profileId, "Orphan Tombstone")
        docRepo.clearRecentActivity()
        blockFileDelete.set(true)
        val orphanRes = docRepo.deleteDocument(reg.profileId, doc2.id)
        assertTrue("Tombstone cleanup failure must NOT report success", orphanRes.isFailure)
        assertTrue(orphanRes.exceptionOrNull()?.message?.contains("orphaned", ignoreCase = true) == true)
        assertNull(db.documentDao().getDocumentForProfile(reg.profileId, doc2.id))
        assertTrue(docRepo.recentActivity.value.isEmpty())
        val leftoverTombstone = file1.parentFile?.listFiles().orEmpty().firstOrNull { it.name.endsWith(EncryptedDocumentRepository.TOMBSTONE_SUFFIX) }
        assertNotNull("Tombstone file should exist for retry", leftoverTombstone)
    }

    // 4. Cross-profile document deletion remains rejected with no side effects
    @Test
    fun test04_crossProfileDocumentDeletion_rejectedWithoutTouchingVictim() = runBlocking {
        val regA = authRepo.registerProfile(sampleDetails("Alice", "Safe"), "101010".toCharArray()).getOrThrow()
        val docA = saveDoc(regA.profileId, "Alice Passport")
        val entityA = requireNotNull(db.documentDao().getDocumentForProfile(regA.profileId, docA.id))
        val fileA = activeEncryptedFile(regA.profileId, entityA.encryptedFileName)
        keyManager.lockAll()

        val regB = authRepo.registerProfile(sampleDetails("Bob", "Other"), "202020".toCharArray()).getOrThrow()
        docRepo.clearRecentActivity()

        val attempt = docRepo.deleteDocument(regB.profileId, docA.id)
        assertTrue(attempt.isFailure)
        assertNotNull(db.documentDao().getDocumentForProfile(regA.profileId, docA.id))
        assertTrue(fileA.exists())
        assertTrue(docRepo.recentActivity.value.isEmpty())
    }

    // 5. Profile staging failure preserves original profile directory, DB rows, and keys
    @Test
    fun test05_profileStagingFailure_preservesOriginalProfileDataAndKeys() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Stage", "Fail"), "445566".toCharArray()).getOrThrow()
        val doc = saveDoc(reg.profileId, "Keep Me")
        val entity = requireNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        val encFile = activeEncryptedFile(reg.profileId, entity.encryptedFileName)

        blockFileRename.set(true)
        val result = docRepo.deleteProfileWithReport(reg.profileId)
        assertTrue(result is ProfileDeletionResult.PartialFailure)
        assertFalse((result as ProfileDeletionResult.PartialFailure).orphanedEncryptedFilesRemain)
        assertNotNull(db.profileDao().getProfileById(reg.profileId))
        assertNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        assertTrue(encFile.exists())
        assertFalse("Keys must NOT be removed when staging fails", deletedHwKeys.contains(reg.profileId))
    }

    // 6. Profile Room transaction failure restores staged directory and preserves keys
    @Test
    fun test06_profileRoomTransactionFailure_restoresStagedFilesAndPreservesKeys() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Tx", "Rollback"), "556677".toCharArray()).getOrThrow()
        val doc = saveDoc(reg.profileId, "Tx Doc", "ROLLBACK_SECRET")
        val entity = requireNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        val encFile = activeEncryptedFile(reg.profileId, entity.encryptedFileName)
        val expectedBytes = encFile.readBytes()

        failRoomTransaction.set(true)
        val result = docRepo.deleteProfileWithReport(reg.profileId)
        assertTrue(result is ProfileDeletionResult.PartialFailure)
        val partial = result as ProfileDeletionResult.PartialFailure
        assertFalse(partial.orphanedEncryptedFilesRemain)
        assertTrue(partial.message.contains("restored", ignoreCase = true))
        assertNotNull("Profile row must remain intact", db.profileDao().getProfileById(reg.profileId))
        assertNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        assertTrue("Profile directory must be restored", encFile.exists())
        assertTrue(expectedBytes.contentEquals(encFile.readBytes()))
        assertTrue("No staged directories should remain", docRepo.listOrphanedStagedDirectories().isEmpty())
        assertFalse("Hardware PIN key must NOT be deleted on transaction failure", deletedHwKeys.contains(reg.profileId))

        // Verify profile remains genuinely unlockable & readable after rollback.
        assertTrue(authRepo.unlockWithSecret(reg.profileId, "556677".toCharArray()) is LocalUnlockResult.Unlocked)
        assertEquals("Tx Doc", docRepo.getDecryptedDocument(reg.profileId, doc.id).getOrThrow().name)
    }

    // 7. Successful profile deletion removes DB records, encrypted files, and profile-specific keys
    @Test
    fun test07_successfulProfileDeletion_removesRecordsFilesAndKeys() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Clean", "Profile"), "667788".toCharArray()).getOrThrow()
        val doc = saveDoc(reg.profileId, "Gone Doc")
        val entity = requireNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        val encFile = activeEncryptedFile(reg.profileId, entity.encryptedFileName)
        saveCred(reg.profileId, "Gone Bank")
        db.backupStateDao().upsert(BackupStateEntity(profileId = reg.profileId, schedule = "DAILY", status = "IDLE", updatedAtMillis = 1L))
        db.backupStateDao().recordPendingRemoteUpload(PendingRemoteUploadEntity("bk_1", "rem_1", reg.profileId, 1L))

        val result = docRepo.deleteProfileWithReport(reg.profileId)
        assertTrue(result is ProfileDeletionResult.Success)
        assertNull(db.profileDao().getProfileById(reg.profileId))
        assertTrue(db.documentDao().getDocumentsForProfile(reg.profileId).isEmpty())
        assertTrue(db.credentialDao().getCredentialsForProfile(reg.profileId).isEmpty())
        assertNull(db.backupStateDao().getByProfile(reg.profileId))
        assertTrue(db.backupStateDao().getPendingRemoteUploadsForProfile(reg.profileId).isEmpty())
        assertFalse(encFile.exists())
        assertTrue(docRepo.listOrphanedStagedDirectories().isEmpty())
        assertTrue(deletedHwKeys.contains(reg.profileId))
    }

    // 8. Post-commit staged-file cleanup failure is reported honestly (NOT claimed recoverable)
    @Test
    fun test08_postCommitCleanupFailure_reportedHonestlyAsOrphanedFiles() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Orphan", "PostCommit"), "778899".toCharArray()).getOrThrow()
        saveDoc(reg.profileId, "Post Commit Doc")

        blockFileDelete.set(true)
        val result = docRepo.deleteProfileWithReport(reg.profileId)
        assertTrue(result is ProfileDeletionResult.PartialFailure)
        val partial = result as ProfileDeletionResult.PartialFailure
        assertTrue(partial.orphanedEncryptedFilesRemain)
        assertTrue(partial.message.contains("orphaned", ignoreCase = true))
        assertFalse("Must NOT misreport deleted profile as recoverable", partial.message.contains("remains intact", ignoreCase = true))
        assertNull(db.profileDao().getProfileById(reg.profileId))
        assertEquals(1, docRepo.listOrphanedStagedDirectories().size)
    }

    // 9. Backup cancellation failure prevents profile deletion completely
    @Test
    fun test09_backupCancellationFailure_haltsProfileDeletionBeforeTouchingData() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Cancel", "Fail"), "889900".toCharArray()).getOrThrow()
        val doc = saveDoc(reg.profileId, "Protected By Backup Gate")
        val entity = requireNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        val encFile = activeEncryptedFile(reg.profileId, entity.encryptedFileName)
        db.backupStateDao().upsert(BackupStateEntity(profileId = reg.profileId, schedule = "DAILY", status = "RUNNING", updatedAtMillis = 10L))
        db.backupStateDao().recordPendingRemoteUpload(PendingRemoteUploadEntity("bk_run", "rem_run", reg.profileId, 10L))

        cancelHandler = {
            BackupCancellationResult(
                cancelled = false,
                remainingWorkNames = listOf(BackupScheduler.periodicWorkName(reg.profileId)),
                errorMessage = "Simulated active backup job"
            )
        }

        val result = docRepo.deleteProfileWithReport(reg.profileId)
        assertTrue(result is ProfileDeletionResult.Failure)
        assertNotNull(db.profileDao().getProfileById(reg.profileId))
        assertNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        assertNotNull(db.backupStateDao().getByProfile(reg.profileId))
        assertEquals(1, db.backupStateDao().getPendingRemoteUploadsForProfile(reg.profileId).size)
        assertTrue(encFile.exists())
        assertTrue(docRepo.listOrphanedStagedDirectories().isEmpty())
        assertFalse(deletedHwKeys.contains(reg.profileId))
    }

    // 10. Real WorkManager periodic + pending one-time resume work cancelled and verified only for target profile
    @Test
    fun test10_backupSchedulerCancelAllAndVerify_cancelsTargetOnly() = runBlocking {
        val scheduler = BackupScheduler(context)
        val profileA = "prof_cancel_a"
        val profileB = "prof_cancel_b"

        scheduler.applyScheduleForProfile(profileA, BackupSchedule.DAILY)
        scheduler.enqueuePendingResume(profileA)
        scheduler.applyScheduleForProfile(profileB, BackupSchedule.WEEKLY)
        scheduler.enqueuePendingResume(profileB)

        val cancelResult = scheduler.cancelAllForProfileAndVerify(profileA)
        assertTrue("Expected target profile WorkManager jobs to cancel cleanly", cancelResult.cancelled)
        assertTrue(cancelResult.remainingWorkNames.isEmpty())

        val wm = WorkManager.getInstance(context)
        val periodicA = wm.getWorkInfosForUniqueWork(BackupScheduler.periodicWorkName(profileA)).get()
        val resumeA = wm.getWorkInfosForUniqueWork(BackupScheduler.resumeWorkName(profileA)).get()
        assertTrue(periodicA.none { it.state == WorkInfo.State.ENQUEUED || it.state == WorkInfo.State.RUNNING })
        assertTrue(resumeA.none { it.state == WorkInfo.State.ENQUEUED || it.state == WorkInfo.State.RUNNING })

        val periodicB = wm.getWorkInfosForUniqueWork(BackupScheduler.periodicWorkName(profileB)).get()
        val resumeB = wm.getWorkInfosForUniqueWork(BackupScheduler.resumeWorkName(profileB)).get()
        assertTrue("Sibling profile periodic backup MUST remain enqueued", periodicB.any { it.state == WorkInfo.State.ENQUEUED })
        assertTrue("Sibling profile resume backup MUST remain enqueued", resumeB.any { it.state == WorkInfo.State.ENQUEUED })
    }

    // 11. Profile A deletion never affects Profile B's files, records, or backup rows
    @Test
    fun test11_profileADeletion_neverAffectsProfileB() = runBlocking {
        val regA = authRepo.registerProfile(sampleDetails("Delete", "A"), "111222".toCharArray()).getOrThrow()
        saveDoc(regA.profileId, "Doc A")
        saveCred(regA.profileId, "Cred A")
        db.backupStateDao().upsert(BackupStateEntity(profileId = regA.profileId, schedule = "DAILY", status = "IDLE", updatedAtMillis = 1L))
        keyManager.lockAll()

        val regB = authRepo.registerProfile(sampleDetails("Keep", "B"), "333444".toCharArray()).getOrThrow()
        val docB = saveDoc(regB.profileId, "Doc B", "KEEP_B")
        val credB = saveCred(regB.profileId, "Cred B", "999900001111")
        db.backupStateDao().upsert(BackupStateEntity(profileId = regB.profileId, schedule = "WEEKLY", status = "IDLE", updatedAtMillis = 2L))

        assertTrue(docRepo.deleteProfileWithReport(regA.profileId) is ProfileDeletionResult.Success)
        assertNull(db.profileDao().getProfileById(regA.profileId))
        assertNotNull(db.profileDao().getProfileById(regB.profileId))
        assertNotNull(db.backupStateDao().getByProfile(regB.profileId))
        assertFalse(deletedHwKeys.contains(regB.profileId))

        keyManager.lockAll()
        assertTrue(authRepo.unlockWithSecret(regB.profileId, "333444".toCharArray()) is LocalUnlockResult.Unlocked)
        assertEquals("Doc B", docRepo.getDecryptedDocument(regB.profileId, docB.id).getOrThrow().name)
        assertEquals("999900001111", credRepo.getDecryptedCredential(regB.profileId, credB.id).getOrThrow().accountNumber)
    }

    // 12. Existing Milestone 9 confirmation + re-authentication protections remain intact
    @Test
    fun test12_profileDeletion_reauthAndExactConfirmationStillEnforced() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Guarded", "Profile"), "246810".toCharArray()).getOrThrow()
        val label = requireNotNull(db.profileDao().getProfileById(reg.profileId)).displayLabel
        val vm = VaultViewModel(docRepo, credRepo, authRepo, keyManager)

        var res: ProfileDeletionResult? = null
        vm.deleteProfileWithReauth(reg.profileId, "wrong label", label, "246810") { res = it }
        assertTrue(res is ProfileDeletionResult.Failure)
        assertNotNull(db.profileDao().getProfileById(reg.profileId))

        res = null
        vm.deleteProfileWithReauth(reg.profileId, label, label, "000000") { res = it }
        waitForIdle { res != null }
        assertTrue(res is ProfileDeletionResult.Failure)
        assertNotNull(db.profileDao().getProfileById(reg.profileId))

        res = null
        vm.deleteProfileWithReauth(reg.profileId, label, label, "246810") { res = it }
        waitForIdle { res != null }
        assertTrue(res is ProfileDeletionResult.Success)
        assertNull(db.profileDao().getProfileById(reg.profileId))
    }
}
