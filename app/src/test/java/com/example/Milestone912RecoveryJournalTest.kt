package com.example

import android.content.Context
import android.net.Uri
import androidx.room.Room
import androidx.room.withTransaction
import androidx.test.core.app.ApplicationProvider
import com.example.backup.BackupCancellationResult
import com.example.data.local.KeyStackDatabase
import com.example.domain.auth.ProfileAuthRepository
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.vault.DeletionRecoveryEntry
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentType
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.domain.vault.PickedDocumentDraft
import com.example.security.HardwareSecurityLevel
import com.example.security.JceMasterKeyCipher
import com.example.security.JcePinHardwareKeyCipher
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.CopyOption
import java.nio.file.StandardCopyOption
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Milestone 9.1.2 regression suite verifying crash-safe fsync + strictly atomic recovery
 * journal persistence, honest persisted vs. in-memory warning state, cancellation propagation
 * on journal persistence failure, and corrupted-journal startup preservation.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone912RecoveryJournalTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var vaultRootDir: File
    private lateinit var viewerCacheDir: File
    private lateinit var db: KeyStackDatabase
    private lateinit var masterKey: ByteArray
    private lateinit var hwCipher: JcePinHardwareKeyCipher
    private lateinit var keyManager: ProfileKeyManager
    private lateinit var authRepo: ProfileAuthRepository

    private val blockJournalMove = AtomicBoolean(false)
    private val blockJournalDelete = AtomicBoolean(false)
    private val failDirectorySync = AtomicBoolean(false)
    private val failRestoreRename = AtomicBoolean(false)
    private val cancelDuringTx = AtomicBoolean(false)
    private val journalMoveCalls = AtomicInteger(0)
    private val syncedDirectories = mutableListOf<File>()
    private val operationSequence = mutableListOf<String>()

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m912_journal_${System.nanoTime()}").apply { mkdirs() }
        vaultRootDir = File(tempRoot, "encrypted_vault").apply { mkdirs() }
        viewerCacheDir = File(tempRoot, "secure_viewer_cache").apply { mkdirs() }
        masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        hwCipher = JcePinHardwareKeyCipher(HardwareSecurityLevel.TEE)
        blockJournalMove.set(false)
        blockJournalDelete.set(false)
        failDirectorySync.set(false)
        failRestoreRename.set(false)
        cancelDuringTx.set(false)
        journalMoveCalls.set(0)
        syncedDirectories.clear()
        operationSequence.clear()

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
    }

    @After
    fun tearDown() {
        runCatching { keyManager.lockAll() }
        runCatching { db.close() }
        runCatching { tempRoot.deleteRecursively() }
    }

    private fun buildRepo(): EncryptedDocumentRepository = EncryptedDocumentRepository(
        profileDao = db.profileDao(),
        documentDao = db.documentDao(),
        keyManager = keyManager,
        vaultRootDir = vaultRootDir,
        viewerCacheDir = viewerCacheDir,
        database = db,
        onDeleteHardwarePinKey = { id -> hwCipher.deleteKey(id) },
        onCancelProfileBackups = { BackupCancellationResult(cancelled = true) },
        fileDeleter = { target ->
            if (blockJournalDelete.get() && target.name == EncryptedDocumentRepository.DELETION_RECOVERY_JOURNAL_NAME) {
                false
            } else {
                target.delete()
            }
        },
        fileRenamer = { src, dst ->
            val isRestore = src.name.startsWith(EncryptedDocumentRepository.STAGED_PROFILE_PREFIX) ||
                src.name.endsWith(EncryptedDocumentRepository.TOMBSTONE_SUFFIX)
            if (isRestore && failRestoreRename.get()) false else src.renameTo(dst)
        },
        journalFileMover = { src, dst ->
            journalMoveCalls.incrementAndGet()
            operationSequence += "atomic_move"
            if (blockJournalMove.get()) {
                throw AtomicMoveNotSupportedException(src.path, dst.path, "Simulated unsupported atomic move")
            }
            EncryptedDocumentRepository.atomicReplaceJournalFile(src, dst)
        },
        journalDirectorySyncer = { dir ->
            operationSequence += "dir_sync"
            syncedDirectories += dir
            if (failDirectorySync.get()) {
                throw IOException("Simulated parent directory fsync failure")
            }
        },
        transactionRunner = { block ->
            if (cancelDuringTx.get()) {
                throw CancellationException("Simulated cancellation during Room transaction")
            }
            db.withTransaction { block() }
        }
    )

    private fun entry(stagedName: String, profileId: String = "prof_1", status: String = EncryptedDocumentRepository.RECOVERY_STATUS_RESTORE_FAILED) =
        DeletionRecoveryEntry(
            kind = EncryptedDocumentRepository.RECOVERY_KIND_PROFILE_STAGED,
            profileId = profileId,
            stagedName = stagedName,
            expectedOriginalName = profileId,
            status = status,
            detail = "Test rollback failure"
        )

    private fun journalFile(): File =
        File(vaultRootDir, EncryptedDocumentRepository.DELETION_RECOVERY_JOURNAL_NAME)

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

    // 1. Journal write failure preserves previous valid journal and cleans up temp file
    @Test
    fun test01_journalWriteFailure_preservesPreviousValidJournalAndCleansTempFile() {
        val repo = buildRepo()
        val first = entry(".deleting_prof_1_${UUID.randomUUID()}")
        assertTrue(repo.upsertRecoveryJournalEntry(first).isSuccess)
        val previousContent = journalFile().readText(StandardCharsets.UTF_8)

        blockJournalMove.set(true)
        val second = entry(".deleting_prof_2_${UUID.randomUUID()}", profileId = "prof_2")
        val failed = repo.upsertRecoveryJournalEntry(second)
        assertTrue("Expected failure when atomic journal replace fails", failed.isFailure)
        assertEquals(previousContent, journalFile().readText(StandardCharsets.UTF_8))
        val leftoverTmps = vaultRootDir.listFiles().orEmpty().filter { it.name.endsWith(".write.tmp") }
        assertTrue("Temp journal file must be cleaned up on failure", leftoverTmps.isEmpty())
    }

    // 2. Atomic replacement failure does NOT fall back to non-atomic move/overwrite
    @Test
    fun test02_atomicMoveUnsupported_throwsWithoutNonAtomicFallback() {
        val src = File(vaultRootDir, "journal.write.tmp").apply { writeText("new_payload") }
        val dst = journalFile().apply { writeText("old_valid_payload") }
        val attempts = AtomicInteger(0)
        val recordedOptions = mutableListOf<CopyOption>()

        try {
            EncryptedDocumentRepository.moveJournalAtomicallyApi26Plus(src, dst) { _, _, options ->
                attempts.incrementAndGet()
                recordedOptions.addAll(options)
                throw AtomicMoveNotSupportedException(src.path, dst.path, "Not supported")
            }
            fail("Expected AtomicMoveNotSupportedException to propagate")
        } catch (_: AtomicMoveNotSupportedException) {
            // Expected
        }
        assertEquals("Must attempt ONLY a single strictly atomic move", 1, attempts.get())
        assertTrue(recordedOptions.contains(StandardCopyOption.ATOMIC_MOVE))
        assertTrue(recordedOptions.contains(StandardCopyOption.REPLACE_EXISTING))
        assertEquals("old_valid_payload", dst.readText())
    }

    // 3. Journal update failure does NOT falsely update pendingRecoveryIssues persisted state
    @Test
    fun test03_journalUpdateFailure_doesNotFalselyUpdatePersistedState() {
        val repo = buildRepo()
        val existing = entry(".deleting_keep_${UUID.randomUUID()}")
        assertTrue(repo.upsertRecoveryJournalEntry(existing).isSuccess)
        assertEquals(listOf(existing.stagedName), repo.pendingRecoveryIssues.value.map { it.stagedName })

        blockJournalMove.set(true)
        val rejected = entry(".deleting_drop_${UUID.randomUUID()}")
        val res = repo.upsertRecoveryJournalEntry(rejected)
        assertTrue(res.isFailure)
        assertEquals(
            "pendingRecoveryIssues must reflect only persisted entries",
            listOf(existing.stagedName),
            repo.pendingRecoveryIssues.value.map { it.stagedName }
        )
        assertEquals(listOf(existing.stagedName), repo.readRecoveryJournal().map { it.stagedName })
    }

    // 4. Journal removal failure does NOT falsely report success or clear pendingRecoveryIssues
    @Test
    fun test04_journalRemovalFailure_reportsFailureAndPreservesState() {
        val repo = buildRepo()
        val onlyEntry = entry(".deleting_remove_fail_${UUID.randomUUID()}")
        assertTrue(repo.upsertRecoveryJournalEntry(onlyEntry).isSuccess)
        assertTrue(journalFile().exists())

        blockJournalDelete.set(true)
        val res = repo.removeRecoveryJournalEntry(onlyEntry.stagedName)
        assertTrue("Removal must fail when journal file cannot be deleted", res.isFailure)
        assertTrue("Journal file must still exist", journalFile().exists())
        assertEquals(
            "pendingRecoveryIssues must NOT clear on failed journal removal",
            listOf(onlyEntry.stagedName),
            repo.pendingRecoveryIssues.value.map { it.stagedName }
        )
    }

    // 5. Cancellation still propagates when journal persistence fails during rollback
    @Test
    fun test05_cancellationPropagates_whenRollbackAndJournalPersistenceBothFail() = runBlocking {
        val repo = buildRepo()
        val reg = authRepo.registerProfile(sampleDetails("Cancel", "JournalFail"), "112233".toCharArray()).getOrThrow()
        val bytes = "DATA".toByteArray(StandardCharsets.UTF_8)
        val tmp = File(tempRoot, "d.pdf").apply { writeBytes(bytes) }
        repo.importAndSaveDocument(
            reg.profileId, "Doc", DocumentCategory.IDENTITY, DocumentType.PASSPORT,
            "P1", null, null, "", context.contentResolver,
            PickedDocumentDraft(Uri.fromFile(tmp), "d.pdf", "application/pdf", bytes.size.toLong())
        ).getOrThrow()

        cancelDuringTx.set(true)
        failRestoreRename.set(true)
        blockJournalMove.set(true)

        var sawCancellation = false
        try {
            repo.deleteProfileWithReport(reg.profileId)
        } catch (_: CancellationException) {
            sawCancellation = true
        }

        assertTrue("Original CancellationException must NEVER be replaced or suppressed", sawCancellation)
        assertNotNull("Profile row must stay intact", db.profileDao().getProfileById(reg.profileId))
        assertEquals("Staged encrypted directory must be preserved", 1, repo.listOrphanedStagedDirectories().size)
        assertTrue("Unpersisted failure must NOT appear in persisted pendingRecoveryIssues", repo.pendingRecoveryIssues.value.isEmpty())
        assertEquals("In-memory recovery warning must capture the unpersisted failure", 1, repo.inMemoryRecoveryWarnings.value.size)
        assertTrue(repo.inMemoryRecoveryWarnings.value.first().detail.contains("journal persistence failed", ignoreCase = true))
    }

    // 6. Startup with corrupted journal preserves unreadable journal and ALL staged artifacts untouched
    @Test
    fun test06_startupWithCorruptedJournal_preservesJournalAndAllStagedArtifacts() = runBlocking {
        val repo = buildRepo()
        val reg = authRepo.registerProfile(sampleDetails("Corrupt", "Journal"), "223344".toCharArray()).getOrThrow()
        val safe = reg.profileId.replace(Regex("[^A-Za-z0-9_-]"), "_")

        // Place a staged profile directory (with matching Room row) and a tombstone.
        val profDir = File(vaultRootDir, safe).apply { mkdirs() }
        val tombstone = File(profDir, ".abc.enc.${UUID.randomUUID()}.del.tmp").apply { writeText("TOMB") }
        val stagedDir = File(vaultRootDir, ".deleting_${safe}_${UUID.randomUUID()}").apply {
            mkdirs()
            File(this, "keep.enc").writeText("STAGED")
        }
        val corruptText = "{not valid json [[["
        journalFile().writeText(corruptText, StandardCharsets.UTF_8)

        val report = repo.recoverInterruptedDeletions()
        assertTrue("No staged profile should be restored when journal is corrupted", report.restoredProfiles.isEmpty())
        assertTrue("No tombstone should be restored when journal is corrupted", report.restoredDocuments.isEmpty())
        assertEquals("Corrupted journal file must remain untouched", corruptText, journalFile().readText(StandardCharsets.UTF_8))
        assertTrue("Staged profile directory must be preserved", stagedDir.exists())
        assertTrue("Document tombstone must be preserved", tombstone.exists())
        assertTrue(
            "Must expose non-sensitive journal warning",
            report.unresolvedEntries.any {
                it.kind == EncryptedDocumentRepository.RECOVERY_KIND_JOURNAL &&
                    it.status == EncryptedDocumentRepository.RECOVERY_STATUS_NEEDS_INSPECTION
            }
        )
        assertTrue(repo.inMemoryRecoveryWarnings.value.any { it.kind == EncryptedDocumentRepository.RECOVERY_KIND_JOURNAL })
        assertTrue(
            "Must refuse to overwrite corrupted journal on upsert",
            repo.upsertRecoveryJournalEntry(entry(".deleting_x_${UUID.randomUUID()}")).isFailure
        )
        assertEquals(corruptText, journalFile().readText(StandardCharsets.UTF_8))
    }

    // 7. Successful atomic write survives repository reinitialization
    @Test
    fun test07_successfulAtomicWrite_survivesRepositoryReinitialization() = runBlocking {
        val repo1 = buildRepo()
        val saved = entry(".deleting_persist_${UUID.randomUUID()}", profileId = "prof_persist")
        assertTrue(repo1.upsertRecoveryJournalEntry(saved).isSuccess)
        assertEquals(1, journalMoveCalls.get())
        assertTrue(journalFile().exists())

        // Simulate app restart with a fresh repository instance pointing at the same vault directory.
        val repo2 = buildRepo()
        val loaded = repo2.readRecoveryJournalResult()
        assertTrue(loaded.isSuccess)
        assertEquals(1, loaded.getOrThrow().size)
        assertEquals(saved.stagedName, loaded.getOrThrow().first().stagedName)
        assertEquals(saved.profileId, loaded.getOrThrow().first().profileId)
        assertEquals(saved.status, loaded.getOrThrow().first().status)
    }

    // 8. Directory sync runs strictly AFTER successful atomic replacement
    @Test
    fun test08_directorySync_occursOnlyAfterSuccessfulAtomicReplacement() {
        val repo = buildRepo()
        val entryItem = entry(".deleting_sync_order_${UUID.randomUUID()}")
        assertTrue(repo.upsertRecoveryJournalEntry(entryItem).isSuccess)
        assertEquals(listOf("atomic_move", "dir_sync"), operationSequence)
        assertEquals(listOf(vaultRootDir), syncedDirectories)
    }

    // 9. Directory sync is NOT called when atomic replacement fails and previous journal stays intact
    @Test
    fun test09_directorySync_notCalledWhenAtomicReplacementFails() {
        val repo = buildRepo()
        val valid = entry(".deleting_valid_${UUID.randomUUID()}")
        assertTrue(repo.upsertRecoveryJournalEntry(valid).isSuccess)
        val previous = journalFile().readText(StandardCharsets.UTF_8)
        operationSequence.clear()
        syncedDirectories.clear()

        blockJournalMove.set(true)
        val failEntry = entry(".deleting_fail_${UUID.randomUUID()}", profileId = "prof_fail")
        assertTrue(repo.upsertRecoveryJournalEntry(failEntry).isFailure)
        assertEquals(listOf("atomic_move"), operationSequence)
        assertTrue("Directory sync must NOT be invoked when move failed", syncedDirectories.isEmpty())
        assertEquals("Existing valid journal must remain intact", previous, journalFile().readText(StandardCharsets.UTF_8))
    }

    // 10. Directory sync failure after atomic replacement is reported honestly as uncertain durability
    @Test
    fun test10_directorySyncFailureAfterReplace_reportedHonestly() {
        val repo = buildRepo()
        val item = entry(".deleting_sync_fail_${UUID.randomUUID()}")
        failDirectorySync.set(true)

        val result = repo.upsertRecoveryJournalEntry(item)
        assertTrue("Must NOT claim full durability when dir sync fails", result.isFailure)
        val msg = result.exceptionOrNull()?.message.orEmpty()
        assertTrue(msg.contains("durability is uncertain", ignoreCase = true))
        assertTrue("pendingRecoveryIssues must NOT advance when sync failed", repo.pendingRecoveryIssues.value.isEmpty())
    }

    // 11. Directory sync failure after journal deletion is reported honestly
    @Test
    fun test11_directorySyncFailureAfterDeletion_reportedHonestly() {
        val repo = buildRepo()
        val item = entry(".deleting_del_sync_fail_${UUID.randomUUID()}")
        assertTrue(repo.upsertRecoveryJournalEntry(item).isSuccess)
        assertTrue(journalFile().exists())

        failDirectorySync.set(true)
        val result = repo.removeRecoveryJournalEntry(item.stagedName)
        assertTrue("Journal deletion with failed dir sync must report failure", result.isFailure)
        val msg = result.exceptionOrNull()?.message.orEmpty()
        assertTrue(msg.contains("deletion", ignoreCase = true))
        assertTrue(msg.contains("durability is uncertain", ignoreCase = true))
        assertEquals(
            "pendingRecoveryIssues must NOT clear when delete dir sync failed",
            listOf(item.stagedName),
            repo.pendingRecoveryIssues.value.map { it.stagedName }
        )
    }
}
