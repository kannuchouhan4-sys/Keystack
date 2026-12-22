package com.example

import android.content.Context
import android.net.Uri
import androidx.room.Room
import androidx.room.withTransaction
import androidx.test.core.app.ApplicationProvider
import com.example.backup.BackupCancellationResult
import com.example.data.local.KeyStackDatabase
import com.example.domain.auth.LocalUnlockResult
import com.example.domain.auth.ProfileAuthRepository
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.vault.DeletionRestoreOutcome
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentType
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.domain.vault.PickedDocumentDraft
import com.example.domain.vault.ProfileDeletionResult
import com.example.security.HardwareSecurityLevel
import com.example.security.JceMasterKeyCipher
import com.example.security.JcePinHardwareKeyCipher
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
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

/**
 * Milestone 9.1.1 regression suite verifying explicit verified cancellation rollback,
 * durable non-sensitive recovery journaling, and conservative startup recovery for
 * interrupted profile deletions and document tombstones.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone911CancellationRecoveryTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var vaultRootDir: File
    private lateinit var viewerCacheDir: File
    private lateinit var db: KeyStackDatabase
    private lateinit var masterKey: ByteArray
    private lateinit var hwCipher: JcePinHardwareKeyCipher
    private lateinit var keyManager: ProfileKeyManager
    private lateinit var authRepo: ProfileAuthRepository
    private lateinit var docRepo: EncryptedDocumentRepository

    private val cancelDuringTx = AtomicBoolean(false)
    private val failRestoreRename = AtomicBoolean(false)
    private val blockFileDelete = AtomicBoolean(false)
    private val deletedHwKeys = mutableListOf<String>()

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m911_cancel_recovery_${System.nanoTime()}").apply { mkdirs() }
        vaultRootDir = File(tempRoot, "encrypted_vault").apply { mkdirs() }
        viewerCacheDir = File(tempRoot, "secure_viewer_cache").apply { mkdirs() }
        masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        hwCipher = JcePinHardwareKeyCipher(HardwareSecurityLevel.TEE)
        cancelDuringTx.set(false)
        failRestoreRename.set(false)
        blockFileDelete.set(false)
        deletedHwKeys.clear()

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
            onCancelProfileBackups = { BackupCancellationResult(cancelled = true) },
            fileDeleter = { f -> if (blockFileDelete.get()) false else f.delete() },
            fileRenamer = { src, dst ->
                val isRestore = src.name.startsWith(EncryptedDocumentRepository.STAGED_PROFILE_PREFIX) ||
                    src.name.endsWith(EncryptedDocumentRepository.TOMBSTONE_SUFFIX)
                if (isRestore && failRestoreRename.get()) false else src.renameTo(dst)
            },
            transactionRunner = { block ->
                if (cancelDuringTx.get()) {
                    throw CancellationException("Simulated cancellation during Room transaction")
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

    private fun profileDir(profileId: String): File =
        File(vaultRootDir, profileId.replace(Regex("[^A-Za-z0-9_-]"), "_"))

    // 1. Profile deletion cancellation successfully restores staged directory & propagates CancellationException
    @Test
    fun test01_profileDeletionCancellation_restoresStagedDirectoryAndPropagates() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Cancel", "Restore"), "112233".toCharArray()).getOrThrow()
        val doc = saveDoc(reg.profileId, "Passport", "ENCRYPTED_DATA_V911")
        val entity = requireNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        val origFile = File(profileDir(reg.profileId), entity.encryptedFileName)
        val origBytes = origFile.readBytes()

        cancelDuringTx.set(true)
        var sawCancellation = false
        try {
            docRepo.deleteProfileWithReport(reg.profileId)
        } catch (_: CancellationException) {
            sawCancellation = true
        }

        assertTrue("CancellationException MUST propagate", sawCancellation)
        assertNotNull("Profile row must stay intact", db.profileDao().getProfileById(reg.profileId))
        assertTrue("Original encrypted file must be restored", origFile.exists())
        assertTrue(origBytes.contentEquals(origFile.readBytes()))
        assertTrue("No staged directories should remain", docRepo.listOrphanedStagedDirectories().isEmpty())
        assertTrue("No unresolved recovery journal entries should remain", docRepo.readRecoveryJournal().isEmpty())
        assertFalse("Keys must NOT be removed on cancellation", deletedHwKeys.contains(reg.profileId))
    }

    // 2. Profile restoration failure preserves staged directory, DB row, keys & records durable journal entry
    @Test
    fun test02_profileRestorationFailure_preservesStagedDirRowKeysAndRecordsJournal() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Private", "SensitiveName"), "223344".toCharArray()).getOrThrow()
        saveDoc(reg.profileId, "SecretTaxDoc")

        cancelDuringTx.set(true)
        failRestoreRename.set(true)
        var sawCancellation = false
        try {
            docRepo.deleteProfileWithReport(reg.profileId)
        } catch (_: CancellationException) {
            sawCancellation = true
        }

        assertTrue("CancellationException MUST still propagate when rollback fails", sawCancellation)
        assertNotNull("Profile row must remain intact", db.profileDao().getProfileById(reg.profileId))
        assertFalse("Profile keys must remain intact", deletedHwKeys.contains(reg.profileId))
        val staged = docRepo.listOrphanedStagedDirectories()
        assertEquals("Staged directory must be preserved", 1, staged.size)
        assertFalse("Original directory should still be absent", profileDir(reg.profileId).exists())

        val journal = docRepo.readRecoveryJournal()
        assertEquals(1, journal.size)
        assertEquals(reg.profileId, journal.first().profileId)
        assertEquals(staged.first().name, journal.first().stagedName)
        assertEquals(EncryptedDocumentRepository.RECOVERY_STATUS_RESTORE_FAILED, journal.first().status)
        // Verify no sensitive profile/document names leaked into journal file
        val journalRaw = File(vaultRootDir, EncryptedDocumentRepository.DELETION_RECOVERY_JOURNAL_NAME).readText()
        assertFalse(journalRaw.contains("SensitiveName"))
        assertFalse(journalRaw.contains("SecretTaxDoc"))
    }

    // 3. Profile restoration never overwrites an existing profile directory
    @Test
    fun test03_profileRestoration_neverOverwritesExistingDirectory() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Safe", "NoOverwrite"), "334455".toCharArray()).getOrThrow()
        val origDir = profileDir(reg.profileId).apply { mkdirs() }
        val existingFile = File(origDir, "live.enc").apply { writeText("LIVE_DATA") }
        val stagedDir = File(vaultRootDir, "${EncryptedDocumentRepository.STAGED_PROFILE_PREFIX}${reg.profileId}_${UUID.randomUUID()}").apply { mkdirs() }
        val stagedFile = File(stagedDir, "staged.enc").apply { writeText("STAGED_DATA") }

        val outcome = docRepo.restoreStagedDirectoryIfNeeded(stagedDir, origDir)
        assertTrue(outcome is DeletionRestoreOutcome.SkippedTargetExists)
        assertTrue(existingFile.exists())
        assertEquals("LIVE_DATA", existingFile.readText())
        assertTrue(stagedFile.exists())
        assertEquals("STAGED_DATA", stagedFile.readText())
    }

    // 4. Startup recovery restores a valid interrupted profile deletion and clears its journal entry
    @Test
    fun test04_startupRecovery_restoresValidInterruptedProfileDeletion() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Recover", "Me"), "445566".toCharArray()).getOrThrow()
        val doc = saveDoc(reg.profileId, "ImportantDoc", "RECOVERABLE_PAYLOAD")
        val entity = requireNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))

        // Simulate cancellation where rollback initially failed (leaves staged dir + journal entry).
        cancelDuringTx.set(true)
        failRestoreRename.set(true)
        try {
            docRepo.deleteProfileWithReport(reg.profileId)
        } catch (_: CancellationException) {
            // Expected
        }
        assertEquals(1, docRepo.listOrphanedStagedDirectories().size)
        assertEquals(1, docRepo.readRecoveryJournal().size)

        // Simulate app restart where rename works again.
        cancelDuringTx.set(false)
        failRestoreRename.set(false)
        val report = docRepo.recoverInterruptedDeletions()
        assertEquals(listOf(reg.profileId), report.restoredProfiles)
        assertTrue(report.unresolvedEntries.isEmpty())
        assertTrue(docRepo.listOrphanedStagedDirectories().isEmpty())
        assertTrue(docRepo.readRecoveryJournal().isEmpty())
        assertTrue(File(profileDir(reg.profileId), entity.encryptedFileName).exists())

        // Verify profile remains genuinely unlockable and readable.
        assertTrue(authRepo.unlockWithSecret(reg.profileId, "445566".toCharArray()) is LocalUnlockResult.Unlocked)
        assertEquals("ImportantDoc", docRepo.getDecryptedDocument(reg.profileId, doc.id).getOrThrow().name)
    }

    // 5. Startup recovery leaves ambiguous or unparseable staged directories untouched
    @Test
    fun test05_startupRecovery_leavesAmbiguousStagedDirectoriesUntouched() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Multi", "Staged"), "556677".toCharArray()).getOrThrow()
        val safe = reg.profileId.replace(Regex("[^A-Za-z0-9_-]"), "_")
        // Remove active dir so ambiguity (NOT target existence) is what blocks restoration.
        profileDir(reg.profileId).deleteRecursively()

        val staged1 = File(vaultRootDir, ".deleting_${safe}_${UUID.randomUUID()}").apply {
            mkdirs()
            File(this, "a.enc").writeText("A")
        }
        val staged2 = File(vaultRootDir, ".deleting_${safe}_${UUID.randomUUID()}").apply {
            mkdirs()
            File(this, "b.enc").writeText("B")
        }
        val weird = File(vaultRootDir, ".deleting_corrupted_name_no_uuid").apply {
            mkdirs()
            File(this, "c.enc").writeText("C")
        }

        val report = docRepo.recoverInterruptedDeletions()
        assertTrue(report.restoredProfiles.isEmpty())
        assertEquals(3, report.unresolvedEntries.size)
        assertTrue(staged1.exists() && staged2.exists() && weird.exists())
        assertTrue(report.unresolvedEntries.all { it.status == EncryptedDocumentRepository.RECOVERY_STATUS_NEEDS_INSPECTION })
    }

    // 6. Document deletion cancellation restores its tombstone and propagates CancellationException
    @Test
    fun test06_documentDeletionCancellation_restoresTombstoneAndPropagates() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Doc", "Cancel"), "667788".toCharArray()).getOrThrow()
        val doc = saveDoc(reg.profileId, "Lease", "LEASE_BYTES")
        val entity = requireNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        val origFile = File(profileDir(reg.profileId), entity.encryptedFileName)
        val origBytes = origFile.readBytes()

        cancelDuringTx.set(true)
        var sawCancellation = false
        try {
            docRepo.deleteDocument(reg.profileId, doc.id)
        } catch (_: CancellationException) {
            sawCancellation = true
        }

        assertTrue("CancellationException MUST propagate", sawCancellation)
        assertNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        assertTrue("Original encrypted file must be restored", origFile.exists())
        assertTrue(origBytes.contentEquals(origFile.readBytes()))
        assertTrue(docRepo.listOrphanedDocumentTombstones(reg.profileId).isEmpty())
        assertTrue(docRepo.readRecoveryJournal().isEmpty())
    }

    // 7. Document restoration failure preserves tombstone, Room record, and prevents generic temp cleanup
    @Test
    fun test07_documentRestorationFailure_preservesTombstoneAndRoomRecord() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Doc", "RestoreFail"), "778899".toCharArray()).getOrThrow()
        val doc = saveDoc(reg.profileId, "SensitiveContract", "CONTRACT_BYTES")
        val entity = requireNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        val origFile = File(profileDir(reg.profileId), entity.encryptedFileName)

        cancelDuringTx.set(true)
        failRestoreRename.set(true)
        var sawCancellation = false
        try {
            docRepo.deleteDocument(reg.profileId, doc.id)
        } catch (_: CancellationException) {
            sawCancellation = true
        }

        assertTrue(sawCancellation)
        assertNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        assertFalse(origFile.exists())
        val tombstones = docRepo.listOrphanedDocumentTombstones(reg.profileId)
        assertEquals(1, tombstones.size)

        // Generic temp cleanup must NEVER delete deletion tombstones or recovery journal!
        docRepo.cleanupOrphanedTempFiles()
        assertTrue("Tombstone must survive generic cleanup", tombstones.first().exists())
        val journal = docRepo.readRecoveryJournal()
        assertEquals(1, journal.size)
        assertEquals(doc.id, journal.first().documentId)
        assertFalse(journal.first().detail.contains("SensitiveContract"))
    }

    // 8. Startup recovery safely restores an interrupted document tombstone
    @Test
    fun test08_startupRecovery_restoresInterruptedDocumentTombstone() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Doc", "Startup"), "889900".toCharArray()).getOrThrow()
        val doc = saveDoc(reg.profileId, "Visa", "VISA_PAYLOAD")
        val entity = requireNotNull(db.documentDao().getDocumentForProfile(reg.profileId, doc.id))
        val origFile = File(profileDir(reg.profileId), entity.encryptedFileName)

        cancelDuringTx.set(true)
        failRestoreRename.set(true)
        try {
            docRepo.deleteDocument(reg.profileId, doc.id)
        } catch (_: CancellationException) {
            // Expected
        }
        assertFalse(origFile.exists())
        assertEquals(1, docRepo.listOrphanedDocumentTombstones(reg.profileId).size)

        cancelDuringTx.set(false)
        failRestoreRename.set(false)
        val report = docRepo.recoverInterruptedDeletions()
        assertEquals(listOf(doc.id), report.restoredDocuments)
        assertTrue(report.unresolvedEntries.isEmpty())
        assertTrue(origFile.exists())
        assertTrue(docRepo.listOrphanedDocumentTombstones(reg.profileId).isEmpty())
        assertTrue(docRepo.readRecoveryJournal().isEmpty())
        assertEquals("Visa", docRepo.getDecryptedDocument(reg.profileId, doc.id).getOrThrow().name)
    }

    // 9. Already-committed profile deletion is never rolled back or automatically deleted by startup recovery
    @Test
    fun test09_committedProfileDeletion_neverRolledBackOrAutoDeleted() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Committed", "Orphan"), "990011".toCharArray()).getOrThrow()
        saveDoc(reg.profileId, "PostCommitDoc")

        // Commit DB deletion while forcing post-commit staged-file delete failure.
        blockFileDelete.set(true)
        val result = docRepo.deleteProfileWithReport(reg.profileId)
        assertTrue(result is ProfileDeletionResult.PartialFailure)
        assertTrue((result as ProfileDeletionResult.PartialFailure).orphanedEncryptedFilesRemain)
        assertNull(db.profileDao().getProfileById(reg.profileId))
        val orphanDirs = docRepo.listOrphanedStagedDirectories()
        assertEquals(1, orphanDirs.size)

        // Running startup recovery must NOT restore OR auto-delete the committed orphan directory.
        blockFileDelete.set(false)
        val report = docRepo.recoverInterruptedDeletions()
        assertTrue(report.restoredProfiles.isEmpty())
        assertFalse("Committed profile dir must NOT be restored", profileDir(reg.profileId).exists())
        assertTrue("Committed orphan dir must NOT be silently auto-deleted", orphanDirs.first().exists())
        assertEquals(1, report.unresolvedEntries.size)
        assertEquals(EncryptedDocumentRepository.RECOVERY_STATUS_ORPHANED_POST_COMMIT, report.unresolvedEntries.first().status)
    }
}
