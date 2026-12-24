package com.example.domain.vault

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.Base64
import androidx.room.withTransaction
import com.example.backup.BackupCancellationResult
import com.example.backup.BackupCrypto
import com.example.data.local.DocumentDao
import com.example.data.local.EncryptedDocumentEntity
import com.example.data.local.KeyStackDatabase
import com.example.data.local.ProfileDao
import com.example.security.AndroidKeystoreMasterKeyCipher
import com.example.security.BiometricKeyDeletionResult
import com.example.security.BiometricKeyHelper
import com.example.security.MasterKeyCipher
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoEngine
import com.example.security.VaultCryptoException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.CopyOption
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import kotlin.coroutines.coroutineContext
import org.json.JSONObject

/**
 * Metadata extracted from an Android Storage Access Framework picker URI before importing.
 */
data class PickedDocumentDraft(
    val uri: Uri,
    val displayName: String,
    val mimeType: String,
    val sizeBytes: Long?
)

data class DecryptedViewerFile(
    val file: File,
    val mimeType: String,
    val displayName: String,
    val documentName: String
)

sealed interface ProfileDeletionResult {
    data class Success(val profileId: String) : ProfileDeletionResult
    data class PartialFailure(
        val profileId: String,
        val completedSteps: List<String>,
        val failedSteps: List<String>,
        val message: String,
        val orphanedEncryptedFilesRemain: Boolean = false
    ) : ProfileDeletionResult
    data class Failure(val message: String) : ProfileDeletionResult
}

sealed interface DeletionRestoreOutcome {
    data object NotNeeded : DeletionRestoreOutcome
    data class Restored(val targetPath: String) : DeletionRestoreOutcome
    data class SkippedTargetExists(val stagedPath: String, val targetPath: String) : DeletionRestoreOutcome
    data class Failed(val stagedPath: String, val targetPath: String, val reason: String) : DeletionRestoreOutcome
}

/**
 * Non-sensitive durable record identifying an unresolved interrupted deletion artifact.
 * Never contains personal names, document names, emails, keys, PINs, or plaintext metadata.
 */
data class DeletionRecoveryEntry(
    val kind: String,
    val profileId: String,
    val documentId: String? = null,
    val stagedName: String,
    val expectedOriginalName: String,
    val status: String,
    val detail: String,
    val recordedAtMillis: Long = System.currentTimeMillis()
)

data class DeletionRecoveryReport(
    val restoredProfiles: List<String> = emptyList(),
    val restoredDocuments: List<String> = emptyList(),
    val unresolvedEntries: List<DeletionRecoveryEntry> = emptyList()
)

/**
 * Repository contract for encrypted local document persistence and per-profile isolation.
 */
interface DocumentRepository {
    val activeProfileId: StateFlow<String>
    val recentActivity: StateFlow<List<VaultActivityEntry>>

    fun observeProfiles(): Flow<List<VaultProfileSummary>>
    fun observeDocuments(profileId: String): Flow<List<VaultDocument>>

    suspend fun ensureInitialized(defaultProfileLabel: String = "Personal")
    suspend fun createProfile(label: String): Result<VaultProfileSummary>
    suspend fun switchProfile(profileId: String): Result<Unit>
    fun selectAlreadyUnlockedProfile(profileId: String)
    suspend fun deleteProfile(profileId: String): Result<Unit>
    suspend fun deleteProfileWithReport(profileId: String): ProfileDeletionResult {
        return deleteProfile(profileId).fold(
            onSuccess = { ProfileDeletionResult.Success(profileId) },
            onFailure = { ProfileDeletionResult.Failure(it.message ?: "Could not delete profile.") }
        )
    }

    suspend fun importAndSaveDocument(
        profileId: String,
        name: String,
        category: DocumentCategory,
        type: DocumentType,
        documentNumber: String,
        issueDateMillis: Long?,
        expiryDateMillis: Long?,
        notes: String,
        contentResolver: ContentResolver,
        attachment: PickedDocumentDraft
    ): Result<VaultDocument>

    suspend fun importAndSaveStagedDocument(
        profileId: String,
        name: String,
        category: DocumentCategory,
        type: DocumentType,
        documentNumber: String,
        issueDateMillis: Long?,
        expiryDateMillis: Long?,
        notes: String,
        stagedEncryptedFile: File,
        attachment: StagedDraftAttachment
    ): Result<VaultDocument> = Result.failure(
        UnsupportedOperationException("Staged draft import is not supported by this repository.")
    )

    suspend fun updateDocumentMetadata(
        profileId: String,
        documentId: String,
        name: String,
        category: DocumentCategory,
        type: DocumentType,
        documentNumber: String,
        issueDateMillis: Long?,
        expiryDateMillis: Long?,
        notes: String
    ): Result<VaultDocument>

    suspend fun getDecryptedDocument(profileId: String, documentId: String): Result<VaultDocument>

    suspend fun decryptForViewing(profileId: String, documentId: String): Result<DecryptedViewerFile>

    suspend fun deleteDocument(profileId: String, documentId: String): Result<Unit>

    fun clearRecentActivity()
    fun cleanupViewerCache()
    fun cleanupOrphanedTempFiles()
}

/**
 * Production Milestone 4 repository backed by Room + Android Keystore + AES-256-GCM.
 *
 * - Encrypted files live inside `filesDir/encrypted_vault/<profileId>/<randomUuid>.enc`
 * - Atomic temporary `.tmp` writes are deleted immediately if encryption or DB insert fails.
 * - Temporary plaintext files for PDF/image viewing live strictly inside `cacheDir/secure_viewer_cache/`
 *   and are wiped on viewer close, app launch, and app shutdown.
 */
class EncryptedDocumentRepository(
    private val profileDao: ProfileDao,
    private val documentDao: DocumentDao,
    private val keyManager: ProfileKeyManager,
    private val vaultRootDir: File,
    private val viewerCacheDir: File,
    private val database: KeyStackDatabase? = null,
    private val onDeleteHardwarePinKey: (String) -> Unit = {},
    private val onDeleteBiometricKey: (String) -> BiometricKeyDeletionResult = BiometricKeyHelper::deleteBiometricKey,
    private val onCancelProfileBackups: suspend (String) -> BackupCancellationResult = {
        BackupCancellationResult(cancelled = true)
    },
    private val fileDeleter: (File) -> Boolean = { file -> file.delete() },
    private val fileRenamer: (File, File) -> Boolean = { src, dst -> src.renameTo(dst) },
    private val journalFileMover: (source: File, target: File) -> Unit = ::atomicReplaceJournalFile,
    private val journalDirectorySyncer: (directory: File) -> Unit = ::syncDirectoryOrThrow,
    private val transactionRunner: suspend (suspend () -> Unit) -> Unit = { block ->
        if (database != null) {
            database.withTransaction { block() }
        } else {
            block()
        }
    },
    private val onRecoverInterruptedRestores: (suspend () -> Unit)? = null
) : DocumentRepository {

    private val _activeProfileId = MutableStateFlow(ProfileKeyManager.DEFAULT_PROFILE_ID)
    override val activeProfileId: StateFlow<String> = _activeProfileId.asStateFlow()

    private val _recentActivity = MutableStateFlow<List<VaultActivityEntry>>(emptyList())
    override val recentActivity: StateFlow<List<VaultActivityEntry>> = _recentActivity.asStateFlow()

    private val _pendingRecoveryIssues = MutableStateFlow<List<DeletionRecoveryEntry>>(emptyList())
    val pendingRecoveryIssues: StateFlow<List<DeletionRecoveryEntry>> = _pendingRecoveryIssues.asStateFlow()

    private val _inMemoryRecoveryWarnings = MutableStateFlow<List<DeletionRecoveryEntry>>(emptyList())
    val inMemoryRecoveryWarnings: StateFlow<List<DeletionRecoveryEntry>> = _inMemoryRecoveryWarnings.asStateFlow()

    override fun observeProfiles(): Flow<List<VaultProfileSummary>> =
        profileDao.observeProfiles().map { entities ->
            entities.map {
                VaultProfileSummary(
                    profileId = it.profileId,
                    displayLabel = it.displayLabel,
                    createdAtMillis = it.createdAtMillis,
                    lastActiveAtMillis = it.lastActiveAtMillis
                )
            }
        }

    override fun observeDocuments(profileId: String): Flow<List<VaultDocument>> =
        documentDao.observeDocumentsForProfile(profileId).map { entities ->
            if (!keyManager.isProfileUnlocked(profileId) &&
                profileDao.getProfileById(profileId)?.isSecurityConfigured == true
            ) {
                emptyList()
            } else {
                withContext(Dispatchers.IO) {
                    entities.map { entity -> decryptEntitySafely(entity) }
                }
            }
        }

    override suspend fun ensureInitialized(defaultProfileLabel: String) = withContext(Dispatchers.IO) {
        onRecoverInterruptedRestores?.invoke()
        recoverInterruptedDeletions()
        cleanupOrphanedTempFiles()
        cleanupViewerCache()
        val existing = profileDao.getAllProfiles().firstOrNull()
        if (existing != null) {
            _activeProfileId.value = existing.profileId
        }
    }

    override suspend fun createProfile(label: String): Result<VaultProfileSummary> = withContext(Dispatchers.IO) {
        try {
            val clean = label.trim()
            if (clean.isEmpty()) {
                return@withContext Result.failure(IllegalArgumentException("Profile name is required."))
            }
            val entity = keyManager.createProfile(clean)
            profileDao.updateLastActive(entity.profileId, System.currentTimeMillis())
            _activeProfileId.value = entity.profileId
            Result.success(
                VaultProfileSummary(
                    profileId = entity.profileId,
                    displayLabel = entity.displayLabel,
                    createdAtMillis = entity.createdAtMillis,
                    lastActiveAtMillis = entity.lastActiveAtMillis
                )
            )
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    override suspend fun switchProfile(profileId: String): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            val target = profileDao.getProfileById(profileId)
                ?: return@withContext Result.failure(IllegalArgumentException("Profile not found."))
            // Switching profiles always locks and zeroes the previous session DEK
            keyManager.lockAll()
            _recentActivity.value = emptyList()
            profileDao.updateLastActive(target.profileId, System.currentTimeMillis())
            _activeProfileId.value = target.profileId
            Result.success(Unit)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    override fun clearRecentActivity() {
        _recentActivity.value = emptyList()
    }

    override fun selectAlreadyUnlockedProfile(profileId: String) {
        if (keyManager.isProfileUnlocked(profileId)) {
            _activeProfileId.value = profileId
        }
    }

    override suspend fun deleteProfile(profileId: String): Result<Unit> =
        when (val result = deleteProfileWithReport(profileId)) {
            is ProfileDeletionResult.Success -> Result.success(Unit)
            is ProfileDeletionResult.PartialFailure -> Result.failure(IOException(result.message))
            is ProfileDeletionResult.Failure -> Result.failure(IOException(result.message))
        }

    /**
     * Deletes a single profile via a recoverable two-phase sequence:
     * 1. Verify profile exists.
     * 2. Lock profile and clear sensitive in-memory state.
     * 3. Cancel and confirm cancellation of all profile-specific backup work (prerequisite).
     * 4. Move the profile's encrypted directory to a same-filesystem staging folder.
     * 5. Delete profile and cascading child rows (`documents`, `credentials`, `backup_state`,
     *    `pending_remote_uploads`) inside a Room transaction.
     * 6. If the Room transaction fails, restore the staged directory to its original location
     *    and preserve the profile row and all keys.
     * 7. Only after the Room transaction commits, permanently delete staged encrypted files and
     *    remove profile-specific biometric and hardware PIN keys.
     *
     * HONEST FAILURE SEMANTICS:
     * - Backup cancellation failure halts deletion before touching any files or DB rows.
     * - Staging failure preserves the original profile directory, DB row, and keys.
     * - Post-commit file cleanup failure explicitly sets `orphanedEncryptedFilesRemain = true`
     *   and never falsely claims the profile is recoverable.
     * - Does NOT claim secure physical erasure from flash storage.
     * - Never touches another profile or the user's Supabase account.
     */
    override suspend fun deleteProfileWithReport(profileId: String): ProfileDeletionResult =
        withContext(Dispatchers.IO) {
            val completedSteps = mutableListOf<String>()
            val failedSteps = mutableListOf<String>()

            // 1. Verify profile exists.
            val existing = profileDao.getProfileById(profileId)
                ?: return@withContext ProfileDeletionResult.Failure("Profile not found.")

            // 2. Lock profile and clear in-memory sensitive state.
            keyManager.lockProfile(existing.profileId)
            _recentActivity.value = emptyList()
            completedSteps += "Locked profile and cleared in-memory keys"

            // 3. Prerequisite: cancel and verify cancellation of all profile-specific backup work.
            val cancellationResult = try {
                onCancelProfileBackups(existing.profileId)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                BackupCancellationResult(
                    cancelled = false,
                    errorMessage = e.message ?: "Failed to cancel scheduled background backups."
                )
            }
            if (!cancellationResult.cancelled) {
                val reason = cancellationResult.errorMessage
                    ?: if (cancellationResult.remainingWorkNames.isNotEmpty()) {
                        "Active backup work remains: ${cancellationResult.remainingWorkNames.joinToString(", ")}"
                    } else {
                        "Backup cancellation could not be confirmed."
                    }
                return@withContext ProfileDeletionResult.Failure(
                    "Profile deletion stopped before removing any data because scheduled backup cancellation could not be confirmed. $reason"
                )
            }
            completedSteps += "Cancelled and verified scheduled background backups"

            // 4. Move encrypted profile directory to a same-filesystem staging folder.
            val profileDir = profileStorageDir(existing.profileId)
            val safeFolder = sanitizeProfileFolder(existing.profileId)
            var stagedDir: File? = null
            if (profileDir.exists()) {
                val candidateStage = File(vaultRootDir, "$STAGED_PROFILE_PREFIX${safeFolder}_${UUID.randomUUID()}")
                val parentOk = vaultRootDir.exists() || vaultRootDir.mkdirs()
                val staged = parentOk && runCatching { fileRenamer(profileDir, candidateStage) }.getOrDefault(false)
                if (!staged || profileDir.exists() || !candidateStage.exists()) {
                    return@withContext ProfileDeletionResult.PartialFailure(
                        profileId = existing.profileId,
                        completedSteps = completedSteps,
                        failedSteps = listOf("Could not stage encrypted profile directory for deletion"),
                        message = "Deletion stopped before database removal because encrypted profile files could not be staged. Your profile record, keys, and original files remain intact.",
                        orphanedEncryptedFilesRemain = false
                    )
                }
                stagedDir = candidateStage
                completedSteps += "Staged encrypted profile directory for recoverable deletion"
            }

            // 5. Delete profile and cascading records inside a Room transaction.
            try {
                transactionRunner {
                    profileDao.deleteProfileById(existing.profileId)
                }
                completedSteps += "Removed profile, documents, credentials, and backup records in database transaction"
            } catch (ce: CancellationException) {
                withContext(NonCancellable) {
                    val outcome = restoreStagedDirectoryIfNeeded(stagedDir, profileDir)
                    recordProfileRestoreOutcome(existing.profileId, stagedDir, profileDir, outcome)
                }
                throw ce
            } catch (e: Exception) {
                // 6. Roll back staged directory when Room transaction fails.
                if (stagedDir != null && stagedDir.exists()) {
                    when (val outcome = restoreStagedDirectoryIfNeeded(stagedDir, profileDir)) {
                        is DeletionRestoreOutcome.Restored -> {
                            removeRecoveryJournalEntry(stagedDir.name)
                            return@withContext ProfileDeletionResult.PartialFailure(
                                profileId = existing.profileId,
                                completedSteps = completedSteps,
                                failedSteps = listOf("Database deletion transaction failed; staged encrypted files were restored"),
                                message = "Database deletion failed (${e.message ?: "transaction error"}), so staged encrypted files were restored to their original location. Your profile record and keys remain intact.",
                                orphanedEncryptedFilesRemain = false
                            )
                        }
                        is DeletionRestoreOutcome.SkippedTargetExists -> {
                            recordProfileRestoreOutcome(existing.profileId, stagedDir, profileDir, outcome)
                            return@withContext ProfileDeletionResult.PartialFailure(
                                profileId = existing.profileId,
                                completedSteps = completedSteps,
                                failedSteps = listOf(
                                    "Database deletion transaction failed",
                                    "Staged directory could not overwrite existing profile directory (${stagedDir.name})"
                                ),
                                message = "Database deletion failed and staged encrypted files (${stagedDir.name}) were preserved without overwriting an existing profile directory. Manual inspection is required.",
                                orphanedEncryptedFilesRemain = true
                            )
                        }
                        is DeletionRestoreOutcome.Failed -> {
                            recordProfileRestoreOutcome(existing.profileId, stagedDir, profileDir, outcome)
                            return@withContext ProfileDeletionResult.PartialFailure(
                                profileId = existing.profileId,
                                completedSteps = completedSteps,
                                failedSteps = listOf(
                                    "Database deletion transaction failed",
                                    "Staged encrypted files could not be restored (${stagedDir.name})"
                                ),
                                message = "Database deletion failed and staged encrypted files could not be restored to their original location (${stagedDir.name}). Do not assume the profile is recoverable until staged files are restored.",
                                orphanedEncryptedFilesRemain = true
                            )
                        }
                        DeletionRestoreOutcome.NotNeeded -> Unit
                    }
                }
                return@withContext ProfileDeletionResult.PartialFailure(
                    profileId = existing.profileId,
                    completedSteps = completedSteps,
                    failedSteps = listOf("Database deletion transaction failed"),
                    message = "Database deletion failed (${e.message ?: "transaction error"}). Your profile record and keys remain intact.",
                    orphanedEncryptedFilesRemain = false
                )
            }

            // 7. Post-commit: permanently remove staged encrypted files.
            var orphanedFilesRemain = false
            if (stagedDir != null && stagedDir.exists()) {
                val entries = stagedDir.walkBottomUp().toList()
                for (entry in entries) {
                    if (entry.exists()) {
                        val deleted = runCatching { fileDeleter(entry) }.getOrDefault(false)
                        if (!deleted && entry.exists()) {
                            orphanedFilesRemain = true
                        }
                    }
                }
                if (orphanedFilesRemain || stagedDir.exists()) {
                    orphanedFilesRemain = true
                    failedSteps += "Orphaned staged encrypted files could not be deleted (${stagedDir.name})"
                } else {
                    completedSteps += "Deleted staged encrypted profile files (physical flash erasure not guaranteed)"
                }
            }

            // 8. Remove profile-specific biometric and hardware PIN keys AFTER DB deletion succeeds.
            when (val bioDeletion = onDeleteBiometricKey(existing.profileId)) {
                is BiometricKeyDeletionResult.Deleted ->
                    completedSteps += "Removed profile biometric key"
                is BiometricKeyDeletionResult.AlreadyAbsent ->
                    completedSteps += "No profile biometric key was present"
                is BiometricKeyDeletionResult.Failed ->
                    failedSteps += bioDeletion.safeMessage
            }

            try {
                onDeleteHardwarePinKey(existing.profileId)
                completedSteps += "Removed profile hardware PIN key"
            } catch (_: Exception) {
                failedSteps += "Could not remove profile hardware PIN key"
            }

            if (_activeProfileId.value == existing.profileId) {
                val nextProfile = profileDao.getAllProfiles().firstOrNull()
                _activeProfileId.value = nextProfile?.profileId ?: ""
            }

            if (failedSteps.isNotEmpty()) {
                val message = if (orphanedFilesRemain) {
                    "Profile records were deleted from the database, but orphaned encrypted files remain on disk (${stagedDir?.name.orEmpty()}). ${failedSteps.joinToString("; ")}. Physical flash-storage erasure is not guaranteed."
                } else {
                    "Profile records were deleted, but some post-commit cleanup steps failed: ${failedSteps.joinToString("; ")}."
                }
                ProfileDeletionResult.PartialFailure(
                    profileId = existing.profileId,
                    completedSteps = completedSteps,
                    failedSteps = failedSteps,
                    message = message,
                    orphanedEncryptedFilesRemain = orphanedFilesRemain
                )
            } else {
                ProfileDeletionResult.Success(existing.profileId)
            }
        }

    internal fun restoreStagedDirectoryIfNeeded(stagedDir: File?, originalDir: File): DeletionRestoreOutcome =
        restoreStagedEntry(stagedDir, originalDir)

    private fun restoreStagedEntry(stagedFile: File?, targetFile: File): DeletionRestoreOutcome {
        if (stagedFile == null || !stagedFile.exists()) {
            return DeletionRestoreOutcome.NotNeeded
        }
        if (targetFile.exists()) {
            return DeletionRestoreOutcome.SkippedTargetExists(
                stagedPath = stagedFile.name,
                targetPath = targetFile.name
            )
        }
        val renameResult = runCatching { fileRenamer(stagedFile, targetFile) }
        val renamed = renameResult.getOrDefault(false)
        val verified = renamed && !stagedFile.exists() && targetFile.exists()
        return if (verified) {
            DeletionRestoreOutcome.Restored(targetPath = targetFile.name)
        } else {
            val reason = renameResult.exceptionOrNull()?.message
                ?: when {
                    !renamed -> "Rename returned false"
                    stagedFile.exists() -> "Staged entry still exists after rename"
                    else -> "Original target does not exist after rename"
                }
            DeletionRestoreOutcome.Failed(
                stagedPath = stagedFile.name,
                targetPath = targetFile.name,
                reason = reason
            )
        }
    }

    private fun recordProfileRestoreOutcome(
        profileId: String,
        stagedDir: File?,
        originalDir: File,
        outcome: DeletionRestoreOutcome
    ) {
        if (stagedDir == null) return
        when (outcome) {
            is DeletionRestoreOutcome.Restored -> {
                removeRecoveryJournalEntry(stagedDir.name).onFailure { err ->
                    addInMemoryRecoveryWarning(
                        DeletionRecoveryEntry(
                            kind = RECOVERY_KIND_PROFILE_STAGED,
                            profileId = profileId,
                            stagedName = stagedDir.name,
                            expectedOriginalName = originalDir.name,
                            status = RECOVERY_STATUS_NEEDS_INSPECTION,
                            detail = "Staged profile directory was restored, but clearing the recovery journal failed: ${err.message ?: "storage error"}"
                        )
                    )
                }
            }
            is DeletionRestoreOutcome.SkippedTargetExists -> {
                val entry = DeletionRecoveryEntry(
                    kind = RECOVERY_KIND_PROFILE_STAGED,
                    profileId = profileId,
                    stagedName = stagedDir.name,
                    expectedOriginalName = originalDir.name,
                    status = RECOVERY_STATUS_NEEDS_INSPECTION,
                    detail = "Rollback skipped because original profile directory already exists."
                )
                upsertRecoveryJournalEntry(entry).onFailure { err ->
                    addInMemoryRecoveryWarning(
                        entry.copy(detail = "${entry.detail} (journal persistence failed: ${err.message ?: "storage error"})")
                    )
                }
            }
            is DeletionRestoreOutcome.Failed -> {
                val entry = DeletionRecoveryEntry(
                    kind = RECOVERY_KIND_PROFILE_STAGED,
                    profileId = profileId,
                    stagedName = stagedDir.name,
                    expectedOriginalName = originalDir.name,
                    status = RECOVERY_STATUS_RESTORE_FAILED,
                    detail = "Cancellation/error rollback failed: ${outcome.reason}"
                )
                upsertRecoveryJournalEntry(entry).onFailure { err ->
                    addInMemoryRecoveryWarning(
                        entry.copy(detail = "${entry.detail} (journal persistence failed: ${err.message ?: "storage error"})")
                    )
                }
            }
            DeletionRestoreOutcome.NotNeeded -> Unit
        }
    }

    private fun recordDocumentRestoreOutcome(
        profileId: String,
        documentId: String,
        tombstoneFile: File?,
        originalFile: File,
        outcome: DeletionRestoreOutcome
    ) {
        if (tombstoneFile == null) return
        when (outcome) {
            is DeletionRestoreOutcome.Restored -> {
                removeRecoveryJournalEntry(tombstoneFile.name).onFailure { err ->
                    addInMemoryRecoveryWarning(
                        DeletionRecoveryEntry(
                            kind = RECOVERY_KIND_DOCUMENT_TOMBSTONE,
                            profileId = profileId,
                            documentId = documentId,
                            stagedName = tombstoneFile.name,
                            expectedOriginalName = originalFile.name,
                            status = RECOVERY_STATUS_NEEDS_INSPECTION,
                            detail = "Document tombstone was restored, but clearing the recovery journal failed: ${err.message ?: "storage error"}"
                        )
                    )
                }
            }
            is DeletionRestoreOutcome.SkippedTargetExists -> {
                val entry = DeletionRecoveryEntry(
                    kind = RECOVERY_KIND_DOCUMENT_TOMBSTONE,
                    profileId = profileId,
                    documentId = documentId,
                    stagedName = tombstoneFile.name,
                    expectedOriginalName = originalFile.name,
                    status = RECOVERY_STATUS_NEEDS_INSPECTION,
                    detail = "Rollback skipped because original document file already exists."
                )
                upsertRecoveryJournalEntry(entry).onFailure { err ->
                    addInMemoryRecoveryWarning(
                        entry.copy(detail = "${entry.detail} (journal persistence failed: ${err.message ?: "storage error"})")
                    )
                }
            }
            is DeletionRestoreOutcome.Failed -> {
                val entry = DeletionRecoveryEntry(
                    kind = RECOVERY_KIND_DOCUMENT_TOMBSTONE,
                    profileId = profileId,
                    documentId = documentId,
                    stagedName = tombstoneFile.name,
                    expectedOriginalName = originalFile.name,
                    status = RECOVERY_STATUS_RESTORE_FAILED,
                    detail = "Document tombstone rollback failed: ${outcome.reason}"
                )
                upsertRecoveryJournalEntry(entry).onFailure { err ->
                    addInMemoryRecoveryWarning(
                        entry.copy(detail = "${entry.detail} (journal persistence failed: ${err.message ?: "storage error"})")
                    )
                }
            }
            DeletionRestoreOutcome.NotNeeded -> Unit
        }
    }

    override suspend fun importAndSaveDocument(
        profileId: String,
        name: String,
        category: DocumentCategory,
        type: DocumentType,
        documentNumber: String,
        issueDateMillis: Long?,
        expiryDateMillis: Long?,
        notes: String,
        contentResolver: ContentResolver,
        attachment: PickedDocumentDraft
    ): Result<VaultDocument> = withContext(Dispatchers.IO) {
        val documentId = UUID.randomUUID().toString()
        val encryptedFileName = "${UUID.randomUUID()}.enc"
        val profileDir = profileStorageDir(profileId)
        var tempEncryptedFile: File? = null
        var finalEncryptedFile: File? = null
        var finalFileInstalledByUs = false

        try {
            if (!isSupportedMimeType(attachment.mimeType)) {
                return@withContext Result.failure(
                    IOException("Unsupported file format (${attachment.mimeType}). Please select a PDF or image.")
                )
            }
            if (attachment.sizeBytes != null && attachment.sizeBytes > VaultStorageNotices.MAX_IMPORT_SIZE_BYTES) {
                return@withContext Result.failure(
                    IOException("File exceeds the 100 MB import limit.")
                )
            }
            if (!profileDir.exists() && !profileDir.mkdirs()) {
                return@withContext Result.failure(IOException("Unable to create private vault directory."))
            }

            val tmpFile = File(profileDir, "${UUID.randomUUID()}.tmp")
            val destFile = File(profileDir, encryptedFileName)
            tempEncryptedFile = tmpFile
            finalEncryptedFile = destFile

            val originalPlaintextSizeBytes: Long = keyManager.withProfileKey(profileId) { dek ->
                val inputStream = contentResolver.openInputStream(attachment.uri)
                    ?: throw IOException("Selected file is missing or permission was revoked.")
                inputStream.use { input ->
                    FileOutputStream(tmpFile).use { output ->
                        val written = VaultCryptoEngine.encryptStream(
                            keyBytes = dek,
                            input = input,
                            output = output,
                            profileId = profileId,
                            documentId = documentId
                        )
                        output.flush()
                        output.fd.sync()
                        written
                    }
                }
            }

            if (originalPlaintextSizeBytes <= 0L) {
                throw IOException("Selected file is empty.")
            }
            if (originalPlaintextSizeBytes > VaultStorageNotices.MAX_IMPORT_SIZE_BYTES) {
                throw IOException("File exceeds the 100 MB import limit.")
            }

            val callerContext = coroutineContext
            installEncryptedFileDurably(
                sourceTempFile = tmpFile,
                destFile = destFile,
                parentDir = profileDir,
                renamer = fileRenamer,
                deleter = fileDeleter,
                directorySyncer = journalDirectorySyncer,
                checkCancelled = { callerContext.ensureActive() }
            )
            finalFileInstalledByUs = true
            tempEncryptedFile = null

            val now = System.currentTimeMillis()
            val domainAttachment = DocumentAttachment(
                displayName = attachment.displayName,
                mimeType = attachment.mimeType,
                sizeBytes = originalPlaintextSizeBytes,
                encryptedFileName = encryptedFileName
            )
            val metadataJson = serializeMetadata(
                name = name,
                category = category,
                type = type,
                documentNumber = documentNumber,
                issueDateMillis = issueDateMillis,
                expiryDateMillis = expiryDateMillis,
                notes = notes,
                attachment = domainAttachment
            )
            val plaintextMetadataBytes = metadataJson.toByteArray(StandardCharsets.UTF_8)
            val encryptedMetadataBytes = try {
                keyManager.withProfileKey(profileId) { dek ->
                    VaultCryptoEngine.encryptBytes(
                        keyBytes = dek,
                        plaintext = plaintextMetadataBytes,
                        associatedData = VaultCryptoEngine.metadataAad(profileId, documentId)
                    )
                }
            } finally {
                plaintextMetadataBytes.fill(0)
            }

            val entity = EncryptedDocumentEntity(
                documentId = documentId,
                profileId = profileId,
                encryptedMetadataBase64 = Base64.encodeToString(encryptedMetadataBytes, Base64.NO_WRAP),
                encryptedFileName = encryptedFileName,
                createdAtMillis = now,
                updatedAtMillis = now,
                encryptionVersion = VaultCryptoEngine.ENCRYPTION_VERSION
            )

            documentDao.upsertDocument(entity)

            val savedDoc = VaultDocument(
                id = documentId,
                profileId = profileId,
                name = name,
                category = category,
                type = type,
                documentNumber = documentNumber,
                issueDateMillis = issueDateMillis,
                expiryDateMillis = expiryDateMillis,
                notes = notes,
                attachment = domainAttachment,
                createdAtMillis = now,
                updatedAtMillis = now,
                encryptionVersion = VaultCryptoEngine.ENCRYPTION_VERSION
            )
            _recentActivity.update { list ->
                listOf(
                    VaultActivityEntry(
                        title = "Encrypted & saved $name",
                        subtitle = "${domainAttachment.fileTypeBadge()} · ${category.label}",
                        documentId = documentId
                    )
                ) + list
            }
            Result.success(savedDoc)
        } catch (ce: CancellationException) {
            withContext(NonCancellable) {
                runCatching { tempEncryptedFile?.delete() }
                if (finalFileInstalledByUs) {
                    runCatching { finalEncryptedFile?.delete() }
                }
            }
            throw ce
        } catch (e: Exception) {
            // Clean up any partial/uncommitted encrypted files immediately on failure
            runCatching { tempEncryptedFile?.delete() }
            if (finalFileInstalledByUs) {
                runCatching { finalEncryptedFile?.delete() }
            }
            Result.failure(e)
        }
    }

    override suspend fun importAndSaveStagedDocument(
        profileId: String,
        name: String,
        category: DocumentCategory,
        type: DocumentType,
        documentNumber: String,
        issueDateMillis: Long?,
        expiryDateMillis: Long?,
        notes: String,
        stagedEncryptedFile: File,
        attachment: StagedDraftAttachment
    ): Result<VaultDocument> = withContext(Dispatchers.IO) {
        val documentId = UUID.randomUUID().toString()
        val encryptedFileName = "${UUID.randomUUID()}.enc"
        val profileDir = profileStorageDir(profileId)
        var tempEncryptedFile: File? = null
        var finalEncryptedFile: File? = null
        var finalFileInstalledByUs = false
        var dbCommitted = false

        try {
            if (!isSupportedMimeType(attachment.mimeType)) {
                return@withContext Result.failure(
                    IOException("Unsupported file format (${attachment.mimeType}). Please select a PDF or image.")
                )
            }
            if (!stagedEncryptedFile.isFile || stagedEncryptedFile.length() <= 0L) {
                return@withContext Result.failure(
                    IOException("Staged draft attachment is missing. Please re-select the PDF or image.")
                )
            }
            if (attachment.sizeBytes > VaultStorageNotices.MAX_IMPORT_SIZE_BYTES) {
                return@withContext Result.failure(
                    IOException("File exceeds the 100 MB import limit.")
                )
            }
            if (!profileDir.exists() && !profileDir.mkdirs()) {
                return@withContext Result.failure(IOException("Unable to create private vault directory."))
            }

            val tmpFile = File(profileDir, "${UUID.randomUUID()}.tmp")
            val destFile = File(profileDir, encryptedFileName)
            tempEncryptedFile = tmpFile
            finalEncryptedFile = destFile

            val originalPlaintextSizeBytes: Long = keyManager.withProfileKey(profileId) { dek ->
                stagedEncryptedFile.inputStream().use { input ->
                    FileOutputStream(tmpFile).use { output ->
                        val written = VaultCryptoEngine.reencryptStream(
                            keyBytes = dek,
                            input = input,
                            output = output,
                            profileId = profileId,
                            sourceDocumentId = EncryptedDocumentDraftStore.draftAttachmentAadId(attachment.stagingId),
                            targetDocumentId = documentId
                        )
                        output.flush()
                        output.fd.sync()
                        written
                    }
                }
            }

            if (originalPlaintextSizeBytes <= 0L) {
                throw IOException("Staged attachment is empty.")
            }
            if (originalPlaintextSizeBytes > VaultStorageNotices.MAX_IMPORT_SIZE_BYTES) {
                throw IOException("File exceeds the 100 MB import limit.")
            }

            val callerContext = coroutineContext
            installEncryptedFileDurably(
                sourceTempFile = tmpFile,
                destFile = destFile,
                parentDir = profileDir,
                renamer = fileRenamer,
                deleter = fileDeleter,
                directorySyncer = journalDirectorySyncer,
                checkCancelled = { callerContext.ensureActive() }
            )
            finalFileInstalledByUs = true
            tempEncryptedFile = null

            val now = System.currentTimeMillis()
            val domainAttachment = DocumentAttachment(
                displayName = attachment.displayName,
                mimeType = attachment.mimeType,
                sizeBytes = originalPlaintextSizeBytes,
                encryptedFileName = encryptedFileName
            )
            val metadataJson = serializeMetadata(
                name = name,
                category = category,
                type = type,
                documentNumber = documentNumber,
                issueDateMillis = issueDateMillis,
                expiryDateMillis = expiryDateMillis,
                notes = notes,
                attachment = domainAttachment
            )
            val plaintextMetadataBytes = metadataJson.toByteArray(StandardCharsets.UTF_8)
            val encryptedMetadataBytes = try {
                keyManager.withProfileKey(profileId) { dek ->
                    VaultCryptoEngine.encryptBytes(
                        keyBytes = dek,
                        plaintext = plaintextMetadataBytes,
                        associatedData = VaultCryptoEngine.metadataAad(profileId, documentId)
                    )
                }
            } finally {
                plaintextMetadataBytes.fill(0)
            }

            val entity = EncryptedDocumentEntity(
                documentId = documentId,
                profileId = profileId,
                encryptedMetadataBase64 = Base64.encodeToString(encryptedMetadataBytes, Base64.NO_WRAP),
                encryptedFileName = encryptedFileName,
                createdAtMillis = now,
                updatedAtMillis = now,
                encryptionVersion = VaultCryptoEngine.ENCRYPTION_VERSION
            )

            documentDao.upsertDocument(entity)
            dbCommitted = true

            val savedDoc = VaultDocument(
                id = documentId,
                profileId = profileId,
                name = name,
                category = category,
                type = type,
                documentNumber = documentNumber,
                issueDateMillis = issueDateMillis,
                expiryDateMillis = expiryDateMillis,
                notes = notes,
                attachment = domainAttachment,
                createdAtMillis = now,
                updatedAtMillis = now,
                encryptionVersion = VaultCryptoEngine.ENCRYPTION_VERSION
            )
            _recentActivity.update { list ->
                listOf(
                    VaultActivityEntry(
                        title = "Encrypted & saved $name",
                        subtitle = "${domainAttachment.fileTypeBadge()} · ${category.label}",
                        documentId = documentId
                    )
                ) + list
            }
            Result.success(savedDoc)
        } catch (ce: CancellationException) {
            if (!dbCommitted) {
                withContext(NonCancellable) {
                    runCatching { tempEncryptedFile?.delete() }
                    if (finalFileInstalledByUs) {
                        runCatching { finalEncryptedFile?.delete() }
                    }
                }
            }
            throw ce
        } catch (e: Exception) {
            if (!dbCommitted) {
                runCatching { tempEncryptedFile?.delete() }
                if (finalFileInstalledByUs) {
                    runCatching { finalEncryptedFile?.delete() }
                }
            }
            Result.failure(e)
        }
    }

    override suspend fun updateDocumentMetadata(
        profileId: String,
        documentId: String,
        name: String,
        category: DocumentCategory,
        type: DocumentType,
        documentNumber: String,
        issueDateMillis: Long?,
        expiryDateMillis: Long?,
        notes: String
    ): Result<VaultDocument> = withContext(Dispatchers.IO) {
        try {
            val entity = documentDao.getDocumentForProfile(profileId, documentId)
                ?: return@withContext Result.failure(IOException("Document not found in this profile."))
            val current = decryptEntityOrThrow(entity)
            val metadataJson = serializeMetadata(
                name = name.trim(),
                category = category,
                type = type,
                documentNumber = documentNumber.trim(),
                issueDateMillis = issueDateMillis,
                expiryDateMillis = expiryDateMillis,
                notes = notes.trim(),
                attachment = current.attachment
            )
            val plaintextMetadataBytes = metadataJson.toByteArray(StandardCharsets.UTF_8)
            val reEncryptedBytes = try {
                keyManager.withProfileKey(profileId) { dek ->
                    VaultCryptoEngine.encryptBytes(
                        keyBytes = dek,
                        plaintext = plaintextMetadataBytes,
                        associatedData = VaultCryptoEngine.metadataAad(profileId, documentId)
                    )
                }
            } finally {
                plaintextMetadataBytes.fill(0)
            }
            val now = System.currentTimeMillis()
            val updatedEntity = entity.copy(
                encryptedMetadataBase64 = Base64.encodeToString(reEncryptedBytes, Base64.NO_WRAP),
                updatedAtMillis = now,
                encryptionVersion = VaultCryptoEngine.ENCRYPTION_VERSION
            )
            documentDao.upsertDocument(updatedEntity)
            val updated = current.copy(
                name = name.trim(),
                category = category,
                type = type,
                documentNumber = documentNumber.trim(),
                issueDateMillis = issueDateMillis,
                expiryDateMillis = expiryDateMillis,
                notes = notes.trim(),
                updatedAtMillis = now
            )
            _recentActivity.update { list ->
                listOf(
                    VaultActivityEntry(
                        title = "Updated ${updated.name}",
                        subtitle = "${updated.category.label} · Metadata re-encrypted",
                        documentId = documentId
                    )
                ) + list
            }
            Result.success(updated)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    override suspend fun getDecryptedDocument(profileId: String, documentId: String): Result<VaultDocument> =
        withContext(Dispatchers.IO) {
            try {
                val entity = documentDao.getDocumentForProfile(profileId, documentId)
                    ?: return@withContext Result.failure(IOException("Document not found."))
                Result.success(decryptEntityOrThrow(entity))
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    override suspend fun decryptForViewing(profileId: String, documentId: String): Result<DecryptedViewerFile> =
        withContext(Dispatchers.IO) {
            var tempFile: File? = null
            try {
                val entity = documentDao.getDocumentForProfile(profileId, documentId)
                    ?: return@withContext Result.failure(IOException("Document not found."))
                val doc = decryptEntityOrThrow(entity)
                val attachment = doc.attachment
                    ?: return@withContext Result.failure(IOException("No encrypted attachment found for this document."))

                val encryptedFile = resolveConfinedProfileFile(profileStorageDir(profileId), entity.encryptedFileName)
                if (!encryptedFile.exists()) {
                    return@withContext Result.failure(IOException("Encrypted document file is missing."))
                }

                if (!viewerCacheDir.exists() && !viewerCacheDir.mkdirs()) {
                    return@withContext Result.failure(IOException("Unable to prepare secure viewer cache."))
                }

                val ext = if (attachment.isPdf()) "pdf" else extensionForMime(attachment.mimeType)
                tempFile = File(viewerCacheDir, "view_${UUID.randomUUID()}.$ext")

                keyManager.withProfileKey(profileId) { dek ->
                    encryptedFile.inputStream().use { input ->
                        tempFile.outputStream().use { output ->
                            VaultCryptoEngine.decryptStream(
                                keyBytes = dek,
                                input = input,
                                output = output,
                                profileId = profileId,
                                documentId = documentId
                            )
                        }
                    }
                }

                Result.success(
                    DecryptedViewerFile(
                        file = tempFile,
                        mimeType = attachment.mimeType,
                        displayName = attachment.displayName,
                        documentName = doc.name
                    )
                )
            } catch (ce: CancellationException) {
                runCatching { tempFile?.delete() }
                throw ce
            } catch (e: Exception) {
                runCatching { tempFile?.delete() }
                Result.failure(e)
            }
        }

    /**
     * Recoverable two-phase encrypted document deletion:
     * 1. Verify record ownership under [profileId].
     * 2. Move the encrypted file to a temporary tombstone name in the same profile directory.
     * 3. Delete the Room row inside a transaction.
     * 4. If the Room deletion fails, restore the tombstone back to its original filename.
     * 5. Only after Room deletion commits, delete the tombstone file.
     *
     * Never deletes the Room row while the original encrypted file remains at its active path,
     * never logs a false deletion activity entry, and reports post-commit cleanup failures honestly.
     */
    override suspend fun deleteDocument(profileId: String, documentId: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            try {
                val entity = documentDao.getDocumentForProfile(profileId, documentId)
                    ?: return@withContext Result.failure(NoSuchElementException("Document not found in this profile."))
                val label = runCatching { decryptEntityOrThrow(entity).name }.getOrNull() ?: "Document"
                val profileDir = profileStorageDir(profileId)
                val originalFile = resolveConfinedProfileFile(profileDir, entity.encryptedFileName)
                val fileExisted = originalFile.exists()
                var tombstoneFile: File? = null

                // Phase 1: move encrypted file to a same-directory tombstone.
                if (fileExisted) {
                    val candidate = File(profileDir, ".${entity.encryptedFileName}.${UUID.randomUUID()}$TOMBSTONE_SUFFIX")
                    val moved = runCatching { fileRenamer(originalFile, candidate) }.getOrDefault(false)
                    if (!moved || originalFile.exists() || !candidate.exists()) {
                        return@withContext Result.failure(
                            IOException("Could not remove encrypted document file from active storage. The database record was preserved so you can retry safely.")
                        )
                    }
                    tombstoneFile = candidate
                }

                // Phase 2: delete the Room record inside a transaction; restore tombstone on failure.
                try {
                    transactionRunner {
                        documentDao.deleteDocumentForProfile(profileId, documentId)
                    }
                } catch (ce: CancellationException) {
                    withContext(NonCancellable) {
                        val outcome = restoreStagedEntry(tombstoneFile, originalFile)
                        recordDocumentRestoreOutcome(profileId, documentId, tombstoneFile, originalFile, outcome)
                    }
                    throw ce
                } catch (e: Exception) {
                    if (tombstoneFile != null && tombstoneFile.exists()) {
                        val outcome = restoreStagedEntry(tombstoneFile, originalFile)
                        recordDocumentRestoreOutcome(profileId, documentId, tombstoneFile, originalFile, outcome)
                        val detail = when (outcome) {
                            is DeletionRestoreOutcome.Restored ->
                                "Database deletion failed; the original encrypted document file was restored."
                            is DeletionRestoreOutcome.SkippedTargetExists ->
                                "Database deletion failed; tombstone (${tombstoneFile.name}) was preserved without overwriting an existing file."
                            is DeletionRestoreOutcome.Failed ->
                                "Database deletion failed and the staged encrypted file could not be restored (${tombstoneFile.name})."
                            DeletionRestoreOutcome.NotNeeded ->
                                "Database deletion failed; the document record remains intact."
                        }
                        return@withContext Result.failure(IOException(detail, e))
                    }
                    return@withContext Result.failure(IOException("Database deletion failed; the document record remains intact.", e))
                }

                // Phase 3: remove the tombstone only after Room deletion committed.
                if (tombstoneFile != null && tombstoneFile.exists()) {
                    val deleted = runCatching { fileDeleter(tombstoneFile) }.getOrDefault(false)
                    if (!deleted && tombstoneFile.exists()) {
                        return@withContext Result.failure(
                            IOException(
                                "Document record was removed, but orphaned encrypted file cleanup failed (${tombstoneFile.name}). Retry cleanup when storage is available."
                            )
                        )
                    }
                }

                _recentActivity.update { list ->
                    listOf(
                        VaultActivityEntry(
                            title = "Deleted $label",
                            subtitle = if (fileExisted) {
                                "Removed encrypted file and database entry"
                            } else {
                                "Removed database entry (encrypted file was already missing on disk)"
                            }
                        )
                    ) + list
                }
                Result.success(Unit)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    override fun cleanupViewerCache() {
        runCatching {
            viewerCacheDir.listFiles()?.forEach { runCatching { it.delete() } }
        }
    }

    override fun cleanupOrphanedTempFiles() {
        runCatching {
            vaultRootDir.walkTopDown()
                .onEnter { dir ->
                    !dir.name.startsWith(STAGED_PROFILE_PREFIX) &&
                        !dir.name.startsWith(RESTORING_DIR_PREFIX)
                }
                .filter {
                    it.isFile &&
                        it.name.endsWith(".tmp") &&
                        !it.name.endsWith(TOMBSTONE_SUFFIX) &&
                        it.name != DELETION_RECOVERY_JOURNAL_NAME &&
                        !it.name.startsWith(RESTORE_RECOVERY_JOURNAL_PREFIX)
                }
                .forEach { runCatching { it.delete() } }
        }
    }

    /**
     * Conservatively recovers interrupted profile deletions and document tombstones on startup:
     * - Restores a staged profile directory ONLY if its Room profile still exists, the mapping is
     *   unambiguous (single matching profile AND single staged directory for that profile), and the
     *   original profile directory is absent.
     * - Never automatically deletes staged directories or tombstones based on age.
     * - Never restores over an existing directory or file.
     * - Leaves committed post-deletion orphans and ambiguous cases untouched and exposes them via
     *   [DeletionRecoveryReport] and [pendingRecoveryIssues].
     * - Never records sensitive profile names or document names.
     */
    suspend fun recoverInterruptedDeletions(): DeletionRecoveryReport = withContext(Dispatchers.IO) {
        val restoredProfiles = mutableListOf<String>()
        val restoredDocuments = mutableListOf<String>()
        val unresolved = mutableListOf<DeletionRecoveryEntry>()

        val journalLoad = readRecoveryJournalResult()
        if (journalLoad.isFailure) {
            val journalWarning = DeletionRecoveryEntry(
                kind = RECOVERY_KIND_JOURNAL,
                profileId = "",
                stagedName = DELETION_RECOVERY_JOURNAL_NAME,
                expectedOriginalName = DELETION_RECOVERY_JOURNAL_NAME,
                status = RECOVERY_STATUS_NEEDS_INSPECTION,
                detail = "Recovery journal could not be parsed; preserved untouched along with all staged artifacts for manual inspection."
            )
            unresolved += journalWarning
            addInMemoryRecoveryWarning(journalWarning)

            // Preserve all staged directories and document tombstones untouched when journal is unreadable.
            val stagedDirs = listOrphanedStagedDirectories()
            stagedDirs.forEach { dir ->
                val parsedFolder = parseStagedProfileFolder(dir.name)
                unresolved += DeletionRecoveryEntry(
                    kind = RECOVERY_KIND_PROFILE_STAGED,
                    profileId = parsedFolder.orEmpty(),
                    stagedName = dir.name,
                    expectedOriginalName = parsedFolder.orEmpty(),
                    status = RECOVERY_STATUS_NEEDS_INSPECTION,
                    detail = "Staged directory preserved untouched because the recovery journal is unreadable."
                )
            }
            for (profile in profileDao.getAllProfiles()) {
                listOrphanedDocumentTombstones(profile.profileId).forEach { tombstone ->
                    val parsedOriginal = parseTombstoneOriginalFileName(tombstone.name).orEmpty()
                    unresolved += DeletionRecoveryEntry(
                        kind = RECOVERY_KIND_DOCUMENT_TOMBSTONE,
                        profileId = profile.profileId,
                        stagedName = tombstone.name,
                        expectedOriginalName = parsedOriginal,
                        status = RECOVERY_STATUS_NEEDS_INSPECTION,
                        detail = "Document tombstone preserved untouched because the recovery journal is unreadable."
                    )
                }
            }
            return@withContext DeletionRecoveryReport(
                restoredProfiles = emptyList(),
                restoredDocuments = emptyList(),
                unresolvedEntries = unresolved
            )
        }

        val journalEntries = journalLoad.getOrThrow().associateBy { it.stagedName }
        val profiles = profileDao.getAllProfiles()
        val profilesBySanitizedFolder = profiles.groupBy { sanitizeProfileFolder(it.profileId) }
        val profilesById = profiles.associateBy { it.profileId }

        // 1. Inspect staged profile directories under vaultRootDir.
        val stagedDirs = listOrphanedStagedDirectories()
        val matchedProfileStagedDirs = mutableListOf<Pair<File, String>>()
        for (dir in stagedDirs) {
            val journalMatch = journalEntries[dir.name]?.takeIf { it.kind == RECOVERY_KIND_PROFILE_STAGED }
            val parsedFolder = parseStagedProfileFolder(dir.name)
            val resolvedProfileId = when {
                journalMatch != null && profilesById.containsKey(journalMatch.profileId) -> journalMatch.profileId
                journalMatch != null -> null // Committed or missing profile row -> never auto-restore/delete
                parsedFolder != null -> {
                    val candidates = profilesBySanitizedFolder[parsedFolder].orEmpty()
                    if (candidates.size == 1) candidates.first().profileId else null
                }
                else -> null
            }

            if (resolvedProfileId == null) {
                val isAmbiguous = parsedFolder != null && (profilesBySanitizedFolder[parsedFolder]?.size ?: 0) > 1
                val status = if (isAmbiguous || parsedFolder == null) {
                    RECOVERY_STATUS_NEEDS_INSPECTION
                } else {
                    RECOVERY_STATUS_ORPHANED_POST_COMMIT
                }
                val detail = when {
                    isAmbiguous -> "Multiple profiles match staged folder name; left untouched for manual inspection."
                    parsedFolder == null -> "Staged directory name could not be parsed unambiguously; left untouched."
                    else -> "No matching Room profile exists (deletion may have committed); staged directory left untouched."
                }
                unresolved += DeletionRecoveryEntry(
                    kind = RECOVERY_KIND_PROFILE_STAGED,
                    profileId = journalMatch?.profileId ?: parsedFolder.orEmpty(),
                    stagedName = dir.name,
                    expectedOriginalName = journalMatch?.expectedOriginalName ?: parsedFolder.orEmpty(),
                    status = status,
                    detail = detail
                )
            } else {
                matchedProfileStagedDirs += dir to resolvedProfileId
            }
        }

        val stagedByProfileId = matchedProfileStagedDirs.groupBy({ it.second }, { it.first })
        for ((profileId, dirsForProfile) in stagedByProfileId) {
            val originalDir = profileStorageDir(profileId)
            if (dirsForProfile.size > 1) {
                dirsForProfile.forEach { dir ->
                    unresolved += DeletionRecoveryEntry(
                        kind = RECOVERY_KIND_PROFILE_STAGED,
                        profileId = profileId,
                        stagedName = dir.name,
                        expectedOriginalName = originalDir.name,
                        status = RECOVERY_STATUS_NEEDS_INSPECTION,
                        detail = "Multiple staged directories map to the same profile; left untouched for manual inspection."
                    )
                }
                continue
            }
            val dir = dirsForProfile.first()
            when (val outcome = restoreStagedEntry(dir, originalDir)) {
                is DeletionRestoreOutcome.Restored -> {
                    removeRecoveryJournalEntry(dir.name).onFailure { err ->
                        addInMemoryRecoveryWarning(
                            DeletionRecoveryEntry(
                                kind = RECOVERY_KIND_PROFILE_STAGED,
                                profileId = profileId,
                                stagedName = dir.name,
                                expectedOriginalName = originalDir.name,
                                status = RECOVERY_STATUS_NEEDS_INSPECTION,
                                detail = "Restored profile directory, but journal update failed: ${err.message ?: "storage error"}"
                            )
                        )
                    }
                    restoredProfiles += profileId
                }
                is DeletionRestoreOutcome.SkippedTargetExists -> {
                    val entry = DeletionRecoveryEntry(
                        kind = RECOVERY_KIND_PROFILE_STAGED,
                        profileId = profileId,
                        stagedName = dir.name,
                        expectedOriginalName = originalDir.name,
                        status = RECOVERY_STATUS_NEEDS_INSPECTION,
                        detail = "Original profile directory already exists; staged directory left untouched."
                    )
                    upsertRecoveryJournalEntry(entry).onFailure { err ->
                        addInMemoryRecoveryWarning(
                            entry.copy(detail = "${entry.detail} (journal persistence failed: ${err.message ?: "storage error"})")
                        )
                    }
                    unresolved += entry
                }
                is DeletionRestoreOutcome.Failed -> {
                    val entry = DeletionRecoveryEntry(
                        kind = RECOVERY_KIND_PROFILE_STAGED,
                        profileId = profileId,
                        stagedName = dir.name,
                        expectedOriginalName = originalDir.name,
                        status = RECOVERY_STATUS_RESTORE_FAILED,
                        detail = "Startup recovery rename failed: ${outcome.reason}"
                    )
                    upsertRecoveryJournalEntry(entry).onFailure { err ->
                        addInMemoryRecoveryWarning(
                            entry.copy(detail = "${entry.detail} (journal persistence failed: ${err.message ?: "storage error"})")
                        )
                    }
                    unresolved += entry
                }
                DeletionRestoreOutcome.NotNeeded -> Unit
            }
        }

        // 2. Inspect document tombstones inside existing profile directories.
        for (profile in profiles) {
            val profileDir = profileStorageDir(profile.profileId)
            if (!profileDir.exists()) continue
            val tombstones = profileDir.listFiles()
                ?.filter { it.isFile && it.name.endsWith(TOMBSTONE_SUFFIX) }
                .orEmpty()
            if (tombstones.isEmpty()) continue

            val docsByFileName = documentDao.getDocumentsForProfile(profile.profileId)
                .groupBy { it.encryptedFileName }

            val mapped = mutableListOf<Pair<File, EncryptedDocumentEntity>>()
            for (tombstone in tombstones) {
                val journalMatch = journalEntries[tombstone.name]
                    ?.takeIf { it.kind == RECOVERY_KIND_DOCUMENT_TOMBSTONE && it.profileId == profile.profileId }
                val parsedOriginalName = parseTombstoneOriginalFileName(tombstone.name)
                val expectedName = journalMatch?.expectedOriginalName ?: parsedOriginalName
                val docCandidates = expectedName?.let { docsByFileName[it].orEmpty() }.orEmpty()
                val singleDoc = docCandidates.singleOrNull()
                    ?.takeIf { journalMatch?.documentId == null || journalMatch.documentId == it.documentId }

                if (singleDoc == null) {
                    val isAmbiguous = expectedName == null || docCandidates.size > 1
                    unresolved += DeletionRecoveryEntry(
                        kind = RECOVERY_KIND_DOCUMENT_TOMBSTONE,
                        profileId = profile.profileId,
                        documentId = journalMatch?.documentId,
                        stagedName = tombstone.name,
                        expectedOriginalName = expectedName.orEmpty(),
                        status = if (isAmbiguous) RECOVERY_STATUS_NEEDS_INSPECTION else RECOVERY_STATUS_ORPHANED_POST_COMMIT,
                        detail = if (isAmbiguous) {
                            "Tombstone could not be unambiguously matched to a single document record; left untouched."
                        } else {
                            "No matching document record remains (deletion may have committed); tombstone left untouched."
                        }
                    )
                } else {
                    mapped += tombstone to singleDoc
                }
            }

            val byDocId = mapped.groupBy({ it.second.documentId }, { it })
            for ((docId, matches) in byDocId) {
                if (matches.size > 1) {
                    matches.forEach { (tombstone, doc) ->
                        unresolved += DeletionRecoveryEntry(
                            kind = RECOVERY_KIND_DOCUMENT_TOMBSTONE,
                            profileId = profile.profileId,
                            documentId = docId,
                            stagedName = tombstone.name,
                            expectedOriginalName = doc.encryptedFileName,
                            status = RECOVERY_STATUS_NEEDS_INSPECTION,
                            detail = "Multiple tombstones match the same document record; left untouched."
                        )
                    }
                    continue
                }
                val (tombstone, doc) = matches.first()
                val originalFile = File(profileDir, doc.encryptedFileName)
                when (val outcome = restoreStagedEntry(tombstone, originalFile)) {
                    is DeletionRestoreOutcome.Restored -> {
                        removeRecoveryJournalEntry(tombstone.name).onFailure { err ->
                            addInMemoryRecoveryWarning(
                                DeletionRecoveryEntry(
                                    kind = RECOVERY_KIND_DOCUMENT_TOMBSTONE,
                                    profileId = profile.profileId,
                                    documentId = docId,
                                    stagedName = tombstone.name,
                                    expectedOriginalName = doc.encryptedFileName,
                                    status = RECOVERY_STATUS_NEEDS_INSPECTION,
                                    detail = "Restored document tombstone, but journal update failed: ${err.message ?: "storage error"}"
                                )
                            )
                        }
                        restoredDocuments += docId
                    }
                    is DeletionRestoreOutcome.SkippedTargetExists -> {
                        val entry = DeletionRecoveryEntry(
                            kind = RECOVERY_KIND_DOCUMENT_TOMBSTONE,
                            profileId = profile.profileId,
                            documentId = docId,
                            stagedName = tombstone.name,
                            expectedOriginalName = doc.encryptedFileName,
                            status = RECOVERY_STATUS_NEEDS_INSPECTION,
                            detail = "Original encrypted file already exists; tombstone left untouched."
                        )
                        upsertRecoveryJournalEntry(entry).onFailure { err ->
                            addInMemoryRecoveryWarning(
                                entry.copy(detail = "${entry.detail} (journal persistence failed: ${err.message ?: "storage error"})")
                            )
                        }
                        unresolved += entry
                    }
                    is DeletionRestoreOutcome.Failed -> {
                        val entry = DeletionRecoveryEntry(
                            kind = RECOVERY_KIND_DOCUMENT_TOMBSTONE,
                            profileId = profile.profileId,
                            documentId = docId,
                            stagedName = tombstone.name,
                            expectedOriginalName = doc.encryptedFileName,
                            status = RECOVERY_STATUS_RESTORE_FAILED,
                            detail = "Startup tombstone recovery rename failed: ${outcome.reason}"
                        )
                        upsertRecoveryJournalEntry(entry).onFailure { err ->
                            addInMemoryRecoveryWarning(
                                entry.copy(detail = "${entry.detail} (journal persistence failed: ${err.message ?: "storage error"})")
                            )
                        }
                        unresolved += entry
                    }
                    DeletionRestoreOutcome.NotNeeded -> Unit
                }
            }
        }

        // Keep _pendingRecoveryIssues strictly synchronized with successfully persisted journal contents.
        readRecoveryJournalResult().onSuccess { persisted ->
            _pendingRecoveryIssues.value = persisted
        }
        DeletionRecoveryReport(
            restoredProfiles = restoredProfiles,
            restoredDocuments = restoredDocuments,
            unresolvedEntries = unresolved
        )
    }

    /**
     * Lists staged deletion directories left behind by interrupted/failed post-commit cleanup
     * so callers can inspect or retry orphaned cleanup explicitly.
     */
    fun listOrphanedStagedDirectories(): List<File> =
        vaultRootDir.listFiles()
            ?.filter { it.isDirectory && it.name.startsWith(STAGED_PROFILE_PREFIX) }
            .orEmpty()

    /**
     * Lists unresolved document tombstones across existing profile directories.
     */
    fun listOrphanedDocumentTombstones(profileId: String): List<File> {
        val dir = profileStorageDir(profileId)
        if (!dir.exists()) return emptyList()
        return dir.listFiles()
            ?.filter { it.isFile && it.name.endsWith(TOMBSTONE_SUFFIX) }
            .orEmpty()
    }

    fun readRecoveryJournalResult(): Result<List<DeletionRecoveryEntry>> {
        val journalFile = File(vaultRootDir, DELETION_RECOVERY_JOURNAL_NAME)
        if (!journalFile.exists()) return Result.success(emptyList())
        return runCatching {
            val raw = journalFile.readText(StandardCharsets.UTF_8)
            val arr = org.json.JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val obj = arr.getJSONObject(i)
                    val stagedName = obj.optString("stagedName").takeIf { it.isNotBlank() }
                        ?: throw IOException("Recovery journal entry is missing stagedName.")
                    add(
                        DeletionRecoveryEntry(
                            kind = obj.optString("kind", ""),
                            profileId = obj.optString("profileId", ""),
                            documentId = obj.optString("documentId").takeIf { it.isNotBlank() },
                            stagedName = stagedName,
                            expectedOriginalName = obj.optString("expectedOriginalName", ""),
                            status = obj.optString("status", RECOVERY_STATUS_NEEDS_INSPECTION),
                            detail = obj.optString("detail", ""),
                            recordedAtMillis = obj.optLong("recordedAtMillis", 0L)
                        )
                    )
                }
            }
        }.recoverCatching { err ->
            throw IOException("Recovery journal could not be read or parsed.", err)
        }
    }

    fun readRecoveryJournal(): List<DeletionRecoveryEntry> =
        readRecoveryJournalResult().getOrDefault(emptyList())

    internal fun upsertRecoveryJournalEntry(entry: DeletionRecoveryEntry): Result<Unit> {
        val existingResult = readRecoveryJournalResult()
        if (existingResult.isFailure) {
            return Result.failure(
                IOException("Recovery journal is unreadable and was preserved untouched.", existingResult.exceptionOrNull())
            )
        }
        val updated = existingResult.getOrThrow().filterNot { it.stagedName == entry.stagedName } + entry
        return runCatching {
            writeRecoveryJournal(updated)
            _pendingRecoveryIssues.value = updated
        }.onFailure { err ->
            if (err is CancellationException) throw err
        }
    }

    internal fun removeRecoveryJournalEntry(stagedName: String): Result<Unit> {
        val existingResult = readRecoveryJournalResult()
        if (existingResult.isFailure) {
            return Result.failure(
                IOException("Recovery journal is unreadable and was preserved untouched.", existingResult.exceptionOrNull())
            )
        }
        val existing = existingResult.getOrThrow()
        val updated = existing.filterNot { it.stagedName == stagedName }
        if (updated.size == existing.size) {
            val journalFile = File(vaultRootDir, DELETION_RECOVERY_JOURNAL_NAME)
            if (hasJournalDurabilityWarning() && !journalFile.exists()) {
                return runCatching {
                    syncParentDirectoryAfterMutation(
                        operation = "deletion",
                        directory = vaultRootDir
                    )
                    _pendingRecoveryIssues.value = updated
                }.onFailure { err ->
                    if (err is CancellationException) throw err
                }
            }
            return Result.success(Unit)
        }
        return runCatching {
            writeRecoveryJournal(updated)
            _pendingRecoveryIssues.value = updated
        }.onFailure { err ->
            if (err is CancellationException) throw err
        }
    }

    /**
     * Crash-safe journal persistence:
     * - Writes the full JSON payload to a unique temp file in the same directory.
     * - Flushes and fsyncs the temp file before replacement.
     * - Uses strictly atomic replacement ([journalFileMover]); NEVER falls back to overwriting
     *   the destination file directly.
     * - Synchronizes the parent directory ([journalDirectorySyncer]) AFTER atomic replacement
     *   or journal deletion so directory-entry updates are flushed honestly.
     * - Cleans up only the temporary file on error without deleting any previous valid journal.
     */
    internal fun writeRecoveryJournal(entries: List<DeletionRecoveryEntry>) {
        if (!vaultRootDir.exists() && !vaultRootDir.mkdirs()) {
            throw IOException("Could not create vault directory for recovery journal.")
        }
        val journalFile = File(vaultRootDir, DELETION_RECOVERY_JOURNAL_NAME)
        if (entries.isEmpty()) {
            if (journalFile.exists()) {
                val deleted = fileDeleter(journalFile)
                if (!deleted && journalFile.exists()) {
                    throw IOException("Could not remove empty recovery journal file.")
                }
                syncParentDirectoryAfterMutation(
                    operation = "deletion",
                    directory = vaultRootDir
                )
            }
            return
        }
        val arr = org.json.JSONArray()
        entries.forEach { e ->
            arr.put(
                JSONObject()
                    .put("kind", e.kind)
                    .put("profileId", e.profileId)
                    .put("documentId", e.documentId ?: "")
                    .put("stagedName", e.stagedName)
                    .put("expectedOriginalName", e.expectedOriginalName)
                    .put("status", e.status)
                    .put("detail", e.detail)
                    .put("recordedAtMillis", e.recordedAtMillis)
            )
        }
        val payload = arr.toString().toByteArray(StandardCharsets.UTF_8)
        val tmpFile = File(vaultRootDir, "$DELETION_RECOVERY_JOURNAL_NAME.${UUID.randomUUID()}.write.tmp")
        var moved = false
        try {
            FileOutputStream(tmpFile).use { fos ->
                fos.write(payload)
                fos.flush()
                fos.fd.sync()
            }
            journalFileMover(tmpFile, journalFile)
            moved = true
        } finally {
            if (!moved && tmpFile.exists()) {
                runCatching { fileDeleter(tmpFile) }
            }
        }
        syncParentDirectoryAfterMutation(
            operation = "atomic replacement",
            directory = vaultRootDir
        )
    }

    private fun syncParentDirectoryAfterMutation(operation: String, directory: File) {
        try {
            journalDirectorySyncer(directory)
            clearJournalDurabilityWarning()
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            val detail = when (operation) {
                "deletion" ->
                    "Recovery journal deletion occurred, but parent directory synchronization failed; durability is uncertain and previous pending state was not cleared."
                else ->
                    "Recovery journal replacement occurred, but parent directory synchronization failed; durability is uncertain and in-memory pending state may differ from the visible journal file."
            }
            addInMemoryRecoveryWarning(
                DeletionRecoveryEntry(
                    kind = RECOVERY_KIND_JOURNAL,
                    profileId = "",
                    stagedName = DELETION_RECOVERY_JOURNAL_NAME,
                    expectedOriginalName = DELETION_RECOVERY_JOURNAL_NAME,
                    status = RECOVERY_STATUS_DURABILITY_UNCERTAIN,
                    detail = detail
                )
            )
            throw IOException(
                "Recovery journal $operation completed, but parent directory synchronization failed; durability is uncertain.",
                e
            )
        }
    }

    private fun hasJournalDurabilityWarning(): Boolean =
        _inMemoryRecoveryWarnings.value.any {
            it.kind == RECOVERY_KIND_JOURNAL &&
                it.stagedName == DELETION_RECOVERY_JOURNAL_NAME &&
                it.status == RECOVERY_STATUS_DURABILITY_UNCERTAIN
        }

    private fun clearJournalDurabilityWarning() {
        _inMemoryRecoveryWarnings.update { list ->
            list.filterNot {
                it.kind == RECOVERY_KIND_JOURNAL &&
                    it.stagedName == DELETION_RECOVERY_JOURNAL_NAME &&
                    it.status == RECOVERY_STATUS_DURABILITY_UNCERTAIN
            }
        }
    }

    private fun addInMemoryRecoveryWarning(entry: DeletionRecoveryEntry) {
        _inMemoryRecoveryWarnings.update { list ->
            list.filterNot { it.stagedName == entry.stagedName && it.kind == entry.kind } + entry
        }
    }

    private fun parseStagedProfileFolder(dirName: String): String? =
        STAGED_PROFILE_REGEX.matchEntire(dirName)?.groupValues?.getOrNull(1)

    private fun parseTombstoneOriginalFileName(fileName: String): String? =
        TOMBSTONE_FILE_REGEX.matchEntire(fileName)?.groupValues?.getOrNull(1)

    private suspend fun decryptEntitySafely(entity: EncryptedDocumentEntity): VaultDocument {
        return try {
            decryptEntityOrThrow(entity)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            VaultDocument(
                id = entity.documentId,
                profileId = entity.profileId,
                name = "Unreadable Encrypted Document",
                category = DocumentCategory.OTHER,
                type = DocumentType.OTHER,
                createdAtMillis = entity.createdAtMillis,
                updatedAtMillis = entity.updatedAtMillis,
                encryptionVersion = entity.encryptionVersion,
                isCorrupted = true,
                corruptionMessage = e.message ?: "Unable to verify AES-GCM authentication tag."
            )
        }
    }

    private suspend fun decryptEntityOrThrow(entity: EncryptedDocumentEntity): VaultDocument {
        val envelope = Base64.decode(entity.encryptedMetadataBase64, Base64.NO_WRAP)
        val plaintextBytes = keyManager.withProfileKey(entity.profileId) { dek ->
            VaultCryptoEngine.decryptBytes(
                keyBytes = dek,
                envelope = envelope,
                associatedData = VaultCryptoEngine.metadataAad(entity.profileId, entity.documentId)
            )
        }
        val json = try {
            JSONObject(String(plaintextBytes, StandardCharsets.UTF_8))
        } finally {
            plaintextBytes.fill(0)
        }
        val category = runCatching { DocumentCategory.valueOf(json.optString("category")) }
            .getOrDefault(DocumentCategory.OTHER)
        val type = runCatching { DocumentType.valueOf(json.optString("type")) }
            .getOrDefault(DocumentType.OTHER)
        val attachmentJson = json.optJSONObject("attachment")
        val attachment = attachmentJson?.let {
            DocumentAttachment(
                displayName = it.optString("displayName", "Document"),
                mimeType = it.optString("mimeType", "application/octet-stream"),
                sizeBytes = if (it.has("sizeBytes") && !it.isNull("sizeBytes")) it.getLong("sizeBytes") else null,
                encryptedFileName = entity.encryptedFileName
            )
        }
        return VaultDocument(
            id = entity.documentId,
            profileId = entity.profileId,
            name = json.optString("name", "Untitled"),
            category = category,
            type = type,
            documentNumber = json.optString("documentNumber", ""),
            issueDateMillis = if (json.has("issueDateMillis") && !json.isNull("issueDateMillis")) json.getLong("issueDateMillis") else null,
            expiryDateMillis = if (json.has("expiryDateMillis") && !json.isNull("expiryDateMillis")) json.getLong("expiryDateMillis") else null,
            notes = json.optString("notes", ""),
            attachment = attachment,
            createdAtMillis = entity.createdAtMillis,
            updatedAtMillis = entity.updatedAtMillis,
            encryptionVersion = entity.encryptionVersion
        )
    }

    private fun serializeMetadata(
        name: String,
        category: DocumentCategory,
        type: DocumentType,
        documentNumber: String,
        issueDateMillis: Long?,
        expiryDateMillis: Long?,
        notes: String,
        attachment: DocumentAttachment?
    ): String {
        val root = JSONObject()
        root.put("name", name)
        root.put("category", category.name)
        root.put("type", type.name)
        root.put("documentNumber", documentNumber)
        if (issueDateMillis != null) root.put("issueDateMillis", issueDateMillis)
        if (expiryDateMillis != null) root.put("expiryDateMillis", expiryDateMillis)
        root.put("notes", notes)
        if (attachment != null) {
            val att = JSONObject()
            att.put("displayName", attachment.displayName)
            att.put("mimeType", attachment.mimeType)
            if (attachment.sizeBytes != null) att.put("sizeBytes", attachment.sizeBytes)
            root.put("attachment", att)
        }
        return root.toString()
    }

    private fun sanitizeProfileFolder(profileId: String): String =
        profileId.replace(Regex("[^A-Za-z0-9_-]"), "_")

    private fun profileStorageDir(profileId: String): File =
        File(vaultRootDir, sanitizeProfileFolder(profileId))

    companion object {
        const val ENCRYPTED_VAULT_DIR = "encrypted_vault"
        const val VIEWER_CACHE_DIR = "secure_viewer_cache"
        const val STAGED_PROFILE_PREFIX = ".deleting_"
        const val TOMBSTONE_SUFFIX = ".del.tmp"
        const val DELETION_RECOVERY_JOURNAL_NAME = ".deletion_recovery_journal.json"
        const val RECOVERY_KIND_JOURNAL = "recovery_journal"
        const val RECOVERY_KIND_PROFILE_STAGED = "profile_staged"
        const val RECOVERY_KIND_DOCUMENT_TOMBSTONE = "document_tombstone"
        const val RECOVERY_STATUS_RESTORE_FAILED = "RESTORE_FAILED"
        const val RECOVERY_STATUS_NEEDS_INSPECTION = "NEEDS_MANUAL_INSPECTION"
        const val RECOVERY_STATUS_ORPHANED_POST_COMMIT = "ORPHANED_POST_COMMIT"
        const val RECOVERY_STATUS_DURABILITY_UNCERTAIN = "DURABILITY_UNCERTAIN"
        private const val RESTORING_DIR_PREFIX = ".restoring_"
        private const val RESTORE_RECOVERY_JOURNAL_PREFIX = ".restore_recovery_journal"

        private val STAGED_PROFILE_REGEX = Regex(
            """^\.deleting_(.+)_([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"""
        )
        private val TOMBSTONE_FILE_REGEX = Regex(
            """^\.(.+)\.([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\.del\.tmp$"""
        )

        /**
         * Strictly atomic same-directory replacement for the recovery journal.
         * Never falls back to directly overwriting the destination file.
         */
        internal fun atomicReplaceJournalFile(source: File, target: File) {
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                moveJournalAtomicallyApi26Plus(source, target) { src, dst, options ->
                    Files.move(src, dst, *options)
                }
            } else if (!source.renameTo(target)) {
                throw IOException("Failed to atomically replace recovery journal.")
            }
        }

        @androidx.annotation.RequiresApi(android.os.Build.VERSION_CODES.O)
        internal fun moveJournalAtomicallyApi26Plus(
            source: File,
            target: File,
            mover: (source: Path, target: Path, options: Array<out CopyOption>) -> Path
        ) {
            mover(
                source.toPath(),
                target.toPath(),
                arrayOf(StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            )
        }

        /**
         * Synchronizes a directory descriptor via POSIX `open`/`fsync`/`close` (`android.system.Os`)
         * so atomic rename and unlink directory-entry updates are flushed to storage.
         */
        internal fun syncDirectoryOrThrow(directory: File) {
            if (!directory.isDirectory) {
                throw IOException("Cannot sync parent directory; path is not a directory: ${directory.name}")
            }
            val fd = try {
                Os.open(directory.absolutePath, OsConstants.O_RDONLY, 0)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: ErrnoException) {
                throw IOException("Failed to open directory for durability sync: ${directory.name}", e)
            } catch (e: Exception) {
                throw IOException("Directory durability sync unavailable for ${directory.name}: ${e.message ?: "error"}", e)
            }
            var syncError: Throwable? = null
            var cancellationError: CancellationException? = null
            try {
                val stat = Os.fstat(fd)
                if (!OsConstants.S_ISDIR(stat.st_mode)) {
                    throw IOException("Opened descriptor is not a directory: ${directory.name}")
                }
                Os.fsync(fd)
            } catch (ce: CancellationException) {
                cancellationError = ce
            } catch (e: IOException) {
                syncError = e
            } catch (e: ErrnoException) {
                syncError = IOException("Failed to fsync directory: ${directory.name}", e)
            } catch (e: Exception) {
                syncError = IOException("Directory fsync failed for ${directory.name}: ${e.message ?: "error"}", e)
            } finally {
                try {
                    Os.close(fd)
                } catch (closeErr: Exception) {
                    if (closeErr is CancellationException && cancellationError == null && syncError == null) {
                        cancellationError = closeErr
                    } else if (cancellationError != null) {
                        cancellationError.addSuppressed(closeErr)
                    } else if (syncError == null) {
                        syncError = IOException("Failed to close directory descriptor after sync: ${directory.name}", closeErr)
                    } else {
                        syncError.addSuppressed(closeErr)
                    }
                }
            }
            if (cancellationError != null) {
                throw cancellationError
            }
            if (syncError != null) {
                throw syncError
            }
        }

        /**
         * Moves a newly encrypted [sourceTempFile] into [destFile] inside [parentDir] durably.
         *
         * Guarantees:
         * - Refuses to overwrite an existing [destFile].
         * - Primary path attempts a same-directory rename, verifies byte size, and fsyncs [parentDir].
         * - Fallback copy path stages into a sibling `.copytmp`, checks cancellation per chunk,
         *   flushes and fsyncs the staged file, verifies exact byte size and SHA-256 checksum,
         *   moves into [destFile] without overwriting, re-verifies size and SHA-256, and fsyncs
         *   [parentDir] BEFORE deleting [sourceTempFile].
         * - On any partial copy, checksum mismatch, sync failure, or [CancellationException],
         *   [sourceTempFile] is preserved intact and only temporary staged artifacts are cleaned up.
         */
        internal fun installEncryptedFileDurably(
            sourceTempFile: File,
            destFile: File,
            parentDir: File,
            renamer: (File, File) -> Boolean = { src, dst -> src.renameTo(dst) },
            deleter: (File) -> Boolean = { file -> file.delete() },
            directorySyncer: (File) -> Unit = ::syncDirectoryOrThrow,
            fileSyncer: (FileOutputStream) -> Unit = { output ->
                output.flush()
                output.fd.sync()
            },
            checksumCalculator: (File) -> String = { file -> BackupCrypto.sha256Hex(file) },
            fileCopier: (
                source: File,
                target: File,
                syncer: (FileOutputStream) -> Unit,
                checkCancelled: () -> Unit
            ) -> Unit = ::copyFileDurably,
            stagedMover: (source: File, target: File) -> Boolean = ::moveFileWithoutOverwrite,
            checkCancelled: () -> Unit = {}
        ) {
            checkCancelled()
            if (!sourceTempFile.exists() || !sourceTempFile.isFile) {
                throw IOException("Source encrypted file is missing.")
            }
            if (destFile.exists()) {
                throw IOException("Destination encrypted file already exists; refusing to overwrite.")
            }
            val expectedSize = sourceTempFile.length()

            // Primary fast path: same-directory atomic rename + size verification + dir fsync.
            if (renamer(sourceTempFile, destFile)) {
                if (!destFile.exists() || destFile.length() != expectedSize) {
                    throw IOException("Renamed encrypted document failed size verification.")
                }
                directorySyncer(parentDir)
                return
            }

            // Durable fallback copy path: never touch destFile directly and never delete source early.
            val expectedSha = checksumCalculator(sourceTempFile)
            val stagedCopy = File(parentDir, "${UUID.randomUUID()}.copytmp")
            var movedIntoDest = false
            try {
                checkCancelled()
                fileCopier(sourceTempFile, stagedCopy, fileSyncer, checkCancelled)
                checkCancelled()

                if (!stagedCopy.exists() || stagedCopy.length() != expectedSize) {
                    throw IOException("Staged encrypted copy failed size verification.")
                }
                val stagedSha = checksumCalculator(stagedCopy)
                if (!BackupCrypto.verifySha256Hex(expectedSha, stagedSha)) {
                    throw IOException("Staged encrypted copy failed checksum verification.")
                }

                if (destFile.exists()) {
                    throw IOException("Destination encrypted file appeared during copy; refusing to overwrite.")
                }
                if (!stagedMover(stagedCopy, destFile)) {
                    throw IOException("Failed to move verified encrypted copy into destination.")
                }
                movedIntoDest = true

                if (!destFile.exists() || destFile.length() != expectedSize) {
                    throw IOException("Installed encrypted document failed size verification.")
                }
                val destSha = checksumCalculator(destFile)
                if (!BackupCrypto.verifySha256Hex(expectedSha, destSha)) {
                    throw IOException("Installed encrypted document failed checksum verification.")
                }

                directorySyncer(parentDir)
                checkCancelled()

                // Only remove the original source temp file AFTER verification and directory sync succeed.
                if (sourceTempFile.exists()) {
                    runCatching { deleter(sourceTempFile) }
                }
            } catch (ce: CancellationException) {
                runCatching { if (stagedCopy.exists()) deleter(stagedCopy) }
                if (movedIntoDest && sourceTempFile.exists()) {
                    runCatching { if (destFile.exists()) deleter(destFile) }
                }
                throw ce
            } catch (t: Throwable) {
                runCatching { if (stagedCopy.exists()) deleter(stagedCopy) }
                if (movedIntoDest && sourceTempFile.exists()) {
                    runCatching { if (destFile.exists()) deleter(destFile) }
                }
                throw t
            }
        }

        private fun copyFileDurably(
            source: File,
            target: File,
            fileSyncer: (FileOutputStream) -> Unit,
            checkCancelled: () -> Unit
        ) {
            source.inputStream().use { input ->
                FileOutputStream(target).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        checkCancelled()
                        val read = input.read(buffer)
                        if (read <= 0) break
                        output.write(buffer, 0, read)
                    }
                    fileSyncer(output)
                }
            }
        }

        private fun moveFileWithoutOverwrite(source: File, target: File): Boolean {
            if (target.exists()) return false
            return if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                try {
                    Files.move(
                        source.toPath(),
                        target.toPath(),
                        StandardCopyOption.ATOMIC_MOVE
                    )
                    true
                } catch (_: Exception) {
                    if (!target.exists()) source.renameTo(target) else false
                }
            } else {
                source.renameTo(target)
            }
        }

        private fun resolveConfinedProfileFile(profileDir: File, fileName: String): File {
            if (fileName.isBlank() ||
                fileName == "." ||
                fileName == ".." ||
                fileName.contains('/') ||
                fileName.contains('\\') ||
                fileName.contains('\u0000')
            ) {
                throw IOException("Invalid encrypted document filename.")
            }
            val candidate = File(profileDir, fileName)
            val parentCanonical = profileDir.canonicalPath
            val prefix = if (parentCanonical.endsWith(File.separator)) parentCanonical else parentCanonical + File.separator
            if (!candidate.canonicalPath.startsWith(prefix)) {
                throw IOException("Encrypted document path escapes profile storage directory.")
            }
            return candidate
        }

        fun createDefault(
            context: Context,
            masterKeyCipher: MasterKeyCipher = AndroidKeystoreMasterKeyCipher()
        ): EncryptedDocumentRepository {
            val appContext = context.applicationContext
            val db = KeyStackDatabase.getInstance(appContext)
            val keyManager = ProfileKeyManager(db.profileDao(), masterKeyCipher)
            return EncryptedDocumentRepository(
                profileDao = db.profileDao(),
                documentDao = db.documentDao(),
                keyManager = keyManager,
                vaultRootDir = File(appContext.filesDir, ENCRYPTED_VAULT_DIR),
                viewerCacheDir = File(appContext.cacheDir, VIEWER_CACHE_DIR),
                database = db
            )
        }

        fun resolvePickedDocument(contentResolver: ContentResolver, uri: Uri): PickedDocumentDraft? {
            return try {
                var displayName = "Selected document"
                var sizeBytes: Long? = null
                contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
                    ?.use { cursor ->
                        if (cursor.moveToFirst()) {
                            val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                            val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                            if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                                displayName = cursor.getString(nameIdx).ifBlank { displayName }
                            }
                            if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                                sizeBytes = cursor.getLong(sizeIdx)
                            }
                        }
                    }
                val mimeType = contentResolver.getType(uri) ?: guessMimeFromName(displayName)
                PickedDocumentDraft(
                    uri = uri,
                    displayName = displayName,
                    mimeType = mimeType,
                    sizeBytes = sizeBytes
                )
            } catch (_: Exception) {
                null
            }
        }

        fun isSupportedMimeType(mimeType: String): Boolean =
            mimeType.equals("application/pdf", ignoreCase = true) ||
                mimeType.startsWith("image/", ignoreCase = true)

        private fun guessMimeFromName(name: String): String {
            val lower = name.lowercase()
            return when {
                lower.endsWith(".pdf") -> "application/pdf"
                lower.endsWith(".jpg") || lower.endsWith(".jpeg") -> "image/jpeg"
                lower.endsWith(".png") -> "image/png"
                lower.endsWith(".webp") -> "image/webp"
                lower.endsWith(".heic") -> "image/heic"
                else -> "application/octet-stream"
            }
        }

        private fun extensionForMime(mimeType: String): String = when {
            mimeType.contains("png", ignoreCase = true) -> "png"
            mimeType.contains("webp", ignoreCase = true) -> "webp"
            mimeType.contains("heic", ignoreCase = true) -> "heic"
            else -> "jpg"
        }
    }
}
