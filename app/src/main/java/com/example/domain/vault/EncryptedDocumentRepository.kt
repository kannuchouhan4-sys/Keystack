package com.example.domain.vault

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import android.util.Base64
import androidx.room.withTransaction
import com.example.backup.BackupCancellationResult
import com.example.data.local.DocumentDao
import com.example.data.local.EncryptedDocumentEntity
import com.example.data.local.KeyStackDatabase
import com.example.data.local.ProfileDao
import com.example.security.AndroidKeystoreMasterKeyCipher
import com.example.security.MasterKeyCipher
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoEngine
import com.example.security.VaultCryptoException
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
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
    private val onCancelProfileBackups: suspend (String) -> BackupCancellationResult = {
        BackupCancellationResult(cancelled = true)
    },
    private val fileDeleter: (File) -> Boolean = { file -> file.delete() },
    private val fileRenamer: (File, File) -> Boolean = { src, dst -> src.renameTo(dst) },
    private val transactionRunner: suspend (suspend () -> Unit) -> Unit = { block ->
        if (database != null) {
            database.withTransaction { block() }
        } else {
            block()
        }
    }
) : DocumentRepository {

    private val _activeProfileId = MutableStateFlow(ProfileKeyManager.DEFAULT_PROFILE_ID)
    override val activeProfileId: StateFlow<String> = _activeProfileId.asStateFlow()

    private val _recentActivity = MutableStateFlow<List<VaultActivityEntry>>(emptyList())
    override val recentActivity: StateFlow<List<VaultActivityEntry>> = _recentActivity.asStateFlow()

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
                    restoreStagedDirectoryIfNeeded(stagedDir, profileDir)
                }
                throw ce
            } catch (e: Exception) {
                // 6. Roll back staged directory when Room transaction fails.
                if (stagedDir != null && stagedDir.exists()) {
                    val restored = runCatching { fileRenamer(stagedDir, profileDir) }.getOrDefault(false) &&
                        !stagedDir.exists() &&
                        profileDir.exists()
                    if (restored) {
                        return@withContext ProfileDeletionResult.PartialFailure(
                            profileId = existing.profileId,
                            completedSteps = completedSteps,
                            failedSteps = listOf("Database deletion transaction failed; staged encrypted files were restored"),
                            message = "Database deletion failed (${e.message ?: "transaction error"}), so staged encrypted files were restored to their original location. Your profile record and keys remain intact.",
                            orphanedEncryptedFilesRemain = false
                        )
                    } else {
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
            try {
                com.example.security.BiometricKeyHelper.deleteBiometricKey(existing.profileId)
                completedSteps += "Removed profile biometric key"
            } catch (_: Exception) {
                failedSteps += "Could not remove profile biometric key"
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

    private fun restoreStagedDirectoryIfNeeded(stagedDir: File?, originalDir: File) {
        if (stagedDir != null && stagedDir.exists() && !originalDir.exists()) {
            runCatching { fileRenamer(stagedDir, originalDir) }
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
                    tmpFile.outputStream().use { output ->
                        VaultCryptoEngine.encryptStream(
                            keyBytes = dek,
                            input = input,
                            output = output,
                            profileId = profileId,
                            documentId = documentId
                        )
                    }
                }
            }

            if (originalPlaintextSizeBytes <= 0L) {
                throw IOException("Selected file is empty.")
            }
            if (originalPlaintextSizeBytes > VaultStorageNotices.MAX_IMPORT_SIZE_BYTES) {
                throw IOException("File exceeds the 100 MB import limit.")
            }

            if (!tmpFile.renameTo(destFile)) {
                // Safe fallback move inside same app-private directory
                tmpFile.copyTo(destFile, overwrite = true)
                tmpFile.delete()
            }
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
            val encryptedMetadataBytes = keyManager.withProfileKey(profileId) { dek ->
                VaultCryptoEngine.encryptBytes(
                    keyBytes = dek,
                    plaintext = metadataJson.toByteArray(StandardCharsets.UTF_8),
                    associatedData = VaultCryptoEngine.metadataAad(profileId, documentId)
                )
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
        } catch (e: Exception) {
            // Clean up any partial/uncommitted encrypted files immediately on failure
            runCatching { tempEncryptedFile?.delete() }
            runCatching { finalEncryptedFile?.delete() }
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
            val reEncryptedBytes = keyManager.withProfileKey(profileId) { dek ->
                VaultCryptoEngine.encryptBytes(
                    keyBytes = dek,
                    plaintext = metadataJson.toByteArray(StandardCharsets.UTF_8),
                    associatedData = VaultCryptoEngine.metadataAad(profileId, documentId)
                )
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

                val encryptedFile = File(profileStorageDir(profileId), entity.encryptedFileName)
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
                val originalFile = File(profileDir, entity.encryptedFileName)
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
                        if (tombstoneFile != null && tombstoneFile.exists() && !originalFile.exists()) {
                            runCatching { fileRenamer(tombstoneFile, originalFile) }
                        }
                    }
                    throw ce
                } catch (e: Exception) {
                    if (tombstoneFile != null && tombstoneFile.exists()) {
                        val restored = runCatching { fileRenamer(tombstoneFile, originalFile) }.getOrDefault(false) &&
                            !tombstoneFile.exists() &&
                            originalFile.exists()
                        val detail = if (restored) {
                            "Database deletion failed; the original encrypted document file was restored."
                        } else {
                            "Database deletion failed and the staged encrypted file could not be restored (${tombstoneFile.name})."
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
                .filter { it.isFile && it.name.endsWith(".tmp") && !it.name.endsWith(TOMBSTONE_SUFFIX) }
                .forEach { runCatching { it.delete() } }
        }
    }

    /**
     * Lists staged deletion directories left behind by interrupted/failed post-commit cleanup
     * so callers can inspect or retry orphaned cleanup explicitly.
     */
    fun listOrphanedStagedDirectories(): List<File> =
        vaultRootDir.listFiles()
            ?.filter { it.isDirectory && it.name.startsWith(STAGED_PROFILE_PREFIX) }
            .orEmpty()

    private suspend fun decryptEntitySafely(entity: EncryptedDocumentEntity): VaultDocument {
        return try {
            decryptEntityOrThrow(entity)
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
        val json = JSONObject(String(plaintextBytes, StandardCharsets.UTF_8))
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
