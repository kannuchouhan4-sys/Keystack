package com.example.domain.vault

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import android.util.Base64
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
import kotlinx.coroutines.Dispatchers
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
        val message: String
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
    private val onDeleteHardwarePinKey: (String) -> Unit = {},
    private val onCancelProfileBackups: (String) -> Unit = {},
    private val fileDeleter: (File) -> Boolean = { file -> file.delete() }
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
     * Deletes a single profile's local encrypted files, scheduled backup jobs, Room rows
     * (cascading documents, credentials, backup_state, and pending_remote_uploads), and
     * Keystore keys.
     *
     * HONEST FAILURE SEMANTICS:
     * - If encrypted files on disk fail to delete, the Room profile record and keys are NOT
     *   removed so the profile stays intact and recoverable; returns [ProfileDeletionResult.PartialFailure].
     * - Does NOT claim secure physical erasure from flash storage.
     * - Never touches another profile or the user's Supabase account.
     */
    override suspend fun deleteProfileWithReport(profileId: String): ProfileDeletionResult =
        withContext(Dispatchers.IO) {
            val completedSteps = mutableListOf<String>()
            val failedSteps = mutableListOf<String>()

            val existing = profileDao.getProfileById(profileId)
                ?: return@withContext ProfileDeletionResult.Failure("Profile not found.")

            keyManager.lockProfile(existing.profileId)
            _recentActivity.value = emptyList()
            completedSteps += "Locked profile and cleared in-memory keys"

            try {
                onCancelProfileBackups(existing.profileId)
                completedSteps += "Cancelled scheduled background backups"
            } catch (_: Exception) {
                failedSteps += "Could not cancel scheduled background backups"
            }

            // Delete encrypted files BEFORE removing DB row/keys so partial failures remain recoverable.
            val docs = documentDao.getDocumentsForProfile(existing.profileId)
            val profileDir = profileStorageDir(existing.profileId)
            var fileDeletionFailed = false

            docs.forEach { doc ->
                val targetFile = File(profileDir, doc.encryptedFileName)
                if (targetFile.exists()) {
                    val deleted = runCatching { fileDeleter(targetFile) }.getOrDefault(false)
                    if (!deleted && targetFile.exists()) {
                        fileDeletionFailed = true
                    }
                }
            }

            if (profileDir.exists()) {
                val children = profileDir.walkBottomUp().toList()
                for (entry in children) {
                    if (entry.exists()) {
                        val deleted = runCatching { fileDeleter(entry) }.getOrDefault(false)
                        if (!deleted && entry.exists()) {
                            fileDeletionFailed = true
                        }
                    }
                }
            }

            if (fileDeletionFailed) {
                failedSteps += "Some encrypted local files could not be deleted"
                return@withContext ProfileDeletionResult.PartialFailure(
                    profileId = existing.profileId,
                    completedSteps = completedSteps,
                    failedSteps = failedSteps,
                    message = "Deletion stopped because some encrypted files could not be removed. Your profile record and keys were preserved so the vault remains recoverable."
                )
            }
            completedSteps += "Removed local encrypted document files"

            try {
                profileDao.deleteProfileById(existing.profileId)
                completedSteps += "Removed profile, documents, credentials, and backup records from database"
            } catch (_: Exception) {
                failedSteps += "Could not remove profile records from database"
                return@withContext ProfileDeletionResult.PartialFailure(
                    profileId = existing.profileId,
                    completedSteps = completedSteps,
                    failedSteps = failedSteps,
                    message = "Encrypted files were removed, but database records could not be deleted. Please retry deletion."
                )
            }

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
                ProfileDeletionResult.PartialFailure(
                    profileId = existing.profileId,
                    completedSteps = completedSteps,
                    failedSteps = failedSteps,
                    message = "Profile data was deleted, but some cleanup steps failed: ${failedSteps.joinToString("; ")}."
                )
            } else {
                ProfileDeletionResult.Success(existing.profileId)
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

    override suspend fun deleteDocument(profileId: String, documentId: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            try {
                val entity = documentDao.getDocumentForProfile(profileId, documentId)
                    ?: return@withContext Result.failure(NoSuchElementException("Document not found in this profile."))
                val label = runCatching { decryptEntityOrThrow(entity).name }.getOrNull() ?: "Document"
                runCatching { File(profileStorageDir(profileId), entity.encryptedFileName).delete() }
                documentDao.deleteDocumentForProfile(profileId, documentId)
                _recentActivity.update { list ->
                    listOf(
                        VaultActivityEntry(
                            title = "Deleted $label",
                            subtitle = "Removed encrypted file and database entry"
                        )
                    ) + list
                }
                Result.success(Unit)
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
                .filter { it.isFile && it.name.endsWith(".tmp") }
                .forEach { runCatching { it.delete() } }
        }
    }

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

    private fun profileStorageDir(profileId: String): File {
        val safeFolder = profileId.replace(Regex("[^A-Za-z0-9_-]"), "_")
        return File(vaultRootDir, safeFolder)
    }

    companion object {
        const val ENCRYPTED_VAULT_DIR = "encrypted_vault"
        const val VIEWER_CACHE_DIR = "secure_viewer_cache"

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
                viewerCacheDir = File(appContext.cacheDir, VIEWER_CACHE_DIR)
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
