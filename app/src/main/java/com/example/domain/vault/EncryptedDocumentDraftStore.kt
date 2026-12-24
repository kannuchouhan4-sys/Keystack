package com.example.domain.vault

import android.content.ContentResolver
import com.example.security.VaultCryptoEngine
import com.example.security.VaultCryptoException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Metadata for an attachment that has already been copied from a transient SAF picker URI
 * and encrypted with the owning profile's DEK inside private app storage.
 */
data class StagedDraftAttachment(
    val stagingId: String,
    val displayName: String,
    val mimeType: String,
    val sizeBytes: Long
)

/**
 * Decrypted in-memory representation of a saved Add Document draft.
 * Never persisted in plaintext or Bundle/SavedStateHandle.
 */
data class DocumentDraftPayload(
    val name: String,
    val category: DocumentCategory,
    val type: DocumentType,
    val documentNumber: String,
    val issueDateMillis: Long?,
    val expiryDateMillis: Long?,
    val notes: String,
    val stagedAttachment: StagedDraftAttachment?,
    val updatedAtMillis: Long = System.currentTimeMillis()
) {
    fun hasMeaningfulContent(): Boolean =
        name.isNotBlank() ||
            documentNumber.isNotBlank() ||
            issueDateMillis != null ||
            expiryDateMillis != null ||
            notes.isNotBlank() ||
            stagedAttachment != null
}

/**
 * Per-profile encrypted document draft store.
 *
 * SECURITY:
 * - Draft metadata is encrypted with AES-256-GCM (`draft_meta.enc`) using the profile DEK
 *   and dedicated versioned AAD `keystack:doc_draft_meta:v1:<profileId>`.
 * - Picked attachments are immediately copied from transient `content://` URIs and encrypted
 *   with chunked AES-256-GCM (`draft_attachment.enc`) using the profile DEK and dedicated
 *   versioned stream AAD bound to `(profileId, "doc_draft_file_v1:<stagingId>")`.
 * - Strictly confined to `filesDir/encrypted_document_drafts/<profileId>/` with regex validation
 *   and canonical path checks to prevent traversal attacks.
 * - Zero plaintext metadata or attachment bytes are ever written to disk.
 * - Stale drafts older than [MAX_DRAFT_AGE_MILLIS] are discarded automatically on read.
 */
class EncryptedDocumentDraftStore(
    private val draftsRootDir: File,
    private val clockMillis: () -> Long = { System.currentTimeMillis() }
) {

    suspend fun saveDraftMetadata(
        profileId: String,
        dekBytes: ByteArray,
        payload: DocumentDraftPayload
    ): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            val dir = ensureSafeProfileDir(profileId)
            val json = serializePayload(payload)
            val plaintext = json.toByteArray(StandardCharsets.UTF_8)
            val encrypted = try {
                VaultCryptoEngine.encryptBytes(
                    keyBytes = dekBytes,
                    plaintext = plaintext,
                    associatedData = draftMetadataAad(profileId)
                )
            } finally {
                plaintext.fill(0)
            }

            val destFile = File(dir, META_FILE_NAME)
            val tmpFile = File(dir, "$META_FILE_NAME.${UUID.randomUUID()}.tmp")
            try {
                FileOutputStream(tmpFile).use { out ->
                    out.write(encrypted)
                    out.flush()
                    out.fd.sync()
                }
                replaceAtomically(tmpFile, destFile)
            } catch (ce: CancellationException) {
                runCatching { tmpFile.delete() }
                throw ce
            } catch (e: Exception) {
                runCatching { tmpFile.delete() }
                throw e
            }
            Result.success(Unit)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun stageAttachmentFromUri(
        profileId: String,
        dekBytes: ByteArray,
        contentResolver: ContentResolver,
        picked: PickedDocumentDraft
    ): Result<StagedDraftAttachment> = withContext(Dispatchers.IO) {
        try {
            if (!EncryptedDocumentRepository.isSupportedMimeType(picked.mimeType)) {
                return@withContext Result.failure(
                    IOException("Unsupported file format (${picked.mimeType}). Select a PDF or image.")
                )
            }
            if (picked.sizeBytes != null && picked.sizeBytes > VaultStorageNotices.MAX_IMPORT_SIZE_BYTES) {
                return@withContext Result.failure(
                    IOException("File exceeds the 100 MB import limit.")
                )
            }
            val inputStream = contentResolver.openInputStream(picked.uri)
                ?: return@withContext Result.failure(
                    IOException("Selected file is missing or permission was revoked.")
                )
            inputStream.use { stream ->
                stageAttachmentFromStreamInternal(
                    profileId = profileId,
                    dekBytes = dekBytes,
                    inputStream = stream,
                    displayName = picked.displayName,
                    mimeType = picked.mimeType
                )
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun stageAttachmentFromStream(
        profileId: String,
        dekBytes: ByteArray,
        inputStream: InputStream,
        displayName: String,
        mimeType: String
    ): Result<StagedDraftAttachment> = withContext(Dispatchers.IO) {
        try {
            stageAttachmentFromStreamInternal(profileId, dekBytes, inputStream, displayName, mimeType)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private fun stageAttachmentFromStreamInternal(
        profileId: String,
        dekBytes: ByteArray,
        inputStream: InputStream,
        displayName: String,
        mimeType: String
    ): Result<StagedDraftAttachment> {
        if (!EncryptedDocumentRepository.isSupportedMimeType(mimeType)) {
            return Result.failure(IOException("Unsupported file format ($mimeType). Select a PDF or image."))
        }
        val dir = ensureSafeProfileDir(profileId)
        val stagingId = UUID.randomUUID().toString()
        val tmpFile = File(dir, "$ATTACHMENT_FILE_NAME.$stagingId.tmp")
        val destFile = File(dir, ATTACHMENT_FILE_NAME)

        return try {
            val totalPlaintextBytes = FileOutputStream(tmpFile).use { out ->
                val written = VaultCryptoEngine.encryptStream(
                    keyBytes = dekBytes,
                    input = inputStream,
                    output = out,
                    profileId = profileId,
                    documentId = draftAttachmentAadId(stagingId)
                )
                out.flush()
                out.fd.sync()
                written
            }
            if (totalPlaintextBytes <= 0L) {
                runCatching { tmpFile.delete() }
                return Result.failure(IOException("Selected file is empty."))
            }
            if (totalPlaintextBytes > VaultStorageNotices.MAX_IMPORT_SIZE_BYTES) {
                runCatching { tmpFile.delete() }
                return Result.failure(IOException("File exceeds the 100 MB import limit."))
            }
            replaceAtomically(tmpFile, destFile)
            Result.success(
                StagedDraftAttachment(
                    stagingId = stagingId,
                    displayName = displayName.ifBlank { "Attachment" }.take(180),
                    mimeType = mimeType,
                    sizeBytes = totalPlaintextBytes
                )
            )
        } catch (ce: CancellationException) {
            runCatching { tmpFile.delete() }
            throw ce
        } catch (e: Exception) {
            runCatching { tmpFile.delete() }
            Result.failure(e)
        }
    }

    suspend fun loadDraft(
        profileId: String,
        dekBytes: ByteArray,
        nowMillis: Long = clockMillis()
    ): DocumentDraftPayload? = withContext(Dispatchers.IO) {
        val dir = resolveSafeProfileDirOrNull(profileId) ?: return@withContext null
        val metaFile = File(dir, META_FILE_NAME)
        if (!metaFile.isFile) return@withContext null

        try {
            val envelope = metaFile.readBytes()
            val plaintext = VaultCryptoEngine.decryptBytes(
                keyBytes = dekBytes,
                envelope = envelope,
                associatedData = draftMetadataAad(profileId)
            )
            val json = try {
                String(plaintext, StandardCharsets.UTF_8)
            } finally {
                plaintext.fill(0)
            }
            val parsed = parsePayload(json) ?: return@withContext null
            val ageMillis = nowMillis - parsed.updatedAtMillis
            if (ageMillis > MAX_DRAFT_AGE_MILLIS || parsed.updatedAtMillis <= 0L) {
                deleteDraftInternal(profileId)
                return@withContext null
            }

            val attachmentFile = File(dir, ATTACHMENT_FILE_NAME)
            val validAttachment = parsed.stagedAttachment?.takeIf {
                it.stagingId.isNotBlank() && attachmentFile.isFile && attachmentFile.length() > 0L
            }
            val resolved = parsed.copy(stagedAttachment = validAttachment)
            if (!resolved.hasMeaningfulContent()) null else resolved
        } catch (_: VaultCryptoException) {
            null
        } catch (_: Exception) {
            null
        }
    }

    fun getStagedAttachmentFile(profileId: String): File? {
        val dir = resolveSafeProfileDirOrNull(profileId) ?: return null
        val file = File(dir, ATTACHMENT_FILE_NAME)
        return file.takeIf { it.isFile && it.length() > 0L }
    }

    suspend fun removeStagedAttachment(profileId: String) = withContext(Dispatchers.IO) {
        val dir = resolveSafeProfileDirOrNull(profileId) ?: return@withContext
        runCatching { File(dir, ATTACHMENT_FILE_NAME).delete() }
    }

    suspend fun deleteDraft(profileId: String) = withContext(Dispatchers.IO) {
        deleteDraftInternal(profileId)
    }

    fun deleteDraftBlocking(profileId: String) {
        deleteDraftInternal(profileId)
    }

    fun hasEncryptedDraftFile(profileId: String): Boolean {
        val dir = resolveSafeProfileDirOrNull(profileId) ?: return false
        return File(dir, META_FILE_NAME).isFile || File(dir, ATTACHMENT_FILE_NAME).isFile
    }

    fun cleanupTempFiles() {
        runCatching {
            if (!draftsRootDir.exists()) return
            draftsRootDir.walkTopDown()
                .filter { it.isFile && it.name.endsWith(".tmp") }
                .forEach { runCatching { it.delete() } }
        }
    }

    private fun deleteDraftInternal(profileId: String) {
        val dir = resolveSafeProfileDirOrNull(profileId) ?: return
        runCatching {
            dir.listFiles()?.forEach { runCatching { it.delete() } }
            dir.delete()
        }
    }

    private fun ensureSafeProfileDir(profileId: String): File {
        val dir = resolveSafeProfileDirOrNull(profileId)
            ?: throw SecurityException("Invalid profile identifier for encrypted draft storage.")
        if (!dir.exists() && !dir.mkdirs()) {
            throw IOException("Unable to create encrypted draft directory.")
        }
        return dir
    }

    private fun resolveSafeProfileDirOrNull(profileId: String): File? {
        if (!SAFE_PROFILE_ID_REGEX.matches(profileId)) return null
        return try {
            val canonicalRoot = draftsRootDir.canonicalFile
            val candidate = File(canonicalRoot, profileId).canonicalFile
            if (candidate.parentFile != canonicalRoot) null else candidate
        } catch (_: IOException) {
            null
        }
    }

    private fun replaceAtomically(tmpFile: File, destFile: File) {
        if (destFile.exists()) {
            val renamed = tmpFile.renameTo(destFile)
            if (!renamed) {
                if (!destFile.delete() || !tmpFile.renameTo(destFile)) {
                    throw IOException("Unable to replace encrypted draft file atomically.")
                }
            }
        } else if (!tmpFile.renameTo(destFile)) {
            throw IOException("Unable to finalize encrypted draft file.")
        }
    }

    private fun serializePayload(payload: DocumentDraftPayload): String {
        return JSONObject().apply {
            put("v", DRAFT_VERSION)
            put("name", payload.name)
            put("category", payload.category.name)
            put("type", payload.type.name)
            put("documentNumber", payload.documentNumber)
            if (payload.issueDateMillis != null) put("issueDateMillis", payload.issueDateMillis)
            if (payload.expiryDateMillis != null) put("expiryDateMillis", payload.expiryDateMillis)
            put("notes", payload.notes)
            put("updatedAtMillis", payload.updatedAtMillis)
            payload.stagedAttachment?.let { att ->
                put(
                    "attachment",
                    JSONObject().apply {
                        put("stagingId", att.stagingId)
                        put("displayName", att.displayName)
                        put("mimeType", att.mimeType)
                        put("sizeBytes", att.sizeBytes)
                    }
                )
            }
        }.toString()
    }

    private fun parsePayload(json: String): DocumentDraftPayload? {
        return runCatching {
            val obj = JSONObject(json)
            if (obj.optInt("v", -1) != DRAFT_VERSION) return null
            val category = runCatching {
                DocumentCategory.valueOf(obj.optString("category", DocumentCategory.IDENTITY.name))
            }.getOrDefault(DocumentCategory.IDENTITY)
            val type = runCatching {
                DocumentType.valueOf(obj.optString("type", DocumentType.AADHAAR_CARD.name))
            }.getOrDefault(DocumentType.AADHAAR_CARD)
            val issueDateMillis = if (obj.has("issueDateMillis") && !obj.isNull("issueDateMillis")) {
                obj.getLong("issueDateMillis")
            } else {
                null
            }
            val expiryDateMillis = if (obj.has("expiryDateMillis") && !obj.isNull("expiryDateMillis")) {
                obj.getLong("expiryDateMillis")
            } else {
                null
            }
            val attachment = obj.optJSONObject("attachment")?.let { att ->
                val stagingId = att.optString("stagingId", "")
                val displayName = att.optString("displayName", "")
                val mimeType = att.optString("mimeType", "")
                val sizeBytes = att.optLong("sizeBytes", -1L)
                if (stagingId.isNotBlank() && mimeType.isNotBlank() && sizeBytes > 0L) {
                    StagedDraftAttachment(
                        stagingId = stagingId,
                        displayName = displayName.ifBlank { "Attachment" },
                        mimeType = mimeType,
                        sizeBytes = sizeBytes
                    )
                } else {
                    null
                }
            }
            DocumentDraftPayload(
                name = obj.optString("name", ""),
                category = category,
                type = type,
                documentNumber = obj.optString("documentNumber", ""),
                issueDateMillis = issueDateMillis,
                expiryDateMillis = expiryDateMillis,
                notes = obj.optString("notes", ""),
                stagedAttachment = attachment,
                updatedAtMillis = obj.optLong("updatedAtMillis", 0L)
            )
        }.getOrNull()
    }

    companion object {
        const val DRAFTS_DIR = "encrypted_document_drafts"
        const val MAX_DRAFT_AGE_MILLIS = 7L * 24L * 60L * 60L * 1000L
        private const val DRAFT_VERSION = 1
        private const val META_FILE_NAME = "draft_meta.enc"
        private const val ATTACHMENT_FILE_NAME = "draft_attachment.enc"
        private val SAFE_PROFILE_ID_REGEX = Regex("^[A-Za-z0-9_-]{1,128}$")

        fun draftMetadataAad(profileId: String): ByteArray =
            "keystack:doc_draft_meta:v$DRAFT_VERSION:$profileId".toByteArray(StandardCharsets.UTF_8)

        fun draftAttachmentAadId(stagingId: String): String =
            "doc_draft_file_v$DRAFT_VERSION:$stagingId"
    }
}
