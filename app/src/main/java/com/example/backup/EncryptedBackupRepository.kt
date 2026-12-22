package com.example.backup

import android.util.Base64
import androidx.room.withTransaction
import com.example.data.local.BackupStateDao
import com.example.data.local.CredentialDao
import com.example.data.local.DocumentDao
import com.example.data.local.EncryptedCredentialEntity
import com.example.data.local.EncryptedDocumentEntity
import com.example.data.local.KeyStackDatabase
import com.example.data.local.PendingRemoteUploadEntity
import com.example.data.local.ProfileDao
import com.example.data.local.ProfileEntity
import com.example.domain.auth.AutoLockTimeout
import com.example.domain.auth.ProfileSecurityMethod
import com.example.security.PinHardwareKeyCipher
import com.example.security.PinHardwareKeyInvalidatedException
import com.example.security.PinHardwareUnavailableException
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoEngine
import com.example.security.VaultCryptoException
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/**
 * Coordinates zero-plaintext encrypted Google Drive (`appDataFolder`) backup, version history,
 * retention, and atomic same-device / new-device restore.
 *
 * SECURITY GUARANTEES:
 * - Only encrypted `.enc` blobs, encrypted document metadata, encrypted credential payloads,
 *   encrypted profile info, non-sensitive metadata, SHA-256 digests, and the portable
 *   HKDF-SHA256 recovery-key DEK envelope are uploaded.
 * - Device-specific keys (`pinKeyEnvelopeBase64`, `biometricKeyEnvelopeBase64`,
 *   `wrappedDekBase64`, Android Keystore keys) and plaintext secrets are NEVER uploaded.
 * - Restore verifies the user's recovery key FIRST before downloading/staging blobs, validates
 *   streaming SHA-256 checksums and AES-GCM authentication tags in a staging directory, creates
 *   a fresh local v2 hardware-bound PIN/password envelope, and swaps Room + files atomically
 *   with rollback so partial failures never corrupt an existing vault.
 */
class EncryptedBackupRepository(
    private val database: KeyStackDatabase,
    private val profileDao: ProfileDao,
    private val documentDao: DocumentDao,
    private val credentialDao: CredentialDao,
    private val keyManager: ProfileKeyManager,
    private val pinHardwareKeyCipher: PinHardwareKeyCipher?,
    private val vaultRootDir: File,
    private val restoreStageRootDir: File,
    private val driveClient: DriveAppDataClient,
    private val authProvider: DriveAuthTokenProvider,
    private val preferencesStore: BackupPreferencesStore,
    private val kdfIterations: Int = ProfileKeyEnvelopes.DEFAULT_PBKDF2_ITERATIONS,
    private val nowMillis: () -> Long = { System.currentTimeMillis() },
    private val transactionRunner: suspend (suspend () -> Unit) -> Unit = { block ->
        database.withTransaction { block() }
    },
    private val backupStateDao: BackupStateDao? = null,
    private val restoreFileOps: RestoreFileOps = DefaultRestoreFileOps
) {
    private val operationMutex = Mutex()
    private val restoreJournalLock = Any()
    private val restoreJournalStore = RestoreJournalStore(vaultRootDir, restoreFileOps)
    private val _pendingRestoreIssues = MutableStateFlow<List<RestoreJournalEntry>>(emptyList())
    val pendingRestoreIssues: StateFlow<List<RestoreJournalEntry>> = _pendingRestoreIssues.asStateFlow()

    @Volatile
    private var inMemoryRestoreWarnings: List<RestoreJournalEntry> = emptyList()

    fun isOperationRunning(): Boolean = operationMutex.isLocked

    fun hasBlockingRestoreRecovery(profileId: String): Boolean {
        val current = _pendingRestoreIssues.value
        return current.any { entry ->
            (entry.profileId.isBlank() || entry.profileId == profileId) &&
                (entry.state == RestoreJournalState.RECOVERY_REQUIRED ||
                    entry.state == RestoreJournalState.ROLLBACK_REQUIRED ||
                    entry.state == RestoreJournalState.OLD_DATA_STAGED ||
                    entry.state == RestoreJournalState.DATABASE_UPDATED ||
                    entry.state == RestoreJournalState.NEW_DATA_VERIFIED ||
                    entry.durabilityUncertain)
        }
    }

    suspend fun fetchConnectedAccount(): Result<DriveAccountInfo> = withContext(Dispatchers.IO) {
        try {
            val token = requireAccessToken()
            Result.success(driveClient.fetchAccountInfo(token))
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun performBackup(
        profileId: String,
        onProgress: (BackupProgressState) -> Unit = {}
    ): Result<BackupResultSummary> = withContext(Dispatchers.IO) {
        if (!operationMutex.tryLock()) {
            return@withContext Result.failure(IllegalStateException("A backup or restore is already in progress."))
        }

        val uploadedRemoteIds = mutableListOf<String>()
        var currentBackupId: String? = null
        var accessToken: String? = null
        try {
            onProgress(BackupProgressState(isRunning = true, stage = BackupStage.PREPARING))

            if (!keyManager.isProfileUnlocked(profileId)) {
                throw VaultCryptoException("Unlock this profile before running a backup.")
            }
            if (hasBlockingRestoreRecovery(profileId)) {
                throw IllegalStateException("An interrupted restore requires recovery before running a backup.")
            }

            val token = requireAccessToken()
            accessToken = token

            // Clean up any orphaned unverified remote uploads left behind by an interrupted process death.
            cleanupOrphanedRemoteUploads(token, profileId)

            val profile = profileDao.getProfileById(profileId)
                ?: throw IOException("Active profile not found.")
            val recoveryEnvelope = profile.recoveryKeyEnvelopeBase64
            if (recoveryEnvelope.isNullOrBlank()) {
                throw VaultCryptoException("Recovery key is required before creating an encrypted cloud backup.")
            }

            val docs = documentDao.getDocumentsForProfile(profileId)
            val creds = credentialDao.getCredentialsForProfile(profileId)
            val profileDir = profileStorageDir(profileId)

            data class LocalBlobPlan(
                val doc: EncryptedDocumentEntity,
                val file: File,
                val sizeBytes: Long,
                val sha256Hex: String,
                val remoteName: String
            )

            val backupId = "bkp_${nowMillis()}_${UUID.randomUUID().toString().replace("-", "").take(10)}"
            currentBackupId = backupId
            val plans = docs.map { doc ->
                val encFile = resolveConfinedChild(profileDir, doc.encryptedFileName)
                if (!encFile.exists() || !encFile.isFile) {
                    throw IOException("Encrypted document file is missing on device and cannot be backed up.")
                }
                val size = encFile.length()
                val sha = BackupCrypto.sha256Hex(encFile)
                LocalBlobPlan(
                    doc = doc,
                    file = encFile,
                    sizeBytes = size,
                    sha256Hex = sha,
                    remoteName = "${BLOB_FILE_PREFIX}${profileId}_${backupId}_${doc.documentId}.enc"
                )
            }

            val totalBytes = plans.sumOf { it.sizeBytes }
            var uploadedBytesSoFar = 0L
            val objectRefs = mutableListOf<BackupObjectRef>()

            onProgress(
                BackupProgressState(
                    isRunning = true,
                    stage = BackupStage.UPLOADING_FILES,
                    completedObjects = 0,
                    totalObjects = plans.size,
                    transferredBytes = 0L,
                    totalBytes = totalBytes
                )
            )

            for ((index, plan) in plans.withIndex()) {
                val baseBytes = uploadedBytesSoFar
                val uploaded = driveClient.uploadFile(
                    accessToken = token,
                    fileName = plan.remoteName,
                    mimeType = "application/octet-stream",
                    appProperties = mapOf(
                        PROP_TYPE to TYPE_BLOB,
                        PROP_PROFILE_ID to profileId,
                        PROP_BACKUP_ID to backupId,
                        PROP_DOC_ID to plan.doc.documentId,
                        PROP_SHA256 to plan.sha256Hex
                    ),
                    sourceFile = plan.file,
                    expectedSizeBytes = plan.sizeBytes,
                    onBytesWritten = { written ->
                        onProgress(
                            BackupProgressState(
                                isRunning = true,
                                stage = BackupStage.UPLOADING_FILES,
                                completedObjects = index,
                                totalObjects = plans.size,
                                transferredBytes = (baseBytes + written).coerceAtMost(totalBytes),
                                totalBytes = totalBytes
                            )
                        )
                    }
                )
                uploadedRemoteIds += uploaded.id
                backupStateDao?.recordPendingRemoteUpload(
                    PendingRemoteUploadEntity(
                        backupId = backupId,
                        remoteFileId = uploaded.id,
                        profileId = profileId,
                        createdAtMillis = nowMillis()
                    )
                )
                uploadedBytesSoFar += plan.sizeBytes
                objectRefs += BackupObjectRef(
                    documentId = plan.doc.documentId,
                    encryptedFileName = plan.doc.encryptedFileName,
                    remoteFileId = uploaded.id,
                    remoteFileName = plan.remoteName,
                    sizeBytes = plan.sizeBytes,
                    sha256Hex = plan.sha256Hex
                )
            }

            onProgress(
                BackupProgressState(
                    isRunning = true,
                    stage = BackupStage.UPLOADING_MANIFEST,
                    completedObjects = plans.size,
                    totalObjects = plans.size,
                    transferredBytes = totalBytes,
                    totalBytes = totalBytes
                )
            )

            val createdAt = nowMillis()
            val sensitiveManifest = BackupSensitiveManifest(
                displayLabel = profile.displayLabel,
                profileCreatedAtMillis = profile.createdAtMillis,
                profileLastActiveAtMillis = profile.lastActiveAtMillis,
                keyVersion = profile.keyVersion,
                securityMethod = profile.securityMethod,
                encryptedProfileInfoBase64 = profile.encryptedProfileInfoBase64,
                autoLockTimeoutSeconds = profile.autoLockTimeoutSeconds,
                documents = docs.map {
                    BackupDocumentRecord(
                        documentId = it.documentId,
                        encryptedMetadataBase64 = it.encryptedMetadataBase64,
                        encryptedFileName = it.encryptedFileName,
                        createdAtMillis = it.createdAtMillis,
                        updatedAtMillis = it.updatedAtMillis,
                        encryptionVersion = it.encryptionVersion
                    )
                },
                credentials = creds.map {
                    BackupCredentialRecord(
                        credentialId = it.credentialId,
                        encryptedPayloadBase64 = it.encryptedPayloadBase64,
                        createdAtMillis = it.createdAtMillis,
                        updatedAtMillis = it.updatedAtMillis,
                        encryptionVersion = it.encryptionVersion
                    )
                },
                objects = objectRefs
            )

            val sensitiveJson = serializeSensitiveManifest(sensitiveManifest)
            BackupCrypto.assertNoForbiddenFields(sensitiveJson)
            val sensitiveBytes = sensitiveJson.toByteArray(StandardCharsets.UTF_8)
            val encryptedManifestB64 = try {
                keyManager.withProfileKey(profileId) { dek ->
                    BackupCrypto.encryptManifest(
                        dekBytes = dek,
                        profileId = profileId,
                        backupId = backupId,
                        plaintextJsonBytes = sensitiveBytes,
                        formatVersion = BACKUP_FORMAT_VERSION,
                        schemaVersion = BACKUP_SCHEMA_VERSION
                    )
                }
            } finally {
                sensitiveBytes.fill(0)
            }

            val manifestDigest = BackupCrypto.sha256Hex(
                encryptedManifestB64.toByteArray(StandardCharsets.UTF_8)
            )
            val expectedBlobs = objectRefs.map { ref ->
                ExpectedBlobRef(remoteFileId = ref.remoteFileId, sizeBytes = ref.sizeBytes)
            }

            // PHASE 1: Always upload the manifest as IN_PROGRESS with NO verification completion markers.
            // If Android kills the process before verification completes, this backup can never appear VERIFIED.
            val inProgressHeader = BackupManifestHeader(
                backupId = backupId,
                profileId = profileId,
                formatVersion = BACKUP_FORMAT_VERSION,
                schemaVersion = BACKUP_SCHEMA_VERSION,
                status = BackupStatus.IN_PROGRESS,
                createdAtMillis = createdAt,
                documentCount = docs.size,
                credentialCount = creds.size,
                totalSizeBytes = totalBytes,
                objectCount = objectRefs.size,
                recoveryKeyEnvelopeBase64 = recoveryEnvelope,
                encryptedManifestBase64 = encryptedManifestB64,
                manifestSha256Hex = manifestDigest,
                verifiedAtMillis = 0L,
                verifiedBlobCount = 0,
                expectedBlobs = expectedBlobs
            )
            val inProgressManifestJson = serializeManifestHeader(inProgressHeader)
            BackupCrypto.assertNoForbiddenFields(inProgressManifestJson)

            val inProgressManifestBytes = inProgressManifestJson.toByteArray(StandardCharsets.UTF_8)
            val manifestFileName = "${MANIFEST_FILE_PREFIX}${profileId}_${backupId}.json"
            val remoteManifest = driveClient.uploadBytes(
                accessToken = token,
                fileName = manifestFileName,
                mimeType = "application/json",
                appProperties = mapOf(
                    PROP_TYPE to TYPE_MANIFEST,
                    PROP_PROFILE_ID to profileId,
                    PROP_BACKUP_ID to backupId,
                    PROP_STATUS to BackupStatus.IN_PROGRESS.storageKey
                ),
                content = inProgressManifestBytes
            )
            uploadedRemoteIds += remoteManifest.id
            backupStateDao?.recordPendingRemoteUpload(
                PendingRemoteUploadEntity(
                    backupId = backupId,
                    remoteFileId = remoteManifest.id,
                    profileId = profileId,
                    createdAtMillis = nowMillis()
                )
            )

            onProgress(
                BackupProgressState(
                    isRunning = true,
                    stage = BackupStage.VERIFYING,
                    completedObjects = plans.size,
                    totalObjects = plans.size,
                    transferredBytes = totalBytes,
                    totalBytes = totalBytes
                )
            )

            // Verify uploaded IN_PROGRESS manifest exists with expected size before checking blobs.
            val verifyInProgressMeta = driveClient.getFileMetadata(token, remoteManifest.id)
            if (verifyInProgressMeta.sizeBytes != inProgressManifestBytes.size.toLong()) {
                throw IOException("Uploaded backup manifest size mismatch during verification.")
            }
            if (verifyInProgressMeta.appProperties[PROP_STATUS] == BackupStatus.VERIFIED.storageKey) {
                throw IOException("Unexpected premature VERIFIED state on uploaded manifest.")
            }

            // Verify every referenced encrypted blob exists and matches its exact expected byte size.
            for (ref in objectRefs) {
                val remoteMeta = driveClient.getFileMetadata(token, ref.remoteFileId)
                if (remoteMeta.sizeBytes != ref.sizeBytes) {
                    throw IOException("Uploaded file size mismatch during verification.")
                }
            }

            // PHASE 2: Only after EVERY remote blob and manifest check succeeds, atomically update
            // the remote manifest content and appProperties to VERIFIED with completion markers.
            val verifiedAtMillis = nowMillis().coerceAtLeast(createdAt)
            val verifiedHeader = inProgressHeader.copy(
                status = BackupStatus.VERIFIED,
                verifiedAtMillis = verifiedAtMillis,
                verifiedBlobCount = objectRefs.size
            )
            val verifiedManifestJson = serializeManifestHeader(verifiedHeader)
            BackupCrypto.assertNoForbiddenFields(verifiedManifestJson)
            val verifiedManifestBytes = verifiedManifestJson.toByteArray(StandardCharsets.UTF_8)

            driveClient.updateFileMetadataAndContent(
                accessToken = token,
                fileId = remoteManifest.id,
                mimeType = "application/json",
                appProperties = mapOf(
                    PROP_TYPE to TYPE_MANIFEST,
                    PROP_PROFILE_ID to profileId,
                    PROP_BACKUP_ID to backupId,
                    PROP_STATUS to BackupStatus.VERIFIED.storageKey,
                    PROP_VERIFIED_AT to verifiedAtMillis.toString(),
                    PROP_VERIFIED_BLOB_COUNT to objectRefs.size.toString()
                ),
                content = verifiedManifestBytes
            )

            // Confirm the final remote manifest status update actually persisted before marking success locally.
            val finalMeta = driveClient.getFileMetadata(token, remoteManifest.id)
            val persistedVerifiedAt = finalMeta.appProperties[PROP_VERIFIED_AT]?.toLongOrNull() ?: 0L
            val persistedBlobCount = finalMeta.appProperties[PROP_VERIFIED_BLOB_COUNT]?.toIntOrNull() ?: -1
            if (finalMeta.sizeBytes != verifiedManifestBytes.size.toLong() ||
                finalMeta.appProperties[PROP_STATUS] != BackupStatus.VERIFIED.storageKey ||
                persistedVerifiedAt != verifiedAtMillis ||
                persistedBlobCount != objectRefs.size
            ) {
                throw IOException("Final backup manifest VERIFIED status update could not be confirmed.")
            }

            // Backup is fully verified and confirmed remotely — clear rollback list and pending rows.
            uploadedRemoteIds.clear()
            backupStateDao?.clearPendingRemoteUploadsForBackup(backupId)

            preferencesStore.recordCompletedBackup(
                createdAtMillis = createdAt,
                totalSizeBytes = totalBytes,
                documentCount = docs.size,
                credentialCount = creds.size
            )

            onProgress(
                BackupProgressState(
                    isRunning = true,
                    stage = BackupStage.CLEANING_UP,
                    completedObjects = plans.size,
                    totalObjects = plans.size,
                    transferredBytes = totalBytes,
                    totalBytes = totalBytes
                )
            )
            val retentionKeep = preferencesStore.getPreferences().retentionCount.coerceAtLeast(1)
            val pruned = try {
                enforceRetentionPolicy(token, profileId, retentionKeep)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                0
            }

            onProgress(
                BackupProgressState(
                    isRunning = false,
                    stage = BackupStage.COMPLETED,
                    completedObjects = plans.size,
                    totalObjects = plans.size,
                    transferredBytes = totalBytes,
                    totalBytes = totalBytes
                )
            )

            Result.success(
                BackupResultSummary(
                    backupId = backupId,
                    remoteManifestFileId = remoteManifest.id,
                    createdAtMillis = createdAt,
                    documentCount = docs.size,
                    credentialCount = creds.size,
                    objectCount = objectRefs.size,
                    totalSizeBytes = totalBytes,
                    prunedBackupsCount = pruned
                )
            )
        } catch (ce: CancellationException) {
            onProgress(BackupProgressState(isRunning = false, stage = BackupStage.IDLE))
            throw ce
        } catch (e: Exception) {
            // Best-effort cleanup so interrupted uploads never leave broken backups in Drive.
            // Any file whose deletion fails stays in pending_remote_uploads for cleanup on the next run.
            val tokenForCleanup = accessToken
            if (!tokenForCleanup.isNullOrBlank() && uploadedRemoteIds.isNotEmpty()) {
                uploadedRemoteIds.forEach { fileId ->
                    val deleted = runCatching {
                        driveClient.deleteFile(tokenForCleanup, fileId)
                    }.isSuccess
                    if (deleted && currentBackupId != null) {
                        backupStateDao?.deletePendingRemoteUpload(profileId, fileId)
                    }
                }
            }
            onProgress(BackupProgressState(isRunning = false, stage = BackupStage.IDLE))
            Result.failure(e)
        } finally {
            operationMutex.unlock()
        }
    }

    /**
     * Cleans up unverified remote uploads for [profileId] from TWO sources:
     * 1. Locally tracked `pending_remote_uploads` rows in Room.
     * 2. Remote orphan discovery using KeyStack naming conventions and `appProperties`
     *    (closes the process-death window between remote upload completion and local Room insert).
     *
     * SAFETY:
     * - Fails closed (deletes nothing) if listing remote manifests fails.
     * - NEVER deletes any manifest or blob belonging to a backup whose manifest reports VERIFIED.
     * - NEVER touches files belonging to another profile.
     */
    suspend fun cleanupOrphanedRemoteUploads(
        accessToken: String,
        profileId: String
    ): Int {
        val manifests = try {
            listManifestFilesForProfile(accessToken, profileId)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: DriveUnauthorizedException) {
            throw e
        } catch (_: Exception) {
            return 0
        }

        val remoteBlobs = try {
            driveClient.listFiles(accessToken, "${BLOB_FILE_PREFIX}${profileId}_")
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: DriveUnauthorizedException) {
            throw e
        } catch (_: Exception) {
            emptyList()
        }

        val protectedBackupIds = mutableSetOf<String>()
        val protectedFileIds = mutableSetOf<String>()
        for (manifest in manifests) {
            val backupId = extractBackupIdFromManifest(manifest, profileId)
            val isVerifiedMarker = manifest.appProperties[PROP_STATUS] == BackupStatus.VERIFIED.storageKey
            if (isVerifiedMarker) {
                protectedFileIds += manifest.id
                if (!backupId.isNullOrBlank()) {
                    protectedBackupIds += backupId
                }
            }
        }
        for (blob in remoteBlobs) {
            val backupId = extractBackupIdFromBlob(blob, profileId)
            if (!backupId.isNullOrBlank() && backupId in protectedBackupIds) {
                protectedFileIds += blob.id
            }
        }

        var cleaned = 0
        val deletedRemoteIds = mutableSetOf<String>()

        // 1. Clean locally tracked pending uploads (never deleting any protected verified file).
        val dao = backupStateDao
        if (dao != null) {
            val pending = dao.getPendingRemoteUploadsForProfile(profileId)
            for (entry in pending) {
                if (entry.remoteFileId in protectedFileIds || entry.backupId in protectedBackupIds) {
                    dao.deletePendingRemoteUpload(profileId, entry.remoteFileId)
                    continue
                }
                if (deleteRemoteOrIgnoreMissing(accessToken, entry.remoteFileId)) {
                    dao.deletePendingRemoteUpload(profileId, entry.remoteFileId)
                    deletedRemoteIds += entry.remoteFileId
                    cleaned++
                }
            }
        }

        // 2. Discover and clean untracked remote orphans for this profile (never touching verified backups).
        for (manifest in manifests) {
            if (manifest.id in protectedFileIds || manifest.id in deletedRemoteIds) continue
            val ownerProfile = manifest.appProperties[PROP_PROFILE_ID]
            if (!ownerProfile.isNullOrBlank() && ownerProfile != profileId) continue
            val backupId = extractBackupIdFromManifest(manifest, profileId)
            if (backupId.isNullOrBlank() || backupId in protectedBackupIds) continue
            if (manifest.appProperties[PROP_STATUS] != BackupStatus.VERIFIED.storageKey) {
                if (deleteRemoteOrIgnoreMissing(accessToken, manifest.id)) {
                    deletedRemoteIds += manifest.id
                    cleaned++
                }
            }
        }
        for (blob in remoteBlobs) {
            if (blob.id in protectedFileIds || blob.id in deletedRemoteIds) continue
            val ownerProfile = blob.appProperties[PROP_PROFILE_ID]
            if (!ownerProfile.isNullOrBlank() && ownerProfile != profileId) continue
            val backupId = extractBackupIdFromBlob(blob, profileId)
            if (backupId.isNullOrBlank() || backupId in protectedBackupIds) continue
            if (deleteRemoteOrIgnoreMissing(accessToken, blob.id)) {
                deletedRemoteIds += blob.id
                cleaned++
            }
        }

        return cleaned
    }

    private suspend fun deleteRemoteOrIgnoreMissing(accessToken: String, remoteFileId: String): Boolean {
        return try {
            driveClient.deleteFile(accessToken, remoteFileId)
            true
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            e is DriveNotFoundException ||
                e.message?.contains("404") == true ||
                e.message?.contains("not found", ignoreCase = true) == true
        }
    }

    private fun extractBackupIdFromManifest(file: BackupDriveFile, profileId: String): String? {
        file.appProperties[PROP_BACKUP_ID]?.takeIf { it.isNotBlank() }?.let { return it }
        val prefix = "${MANIFEST_FILE_PREFIX}${profileId}_"
        if (!file.name.startsWith(prefix) || !file.name.endsWith(".json")) return null
        return file.name.removePrefix(prefix).removeSuffix(".json").ifBlank { null }
    }

    private fun extractBackupIdFromBlob(file: BackupDriveFile, profileId: String): String? {
        file.appProperties[PROP_BACKUP_ID]?.takeIf { it.isNotBlank() }?.let { return it }
        val prefix = "${BLOB_FILE_PREFIX}${profileId}_"
        if (!file.name.startsWith(prefix) || !file.name.endsWith(".enc")) return null
        val remainder = file.name.removePrefix(prefix).removeSuffix(".enc")
        // Expected backupId format: bkp_<digits>_<hex>
        val match = Regex("^(bkp_\\d+_[A-Za-z0-9]+)_").find(remainder)
        return match?.groupValues?.getOrNull(1) ?: remainder.substringBeforeLast("_", "").ifBlank { null }
    }

    suspend fun listBackups(
        profileIdFilter: String? = null
    ): Result<List<BackupVersionSummary>> = withContext(Dispatchers.IO) {
        try {
            val token = requireAccessToken()
            val prefix = if (!profileIdFilter.isNullOrBlank()) {
                "${MANIFEST_FILE_PREFIX}${profileIdFilter}_"
            } else {
                MANIFEST_FILE_PREFIX
            }
            val files = driveClient.listFiles(token, prefix)
            val summaries = files.mapNotNull { file ->
                parseSummarySafely(token, file)
            }.filter { summary ->
                profileIdFilter.isNullOrBlank() || summary.profileId == profileIdFilter
            }.sortedByDescending { it.createdAtMillis }
            Result.success(summaries)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun deleteBackup(
        summary: BackupVersionSummary,
        allowDeleteLastVerified: Boolean = false
    ): Result<Unit> = withContext(Dispatchers.IO) {
        if (!operationMutex.tryLock()) {
            return@withContext Result.failure(IllegalStateException("A backup or restore is already in progress."))
        }
        try {
            val token = requireAccessToken()
            if (!allowDeleteLastVerified && summary.status == BackupStatus.VERIFIED) {
                val allForProfile = listManifestFilesForProfile(token, summary.profileId)
                    .mapNotNull { parseSummarySafely(token, it) }
                    .filter { it.status == BackupStatus.VERIFIED }
                if (allForProfile.size <= 1 && allForProfile.any { it.backupId == summary.backupId }) {
                    return@withContext Result.failure(
                        IllegalStateException(
                            "KeyStack protects your last verified backup. Create a newer backup before deleting this one."
                        )
                    )
                }
            }
            deleteBackupByManifestId(token, summary.profileId, summary.backupId, summary.remoteManifestFileId)
            Result.success(Unit)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            operationMutex.unlock()
        }
    }

    /**
     * Restores a verified encrypted backup on the same device OR a brand-new device.
     *
     * 1. Downloads and validates manifest header & forbidden-field exclusion.
     * 2. Verifies the user's recovery key FIRST (fail-fast before downloading blobs).
     * 3. Decrypts and authenticates the manifest with AES-256-GCM + exact AAD.
     * 4. Downloads every `.enc` file into a staging directory, verifying byte size AND SHA-256.
     * 5. Authenticates every document metadata row, credential payload, and `.enc` chunk stream.
     * 6. Wraps the recovered DEK in a fresh local v2 hardware-bound PIN/password envelope.
     * 7. Atomically swaps files + Room rows inside `database.withTransaction` with rollback.
     */
    suspend fun restoreBackup(
        summary: BackupVersionSummary,
        recoveryKeyInput: String,
        newMethod: ProfileSecurityMethod,
        newSecretChars: CharArray,
        allowOverwriteExisting: Boolean,
        onProgress: (BackupProgressState) -> Unit = {}
    ): Result<RestoreResultSummary> = withContext(Dispatchers.IO) {
        if (!operationMutex.tryLock()) {
            newSecretChars.fill('\u0000')
            return@withContext Result.failure(IllegalStateException("A backup or restore is already in progress."))
        }

        var downloadStageDir: File? = null
        var newStageDir: File? = null
        var oldRollbackDir: File? = null
        var recoveredDek: ByteArray? = null
        var destProfileDir: File? = null
        var journalEntry: RestoreJournalEntry? = null
        var hadExistingDir = false
        var expectedNewFiles: List<RestoreExpectedFile> = emptyList()
        var expectedOldFiles: List<RestoreExpectedFile> = emptyList()

        try {
            if (summary.status != BackupStatus.VERIFIED) {
                throw VaultCryptoException("Only verified backups can be restored.")
            }
            val safeBackupId = sanitizePathSegment(summary.backupId)
            if (safeBackupId.isBlank() || safeBackupId != summary.backupId) {
                throw VaultCryptoException("Invalid backup identifier.")
            }
            val safeProfileId = sanitizePathSegment(summary.profileId)
            if (safeProfileId.isBlank()) {
                throw VaultCryptoException("Invalid profile identifier.")
            }
            if (hasBlockingRestoreRecovery(summary.profileId)) {
                throw IllegalStateException(
                    "A previous interrupted restore requires recovery before restoring this profile."
                )
            }

            val nonce = "${System.nanoTime()}_${UUID.randomUUID().toString().replace("-", "").take(8)}"
            downloadStageDir = resolveConfinedChild(restoreStageRootDir, "${safeBackupId}_$nonce")
            val token = requireAccessToken()

            onProgress(BackupProgressState(isRunning = true, stage = BackupStage.DOWNLOADING_MANIFEST))
            val manifestBytes = driveClient.downloadBytes(token, summary.remoteManifestFileId)
            val manifestJson = String(manifestBytes, StandardCharsets.UTF_8)
            BackupCrypto.assertNoForbiddenFields(manifestJson)

            val header = parseManifestHeader(manifestJson, summary.remoteManifestFileId)
            if (header.profileId != summary.profileId || header.backupId != summary.backupId) {
                throw VaultCryptoException("Backup manifest identity does not match the selected backup.")
            }
            if (header.status != BackupStatus.VERIFIED ||
                header.verifiedAtMillis <= 0L ||
                header.verifiedBlobCount != header.objectCount
            ) {
                throw VaultCryptoException("Selected backup is incomplete or failed verification.")
            }
            if (header.formatVersion != BACKUP_FORMAT_VERSION) {
                throw VaultCryptoException("Unsupported backup format version (${header.formatVersion}).")
            }
            if (header.schemaVersion > BACKUP_SCHEMA_VERSION) {
                throw VaultCryptoException("Backup was created by a newer version of KeyStack.")
            }
            val computedManifestDigest = BackupCrypto.sha256Hex(
                header.encryptedManifestBase64.toByteArray(StandardCharsets.UTF_8)
            )
            if (!BackupCrypto.verifySha256Hex(header.manifestSha256Hex, computedManifestDigest)) {
                throw VaultCryptoException("Backup manifest integrity check failed.")
            }

            // Fail-fast recovery key verification BEFORE touching local files or downloading blobs!
            onProgress(BackupProgressState(isRunning = true, stage = BackupStage.VERIFYING_RECOVERY_KEY))
            val dek = ProfileKeyEnvelopes.unwrapDekWithRecoveryKey(
                profileId = header.profileId,
                userRecoveryInput = recoveryKeyInput,
                envelopeJson = header.recoveryKeyEnvelopeBase64
            )
            recoveredDek = dek

            val decryptedManifestBytes = BackupCrypto.decryptManifest(
                dekBytes = dek,
                profileId = header.profileId,
                backupId = header.backupId,
                encryptedManifestBase64 = header.encryptedManifestBase64,
                formatVersion = header.formatVersion,
                schemaVersion = header.schemaVersion
            )
            val sensitiveJson = try {
                String(decryptedManifestBytes, StandardCharsets.UTF_8)
            } finally {
                decryptedManifestBytes.fill(0)
            }
            BackupCrypto.assertNoForbiddenFields(sensitiveJson)
            val sensitive = parseSensitiveManifest(sensitiveJson)

            // Priority 2: Strict duplicate, identity, remoteFileId, and 1:1 object/document checks.
            validateSensitiveManifestIntegrity(header, sensitive)

            val existingProfile = profileDao.getProfileById(header.profileId)
            if (existingProfile != null && !allowOverwriteExisting) {
                throw IllegalStateException(
                    "This profile already exists on this device. Confirm overwrite before restoring."
                )
            }

            val activeDownloadDir = downloadStageDir
            if (!activeDownloadDir.exists() && !activeDownloadDir.mkdirs()) {
                throw IOException("Unable to create temporary restore download directory.")
            }

            val totalBytes = sensitive.objects.sumOf { it.sizeBytes }
            var downloadedSoFar = 0L

            onProgress(
                BackupProgressState(
                    isRunning = true,
                    stage = BackupStage.DOWNLOADING_FILES,
                    completedObjects = 0,
                    totalObjects = sensitive.objects.size,
                    transferredBytes = 0L,
                    totalBytes = totalBytes
                )
            )

            val stagedFilesByDocId = mutableMapOf<String, Pair<String, File>>()
            for ((index, ref) in sensitive.objects.withIndex()) {
                val safeFileName = File(ref.encryptedFileName).name
                if (safeFileName != ref.encryptedFileName ||
                    safeFileName.isBlank() ||
                    safeFileName == "." ||
                    safeFileName == ".."
                ) {
                    throw VaultCryptoException("Invalid encrypted filename in backup manifest.")
                }
                val stagedFile = resolveConfinedChild(activeDownloadDir, safeFileName)
                val baseBytes = downloadedSoFar
                val actualSize = driveClient.downloadFile(
                    accessToken = token,
                    fileId = ref.remoteFileId,
                    destinationFile = stagedFile,
                    onBytesRead = { read ->
                        onProgress(
                            BackupProgressState(
                                isRunning = true,
                                stage = BackupStage.DOWNLOADING_FILES,
                                completedObjects = index,
                                totalObjects = sensitive.objects.size,
                                transferredBytes = (baseBytes + read).coerceAtMost(totalBytes),
                                totalBytes = totalBytes
                            )
                        )
                    }
                )
                if (actualSize != ref.sizeBytes) {
                    throw VaultCryptoException("Downloaded file size mismatch. Backup may be incomplete or tampered with.")
                }
                val actualSha = BackupCrypto.sha256Hex(stagedFile)
                if (!BackupCrypto.verifySha256Hex(ref.sha256Hex, actualSha)) {
                    throw VaultCryptoException("SHA-256 checksum mismatch. Backup file is corrupted or tampered with.")
                }
                downloadedSoFar += actualSize
                if (stagedFilesByDocId.put(ref.documentId, safeFileName to stagedFile) != null) {
                    throw VaultCryptoException("Duplicate document attachment reference in backup manifest.")
                }
            }

            // Validate every document metadata row, credential payload, encrypted profile info,
            // and `.enc` chunk stream against the recovered DEK (zero plaintext written to disk).
            onProgress(
                BackupProgressState(
                    isRunning = true,
                    stage = BackupStage.VALIDATING_DATA,
                    completedObjects = sensitive.objects.size,
                    totalObjects = sensitive.objects.size,
                    transferredBytes = totalBytes,
                    totalBytes = totalBytes
                )
            )
            if (!sensitive.encryptedProfileInfoBase64.isNullOrBlank()) {
                val infoBytes = Base64.decode(sensitive.encryptedProfileInfoBase64, Base64.NO_WRAP)
                val plain = VaultCryptoEngine.decryptBytes(
                    keyBytes = dek,
                    envelope = infoBytes,
                    associatedData = VaultCryptoEngine.profileInfoAad(header.profileId)
                )
                plain.fill(0)
            }
            for (doc in sensitive.documents) {
                val metaBytes = Base64.decode(doc.encryptedMetadataBase64, Base64.NO_WRAP)
                val plain = VaultCryptoEngine.decryptBytes(
                    keyBytes = dek,
                    envelope = metaBytes,
                    associatedData = VaultCryptoEngine.metadataAad(header.profileId, doc.documentId)
                )
                plain.fill(0)

                val stagedPair = stagedFilesByDocId[doc.documentId]
                    ?: throw VaultCryptoException("Missing encrypted attachment for a backed-up document.")
                if (stagedPair.first != doc.encryptedFileName) {
                    throw VaultCryptoException("Backup attachment reference mismatch.")
                }
                stagedPair.second.inputStream().use { input ->
                    VaultCryptoEngine.decryptStream(
                        keyBytes = dek,
                        input = input,
                        output = DiscardingOutputStream,
                        profileId = header.profileId,
                        documentId = doc.documentId
                    )
                }
            }
            for (cred in sensitive.credentials) {
                val payloadBytes = Base64.decode(cred.encryptedPayloadBase64, Base64.NO_WRAP)
                val plain = VaultCryptoEngine.decryptBytes(
                    keyBytes = dek,
                    envelope = payloadBytes,
                    associatedData = VaultCryptoEngine.credentialAad(header.profileId, cred.credentialId)
                )
                plain.fill(0)
            }

            // Create a brand-new local v2 hardware-bound PIN/password envelope (never restores old device keys).
            val freshPinEnvelope = wrapFreshLocalPinEnvelope(
                profileId = header.profileId,
                secretChars = newSecretChars.copyOf(),
                dekBytes = dek
            )
            val checkDek = ProfileKeyEnvelopes.unwrapDekWithSecret(
                profileId = header.profileId,
                secretChars = newSecretChars.copyOf(),
                envelopeJson = freshPinEnvelope,
                pinHardwareKeyCipher = pinHardwareKeyCipher
            )
            try {
                if (!checkDek.contentEquals(dek)) {
                    throw VaultCryptoException("New local unlock envelope verification failed.")
                }
            } finally {
                checkDek.fill(0)
            }

            onProgress(
                BackupProgressState(
                    isRunning = true,
                    stage = BackupStage.SWAPPING_VAULT,
                    completedObjects = sensitive.objects.size,
                    totalObjects = sensitive.objects.size,
                    transferredBytes = totalBytes,
                    totalBytes = totalBytes
                )
            )

            // Priority 1: Durable same-filesystem restore state machine inside vaultRootDir.
            if (!vaultRootDir.exists() && !vaultRootDir.mkdirs()) {
                throw IOException("Unable to create local vault root directory.")
            }
            val activeDestDir = profileStorageDir(header.profileId)
            destProfileDir = activeDestDir
            val activeNewStageDir = resolveConfinedChild(
                vaultRootDir,
                "${RestoreJournalConstants.NEW_STAGE_PREFIX}${safeProfileId}_${safeBackupId}_$nonce"
            )
            newStageDir = activeNewStageDir
            val activeOldRollbackDir = resolveConfinedChild(
                vaultRootDir,
                "${RestoreJournalConstants.OLD_ROLLBACK_PREFIX}${safeProfileId}_${safeBackupId}_$nonce"
            )
            oldRollbackDir = activeOldRollbackDir

            expectedNewFiles = sensitive.objects.map { ref ->
                RestoreExpectedFile(
                    fileName = File(ref.encryptedFileName).name,
                    sizeBytes = ref.sizeBytes,
                    sha256Hex = ref.sha256Hex.lowercase()
                )
            }
            hadExistingDir = activeDestDir.exists()
            expectedOldFiles = if (hadExistingDir) {
                RestoreDirectoryVerifier.snapshotDirectory(activeDestDir)
            } else {
                emptyList()
            }

            // Capture strictly non-sensitive DB fingerprints so failure recovery and startup
            // recovery can prove whether Room committed OLD or NEW state even on same-name overwrites.
            val oldDbDocs = if (existingProfile != null) {
                documentDao.getDocumentsForProfile(header.profileId).map { it.encryptedFileName }.sorted()
            } else {
                null
            }
            val oldDbCredCount = if (existingProfile != null) {
                credentialDao.getCredentialsForProfile(header.profileId).size
            } else {
                null
            }
            val oldProfileLastActive = existingProfile?.lastActiveAtMillis
            val newDbDocs = sensitive.documents.map { File(it.encryptedFileName).name }.sorted()
            val newDbCredCount = sensitive.credentials.size
            val rawNow = nowMillis()
            val restoredLastActiveMillis = if (oldProfileLastActive != null && rawNow == oldProfileLastActive) {
                oldProfileLastActive + 1L
            } else {
                rawNow
            }

            // State 1: RESTORE_STARTED
            var entry = RestoreJournalEntry(
                profileId = header.profileId,
                backupId = header.backupId,
                state = RestoreJournalState.RESTORE_STARTED,
                destProfileDirName = activeDestDir.name,
                newStageDirName = activeNewStageDir.name,
                oldRollbackDirName = if (hadExistingDir) activeOldRollbackDir.name else null,
                hadExistingDir = hadExistingDir,
                expectedNewFiles = expectedNewFiles,
                expectedOldFiles = expectedOldFiles,
                updatedAtMillis = nowMillis(),
                expectedOldDocFileNames = oldDbDocs,
                expectedNewDocFileNames = newDbDocs,
                expectedOldCredCount = oldDbCredCount,
                expectedNewCredCount = newDbCredCount,
                expectedOldProfileLastActiveMillis = oldProfileLastActive,
                expectedNewProfileLastActiveMillis = restoredLastActiveMillis
            )
            journalEntry = entry
            persistRestoreJournalEntry(entry)

            // State 2: Stage verified new `.enc` files inside vaultRootDir (same filesystem as destProfileDir).
            val copyNewResult = RestoreDirectoryVerifier.copyDirectoryAndVerify(
                vaultRootDir = vaultRootDir,
                source = activeDownloadDir,
                target = activeNewStageDir,
                expected = expectedNewFiles,
                fileOps = restoreFileOps,
                preserveTargetIfVerifiedOnSyncError = true
            )
            if (copyNewResult.isFailure) {
                throw copyNewResult.exceptionOrNull()
                    ?: IOException("Failed to stage verified backup files.")
            }
            entry = entry.copy(
                state = RestoreJournalState.NEW_DATA_STAGED,
                updatedAtMillis = nowMillis()
            )
            journalEntry = entry
            persistRestoreJournalEntry(entry)

            // State 3: Move existing vault directory to oldRollbackDir (same filesystem).
            // Update in-memory mutation tracking IMMEDIATELY after rename returns true — zero
            // throwing calls between the filesystem mutation and recording it.
            if (hadExistingDir) {
                val renamedOld = restoreFileOps.renameDirectory(activeDestDir, activeOldRollbackDir)
                if (renamedOld) {
                    entry = entry.copy(
                        state = RestoreJournalState.OLD_DATA_STAGED,
                        updatedAtMillis = nowMillis()
                    )
                    journalEntry = entry

                    if (activeDestDir.exists() ||
                        !RestoreDirectoryVerifier.verifyDirectoryMatchesSnapshot(activeOldRollbackDir, expectedOldFiles)
                    ) {
                        throw IOException("Existing vault rollback staging rename could not be verified.")
                    }
                    restoreFileOps.syncDirectory(vaultRootDir)
                    persistRestoreJournalEntry(entry)
                } else {
                    val copyOldResult = RestoreDirectoryVerifier.copyDirectoryAndVerify(
                        vaultRootDir = vaultRootDir,
                        source = activeDestDir,
                        target = activeOldRollbackDir,
                        expected = expectedOldFiles,
                        fileOps = restoreFileOps,
                        preserveTargetIfVerifiedOnSyncError = true
                    )
                    if (copyOldResult.isFailure) {
                        throw copyOldResult.exceptionOrNull()
                            ?: IOException("Failed to copy and verify existing vault before restore.")
                    }
                    // Old data is verified intact in oldRollbackDir — persist OLD_DATA_STAGED before removing original.
                    entry = entry.copy(
                        state = RestoreJournalState.OLD_DATA_STAGED,
                        updatedAtMillis = nowMillis()
                    )
                    journalEntry = entry
                    persistRestoreJournalEntry(entry)

                    if (!restoreFileOps.deleteRecursively(activeDestDir)) {
                        throw IOException("Unable to clear original vault directory after verified rollback copy.")
                    }
                    restoreFileOps.syncDirectory(vaultRootDir)
                }
            }

            // Place verified new directory at destProfileDir.
            // Update in-memory state IMMEDIATELY after rename returns true (before verify/sync).
            val renamedNew = restoreFileOps.renameDirectory(activeNewStageDir, activeDestDir)
            if (renamedNew) {
                if (activeNewStageDir.exists() ||
                    !RestoreDirectoryVerifier.verifyDirectoryMatchesSnapshot(activeDestDir, expectedNewFiles)
                ) {
                    throw IOException("Staged new vault directory rename could not be verified.")
                }
                restoreFileOps.syncDirectory(vaultRootDir)
            } else {
                val installResult = RestoreDirectoryVerifier.copyDirectoryAndVerify(
                    vaultRootDir = vaultRootDir,
                    source = activeNewStageDir,
                    target = activeDestDir,
                    expected = expectedNewFiles,
                    fileOps = restoreFileOps,
                    preserveTargetIfVerifiedOnSyncError = true
                )
                if (installResult.isFailure) {
                    throw installResult.exceptionOrNull()
                        ?: IOException("Failed to install verified new vault files.")
                }
                if (!restoreFileOps.deleteRecursively(activeNewStageDir)) {
                    throw IOException("New vault files installed and verified, but staging directory could not be removed.")
                }
                restoreFileOps.syncDirectory(vaultRootDir)
            }

            val methodStr = when (newMethod) {
                ProfileSecurityMethod.PIN -> ProfileEntity.SECURITY_METHOD_PIN
                ProfileSecurityMethod.PASSWORD -> ProfileEntity.SECURITY_METHOD_PASSWORD
            }
            val restoredProfile = ProfileEntity(
                profileId = header.profileId,
                displayLabel = sensitive.displayLabel.ifBlank { "Vault #REST" },
                wrappedDekBase64 = "",
                keyVersion = sensitive.keyVersion,
                createdAtMillis = sensitive.profileCreatedAtMillis,
                lastActiveAtMillis = restoredLastActiveMillis,
                encryptedProfileInfoBase64 = sensitive.encryptedProfileInfoBase64,
                securityMethod = methodStr,
                pinKeyEnvelopeBase64 = freshPinEnvelope,
                recoveryKeyEnvelopeBase64 = header.recoveryKeyEnvelopeBase64,
                biometricKeyEnvelopeBase64 = null, // Device-bound — never restored
                biometricEnabled = false,
                recoveryVerified = true,
                failedAttempts = 0,
                lockoutUntilMillis = 0L,
                autoLockTimeoutSeconds = AutoLockTimeout.fromSeconds(sensitive.autoLockTimeoutSeconds).seconds
            )

            // State 4: Room database transaction (commits atomically).
            transactionRunner {
                if (existingProfile != null) {
                    documentDao.deleteAllDocumentsForProfile(header.profileId)
                    credentialDao.deleteAllCredentialsForProfile(header.profileId)
                    profileDao.updateProfile(restoredProfile)
                } else {
                    profileDao.upsertProfile(restoredProfile)
                }
                sensitive.documents.forEach { doc ->
                    documentDao.upsertDocument(
                        EncryptedDocumentEntity(
                            documentId = doc.documentId,
                            profileId = header.profileId,
                            encryptedMetadataBase64 = doc.encryptedMetadataBase64,
                            encryptedFileName = doc.encryptedFileName,
                            createdAtMillis = doc.createdAtMillis,
                            updatedAtMillis = doc.updatedAtMillis,
                            encryptionVersion = doc.encryptionVersion
                        )
                    )
                }
                sensitive.credentials.forEach { cred ->
                    credentialDao.upsertCredential(
                        EncryptedCredentialEntity(
                            credentialId = cred.credentialId,
                            profileId = header.profileId,
                            encryptedPayloadBase64 = cred.encryptedPayloadBase64,
                            createdAtMillis = cred.createdAtMillis,
                            updatedAtMillis = cred.updatedAtMillis,
                            encryptionVersion = cred.encryptionVersion
                        )
                    )
                }
            }
            entry = entry.copy(
                state = RestoreJournalState.DATABASE_UPDATED,
                updatedAtMillis = nowMillis()
            )
            journalEntry = entry
            persistRestoreJournalEntry(entry)

            // State 5: Verify new files match expected snapshot AFTER database commit before removing oldRollbackDir.
            if (!RestoreDirectoryVerifier.verifyDirectoryMatchesSnapshot(activeDestDir, expectedNewFiles)) {
                val recoveryEntry = entry.copy(
                    state = RestoreJournalState.RECOVERY_REQUIRED,
                    updatedAtMillis = nowMillis(),
                    detail = "Restore interrupted after database update; recovery artifacts preserved."
                )
                journalEntry = recoveryEntry
                tryPersistRecoveryState(recoveryEntry)
                throw IOException("Restored vault files failed post-commit verification; recovery artifacts were preserved.")
            }
            entry = entry.copy(
                state = RestoreJournalState.NEW_DATA_VERIFIED,
                updatedAtMillis = nowMillis()
            )
            journalEntry = entry
            persistRestoreJournalEntry(entry)

            // State 6: Only now that NEW_DATA_VERIFIED is durably recorded is it safe to remove oldRollbackDir.
            if (hadExistingDir && activeOldRollbackDir.exists()) {
                if (!restoreFileOps.deleteRecursively(activeOldRollbackDir)) {
                    val recoveryEntry = entry.copy(
                        state = RestoreJournalState.RECOVERY_REQUIRED,
                        updatedAtMillis = nowMillis(),
                        detail = "Restore is verified, but cleanup could not finish. Recovery artifacts are preserved."
                    )
                    journalEntry = recoveryEntry
                    tryPersistRecoveryState(recoveryEntry)
                    throw IOException("Restore verified, but old rollback directory could not be removed.")
                }
                restoreFileOps.syncDirectory(vaultRootDir)
            }
            if (activeNewStageDir.exists()) {
                if (!restoreFileOps.deleteRecursively(activeNewStageDir)) {
                    val recoveryEntry = entry.copy(
                        state = RestoreJournalState.RECOVERY_REQUIRED,
                        updatedAtMillis = nowMillis(),
                        detail = "Restore is verified, but temporary staging cleanup could not finish."
                    )
                    journalEntry = recoveryEntry
                    tryPersistRecoveryState(recoveryEntry)
                    throw IOException("Restore verified, but temporary staging directory could not be removed.")
                }
                restoreFileOps.syncDirectory(vaultRootDir)
            }

            entry = entry.copy(
                state = RestoreJournalState.RESTORE_COMMITTED,
                updatedAtMillis = nowMillis()
            )
            journalEntry = entry
            persistRestoreJournalEntry(entry)
            removeRestoreJournalEntry(entry.profileId, entry.backupId)

            // Transaction committed, new data verified, rollback removed, and journal cleared cleanly.
            keyManager.unlockWithDek(header.profileId, dek)

            onProgress(
                BackupProgressState(
                    isRunning = false,
                    stage = BackupStage.RESTORED,
                    completedObjects = sensitive.objects.size,
                    totalObjects = sensitive.objects.size,
                    transferredBytes = totalBytes,
                    totalBytes = totalBytes
                )
            )

            Result.success(
                RestoreResultSummary(
                    profileId = header.profileId,
                    backupId = header.backupId,
                    documentCount = sensitive.documents.size,
                    credentialCount = sensitive.credentials.size,
                    restoredFileCount = sensitive.objects.size,
                    totalBytes = totalBytes
                )
            )
        } catch (ce: CancellationException) {
            withContext(NonCancellable) {
                handleRestoreFailureRecovery(
                    entry = journalEntry,
                    hadExistingDir = hadExistingDir,
                    oldRollbackDir = oldRollbackDir,
                    newStageDir = newStageDir,
                    destProfileDir = destProfileDir,
                    causeMessage = "Restore cancelled."
                )
            }
            onProgress(BackupProgressState(isRunning = false, stage = BackupStage.IDLE))
            throw ce
        } catch (e: Exception) {
            handleRestoreFailureRecovery(
                entry = journalEntry,
                hadExistingDir = hadExistingDir,
                oldRollbackDir = oldRollbackDir,
                newStageDir = newStageDir,
                destProfileDir = destProfileDir,
                causeMessage = e.message ?: "Restore failed."
            )
            onProgress(BackupProgressState(isRunning = false, stage = BackupStage.IDLE))
            Result.failure(e)
        } finally {
            recoveredDek?.fill(0)
            newSecretChars.fill('\u0000')
            // ONLY delete the download stage directory (copies of remote blobs in cacheDir).
            // NEVER unconditionally delete oldRollbackDir or newStageDir in vaultRootDir.
            downloadStageDir?.takeIf { isStrictlyInside(restoreStageRootDir, it) }?.let { dir ->
                runCatching { restoreFileOps.deleteRecursively(dir) }
            }
            operationMutex.unlock()
        }
    }

    /**
     * Conservatively recovers interrupted restores recorded in `.restore_recovery_journal.json`.
     *
     * Rules:
     * - Corrupt or unreadable journal: preserves journal AND every `.restoring_*` directory
     *   untouched and surfaces `RECOVERY_REQUIRED`.
     * - `RESTORE_STARTED` / `NEW_DATA_STAGED`: original vault untouched when `oldRollbackDir` is
     *   absent; cleans incomplete `newStageDir` only when safe and unambiguous.
     * - `OLD_DATA_STAGED` / `ROLLBACK_REQUIRED`: restores `oldRollbackDir` → `destProfileDir`
     *   with full SHA-256 verification if `destProfileDir` is absent or unambiguous; preserves both
     *   untouched and emits `RECOVERY_REQUIRED` if ambiguous or rollback verification fails.
     * - `DATABASE_UPDATED` / `NEW_DATA_VERIFIED`: if `destProfileDir` matches `expectedNewFiles`
     *   (count, names, sizes, SHA-256), removes `oldRollbackDir`, commits `RESTORE_COMMITTED`,
     *   and clears the entry; otherwise preserves ALL artifacts and emits `RECOVERY_REQUIRED`.
     * - `RESTORE_COMMITTED` / `ROLLBACK_COMPLETED`: cleared only after positively verifying
     *   matching filesystem state, absence of recovery directories, complete DB fingerprints, and
     *   exact expected Room database state (`MATCHES_NEW`, `MATCHES_OLD`, or `MISSING` for a true
     *   new-profile rollback); otherwise preserved and escalated to `RECOVERY_REQUIRED`.
     */
    suspend fun recoverInterruptedRestores(): RestoreRecoveryReport = withContext(Dispatchers.IO) {
        if (!operationMutex.tryLock()) {
            return@withContext RestoreRecoveryReport(unresolved = _pendingRestoreIssues.value)
        }
        try {
            val completedCommits = mutableListOf<String>()
            val completedRollbacks = mutableListOf<String>()
            val cleanedStaleEntries = mutableListOf<String>()
            val remaining = mutableListOf<RestoreJournalEntry>()

            val load = restoreJournalStore.read()
            if (load.isFailure) {
                val corruptWarning = RestoreJournalEntry(
                    profileId = "",
                    backupId = "",
                    state = RestoreJournalState.RECOVERY_REQUIRED,
                    destProfileDirName = "",
                    newStageDirName = RestoreJournalConstants.JOURNAL_FILE_NAME,
                    detail = "Restore recovery journal could not be read; all restore artifacts were preserved untouched.",
                    durabilityUncertain = true
                )
                remaining += corruptWarning
                recordInMemoryRestoreWarning(corruptWarning)
                refreshPendingRestoreIssues(remaining)
                return@withContext RestoreRecoveryReport(unresolved = remaining)
            }

            val entries = load.getOrDefault(emptyList())
            var journalChanged = false

            for (entry in entries) {
                val destDir = runCatching { resolveConfinedChild(vaultRootDir, entry.destProfileDirName) }.getOrNull()
                val newDir = runCatching { resolveConfinedChild(vaultRootDir, entry.newStageDirName) }.getOrNull()
                val oldDir = entry.oldRollbackDirName?.let { name ->
                    runCatching { resolveConfinedChild(vaultRootDir, name) }.getOrNull()
                }
                if (destDir == null || newDir == null || (entry.oldRollbackDirName != null && oldDir == null)) {
                    remaining += entry.copy(
                        state = RestoreJournalState.RECOVERY_REQUIRED,
                        detail = "Restore journal contains an invalid path segment; preserved for manual inspection."
                    )
                    journalChanged = true
                    continue
                }

                when (val outcome = reconcileRestoreEntry(entry, destDir, newDir, oldDir, isInProcessFailure = false)) {
                    ReconcileOutcome.Committed -> {
                        completedCommits += entry.backupId
                        journalChanged = true
                    }
                    ReconcileOutcome.RolledBack -> {
                        completedRollbacks += entry.backupId
                        journalChanged = true
                    }
                    ReconcileOutcome.CleanedPreSwap -> {
                        cleanedStaleEntries += entry.backupId
                        journalChanged = true
                    }
                    is ReconcileOutcome.NeedsRecovery -> {
                        if (outcome.entry != entry) {
                            journalChanged = true
                        }
                        remaining += outcome.entry
                    }
                }
            }

            if (journalChanged) {
                try {
                    if (remaining.isEmpty()) {
                        restoreJournalStore.deleteJournalDurably()
                    } else {
                        restoreJournalStore.writeEntriesDurably(remaining)
                    }
                    inMemoryRestoreWarnings = inMemoryRestoreWarnings.filterNot { it.durabilityUncertain }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (e: RestoreJournalDurabilityException) {
                    val warning = RestoreJournalEntry(
                        profileId = "",
                        backupId = "",
                        state = RestoreJournalState.RECOVERY_REQUIRED,
                        destProfileDirName = "",
                        newStageDirName = RestoreJournalConstants.JOURNAL_FILE_NAME,
                        detail = e.message,
                        durabilityUncertain = true
                    )
                    recordInMemoryRestoreWarning(warning)
                    refreshPendingRestoreIssues(entries)
                    return@withContext RestoreRecoveryReport(
                        completedCommits = completedCommits,
                        completedRollbacks = completedRollbacks,
                        cleanedStaleEntries = cleanedStaleEntries,
                        unresolved = entries + warning
                    )
                } catch (e: IOException) {
                    val warning = RestoreJournalEntry(
                        profileId = "",
                        backupId = "",
                        state = RestoreJournalState.RECOVERY_REQUIRED,
                        destProfileDirName = "",
                        newStageDirName = RestoreJournalConstants.JOURNAL_FILE_NAME,
                        detail = "Restore journal update failed; recovery artifacts are preserved.",
                        durabilityUncertain = true
                    )
                    recordInMemoryRestoreWarning(warning)
                    refreshPendingRestoreIssues(entries)
                    return@withContext RestoreRecoveryReport(
                        completedCommits = completedCommits,
                        completedRollbacks = completedRollbacks,
                        cleanedStaleEntries = cleanedStaleEntries,
                        unresolved = entries + warning
                    )
                }
            } else if (entries.isEmpty() && inMemoryRestoreWarnings.any { it.durabilityUncertain }) {
                try {
                    restoreJournalStore.deleteJournalDurably()
                    inMemoryRestoreWarnings = inMemoryRestoreWarnings.filterNot { it.durabilityUncertain }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    // Keep existing durability warning intact until sync succeeds.
                }
            }

            refreshPendingRestoreIssues(remaining)
            RestoreRecoveryReport(
                completedCommits = completedCommits,
                completedRollbacks = completedRollbacks,
                cleanedStaleEntries = cleanedStaleEntries,
                unresolved = remaining + inMemoryRestoreWarnings
            )
        } finally {
            operationMutex.unlock()
        }
    }

    private enum class ObservedDbRestoreState {
        MISSING,
        MATCHES_NEW,
        MATCHES_OLD,
        AMBIGUOUS
    }

    private sealed interface ReconcileOutcome {
        data object Committed : ReconcileOutcome
        data object RolledBack : ReconcileOutcome
        data object CleanedPreSwap : ReconcileOutcome
        data class NeedsRecovery(val entry: RestoreJournalEntry) : ReconcileOutcome
    }

    private fun hasCompleteNewDbFingerprint(entry: RestoreJournalEntry): Boolean =
        entry.expectedNewDocFileNames != null &&
            entry.expectedNewCredCount != null &&
            entry.expectedNewProfileLastActiveMillis != null

    private fun hasCompleteOldDbFingerprint(entry: RestoreJournalEntry): Boolean =
        entry.expectedOldDocFileNames != null &&
            entry.expectedOldCredCount != null &&
            entry.expectedOldProfileLastActiveMillis != null

    private fun hasAnyOldDbFingerprint(entry: RestoreJournalEntry): Boolean =
        entry.expectedOldDocFileNames != null ||
            entry.expectedOldCredCount != null ||
            entry.expectedOldProfileLastActiveMillis != null

    /**
     * Queries the actual Room database state for [entry] so recovery never guesses from stale
     * in-memory boolean flags or incomplete legacy metadata.
     *
     * Missing DB fingerprint fields are never silently treated as a match, and filenames alone
     * are never used to infer database correctness.
     */
    private suspend fun observeDbRestoreState(entry: RestoreJournalEntry): ObservedDbRestoreState {
        return try {
            val profile = profileDao.getProfileById(entry.profileId)
            val docs = documentDao.getDocumentsForProfile(entry.profileId).map { File(it.encryptedFileName).name }.sorted()
            val credCount = credentialDao.getCredentialsForProfile(entry.profileId).size
            if (profile == null) {
                return if (docs.isEmpty() && credCount == 0) {
                    ObservedDbRestoreState.MISSING
                } else {
                    ObservedDbRestoreState.AMBIGUOUS
                }
            }
            val isNew = hasCompleteNewDbFingerprint(entry) &&
                entry.expectedNewDocFileNames == docs &&
                entry.expectedNewCredCount == credCount &&
                entry.expectedNewProfileLastActiveMillis == profile.lastActiveAtMillis
            val isOld = hasCompleteOldDbFingerprint(entry) &&
                entry.expectedOldDocFileNames == docs &&
                entry.expectedOldCredCount == credCount &&
                entry.expectedOldProfileLastActiveMillis == profile.lastActiveAtMillis

            when {
                isNew && !isOld -> ObservedDbRestoreState.MATCHES_NEW
                isOld && !isNew -> ObservedDbRestoreState.MATCHES_OLD
                else -> ObservedDbRestoreState.AMBIGUOUS
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            ObservedDbRestoreState.AMBIGUOUS
        }
    }

    /**
     * Unified recovery decision matrix (states A-J) driven strictly by verified filesystem
     * snapshots and observed Room database state — NEVER by stale in-memory booleans.
     */
    private suspend fun reconcileRestoreEntry(
        entry: RestoreJournalEntry,
        destDir: File,
        newDir: File,
        oldDir: File?,
        isInProcessFailure: Boolean
    ): ReconcileOutcome {
        val terminalPhase = when (entry.state) {
            RestoreJournalState.RESTORE_COMMITTED -> RestoreJournalState.RESTORE_COMMITTED
            RestoreJournalState.ROLLBACK_COMPLETED -> RestoreJournalState.ROLLBACK_COMPLETED
            RestoreJournalState.RECOVERY_REQUIRED -> entry.pendingTerminalState
            else -> null
        }
        if (entry.state == RestoreJournalState.RECOVERY_REQUIRED && terminalPhase == null) {
            return ReconcileOutcome.NeedsRecovery(entry)
        }

        val destExists = destDir.exists()
        val destMatchesNew = destExists &&
            RestoreDirectoryVerifier.verifyDirectoryMatchesSnapshot(destDir, entry.expectedNewFiles)
        val destMatchesOld = entry.hadExistingDir && destExists &&
            RestoreDirectoryVerifier.verifyDirectoryMatchesSnapshot(destDir, entry.expectedOldFiles)
        val oldExists = oldDir != null && oldDir.exists()
        val oldMatchesOld = oldDir != null && oldExists &&
            RestoreDirectoryVerifier.verifyDirectoryMatchesSnapshot(oldDir, entry.expectedOldFiles)
        val newExists = newDir.exists()
        val dbState = observeDbRestoreState(entry)

        // Leftover terminal journal entries (and terminal entries retrying from RECOVERY_REQUIRED)
        // are cleared ONLY after strictly verifying disk state, complete DB fingerprints, and exact DB state.
        if (terminalPhase == RestoreJournalState.RESTORE_COMMITTED) {
            val clean = !oldExists &&
                !newExists &&
                destMatchesNew &&
                hasCompleteNewDbFingerprint(entry) &&
                dbState == ObservedDbRestoreState.MATCHES_NEW
            return if (clean) {
                ReconcileOutcome.CleanedPreSwap
            } else {
                ReconcileOutcome.NeedsRecovery(
                    entry.copy(
                        state = RestoreJournalState.RECOVERY_REQUIRED,
                        updatedAtMillis = nowMillis(),
                        detail = "Restore completion state could not be verified; recovery artifacts preserved.",
                        pendingTerminalState = RestoreJournalState.RESTORE_COMMITTED
                    )
                )
            }
        }
        if (terminalPhase == RestoreJournalState.ROLLBACK_COMPLETED) {
            val clean = when {
                entry.hadExistingDir -> {
                    !oldExists &&
                        !newExists &&
                        destMatchesOld &&
                        hasCompleteOldDbFingerprint(entry) &&
                        dbState == ObservedDbRestoreState.MATCHES_OLD
                }
                hasAnyOldDbFingerprint(entry) -> {
                    // Profile existed in Room without a local directory before restore: require positive MATCHES_OLD.
                    !oldExists &&
                        !newExists &&
                        !destExists &&
                        hasCompleteOldDbFingerprint(entry) &&
                        dbState == ObservedDbRestoreState.MATCHES_OLD
                }
                else -> {
                    // True new-profile restore (no prior directory or DB profile): require positively confirmed MISSING.
                    !oldExists &&
                        !newExists &&
                        !destExists &&
                        dbState == ObservedDbRestoreState.MISSING
                }
            }
            return if (clean) {
                ReconcileOutcome.CleanedPreSwap
            } else {
                ReconcileOutcome.NeedsRecovery(
                    entry.copy(
                        state = RestoreJournalState.RECOVERY_REQUIRED,
                        updatedAtMillis = nowMillis(),
                        detail = "Rollback completion state could not be verified; recovery artifacts preserved.",
                        pendingTerminalState = RestoreJournalState.ROLLBACK_COMPLETED
                    )
                )
            }
        }

        // Case E & I: Database definitively committed NEW state (even if journal write failed before DATABASE_UPDATED).
        val dbCommittedNew = dbState == ObservedDbRestoreState.MATCHES_NEW ||
            (dbState != ObservedDbRestoreState.MATCHES_OLD &&
                (entry.state == RestoreJournalState.DATABASE_UPDATED || entry.state == RestoreJournalState.NEW_DATA_VERIFIED))

        if (dbCommittedNew) {
            if (!destMatchesNew) {
                // Never roll back files alone over a committed database — preserve all artifacts!
                return ReconcileOutcome.NeedsRecovery(
                    entry.copy(
                        state = RestoreJournalState.RECOVERY_REQUIRED,
                        updatedAtMillis = nowMillis(),
                        detail = "Database updated, but restored vault files could not be verified. Recovery artifacts preserved."
                    )
                )
            }
            // Case F: Dest matches new and DB is committed — finish cleaning old/new dirs and sync.
            if (oldExists) {
                if (!restoreFileOps.deleteRecursively(oldDir)) {
                    return ReconcileOutcome.NeedsRecovery(
                        entry.copy(
                            state = RestoreJournalState.RECOVERY_REQUIRED,
                            updatedAtMillis = nowMillis(),
                            detail = "Restored vault verified, but rollback directory cleanup failed. Recovery artifacts preserved."
                        )
                    )
                }
            }
            if (newExists && isStrictlyInside(vaultRootDir, newDir)) {
                if (!restoreFileOps.deleteRecursively(newDir)) {
                    return ReconcileOutcome.NeedsRecovery(
                        entry.copy(
                            state = RestoreJournalState.RECOVERY_REQUIRED,
                            updatedAtMillis = nowMillis(),
                            detail = "Restored vault verified, but staging directory cleanup failed. Recovery artifacts preserved."
                        )
                    )
                }
            }
            try {
                restoreFileOps.syncDirectory(vaultRootDir)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                return ReconcileOutcome.NeedsRecovery(
                    entry.copy(
                        state = RestoreJournalState.RECOVERY_REQUIRED,
                        updatedAtMillis = nowMillis(),
                        detail = "Restored vault verified, but directory durability sync failed. Recovery pending.",
                        durabilityUncertain = true
                    )
                )
            }
            return ReconcileOutcome.Committed
        }

        // Cases G & H: New-profile restore (no existing directory on device prior to restore).
        if (!entry.hadExistingDir) {
            if (oldExists) {
                return ReconcileOutcome.NeedsRecovery(
                    entry.copy(
                        state = RestoreJournalState.RECOVERY_REQUIRED,
                        updatedAtMillis = nowMillis(),
                        detail = "Unexpected rollback directory found for new-profile restore; artifacts preserved."
                    )
                )
            }
            // Case H: Never delete an installed destination merely because a later sync or journal write failed.
            if (destExists) {
                return ReconcileOutcome.NeedsRecovery(
                    entry.copy(
                        state = RestoreJournalState.RECOVERY_REQUIRED,
                        updatedAtMillis = nowMillis(),
                        detail = "New-profile restore stopped after staging destination files. Data preserved for recovery."
                    )
                )
            }
            // Case G: Dest absent and DB missing — safe to remove incomplete newStageDir and clear journal.
            if (dbState == ObservedDbRestoreState.MISSING) {
                if (newExists && isStrictlyInside(vaultRootDir, newDir)) {
                    if (!restoreFileOps.deleteRecursively(newDir)) {
                        return ReconcileOutcome.NeedsRecovery(
                            entry.copy(
                                state = RestoreJournalState.RECOVERY_REQUIRED,
                                updatedAtMillis = nowMillis(),
                                detail = "Incomplete staging directory could not be removed. Recovery pending."
                            )
                        )
                    }
                }
                return try {
                    restoreFileOps.syncDirectory(vaultRootDir)
                    ReconcileOutcome.CleanedPreSwap
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    ReconcileOutcome.NeedsRecovery(
                        entry.copy(
                            state = RestoreJournalState.RECOVERY_REQUIRED,
                            updatedAtMillis = nowMillis(),
                            detail = "Directory durability sync failed after cleanup. Recovery pending.",
                            durabilityUncertain = true
                        )
                    )
                }
            }
            return ReconcileOutcome.NeedsRecovery(
                entry.copy(
                    state = RestoreJournalState.RECOVERY_REQUIRED,
                    updatedAtMillis = nowMillis(),
                    detail = "New-profile restore state is ambiguous; all recovery artifacts preserved."
                )
            )
        }

        // Existing-profile restore (hadExistingDir == true) where DB did NOT commit NEW state.
        // Case A: Pre-swap (oldRollbackDir absent, destDir matches original snapshot, DB not NEW).
        if (!oldExists && destMatchesOld && dbState != ObservedDbRestoreState.MATCHES_NEW) {
            if (newExists && isStrictlyInside(vaultRootDir, newDir)) {
                if (!restoreFileOps.deleteRecursively(newDir)) {
                    return ReconcileOutcome.NeedsRecovery(
                        entry.copy(
                            state = RestoreJournalState.RECOVERY_REQUIRED,
                            updatedAtMillis = nowMillis(),
                            detail = "Pre-swap restore stopped and staging directory could not be removed."
                        )
                    )
                }
            }
            return try {
                restoreFileOps.syncDirectory(vaultRootDir)
                ReconcileOutcome.CleanedPreSwap
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                ReconcileOutcome.NeedsRecovery(
                    entry.copy(
                        state = RestoreJournalState.RECOVERY_REQUIRED,
                        updatedAtMillis = nowMillis(),
                        detail = "Directory durability sync failed after pre-swap cleanup. Recovery pending.",
                        durabilityUncertain = true
                    )
                )
            }
        }

        // Cases B, C, D (pre-DB-commit): oldRollbackDir exists and matches expectedOldFiles.
        if (oldExists && oldMatchesOld && dbState != ObservedDbRestoreState.MATCHES_NEW) {
            // If dest already matches old AND old rollback copy also matches old (copy-fallback interrupted before delete),
            // clean old rollback only after verifying dest matches old and syncing.
            if (destMatchesOld) {
                if (!restoreFileOps.deleteRecursively(oldDir)) {
                    return ReconcileOutcome.NeedsRecovery(
                        entry.copy(
                            state = RestoreJournalState.RECOVERY_REQUIRED,
                            updatedAtMillis = nowMillis(),
                            detail = "Original vault verified, but rollback copy could not be removed."
                        )
                    )
                }
                if (newExists && isStrictlyInside(vaultRootDir, newDir)) {
                    if (!restoreFileOps.deleteRecursively(newDir)) {
                        return ReconcileOutcome.NeedsRecovery(
                            entry.copy(
                                state = RestoreJournalState.RECOVERY_REQUIRED,
                                updatedAtMillis = nowMillis(),
                                detail = "Original vault verified, but staging directory could not be removed."
                            )
                        )
                    }
                }
                return try {
                    restoreFileOps.syncDirectory(vaultRootDir)
                    ReconcileOutcome.RolledBack
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    ReconcileOutcome.NeedsRecovery(
                        entry.copy(
                            state = RestoreJournalState.RECOVERY_REQUIRED,
                            updatedAtMillis = nowMillis(),
                            detail = "Original vault verified, but directory durability sync failed.",
                            durabilityUncertain = true
                        )
                    )
                }
            }

            // Unambiguous rollback required: dest is absent (B/C) OR dest matches new (D pre-DB-commit).
            if (!destExists || destMatchesNew) {
                // If DB state is ambiguous (neither definitively OLD nor NEW) while both dirs exist,
                // never guess — preserve all directories untouched during both failure and startup recovery.
                if (destExists && dbState == ObservedDbRestoreState.AMBIGUOUS) {
                    return ReconcileOutcome.NeedsRecovery(
                        entry.copy(
                            state = RestoreJournalState.RECOVERY_REQUIRED,
                            updatedAtMillis = nowMillis(),
                            detail = "Database state could not be confirmed after interruption; all directories preserved."
                        )
                    )
                }
                val rollbackResult = RestoreDirectoryVerifier.restoreRollbackDirectoryVerified(
                    vaultRootDir = vaultRootDir,
                    oldRollbackDir = oldDir,
                    destProfileDir = destDir,
                    expectedOldFiles = entry.expectedOldFiles,
                    fileOps = restoreFileOps
                )
                if (rollbackResult.isFailure) {
                    return ReconcileOutcome.NeedsRecovery(
                        entry.copy(
                            state = RestoreJournalState.RECOVERY_REQUIRED,
                            updatedAtMillis = nowMillis(),
                            detail = rollbackResult.exceptionOrNull()?.message
                                ?: "Verified rollback failed; original rollback directory preserved untouched."
                        )
                    )
                }
                if (newExists && isStrictlyInside(vaultRootDir, newDir)) {
                    if (!restoreFileOps.deleteRecursively(newDir)) {
                        return ReconcileOutcome.NeedsRecovery(
                            entry.copy(
                                state = RestoreJournalState.RECOVERY_REQUIRED,
                                updatedAtMillis = nowMillis(),
                                detail = "Original vault restored and verified, but staging directory could not be removed."
                            )
                        )
                    }
                    try {
                        restoreFileOps.syncDirectory(vaultRootDir)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Exception) {
                        return ReconcileOutcome.NeedsRecovery(
                            entry.copy(
                                state = RestoreJournalState.RECOVERY_REQUIRED,
                                updatedAtMillis = nowMillis(),
                                detail = "Original vault restored, but directory durability sync failed.",
                                durabilityUncertain = true
                            )
                        )
                    }
                }
                return ReconcileOutcome.RolledBack
            }
        }

        // Everything else is ambiguous (e.g., dest has unknown contents, rollback missing/corrupt, DB ambiguous).
        return ReconcileOutcome.NeedsRecovery(
            entry.copy(
                state = RestoreJournalState.RECOVERY_REQUIRED,
                updatedAtMillis = nowMillis(),
                detail = "Ambiguous vault state detected after interrupted restore; all directories preserved untouched."
            )
        )
    }

    private suspend fun handleRestoreFailureRecovery(
        entry: RestoreJournalEntry?,
        hadExistingDir: Boolean,
        oldRollbackDir: File?,
        newStageDir: File?,
        destProfileDir: File?,
        causeMessage: String
    ) {
        if (entry == null) return
        val activeDest = destProfileDir
        val activeNew = newStageDir
        if (activeDest == null || activeNew == null) {
            tryPersistRecoveryState(
                entry.copy(
                    state = RestoreJournalState.RECOVERY_REQUIRED,
                    updatedAtMillis = nowMillis(),
                    detail = "Restore directories unavailable after interruption; recovery required."
                )
            )
            return
        }

        // Always inspect actual filesystem + Room DB state rather than trusting stale booleans.
        val normalizedEntry = entry.copy(
            hadExistingDir = hadExistingDir,
            oldRollbackDirName = if (hadExistingDir) oldRollbackDir?.name ?: entry.oldRollbackDirName else null
        )
        val outcome = reconcileRestoreEntry(
            entry = normalizedEntry,
            destDir = activeDest,
            newDir = activeNew,
            oldDir = oldRollbackDir,
            isInProcessFailure = true
        )
        val hasActiveDurabilityWarning = synchronized(restoreJournalLock) {
            inMemoryRestoreWarnings.any {
                it.durabilityUncertain &&
                    it.profileId == normalizedEntry.profileId &&
                    it.backupId == normalizedEntry.backupId
            }
        }
        when (outcome) {
            ReconcileOutcome.Committed -> {
                if (hasActiveDurabilityWarning) {
                    return
                }
                val committed = normalizedEntry.copy(
                    state = RestoreJournalState.RESTORE_COMMITTED,
                    updatedAtMillis = nowMillis()
                )
                try {
                    persistRestoreJournalEntry(committed)
                    removeRestoreJournalEntry(committed.profileId, committed.backupId)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (e: Exception) {
                    recordInMemoryRestoreWarning(
                        committed.copy(
                            state = RestoreJournalState.RECOVERY_REQUIRED,
                            detail = "Restore committed, but journal finalization failed; recovery pending.",
                            durabilityUncertain = true
                        )
                    )
                }
            }
            ReconcileOutcome.RolledBack -> {
                val completed = normalizedEntry.copy(
                    state = RestoreJournalState.ROLLBACK_COMPLETED,
                    updatedAtMillis = nowMillis(),
                    detail = "Original vault restored and verified."
                )
                try {
                    persistRestoreJournalEntry(completed)
                    removeRestoreJournalEntry(completed.profileId, completed.backupId)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    recordInMemoryRestoreWarning(
                        completed.copy(
                            state = RestoreJournalState.RECOVERY_REQUIRED,
                            detail = "Original vault restored, but journal finalization failed; recovery pending.",
                            durabilityUncertain = true
                        )
                    )
                }
            }
            ReconcileOutcome.CleanedPreSwap -> {
                if (hasActiveDurabilityWarning) {
                    return
                }
                try {
                    removeRestoreJournalEntry(normalizedEntry.profileId, normalizedEntry.backupId)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    recordInMemoryRestoreWarning(
                        normalizedEntry.copy(
                            state = RestoreJournalState.RECOVERY_REQUIRED,
                            detail = "Restore cancelled before swap, but journal removal failed; recovery pending.",
                            durabilityUncertain = true
                        )
                    )
                }
            }
            is ReconcileOutcome.NeedsRecovery -> {
                tryPersistRecoveryState(outcome.entry)
            }
        }
    }

    private fun tryPersistRecoveryState(entry: RestoreJournalEntry) {
        try {
            persistRestoreJournalEntry(entry)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            recordInMemoryRestoreWarning(
                entry.copy(
                    state = RestoreJournalState.RECOVERY_REQUIRED,
                    detail = entry.detail ?: e.message,
                    durabilityUncertain = true
                )
            )
        }
    }

    private fun persistRestoreJournalEntry(entry: RestoreJournalEntry) {
        synchronized(restoreJournalLock) {
            val existing = restoreJournalStore.read().getOrElse { err ->
                throw err
            }
            val updated = existing.filterNot {
                it.profileId == entry.profileId && it.backupId == entry.backupId
            } + entry
            try {
                restoreJournalStore.writeEntriesDurably(updated)
                inMemoryRestoreWarnings = inMemoryRestoreWarnings.filterNot {
                    it.profileId == entry.profileId && it.backupId == entry.backupId && it.durabilityUncertain
                }
                refreshPendingRestoreIssues(updated)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: RestoreJournalDurabilityException) {
                recordInMemoryRestoreWarning(
                    entry.copy(durabilityUncertain = true, detail = e.message)
                )
                throw e
            }
        }
    }

    private fun removeRestoreJournalEntry(profileId: String, backupId: String) {
        synchronized(restoreJournalLock) {
            val existing = restoreJournalStore.read().getOrElse { err ->
                throw err
            }
            val updated = existing.filterNot {
                it.profileId == profileId && it.backupId == backupId
            }
            try {
                if (updated.isEmpty()) {
                    restoreJournalStore.deleteJournalDurably()
                } else {
                    restoreJournalStore.writeEntriesDurably(updated)
                }
                inMemoryRestoreWarnings = inMemoryRestoreWarnings.filterNot {
                    it.profileId == profileId && it.backupId == backupId && it.durabilityUncertain
                }
                refreshPendingRestoreIssues(updated)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: RestoreJournalDurabilityException) {
                val warn = RestoreJournalEntry(
                    profileId = profileId,
                    backupId = backupId,
                    state = RestoreJournalState.RECOVERY_REQUIRED,
                    destProfileDirName = "",
                    newStageDirName = RestoreJournalConstants.JOURNAL_FILE_NAME,
                    detail = e.message,
                    durabilityUncertain = true
                )
                recordInMemoryRestoreWarning(warn)
                throw e
            }
        }
    }

    private fun recordInMemoryRestoreWarning(warning: RestoreJournalEntry) {
        synchronized(restoreJournalLock) {
            val filtered = inMemoryRestoreWarnings.filterNot {
                it.profileId == warning.profileId &&
                    it.backupId == warning.backupId &&
                    it.newStageDirName == warning.newStageDirName
            }
            inMemoryRestoreWarnings = filtered + warning
            val persisted = restoreJournalStore.read().getOrDefault(emptyList())
            refreshPendingRestoreIssues(persisted)
        }
    }

    private fun refreshPendingRestoreIssues(persisted: List<RestoreJournalEntry>) {
        _pendingRestoreIssues.value = persisted + inMemoryRestoreWarnings
    }

    private fun validateSensitiveManifestIntegrity(
        header: BackupManifestHeader,
        sensitive: BackupSensitiveManifest
    ) {
        if (sensitive.documents.size != header.documentCount ||
            sensitive.credentials.size != header.credentialCount ||
            sensitive.objects.size != header.objectCount
        ) {
            throw VaultCryptoException("Backup manifest counts do not match header metadata.")
        }

        val docIds = mutableSetOf<String>()
        val docFileNames = mutableSetOf<String>()
        for (doc in sensitive.documents) {
            if (doc.documentId.isBlank() || !docIds.add(doc.documentId)) {
                throw VaultCryptoException("Duplicate or invalid documentId in backup manifest.")
            }
            if (doc.encryptedFileName.isBlank() || !docFileNames.add(doc.encryptedFileName)) {
                throw VaultCryptoException("Duplicate or invalid encryptedFileName in backup manifest.")
            }
        }

        val credIds = mutableSetOf<String>()
        for (cred in sensitive.credentials) {
            if (cred.credentialId.isBlank() || !credIds.add(cred.credentialId)) {
                throw VaultCryptoException("Duplicate or invalid credentialId in backup manifest.")
            }
        }

        val objDocIds = mutableSetOf<String>()
        val objFileNames = mutableSetOf<String>()
        val objRemoteIds = mutableSetOf<String>()
        for (obj in sensitive.objects) {
            if (obj.documentId.isBlank() || !objDocIds.add(obj.documentId)) {
                throw VaultCryptoException("Duplicate or invalid object documentId in backup manifest.")
            }
            if (obj.encryptedFileName.isBlank() || !objFileNames.add(obj.encryptedFileName)) {
                throw VaultCryptoException("Duplicate or invalid object encryptedFileName in backup manifest.")
            }
            if (!isValidRemoteFileId(obj.remoteFileId) || !objRemoteIds.add(obj.remoteFileId)) {
                throw VaultCryptoException("Duplicate or invalid remoteFileId in backup manifest.")
            }
            if (obj.sizeBytes < 0L) {
                throw VaultCryptoException("Invalid negative blob size in backup manifest.")
            }
            if (!HEX_SHA256_REGEX.matches(obj.sha256Hex)) {
                throw VaultCryptoException("Invalid SHA-256 digest format in backup manifest.")
            }
        }

        if (sensitive.objects.size != sensitive.documents.size || objDocIds != docIds) {
            throw VaultCryptoException("Backup manifest contains unreferenced or missing encrypted file objects.")
        }
        val docById = sensitive.documents.associateBy { it.documentId }
        for (obj in sensitive.objects) {
            val matchingDoc = docById[obj.documentId]
                ?: throw VaultCryptoException("Backup manifest contains an unreferenced encrypted blob.")
            if (matchingDoc.encryptedFileName != obj.encryptedFileName) {
                throw VaultCryptoException("Backup manifest object filename does not match its document record.")
            }
        }

        if (header.expectedBlobs.isNotEmpty()) {
            val expectedIds = mutableSetOf<String>()
            for (expected in header.expectedBlobs) {
                if (!isValidRemoteFileId(expected.remoteFileId) || !expectedIds.add(expected.remoteFileId)) {
                    throw VaultCryptoException("Duplicate or invalid remoteFileId in manifest header.")
                }
            }
            val expectedById = header.expectedBlobs.associateBy { it.remoteFileId }
            val actualById = sensitive.objects.associateBy { it.remoteFileId }
            val matches = expectedById.size == actualById.size &&
                expectedById.all { (id, expected) ->
                    val actual = actualById[id]
                    actual != null && actual.sizeBytes == expected.sizeBytes
                }
            if (!matches) {
                throw VaultCryptoException("Backup manifest blob list does not match verified header metadata.")
            }
        }
    }

    private fun isValidRemoteFileId(raw: String): Boolean =
        raw.isNotBlank() &&
            !raw.contains('/') &&
            !raw.contains('\\') &&
            raw.none { it.code < 0x20 || it.code == 0x7F }

    private suspend fun enforceRetentionPolicy(
        accessToken: String,
        profileId: String,
        keepCount: Int
    ): Int {
        val safeKeep = keepCount.coerceAtLeast(1)
        val verified = listManifestFilesForProfile(accessToken, profileId)
            .mapNotNull { parseSummarySafely(accessToken, it) }
            .filter { it.status == BackupStatus.VERIFIED }
            .sortedByDescending { it.createdAtMillis }

        if (verified.size <= safeKeep) return 0
        val toPrune = verified.drop(safeKeep)
        var pruned = 0
        for (oldBackup in toPrune) {
            try {
                deleteBackupByManifestId(
                    accessToken = accessToken,
                    profileId = profileId,
                    backupId = oldBackup.backupId,
                    manifestFileId = oldBackup.remoteManifestFileId
                )
                pruned++
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                // Keep trying remaining expired backups after non-cancellation error.
            }
        }
        return pruned
    }

    private suspend fun deleteBackupByManifestId(
        accessToken: String,
        profileId: String,
        backupId: String,
        manifestFileId: String
    ) {
        val blobPrefix = "${BLOB_FILE_PREFIX}${profileId}_${backupId}_"
        val blobs = try {
            driveClient.listFiles(accessToken, blobPrefix)
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            emptyList()
        }
        blobs.forEach { blob ->
            val ownerProfile = blob.appProperties[PROP_PROFILE_ID]
            val ownerBackup = blob.appProperties[PROP_BACKUP_ID]
            val nameMatches = blob.name.startsWith(blobPrefix)
            val propsMatch = (ownerProfile.isNullOrBlank() || ownerProfile == profileId) &&
                (ownerBackup.isNullOrBlank() || ownerBackup == backupId)
            if (nameMatches && propsMatch) {
                try {
                    driveClient.deleteFile(accessToken, blob.id)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    // Best-effort blob deletion; orphan cleanup handles leftovers.
                }
            }
        }
        driveClient.deleteFile(accessToken, manifestFileId)
    }

    private suspend fun listManifestFilesForProfile(
        accessToken: String,
        profileId: String
    ): List<BackupDriveFile> =
        driveClient.listFiles(accessToken, "${MANIFEST_FILE_PREFIX}${profileId}_")

    private suspend fun parseSummarySafely(
        accessToken: String,
        file: BackupDriveFile
    ): BackupVersionSummary? {
        return try {
            val bytes = driveClient.downloadBytes(accessToken, file.id)
            val json = String(bytes, StandardCharsets.UTF_8)
            BackupCrypto.assertNoForbiddenFields(json)
            val header = parseManifestHeader(json, file.id)
            val digestOk = BackupCrypto.verifySha256Hex(
                header.manifestSha256Hex,
                BackupCrypto.sha256Hex(header.encryptedManifestBase64.toByteArray(StandardCharsets.UTF_8))
            )
            val propStatus = file.appProperties[PROP_STATUS]
            val propVerifiedAt = file.appProperties[PROP_VERIFIED_AT]?.toLongOrNull() ?: 0L
            val propVerifiedBlobCount = file.appProperties[PROP_VERIFIED_BLOB_COUNT]?.toIntOrNull()
            val hasCompletionMarkers = header.status == BackupStatus.VERIFIED &&
                propStatus == BackupStatus.VERIFIED.storageKey &&
                header.verifiedAtMillis > 0L &&
                propVerifiedAt > 0L &&
                header.verifiedBlobCount == header.objectCount &&
                propVerifiedBlobCount == header.objectCount

            val (effectiveStatus, statusNote) = when {
                !digestOk -> BackupStatus.INCOMPLETE to "Manifest checksum verification failed."
                header.status == BackupStatus.IN_PROGRESS ||
                    propStatus == BackupStatus.IN_PROGRESS.storageKey ->
                    BackupStatus.INCOMPLETE to "Backup was interrupted before verification completed."
                !hasCompletionMarkers ->
                    BackupStatus.INCOMPLETE to "Backup is missing completion verification markers."
                else -> verifyRemoteBlobsForListing(accessToken, header)
            }
            BackupVersionSummary(
                backupId = header.backupId,
                profileId = header.profileId,
                remoteManifestFileId = file.id,
                createdAtMillis = header.createdAtMillis,
                totalSizeBytes = header.totalSizeBytes,
                documentCount = header.documentCount,
                credentialCount = header.credentialCount,
                objectCount = header.objectCount,
                status = effectiveStatus,
                formatVersion = header.formatVersion,
                schemaVersion = header.schemaVersion,
                statusNote = statusNote
            )
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: DriveUnauthorizedException) {
            throw e
        } catch (_: Exception) {
            val props = file.appProperties
            val fallbackProfileId = props[PROP_PROFILE_ID].orEmpty()
            val fallbackBackupId = props[PROP_BACKUP_ID].orEmpty().ifBlank { file.id }
            BackupVersionSummary(
                backupId = fallbackBackupId,
                profileId = fallbackProfileId,
                remoteManifestFileId = file.id,
                createdAtMillis = file.modifiedTimeMillis,
                totalSizeBytes = file.sizeBytes,
                documentCount = 0,
                credentialCount = 0,
                objectCount = 0,
                status = BackupStatus.FAILED,
                formatVersion = BACKUP_FORMAT_VERSION,
                schemaVersion = BACKUP_SCHEMA_VERSION,
                statusNote = "Manifest is corrupted or unreadable"
            )
        }
    }

    private suspend fun verifyRemoteBlobsForListing(
        accessToken: String,
        header: BackupManifestHeader
    ): Pair<BackupStatus, String?> {
        if (header.objectCount == 0 && header.expectedBlobs.isEmpty()) {
            return BackupStatus.VERIFIED to null
        }
        val remoteBlobs = try {
            driveClient.listFiles(accessToken, "${BLOB_FILE_PREFIX}${header.profileId}_${header.backupId}_")
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: DriveUnauthorizedException) {
            throw e
        } catch (_: Exception) {
            return BackupStatus.INCOMPLETE to "Could not verify remote encrypted backup files."
        }
        val byId = remoteBlobs.associateBy { it.id }
        val allBlobsOk = if (header.expectedBlobs.isNotEmpty()) {
            header.expectedBlobs.size == header.objectCount &&
                header.expectedBlobs.all { expected ->
                    val actual = byId[expected.remoteFileId]
                    actual != null && actual.sizeBytes == expected.sizeBytes
                }
        } else {
            remoteBlobs.size == header.objectCount &&
                remoteBlobs.sumOf { it.sizeBytes } == header.totalSizeBytes
        }
        return if (allBlobsOk) {
            BackupStatus.VERIFIED to null
        } else {
            BackupStatus.INCOMPLETE to "One or more encrypted backup files are missing or incomplete."
        }
    }

    private fun wrapFreshLocalPinEnvelope(
        profileId: String,
        secretChars: CharArray,
        dekBytes: ByteArray
    ): String {
        return try {
            if (secretChars.isEmpty()) {
                throw IllegalArgumentException("PIN or password must not be empty.")
            }
            if (dekBytes.size != 32) {
                throw VaultCryptoException("Invalid DEK length.")
            }
            val hw = pinHardwareKeyCipher
            if (hw != null) {
                try {
                    return ProfileKeyEnvelopes.wrapDekWithSecretAndHardware(
                        profileId = profileId,
                        secretChars = secretChars,
                        dekBytes = dekBytes,
                        pinHardwareKeyCipher = hw,
                        iterations = kdfIterations
                    )
                } catch (_: PinHardwareKeyInvalidatedException) {
                    // Only recreate the device-bound key if the existing key is actually invalidated.
                    hw.deleteKey(profileId)
                    try {
                        return ProfileKeyEnvelopes.wrapDekWithSecretAndHardware(
                            profileId = profileId,
                            secretChars = secretChars,
                            dekBytes = dekBytes,
                            pinHardwareKeyCipher = hw,
                            iterations = kdfIterations
                        )
                    } catch (_: PinHardwareUnavailableException) {
                        // Honest fallback when device Keystore is unavailable
                    }
                } catch (_: PinHardwareUnavailableException) {
                    // Honest fallback when device Keystore is unavailable
                }
            }
            ProfileKeyEnvelopes.wrapDekWithSecret(
                profileId = profileId,
                secretChars = secretChars,
                dekBytes = dekBytes,
                iterations = kdfIterations
            )
        } finally {
            secretChars.fill('\u0000')
        }
    }

    private fun requireAccessToken(): String =
        authProvider.getValidAccessTokenOrNull() ?: throw DriveUnauthorizedException()

    private fun profileStorageDir(profileId: String): File {
        val safeFolder = sanitizePathSegment(profileId)
        return resolveConfinedChild(vaultRootDir, safeFolder)
    }

    private fun sanitizePathSegment(raw: String): String =
        raw.replace(Regex("[^A-Za-z0-9_-]"), "_")

    private fun resolveConfinedChild(parentDir: File, childName: String): File {
        if (childName.isBlank() ||
            childName == "." ||
            childName == ".." ||
            childName.contains('/') ||
            childName.contains('\\') ||
            childName.contains('\u0000')
        ) {
            throw VaultCryptoException("Invalid storage path segment.")
        }
        val candidate = File(parentDir, childName)
        if (!isStrictlyInside(parentDir, candidate)) {
            throw VaultCryptoException("Storage path escapes allowed directory.")
        }
        return candidate
    }

    private fun isStrictlyInside(parentDir: File, candidate: File): Boolean {
        val parentCanonical = parentDir.canonicalPath
        val prefix = if (parentCanonical.endsWith(File.separator)) parentCanonical else parentCanonical + File.separator
        return candidate.canonicalPath.startsWith(prefix)
    }

    private fun serializeManifestHeader(header: BackupManifestHeader): String = JSONObject().apply {
        put("backupId", header.backupId)
        put("profileId", header.profileId)
        put("formatVersion", header.formatVersion)
        put("schemaVersion", header.schemaVersion)
        put("status", header.status.storageKey)
        put("createdAtMillis", header.createdAtMillis)
        put("documentCount", header.documentCount)
        put("credentialCount", header.credentialCount)
        put("totalSizeBytes", header.totalSizeBytes)
        put("objectCount", header.objectCount)
        put("recoveryKeyEnvelopeBase64", header.recoveryKeyEnvelopeBase64)
        put("encryptedManifestBase64", header.encryptedManifestBase64)
        put("manifestSha256Hex", header.manifestSha256Hex)
        put("verifiedAtMillis", header.verifiedAtMillis)
        put("verifiedBlobCount", header.verifiedBlobCount)
        val expectedArr = JSONArray()
        header.expectedBlobs.forEach { ref ->
            expectedArr.put(
                JSONObject().apply {
                    put("remoteFileId", ref.remoteFileId)
                    put("sizeBytes", ref.sizeBytes)
                }
            )
        }
        put("expectedBlobs", expectedArr)
    }.toString()

    private fun parseManifestHeader(jsonString: String, remoteFileId: String): BackupManifestHeader {
        val json = JSONObject(jsonString)
        val expectedArr = json.optJSONArray("expectedBlobs") ?: JSONArray()
        val expectedBlobs = buildList {
            for (i in 0 until expectedArr.length()) {
                val o = expectedArr.getJSONObject(i)
                add(
                    ExpectedBlobRef(
                        remoteFileId = o.getString("remoteFileId"),
                        sizeBytes = o.getLong("sizeBytes")
                    )
                )
            }
        }
        return BackupManifestHeader(
            backupId = json.getString("backupId"),
            profileId = json.getString("profileId"),
            formatVersion = json.getInt("formatVersion"),
            schemaVersion = json.getInt("schemaVersion"),
            status = BackupStatus.fromStorageKey(json.optString("status", "")),
            createdAtMillis = json.getLong("createdAtMillis"),
            documentCount = json.getInt("documentCount"),
            credentialCount = json.getInt("credentialCount"),
            totalSizeBytes = json.getLong("totalSizeBytes"),
            objectCount = json.getInt("objectCount"),
            recoveryKeyEnvelopeBase64 = json.getString("recoveryKeyEnvelopeBase64"),
            encryptedManifestBase64 = json.getString("encryptedManifestBase64"),
            manifestSha256Hex = json.getString("manifestSha256Hex"),
            remoteManifestFileId = remoteFileId,
            verifiedAtMillis = json.optLong("verifiedAtMillis", 0L),
            verifiedBlobCount = json.optInt("verifiedBlobCount", 0),
            expectedBlobs = expectedBlobs
        )
    }

    private fun serializeSensitiveManifest(manifest: BackupSensitiveManifest): String {
        val docsArray = JSONArray()
        manifest.documents.forEach { d ->
            docsArray.put(
                JSONObject().apply {
                    put("documentId", d.documentId)
                    put("encryptedMetadataBase64", d.encryptedMetadataBase64)
                    put("encryptedFileName", d.encryptedFileName)
                    put("createdAtMillis", d.createdAtMillis)
                    put("updatedAtMillis", d.updatedAtMillis)
                    put("encryptionVersion", d.encryptionVersion)
                }
            )
        }
        val credsArray = JSONArray()
        manifest.credentials.forEach { c ->
            credsArray.put(
                JSONObject().apply {
                    put("credentialId", c.credentialId)
                    put("encryptedPayloadBase64", c.encryptedPayloadBase64)
                    put("createdAtMillis", c.createdAtMillis)
                    put("updatedAtMillis", c.updatedAtMillis)
                    put("encryptionVersion", c.encryptionVersion)
                }
            )
        }
        val objsArray = JSONArray()
        manifest.objects.forEach { o ->
            objsArray.put(
                JSONObject().apply {
                    put("documentId", o.documentId)
                    put("encryptedFileName", o.encryptedFileName)
                    put("remoteFileId", o.remoteFileId)
                    put("remoteFileName", o.remoteFileName)
                    put("sizeBytes", o.sizeBytes)
                    put("sha256Hex", o.sha256Hex)
                }
            )
        }
        return JSONObject().apply {
            put("displayLabel", manifest.displayLabel)
            put("profileCreatedAtMillis", manifest.profileCreatedAtMillis)
            put("profileLastActiveAtMillis", manifest.profileLastActiveAtMillis)
            put("keyVersion", manifest.keyVersion)
            put("securityMethod", manifest.securityMethod)
            if (!manifest.encryptedProfileInfoBase64.isNullOrBlank()) {
                put("encryptedProfileInfoBase64", manifest.encryptedProfileInfoBase64)
            }
            put("autoLockTimeoutSeconds", manifest.autoLockTimeoutSeconds)
            put("documents", docsArray)
            put("credentials", credsArray)
            put("objects", objsArray)
        }.toString()
    }

    private fun parseSensitiveManifest(jsonString: String): BackupSensitiveManifest {
        val json = JSONObject(jsonString)
        val docsArr = json.optJSONArray("documents") ?: JSONArray()
        val docs = buildList {
            for (i in 0 until docsArr.length()) {
                val o = docsArr.getJSONObject(i)
                add(
                    BackupDocumentRecord(
                        documentId = o.getString("documentId"),
                        encryptedMetadataBase64 = o.getString("encryptedMetadataBase64"),
                        encryptedFileName = o.getString("encryptedFileName"),
                        createdAtMillis = o.getLong("createdAtMillis"),
                        updatedAtMillis = o.getLong("updatedAtMillis"),
                        encryptionVersion = o.getInt("encryptionVersion")
                    )
                )
            }
        }
        val credsArr = json.optJSONArray("credentials") ?: JSONArray()
        val creds = buildList {
            for (i in 0 until credsArr.length()) {
                val o = credsArr.getJSONObject(i)
                add(
                    BackupCredentialRecord(
                        credentialId = o.getString("credentialId"),
                        encryptedPayloadBase64 = o.getString("encryptedPayloadBase64"),
                        createdAtMillis = o.getLong("createdAtMillis"),
                        updatedAtMillis = o.getLong("updatedAtMillis"),
                        encryptionVersion = o.getInt("encryptionVersion")
                    )
                )
            }
        }
        val objsArr = json.optJSONArray("objects") ?: JSONArray()
        val objs = buildList {
            for (i in 0 until objsArr.length()) {
                val o = objsArr.getJSONObject(i)
                add(
                    BackupObjectRef(
                        documentId = o.getString("documentId"),
                        encryptedFileName = o.getString("encryptedFileName"),
                        remoteFileId = o.getString("remoteFileId"),
                        remoteFileName = o.getString("remoteFileName"),
                        sizeBytes = o.getLong("sizeBytes"),
                        sha256Hex = o.getString("sha256Hex")
                    )
                )
            }
        }
        return BackupSensitiveManifest(
            displayLabel = json.optString("displayLabel", "Vault"),
            profileCreatedAtMillis = json.getLong("profileCreatedAtMillis"),
            profileLastActiveAtMillis = json.getLong("profileLastActiveAtMillis"),
            keyVersion = json.getInt("keyVersion"),
            securityMethod = json.optString("securityMethod", ProfileEntity.SECURITY_METHOD_PIN),
            encryptedProfileInfoBase64 = json.optString("encryptedProfileInfoBase64", "").ifBlank { null },
            autoLockTimeoutSeconds = json.optInt("autoLockTimeoutSeconds", AutoLockTimeout.IMMEDIATELY.seconds),
            documents = docs,
            credentials = creds,
            objects = objs
        )
    }

    private object DiscardingOutputStream : OutputStream() {
        override fun write(b: Int) = Unit
        override fun write(b: ByteArray, off: Int, len: Int) = Unit
    }

    companion object {
        const val RESTORE_STAGE_DIR = "backup_restore_stage"
        const val PROP_TYPE = "keystackType"
        const val PROP_PROFILE_ID = "profileId"
        const val PROP_BACKUP_ID = "backupId"
        const val PROP_DOC_ID = "documentId"
        const val PROP_SHA256 = "sha256"
        const val PROP_STATUS = "status"
        const val PROP_VERIFIED_AT = "verifiedAtMillis"
        const val PROP_VERIFIED_BLOB_COUNT = "verifiedBlobCount"
        const val TYPE_MANIFEST = "manifest"
        const val TYPE_BLOB = "blob"
        private val HEX_SHA256_REGEX = Regex("^[0-9a-fA-F]{64}$")
    }
}
