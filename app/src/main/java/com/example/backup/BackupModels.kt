package com.example.backup

import android.app.PendingIntent

const val BACKUP_FORMAT_VERSION: Int = 1
const val BACKUP_SCHEMA_VERSION: Int = 4
const val DRIVE_APPDATA_SCOPE: String = "https://www.googleapis.com/auth/drive.appdata"
const val MANIFEST_FILE_PREFIX: String = "keystack_manifest_"
const val BLOB_FILE_PREFIX: String = "keystack_blob_"
const val BACKUP_STREAM_BUFFER_BYTES: Int = 64 * 1024 // 64 KiB bounded streaming buffer
const val MAX_MANIFEST_SIZE_BYTES: Long = 16L * 1024L * 1024L // 16 MiB cap

enum class BackupSchedule(val storageKey: String, val label: String, val description: String) {
    MANUAL_ONLY(
        storageKey = "MANUAL_ONLY",
        label = "Manual only",
        description = "Back up only when you tap Backup Now."
    ),
    DAILY(
        storageKey = "DAILY",
        label = "Daily",
        description = "Runs daily on network with battery not low, only when this profile is unlocked. If locked or force-stopped by Android, it defers until you unlock or reopen the app."
    ),
    WEEKLY(
        storageKey = "WEEKLY",
        label = "Weekly",
        description = "Runs weekly on network with battery not low, only when this profile is unlocked. If locked or force-stopped by Android, it defers until you unlock or reopen the app."
    );

    companion object {
        fun fromStorageKey(key: String?): BackupSchedule =
            entries.firstOrNull { it.storageKey == key } ?: MANUAL_ONLY
    }
}

enum class BackupStatus(val storageKey: String, val displayLabel: String) {
    IN_PROGRESS("IN_PROGRESS", "In progress"),
    VERIFIED("VERIFIED", "Verified"),
    INCOMPLETE("INCOMPLETE", "Incomplete"),
    FAILED("FAILED", "Failed");

    companion object {
        fun fromStorageKey(key: String?): BackupStatus =
            entries.firstOrNull { it.storageKey == key } ?: INCOMPLETE
    }
}

data class BackupDriveFile(
    val id: String,
    val name: String,
    val sizeBytes: Long,
    val modifiedTimeMillis: Long,
    val appProperties: Map<String, String> = emptyMap()
)

data class BackupObjectRef(
    val documentId: String,
    val encryptedFileName: String,
    val remoteFileId: String,
    val remoteFileName: String,
    val sizeBytes: Long,
    val sha256Hex: String
)

data class BackupDocumentRecord(
    val documentId: String,
    val encryptedMetadataBase64: String,
    val encryptedFileName: String,
    val createdAtMillis: Long,
    val updatedAtMillis: Long,
    val encryptionVersion: Int
)

data class BackupCredentialRecord(
    val credentialId: String,
    val encryptedPayloadBase64: String,
    val createdAtMillis: Long,
    val updatedAtMillis: Long,
    val encryptionVersion: Int
)

/**
 * Sensitive manifest payload encrypted strictly under the profile's 256-bit DEK with
 * AES-256-GCM and AAD binding `(profileId, backupId, formatVersion, schemaVersion)`.
 *
 * Device-specific envelopes (`pinKeyEnvelopeBase64`, `biometricKeyEnvelopeBase64`,
 * `wrappedDekBase64`) and plaintext secrets are NEVER present in this structure.
 */
data class BackupSensitiveManifest(
    val displayLabel: String,
    val profileCreatedAtMillis: Long,
    val profileLastActiveAtMillis: Long,
    val keyVersion: Int,
    val securityMethod: String,
    val encryptedProfileInfoBase64: String?,
    val autoLockTimeoutSeconds: Int,
    val documents: List<BackupDocumentRecord>,
    val credentials: List<BackupCredentialRecord>,
    val objects: List<BackupObjectRef>
)

/**
 * Non-sensitive reference used during backup listing to independently confirm that every
 * encrypted blob exists in Google Drive with its exact expected byte size.
 */
data class ExpectedBlobRef(
    val remoteFileId: String,
    val sizeBytes: Long
)

/**
 * Outer backup envelope stored as a JSON file in Google Drive `appDataFolder`.
 * Contains ONLY non-sensitive metadata, the portable recovery-key-protected DEK envelope,
 * completion verification markers, and the AES-256-GCM encrypted [encryptedManifestBase64]
 * payload plus its SHA-256 digest.
 */
data class BackupManifestHeader(
    val backupId: String,
    val profileId: String,
    val formatVersion: Int,
    val schemaVersion: Int,
    val status: BackupStatus,
    val createdAtMillis: Long,
    val documentCount: Int,
    val credentialCount: Int,
    val totalSizeBytes: Long,
    val objectCount: Int,
    val recoveryKeyEnvelopeBase64: String,
    val encryptedManifestBase64: String,
    val manifestSha256Hex: String,
    val remoteManifestFileId: String = "",
    val verifiedAtMillis: Long = 0L,
    val verifiedBlobCount: Int = 0,
    val expectedBlobs: List<ExpectedBlobRef> = emptyList()
)

data class BackupVersionSummary(
    val backupId: String,
    val profileId: String,
    val remoteManifestFileId: String,
    val createdAtMillis: Long,
    val totalSizeBytes: Long,
    val documentCount: Int,
    val credentialCount: Int,
    val objectCount: Int,
    val status: BackupStatus,
    val formatVersion: Int,
    val schemaVersion: Int,
    val statusNote: String? = null
)

data class BackupPreferences(
    val schedule: BackupSchedule = BackupSchedule.MANUAL_ONLY,
    val retentionCount: Int = DEFAULT_RETENTION_COUNT,
    val lastBackupAtMillis: Long? = null,
    val lastBackupSizeBytes: Long = 0L,
    val lastBackupDocCount: Int = 0,
    val lastBackupCredCount: Int = 0
) {
    companion object {
        const val DEFAULT_RETENTION_COUNT = 5
    }
}

data class DriveAccountInfo(
    val emailAddress: String,
    val displayName: String
)

sealed interface DriveConnectionState {
    data object Disconnected : DriveConnectionState
    data object Connecting : DriveConnectionState
    data class Connected(val account: DriveAccountInfo?) : DriveConnectionState
    data class NeedsReauth(val reason: String) : DriveConnectionState
}

enum class BackupStage(val label: String) {
    IDLE(""),
    PREPARING("Preparing encrypted backup package…"),
    UPLOADING_FILES("Uploading encrypted files…"),
    UPLOADING_MANIFEST("Uploading authenticated manifest…"),
    VERIFYING("Verifying remote integrity…"),
    CLEANING_UP("Applying backup retention policy…"),
    COMPLETED("Backup verified."),
    DOWNLOADING_MANIFEST("Downloading backup manifest…"),
    VERIFYING_RECOVERY_KEY("Verifying recovery key…"),
    DOWNLOADING_FILES("Downloading & verifying encrypted files…"),
    VALIDATING_DATA("Checking encrypted records…"),
    SWAPPING_VAULT("Restoring vault atomically…"),
    RESTORED("Vault restored.")
}

data class BackupProgressState(
    val isRunning: Boolean = false,
    val stage: BackupStage = BackupStage.IDLE,
    val completedObjects: Int = 0,
    val totalObjects: Int = 0,
    val transferredBytes: Long = 0L,
    val totalBytes: Long = 0L
) {
    val fraction: Float
        get() = when {
            totalBytes > 0L -> (transferredBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f)
            totalObjects > 0 -> (completedObjects.toFloat() / totalObjects.toFloat()).coerceIn(0f, 1f)
            else -> 0f
        }
}

sealed interface DriveAuthOutcome {
    data class Authorized(val accessToken: String) : DriveAuthOutcome
    data class NeedsUserConsent(val pendingIntent: PendingIntent) : DriveAuthOutcome
    data class Revoked(val message: String) : DriveAuthOutcome
    data class NetworkUnavailable(val message: String) : DriveAuthOutcome
    data class Failed(val message: String) : DriveAuthOutcome
}

enum class BackupJobStatus(val storageKey: String, val displayLabel: String) {
    IDLE("IDLE", "Idle"),
    SCHEDULED("SCHEDULED", "Scheduled"),
    RUNNING("RUNNING", "Backing up…"),
    WAITING_FOR_NETWORK("WAITING_FOR_NETWORK", "Waiting for network"),
    WAITING_FOR_UNLOCK("WAITING_FOR_UNLOCK", "Waiting for unlock"),
    NEEDS_REAUTHENTICATION("NEEDS_REAUTHENTICATION", "Reauthorization needed"),
    RETRY_PENDING("RETRY_PENDING", "Retry scheduled"),
    SUCCESS("SUCCESS", "Verified"),
    FAILED("FAILED", "Failed");

    companion object {
        fun fromStorageKey(key: String?): BackupJobStatus =
            entries.firstOrNull { it.storageKey == key } ?: IDLE
    }
}

enum class BackupErrorCategory(val storageKey: String) {
    NONE("NONE"),
    NETWORK("NETWORK"),
    AUTH_EXPIRED("AUTH_EXPIRED"),
    AUTH_REQUIRED("AUTH_REQUIRED"),
    AUTH_REVOKED("AUTH_REVOKED"),
    LOCKED("LOCKED"),
    INTERRUPTED("INTERRUPTED"),
    INTEGRITY("INTEGRITY"),
    UNKNOWN("UNKNOWN");

    companion object {
        fun fromStorageKey(key: String?): BackupErrorCategory? =
            if (key.isNullOrBlank()) null else entries.firstOrNull { it.storageKey == key }
    }
}

/**
 * UI-safe projection of a profile's durable backup state stored in Room.
 * Contains strictly non-sensitive scheduling and status metadata.
 */
data class BackupProfileStateSummary(
    val profileId: String,
    val schedule: BackupSchedule = BackupSchedule.MANUAL_ONLY,
    val status: BackupJobStatus = BackupJobStatus.IDLE,
    val lastAttemptedAtMillis: Long? = null,
    val lastSuccessfulBackupAtMillis: Long? = null,
    val lastSuccessfulBackupId: String? = null,
    val lastErrorCategory: BackupErrorCategory? = null,
    val lastErrorMessage: String? = null,
    val pendingBackupRequested: Boolean = false,
    val requiresReauth: Boolean = false,
    val requiresUnlock: Boolean = false,
    val driveAuthPreviouslyGranted: Boolean = false,
    val retryCount: Int = 0,
    val updatedAtMillis: Long = 0L
)

data class BackupResultSummary(
    val backupId: String,
    val remoteManifestFileId: String,
    val createdAtMillis: Long,
    val documentCount: Int,
    val credentialCount: Int,
    val objectCount: Int,
    val totalSizeBytes: Long,
    val prunedBackupsCount: Int
)

data class RestoreResultSummary(
    val profileId: String,
    val backupId: String,
    val documentCount: Int,
    val credentialCount: Int,
    val restoredFileCount: Int,
    val totalBytes: Long
)
