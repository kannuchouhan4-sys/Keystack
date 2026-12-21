package com.example.data.local

import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * Durable per-profile backup scheduling and execution state.
 *
 * SECURITY: Contains strictly non-sensitive metadata. NEVER stores Google access tokens,
 * emails, profile names, PINs, passwords, recovery keys, DEKs, document names, or credentials.
 */
@Entity(
    tableName = "backup_state",
    foreignKeys = [
        ForeignKey(
            entity = ProfileEntity::class,
            parentColumns = ["profileId"],
            childColumns = ["profileId"],
            onDelete = ForeignKey.CASCADE
        )
    ]
)
data class BackupStateEntity(
    @PrimaryKey val profileId: String,
    val schedule: String = "MANUAL_ONLY",
    val status: String = "IDLE",
    val lastAttemptedAtMillis: Long? = null,
    val lastSuccessfulBackupAtMillis: Long? = null,
    val lastSuccessfulBackupId: String? = null,
    val lastErrorCategory: String? = null,
    val lastErrorMessage: String? = null,
    val pendingBackupRequested: Boolean = false,
    val requiresReauth: Boolean = false,
    val requiresUnlock: Boolean = false,
    val driveAuthPreviouslyGranted: Boolean = false,
    val retryCount: Int = 0,
    val updatedAtMillis: Long = 0L
)

/**
 * Tracks remote Google Drive file IDs belonging to an in-progress (unverified) backup so they
 * can be safely cleaned up if the Android process dies mid-upload.
 *
 * Rows are deleted immediately once a backup completes remote integrity verification.
 * Verified backups are NEVER added to or deleted through this table.
 */
@Entity(
    tableName = "pending_remote_uploads",
    primaryKeys = ["backupId", "remoteFileId"],
    foreignKeys = [
        ForeignKey(
            entity = ProfileEntity::class,
            parentColumns = ["profileId"],
            childColumns = ["profileId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index(value = ["profileId"])]
)
data class PendingRemoteUploadEntity(
    val backupId: String,
    val remoteFileId: String,
    val profileId: String,
    val createdAtMillis: Long
)
