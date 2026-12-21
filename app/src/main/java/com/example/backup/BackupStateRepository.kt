package com.example.backup

import com.example.data.local.BackupStateDao
import com.example.data.local.BackupStateEntity
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

/**
 * Manages durable per-profile backup scheduling and execution state in Room.
 *
 * Guarantees:
 * - `lastSuccessfulBackupAtMillis` and `lastSuccessfulBackupId` are NEVER overwritten by failed,
 *   locked, interrupted, or unauthorized runs.
 * - Contains strictly non-sensitive status metadata (zero tokens, keys, names, or secrets).
 */
class BackupStateRepository(
    private val backupStateDao: BackupStateDao,
    private val nowMillis: () -> Long = { System.currentTimeMillis() }
) {
    fun observeProfileState(profileId: String): Flow<BackupProfileStateSummary> =
        backupStateDao.observeByProfile(profileId).map { entity ->
            entity?.toSummary() ?: BackupProfileStateSummary(profileId = profileId)
        }

    fun observeAllStates(): Flow<List<BackupProfileStateSummary>> =
        backupStateDao.observeAll().map { list -> list.map { it.toSummary() } }

    suspend fun getProfileState(profileId: String): BackupProfileStateSummary =
        backupStateDao.getByProfile(profileId)?.toSummary()
            ?: BackupProfileStateSummary(profileId = profileId)

    suspend fun getAllStates(): List<BackupProfileStateSummary> =
        backupStateDao.getAll().map { it.toSummary() }

    suspend fun setSchedule(profileId: String, schedule: BackupSchedule) {
        val current = getOrCreate(profileId)
        val nextStatus: String = when {
            schedule == BackupSchedule.MANUAL_ONLY && current.status == BackupJobStatus.SCHEDULED.storageKey ->
                BackupJobStatus.IDLE.storageKey
            schedule != BackupSchedule.MANUAL_ONLY && current.status == BackupJobStatus.IDLE.storageKey ->
                BackupJobStatus.SCHEDULED.storageKey
            else -> current.status
        }
        backupStateDao.upsert(
            current.copy(
                schedule = schedule.storageKey,
                status = nextStatus,
                updatedAtMillis = nowMillis()
            )
        )
    }

    suspend fun setDriveAuthGranted(profileId: String, granted: Boolean) {
        val current = getOrCreate(profileId)
        val nextStatus: String = when {
            !granted && current.status == BackupJobStatus.RUNNING.storageKey ->
                BackupJobStatus.IDLE.storageKey
            granted && current.requiresReauth ->
                if (current.pendingBackupRequested) BackupJobStatus.SCHEDULED.storageKey else BackupJobStatus.IDLE.storageKey
            else -> current.status
        }
        backupStateDao.upsert(
            current.copy(
                driveAuthPreviouslyGranted = granted,
                requiresReauth = if (granted) false else current.requiresReauth,
                status = nextStatus,
                lastErrorCategory = if (granted && current.requiresReauth) {
                    BackupErrorCategory.NONE.storageKey
                } else {
                    current.lastErrorCategory
                },
                lastErrorMessage = if (granted && current.requiresReauth) null else current.lastErrorMessage,
                updatedAtMillis = nowMillis()
            )
        )
    }

    suspend fun markRunning(profileId: String) {
        val current = getOrCreate(profileId)
        val now = nowMillis()
        backupStateDao.upsert(
            current.copy(
                status = BackupJobStatus.RUNNING.storageKey,
                lastAttemptedAtMillis = now,
                requiresUnlock = false,
                updatedAtMillis = now
            )
        )
    }

    suspend fun markSuccess(
        profileId: String,
        backupId: String,
        completedAtMillis: Long = nowMillis()
    ) {
        val current = getOrCreate(profileId)
        backupStateDao.upsert(
            current.copy(
                status = BackupJobStatus.SUCCESS.storageKey,
                lastAttemptedAtMillis = completedAtMillis,
                lastSuccessfulBackupAtMillis = completedAtMillis,
                lastSuccessfulBackupId = backupId,
                lastErrorCategory = BackupErrorCategory.NONE.storageKey,
                lastErrorMessage = null,
                pendingBackupRequested = false,
                requiresReauth = false,
                requiresUnlock = false,
                retryCount = 0,
                updatedAtMillis = completedAtMillis
            )
        )
    }

    suspend fun markWaitingForUnlock(profileId: String, message: String = "Unlock this vault to complete the pending encrypted backup.") {
        val current = getOrCreate(profileId)
        val now = nowMillis()
        backupStateDao.upsert(
            current.copy(
                status = BackupJobStatus.WAITING_FOR_UNLOCK.storageKey,
                lastAttemptedAtMillis = now,
                lastErrorCategory = BackupErrorCategory.LOCKED.storageKey,
                lastErrorMessage = message,
                pendingBackupRequested = true,
                requiresUnlock = true,
                updatedAtMillis = now
            )
        )
    }

    suspend fun markWaitingForNetwork(profileId: String, message: String = "Waiting for network connectivity to resume encrypted backup.") {
        val current = getOrCreate(profileId)
        val now = nowMillis()
        backupStateDao.upsert(
            current.copy(
                status = BackupJobStatus.WAITING_FOR_NETWORK.storageKey,
                lastAttemptedAtMillis = now,
                lastErrorCategory = BackupErrorCategory.NETWORK.storageKey,
                lastErrorMessage = message,
                pendingBackupRequested = true,
                updatedAtMillis = now
            )
        )
    }

    suspend fun markNeedsReauth(
        profileId: String,
        category: BackupErrorCategory,
        message: String,
        keepAuthGrantedFlag: Boolean
    ) {
        val current = getOrCreate(profileId)
        val now = nowMillis()
        backupStateDao.upsert(
            current.copy(
                status = BackupJobStatus.NEEDS_REAUTHENTICATION.storageKey,
                lastAttemptedAtMillis = now,
                lastErrorCategory = category.storageKey,
                lastErrorMessage = message,
                pendingBackupRequested = true,
                requiresReauth = true,
                driveAuthPreviouslyGranted = keepAuthGrantedFlag,
                updatedAtMillis = now
            )
        )
    }

    suspend fun markRetryPending(
        profileId: String,
        category: BackupErrorCategory,
        message: String,
        attemptCount: Int
    ) {
        val current = getOrCreate(profileId)
        val now = nowMillis()
        backupStateDao.upsert(
            current.copy(
                status = BackupJobStatus.RETRY_PENDING.storageKey,
                lastAttemptedAtMillis = now,
                lastErrorCategory = category.storageKey,
                lastErrorMessage = message,
                pendingBackupRequested = true,
                retryCount = attemptCount,
                updatedAtMillis = now
            )
        )
    }

    suspend fun markFailed(
        profileId: String,
        category: BackupErrorCategory,
        message: String,
        keepPending: Boolean = false
    ) {
        val current = getOrCreate(profileId)
        val now = nowMillis()
        backupStateDao.upsert(
            current.copy(
                status = BackupJobStatus.FAILED.storageKey,
                lastAttemptedAtMillis = now,
                lastErrorCategory = category.storageKey,
                lastErrorMessage = message,
                pendingBackupRequested = keepPending,
                updatedAtMillis = now
            )
        )
    }

    suspend fun clearPendingAfterUnlockIfNotNeeded(profileId: String) {
        val current = getOrCreate(profileId)
        if (current.requiresUnlock) {
            backupStateDao.upsert(
                current.copy(
                    requiresUnlock = false,
                    status = if (current.pendingBackupRequested) {
                        BackupJobStatus.SCHEDULED.storageKey
                    } else {
                        current.status
                    },
                    updatedAtMillis = nowMillis()
                )
            )
        }
    }

    private suspend fun getOrCreate(profileId: String): BackupStateEntity =
        backupStateDao.getByProfile(profileId) ?: BackupStateEntity(
            profileId = profileId,
            updatedAtMillis = nowMillis()
        )

    private fun BackupStateEntity.toSummary(): BackupProfileStateSummary =
        BackupProfileStateSummary(
            profileId = profileId,
            schedule = BackupSchedule.fromStorageKey(schedule),
            status = BackupJobStatus.fromStorageKey(status),
            lastAttemptedAtMillis = lastAttemptedAtMillis,
            lastSuccessfulBackupAtMillis = lastSuccessfulBackupAtMillis,
            lastSuccessfulBackupId = lastSuccessfulBackupId,
            lastErrorCategory = BackupErrorCategory.fromStorageKey(lastErrorCategory),
            lastErrorMessage = lastErrorMessage,
            pendingBackupRequested = pendingBackupRequested,
            requiresReauth = requiresReauth,
            requiresUnlock = requiresUnlock,
            driveAuthPreviouslyGranted = driveAuthPreviouslyGranted,
            retryCount = retryCount,
            updatedAtMillis = updatedAtMillis
        )
}
