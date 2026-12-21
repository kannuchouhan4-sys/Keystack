package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface BackupStateDao {
    @Query("SELECT * FROM backup_state WHERE profileId = :profileId LIMIT 1")
    fun observeByProfile(profileId: String): Flow<BackupStateEntity?>

    @Query("SELECT * FROM backup_state ORDER BY updatedAtMillis DESC")
    fun observeAll(): Flow<List<BackupStateEntity>>

    @Query("SELECT * FROM backup_state WHERE profileId = :profileId LIMIT 1")
    suspend fun getByProfile(profileId: String): BackupStateEntity?

    @Query("SELECT * FROM backup_state ORDER BY updatedAtMillis DESC")
    suspend fun getAll(): List<BackupStateEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(state: BackupStateEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun recordPendingRemoteUpload(entry: PendingRemoteUploadEntity)

    @Query("SELECT * FROM pending_remote_uploads WHERE profileId = :profileId ORDER BY createdAtMillis ASC")
    suspend fun getPendingRemoteUploadsForProfile(profileId: String): List<PendingRemoteUploadEntity>

    @Query("DELETE FROM pending_remote_uploads WHERE backupId = :backupId")
    suspend fun clearPendingRemoteUploadsForBackup(backupId: String)

    @Query("DELETE FROM pending_remote_uploads WHERE profileId = :profileId AND remoteFileId = :remoteFileId")
    suspend fun deletePendingRemoteUpload(profileId: String, remoteFileId: String)

    @Query("DELETE FROM pending_remote_uploads WHERE profileId = :profileId")
    suspend fun clearAllPendingRemoteUploadsForProfile(profileId: String)
}
