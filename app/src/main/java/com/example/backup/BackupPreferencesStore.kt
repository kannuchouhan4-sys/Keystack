package com.example.backup

import android.content.Context
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

private val Context.backupPreferencesDataStore by preferencesDataStore(name = "keystack_backup_prefs")

/**
 * Abstraction for non-sensitive backup schedule & summary preferences.
 *
 * SECURITY: NEVER stores OAuth tokens, Google emails, profile names, PINs, passwords,
 * recovery keys, or encryption keys.
 */
interface BackupPreferencesStore {
    val preferencesFlow: Flow<BackupPreferences>
    suspend fun getPreferences(): BackupPreferences
    suspend fun setSchedule(schedule: BackupSchedule)
    suspend fun setRetentionCount(count: Int)
    suspend fun recordCompletedBackup(
        createdAtMillis: Long,
        totalSizeBytes: Long,
        documentCount: Int,
        credentialCount: Int
    )
}

class DataStoreBackupPreferencesStore(
    private val context: Context
) : BackupPreferencesStore {

    private object Keys {
        val SCHEDULE: Preferences.Key<String> = stringPreferencesKey("backup_schedule")
        val RETENTION_COUNT: Preferences.Key<Int> = intPreferencesKey("backup_retention_count")
        val LAST_BACKUP_AT: Preferences.Key<Long> = longPreferencesKey("last_backup_at_millis")
        val LAST_BACKUP_SIZE: Preferences.Key<Long> = longPreferencesKey("last_backup_size_bytes")
        val LAST_BACKUP_DOCS: Preferences.Key<Int> = intPreferencesKey("last_backup_doc_count")
        val LAST_BACKUP_CREDS: Preferences.Key<Int> = intPreferencesKey("last_backup_cred_count")
    }

    override val preferencesFlow: Flow<BackupPreferences> =
        context.applicationContext.backupPreferencesDataStore.data.map { prefs ->
            BackupPreferences(
                schedule = BackupSchedule.fromStorageKey(prefs[Keys.SCHEDULE]),
                retentionCount = (prefs[Keys.RETENTION_COUNT] ?: BackupPreferences.DEFAULT_RETENTION_COUNT)
                    .coerceAtLeast(1),
                lastBackupAtMillis = prefs[Keys.LAST_BACKUP_AT],
                lastBackupSizeBytes = prefs[Keys.LAST_BACKUP_SIZE] ?: 0L,
                lastBackupDocCount = prefs[Keys.LAST_BACKUP_DOCS] ?: 0,
                lastBackupCredCount = prefs[Keys.LAST_BACKUP_CREDS] ?: 0
            )
        }

    override suspend fun getPreferences(): BackupPreferences = preferencesFlow.first()

    override suspend fun setSchedule(schedule: BackupSchedule) {
        context.applicationContext.backupPreferencesDataStore.edit { prefs ->
            prefs[Keys.SCHEDULE] = schedule.storageKey
        }
    }

    override suspend fun setRetentionCount(count: Int) {
        context.applicationContext.backupPreferencesDataStore.edit { prefs ->
            prefs[Keys.RETENTION_COUNT] = count.coerceAtLeast(1)
        }
    }

    override suspend fun recordCompletedBackup(
        createdAtMillis: Long,
        totalSizeBytes: Long,
        documentCount: Int,
        credentialCount: Int
    ) {
        context.applicationContext.backupPreferencesDataStore.edit { prefs ->
            prefs[Keys.LAST_BACKUP_AT] = createdAtMillis
            prefs[Keys.LAST_BACKUP_SIZE] = totalSizeBytes
            prefs[Keys.LAST_BACKUP_DOCS] = documentCount
            prefs[Keys.LAST_BACKUP_CREDS] = credentialCount
        }
    }
}
