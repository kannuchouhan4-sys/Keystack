package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        ProfileEntity::class,
        EncryptedDocumentEntity::class,
        EncryptedCredentialEntity::class,
        BackupStateEntity::class,
        PendingRemoteUploadEntity::class
    ],
    version = 5,
    exportSchema = false
)
abstract class KeyStackDatabase : RoomDatabase() {
    abstract fun profileDao(): ProfileDao
    abstract fun documentDao(): DocumentDao
    abstract fun credentialDao(): CredentialDao
    abstract fun backupStateDao(): BackupStateDao

    companion object {
        const val DATABASE_NAME = "keystack_vault.db"

        /**
         * Non-destructive migration adding the encrypted credentials table while keeping
         * all existing v1 profiles and encrypted document metadata completely intact.
         */
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `credentials` (
                        `credentialId` TEXT NOT NULL,
                        `profileId` TEXT NOT NULL,
                        `encryptedPayloadBase64` TEXT NOT NULL,
                        `createdAtMillis` INTEGER NOT NULL,
                        `updatedAtMillis` INTEGER NOT NULL,
                        `encryptionVersion` INTEGER NOT NULL,
                        PRIMARY KEY(`credentialId`),
                        FOREIGN KEY(`profileId`) REFERENCES `profiles`(`profileId`) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_credentials_profileId` ON `credentials` (`profileId`)"
                )
            }
        }

        /**
         * Non-destructive migration adding Milestone 6 authentication, multi-envelope DEK
         * columns, encrypted profile metadata, lockout counters, and auto-lock settings.
         * Legacy profiles default to `securityMethod = 'UNSET'` so they are migrated safely
         * through security setup without losing any documents or credentials.
         */
        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `profiles` ADD COLUMN `encryptedProfileInfoBase64` TEXT")
                db.execSQL("ALTER TABLE `profiles` ADD COLUMN `securityMethod` TEXT NOT NULL DEFAULT 'UNSET'")
                db.execSQL("ALTER TABLE `profiles` ADD COLUMN `pinKeyEnvelopeBase64` TEXT")
                db.execSQL("ALTER TABLE `profiles` ADD COLUMN `recoveryKeyEnvelopeBase64` TEXT")
                db.execSQL("ALTER TABLE `profiles` ADD COLUMN `biometricKeyEnvelopeBase64` TEXT")
                db.execSQL("ALTER TABLE `profiles` ADD COLUMN `biometricEnabled` INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE `profiles` ADD COLUMN `recoveryVerified` INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE `profiles` ADD COLUMN `failedAttempts` INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE `profiles` ADD COLUMN `lockoutUntilMillis` INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE `profiles` ADD COLUMN `autoLockTimeoutSeconds` INTEGER NOT NULL DEFAULT 0")
            }
        }

        /**
         * Non-destructive Milestone 6.1 migration removing plaintext profile names from Room for
         * already-secured profiles whose full profile details are safely stored inside
         * `encryptedProfileInfoBase64`. Replaces `displayLabel` with a random non-sensitive vault
         * identifier while preserving profile IDs, documents, and credentials intact.
         * Legacy `UNSET` profiles without `encryptedProfileInfoBase64` retain their label only
         * until `migrateLegacyProfile(...)` encrypts it and scrubs `displayLabel`.
         */
        val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    UPDATE `profiles`
                    SET `displayLabel` = 'Vault #' || upper(substr(hex(randomblob(2)), 1, 4))
                    WHERE `securityMethod` != 'UNSET'
                      AND `encryptedProfileInfoBase64` IS NOT NULL
                      AND `encryptedProfileInfoBase64` != ''
                    """.trimIndent()
                )
            }
        }

        /**
         * Non-destructive Milestone 7.1 migration adding durable per-profile backup state and
         * interrupted remote upload tracking tables. Preserves all existing profiles, documents,
         * and credentials untouched.
         */
        val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `backup_state` (
                        `profileId` TEXT NOT NULL,
                        `schedule` TEXT NOT NULL DEFAULT 'MANUAL_ONLY',
                        `status` TEXT NOT NULL DEFAULT 'IDLE',
                        `lastAttemptedAtMillis` INTEGER,
                        `lastSuccessfulBackupAtMillis` INTEGER,
                        `lastSuccessfulBackupId` TEXT,
                        `lastErrorCategory` TEXT,
                        `lastErrorMessage` TEXT,
                        `pendingBackupRequested` INTEGER NOT NULL DEFAULT 0,
                        `requiresReauth` INTEGER NOT NULL DEFAULT 0,
                        `requiresUnlock` INTEGER NOT NULL DEFAULT 0,
                        `driveAuthPreviouslyGranted` INTEGER NOT NULL DEFAULT 0,
                        `retryCount` INTEGER NOT NULL DEFAULT 0,
                        `updatedAtMillis` INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY(`profileId`),
                        FOREIGN KEY(`profileId`) REFERENCES `profiles`(`profileId`) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `pending_remote_uploads` (
                        `backupId` TEXT NOT NULL,
                        `remoteFileId` TEXT NOT NULL,
                        `profileId` TEXT NOT NULL,
                        `createdAtMillis` INTEGER NOT NULL,
                        PRIMARY KEY(`backupId`, `remoteFileId`),
                        FOREIGN KEY(`profileId`) REFERENCES `profiles`(`profileId`) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_pending_remote_uploads_profileId` ON `pending_remote_uploads` (`profileId`)"
                )
            }
        }

        @Volatile
        private var instance: KeyStackDatabase? = null

        fun getInstance(context: Context): KeyStackDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    KeyStackDatabase::class.java,
                    DATABASE_NAME
                )
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5)
                    .build()
                    .also { instance = it }
            }
        }
    }
}
