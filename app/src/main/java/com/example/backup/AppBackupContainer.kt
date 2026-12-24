package com.example.backup

import android.content.Context
import com.example.data.local.KeyStackDatabase
import com.example.domain.auth.ProfileAuthRepository
import com.example.domain.vault.EncryptedCredentialRepository
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.security.AndroidKeystoreMasterKeyCipher
import com.example.security.AndroidKeystorePinKeyCipher
import com.example.security.ProfileKeyManager
import java.io.File

/**
 * Application-scoped dependency container reconstructed purely from [Context.getApplicationContext].
 *
 * Replaces process-local ViewModel/UI singletons so [BackupWorker] can safely initialize after
 * Android kills and recreates the process, WITHOUT ever persisting OAuth tokens or DEKs.
 *
 * Note: [keyManager] keeps DEKs strictly in memory, so after process death every profile starts
 * locked until the user authenticates locally.
 */
class AppBackupContainer private constructor(appContext: Context) {

    val applicationContext: Context = appContext.applicationContext

    val database: KeyStackDatabase = KeyStackDatabase.getInstance(applicationContext)
    val masterKeyCipher = AndroidKeystoreMasterKeyCipher()
    val pinHardwareKeyCipher = AndroidKeystorePinKeyCipher(applicationContext)
    val keyManager = ProfileKeyManager(database.profileDao(), masterKeyCipher)

    val profilePhotoStore = com.example.domain.auth.ProfilePhotoStore(
        photosRootDir = File(
            applicationContext.filesDir,
            com.example.domain.auth.ProfilePhotoStore.PROFILE_PHOTOS_DIR
        )
    )

    val authRepository = ProfileAuthRepository(
        profileDao = database.profileDao(),
        keyManager = keyManager,
        pinHardwareKeyCipher = pinHardwareKeyCipher,
        profilePhotoStore = profilePhotoStore
    )

    val preferencesStore: BackupPreferencesStore = DataStoreBackupPreferencesStore(applicationContext)
    val stateRepository = BackupStateRepository(database.backupStateDao())
    val scheduler = BackupScheduler(applicationContext, stateRepository)

    val documentDraftStore = com.example.domain.vault.EncryptedDocumentDraftStore(
        draftsRootDir = File(
            applicationContext.filesDir,
            com.example.domain.vault.EncryptedDocumentDraftStore.DRAFTS_DIR
        )
    ).also { it.cleanupTempFiles() }

    val documentRepository = EncryptedDocumentRepository(
        profileDao = database.profileDao(),
        documentDao = database.documentDao(),
        keyManager = keyManager,
        vaultRootDir = File(applicationContext.filesDir, EncryptedDocumentRepository.ENCRYPTED_VAULT_DIR),
        viewerCacheDir = File(applicationContext.cacheDir, EncryptedDocumentRepository.VIEWER_CACHE_DIR),
        database = database,
        onDeleteHardwarePinKey = { id -> pinHardwareKeyCipher.deleteKey(id) },
        onCancelProfileBackups = { id -> scheduler.cancelAllForProfileAndVerify(id) },
        onRecoverInterruptedRestores = { backupRepository.recoverInterruptedRestores() }
    )

    val credentialRepository = EncryptedCredentialRepository(
        credentialDao = database.credentialDao(),
        keyManager = keyManager
    )

    val networkChecker: NetworkConnectivityChecker = AndroidNetworkConnectivityChecker(applicationContext)
    val notifier = AndroidBackupNotifier(applicationContext)
    val driveAuthManager: DriveAuthTokenProvider = GoogleIdentityDriveAuthManager(applicationContext)
    val driveClient: DriveAppDataClient = OkHttpDriveAppDataClient()

    val backupRepository = EncryptedBackupRepository(
        database = database,
        profileDao = database.profileDao(),
        documentDao = database.documentDao(),
        credentialDao = database.credentialDao(),
        keyManager = keyManager,
        pinHardwareKeyCipher = pinHardwareKeyCipher,
        vaultRootDir = File(applicationContext.filesDir, EncryptedDocumentRepository.ENCRYPTED_VAULT_DIR),
        restoreStageRootDir = File(applicationContext.cacheDir, EncryptedBackupRepository.RESTORE_STAGE_DIR),
        driveClient = driveClient,
        authProvider = driveAuthManager,
        preferencesStore = preferencesStore,
        backupStateDao = database.backupStateDao()
    )

    companion object {
        @Volatile
        private var instance: AppBackupContainer? = null

        fun get(context: Context): AppBackupContainer {
            return instance ?: synchronized(this) {
                instance ?: AppBackupContainer(context.applicationContext).also { instance = it }
            }
        }
    }
}
