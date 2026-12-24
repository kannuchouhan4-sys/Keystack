package com.example.viewmodel

import android.content.ContentResolver
import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import android.os.SystemClock
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.backup.AppBackupContainer
import com.example.domain.auth.AutoLockTimeout
import com.example.domain.auth.LocalUnlockResult
import com.example.domain.auth.ProfileAuthRepository
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.ProfileSecuritySummary
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.vault.CredentialCategory
import com.example.domain.vault.CredentialDraft
import com.example.domain.vault.CredentialRepository
import com.example.domain.vault.CredentialValidationErrors
import com.example.domain.vault.CredentialValidator
import com.example.domain.vault.DecryptedViewerFile
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentRepository
import com.example.domain.vault.DocumentSortOption
import com.example.domain.vault.DocumentType
import com.example.domain.vault.PickedDocumentDraft
import com.example.domain.vault.ProfileDeletionResult
import com.example.domain.vault.VaultActivityEntry
import com.example.domain.vault.VaultCredential
import com.example.domain.vault.VaultDocument
import com.example.domain.vault.VaultProfileSummary
import com.example.security.BiometricKeyHelper
import com.example.security.ProfileKeyManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class AddDocumentFormState(
    val name: String = "",
    val category: DocumentCategory = DocumentCategory.IDENTITY,
    val type: DocumentType = DocumentType.AADHAAR_CARD,
    val documentNumber: String = "",
    val issueDateMillis: Long? = null,
    val expiryDateMillis: Long? = null,
    val notes: String = "",
    val attachment: PickedDocumentDraft? = null,
    val nameError: String? = null,
    val attachmentError: String? = null,
    val dateError: String? = null,
    val saveError: String? = null,
    val isSaving: Boolean = false
)

data class CredentialFormUiState(
    val draft: CredentialDraft = CredentialDraft(),
    val errors: CredentialValidationErrors = CredentialValidationErrors(),
    val saveError: String? = null,
    val isSaving: Boolean = false,
    val isLoading: Boolean = false
) {
    val isEditing: Boolean get() = !draft.id.isNullOrBlank()
}

data class AuthSessionUiState(
    val isLoading: Boolean = false,
    val errorMessage: String? = null,
    val infoMessage: String? = null,
    val lockoutRemainingSeconds: Int = 0,
    val recoveryKeyVerified: Boolean = false,
    val pendingMigrationProfileId: String? = null,
    val decryptedProfileDetails: RegisteredProfileDetails? = null,
    val activeProfilePhotoBitmap: Bitmap? = null
)

data class VaultUiState(
    val initialized: Boolean = false,
    val docSearchQuery: String = "",
    val selectedDocCategory: DocumentCategory? = null,
    val selectedDocType: DocumentType? = null,
    val sortOption: DocumentSortOption = DocumentSortOption.RECENTLY_ADDED,
    val credentialSearchQuery: String = "",
    val selectedCredentialCategory: CredentialCategory? = null,
    val form: AddDocumentFormState = AddDocumentFormState(),
    val credentialForm: CredentialFormUiState = CredentialFormUiState(),
    val profileError: String? = null,
    val lastSavedBanner: String? = null,
    val lastCredentialBanner: String? = null,
    val auth: AuthSessionUiState = AuthSessionUiState()
)

@OptIn(ExperimentalCoroutinesApi::class)
class VaultViewModel(
    private val repository: DocumentRepository,
    private val credentialRepository: CredentialRepository,
    private val profileAuthRepository: ProfileAuthRepository,
    private val keyManager: ProfileKeyManager,
    private val monotonicNowMillis: () -> Long = { SystemClock.elapsedRealtime() },
    private val onProfileUnlocked: (String) -> Unit = {}
) : ViewModel() {

    val activeProfileId: StateFlow<String> = repository.activeProfileId

    val unlockedProfileId: StateFlow<String?> = keyManager.unlockedProfileId

    /** Exposes the in-memory session key manager so BackupViewModel shares the exact lock state. */
    val sharedKeyManager: ProfileKeyManager
        get() = keyManager

    val profiles: StateFlow<List<VaultProfileSummary>> = repository.observeProfiles()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val profileSummaries: StateFlow<List<ProfileSecuritySummary>> = profileAuthRepository.observeProfiles()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    /**
     * Documents strictly emit empty whenever the active profile is locked or mismatched.
     */
    val documents: StateFlow<List<VaultDocument>> = combine(activeProfileId, unlockedProfileId) { active, unlocked ->
        if (active.isNotBlank() && active == unlocked) active else null
    }
        .flatMapLatest { unlockedId ->
            if (unlockedId == null) flowOf(emptyList()) else repository.observeDocuments(unlockedId)
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    /**
     * Credentials strictly emit empty whenever the active profile is locked or mismatched.
     */
    val credentials: StateFlow<List<VaultCredential>> = combine(activeProfileId, unlockedProfileId) { active, unlocked ->
        if (active.isNotBlank() && active == unlocked) active else null
    }
        .flatMapLatest { unlockedId ->
            if (unlockedId == null) flowOf(emptyList()) else credentialRepository.observeCredentials(unlockedId)
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val recentActivity: StateFlow<List<VaultActivityEntry>> = repository.recentActivity

    private val _uiState = MutableStateFlow(VaultUiState())
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    // Strictly in-memory recovery key shown once during setup or rotation; cleared on leave/lock.
    private val _pendingRecoveryKey = MutableStateFlow<String?>(null)
    val pendingRecoveryKey: StateFlow<String?> = _pendingRecoveryKey.asStateFlow()

    // Short-lived decrypted DEK held strictly between recovery verification & setting a new secret.
    private var recoveredDekForReset: ByteArray? = null
    private var recoveredProfileId: String? = null

    private var lastBackgroundedAtElapsedMillis: Long? = null
    private var backgroundAutoLockJob: Job? = null
    private var lockoutCountdownJob: Job? = null

    init {
        viewModelScope.launch {
            repository.ensureInitialized("Personal")
            _uiState.update { it.copy(initialized = true) }
        }
        viewModelScope.launch {
            combine(activeProfileId, unlockedProfileId) { active, unlocked ->
                if (active.isNotBlank() && active == unlocked) active else null
            }.collect { unlockedId ->
                if (unlockedId == null) {
                    _uiState.update {
                        it.copy(
                            auth = it.auth.copy(
                                decryptedProfileDetails = null,
                                activeProfilePhotoBitmap = null
                            )
                        )
                    }
                } else {
                    val details = profileAuthRepository.getDecryptedProfileDetails(unlockedId).getOrNull()
                    val photo = profileAuthRepository.loadDecryptedProfilePhoto(unlockedId, details?.photoUriString)
                    _uiState.update {
                        it.copy(
                            auth = it.auth.copy(
                                decryptedProfileDetails = details,
                                activeProfilePhotoBitmap = photo
                            )
                        )
                    }
                }
            }
        }
    }

    // ---- Registration & Legacy Migration ----

    fun registerSecuredProfile(
        details: RegisteredProfileDetails,
        secret: String,
        initialPhotoUri: Uri? = null,
        initialPhotoBitmap: Bitmap? = null,
        contentResolver: ContentResolver? = null,
        onSuccess: (profileId: String) -> Unit,
        onFailure: (String) -> Unit
    ) {
        if (_uiState.value.auth.isLoading) return
        viewModelScope.launch {
            _uiState.update { it.copy(auth = it.auth.copy(isLoading = true, errorMessage = null, infoMessage = null)) }
            val result = profileAuthRepository.registerProfile(
                details = details,
                secretChars = secret.toCharArray(),
                initialPhotoUri = initialPhotoUri,
                initialPhotoBitmap = initialPhotoBitmap,
                contentResolver = contentResolver
            )
            result.fold(
                onSuccess = { regResult ->
                    repository.selectAlreadyUnlockedProfile(regResult.profileId)
                    _pendingRecoveryKey.value = regResult.formattedRecoveryKey
                    val decrypted = profileAuthRepository.getDecryptedProfileDetails(regResult.profileId).getOrNull()
                    val photo = profileAuthRepository.loadDecryptedProfilePhoto(
                        regResult.profileId,
                        decrypted?.photoUriString
                    )
                    _uiState.update {
                        it.copy(
                            auth = AuthSessionUiState(
                                isLoading = false,
                                decryptedProfileDetails = decrypted,
                                activeProfilePhotoBitmap = photo
                            )
                        )
                    }
                    onSuccess(regResult.profileId)
                },
                onFailure = { error ->
                    val msg = error.message ?: "Unable to create secure profile."
                    _uiState.update { it.copy(auth = it.auth.copy(isLoading = false, errorMessage = msg)) }
                    onFailure(msg)
                }
            )
        }
    }

    /** Selects and refreshes UI state after an encrypted backup restore unlocks [profileId]. */
    fun onProfileRestoredFromBackup(profileId: String) {
        repository.selectAlreadyUnlockedProfile(profileId)
        viewModelScope.launch {
            val details = profileAuthRepository.getDecryptedProfileDetails(profileId).getOrNull()
            val photo = profileAuthRepository.loadDecryptedProfilePhoto(profileId, details?.photoUriString)
            _uiState.update {
                it.copy(
                    auth = AuthSessionUiState(
                        isLoading = false,
                        decryptedProfileDetails = details,
                        activeProfilePhotoBitmap = photo
                    )
                )
            }
        }
    }

    fun startLegacyMigration(profileId: String) {
        _uiState.update {
            it.copy(
                auth = it.auth.copy(
                    pendingMigrationProfileId = profileId,
                    errorMessage = null,
                    infoMessage = null
                )
            )
        }
    }

    fun cancelLegacyMigration() {
        _uiState.update { it.copy(auth = it.auth.copy(pendingMigrationProfileId = null, errorMessage = null)) }
    }

    fun completeLegacyMigration(
        profileId: String,
        method: ProfileSecurityMethod,
        secret: String,
        onSuccess: () -> Unit,
        onFailure: (String) -> Unit
    ) {
        if (_uiState.value.auth.isLoading) return
        viewModelScope.launch {
            _uiState.update { it.copy(auth = it.auth.copy(isLoading = true, errorMessage = null, infoMessage = null)) }
            val result = profileAuthRepository.migrateLegacyProfile(
                profileId = profileId,
                method = method,
                secretChars = secret.toCharArray()
            )
            result.fold(
                onSuccess = { regResult ->
                    repository.selectAlreadyUnlockedProfile(profileId)
                    _pendingRecoveryKey.value = regResult.formattedRecoveryKey
                    val decrypted = profileAuthRepository.getDecryptedProfileDetails(profileId).getOrNull()
                    val photo = profileAuthRepository.loadDecryptedProfilePhoto(profileId, decrypted?.photoUriString)
                    _uiState.update {
                        it.copy(
                            auth = AuthSessionUiState(
                                isLoading = false,
                                pendingMigrationProfileId = null,
                                decryptedProfileDetails = decrypted,
                                activeProfilePhotoBitmap = photo
                            )
                        )
                    }
                    onSuccess()
                },
                onFailure = { error ->
                    val msg = error.message ?: "Unable to migrate profile security."
                    _uiState.update { it.copy(auth = it.auth.copy(isLoading = false, errorMessage = msg)) }
                    onFailure(msg)
                }
            )
        }
    }

    // ---- Unlock, Biometric & Lockout ----

    fun selectProfileForUnlock(profileId: String, onNeedsMigration: () -> Unit = {}) {
        clearAuthMessages()
        clearRecoveryResetState()
        viewModelScope.launch {
            repository.switchProfile(profileId)
            val summary = profileAuthRepository.getProfileSummary(profileId)
            if (summary != null && !summary.isSecurityConfigured) {
                startLegacyMigration(profileId)
                onNeedsMigration()
            } else if (summary != null && summary.lockoutUntilMillis > System.currentTimeMillis()) {
                startLockoutCountdown(summary.lockoutUntilMillis - System.currentTimeMillis())
            }
        }
    }

    /**
     * Atomically locks the active session (zeroing DEKs, recovery keys, viewer caches, and UI
     * filters/forms synchronously) before switching to [profileId] and inspecting its unlock state.
     * Prevents parallel-coroutine races when switching from unlocked profile/management screens.
     */
    fun switchProfileForUnlock(profileId: String, onNeedsMigration: () -> Unit = {}) {
        lockNow()
        viewModelScope.launch {
            repository.switchProfile(profileId).fold(
                onSuccess = {
                    _uiState.update { it.copy(profileError = null) }
                    val summary = profileAuthRepository.getProfileSummary(profileId)
                    if (summary != null && !summary.isSecurityConfigured) {
                        startLegacyMigration(profileId)
                        onNeedsMigration()
                    } else if (summary != null && summary.lockoutUntilMillis > System.currentTimeMillis()) {
                        startLockoutCountdown(summary.lockoutUntilMillis - System.currentTimeMillis())
                    }
                },
                onFailure = { e ->
                    _uiState.update { it.copy(profileError = e.message ?: "Could not switch profile.") }
                }
            )
        }
    }

    fun unlockActiveProfileWithSecret(
        profileId: String,
        secret: String,
        onUnlocked: () -> Unit,
        onNeedsMigration: (String) -> Unit
    ) {
        if (_uiState.value.auth.isLoading) return
        viewModelScope.launch {
            _uiState.update { it.copy(auth = it.auth.copy(isLoading = true, errorMessage = null, infoMessage = null)) }
            when (val result = profileAuthRepository.unlockWithSecret(profileId, secret.toCharArray())) {
                is LocalUnlockResult.Unlocked -> {
                    lockoutCountdownJob?.cancel()
                    val details = profileAuthRepository.getDecryptedProfileDetails(profileId).getOrNull()
                    val photo = profileAuthRepository.loadDecryptedProfilePhoto(profileId, details?.photoUriString)
                    _uiState.update {
                        it.copy(
                            auth = AuthSessionUiState(
                                isLoading = false,
                                decryptedProfileDetails = details,
                                activeProfilePhotoBitmap = photo
                            )
                        )
                    }
                    onProfileUnlocked(profileId)
                    onUnlocked()
                }
                is LocalUnlockResult.NeedsSecuritySetup -> {
                    startLegacyMigration(result.profileId)
                    _uiState.update { it.copy(auth = it.auth.copy(isLoading = false)) }
                    onNeedsMigration(result.profileId)
                }
                is LocalUnlockResult.RateLimited -> {
                    startLockoutCountdown(result.remainingMillis)
                    val secs = ((result.remainingMillis + 999L) / 1000L).toInt().coerceAtLeast(1)
                    _uiState.update {
                        it.copy(
                            auth = it.auth.copy(
                                isLoading = false,
                                errorMessage = "Too many attempts. Try again in ${secs}s."
                            )
                        )
                    }
                }
                is LocalUnlockResult.Failed -> {
                    if (result.lockoutMillis > 0L) {
                        startLockoutCountdown(result.lockoutMillis)
                    }
                    _uiState.update {
                        it.copy(
                            auth = it.auth.copy(
                                isLoading = false,
                                errorMessage = result.message
                            )
                        )
                    }
                }
            }
        }
    }

    fun unlockWithBiometricPrompt(
        activity: FragmentActivity,
        profileId: String,
        onUnlocked: () -> Unit
    ) {
        viewModelScope.launch {
            val envelope = profileAuthRepository.getBiometricEnvelope(profileId)
            if (envelope.isNullOrBlank()) {
                _uiState.update {
                    it.copy(auth = it.auth.copy(errorMessage = "Biometric unlock is not enabled for this profile."))
                }
                return@launch
            }
            BiometricKeyHelper.unlockWithBiometricEnvelope(
                activity = activity,
                profileId = profileId,
                envelopeJson = envelope,
                onSuccess = { decryptedDek ->
                    viewModelScope.launch {
                        profileAuthRepository.unlockWithBiometricDek(profileId, decryptedDek).fold(
                            onSuccess = {
                                lockoutCountdownJob?.cancel()
                                val details = profileAuthRepository.getDecryptedProfileDetails(profileId).getOrNull()
                                val photo = profileAuthRepository.loadDecryptedProfilePhoto(
                                    profileId,
                                    details?.photoUriString
                                )
                                _uiState.update {
                                    it.copy(
                                        auth = AuthSessionUiState(
                                            isLoading = false,
                                            decryptedProfileDetails = details,
                                            activeProfilePhotoBitmap = photo
                                        )
                                    )
                                }
                                onProfileUnlocked(profileId)
                                onUnlocked()
                            },
                            onFailure = { err ->
                                _uiState.update {
                                    it.copy(
                                        auth = it.auth.copy(
                                            errorMessage = err.message ?: "Biometric unlock failed."
                                        )
                                    )
                                }
                            }
                        )
                    }
                },
                onError = { message, keyInvalidated ->
                    if (keyInvalidated) {
                        viewModelScope.launch {
                            val disableResult = profileAuthRepository.disableBiometric(profileId)
                            val finalMessage = when (disableResult) {
                                is com.example.domain.auth.BiometricDisableResult.Disabled -> message
                                is com.example.domain.auth.BiometricDisableResult.KeystoreCleanupFailed ->
                                    "$message ${disableResult.safeMessage}"
                                is com.example.domain.auth.BiometricDisableResult.DatabaseUpdateFailed ->
                                    "$message ${disableResult.safeMessage}"
                            }
                            _uiState.update { it.copy(auth = it.auth.copy(errorMessage = finalMessage)) }
                        }
                    } else {
                        _uiState.update { it.copy(auth = it.auth.copy(errorMessage = message)) }
                    }
                }
            )
        }
    }

    fun enrollBiometricForActiveProfile(
        activity: FragmentActivity,
        onResult: (Boolean, String) -> Unit
    ) {
        val profileId = unlockedProfileId.value
        if (profileId == null) {
            onResult(false, "Unlock your profile before enabling biometrics.")
            return
        }
        val dekCopy = keyManager.copyUnlockedDekOrNull(profileId)
        if (dekCopy == null) {
            onResult(false, "Active encryption key is unavailable.")
            return
        }
        BiometricKeyHelper.enrollBiometricEnvelope(
            activity = activity,
            profileId = profileId,
            dekBytes = dekCopy,
            onSuccess = { envelopeJson ->
                dekCopy.fill(0)
                viewModelScope.launch {
                    val saveResult = profileAuthRepository.enableBiometricEnvelope(profileId, envelopeJson)
                    if (saveResult.isSuccess) {
                        onResult(true, "Biometric unlock enabled.")
                    } else {
                        val rollback = BiometricKeyHelper.deleteBiometricKey(profileId)
                        val msg = if (rollback.isConfirmedRemoved) {
                            "Could not save biometric enrollment. Biometric unlock remains disabled; your PIN or password still works."
                        } else {
                            "Could not save biometric enrollment. ${rollback.let { (it as? com.example.security.BiometricKeyDeletionResult.Failed)?.safeMessage ?: BiometricKeyHelper.SAFE_KEYSTORE_DELETE_FAILURE }}"
                        }
                        onResult(false, msg)
                    }
                }
            },
            onError = { message ->
                dekCopy.fill(0)
                onResult(false, message)
            },
            onKeyRemoved = {
                viewModelScope.launch {
                    val disableResult = profileAuthRepository.disableBiometric(profileId)
                    if (disableResult is com.example.domain.auth.BiometricDisableResult.DatabaseUpdateFailed) {
                        _uiState.update {
                            it.copy(auth = it.auth.copy(errorMessage = disableResult.safeMessage))
                        }
                    }
                }
            }
        )
    }

    fun disableBiometricForActiveProfile(onResult: (Boolean, String) -> Unit = { _, _ -> }) {
        val profileId = activeProfileId.value
        if (profileId.isBlank()) {
            onResult(false, "No active profile selected.")
            return
        }
        viewModelScope.launch {
            when (val result = profileAuthRepository.disableBiometric(profileId)) {
                is com.example.domain.auth.BiometricDisableResult.Disabled ->
                    onResult(true, "Biometric unlock disabled.")
                is com.example.domain.auth.BiometricDisableResult.KeystoreCleanupFailed ->
                    onResult(false, result.safeMessage)
                is com.example.domain.auth.BiometricDisableResult.DatabaseUpdateFailed ->
                    onResult(false, result.safeMessage)
            }
        }
    }

    // ---- Recovery Key Setup, Verification, Rotation & Account Recovery ----

    fun markRecoveryVerified() {
        val profileId = unlockedProfileId.value ?: activeProfileId.value
        if (profileId.isBlank()) return
        viewModelScope.launch {
            profileAuthRepository.markRecoveryVerified(profileId, true)
        }
    }

    fun clearPendingRecoveryKey() {
        _pendingRecoveryKey.value = null
    }

    fun rotateRecoveryKey(
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        val profileId = unlockedProfileId.value
        if (profileId == null) {
            onError("Unlock your profile first.")
            return
        }
        viewModelScope.launch {
            profileAuthRepository.rotateRecoveryKey(profileId).fold(
                onSuccess = { newKey ->
                    _pendingRecoveryKey.value = newKey
                    onSuccess()
                },
                onFailure = { err ->
                    onError(err.message ?: "Unable to regenerate recovery key.")
                }
            )
        }
    }

    fun verifyRecoveryKeyForProfile(
        profileId: String,
        recoveryInput: String,
        onVerified: () -> Unit
    ) {
        if (_uiState.value.auth.isLoading) return
        viewModelScope.launch {
            _uiState.update { it.copy(auth = it.auth.copy(isLoading = true, errorMessage = null, infoMessage = null)) }
            profileAuthRepository.unwrapDekForRecovery(profileId, recoveryInput).fold(
                onSuccess = { dek ->
                    recoveredDekForReset?.fill(0)
                    recoveredDekForReset = dek
                    recoveredProfileId = profileId
                    _uiState.update {
                        it.copy(
                            auth = it.auth.copy(
                                isLoading = false,
                                recoveryKeyVerified = true,
                                infoMessage = "Recovery key verified. Set a new PIN or password to restore access."
                            )
                        )
                    }
                    onVerified()
                },
                onFailure = { err ->
                    _uiState.update {
                        it.copy(
                            auth = it.auth.copy(
                                isLoading = false,
                                recoveryKeyVerified = false,
                                errorMessage = err.message ?: "Recovery key could not be verified."
                            )
                        )
                    }
                }
            )
        }
    }

    fun completeRecoveryReset(
        newMethod: ProfileSecurityMethod,
        newSecret: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        val dek = recoveredDekForReset
        val profileId = recoveredProfileId
        if (dek == null || profileId.isNullOrBlank()) {
            onError("Recovery session expired. Enter your recovery key again.")
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(auth = it.auth.copy(isLoading = true, errorMessage = null)) }
            val result = profileAuthRepository.completeRecoveryWithNewSecret(
                profileId = profileId,
                recoveredDek = dek,
                newMethod = newMethod,
                newSecretChars = newSecret.toCharArray()
            )
            result.fold(
                onSuccess = {
                    lockoutCountdownJob?.cancel()
                    clearRecoveryResetState()
                    val details = profileAuthRepository.getDecryptedProfileDetails(profileId).getOrNull()
                    val photo = profileAuthRepository.loadDecryptedProfilePhoto(profileId, details?.photoUriString)
                    _uiState.update {
                        it.copy(
                            auth = AuthSessionUiState(
                                isLoading = false,
                                decryptedProfileDetails = details,
                                activeProfilePhotoBitmap = photo
                            )
                        )
                    }
                    onProfileUnlocked(profileId)
                    onSuccess()
                },
                onFailure = { err ->
                    val msg = err.message ?: "Unable to reset unlock method."
                    _uiState.update { it.copy(auth = it.auth.copy(isLoading = false, errorMessage = msg)) }
                    onError(msg)
                }
            )
        }
    }

    fun clearRecoveryResetState() {
        recoveredDekForReset?.fill(0)
        recoveredDekForReset = null
        recoveredProfileId = null
        _uiState.update {
            it.copy(
                auth = it.auth.copy(
                    recoveryKeyVerified = false,
                    errorMessage = null,
                    infoMessage = null
                )
            )
        }
    }

    fun changeProfileSecret(
        currentSecret: String,
        newMethod: ProfileSecurityMethod,
        newSecret: String,
        onResult: (Boolean, String) -> Unit
    ) {
        val profileId = unlockedProfileId.value
        if (profileId == null) {
            onResult(false, "Unlock your profile first.")
            return
        }
        viewModelScope.launch {
            val result = profileAuthRepository.changeSecret(
                profileId = profileId,
                currentSecretChars = currentSecret.toCharArray(),
                newMethod = newMethod,
                newSecretChars = newSecret.toCharArray()
            )
            result.fold(
                onSuccess = {
                    val details = profileAuthRepository.getDecryptedProfileDetails(profileId).getOrNull()
                    _uiState.update { it.copy(auth = it.auth.copy(decryptedProfileDetails = details)) }
                    onResult(true, "Unlock method updated.")
                },
                onFailure = { err ->
                    onResult(false, err.message ?: "Could not update PIN or password.")
                }
            )
        }
    }

    fun setAutoLockTimeout(timeout: AutoLockTimeout) {
        val profileId = activeProfileId.value
        if (profileId.isBlank()) return
        viewModelScope.launch {
            profileAuthRepository.setAutoLockTimeout(profileId, timeout)
        }
    }

    fun clearAuthMessages() {
        _uiState.update { it.copy(auth = it.auth.copy(errorMessage = null, infoMessage = null)) }
    }

    // ---- App Lock & Lifecycle Auto-Lock ----

    fun lockNow() {
        backgroundAutoLockJob?.cancel()
        backgroundAutoLockJob = null
        lastBackgroundedAtElapsedMillis = null
        repository.clearRecentActivity()
        repository.cleanupViewerCache()
        profileAuthRepository.lockAll()
        clearPendingRecoveryKey()
        clearRecoveryResetState()
        _uiState.update {
            it.copy(
                docSearchQuery = "",
                selectedDocCategory = null,
                selectedDocType = null,
                credentialSearchQuery = "",
                selectedCredentialCategory = null,
                form = AddDocumentFormState(),
                credentialForm = CredentialFormUiState(),
                lastSavedBanner = null,
                lastCredentialBanner = null,
                auth = AuthSessionUiState()
            )
        }
    }

    /**
     * Locks immediately when the device screen turns off so an unlocked session DEK can never
     * remain resident behind a locked display even if lifecycle callbacks arrive late.
     */
    fun onScreenOff() {
        if (unlockedProfileId.value != null || _pendingRecoveryKey.value != null || recoveredDekForReset != null) {
            lockNow()
        }
    }

    fun onAppBackgrounded(elapsedNowMillis: Long = monotonicNowMillis()) {
        backgroundAutoLockJob?.cancel()
        val activeId = unlockedProfileId.value ?: return
        val timeout = profileSummaries.value.firstOrNull { it.profileId == activeId }?.autoLockTimeout
            ?: AutoLockTimeout.IMMEDIATELY
        if (timeout == AutoLockTimeout.IMMEDIATELY) {
            lockNow()
            return
        }
        lastBackgroundedAtElapsedMillis = elapsedNowMillis
        // Proactively zero the DEK once the timeout expires even if ON_START is delayed or missed.
        backgroundAutoLockJob = viewModelScope.launch {
            delay(timeout.seconds * 1000L)
            lockNow()
        }
    }

    fun onAppForegrounded(elapsedNowMillis: Long = monotonicNowMillis()) {
        backgroundAutoLockJob?.cancel()
        backgroundAutoLockJob = null
        val backgroundedAt = lastBackgroundedAtElapsedMillis ?: return
        lastBackgroundedAtElapsedMillis = null
        val activeId = unlockedProfileId.value ?: return
        val timeout = profileSummaries.value.firstOrNull { it.profileId == activeId }?.autoLockTimeout
            ?: AutoLockTimeout.IMMEDIATELY
        val elapsedMillis = (elapsedNowMillis - backgroundedAt).coerceAtLeast(0L)
        if (elapsedMillis >= timeout.seconds * 1000L) {
            lockNow()
        }
    }

    private fun startLockoutCountdown(initialRemainingMillis: Long) {
        lockoutCountdownJob?.cancel()
        lockoutCountdownJob = viewModelScope.launch {
            var remainingSeconds = ((initialRemainingMillis + 999L) / 1000L).toInt().coerceAtLeast(0)
            while (remainingSeconds > 0) {
                _uiState.update { it.copy(auth = it.auth.copy(lockoutRemainingSeconds = remainingSeconds)) }
                delay(1_000)
                remainingSeconds--
            }
            _uiState.update { it.copy(auth = it.auth.copy(lockoutRemainingSeconds = 0, errorMessage = null)) }
        }
    }

    // ---- Document search/filter/form ----

    fun onDocSearchChange(query: String) {
        _uiState.update { it.copy(docSearchQuery = query) }
    }

    fun onDocCategoryFilterChange(category: DocumentCategory?) {
        _uiState.update { it.copy(selectedDocCategory = category) }
    }

    fun onDocTypeFilterChange(type: DocumentType?) {
        _uiState.update { it.copy(selectedDocType = type) }
    }

    fun onSortOptionChange(option: DocumentSortOption) {
        _uiState.update { it.copy(sortOption = option) }
    }

    fun onFormNameChange(value: String) {
        _uiState.update { it.copy(form = it.form.copy(name = value, nameError = null, saveError = null)) }
    }

    fun onFormCategorySelected(category: DocumentCategory) {
        _uiState.update { it.copy(form = it.form.copy(category = category, saveError = null)) }
    }

    fun onFormTypeSelected(type: DocumentType) {
        _uiState.update {
            it.copy(
                form = it.form.copy(
                    type = type,
                    category = type.defaultCategory,
                    saveError = null
                )
            )
        }
    }

    fun onFormDocumentNumberChange(value: String) {
        _uiState.update { it.copy(form = it.form.copy(documentNumber = value.take(40), saveError = null)) }
    }

    fun onFormIssueDateSelected(millis: Long?) {
        _uiState.update { it.copy(form = it.form.copy(issueDateMillis = millis, dateError = null, saveError = null)) }
    }

    fun onFormExpiryDateSelected(millis: Long?) {
        _uiState.update { it.copy(form = it.form.copy(expiryDateMillis = millis, dateError = null, saveError = null)) }
    }

    fun onFormNotesChange(value: String) {
        _uiState.update { it.copy(form = it.form.copy(notes = value.take(500), saveError = null)) }
    }

    fun onFormAttachmentPicked(draft: PickedDocumentDraft?) {
        _uiState.update {
            it.copy(form = it.form.copy(attachment = draft, attachmentError = null, saveError = null))
        }
    }

    fun onFormAttachmentRemoved() {
        _uiState.update { it.copy(form = it.form.copy(attachment = null, saveError = null)) }
    }

    fun dismissSavedBanner() {
        _uiState.update { it.copy(lastSavedBanner = null) }
    }

    fun dismissCredentialBanner() {
        _uiState.update { it.copy(lastCredentialBanner = null) }
    }

    fun clearProfileError() {
        _uiState.update { it.copy(profileError = null) }
    }

    // ---- Credential search/filter/form (kept strictly in memory, never rememberSaveable) ----

    fun onCredentialSearchChange(query: String) {
        _uiState.update { it.copy(credentialSearchQuery = query) }
    }

    fun onCredentialCategoryFilterChange(category: CredentialCategory?) {
        _uiState.update { it.copy(selectedCredentialCategory = category) }
    }

    fun startNewCredential(initialCategory: CredentialCategory = CredentialCategory.BANK_ACCOUNTS) {
        _uiState.update {
            it.copy(
                credentialForm = CredentialFormUiState(
                    draft = CredentialDraft(category = initialCategory)
                )
            )
        }
    }

    fun loadCredentialForEdit(credentialId: String) {
        val profileId = activeProfileId.value
        _uiState.update {
            it.copy(credentialForm = CredentialFormUiState(isLoading = true))
        }
        viewModelScope.launch {
            credentialRepository.getDecryptedCredential(profileId, credentialId).fold(
                onSuccess = { cred ->
                    _uiState.update {
                        it.copy(
                            credentialForm = CredentialFormUiState(
                                draft = CredentialDraft(
                                    id = cred.id,
                                    category = cred.category,
                                    nickname = cred.nickname,
                                    bankName = cred.bankName,
                                    accountHolderName = cred.accountHolderName,
                                    accountNumber = cred.accountNumber,
                                    ifscCode = cred.ifscCode,
                                    branchName = cred.branchName,
                                    accountType = cred.accountType,
                                    cardholderName = cred.cardholderName,
                                    cardNumber = cred.cardNumber,
                                    cardNetwork = cred.cardNetwork,
                                    expiryMonth = cred.expiryMonth,
                                    expiryYear = cred.expiryYear,
                                    upiId = cred.upiId,
                                    providerName = cred.providerName,
                                    title = cred.title,
                                    username = cred.username,
                                    secretValue = cred.secretValue,
                                    website = cred.website,
                                    notes = cred.notes
                                )
                            )
                        )
                    }
                },
                onFailure = { error ->
                    _uiState.update {
                        it.copy(
                            credentialForm = CredentialFormUiState(
                                saveError = error.message ?: "Unable to decrypt credential for editing."
                            )
                        )
                    }
                }
            )
        }
    }

    fun updateCredentialDraft(transform: (CredentialDraft) -> CredentialDraft) {
        _uiState.update { state ->
            val updated = transform(state.credentialForm.draft)
            state.copy(
                credentialForm = state.credentialForm.copy(
                    draft = updated,
                    errors = CredentialValidationErrors(),
                    saveError = null
                )
            )
        }
    }

    fun clearCredentialForm() {
        _uiState.update { it.copy(credentialForm = CredentialFormUiState()) }
    }

    fun saveCredential(onSaved: (VaultCredential) -> Unit) {
        val current = _uiState.value.credentialForm
        if (current.isSaving || current.isLoading) return

        val validation = CredentialValidator.validate(current.draft)
        if (validation.hasErrors) {
            _uiState.update {
                it.copy(credentialForm = it.credentialForm.copy(errors = validation))
            }
            return
        }

        val profileId = activeProfileId.value
        val draftSnapshot = current.draft
        val wasEdit = current.isEditing

        viewModelScope.launch {
            _uiState.update {
                it.copy(credentialForm = it.credentialForm.copy(isSaving = true, saveError = null))
            }
            credentialRepository.saveCredential(profileId, draftSnapshot).fold(
                onSuccess = { saved ->
                    _uiState.update {
                        it.copy(
                            credentialForm = CredentialFormUiState(),
                            lastCredentialBanner = if (wasEdit) {
                                "\"${saved.displayTitle()}\" updated and re-encrypted."
                            } else {
                                "\"${saved.displayTitle()}\" encrypted and saved locally."
                            }
                        )
                    }
                    onSaved(saved)
                },
                onFailure = { error ->
                    _uiState.update {
                        it.copy(
                            credentialForm = it.credentialForm.copy(
                                isSaving = false,
                                saveError = error.message ?: "Unable to encrypt and save credential."
                            )
                        )
                    }
                }
            )
        }
    }

    suspend fun getDecryptedCredential(credentialId: String): Result<VaultCredential> =
        credentialRepository.getDecryptedCredential(activeProfileId.value, credentialId)

    fun deleteCredential(credentialId: String, onDeleted: () -> Unit = {}) {
        val profileId = activeProfileId.value
        viewModelScope.launch {
            credentialRepository.deleteCredential(profileId, credentialId).fold(
                onSuccess = {
                    _uiState.update {
                        it.copy(lastCredentialBanner = "Credential permanently deleted.")
                    }
                    onDeleted()
                },
                onFailure = { error ->
                    _uiState.update {
                        it.copy(lastCredentialBanner = error.message ?: "Could not delete credential.")
                    }
                }
            )
        }
    }

    // ---- Document save/edit/delete/view ----

    fun saveDocument(
        contentResolver: ContentResolver,
        onSaved: (VaultDocument) -> Unit
    ) {
        val currentForm = _uiState.value.form
        if (currentForm.isSaving) return

        val trimmedName = currentForm.name.trim()
        val nameErr = if (trimmedName.isEmpty()) "Document name is required." else null
        val attachment = currentForm.attachment
        val attachmentErr = if (attachment == null) "Please attach a PDF or image before saving." else null
        val dateErr = if (currentForm.issueDateMillis != null && currentForm.expiryDateMillis != null &&
            currentForm.expiryDateMillis < currentForm.issueDateMillis
        ) {
            "Expiry date cannot be earlier than issue date."
        } else {
            null
        }

        if (nameErr != null || attachmentErr != null || dateErr != null) {
            _uiState.update {
                it.copy(
                    form = it.form.copy(
                        nameError = nameErr,
                        attachmentError = attachmentErr,
                        dateError = dateErr
                    )
                )
            }
            return
        }

        val profileId = activeProfileId.value
        val validAttachment = attachment ?: return

        viewModelScope.launch {
            _uiState.update { it.copy(form = it.form.copy(isSaving = true, saveError = null)) }
            val result = repository.importAndSaveDocument(
                profileId = profileId,
                name = trimmedName,
                category = currentForm.category,
                type = currentForm.type,
                documentNumber = currentForm.documentNumber.trim(),
                issueDateMillis = currentForm.issueDateMillis,
                expiryDateMillis = currentForm.expiryDateMillis,
                notes = currentForm.notes.trim(),
                contentResolver = contentResolver,
                attachment = validAttachment
            )
            result.fold(
                onSuccess = { saved ->
                    _uiState.update {
                        it.copy(
                            form = AddDocumentFormState(),
                            lastSavedBanner = "\"${saved.name}\" encrypted and saved locally."
                        )
                    }
                    onSaved(saved)
                },
                onFailure = { error ->
                    _uiState.update {
                        it.copy(
                            form = it.form.copy(
                                isSaving = false,
                                saveError = error.message ?: "Unable to encrypt and save document."
                            )
                        )
                    }
                }
            )
        }
    }

    fun updateDocumentMetadata(
        documentId: String,
        name: String,
        category: DocumentCategory,
        type: DocumentType,
        documentNumber: String,
        issueDateMillis: Long?,
        expiryDateMillis: Long?,
        notes: String,
        onResult: (Result<VaultDocument>) -> Unit
    ) {
        val profileId = activeProfileId.value
        viewModelScope.launch {
            val result = repository.updateDocumentMetadata(
                profileId = profileId,
                documentId = documentId,
                name = name,
                category = category,
                type = type,
                documentNumber = documentNumber,
                issueDateMillis = issueDateMillis,
                expiryDateMillis = expiryDateMillis,
                notes = notes
            )
            onResult(result)
        }
    }

    fun deleteDocument(documentId: String, onDeleted: () -> Unit = {}) {
        val profileId = activeProfileId.value
        viewModelScope.launch {
            repository.deleteDocument(profileId, documentId).fold(
                onSuccess = {
                    _uiState.update { it.copy(profileError = null) }
                    onDeleted()
                },
                onFailure = { err ->
                    _uiState.update { it.copy(profileError = err.message ?: "Could not delete document.") }
                }
            )
        }
    }

    suspend fun decryptForViewing(documentId: String): Result<DecryptedViewerFile> =
        repository.decryptForViewing(activeProfileId.value, documentId)

    fun cleanupViewerCache() {
        repository.cleanupViewerCache()
    }

    // ---- Profile isolation ----

    fun createProfile(label: String, onCreated: () -> Unit = {}) {
        viewModelScope.launch {
            repository.createProfile(label).fold(
                onSuccess = {
                    _uiState.update {
                        it.copy(
                            profileError = null,
                            selectedDocCategory = null,
                            selectedDocType = null,
                            selectedCredentialCategory = null,
                            credentialForm = CredentialFormUiState()
                        )
                    }
                    onCreated()
                },
                onFailure = { e ->
                    _uiState.update { it.copy(profileError = e.message ?: "Could not create profile.") }
                }
            )
        }
    }

    fun switchProfile(profileId: String) {
        // Lock and wipe ALL in-memory DEKs, recovery keys, viewer caches, and decrypted UI state synchronously first.
        lockNow()
        viewModelScope.launch {
            repository.switchProfile(profileId).fold(
                onSuccess = {
                    _uiState.update { it.copy(profileError = null) }
                },
                onFailure = { e ->
                    _uiState.update { it.copy(profileError = e.message ?: "Could not switch profile.") }
                }
            )
        }
    }

    fun renameActiveProfile(
        firstName: String,
        lastName: String,
        onResult: (Boolean, String) -> Unit
    ) {
        val profileId = unlockedProfileId.value
        if (profileId == null) {
            onResult(false, "Unlock this profile before renaming it.")
            return
        }
        viewModelScope.launch {
            profileAuthRepository.renameProfile(profileId, firstName, lastName).fold(
                onSuccess = { updated ->
                    _uiState.update {
                        it.copy(
                            profileError = null,
                            auth = it.auth.copy(decryptedProfileDetails = updated)
                        )
                    }
                    onResult(true, "Profile name updated securely.")
                },
                onFailure = { err ->
                    onResult(false, err.message ?: "Could not rename profile.")
                }
            )
        }
    }

    fun updateActiveProfilePhoto(
        contentResolver: ContentResolver? = null,
        photoUri: Uri? = null,
        photoBitmap: Bitmap? = null,
        onResult: (Boolean, String) -> Unit
    ) {
        val profileId = unlockedProfileId.value
        if (profileId == null) {
            onResult(false, "Unlock your profile before updating your photo.")
            return
        }
        viewModelScope.launch {
            profileAuthRepository.updateProfilePhoto(
                profileId = profileId,
                contentResolver = contentResolver,
                photoUri = photoUri,
                photoBitmap = photoBitmap
            ).fold(
                onSuccess = { updated ->
                    val bitmap = profileAuthRepository.loadDecryptedProfilePhoto(
                        profileId,
                        updated.photoUriString
                    )
                    _uiState.update {
                        it.copy(
                            auth = it.auth.copy(
                                decryptedProfileDetails = updated,
                                activeProfilePhotoBitmap = bitmap
                            )
                        )
                    }
                    onResult(true, "Profile photo updated and encrypted.")
                },
                onFailure = { err ->
                    onResult(false, err.message ?: "Could not save profile photo.")
                }
            )
        }
    }

    fun removeActiveProfilePhoto(onResult: (Boolean, String) -> Unit) {
        val profileId = unlockedProfileId.value
        if (profileId == null) {
            onResult(false, "Unlock your profile before removing your photo.")
            return
        }
        viewModelScope.launch {
            profileAuthRepository.removeProfilePhoto(profileId).fold(
                onSuccess = { updated ->
                    _uiState.update {
                        it.copy(
                            auth = it.auth.copy(
                                decryptedProfileDetails = updated,
                                activeProfilePhotoBitmap = null
                            )
                        )
                    }
                    onResult(true, "Profile photo removed.")
                },
                onFailure = { err ->
                    onResult(false, err.message ?: "Could not remove profile photo.")
                }
            )
        }
    }

    fun deleteProfileWithReauth(
        profileId: String,
        confirmationInput: String,
        expectedConfirmation: String,
        secret: String,
        onResult: (ProfileDeletionResult) -> Unit
    ) {
        val cleanInput = confirmationInput.trim()
        val cleanExpected = expectedConfirmation.trim()
        if (cleanExpected.isEmpty() || !cleanInput.equals(cleanExpected, ignoreCase = false)) {
            onResult(
                ProfileDeletionResult.Failure(
                    "Confirmation text does not match \"$cleanExpected\"."
                )
            )
            return
        }

        viewModelScope.launch {
            when (
                val authCheck = profileAuthRepository.verifyLocalSecretForDeletion(
                    profileId = profileId,
                    secretChars = secret.toCharArray()
                )
            ) {
                is LocalUnlockResult.Unlocked -> {
                    val result = repository.deleteProfileWithReport(profileId)
                    if (result is ProfileDeletionResult.Success) {
                        profileAuthRepository.deleteProfilePhoto(profileId)
                        repository.cleanupViewerCache()
                        if (unlockedProfileId.value == profileId || activeProfileId.value == profileId) {
                            lockNow()
                        }
                        _uiState.update {
                            it.copy(
                                profileError = null,
                                credentialForm = CredentialFormUiState()
                            )
                        }
                    } else if (result is ProfileDeletionResult.PartialFailure) {
                        _uiState.update { it.copy(profileError = result.message) }
                    } else if (result is ProfileDeletionResult.Failure) {
                        _uiState.update { it.copy(profileError = result.message) }
                    }
                    onResult(result)
                }
                is LocalUnlockResult.RateLimited -> {
                    val seconds = ((authCheck.remainingMillis + 999L) / 1000L).coerceAtLeast(1L)
                    onResult(ProfileDeletionResult.Failure("Too many attempts. Try again in ${seconds}s."))
                }
                is LocalUnlockResult.NeedsSecuritySetup -> {
                    onResult(
                        ProfileDeletionResult.Failure(
                            "Configure profile security before deleting this legacy profile."
                        )
                    )
                }
                is LocalUnlockResult.Failed -> {
                    onResult(ProfileDeletionResult.Failure(authCheck.message))
                }
            }
        }
    }

    fun deleteProfile(profileId: String, onAfterDelete: () -> Unit = {}) {
        viewModelScope.launch {
            repository.deleteProfile(profileId).fold(
                onSuccess = {
                    profileAuthRepository.deleteProfilePhoto(profileId)
                    repository.cleanupViewerCache()
                    if (unlockedProfileId.value == profileId || activeProfileId.value == profileId) {
                        lockNow()
                    }
                    _uiState.update {
                        it.copy(
                            profileError = null,
                            credentialForm = CredentialFormUiState()
                        )
                    }
                    onAfterDelete()
                },
                onFailure = { e ->
                    _uiState.update { it.copy(profileError = e.message ?: "Could not delete profile.") }
                }
            )
        }
    }

    fun resetFiltersAndViewerOnLogout() {
        lockNow()
        _uiState.update {
            it.copy(
                docSearchQuery = "",
                selectedDocCategory = null,
                selectedDocType = null,
                credentialSearchQuery = "",
                selectedCredentialCategory = null
            )
        }
    }

    override fun onCleared() {
        lockoutCountdownJob?.cancel()
        lockNow()
        super.onCleared()
    }

    companion object {
        private val resumeScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        fun factory(context: Context): ViewModelProvider.Factory {
            val appContext = context.applicationContext
            return object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    val container = AppBackupContainer.get(appContext)
                    return VaultViewModel(
                        repository = container.documentRepository,
                        credentialRepository = container.credentialRepository,
                        profileAuthRepository = container.authRepository,
                        keyManager = container.keyManager,
                        onProfileUnlocked = { profileId ->
                            resumeScope.launch {
                                container.scheduler.resumePendingBackupIfNeeded(profileId)
                            }
                        }
                    ) as T
                }
            }
        }
    }
}
