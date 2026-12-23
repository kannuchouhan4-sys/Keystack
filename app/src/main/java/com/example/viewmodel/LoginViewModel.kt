package com.example.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.domain.auth.AuthBackendContract
import com.example.domain.auth.OtpDispatchResult
import com.example.domain.auth.OtpVerifyResult
import com.example.domain.auth.ProfileDirectoryContract
import com.example.domain.auth.ProfileLoadResult
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.RecoveryAttemptResult
import com.example.domain.auth.UnconfiguredAuthBackend
import com.example.domain.auth.UnlockAttemptResult
import com.example.domain.auth.VaultProfileItem
import com.example.domain.auth.VaultUnlockContract
import com.example.domain.validation.FormValidators
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class IntegrationBannerKind { INFO, WARNING, ERROR, SUCCESS }

data class IntegrationBanner(
    val message: String,
    val kind: IntegrationBannerKind
)

data class LoginUiState(
    val email: String = "",
    val emailError: String? = null,
    val emailLoading: Boolean = false,
    val emailBanner: IntegrationBanner? = null,

    val otpCode: String = "",
    val otpError: String? = null,
    val otpLoading: Boolean = false,
    val otpBanner: IntegrationBanner? = null,
    val resendSecondsRemaining: Int = 0,

    val profilesLoading: Boolean = false,
    val profiles: List<VaultProfileItem> = emptyList(),
    val profilesBanner: IntegrationBanner? = null,
    val selectedProfileId: String? = null,

    val unlockMethodPreview: ProfileSecurityMethod = ProfileSecurityMethod.PIN,
    val unlockError: String? = null,
    val unlockLoading: Boolean = false,
    val unlockBanner: IntegrationBanner? = null,

    val recoveryInput: String = "",
    val recoveryError: String? = null,
    val recoveryLoading: Boolean = false,
    val recoveryBanner: IntegrationBanner? = null
) {
    val selectedProfile: VaultProfileItem?
        get() = profiles.firstOrNull { it.id == selectedProfileId }
}

class LoginViewModel(
    private val authBackend: AuthBackendContract = UnconfiguredAuthBackend(),
    private val profileDirectory: ProfileDirectoryContract = UnconfiguredAuthBackend(),
    private val vaultUnlock: VaultUnlockContract = UnconfiguredAuthBackend()
) : ViewModel() {

    private val _uiState = MutableStateFlow(LoginUiState())
    val uiState: StateFlow<LoginUiState> = _uiState.asStateFlow()

    // Short-lived unlock input held strictly in memory and cleared on exit/abandon
    private val _unlockSecret = MutableStateFlow("")
    val unlockSecret: StateFlow<String> = _unlockSecret.asStateFlow()

    private var countdownJob: Job? = null

    fun onEmailChange(value: String) {
        _uiState.update { it.copy(email = value, emailError = null, emailBanner = null) }
    }

    fun requestVerificationCode() {
        val email = _uiState.value.email.trim()
        val error = FormValidators.validateEmail(email)
        if (error != null) {
            _uiState.update { it.copy(emailError = error, emailBanner = null) }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(emailLoading = true, emailError = null, emailBanner = null) }
            when (val result = authBackend.requestEmailOtp(email)) {
                is OtpDispatchResult.Dispatched -> {
                    _uiState.update {
                        it.copy(
                            emailLoading = false,
                            emailBanner = IntegrationBanner("Verification code sent.", IntegrationBannerKind.SUCCESS)
                        )
                    }
                    startResendCountdown()
                }
                is OtpDispatchResult.NotConfigured -> {
                    _uiState.update {
                        it.copy(
                            emailLoading = false,
                            emailBanner = IntegrationBanner(result.message, IntegrationBannerKind.INFO)
                        )
                    }
                }
                is OtpDispatchResult.Failure -> {
                    _uiState.update {
                        it.copy(
                            emailLoading = false,
                            emailBanner = IntegrationBanner(result.message, IntegrationBannerKind.ERROR)
                        )
                    }
                }
            }
        }
    }

    fun startResendCountdown(seconds: Int = 30) {
        countdownJob?.cancel()
        countdownJob = viewModelScope.launch {
            for (remaining in seconds downTo 0) {
                _uiState.update { it.copy(resendSecondsRemaining = remaining) }
                if (remaining > 0) delay(1_000)
            }
        }
    }

    fun onOtpChange(raw: String) {
        val digits = raw.filter { it.isDigit() }.take(6)
        _uiState.update { it.copy(otpCode = digits, otpError = null, otpBanner = null) }
    }

    fun verifyOtpCode(onVerified: () -> Unit) {
        val code = _uiState.value.otpCode
        val error = FormValidators.validateOtp(code)
        if (error != null) {
            _uiState.update { it.copy(otpError = error, otpBanner = null) }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(otpLoading = true, otpError = null, otpBanner = null) }
            when (val result = authBackend.verifyEmailOtp(_uiState.value.email.trim(), code)) {
                is OtpVerifyResult.Verified -> {
                    _uiState.update {
                        it.copy(
                            otpLoading = false,
                            otpBanner = IntegrationBanner("Verified.", IntegrationBannerKind.SUCCESS)
                        )
                    }
                    onVerified()
                }
                is OtpVerifyResult.NotConfigured -> {
                    _uiState.update {
                        it.copy(
                            otpLoading = false,
                            otpBanner = IntegrationBanner(result.message, IntegrationBannerKind.INFO)
                        )
                    }
                }
                is OtpVerifyResult.InvalidCode -> {
                    _uiState.update {
                        it.copy(
                            otpLoading = false,
                            otpError = result.message
                        )
                    }
                }
            }
        }
    }

    fun resendOtpCode() {
        if (_uiState.value.resendSecondsRemaining > 0) return
        viewModelScope.launch {
            _uiState.update { it.copy(otpLoading = true, otpBanner = null) }
            when (val result = authBackend.requestEmailOtp(_uiState.value.email.trim())) {
                is OtpDispatchResult.Dispatched -> {
                    _uiState.update {
                        it.copy(
                            otpLoading = false,
                            otpBanner = IntegrationBanner("A new code was sent.", IntegrationBannerKind.SUCCESS)
                        )
                    }
                    startResendCountdown()
                }
                is OtpDispatchResult.NotConfigured -> {
                    _uiState.update {
                        it.copy(
                            otpLoading = false,
                            otpBanner = IntegrationBanner(result.message, IntegrationBannerKind.INFO)
                        )
                    }
                }
                is OtpDispatchResult.Failure -> {
                    _uiState.update {
                        it.copy(
                            otpLoading = false,
                            otpBanner = IntegrationBanner(result.message, IntegrationBannerKind.ERROR)
                        )
                    }
                }
            }
        }
    }

    fun loadProfiles() {
        viewModelScope.launch {
            _uiState.update { it.copy(profilesLoading = true, profilesBanner = null) }
            when (val result = profileDirectory.fetchProfiles()) {
                is ProfileLoadResult.Loaded -> {
                    _uiState.update {
                        it.copy(
                            profilesLoading = false,
                            profiles = result.profiles,
                            selectedProfileId = it.selectedProfileId ?: result.profiles.firstOrNull()?.id
                        )
                    }
                }
                is ProfileLoadResult.NotConfigured -> {
                    _uiState.update {
                        it.copy(
                            profilesLoading = false,
                            profiles = emptyList(),
                            profilesBanner = IntegrationBanner(result.message, IntegrationBannerKind.INFO)
                        )
                    }
                }
                is ProfileLoadResult.Failure -> {
                    _uiState.update {
                        it.copy(
                            profilesLoading = false,
                            profilesBanner = IntegrationBanner(result.message, IntegrationBannerKind.ERROR)
                        )
                    }
                }
            }
        }
    }

    fun selectProfile(profileId: String) {
        _uiState.update { it.copy(selectedProfileId = profileId) }
    }

    fun toggleUnlockPreviewMethod(method: ProfileSecurityMethod) {
        clearUnlockSecret()
        _uiState.update { it.copy(unlockMethodPreview = method, unlockError = null, unlockBanner = null) }
    }

    fun onUnlockSecretChange(raw: String) {
        val method = _uiState.value.selectedProfile?.securityMethod ?: _uiState.value.unlockMethodPreview
        val filtered = if (method == ProfileSecurityMethod.PIN) {
            raw.filter { it.isDigit() }.take(6)
        } else {
            raw.take(64)
        }
        _unlockSecret.value = filtered
        _uiState.update { it.copy(unlockError = null, unlockBanner = null) }
    }

    fun submitUnlockAttempt(onUnlocked: () -> Unit) {
        val method = _uiState.value.selectedProfile?.securityMethod ?: _uiState.value.unlockMethodPreview
        val secret = _unlockSecret.value
        val error = if (method == ProfileSecurityMethod.PIN) {
            FormValidators.validatePin(secret)
        } else {
            if (secret.isEmpty()) "Enter your vault password." else null
        }
        if (error != null) {
            _uiState.update { it.copy(unlockError = error, unlockBanner = null) }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(unlockLoading = true, unlockError = null, unlockBanner = null) }
            when (val result = vaultUnlock.unlockProfile(
                profileId = _uiState.value.selectedProfileId ?: "preview_unbound",
                method = method,
                secret = secret
            )) {
                is UnlockAttemptResult.Unlocked -> {
                    clearUnlockSecret()
                    _uiState.update { it.copy(unlockLoading = false) }
                    onUnlocked()
                }
                is UnlockAttemptResult.NotConfigured -> {
                    _uiState.update {
                        it.copy(
                            unlockLoading = false,
                            unlockBanner = IntegrationBanner(result.message, IntegrationBannerKind.INFO)
                        )
                    }
                }
                is UnlockAttemptResult.Rejected -> {
                    _uiState.update {
                        it.copy(
                            unlockLoading = false,
                            unlockError = result.message
                        )
                    }
                }
            }
        }
    }

    fun onRecoveryInputChange(value: String) {
        _uiState.update { it.copy(recoveryInput = value, recoveryError = null, recoveryBanner = null) }
    }

    fun submitRecoveryScaffold() {
        val input = _uiState.value.recoveryInput
        val error = FormValidators.validateRecoveryInput(input)
        if (error != null) {
            _uiState.update { it.copy(recoveryError = error, recoveryBanner = null) }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(recoveryLoading = true, recoveryError = null, recoveryBanner = null) }
            when (val result = vaultUnlock.attemptRecovery(input)) {
                is RecoveryAttemptResult.Accepted -> {
                    _uiState.update {
                        it.copy(
                            recoveryLoading = false,
                            recoveryBanner = IntegrationBanner("Recovery verified.", IntegrationBannerKind.SUCCESS)
                        )
                    }
                }
                is RecoveryAttemptResult.NotConfigured -> {
                    _uiState.update {
                        it.copy(
                            recoveryLoading = false,
                            recoveryBanner = IntegrationBanner(result.message, IntegrationBannerKind.INFO)
                        )
                    }
                }
                is RecoveryAttemptResult.Rejected -> {
                    _uiState.update {
                        it.copy(
                            recoveryLoading = false,
                            recoveryError = result.message
                        )
                    }
                }
            }
        }
    }

    fun clearUnlockSecret() {
        _unlockSecret.value = ""
        _uiState.update { it.copy(unlockError = null, unlockBanner = null) }
    }

    fun clearOtp() {
        countdownJob?.cancel()
        _uiState.update { it.copy(otpCode = "", otpError = null, otpBanner = null, resendSecondsRemaining = 0) }
    }

    override fun onCleared() {
        clearUnlockSecret()
        countdownJob?.cancel()
        super.onCleared()
    }
}
