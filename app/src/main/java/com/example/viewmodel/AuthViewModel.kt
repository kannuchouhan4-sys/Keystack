package com.example.viewmodel

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.auth.AccountSessionState
import com.example.auth.AppAuthContainer
import com.example.auth.AuthAccountUser
import com.example.auth.AuthErrorKind
import com.example.auth.AuthMessages
import com.example.auth.AuthOtpMode
import com.example.auth.AuthRepository
import com.example.auth.AuthResult
import com.example.auth.OtpDeliveryState
import com.example.auth.SessionRestoreResult
import com.example.auth.SupabaseAuthConfig
import com.example.domain.validation.FormValidators
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * Single-consumption navigation events emitted by [AuthViewModel].
 * Prevents composable-captured async callbacks from replaying or firing after the user left.
 */
sealed interface AuthNavEvent {
    data class NavigateToOtpVerification(val flowToken: Long) : AuthNavEvent
    data class NavigateToEmailChangeOtp(val flowToken: Long) : AuthNavEvent
    data class OtpVerified(
        val user: AuthAccountUser,
        val mode: AuthOtpMode,
        val flowToken: Long
    ) : AuthNavEvent
    data class EmailChangeVerified(
        val user: AuthAccountUser,
        val flowToken: Long
    ) : AuthNavEvent
}

data class AuthUiState(
    val isConfigured: Boolean = false,
    val sessionState: AccountSessionState = AccountSessionState.SignedOut,
    val activeMode: AuthOtpMode = AuthOtpMode.LOGIN,

    val email: String = "",
    val maskedEmail: String = "",
    val termsAccepted: Boolean = false,
    val emailError: String? = null,
    val termsError: String? = null,
    val emailLoading: Boolean = false,
    val emailBanner: IntegrationBanner? = null,

    val otpCode: String = "",
    val otpError: String? = null,
    val otpLoading: Boolean = false,
    val otpBanner: IntegrationBanner? = null,
    val resendSecondsRemaining: Int = 0,
    val otpExpiryMinutesHint: Int = 10,
    val otpDeliveryState: OtpDeliveryState = OtpDeliveryState.Idle,

    val signOutLoading: Boolean = false,
    val networkNotice: String? = null,

    // Milestone 9: Account settings & email-change OTP state
    val accountRefreshing: Boolean = false,
    val accountBanner: IntegrationBanner? = null,
    val pendingEmailChange: String = "",
    val pendingEmailChangeMasked: String = "",
    val emailChangeError: String? = null,
    val emailChangeLoading: Boolean = false,
    val emailChangeBanner: IntegrationBanner? = null,
    val emailChangeOtpCode: String = "",
    val emailChangeOtpError: String? = null,
    val emailChangeOtpLoading: Boolean = false,
    val emailChangeOtpBanner: IntegrationBanner? = null,
    val emailChangeResendSeconds: Int = 0,
    val emailChangeDeliveryState: OtpDeliveryState = OtpDeliveryState.Idle
) {
    val authenticatedUser: AuthAccountUser?
        get() = (sessionState as? AccountSessionState.Authenticated)?.user

    val isAuthenticated: Boolean
        get() = sessionState is AccountSessionState.Authenticated

    val isSessionOffline: Boolean
        get() = (sessionState as? AccountSessionState.Authenticated)?.isOffline == true

    val isOtpDeliveryUncertain: Boolean
        get() = otpDeliveryState is OtpDeliveryState.DeliveryUncertain ||
            (otpDeliveryState as? OtpDeliveryState.VerificationFailed)?.wasDeliveryUncertain == true

    val isEmailChangeDeliveryUncertain: Boolean
        get() = emailChangeDeliveryState is OtpDeliveryState.DeliveryUncertain ||
            (emailChangeDeliveryState as? OtpDeliveryState.VerificationFailed)?.wasDeliveryUncertain == true
}

/**
 * Lifecycle-safe ViewModel managing Supabase Email OTP registration, login, verification,
 * resend cooldowns, session restoration, refresh recovery, and explicit sign-out.
 *
 * CRITICAL: Never unlocks local encrypted vaults and never derives or touches DEKs.
 */
class AuthViewModel(
    private val authRepository: AuthRepository,
    private val otpExpiryMinutesHint: Int = 10
) : ViewModel() {

    private val _uiState = MutableStateFlow(
        AuthUiState(
            isConfigured = authRepository.isConfigured,
            sessionState = authRepository.currentSessionState,
            otpExpiryMinutesHint = otpExpiryMinutesHint
        )
    )
    val uiState: StateFlow<AuthUiState> = _uiState.asStateFlow()

    private val _navEvents = Channel<AuthNavEvent>(Channel.BUFFERED)
    val navEvents: Flow<AuthNavEvent> = _navEvents.receiveAsFlow()

    private var countdownJob: Job? = null
    private var emailChangeCountdownJob: Job? = null
    private var otpRequestJob: Job? = null
    private var otpVerifyJob: Job? = null
    private var emailChangeRequestJob: Job? = null
    private var emailChangeVerifyJob: Job? = null

    private var otpFlowGeneration: Long = 0L
    private var emailChangeFlowGeneration: Long = 0L
    private var sessionRestoreGeneration: Long = 0L

    fun startFlow(mode: AuthOtpMode) {
        otpFlowGeneration++
        countdownJob?.cancel()
        otpRequestJob?.cancel()
        otpVerifyJob?.cancel()
        _uiState.update {
            it.copy(
                activeMode = mode,
                isConfigured = authRepository.isConfigured,
                emailError = null,
                termsError = null,
                emailLoading = false,
                emailBanner = null,
                otpCode = "",
                otpError = null,
                otpBanner = null,
                otpLoading = false,
                resendSecondsRemaining = 0,
                otpDeliveryState = OtpDeliveryState.Idle,
                termsAccepted = if (mode == AuthOtpMode.LOGIN) true else it.termsAccepted
            )
        }
    }

    fun onEmailChange(value: String) {
        _uiState.update {
            val emailChanged = !it.email.equals(value, ignoreCase = true)
            it.copy(
                email = value,
                maskedEmail = SupabaseAuthConfig.maskEmail(value),
                emailError = null,
                emailBanner = if (emailChanged) null else it.emailBanner,
                otpDeliveryState = if (emailChanged) OtpDeliveryState.Idle else it.otpDeliveryState
            )
        }
    }

    fun prepareManualOtpEntry() {
        _uiState.update {
            val uncertainBanner = if (it.isOtpDeliveryUncertain) {
                IntegrationBanner(
                    message = AuthMessages.DELIVERY_UNCERTAIN_OTP_HINT,
                    kind = IntegrationBannerKind.WARNING
                )
            } else {
                it.otpBanner
            }
            it.copy(
                otpError = null,
                otpBanner = uncertainBanner
            )
        }
    }

    fun onTermsAcceptedChange(accepted: Boolean) {
        _uiState.update { it.copy(termsAccepted = accepted, termsError = null, emailBanner = null) }
    }

    fun onOtpChange(raw: String) {
        val digits = raw.filter { it.isDigit() }.take(6)
        _uiState.update {
            it.copy(
                otpCode = digits,
                otpError = null,
                otpBanner = if (it.isOtpDeliveryUncertain) it.otpBanner else null
            )
        }
    }

    fun requestOtpCode(onDispatched: () -> Unit = {}) {
        val current = _uiState.value
        if (current.emailLoading || otpRequestJob?.isActive == true) return

        val trimmedEmail = current.email.trim()
        val emailErr = FormValidators.validateEmail(trimmedEmail)
        val termsErr = if (current.activeMode == AuthOtpMode.REGISTER && !current.termsAccepted) {
            "Accept the Terms of Service and Privacy Policy to continue."
        } else {
            null
        }
        if (emailErr != null || termsErr != null) {
            _uiState.update { it.copy(emailError = emailErr, termsError = termsErr, emailBanner = null) }
            return
        }

        val requestGen = ++otpFlowGeneration
        otpRequestJob = viewModelScope.launch {
            val masked = SupabaseAuthConfig.maskEmail(trimmedEmail)
            _uiState.update {
                it.copy(
                    emailLoading = true,
                    emailError = null,
                    termsError = null,
                    emailBanner = null,
                    maskedEmail = masked,
                    otpDeliveryState = OtpDeliveryState.RequestingOtp
                )
            }
            try {
                when (
                    val result = authRepository.requestOtp(
                        email = trimmedEmail,
                        mode = current.activeMode,
                        termsAccepted = current.termsAccepted
                    )
                ) {
                    is AuthResult.Success -> {
                        if (requestGen != otpFlowGeneration) return@launch
                        _uiState.update {
                            it.copy(
                                emailLoading = false,
                                maskedEmail = result.value.maskedEmail,
                                otpDeliveryState = OtpDeliveryState.OtpSent(
                                    maskedEmail = result.value.maskedEmail,
                                    cooldownSeconds = result.value.cooldownSeconds
                                ),
                                emailBanner = IntegrationBanner(
                                    message = "A 6-digit verification code was sent to ${result.value.maskedEmail}.",
                                    kind = IntegrationBannerKind.SUCCESS
                                ),
                                otpCode = "",
                                otpError = null,
                                otpBanner = null,
                                networkNotice = null
                            )
                        }
                        startResendCountdown(result.value.cooldownSeconds)
                        _navEvents.trySend(AuthNavEvent.NavigateToOtpVerification(requestGen))
                        onDispatched()
                    }
                    is AuthResult.Failure -> {
                        if (requestGen != otpFlowGeneration) return@launch
                        val kind = when (result.error.kind) {
                            AuthErrorKind.NOT_CONFIGURED -> IntegrationBannerKind.INFO
                            AuthErrorKind.DELIVERY_UNCERTAIN -> IntegrationBannerKind.WARNING
                            else -> IntegrationBannerKind.ERROR
                        }
                        val deliveryState = when (result.error.kind) {
                            AuthErrorKind.DELIVERY_UNCERTAIN -> OtpDeliveryState.DeliveryUncertain(
                                maskedEmail = masked,
                                message = result.error.message
                            )
                            AuthErrorKind.RATE_LIMITED -> OtpDeliveryState.RateLimited(
                                message = result.error.message,
                                retryAfterSeconds = result.error.retryAfterSeconds
                            )
                            else -> OtpDeliveryState.RequestFailed(
                                message = result.error.message,
                                kind = result.error.kind
                            )
                        }
                        result.error.retryAfterSeconds?.let { wait ->
                            if (wait > 0) startResendCountdown(wait)
                        }
                        val isUncertain = result.error.kind == AuthErrorKind.DELIVERY_UNCERTAIN
                        _uiState.update {
                            it.copy(
                                emailLoading = false,
                                otpDeliveryState = deliveryState,
                                emailBanner = IntegrationBanner(result.error.message, kind),
                                otpCode = if (isUncertain) "" else it.otpCode,
                                otpError = if (isUncertain) null else it.otpError,
                                otpLoading = if (isUncertain) false else it.otpLoading,
                                otpBanner = if (isUncertain) {
                                    IntegrationBanner(result.error.message, IntegrationBannerKind.WARNING)
                                } else {
                                    it.otpBanner
                                },
                                networkNotice = if (result.error.kind == AuthErrorKind.NETWORK_UNAVAILABLE) {
                                    result.error.message
                                } else {
                                    it.networkNotice
                                }
                            )
                        }
                        if (isUncertain) {
                            // Never auto-retry; move straight to OTP entry so any delivered code can be verified.
                            _navEvents.trySend(AuthNavEvent.NavigateToOtpVerification(requestGen))
                            onDispatched()
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            }
        }
    }

    fun verifyOtpCode(onVerified: (AuthAccountUser, AuthOtpMode) -> Unit = { _, _ -> }) {
        val current = _uiState.value
        if (current.otpLoading || otpVerifyJob?.isActive == true) return

        val otpErr = FormValidators.validateOtp(current.otpCode)
        if (otpErr != null) {
            _uiState.update {
                it.copy(
                    otpError = otpErr,
                    otpBanner = if (it.isOtpDeliveryUncertain) it.otpBanner else null
                )
            }
            return
        }

        val email = current.email.trim()
        val code = current.otpCode
        val mode = current.activeMode
        val verifyGen = otpFlowGeneration

        otpVerifyJob = viewModelScope.launch {
            val wasDeliveryUncertain = current.isOtpDeliveryUncertain
            val preservedUncertaintyBanner = if (wasDeliveryUncertain) {
                current.otpBanner?.takeIf { it.kind == IntegrationBannerKind.WARNING }
                    ?: IntegrationBanner(AuthMessages.DELIVERY_UNCERTAIN, IntegrationBannerKind.WARNING)
            } else {
                null
            }
            _uiState.update {
                it.copy(
                    otpLoading = true,
                    otpError = null,
                    otpBanner = preservedUncertaintyBanner,
                    otpDeliveryState = OtpDeliveryState.VerifyingOtp
                )
            }
            try {
                when (val result = authRepository.verifyOtp(email = email, code = code, mode = mode)) {
                    is AuthResult.Success -> {
                        if (verifyGen != otpFlowGeneration) return@launch
                        countdownJob?.cancel()
                        // Invalidate any in-flight restoreSession() so it cannot overwrite the fresh session.
                        sessionRestoreGeneration++
                        // Clear raw OTP from memory immediately after verification completes.
                        _uiState.update {
                            it.copy(
                                otpLoading = false,
                                otpCode = "",
                                otpError = null,
                                resendSecondsRemaining = 0,
                                otpDeliveryState = OtpDeliveryState.Authenticated(result.value),
                                otpBanner = IntegrationBanner("Email verified.", IntegrationBannerKind.SUCCESS),
                                sessionState = AccountSessionState.Authenticated(
                                    user = result.value,
                                    isOffline = false
                                ),
                                networkNotice = null
                            )
                        }
                        _navEvents.trySend(AuthNavEvent.OtpVerified(result.value, mode, verifyGen))
                        onVerified(result.value, mode)
                    }
                    is AuthResult.Failure -> {
                        if (verifyGen != otpFlowGeneration) return@launch
                        val isExpired = result.error.kind == AuthErrorKind.EXPIRED_OTP
                        _uiState.update {
                            it.copy(
                                otpLoading = false,
                                otpCode = if (isExpired) "" else it.otpCode,
                                otpDeliveryState = OtpDeliveryState.VerificationFailed(
                                    message = result.error.message,
                                    kind = result.error.kind,
                                    wasDeliveryUncertain = wasDeliveryUncertain
                                ),
                                otpError = if (result.error.kind == AuthErrorKind.NOT_CONFIGURED) null else result.error.message,
                                otpBanner = when (result.error.kind) {
                                    AuthErrorKind.NOT_CONFIGURED ->
                                        IntegrationBanner(result.error.message, IntegrationBannerKind.INFO)
                                    AuthErrorKind.NETWORK_UNAVAILABLE, AuthErrorKind.SERVICE_UNAVAILABLE ->
                                        IntegrationBanner(result.error.message, IntegrationBannerKind.ERROR)
                                    else -> preservedUncertaintyBanner
                                }
                            )
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            }
        }
    }

    fun resendOtpCode() {
        val current = _uiState.value
        if (current.resendSecondsRemaining > 0 || current.otpLoading || otpRequestJob?.isActive == true) return

        val email = current.email.trim()
        val emailErr = FormValidators.validateEmail(email)
        if (emailErr != null) {
            _uiState.update { it.copy(otpError = emailErr, otpBanner = null) }
            return
        }
        val mode = current.activeMode
        val masked = SupabaseAuthConfig.maskEmail(email)
        val resendGen = otpFlowGeneration
        otpRequestJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    otpLoading = true,
                    otpError = null,
                    otpBanner = null,
                    otpDeliveryState = OtpDeliveryState.RequestingOtp
                )
            }
            try {
                when (
                    val result = authRepository.requestOtp(
                        email = email,
                        mode = mode,
                        termsAccepted = true
                    )
                ) {
                    is AuthResult.Success -> {
                        if (resendGen != otpFlowGeneration) return@launch
                        _uiState.update {
                            it.copy(
                                otpLoading = false,
                                otpCode = "",
                                maskedEmail = result.value.maskedEmail,
                                otpDeliveryState = OtpDeliveryState.OtpSent(
                                    maskedEmail = result.value.maskedEmail,
                                    cooldownSeconds = result.value.cooldownSeconds
                                ),
                                otpBanner = IntegrationBanner(
                                    message = "A new 6-digit code was sent to ${result.value.maskedEmail}.",
                                    kind = IntegrationBannerKind.SUCCESS
                                )
                            )
                        }
                        startResendCountdown(result.value.cooldownSeconds)
                    }
                    is AuthResult.Failure -> {
                        if (resendGen != otpFlowGeneration) return@launch
                        val kind = when (result.error.kind) {
                            AuthErrorKind.NOT_CONFIGURED -> IntegrationBannerKind.INFO
                            AuthErrorKind.DELIVERY_UNCERTAIN -> IntegrationBannerKind.WARNING
                            else -> IntegrationBannerKind.ERROR
                        }
                        val deliveryState = when (result.error.kind) {
                            AuthErrorKind.DELIVERY_UNCERTAIN -> OtpDeliveryState.DeliveryUncertain(
                                maskedEmail = masked,
                                message = result.error.message
                            )
                            AuthErrorKind.RATE_LIMITED -> OtpDeliveryState.RateLimited(
                                message = result.error.message,
                                retryAfterSeconds = result.error.retryAfterSeconds
                            )
                            else -> OtpDeliveryState.RequestFailed(
                                message = result.error.message,
                                kind = result.error.kind
                            )
                        }
                        result.error.retryAfterSeconds?.let { wait ->
                            if (wait > 0) startResendCountdown(wait)
                        }
                        _uiState.update {
                            it.copy(
                                otpLoading = false,
                                otpDeliveryState = deliveryState,
                                otpBanner = IntegrationBanner(
                                    message = result.error.message,
                                    kind = kind
                                )
                            )
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            }
        }
    }

    fun restoreSession() {
        val currentSession = _uiState.value.sessionState
        // Avoid clobbering an already-authenticated session established during this VM lifetime.
        if (currentSession is AccountSessionState.Authenticated && !currentSession.isOffline) return
        val restoreGen = ++sessionRestoreGeneration
        viewModelScope.launch {
            _uiState.update {
                if (it.sessionState is AccountSessionState.Authenticated) it
                else it.copy(sessionState = AccountSessionState.Restoring)
            }
            try {
                when (val result = authRepository.restoreSession()) {
                    is SessionRestoreResult.Restored -> {
                        if (restoreGen != sessionRestoreGeneration) return@launch
                        _uiState.update {
                            it.copy(
                                sessionState = AccountSessionState.Authenticated(
                                    user = result.user,
                                    isOffline = result.isOfflineFallback
                                ),
                                networkNotice = null
                            )
                        }
                    }
                    is SessionRestoreResult.UnavailableOffline -> {
                        if (restoreGen != sessionRestoreGeneration) return@launch
                        _uiState.update {
                            it.copy(
                                sessionState = AccountSessionState.Authenticated(
                                    user = result.cachedUser,
                                    isOffline = true,
                                    statusNotice = "Offline — local vault remains available."
                                ),
                                networkNotice = result.message
                            )
                        }
                    }
                    is SessionRestoreResult.Expired -> {
                        if (restoreGen != sessionRestoreGeneration) return@launch
                        _uiState.update {
                            it.copy(
                                sessionState = AccountSessionState.SessionExpired(result.error.message),
                                networkNotice = null
                            )
                        }
                    }
                    SessionRestoreResult.NoSession -> {
                        if (restoreGen != sessionRestoreGeneration) return@launch
                        _uiState.update {
                            it.copy(
                                sessionState = AccountSessionState.SignedOut,
                                networkNotice = null
                            )
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            }
        }
    }

    fun refreshSessionIfNeeded() {
        val refreshGen = ++sessionRestoreGeneration
        viewModelScope.launch {
            when (val result = authRepository.refreshSession()) {
                is AuthResult.Success -> {
                    if (refreshGen != sessionRestoreGeneration) return@launch
                    _uiState.update {
                        it.copy(
                            sessionState = AccountSessionState.Authenticated(
                                user = result.value,
                                isOffline = false
                            ),
                            networkNotice = null
                        )
                    }
                }
                is AuthResult.Failure -> {
                    if (refreshGen != sessionRestoreGeneration) return@launch
                    if (result.error.kind == AuthErrorKind.NETWORK_UNAVAILABLE ||
                        result.error.kind == AuthErrorKind.SERVICE_UNAVAILABLE
                    ) {
                        _uiState.update { it.copy(networkNotice = result.error.message) }
                    } else {
                        _uiState.update {
                            it.copy(
                                sessionState = AccountSessionState.SessionExpired(result.error.message),
                                networkNotice = null
                            )
                        }
                    }
                }
            }
        }
    }

    fun signOut(onSignedOut: () -> Unit = {}) {
        if (_uiState.value.signOutLoading) return
        otpFlowGeneration++
        emailChangeFlowGeneration++
        sessionRestoreGeneration++
        viewModelScope.launch {
            _uiState.update { it.copy(signOutLoading = true) }
            countdownJob?.cancel()
            emailChangeCountdownJob?.cancel()
            otpRequestJob?.cancel()
            otpVerifyJob?.cancel()
            emailChangeRequestJob?.cancel()
            emailChangeVerifyJob?.cancel()
            try {
                when (val result = authRepository.signOut()) {
                    is AuthResult.Success -> {
                        _uiState.update {
                            AuthUiState(
                                isConfigured = authRepository.isConfigured,
                                sessionState = AccountSessionState.SignedOut,
                                otpExpiryMinutesHint = otpExpiryMinutesHint
                            )
                        }
                        onSignedOut()
                    }
                    is AuthResult.Failure -> {
                        _uiState.update {
                            it.copy(
                                signOutLoading = false,
                                otpCode = "",
                                sessionState = AccountSessionState.SignOutFailed(result.error.message),
                                networkNotice = result.error.message
                            )
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            }
        }
    }

    fun changeEmail() {
        otpFlowGeneration++
        otpRequestJob?.cancel()
        otpVerifyJob?.cancel()
        _uiState.update {
            it.copy(
                emailLoading = false,
                otpCode = "",
                otpError = null,
                otpBanner = null,
                otpLoading = false,
                emailBanner = null
            )
        }
    }

    fun clearOtp() {
        otpFlowGeneration++
        countdownJob?.cancel()
        otpRequestJob?.cancel()
        otpVerifyJob?.cancel()
        _uiState.update {
            it.copy(
                emailLoading = false,
                otpCode = "",
                otpError = null,
                otpBanner = null,
                otpLoading = false,
                resendSecondsRemaining = 0,
                otpDeliveryState = OtpDeliveryState.Idle
            )
        }
    }

    fun startResendCountdown(seconds: Int) {
        countdownJob?.cancel()
        if (seconds <= 0) {
            _uiState.update { it.copy(resendSecondsRemaining = 0) }
            return
        }
        countdownJob = viewModelScope.launch {
            for (remaining in seconds downTo 0) {
                _uiState.update { it.copy(resendSecondsRemaining = remaining) }
                if (remaining > 0) delay(1_000L)
            }
        }
    }

    // ---- Milestone 9: Account Refresh & Email Change OTP ----

    fun clearAccountBanner() {
        _uiState.update { it.copy(accountBanner = null) }
    }

    fun refreshAccountInfo() {
        if (_uiState.value.accountRefreshing) return
        viewModelScope.launch {
            _uiState.update { it.copy(accountRefreshing = true, accountBanner = null) }
            try {
                when (val result = authRepository.refreshAccountInfo()) {
                    is AuthResult.Success -> {
                        _uiState.update {
                            it.copy(
                                accountRefreshing = false,
                                sessionState = AccountSessionState.Authenticated(
                                    user = result.value,
                                    isOffline = false
                                ),
                                networkNotice = null,
                                accountBanner = IntegrationBanner(
                                    message = "Account details refreshed.",
                                    kind = IntegrationBannerKind.SUCCESS
                                )
                            )
                        }
                    }
                    is AuthResult.Failure -> {
                        val isOffline = result.error.kind == AuthErrorKind.NETWORK_UNAVAILABLE ||
                            result.error.kind == AuthErrorKind.SERVICE_UNAVAILABLE
                        _uiState.update {
                            val existingUser = it.authenticatedUser
                            it.copy(
                                accountRefreshing = false,
                                sessionState = if (isOffline && existingUser != null) {
                                    AccountSessionState.Authenticated(
                                        user = existingUser,
                                        isOffline = true,
                                        statusNotice = "Offline — local encrypted vault remains available."
                                    )
                                } else {
                                    authRepository.currentSessionState
                                },
                                networkNotice = if (isOffline) result.error.message else it.networkNotice,
                                accountBanner = IntegrationBanner(
                                    message = result.error.message,
                                    kind = if (result.error.kind == AuthErrorKind.NOT_CONFIGURED) {
                                        IntegrationBannerKind.INFO
                                    } else {
                                        IntegrationBannerKind.ERROR
                                    }
                                )
                            )
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            }
        }
    }

    fun onPendingEmailChangeInput(value: String) {
        _uiState.update {
            val changed = !it.pendingEmailChange.equals(value, ignoreCase = true)
            it.copy(
                pendingEmailChange = value,
                pendingEmailChangeMasked = SupabaseAuthConfig.maskEmail(value),
                emailChangeError = null,
                emailChangeBanner = if (changed) null else it.emailChangeBanner,
                emailChangeDeliveryState = if (changed) OtpDeliveryState.Idle else it.emailChangeDeliveryState
            )
        }
    }

    fun prepareManualEmailChangeOtpEntry() {
        _uiState.update {
            val banner = if (it.isEmailChangeDeliveryUncertain) {
                IntegrationBanner(
                    message = AuthMessages.DELIVERY_UNCERTAIN_OTP_HINT,
                    kind = IntegrationBannerKind.WARNING
                )
            } else {
                it.emailChangeOtpBanner
            }
            it.copy(
                emailChangeOtpError = null,
                emailChangeOtpBanner = banner
            )
        }
    }

    fun onEmailChangeOtpChange(raw: String) {
        val digits = raw.filter { it.isDigit() }.take(6)
        _uiState.update {
            it.copy(
                emailChangeOtpCode = digits,
                emailChangeOtpError = null,
                emailChangeOtpBanner = if (it.isEmailChangeDeliveryUncertain) it.emailChangeOtpBanner else null
            )
        }
    }

    fun requestEmailChange(onDispatched: () -> Unit = {}) {
        val current = _uiState.value
        if (current.emailChangeLoading || emailChangeRequestJob?.isActive == true) return
        val trimmed = current.pendingEmailChange.trim()
        val emailErr = FormValidators.validateEmail(trimmed)
        if (emailErr != null) {
            _uiState.update { it.copy(emailChangeError = emailErr, emailChangeBanner = null) }
            return
        }

        val changeGen = ++emailChangeFlowGeneration
        emailChangeRequestJob = viewModelScope.launch {
            val masked = SupabaseAuthConfig.maskEmail(trimmed)
            _uiState.update {
                it.copy(
                    emailChangeLoading = true,
                    emailChangeError = null,
                    emailChangeBanner = null,
                    pendingEmailChangeMasked = masked,
                    emailChangeDeliveryState = OtpDeliveryState.RequestingOtp
                )
            }
            try {
                when (val result = authRepository.requestEmailChange(trimmed)) {
                    is AuthResult.Success -> {
                        if (changeGen != emailChangeFlowGeneration) return@launch
                        _uiState.update {
                            it.copy(
                                emailChangeLoading = false,
                                pendingEmailChangeMasked = result.value.maskedPendingEmail,
                                emailChangeOtpCode = "",
                                emailChangeOtpError = null,
                                emailChangeOtpBanner = null,
                                emailChangeDeliveryState = OtpDeliveryState.OtpSent(
                                    maskedEmail = result.value.maskedPendingEmail,
                                    cooldownSeconds = result.value.cooldownSeconds
                                ),
                                emailChangeBanner = IntegrationBanner(
                                    message = "Verification code sent to ${result.value.maskedPendingEmail}. Your current email stays active until verified.",
                                    kind = IntegrationBannerKind.SUCCESS
                                )
                            )
                        }
                        startEmailChangeCountdown(result.value.cooldownSeconds)
                        _navEvents.trySend(AuthNavEvent.NavigateToEmailChangeOtp(changeGen))
                        onDispatched()
                    }
                    is AuthResult.Failure -> {
                        if (changeGen != emailChangeFlowGeneration) return@launch
                        val kind = when (result.error.kind) {
                            AuthErrorKind.NOT_CONFIGURED -> IntegrationBannerKind.INFO
                            AuthErrorKind.DELIVERY_UNCERTAIN -> IntegrationBannerKind.WARNING
                            else -> IntegrationBannerKind.ERROR
                        }
                        val deliveryState = when (result.error.kind) {
                            AuthErrorKind.DELIVERY_UNCERTAIN -> OtpDeliveryState.DeliveryUncertain(
                                maskedEmail = masked,
                                message = result.error.message
                            )
                            AuthErrorKind.RATE_LIMITED -> OtpDeliveryState.RateLimited(
                                message = result.error.message,
                                retryAfterSeconds = result.error.retryAfterSeconds
                            )
                            else -> OtpDeliveryState.RequestFailed(
                                message = result.error.message,
                                kind = result.error.kind
                            )
                        }
                        result.error.retryAfterSeconds?.let { wait ->
                            if (wait > 0) startEmailChangeCountdown(wait)
                        }
                        val isUncertain = result.error.kind == AuthErrorKind.DELIVERY_UNCERTAIN
                        _uiState.update {
                            it.copy(
                                emailChangeLoading = false,
                                emailChangeDeliveryState = deliveryState,
                                emailChangeOtpCode = if (isUncertain) "" else it.emailChangeOtpCode,
                                emailChangeOtpError = if (isUncertain) null else it.emailChangeOtpError,
                                emailChangeOtpLoading = if (isUncertain) false else it.emailChangeOtpLoading,
                                emailChangeOtpBanner = if (isUncertain) {
                                    IntegrationBanner(result.error.message, IntegrationBannerKind.WARNING)
                                } else {
                                    it.emailChangeOtpBanner
                                },
                                emailChangeBanner = IntegrationBanner(
                                    message = result.error.message,
                                    kind = kind
                                )
                            )
                        }
                        if (isUncertain) {
                            _navEvents.trySend(AuthNavEvent.NavigateToEmailChangeOtp(changeGen))
                            onDispatched()
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            }
        }
    }

    fun resendEmailChangeOtp() {
        val current = _uiState.value
        if (current.emailChangeResendSeconds > 0 || current.emailChangeOtpLoading || emailChangeRequestJob?.isActive == true) {
            return
        }
        val trimmed = current.pendingEmailChange.trim()
        val emailErr = FormValidators.validateEmail(trimmed)
        if (emailErr != null) {
            _uiState.update { it.copy(emailChangeOtpError = emailErr, emailChangeOtpBanner = null) }
            return
        }
        val masked = SupabaseAuthConfig.maskEmail(trimmed)
        val resendGen = emailChangeFlowGeneration
        emailChangeRequestJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    emailChangeOtpLoading = true,
                    emailChangeOtpError = null,
                    emailChangeOtpBanner = null,
                    emailChangeDeliveryState = OtpDeliveryState.RequestingOtp
                )
            }
            try {
                when (val result = authRepository.requestEmailChange(trimmed)) {
                    is AuthResult.Success -> {
                        if (resendGen != emailChangeFlowGeneration) return@launch
                        _uiState.update {
                            it.copy(
                                emailChangeOtpLoading = false,
                                emailChangeOtpCode = "",
                                pendingEmailChangeMasked = result.value.maskedPendingEmail,
                                emailChangeDeliveryState = OtpDeliveryState.OtpSent(
                                    maskedEmail = result.value.maskedPendingEmail,
                                    cooldownSeconds = result.value.cooldownSeconds
                                ),
                                emailChangeOtpBanner = IntegrationBanner(
                                    message = "A new 6-digit code was sent to ${result.value.maskedPendingEmail}.",
                                    kind = IntegrationBannerKind.SUCCESS
                                )
                            )
                        }
                        startEmailChangeCountdown(result.value.cooldownSeconds)
                    }
                    is AuthResult.Failure -> {
                        if (resendGen != emailChangeFlowGeneration) return@launch
                        val kind = when (result.error.kind) {
                            AuthErrorKind.NOT_CONFIGURED -> IntegrationBannerKind.INFO
                            AuthErrorKind.DELIVERY_UNCERTAIN -> IntegrationBannerKind.WARNING
                            else -> IntegrationBannerKind.ERROR
                        }
                        val deliveryState = when (result.error.kind) {
                            AuthErrorKind.DELIVERY_UNCERTAIN -> OtpDeliveryState.DeliveryUncertain(
                                maskedEmail = masked,
                                message = result.error.message
                            )
                            AuthErrorKind.RATE_LIMITED -> OtpDeliveryState.RateLimited(
                                message = result.error.message,
                                retryAfterSeconds = result.error.retryAfterSeconds
                            )
                            else -> OtpDeliveryState.RequestFailed(
                                message = result.error.message,
                                kind = result.error.kind
                            )
                        }
                        result.error.retryAfterSeconds?.let { wait ->
                            if (wait > 0) startEmailChangeCountdown(wait)
                        }
                        _uiState.update {
                            it.copy(
                                emailChangeOtpLoading = false,
                                emailChangeDeliveryState = deliveryState,
                                emailChangeOtpBanner = IntegrationBanner(
                                    message = result.error.message,
                                    kind = kind
                                )
                            )
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            }
        }
    }

    fun verifyEmailChangeOtp(onVerified: (AuthAccountUser) -> Unit = {}) {
        val current = _uiState.value
        if (current.emailChangeOtpLoading || emailChangeVerifyJob?.isActive == true) return
        val otpErr = FormValidators.validateOtp(current.emailChangeOtpCode)
        if (otpErr != null) {
            _uiState.update {
                it.copy(
                    emailChangeOtpError = otpErr,
                    emailChangeOtpBanner = if (it.isEmailChangeDeliveryUncertain) it.emailChangeOtpBanner else null
                )
            }
            return
        }

        val pendingEmail = current.pendingEmailChange.trim()
        val code = current.emailChangeOtpCode
        val verifyGen = emailChangeFlowGeneration
        emailChangeVerifyJob = viewModelScope.launch {
            val wasDeliveryUncertain = current.isEmailChangeDeliveryUncertain
            val preservedUncertaintyBanner = if (wasDeliveryUncertain) {
                current.emailChangeOtpBanner?.takeIf { it.kind == IntegrationBannerKind.WARNING }
                    ?: IntegrationBanner(AuthMessages.DELIVERY_UNCERTAIN, IntegrationBannerKind.WARNING)
            } else {
                null
            }
            _uiState.update {
                it.copy(
                    emailChangeOtpLoading = true,
                    emailChangeOtpError = null,
                    emailChangeOtpBanner = preservedUncertaintyBanner
                )
            }
            try {
                when (val result = authRepository.verifyEmailChangeOtp(pendingEmail, code)) {
                    is AuthResult.Success -> {
                        if (verifyGen != emailChangeFlowGeneration) return@launch
                        emailChangeCountdownJob?.cancel()
                        sessionRestoreGeneration++
                        _uiState.update {
                            it.copy(
                                sessionState = AccountSessionState.Authenticated(
                                    user = result.value,
                                    isOffline = false
                                ),
                                accountBanner = IntegrationBanner(
                                    message = "Account email updated and verified.",
                                    kind = IntegrationBannerKind.SUCCESS
                                ),
                                pendingEmailChange = "",
                                pendingEmailChangeMasked = "",
                                emailChangeError = null,
                                emailChangeLoading = false,
                                emailChangeBanner = null,
                                emailChangeOtpCode = "",
                                emailChangeOtpError = null,
                                emailChangeOtpLoading = false,
                                emailChangeOtpBanner = null,
                                emailChangeResendSeconds = 0,
                                emailChangeDeliveryState = OtpDeliveryState.Authenticated(result.value)
                            )
                        }
                        _navEvents.trySend(AuthNavEvent.EmailChangeVerified(result.value, verifyGen))
                        onVerified(result.value)
                    }
                    is AuthResult.Failure -> {
                        if (verifyGen != emailChangeFlowGeneration) return@launch
                        val isExpired = result.error.kind == AuthErrorKind.EXPIRED_OTP
                        _uiState.update {
                            it.copy(
                                emailChangeOtpLoading = false,
                                emailChangeOtpCode = if (isExpired) "" else it.emailChangeOtpCode,
                                emailChangeOtpError = result.error.message,
                                emailChangeOtpBanner = preservedUncertaintyBanner,
                                emailChangeDeliveryState = OtpDeliveryState.VerificationFailed(
                                    message = result.error.message,
                                    kind = result.error.kind,
                                    wasDeliveryUncertain = wasDeliveryUncertain
                                )
                            )
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            }
        }
    }

    fun clearEmailChangeState() {
        emailChangeFlowGeneration++
        emailChangeCountdownJob?.cancel()
        emailChangeRequestJob?.cancel()
        emailChangeVerifyJob?.cancel()
        _uiState.update {
            it.copy(
                pendingEmailChange = "",
                pendingEmailChangeMasked = "",
                emailChangeError = null,
                emailChangeLoading = false,
                emailChangeBanner = null,
                emailChangeOtpCode = "",
                emailChangeOtpError = null,
                emailChangeOtpLoading = false,
                emailChangeOtpBanner = null,
                emailChangeResendSeconds = 0,
                emailChangeDeliveryState = OtpDeliveryState.Idle
            )
        }
    }

    private fun startEmailChangeCountdown(seconds: Int) {
        emailChangeCountdownJob?.cancel()
        if (seconds <= 0) {
            _uiState.update { it.copy(emailChangeResendSeconds = 0) }
            return
        }
        emailChangeCountdownJob = viewModelScope.launch {
            for (remaining in seconds downTo 0) {
                _uiState.update { it.copy(emailChangeResendSeconds = remaining) }
                if (remaining > 0) delay(1_000L)
            }
        }
    }

    override fun onCleared() {
        countdownJob?.cancel()
        emailChangeCountdownJob?.cancel()
        otpRequestJob?.cancel()
        otpVerifyJob?.cancel()
        emailChangeRequestJob?.cancel()
        emailChangeVerifyJob?.cancel()
        _uiState.update { it.copy(otpCode = "", emailChangeOtpCode = "") }
        super.onCleared()
    }

    companion object {
        fun factory(appContext: Context): ViewModelProvider.Factory =
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    val container = AppAuthContainer.get(appContext)
                    return AuthViewModel(
                        authRepository = container.authRepository,
                        otpExpiryMinutesHint = container.config.otpExpiryMinutesHint
                    ) as T
                }
            }
    }
}
