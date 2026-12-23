package com.example.auth

import android.content.Context
import com.example.domain.auth.AuthBackendContract
import com.example.domain.auth.OtpDispatchResult
import com.example.domain.auth.OtpVerifyResult
import com.example.domain.validation.FormValidators
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex

/**
 * Production implementation of [AuthRepository] and [AuthBackendContract] backed by Supabase Auth.
 *
 * SECURITY GUARANTEES:
 * - Account authentication is strictly separate from local vault encryption (DEKs are NEVER derived
 *   from email, OTP, or Supabase tokens, and are NEVER uploaded or unlocked here).
 * - Prevents duplicate concurrent OTP dispatch and verification requests.
 * - Persists sessions strictly via Keystore-backed [SessionStore].
 * - Clears in-memory and persisted sessions cleanly on explicit sign-out without deleting local vaults.
 * - Never logs raw OTP values, access tokens, or refresh tokens.
 */
class SupabaseAuthRepository(
    private val config: SupabaseAuthConfig,
    private val apiClient: SupabaseAuthApiClient,
    private val sessionStore: SessionStore,
    private val nowEpochSeconds: () -> Long = { System.currentTimeMillis() / 1000L },
    private val logger: AuthSafeLogger = NoOpAuthSafeLogger
) : AuthRepository, AuthBackendContract {

    private val requestOtpMutex = Mutex()
    private val verifyOtpMutex = Mutex()
    private val sessionMutex = Mutex()

    @Volatile
    private var inMemorySession: AuthSession? = null

    @Volatile
    private var sessionState: AccountSessionState = AccountSessionState.SignedOut

    @Volatile
    private var cooldownUntilEpochSeconds: Long = 0L

    override val isConfigured: Boolean
        get() = config.isConfigured

    override val currentUser: AuthAccountUser?
        get() = inMemorySession?.user

    override val currentSessionState: AccountSessionState
        get() = sessionState

    override suspend fun requestOtp(
        email: String,
        mode: AuthOtpMode,
        termsAccepted: Boolean
    ): AuthResult<OtpRequestOutcome> {
        val normalizedEmail = email.trim().lowercase()
        val emailError = FormValidators.validateEmail(normalizedEmail)
        if (emailError != null) {
            return AuthResult.Failure(AuthError(AuthErrorKind.INVALID_EMAIL, emailError))
        }
        if (mode == AuthOtpMode.REGISTER && !termsAccepted) {
            return AuthResult.Failure(
                AuthError(
                    AuthErrorKind.TERMS_REQUIRED,
                    "Please accept the Terms of Service and Privacy Policy to continue."
                )
            )
        }
        if (!config.isConfigured) {
            return AuthResult.Failure(
                AuthError(
                    AuthErrorKind.NOT_CONFIGURED,
                    "Account sign-in is not configured in this app build. Your local encrypted vault remains fully available."
                )
            )
        }

        val now = nowEpochSeconds()
        if (cooldownUntilEpochSeconds > now) {
            val remaining = (cooldownUntilEpochSeconds - now).toInt().coerceAtLeast(1)
            return AuthResult.Failure(
                AuthError(
                    kind = AuthErrorKind.RATE_LIMITED,
                    message = "Please wait ${remaining}s before requesting another verification code.",
                    retryAfterSeconds = remaining
                )
            )
        }

        if (!requestOtpMutex.tryLock()) {
            return AuthResult.Failure(
                AuthError(
                    kind = AuthErrorKind.DUPLICATE_REQUEST,
                    message = "A verification code request is already in progress."
                )
            )
        }

        return try {
            logger.logEvent(
                "otp_request_start",
                RedactingAuthLogFilter.redact("mode=${mode.name}, email=${SupabaseAuthConfig.maskEmail(normalizedEmail)}")
            )
            when (val response = apiClient.requestEmailOtp(normalizedEmail, createUser = mode.shouldCreateUser)) {
                is AuthResult.Success -> {
                    val cooldown = (response.value ?: config.defaultResendCooldownSeconds).coerceAtLeast(1)
                    cooldownUntilEpochSeconds = nowEpochSeconds() + cooldown
                    logger.logEvent("otp_request_success", "mode=${mode.name}")
                    AuthResult.Success(
                        OtpRequestOutcome(
                            maskedEmail = SupabaseAuthConfig.maskEmail(normalizedEmail),
                            cooldownSeconds = cooldown,
                            mode = mode
                        )
                    )
                }
                is AuthResult.Failure -> {
                    when (response.error.kind) {
                        AuthErrorKind.RATE_LIMITED -> {
                            response.error.retryAfterSeconds?.takeIf { it > 0 }?.let { wait ->
                                cooldownUntilEpochSeconds = nowEpochSeconds() + wait
                            }
                        }
                        AuthErrorKind.DELIVERY_UNCERTAIN -> {
                            logger.logEvent(
                                "otp_request_uncertain",
                                RedactingAuthLogFilter.redact("mode=${mode.name}, uncertain=true")
                            )
                        }
                        else -> Unit
                    }
                    logger.logEvent(
                        "otp_request_failure",
                        RedactingAuthLogFilter.redact("mode=${mode.name}, kind=${response.error.kind.name}")
                    )
                    response
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } finally {
            requestOtpMutex.unlock()
        }
    }

    override suspend fun verifyOtp(
        email: String,
        code: String,
        mode: AuthOtpMode
    ): AuthResult<AuthAccountUser> {
        val normalizedEmail = email.trim().lowercase()
        val emailError = FormValidators.validateEmail(normalizedEmail)
        if (emailError != null) {
            return AuthResult.Failure(AuthError(AuthErrorKind.INVALID_EMAIL, emailError))
        }
        val cleanCode = code.trim()
        val otpError = FormValidators.validateOtp(cleanCode)
        if (otpError != null) {
            return AuthResult.Failure(AuthError(AuthErrorKind.INVALID_OTP, otpError))
        }
        if (!config.isConfigured) {
            return AuthResult.Failure(
                AuthError(
                    AuthErrorKind.NOT_CONFIGURED,
                    "Account sign-in is not configured in this app build. Your local encrypted vault remains fully available."
                )
            )
        }
        if (!verifyOtpMutex.tryLock()) {
            return AuthResult.Failure(
                AuthError(
                    AuthErrorKind.DUPLICATE_REQUEST,
                    "Verification is already in progress."
                )
            )
        }

        return try {
            logger.logEvent("otp_verify_start", "mode=${mode.name}")
            when (val response = apiClient.verifyEmailOtp(normalizedEmail, cleanCode)) {
                is AuthResult.Success -> {
                    val session = response.value
                    try {
                        saveSessionLocked(session)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Exception) {
                        logger.logEvent("otp_verify_storage_failure", "mode=${mode.name}")
                        return AuthResult.Failure(
                            AuthError(
                                kind = AuthErrorKind.STORAGE_ERROR,
                                message = "Unable to securely save your session on this device. Please try again."
                            )
                        )
                    }
                    cooldownUntilEpochSeconds = 0L
                    logger.logEvent(
                        "otp_verify_success",
                        RedactingAuthLogFilter.redact(
                            "mode=${mode.name}, verified=${session.user.emailVerified}",
                            knownSecrets = listOf(cleanCode, session.accessToken, session.refreshToken)
                        )
                    )
                    AuthResult.Success(session.user)
                }
                is AuthResult.Failure -> {
                    logger.logEvent(
                        "otp_verify_failure",
                        RedactingAuthLogFilter.redact(
                            "mode=${mode.name}, kind=${response.error.kind.name}",
                            knownSecrets = listOf(cleanCode)
                        )
                    )
                    response
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } finally {
            verifyOtpMutex.unlock()
        }
    }

    override suspend fun restoreSession(): SessionRestoreResult {
        sessionMutex.lock()
        return try {
            val stored = inMemorySession ?: sessionStore.load()
            if (stored == null) {
                sessionState = AccountSessionState.SignedOut
                return SessionRestoreResult.NoSession
            }
            inMemorySession = stored

            if (!config.isConfigured) {
                // Offline / unconfigured local preview: keep cached identity display without crashing
                sessionState = AccountSessionState.Authenticated(
                    user = stored.user,
                    isOffline = true,
                    statusNotice = "Account service is not configured. Local vault remains usable."
                )
                return SessionRestoreResult.UnavailableOffline(
                    cachedUser = stored.user,
                    message = "Account service is not configured."
                )
            }

            if (stored.isExpired(nowEpochSeconds())) {
                return when (val refreshed = refreshInternal(stored.refreshToken)) {
                    is AuthResult.Success -> {
                        val updated = refreshed.value
                        SessionRestoreResult.Restored(updated.user)
                    }
                    is AuthResult.Failure -> {
                        if (refreshed.error.kind == AuthErrorKind.NETWORK_UNAVAILABLE ||
                            refreshed.error.kind == AuthErrorKind.SERVICE_UNAVAILABLE ||
                            refreshed.error.kind == AuthErrorKind.STORAGE_ERROR
                        ) {
                            sessionState = AccountSessionState.Authenticated(
                                user = stored.user,
                                isOffline = true,
                                statusNotice = if (refreshed.error.kind == AuthErrorKind.STORAGE_ERROR) {
                                    "Session update could not be saved locally."
                                } else {
                                    "Offline — local vault remains available."
                                }
                            )
                            SessionRestoreResult.UnavailableOffline(
                                cachedUser = stored.user,
                                message = refreshed.error.message
                            )
                        } else {
                            clearSessionInternal()
                            sessionState = AccountSessionState.SessionExpired(refreshed.error.message)
                            SessionRestoreResult.Expired(refreshed.error)
                        }
                    }
                }
            }

            // Confirm access token is still accepted (e.g., not revoked server-side)
            when (val userResult = apiClient.fetchUser(stored.accessToken)) {
                is AuthResult.Success -> {
                    val refreshedSession = stored.copy(user = userResult.value)
                    try {
                        sessionStore.save(refreshedSession)
                        inMemorySession = refreshedSession
                        sessionState = AccountSessionState.Authenticated(user = refreshedSession.user, isOffline = false)
                        SessionRestoreResult.Restored(refreshedSession.user)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Exception) {
                        logger.logEvent("session_restore_storage_failure", "persisted=false")
                        sessionState = AccountSessionState.Authenticated(
                            user = stored.user,
                            isOffline = true,
                            statusNotice = "Session update could not be saved locally."
                        )
                        SessionRestoreResult.UnavailableOffline(
                            cachedUser = stored.user,
                            message = "Unable to update the encrypted session file on this device."
                        )
                    }
                }
                is AuthResult.Failure -> {
                    when (userResult.error.kind) {
                        AuthErrorKind.SESSION_EXPIRED, AuthErrorKind.INVALID_OTP -> {
                            // Try one refresh in case the access token was rotated or expired early
                            when (val refreshed = refreshInternal(stored.refreshToken)) {
                                is AuthResult.Success -> SessionRestoreResult.Restored(refreshed.value.user)
                                is AuthResult.Failure -> {
                                    if (refreshed.error.kind == AuthErrorKind.NETWORK_UNAVAILABLE ||
                                        refreshed.error.kind == AuthErrorKind.SERVICE_UNAVAILABLE ||
                                        refreshed.error.kind == AuthErrorKind.STORAGE_ERROR
                                    ) {
                                        sessionState = AccountSessionState.Authenticated(
                                            user = stored.user,
                                            isOffline = true,
                                            statusNotice = if (refreshed.error.kind == AuthErrorKind.STORAGE_ERROR) {
                                                "Session update could not be saved locally."
                                            } else {
                                                "Offline — local vault remains available."
                                            }
                                        )
                                        SessionRestoreResult.UnavailableOffline(stored.user, refreshed.error.message)
                                    } else {
                                        clearSessionInternal()
                                        sessionState = AccountSessionState.SessionExpired(refreshed.error.message)
                                        SessionRestoreResult.Expired(refreshed.error)
                                    }
                                }
                            }
                        }
                        AuthErrorKind.NETWORK_UNAVAILABLE, AuthErrorKind.SERVICE_UNAVAILABLE -> {
                            sessionState = AccountSessionState.Authenticated(
                                user = stored.user,
                                isOffline = true,
                                statusNotice = "Offline — local vault remains available."
                            )
                            SessionRestoreResult.UnavailableOffline(stored.user, userResult.error.message)
                        }
                        else -> {
                            clearSessionInternal()
                            sessionState = AccountSessionState.SessionExpired(userResult.error.message)
                            SessionRestoreResult.Expired(userResult.error)
                        }
                    }
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } finally {
            sessionMutex.unlock()
        }
    }

    override suspend fun refreshSession(): AuthResult<AuthAccountUser> {
        sessionMutex.lock()
        return try {
            val current = inMemorySession ?: sessionStore.load()
                ?: return AuthResult.Failure(
                    AuthError(AuthErrorKind.SESSION_EXPIRED, "No active session to refresh.")
                )
            when (val result = refreshInternal(current.refreshToken)) {
                is AuthResult.Success -> AuthResult.Success(result.value.user)
                is AuthResult.Failure -> {
                    if (result.error.kind != AuthErrorKind.NETWORK_UNAVAILABLE &&
                        result.error.kind != AuthErrorKind.SERVICE_UNAVAILABLE &&
                        result.error.kind != AuthErrorKind.STORAGE_ERROR
                    ) {
                        clearSessionInternal()
                        sessionState = AccountSessionState.SessionExpired(result.error.message)
                    }
                    result
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } finally {
            sessionMutex.unlock()
        }
    }

    override suspend fun refreshAccountInfo(): AuthResult<AuthAccountUser> {
        sessionMutex.lock()
        return try {
            val stored = inMemorySession ?: sessionStore.load()
                ?: run {
                    sessionState = AccountSessionState.SignedOut
                    return AuthResult.Failure(
                        AuthError(AuthErrorKind.SESSION_EXPIRED, "No active account session. Sign in again.")
                    )
                }
            if (!config.isConfigured) {
                return AuthResult.Failure(
                    AuthError(
                        AuthErrorKind.NOT_CONFIGURED,
                        "Account sign-in is not configured in this app build. Your local encrypted vault remains fully available."
                    )
                )
            }

            when (val userResult = apiClient.fetchUser(stored.accessToken)) {
                is AuthResult.Success -> {
                    val updated = stored.copy(user = userResult.value)
                    try {
                        sessionStore.save(updated)
                        inMemorySession = updated
                        sessionState = AccountSessionState.Authenticated(user = updated.user, isOffline = false)
                        AuthResult.Success(updated.user)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Exception) {
                        logger.logEvent("account_refresh_storage_failure", "persisted=false")
                        AuthResult.Failure(
                            AuthError(
                                AuthErrorKind.STORAGE_ERROR,
                                "Account details were retrieved, but could not be saved locally."
                            )
                        )
                    }
                }
                is AuthResult.Failure -> {
                    when (userResult.error.kind) {
                        AuthErrorKind.SESSION_EXPIRED -> {
                            when (val refreshed = refreshInternal(stored.refreshToken)) {
                                is AuthResult.Success -> AuthResult.Success(refreshed.value.user)
                                is AuthResult.Failure -> {
                                    if (refreshed.error.kind != AuthErrorKind.NETWORK_UNAVAILABLE &&
                                        refreshed.error.kind != AuthErrorKind.SERVICE_UNAVAILABLE &&
                                        refreshed.error.kind != AuthErrorKind.STORAGE_ERROR
                                    ) {
                                        clearSessionInternal()
                                        sessionState = AccountSessionState.SessionExpired(refreshed.error.message)
                                    }
                                    refreshed
                                }
                            }
                        }
                        AuthErrorKind.NETWORK_UNAVAILABLE, AuthErrorKind.SERVICE_UNAVAILABLE -> {
                            inMemorySession = stored
                            sessionState = AccountSessionState.Authenticated(
                                user = stored.user,
                                isOffline = true,
                                statusNotice = "Offline — local encrypted vault remains available."
                            )
                            userResult
                        }
                        else -> userResult
                    }
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } finally {
            sessionMutex.unlock()
        }
    }

    override suspend fun requestEmailChange(newEmail: String): AuthResult<EmailChangeOutcome> {
        val normalizedNewEmail = newEmail.trim().lowercase()
        val emailError = FormValidators.validateEmail(normalizedNewEmail)
        if (emailError != null) {
            return AuthResult.Failure(AuthError(AuthErrorKind.INVALID_EMAIL, emailError))
        }
        if (!config.isConfigured) {
            return AuthResult.Failure(
                AuthError(
                    AuthErrorKind.NOT_CONFIGURED,
                    "Account sign-in is not configured in this app build. Your local encrypted vault remains fully available."
                )
            )
        }
        val activeSession = sessionMutex.lock().let {
            try {
                inMemorySession ?: sessionStore.load()
            } finally {
                sessionMutex.unlock()
            }
        } ?: return AuthResult.Failure(
            AuthError(AuthErrorKind.SESSION_EXPIRED, "Sign in again before changing your account email.")
        )

        if (activeSession.user.email.equals(normalizedNewEmail, ignoreCase = true)) {
            return AuthResult.Failure(
                AuthError(AuthErrorKind.INVALID_EMAIL, "Enter a different email address from your current account email.")
            )
        }

        val now = nowEpochSeconds()
        if (cooldownUntilEpochSeconds > now) {
            val remaining = (cooldownUntilEpochSeconds - now).toInt().coerceAtLeast(1)
            return AuthResult.Failure(
                AuthError(
                    kind = AuthErrorKind.RATE_LIMITED,
                    message = "Please wait ${remaining}s before requesting another email change code.",
                    retryAfterSeconds = remaining
                )
            )
        }

        if (!requestOtpMutex.tryLock()) {
            return AuthResult.Failure(
                AuthError(AuthErrorKind.DUPLICATE_REQUEST, "An email verification request is already in progress.")
            )
        }

        return try {
            // IMPORTANT: Never alter inMemorySession or sessionStore email before Supabase confirms OTP.
            logger.logEvent(
                "email_change_request_start",
                RedactingAuthLogFilter.redact("newEmail=${SupabaseAuthConfig.maskEmail(normalizedNewEmail)}")
            )
            var response = apiClient.requestEmailChange(activeSession.accessToken, normalizedNewEmail)
            if (response is AuthResult.Failure && response.error.kind == AuthErrorKind.SESSION_EXPIRED) {
                val refreshed = sessionMutex.lock().let {
                    try {
                        refreshInternal(activeSession.refreshToken)
                    } finally {
                        sessionMutex.unlock()
                    }
                }
                if (refreshed is AuthResult.Success) {
                    response = apiClient.requestEmailChange(refreshed.value.accessToken, normalizedNewEmail)
                } else if (refreshed is AuthResult.Failure) {
                    return refreshed
                }
            }

            when (response) {
                is AuthResult.Success -> {
                    val cooldown = (response.value ?: config.defaultResendCooldownSeconds).coerceAtLeast(1)
                    cooldownUntilEpochSeconds = nowEpochSeconds() + cooldown
                    logger.logEvent("email_change_request_success", "confirmed=false")
                    AuthResult.Success(
                        EmailChangeOutcome(
                            maskedPendingEmail = SupabaseAuthConfig.maskEmail(normalizedNewEmail),
                            cooldownSeconds = cooldown
                        )
                    )
                }
                is AuthResult.Failure -> {
                    when (response.error.kind) {
                        AuthErrorKind.RATE_LIMITED -> {
                            response.error.retryAfterSeconds?.takeIf { it > 0 }?.let { wait ->
                                cooldownUntilEpochSeconds = nowEpochSeconds() + wait
                            }
                        }
                        AuthErrorKind.DELIVERY_UNCERTAIN -> {
                            logger.logEvent("email_change_request_uncertain", "uncertain=true")
                        }
                        else -> Unit
                    }
                    logger.logEvent("email_change_request_failure", "kind=${response.error.kind.name}")
                    response
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } finally {
            requestOtpMutex.unlock()
        }
    }

    override suspend fun verifyEmailChangeOtp(
        newEmail: String,
        code: String
    ): AuthResult<AuthAccountUser> {
        val normalizedNewEmail = newEmail.trim().lowercase()
        val emailError = FormValidators.validateEmail(normalizedNewEmail)
        if (emailError != null) {
            return AuthResult.Failure(AuthError(AuthErrorKind.INVALID_EMAIL, emailError))
        }
        val cleanCode = code.trim()
        val otpError = FormValidators.validateOtp(cleanCode)
        if (otpError != null) {
            return AuthResult.Failure(AuthError(AuthErrorKind.INVALID_OTP, otpError))
        }
        if (!config.isConfigured) {
            return AuthResult.Failure(
                AuthError(
                    AuthErrorKind.NOT_CONFIGURED,
                    "Account sign-in is not configured in this app build. Your local encrypted vault remains fully available."
                )
            )
        }
        if (!verifyOtpMutex.tryLock()) {
            return AuthResult.Failure(
                AuthError(AuthErrorKind.DUPLICATE_REQUEST, "Email change verification is already in progress.")
            )
        }

        return try {
            val activeSession = run {
                sessionMutex.lock()
                try {
                    inMemorySession ?: sessionStore.load()
                } finally {
                    sessionMutex.unlock()
                }
            }
            if (activeSession == null) {
                return AuthResult.Failure(
                    AuthError(
                        AuthErrorKind.SESSION_EXPIRED,
                        "Sign in to your account before verifying an email change."
                    )
                )
            }
            logger.logEvent("email_change_verify_start", "type=email_change")
            when (val response = apiClient.verifyEmailChangeOtp(normalizedNewEmail, cleanCode)) {
                is AuthResult.Success -> {
                    val confirmedSession = response.value
                    if (confirmedSession.user.userId != activeSession.user.userId) {
                        logger.logEvent("email_change_verify_user_mismatch", "rejected=true")
                        return AuthResult.Failure(
                            AuthError(
                                AuthErrorKind.UNKNOWN,
                                "Verification response did not match the signed-in account. Please sign in again."
                            )
                        )
                    }
                    try {
                        saveSessionLocked(confirmedSession)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Exception) {
                        logger.logEvent("email_change_verify_storage_failure", "persisted=false")
                        return AuthResult.Failure(
                            AuthError(
                                AuthErrorKind.STORAGE_ERROR,
                                "Your email was verified by the server, but the updated session could not be saved locally."
                            )
                        )
                    }
                    cooldownUntilEpochSeconds = 0L
                    logger.logEvent(
                        "email_change_verify_success",
                        RedactingAuthLogFilter.redact(
                            "verified=${confirmedSession.user.emailVerified}",
                            knownSecrets = listOf(cleanCode, confirmedSession.accessToken, confirmedSession.refreshToken)
                        )
                    )
                    AuthResult.Success(confirmedSession.user)
                }
                is AuthResult.Failure -> {
                    logger.logEvent(
                        "email_change_verify_failure",
                        RedactingAuthLogFilter.redact(
                            "kind=${response.error.kind.name}",
                            knownSecrets = listOf(cleanCode)
                        )
                    )
                    response
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } finally {
            verifyOtpMutex.unlock()
        }
    }

    override suspend fun signOut(): AuthResult<Unit> {
        sessionMutex.lock()
        return try {
            val token = inMemorySession?.accessToken
            // Always clear in-memory session state immediately.
            inMemorySession = null
            cooldownUntilEpochSeconds = 0L

            val clearFailure = try {
                sessionStore.clear()
                null
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                e
            }

            if (clearFailure != null) {
                val message = "Your active session was closed in memory, but the saved session file could not be removed. Please try signing out again."
                sessionState = AccountSessionState.SignOutFailed(message)
                logger.logEvent("sign_out_storage_failure", "local_cleared=false")
                return AuthResult.Failure(
                    AuthError(
                        kind = AuthErrorKind.STORAGE_ERROR,
                        message = message
                    )
                )
            }

            sessionState = AccountSessionState.SignedOut
            logger.logEvent("sign_out", "local_cleared=true")

            // Remote revocation is best-effort and must never swallow CancellationException.
            if (!token.isNullOrBlank() && config.isConfigured) {
                try {
                    apiClient.signOut(token)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    logger.logEvent("sign_out_remote_failed", "local_cleared=true")
                }
            }
            AuthResult.Success(Unit)
        } catch (ce: CancellationException) {
            throw ce
        } finally {
            sessionMutex.unlock()
        }
    }

    override fun clearTransientErrors() {
        if (sessionState is AccountSessionState.SessionExpired && inMemorySession == null) {
            sessionState = AccountSessionState.SignedOut
        }
    }

    // ---- AuthBackendContract bridge (replaces UnconfiguredAuthBackend) ----

    override suspend fun requestEmailOtp(email: String): OtpDispatchResult =
        when (val result = requestOtp(email = email, mode = AuthOtpMode.LOGIN, termsAccepted = true)) {
            is AuthResult.Success -> OtpDispatchResult.Dispatched
            is AuthResult.Failure -> when (result.error.kind) {
                AuthErrorKind.NOT_CONFIGURED -> OtpDispatchResult.NotConfigured(result.error.message)
                AuthErrorKind.DELIVERY_UNCERTAIN -> OtpDispatchResult.Failure(result.error.message)
                else -> OtpDispatchResult.Failure(result.error.message)
            }
        }

    override suspend fun verifyEmailOtp(email: String, code: String): OtpVerifyResult =
        when (val result = verifyOtp(email = email, code = code, mode = AuthOtpMode.LOGIN)) {
            is AuthResult.Success -> OtpVerifyResult.Verified
            is AuthResult.Failure -> when (result.error.kind) {
                AuthErrorKind.NOT_CONFIGURED -> OtpVerifyResult.NotConfigured(result.error.message)
                else -> OtpVerifyResult.InvalidCode(result.error.message)
            }
        }

    private suspend fun refreshInternal(refreshToken: String): AuthResult<AuthSession> {
        return when (val result = apiClient.refreshSession(refreshToken)) {
            is AuthResult.Success -> {
                try {
                    sessionStore.save(result.value)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    logger.logEvent("session_refresh_storage_failure", "persisted=false")
                    return AuthResult.Failure(
                        AuthError(
                            kind = AuthErrorKind.STORAGE_ERROR,
                            message = "Unable to securely save the refreshed session on this device."
                        )
                    )
                }
                inMemorySession = result.value
                sessionState = AccountSessionState.Authenticated(user = result.value.user, isOffline = false)
                logger.logEvent("session_refresh_success", "verified=${result.value.user.emailVerified}")
                result
            }
            is AuthResult.Failure -> {
                logger.logEvent("session_refresh_failure", "kind=${result.error.kind.name}")
                result
            }
        }
    }

    private suspend fun saveSessionLocked(session: AuthSession) {
        sessionMutex.lock()
        try {
            sessionStore.save(session)
            inMemorySession = session
            sessionState = AccountSessionState.Authenticated(user = session.user, isOffline = false)
        } finally {
            sessionMutex.unlock()
        }
    }

    private suspend fun clearSessionInternal() {
        inMemorySession = null
        cooldownUntilEpochSeconds = 0L
        sessionStore.clear()
    }
}

/**
 * Application-scoped container for Supabase Auth dependencies so UI/ViewModels share a single
 * encrypted session store and repository instance without leaking Activity references.
 */
class AppAuthContainer private constructor(appContext: Context) {
    val config: SupabaseAuthConfig = SupabaseAuthConfig.fromBuildConfig()
    val sessionStore: SessionStore = KeystoreEncryptedSessionStore(appContext)
    val apiClient: SupabaseAuthApiClient = OkHttpSupabaseAuthApiClient(config)
    val authRepository: SupabaseAuthRepository = SupabaseAuthRepository(
        config = config,
        apiClient = apiClient,
        sessionStore = sessionStore
    )

    companion object {
        @Volatile
        private var instance: AppAuthContainer? = null

        fun get(context: Context): AppAuthContainer =
            instance ?: synchronized(this) {
                instance ?: AppAuthContainer(context.applicationContext).also { instance = it }
            }
    }
}
