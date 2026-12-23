package com.example.auth

/**
 * Distinguishes new-account registration (`create_user = true`) from existing-account login
 * (`create_user = false`). Login must never silently create a new account.
 */
enum class AuthOtpMode(val shouldCreateUser: Boolean) {
    REGISTER(shouldCreateUser = true),
    LOGIN(shouldCreateUser = false)
}

/**
 * Non-secret authenticated account profile returned by Supabase Auth.
 * Completely independent from local encrypted vault profiles and DEKs.
 */
data class AuthAccountUser(
    val userId: String,
    val email: String,
    val emailVerified: Boolean,
    val emailConfirmedAt: String? = null
)

/**
 * Authenticated Supabase session held in memory and persisted ONLY via Keystore-backed
 * [EncryptedSessionStore]. Never store tokens in SharedPreferences, DataStore, Room, or WorkManager.
 *
 * [toString] is explicitly overridden to redact bearer tokens so accidental logging cannot leak them.
 */
data class AuthSession(
    val accessToken: String,
    val refreshToken: String,
    val expiresAtEpochSeconds: Long,
    val user: AuthAccountUser
) {
    fun isExpired(nowEpochSeconds: Long, leewaySeconds: Long = 60L): Boolean =
        expiresAtEpochSeconds <= (nowEpochSeconds + leewaySeconds)

    override fun toString(): String =
        "AuthSession(userId=${user.userId}, emailVerified=${user.emailVerified}, expiresAtEpochSeconds=$expiresAtEpochSeconds, tokens=[REDACTED])"
}

enum class AuthErrorKind {
    NOT_CONFIGURED,
    INVALID_EMAIL,
    TERMS_REQUIRED,
    INVALID_OTP,
    EXPIRED_OTP,
    RATE_LIMITED,
    ACCOUNT_NOT_AVAILABLE,
    NETWORK_UNAVAILABLE,
    DELIVERY_UNCERTAIN,
    SERVICE_UNAVAILABLE,
    SESSION_EXPIRED,
    REFRESH_FAILED,
    DUPLICATE_REQUEST,
    STORAGE_ERROR,
    UNKNOWN
}

object AuthMessages {
    const val DELIVERY_UNCERTAIN =
        "We couldn't confirm whether your verification code was sent. Please check your email. If you received the code, enter it below."
    const val DELIVERY_UNCERTAIN_OTP_HINT =
        "We couldn't confirm whether your verification code was sent. Please check your email. If you received the code, enter it below."
    const val RATE_LIMITED_UNKNOWN_DURATION =
        "Too many attempts. Please wait a moment before requesting another code."
}

data class AuthError(
    val kind: AuthErrorKind,
    val message: String,
    val retryAfterSeconds: Int? = null,
    val uncertain: Boolean = false
)

/**
 * Explicit lifecycle state machine for email OTP request and verification flows.
 * Prevents conflating ambiguous delivery timeouts with confirmed failures or successful dispatch.
 */
sealed interface OtpDeliveryState {
    data object Idle : OtpDeliveryState
    data object RequestingOtp : OtpDeliveryState
    data class OtpSent(val maskedEmail: String, val cooldownSeconds: Int) : OtpDeliveryState
    data class DeliveryUncertain(val maskedEmail: String, val message: String) : OtpDeliveryState
    data class RequestFailed(val message: String, val kind: AuthErrorKind) : OtpDeliveryState
    data class RateLimited(val message: String, val retryAfterSeconds: Int?) : OtpDeliveryState
    data object VerifyingOtp : OtpDeliveryState
    data class VerificationFailed(
        val message: String,
        val kind: AuthErrorKind,
        val wasDeliveryUncertain: Boolean = false
    ) : OtpDeliveryState
    data class Authenticated(val user: AuthAccountUser) : OtpDeliveryState
}

sealed interface AuthResult<out T> {
    data class Success<T>(val value: T) : AuthResult<T>
    data class Failure(val error: AuthError) : AuthResult<Nothing>
}

data class OtpRequestOutcome(
    val maskedEmail: String,
    val cooldownSeconds: Int,
    val mode: AuthOtpMode
)

data class EmailChangeOutcome(
    val maskedPendingEmail: String,
    val cooldownSeconds: Int
)

sealed interface SessionRestoreResult {
    data class Restored(val user: AuthAccountUser, val isOfflineFallback: Boolean = false) : SessionRestoreResult
    data object NoSession : SessionRestoreResult
    data class Expired(val error: AuthError) : SessionRestoreResult
    data class UnavailableOffline(val cachedUser: AuthAccountUser, val message: String) : SessionRestoreResult
}

/**
 * High-level account authentication state exposed to UI.
 * Note: [Authenticated] NEVER unlocks any local encrypted vault profile.
 */
sealed interface AccountSessionState {
    data object Restoring : AccountSessionState
    data object SignedOut : AccountSessionState
    data class Authenticated(
        val user: AuthAccountUser,
        val isOffline: Boolean = false,
        val statusNotice: String? = null
    ) : AccountSessionState
    data class SessionExpired(val message: String) : AccountSessionState
    data class SignOutFailed(val message: String) : AccountSessionState
}

/**
 * Repository contract separating UI/ViewModels from Supabase Auth transport and encrypted storage.
 */
interface AuthRepository {
    val isConfigured: Boolean
    val currentUser: AuthAccountUser?
    val currentSessionState: AccountSessionState

    suspend fun requestOtp(
        email: String,
        mode: AuthOtpMode,
        termsAccepted: Boolean = mode == AuthOtpMode.LOGIN
    ): AuthResult<OtpRequestOutcome>

    suspend fun verifyOtp(
        email: String,
        code: String,
        mode: AuthOtpMode
    ): AuthResult<AuthAccountUser>

    suspend fun restoreSession(): SessionRestoreResult

    suspend fun refreshSession(): AuthResult<AuthAccountUser>

    suspend fun refreshAccountInfo(): AuthResult<AuthAccountUser> =
        AuthResult.Failure(AuthError(AuthErrorKind.SERVICE_UNAVAILABLE, "Account refresh is unavailable."))

    suspend fun requestEmailChange(newEmail: String): AuthResult<EmailChangeOutcome> =
        AuthResult.Failure(AuthError(AuthErrorKind.SERVICE_UNAVAILABLE, "Email change is unavailable."))

    suspend fun verifyEmailChangeOtp(newEmail: String, code: String): AuthResult<AuthAccountUser> =
        AuthResult.Failure(AuthError(AuthErrorKind.SERVICE_UNAVAILABLE, "Email change verification is unavailable."))

    suspend fun signOut(): AuthResult<Unit>

    fun clearTransientErrors()
}

/**
 * Safe redaction logger interface ensuring no OTP codes, access tokens, or refresh tokens
 * are ever written to logs, analytics, or crash reports.
 */
fun interface AuthSafeLogger {
    fun logEvent(event: String, detail: String)
}

object NoOpAuthSafeLogger : AuthSafeLogger {
    override fun logEvent(event: String, detail: String) = Unit
}

object RedactingAuthLogFilter {
    private val jwtLikeRegex = Regex("eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{5,}")
    private val otpLikeRegex = Regex("(?<!\\d)\\d{6}(?!\\d)")

    fun redact(text: String, knownSecrets: List<String> = emptyList()): String {
        var result = text
        knownSecrets.filter { it.isNotBlank() }.forEach { secret ->
            result = result.replace(secret, "[REDACTED]")
        }
        result = jwtLikeRegex.replace(result, "[REDACTED_TOKEN]")
        result = otpLikeRegex.replace(result, "[REDACTED_CODE]")
        return result
    }
}
