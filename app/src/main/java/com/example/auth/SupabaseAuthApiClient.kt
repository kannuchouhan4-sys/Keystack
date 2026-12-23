package com.example.auth

import java.io.EOFException
import java.io.IOException
import java.net.SocketTimeoutException
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject

/**
 * Low-level HTTP contract for Supabase Auth (GoTrue REST v1).
 * Separated behind an interface so unit tests can mock all server responses without touching network.
 */
interface SupabaseAuthApiClient {
    suspend fun requestEmailOtp(email: String, createUser: Boolean): AuthResult<Int?>
    suspend fun verifyEmailOtp(email: String, token: String): AuthResult<AuthSession>
    suspend fun refreshSession(refreshToken: String): AuthResult<AuthSession>
    suspend fun fetchUser(accessToken: String): AuthResult<AuthAccountUser>
    suspend fun requestEmailChange(accessToken: String, newEmail: String): AuthResult<Int?> =
        AuthResult.Failure(AuthError(AuthErrorKind.SERVICE_UNAVAILABLE, "Email change is unavailable."))
    suspend fun verifyEmailChangeOtp(email: String, token: String): AuthResult<AuthSession> =
        AuthResult.Failure(AuthError(AuthErrorKind.SERVICE_UNAVAILABLE, "Email change verification is unavailable."))
    suspend fun signOut(accessToken: String): AuthResult<Unit>
}

/**
 * Production OkHttp client speaking directly to Supabase Auth (GoTrue REST v1):
 * - `POST /auth/v1/otp` with `create_user` (`true` for registration, `false` for login)
 * - `POST /auth/v1/verify` with `type: "email"`
 * - `POST /auth/v1/token?grant_type=refresh_token`
 * - `GET  /auth/v1/user`
 * - `POST /auth/v1/logout?scope=local`
 *
 * SECURITY:
 * - Zero `HttpLoggingInterceptor` attached.
 * - Uses only the public project URL and publishable/anon key.
 * - Never includes OTPs, access tokens, or refresh tokens in exception or error messages.
 */
class OkHttpSupabaseAuthApiClient(
    private val config: SupabaseAuthConfig,
    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .writeTimeout(20, TimeUnit.SECONDS)
        .build(),
    private val nowEpochSeconds: () -> Long = { System.currentTimeMillis() / 1000L }
) : SupabaseAuthApiClient {

    override suspend fun requestEmailOtp(email: String, createUser: Boolean): AuthResult<Int?> =
        withContext(Dispatchers.IO) {
            if (!config.isConfigured) return@withContext notConfiguredFailure()
            val bodyJson = JSONObject().apply {
                put("email", email)
                put("create_user", createUser)
            }.toString()

            val request = baseRequest("${config.normalizedUrl}/auth/v1/otp")
                .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
                .build()

            executeCall(request, isOtpRequestCall = true) { code, _, retryAfter ->
                if (code in 200..299) {
                    AuthResult.Success(retryAfter)
                } else {
                    null
                }
            }
        }

    override suspend fun verifyEmailOtp(email: String, token: String): AuthResult<AuthSession> =
        withContext(Dispatchers.IO) {
            if (!config.isConfigured) return@withContext notConfiguredFailure()
            val bodyJson = JSONObject().apply {
                put("email", email)
                put("token", token)
                put("type", "email")
            }.toString()

            val request = baseRequest("${config.normalizedUrl}/auth/v1/verify")
                .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
                .build()

            executeCall(request, isOtpVerifyCall = true) { code, body, _ ->
                if (code in 200..299) {
                    parseSession(body)
                } else {
                    null
                }
            }
        }

    override suspend fun refreshSession(refreshToken: String): AuthResult<AuthSession> =
        withContext(Dispatchers.IO) {
            if (!config.isConfigured) return@withContext notConfiguredFailure()
            val bodyJson = JSONObject().apply {
                put("refresh_token", refreshToken)
            }.toString()

            val request = baseRequest("${config.normalizedUrl}/auth/v1/token?grant_type=refresh_token")
                .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
                .build()

            executeCall(request, isRefreshCall = true) { code, body, _ ->
                if (code in 200..299) {
                    parseSession(body)
                } else {
                    null
                }
            }
        }

    override suspend fun fetchUser(accessToken: String): AuthResult<AuthAccountUser> =
        withContext(Dispatchers.IO) {
            if (!config.isConfigured) return@withContext notConfiguredFailure()
            val request = baseRequest("${config.normalizedUrl}/auth/v1/user")
                .header("Authorization", "Bearer $accessToken")
                .get()
                .build()

            executeCall(request) { code, body, _ ->
                if (code in 200..299) {
                    val userJson = JSONObject(body)
                    val user = parseUser(userJson)
                    if (user != null) {
                        AuthResult.Success(user)
                    } else {
                        AuthResult.Failure(
                            AuthError(AuthErrorKind.SERVICE_UNAVAILABLE, "Received an incomplete account response.")
                        )
                    }
                } else {
                    null
                }
            }
        }

    override suspend fun requestEmailChange(accessToken: String, newEmail: String): AuthResult<Int?> =
        withContext(Dispatchers.IO) {
            if (!config.isConfigured) return@withContext notConfiguredFailure()
            val bodyJson = JSONObject().apply {
                put("email", newEmail)
            }.toString()

            val request = baseRequest("${config.normalizedUrl}/auth/v1/user")
                .header("Authorization", "Bearer $accessToken")
                .put(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
                .build()

            executeCall(request, isOtpRequestCall = true) { code, _, retryAfter ->
                if (code in 200..299) {
                    AuthResult.Success(retryAfter)
                } else {
                    null
                }
            }
        }

    override suspend fun verifyEmailChangeOtp(email: String, token: String): AuthResult<AuthSession> =
        withContext(Dispatchers.IO) {
            if (!config.isConfigured) return@withContext notConfiguredFailure()
            val bodyJson = JSONObject().apply {
                put("email", email)
                put("token", token)
                put("type", "email_change")
            }.toString()

            val request = baseRequest("${config.normalizedUrl}/auth/v1/verify")
                .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
                .build()

            executeCall(request, isOtpVerifyCall = true) { code, body, _ ->
                if (code in 200..299) {
                    parseSession(body)
                } else {
                    null
                }
            }
        }

    override suspend fun signOut(accessToken: String): AuthResult<Unit> =
        withContext(Dispatchers.IO) {
            if (!config.isConfigured) return@withContext AuthResult.Success(Unit)
            val request = baseRequest("${config.normalizedUrl}/auth/v1/logout?scope=local")
                .header("Authorization", "Bearer $accessToken")
                .post("".toRequestBody(JSON_MEDIA_TYPE))
                .build()

            executeCall(request) { code, _, _ ->
                if (code in 200..299 || code == 401 || code == 403 || code == 404) {
                    AuthResult.Success(Unit)
                } else {
                    null
                }
            }
        }

    private fun baseRequest(url: String): Request.Builder =
        Request.Builder()
            .url(url)
            .header("apikey", config.normalizedAnonKey)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")

    private fun <T> executeCall(
        request: Request,
        isRefreshCall: Boolean = false,
        isOtpVerifyCall: Boolean = false,
        isOtpRequestCall: Boolean = false,
        onSuccessCandidate: (code: Int, body: String, retryAfterSeconds: Int?) -> AuthResult<T>?
    ): AuthResult<T> {
        return try {
            httpClient.newCall(request).execute().use { response ->
                val code = response.code
                val body = response.body?.string().orEmpty()
                val retryAfter = response.header("Retry-After")?.trim()?.toIntOrNull()
                    ?.takeIf { it > 0 }
                onSuccessCandidate(code, body, retryAfter)?.let { return it }
                AuthResult.Failure(
                    mapHttpError(
                        statusCode = code,
                        rawBody = body,
                        retryAfterHeader = retryAfter,
                        isRefreshCall = isRefreshCall,
                        isOtpVerifyCall = isOtpVerifyCall,
                        isOtpRequestCall = isOtpRequestCall
                    )
                )
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: SocketTimeoutException) {
            // A read/socket timeout after sending an OTP request means GoTrue or the Send Email
            // Hook may still finish delivering the email. Surface delivery uncertainty instead of
            // inviting blind retries.
            if (isOtpRequestCall) {
                AuthResult.Failure(
                    AuthError(
                        kind = AuthErrorKind.DELIVERY_UNCERTAIN,
                        message = AuthMessages.DELIVERY_UNCERTAIN,
                        uncertain = true
                    )
                )
            } else {
                AuthResult.Failure(
                    AuthError(
                        kind = AuthErrorKind.NETWORK_UNAVAILABLE,
                        message = "The request timed out. Check your connection and try again."
                    )
                )
            }
        } catch (_: EOFException) {
            if (isOtpRequestCall) {
                AuthResult.Failure(
                    AuthError(
                        kind = AuthErrorKind.DELIVERY_UNCERTAIN,
                        message = AuthMessages.DELIVERY_UNCERTAIN,
                        uncertain = true
                    )
                )
            } else {
                AuthResult.Failure(
                    AuthError(
                        kind = AuthErrorKind.NETWORK_UNAVAILABLE,
                        message = "Unable to reach the authentication service. Check your connection and try again."
                    )
                )
            }
        } catch (_: IOException) {
            AuthResult.Failure(
                AuthError(
                    kind = AuthErrorKind.NETWORK_UNAVAILABLE,
                    message = "Unable to reach the authentication service. Check your connection and try again."
                )
            )
        } catch (_: Exception) {
            AuthResult.Failure(
                AuthError(
                    kind = AuthErrorKind.UNKNOWN,
                    message = "Authentication request failed. Please try again."
                )
            )
        }
    }

    private fun parseSession(rawJson: String): AuthResult<AuthSession> {
        return try {
            val json = JSONObject(rawJson)
            val accessToken = json.optString("access_token", "")
            val refreshToken = json.optString("refresh_token", "")
            val expiresAt = when {
                json.has("expires_at") && !json.isNull("expires_at") -> json.optLong("expires_at", 0L)
                json.has("expires_in") -> nowEpochSeconds() + json.optLong("expires_in", 3600L)
                else -> nowEpochSeconds() + 3600L
            }
            val userObj = json.optJSONObject("user")
            val user = userObj?.let(::parseUser)
            if (accessToken.isBlank() || refreshToken.isBlank() || user == null) {
                AuthResult.Failure(
                    AuthError(
                        kind = AuthErrorKind.SERVICE_UNAVAILABLE,
                        message = "Authentication server did not return a valid session."
                    )
                )
            } else {
                AuthResult.Success(
                    AuthSession(
                        accessToken = accessToken,
                        refreshToken = refreshToken,
                        expiresAtEpochSeconds = expiresAt,
                        user = user
                    )
                )
            }
        } catch (_: Exception) {
            AuthResult.Failure(
                AuthError(
                    kind = AuthErrorKind.SERVICE_UNAVAILABLE,
                    message = "Could not process the authentication response."
                )
            )
        }
    }

    private fun parseUser(userObj: JSONObject): AuthAccountUser? {
        val id = userObj.optString("id", "")
        val email = userObj.optString("email", "")
        if (id.isBlank() || email.isBlank()) return null
        val confirmedAt = userObj.optString("email_confirmed_at", "")
            .ifBlank { userObj.optString("confirmed_at", "") }
            .ifBlank { null }
        return AuthAccountUser(
            userId = id,
            email = email,
            emailVerified = confirmedAt != null,
            emailConfirmedAt = confirmedAt
        )
    }

    private fun mapHttpError(
        statusCode: Int,
        rawBody: String,
        retryAfterHeader: Int?,
        isRefreshCall: Boolean,
        isOtpVerifyCall: Boolean,
        isOtpRequestCall: Boolean = false
    ): AuthError {
        val parsed = runCatching { JSONObject(rawBody) }.getOrNull()
        val nestedError = parsed?.optJSONObject("error")
        val errorCode = parsed?.optString("error_code", "").orEmpty()
            .ifBlank { parsed?.optString("code", "").orEmpty() }
            .ifBlank { nestedError?.optString("code", "").orEmpty() }
            .lowercase()
        val rawMsg = parsed?.optString("msg", "").orEmpty()
            .ifBlank { parsed?.optString("message", "").orEmpty() }
            .ifBlank { parsed?.optString("error_description", "").orEmpty() }
            .ifBlank { nestedError?.optString("message", "").orEmpty() }
            .lowercase()
        val isExplicitlyUncertain =
            (parsed?.has("uncertain") == true && parsed.optBoolean("uncertain", false)) ||
                (nestedError?.has("uncertain") == true && nestedError.optBoolean("uncertain", false))

        if (isRefreshCall && statusCode in listOf(400, 401, 403)) {
            return AuthError(
                kind = AuthErrorKind.REFRESH_FAILED,
                message = "Your session has expired. Please sign in again."
            )
        }

        val hasDefiniteHook4xx = DEFINITE_HOOK_4XX_REGEX.containsMatchIn(rawMsg)
        val hasUncertainHookStatus = UNCERTAIN_HOOK_STATUS_REGEX.containsMatchIn(rawMsg)
        val isAmbiguous500 = statusCode == 500 &&
            !hasDefiniteHook4xx &&
            !errorCode.contains("misconfig") &&
            !rawMsg.contains("not configured") &&
            !rawMsg.contains("database") &&
            (rawMsg.isBlank() ||
                rawMsg.contains("internal server error") ||
                rawMsg.contains("unexpected failure") ||
                rawMsg.contains("error running hook") ||
                rawMsg.contains("error sending"))

        val isUncertainOtpOutcome = isOtpRequestCall && !hasDefiniteHook4xx && (
            isExplicitlyUncertain ||
                statusCode == 408 ||
                statusCode == 502 ||
                statusCode == 504 ||
                errorCode in UNCERTAIN_DELIVERY_CODES ||
                hasUncertainHookStatus ||
                isAmbiguous500 ||
                rawMsg.contains("maximum time") ||
                rawMsg.contains("failed to reach hook") ||
                rawMsg.contains("failed to make request to hook") ||
                rawMsg.contains("timed out") ||
                rawMsg.contains("timeout") ||
                rawMsg.contains("bad gateway") ||
                rawMsg.contains("gateway timeout") ||
                rawMsg.contains("outcome is uncertain")
            )

        return when {
            statusCode == 429 || errorCode.contains("rate_limit") || rawMsg.contains("rate limit") ||
                rawMsg.contains("security purposes") || rawMsg.contains("after ") -> {
                // Only report a countdown when the server actually provided one. Never invent a retry duration.
                val seconds = retryAfterHeader?.takeIf { it > 0 } ?: extractSecondsHint(rawMsg)
                val message = if (seconds != null) {
                    "Too many attempts. Please wait ${seconds}s before requesting another code."
                } else {
                    AuthMessages.RATE_LIMITED_UNKNOWN_DURATION
                }
                AuthError(
                    kind = AuthErrorKind.RATE_LIMITED,
                    message = message,
                    retryAfterSeconds = seconds
                )
            }
            isUncertainOtpOutcome -> {
                AuthError(
                    kind = AuthErrorKind.DELIVERY_UNCERTAIN,
                    message = AuthMessages.DELIVERY_UNCERTAIN,
                    uncertain = true
                )
            }
            errorCode == "otp_expired" || rawMsg.contains("expired") -> {
                AuthError(
                    kind = AuthErrorKind.EXPIRED_OTP,
                    message = "This verification code has expired. Request a new code and try again."
                )
            }
            errorCode == "email_exists" || rawMsg.contains("already been registered") ||
                rawMsg.contains("already registered") || rawMsg.contains("already in use") -> {
                AuthError(
                    kind = AuthErrorKind.INVALID_EMAIL,
                    message = "This email address cannot be used for this account change."
                )
            }
            errorCode == "otp_disabled" || errorCode == "signup_disabled" ||
                rawMsg.contains("signups not allowed") || rawMsg.contains("user not found") -> {
                // Privacy-conscious generic wording avoids confirming whether an email exists.
                AuthError(
                    kind = AuthErrorKind.ACCOUNT_NOT_AVAILABLE,
                    message = "Unable to send a sign-in code for this email. If you are new to Vault, create an account first."
                )
            }
            isOtpVerifyCall && statusCode in listOf(400, 401, 403) &&
                (rawMsg.contains("token") || rawMsg.contains("otp") || rawMsg.contains("invalid")) -> {
                AuthError(
                    kind = AuthErrorKind.INVALID_OTP,
                    message = "Invalid verification code. Double-check the 6 digits and try again."
                )
            }
            !isOtpVerifyCall && statusCode == 400 && rawMsg.contains("email") -> {
                AuthError(
                    kind = AuthErrorKind.INVALID_EMAIL,
                    message = "Please enter a valid email address and try again."
                )
            }
            statusCode == 401 || statusCode == 403 -> {
                AuthError(
                    kind = AuthErrorKind.SESSION_EXPIRED,
                    message = "Your session is no longer valid. Please sign in again."
                )
            }
            statusCode in 500..599 -> {
                AuthError(
                    kind = AuthErrorKind.SERVICE_UNAVAILABLE,
                    message = "The authentication service is temporarily unavailable. Please try again later."
                )
            }
            else -> {
                AuthError(
                    kind = AuthErrorKind.UNKNOWN,
                    message = "Authentication could not be completed. Please try again."
                )
            }
        }
    }

    private fun extractSecondsHint(msg: String): Int? =
        Regex("(\\d+)\\s*second").find(msg)?.groupValues?.getOrNull(1)?.toIntOrNull()

    private fun <T> notConfiguredFailure(): AuthResult<T> = AuthResult.Failure(
        AuthError(
            kind = AuthErrorKind.NOT_CONFIGURED,
            message = "Account sign-in is not configured in this app build. Your local encrypted vault remains fully available."
        )
    )

    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        private val DEFINITE_HOOK_4XX_REGEX =
            Regex("status code returned from hook:\\s*4(?!08\\b|09\\b)\\d\\d")
        private val UNCERTAIN_HOOK_STATUS_REGEX =
            Regex("status code returned from hook:\\s*(?:5\\d\\d|408|409)")
        private val UNCERTAIN_DELIVERY_CODES = setOf(
            "downstream_timeout",
            "downstream_network_error",
            "downstream_invalid_response",
            "downstream_delivery_unconfirmed",
            "downstream_redirect_rejected",
            "webhook_uncertain",
            "webhook_in_progress",
            "mail_delivery_uncertain",
            "hook_timeout",
            "gateway_timeout",
            "bad_gateway"
        )
    }
}
