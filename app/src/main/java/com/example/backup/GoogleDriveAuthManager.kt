package com.example.backup

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import com.google.android.gms.auth.api.identity.AuthorizationClient
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.ApiException
import com.google.android.gms.common.api.Scope
import kotlin.coroutines.resume
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import okhttp3.FormBody
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit

/**
 * Provides short-lived Google OAuth 2.0 access tokens strictly scoped to [DRIVE_APPDATA_SCOPE].
 *
 * SECURITY:
 * - Access tokens are kept ONLY in memory with monotonic expiration tracking.
 * - Tokens are NEVER written to SharedPreferences, DataStore, Room, or logs.
 */
interface DriveAuthTokenProvider {
    suspend fun authorize(): DriveAuthOutcome
    /**
     * Attempts supported silent authorization via Google Identity Services AuthorizationClient.
     * Never opens interactive UI from background execution; returns [DriveAuthOutcome.NeedsUserConsent],
     * [DriveAuthOutcome.Revoked], or [DriveAuthOutcome.NetworkUnavailable] when a token cannot be
     * issued silently.
     */
    suspend fun authorizeSilent(): DriveAuthOutcome = authorize()
    fun handleResolutionResult(data: Intent?): DriveAuthOutcome
    fun getValidAccessTokenOrNull(): String?
    fun clearToken()
    suspend fun disconnect()
}

class GoogleIdentityDriveAuthManager(
    context: Context,
    private val monotonicNowMillis: () -> Long = { SystemClock.elapsedRealtime() },
    private val revokeHttpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .build()
) : DriveAuthTokenProvider {

    private val appContext = context.applicationContext
    private val authorizationClient: AuthorizationClient = Identity.getAuthorizationClient(appContext)

    @Volatile
    private var cachedToken: String? = null

    @Volatile
    private var tokenExpiresAtElapsedMillis: Long = 0L

    override suspend fun authorize(): DriveAuthOutcome = requestTokenFromPlayServices()

    override suspend fun authorizeSilent(): DriveAuthOutcome {
        // Reuse valid in-memory token first when not expired.
        getValidAccessTokenOrNull()?.let { existing ->
            return DriveAuthOutcome.Authorized(existing)
        }
        return requestTokenFromPlayServices()
    }

    private suspend fun requestTokenFromPlayServices(): DriveAuthOutcome = suspendCancellableCoroutine { cont ->
        val request = AuthorizationRequest.builder()
            .setRequestedScopes(listOf(Scope(DRIVE_APPDATA_SCOPE)))
            .build()

        authorizationClient.authorize(request)
            .addOnSuccessListener { result ->
                if (!cont.isActive) return@addOnSuccessListener
                if (result.hasResolution()) {
                    val intent = result.pendingIntent
                    if (intent != null) {
                        cont.resume(DriveAuthOutcome.NeedsUserConsent(intent))
                    } else {
                        cont.resume(DriveAuthOutcome.Revoked("Google Drive authorization needs user consent."))
                    }
                } else {
                    val token = result.accessToken
                    if (!token.isNullOrBlank()) {
                        storeTokenInMemory(token)
                        cont.resume(DriveAuthOutcome.Authorized(token))
                    } else {
                        cont.resume(DriveAuthOutcome.Failed("Google did not return a Drive access token."))
                    }
                }
            }
            .addOnFailureListener { error ->
                if (!cont.isActive) return@addOnFailureListener
                cont.resume(mapFailureOutcome(error))
            }
    }

    override fun handleResolutionResult(data: Intent?): DriveAuthOutcome {
        if (data == null) {
            return DriveAuthOutcome.Failed("Google authorization was cancelled.")
        }
        return try {
            val result = authorizationClient.getAuthorizationResultFromIntent(data)
            val token = result.accessToken
            if (!token.isNullOrBlank()) {
                storeTokenInMemory(token)
                DriveAuthOutcome.Authorized(token)
            } else {
                DriveAuthOutcome.Failed("Google did not return a Drive access token.")
            }
        } catch (e: ApiException) {
            mapFailureOutcome(e)
        } catch (_: Exception) {
            DriveAuthOutcome.Failed("Unable to complete Google authorization.")
        }
    }

    override fun getValidAccessTokenOrNull(): String? {
        val token = cachedToken ?: return null
        if (monotonicNowMillis() >= tokenExpiresAtElapsedMillis) {
            clearToken()
            return null
        }
        return token
    }

    override fun clearToken() {
        cachedToken = null
        tokenExpiresAtElapsedMillis = 0L
    }

    override suspend fun disconnect() = withContext(Dispatchers.IO) {
        val tokenToRevoke = cachedToken
        clearToken()
        if (!tokenToRevoke.isNullOrBlank()) {
            // Best-effort OAuth revocation; never log the token or response payload.
            runCatching {
                val body = FormBody.Builder()
                    .add("token", tokenToRevoke)
                    .build()
                val req = Request.Builder()
                    .url(OAUTH_REVOKE_URL)
                    .post(body)
                    .build()
                revokeHttpClient.newCall(req).execute().close()
            }
        }
    }

    private fun storeTokenInMemory(token: String) {
        cachedToken = token
        tokenExpiresAtElapsedMillis = monotonicNowMillis() + DEFAULT_TOKEN_TTL_MILLIS
    }

    private fun mapFailureOutcome(error: Exception): DriveAuthOutcome = when (error) {
        is ApiException -> when (error.statusCode) {
            7 -> DriveAuthOutcome.NetworkUnavailable("Network unavailable. Check your connection and try again.")
            4, 6 -> DriveAuthOutcome.Revoked("Google Drive access was revoked or requires sign-in.")
            12501 -> DriveAuthOutcome.Failed("Google authorization was cancelled.")
            10 -> DriveAuthOutcome.Failed("Google OAuth configuration error. Verify package name, SHA-1, and Drive API setup.")
            else -> DriveAuthOutcome.Failed("Google authorization failed (code ${error.statusCode}).")
        }
        else -> DriveAuthOutcome.Failed("Google authorization could not be completed.")
    }

    companion object {
        private const val OAUTH_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
        private const val DEFAULT_TOKEN_TTL_MILLIS = 50L * 60L * 1000L // 50-minute conservative window
    }
}
