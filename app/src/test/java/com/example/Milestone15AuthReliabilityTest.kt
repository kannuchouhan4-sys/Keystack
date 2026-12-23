package com.example

import com.example.auth.AuthAccountUser
import com.example.auth.AuthError
import com.example.auth.AuthErrorKind
import com.example.auth.AuthMessages
import com.example.auth.AuthOtpMode
import com.example.auth.AuthRepository
import com.example.auth.AuthResult
import com.example.auth.AuthSafeLogger
import com.example.auth.AuthSession
import com.example.auth.InMemorySessionStore
import com.example.auth.OkHttpSupabaseAuthApiClient
import com.example.auth.OtpDeliveryState
import com.example.auth.SupabaseAuthApiClient
import com.example.auth.SupabaseAuthConfig
import com.example.auth.SupabaseAuthRepository
import com.example.viewmodel.AuthViewModel
import com.example.viewmodel.IntegrationBannerKind
import java.io.EOFException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Milestone 15 regression suite verifying authentication reliability, OTP delivery uncertainty
 * semantics, non-fabricated rate-limit durations, state-machine transitions, manual OTP entry
 * after ambiguous delivery, and duplicate-send prevention.
 *
 * NOTE: Uses mocked OkHttp interceptors and fake repositories — does NOT prove live email delivery.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone15AuthReliabilityTest {

    private val validConfig = SupabaseAuthConfig(
        projectUrl = "https://example-project.supabase.co",
        anonKey = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiIsImlzcyI6InN1cGFiYXNlIn0.publicTestSignature123456",
        defaultResendCooldownSeconds = 60
    )

    private fun buildMockClient(
        handler: (okhttp3.Request) -> Response
    ): OkHttpSupabaseAuthApiClient {
        val okHttp = OkHttpClient.Builder()
            .addInterceptor { chain -> handler(chain.request()) }
            .build()
        return OkHttpSupabaseAuthApiClient(config = validConfig, httpClient = okHttp)
    }

    private fun jsonResponse(
        request: okhttp3.Request,
        code: Int,
        body: String,
        retryAfter: String? = null
    ): Response = Response.Builder()
        .request(request)
        .protocol(Protocol.HTTP_1_1)
        .code(code)
        .message("Mock")
        .apply {
            if (retryAfter != null) header("Retry-After", retryAfter)
        }
        .body(body.toResponseBody("application/json".toMediaType()))
        .build()

    private class FakeApiClient : SupabaseAuthApiClient {
        val otpCallCount = AtomicInteger(0)
        val emailChangeCallCount = AtomicInteger(0)
        var otpGate: CompletableDeferred<Unit>? = null
        var requestOtpHandler: suspend (String, Boolean) -> AuthResult<Int?> = { _, _ -> AuthResult.Success(60) }
        var verifyOtpHandler: suspend (String, String) -> AuthResult<AuthSession> = { email, _ ->
            AuthResult.Success(
                AuthSession(
                    accessToken = "header.payload.accessTok12345",
                    refreshToken = "refresh_tok_12345",
                    expiresAtEpochSeconds = 1_900_000_000L,
                    user = AuthAccountUser("usr_m15", email, true, "2026-12-23T00:00:00Z")
                )
            )
        }
        var requestEmailChangeHandler: suspend (String, String) -> AuthResult<Int?> = { _, _ -> AuthResult.Success(60) }

        override suspend fun requestEmailOtp(email: String, createUser: Boolean): AuthResult<Int?> {
            otpCallCount.incrementAndGet()
            otpGate?.await()
            return requestOtpHandler(email, createUser)
        }

        override suspend fun verifyEmailOtp(email: String, token: String): AuthResult<AuthSession> =
            verifyOtpHandler(email, token)

        override suspend fun refreshSession(refreshToken: String): AuthResult<AuthSession> =
            AuthResult.Failure(AuthError(AuthErrorKind.REFRESH_FAILED, "Expired"))

        override suspend fun fetchUser(accessToken: String): AuthResult<AuthAccountUser> =
            AuthResult.Success(AuthAccountUser("usr_m15", "user@example.com", true, "2026-12-23T00:00:00Z"))

        override suspend fun requestEmailChange(accessToken: String, newEmail: String): AuthResult<Int?> {
            emailChangeCallCount.incrementAndGet()
            return requestEmailChangeHandler(accessToken, newEmail)
        }

        override suspend fun signOut(accessToken: String): AuthResult<Unit> = AuthResult.Success(Unit)
    }

    @Test
    fun apiClientMapsHttp504DownstreamTimeoutToDeliveryUncertain() = runBlocking {
        val client = buildMockClient { req ->
            jsonResponse(
                req,
                504,
                """{"error":{"code":"downstream_timeout","message":"Downstream email service timed out before confirming delivery.","uncertain":true}}"""
            )
        }

        val result = client.requestEmailOtp("person@example.com", createUser = true)
        assertTrue(result is AuthResult.Failure)
        val err = (result as AuthResult.Failure).error
        assertEquals(AuthErrorKind.DELIVERY_UNCERTAIN, err.kind)
        assertTrue(err.uncertain)
        assertEquals(AuthMessages.DELIVERY_UNCERTAIN, err.message)
    }

    @Test
    fun apiClientMapsHttp502And409UncertainAndHookDeadlineToDeliveryUncertain() = runBlocking {
        val cases = listOf(
            Triple(502, """{"error":{"code":"downstream_network_error","uncertain":true}}""", "502 network"),
            Triple(408, """{"msg":"Request Timeout"}""", "408 timeout"),
            Triple(409, """{"error":{"code":"webhook_uncertain","uncertain":true}}""", "409 uncertain"),
            Triple(409, """{"error":{"code":"webhook_in_progress","uncertain":true}}""", "409 in_progress"),
            Triple(422, """{"msg":"Failed to reach hook within maximum time of 5.000000 seconds"}""", "422 hook 5s"),
            Triple(500, """{"error_code":"unexpected_failure","msg":"Unexpected failure"}""", "500 unexpected"),
            Triple(500, """{"msg":"Error running hook URI: timeout"}""", "500 hook timeout"),
            Triple(422, """{"msg":"unexpected status code returned from hook: 504"}""", "422 wrapped 504"),
            Triple(500, "", "500 blank body")
        )

        for ((status, body, label) in cases) {
            val client = buildMockClient { req -> jsonResponse(req, status, body) }
            val result = client.requestEmailOtp("person@example.com", createUser = false)
            assertTrue(label, result is AuthResult.Failure)
            val err = (result as AuthResult.Failure).error
            assertEquals(label, AuthErrorKind.DELIVERY_UNCERTAIN, err.kind)
            assertTrue(label, err.uncertain)
            assertEquals(label, AuthMessages.DELIVERY_UNCERTAIN, err.message)
        }
    }

    @Test
    fun apiClientDistinguishesSocketTimeoutOnOtpRequestVsVerifyVsConnectFailure() = runBlocking {
        val readTimeoutClient = buildMockClient { _ -> throw SocketTimeoutException("read timed out") }
        val otpTimeout = readTimeoutClient.requestEmailOtp("person@example.com", createUser = true)
        assertEquals(AuthErrorKind.DELIVERY_UNCERTAIN, (otpTimeout as AuthResult.Failure).error.kind)
        assertTrue(otpTimeout.error.uncertain)

        val eofClient = buildMockClient { _ -> throw EOFException("unexpected end of stream") }
        val otpEof = eofClient.requestEmailOtp("person@example.com", createUser = true)
        assertEquals(AuthErrorKind.DELIVERY_UNCERTAIN, (otpEof as AuthResult.Failure).error.kind)
        assertTrue(otpEof.error.uncertain)

        val verifyTimeout = readTimeoutClient.verifyEmailOtp("person@example.com", "123456")
        assertEquals(AuthErrorKind.NETWORK_UNAVAILABLE, (verifyTimeout as AuthResult.Failure).error.kind)

        val connectFailClient = buildMockClient { _ -> throw ConnectException("unreachable") }
        val connectErr = connectFailClient.requestEmailOtp("person@example.com", createUser = true)
        assertEquals(AuthErrorKind.NETWORK_UNAVAILABLE, (connectErr as AuthResult.Failure).error.kind)
    }

    @Test
    fun apiClientKeepsConfirmed503AsServiceUnavailable() = runBlocking {
        val cases = listOf(
            Triple(503, """{"msg":"Database temporarily unavailable"}""", AuthErrorKind.SERVICE_UNAVAILABLE),
            Triple(500, """{"error":{"code":"server_misconfigured","message":"Email hook is not configured."}}""", AuthErrorKind.SERVICE_UNAVAILABLE),
            Triple(422, """{"msg":"unexpected status code returned from hook: 400"}""", AuthErrorKind.UNKNOWN)
        )
        for ((status, body, expectedKind) in cases) {
            val client = buildMockClient { req -> jsonResponse(req, status, body) }
            val result = client.requestEmailOtp("person@example.com", createUser = false)
            val err = (result as AuthResult.Failure).error
            assertEquals("status=$status body=$body", expectedKind, err.kind)
            assertFalse("status=$status body=$body", err.uncertain)
        }
    }

    @Test
    fun apiClientDoesNotFabricateRetryAfterWhenServerOmitsDuration() = runBlocking {
        val withoutHint = buildMockClient { req ->
            jsonResponse(req, 429, """{"msg":"Too many requests"}""")
        }
        val noDuration = withoutHint.requestEmailOtp("person@example.com", createUser = false)
        val noDurErr = (noDuration as AuthResult.Failure).error
        assertEquals(AuthErrorKind.RATE_LIMITED, noDurErr.kind)
        assertNull(noDurErr.retryAfterSeconds)
        assertEquals(AuthMessages.RATE_LIMITED_UNKNOWN_DURATION, noDurErr.message)

        val withHeader = buildMockClient { req ->
            jsonResponse(req, 429, """{"msg":"Rate limit exceeded"}""", retryAfter = "42")
        }
        val headerErr = (withHeader.requestEmailOtp("person@example.com", createUser = false) as AuthResult.Failure).error
        assertEquals(AuthErrorKind.RATE_LIMITED, headerErr.kind)
        assertEquals(42, headerErr.retryAfterSeconds)

        val withHint = buildMockClient { req ->
            jsonResponse(req, 429, """{"msg":"For security purposes, you can only request this after 25 seconds."}""")
        }
        val hintErr = (withHint.requestEmailOtp("person@example.com", createUser = false) as AuthResult.Failure).error
        assertEquals(AuthErrorKind.RATE_LIMITED, hintErr.kind)
        assertEquals(25, hintErr.retryAfterSeconds)
    }

    @Test
    fun repositoryNeverAutoRetriesUncertainAndLogsRedactedEvent() = runBlocking {
        val api = FakeApiClient().apply {
            requestOtpHandler = { _, _ ->
                AuthResult.Failure(
                    AuthError(
                        kind = AuthErrorKind.DELIVERY_UNCERTAIN,
                        message = AuthMessages.DELIVERY_UNCERTAIN,
                        uncertain = true
                    )
                )
            }
        }
        val loggedEvents = mutableListOf<Pair<String, String>>()
        val repo = SupabaseAuthRepository(
            config = validConfig,
            apiClient = api,
            sessionStore = InMemorySessionStore(),
            nowEpochSeconds = { 1_700_000_000L },
            logger = AuthSafeLogger { event, detail -> loggedEvents += event to detail }
        )

        val result = repo.requestOtp("vault.user@example.com", AuthOtpMode.REGISTER, termsAccepted = true)
        assertEquals(AuthErrorKind.DELIVERY_UNCERTAIN, (result as AuthResult.Failure).error.kind)
        assertEquals(1, api.otpCallCount.get())
        assertTrue(loggedEvents.any { it.first == "otp_request_uncertain" })
        assertTrue(loggedEvents.none { it.second.contains("vault.user@example.com") })
    }

    @Test
    fun repositoryBlocksConcurrentDuplicateOtpRequests() = runBlocking {
        val gate = CompletableDeferred<Unit>()
        val api = FakeApiClient().apply { otpGate = gate }
        val repo = SupabaseAuthRepository(
            config = validConfig,
            apiClient = api,
            sessionStore = InMemorySessionStore(),
            nowEpochSeconds = { 1_700_000_000L }
        )

        val first = async { repo.requestOtp("user@example.com", AuthOtpMode.LOGIN) }
        delay(25L)
        val duplicate = repo.requestOtp("user@example.com", AuthOtpMode.LOGIN)
        gate.complete(Unit)
        val firstResult = first.await()

        assertTrue(firstResult is AuthResult.Success)
        assertEquals(AuthErrorKind.DUPLICATE_REQUEST, (duplicate as AuthResult.Failure).error.kind)
        assertEquals(1, api.otpCallCount.get())
    }

    @Test
    fun viewModelConfirmedDeliveryOpensOtpScreen() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        try {
            val api = FakeApiClient()
            val repo = SupabaseAuthRepository(
                config = validConfig,
                apiClient = api,
                sessionStore = InMemorySessionStore(),
                nowEpochSeconds = { 1_700_000_000L }
            )
            val vm = AuthViewModel(repo)
            vm.startFlow(AuthOtpMode.REGISTER)
            vm.onEmailChange("newuser@example.com")
            vm.onTermsAcceptedChange(true)

            var navigated = false
            vm.requestOtpCode(onDispatched = { navigated = true })
            advanceUntilIdle()

            assertTrue(navigated)
            assertEquals(1, api.otpCallCount.get())
            assertTrue(vm.uiState.value.otpDeliveryState is OtpDeliveryState.OtpSent)
            assertFalse(vm.uiState.value.isOtpDeliveryUncertain)
            assertEquals("newuser@example.com", vm.uiState.value.email)
            assertEquals(AuthOtpMode.REGISTER, vm.uiState.value.activeMode)
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun viewModelTransitionsDeliveryUncertainToManualOtpEntryAndAuthenticated() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        try {
            var failNextVerify = true
            val api = FakeApiClient().apply {
                requestOtpHandler = { _, _ ->
                    AuthResult.Failure(
                        AuthError(
                            kind = AuthErrorKind.DELIVERY_UNCERTAIN,
                            message = AuthMessages.DELIVERY_UNCERTAIN,
                            uncertain = true
                        )
                    )
                }
                verifyOtpHandler = { email, _ ->
                    if (failNextVerify) {
                        AuthResult.Failure(
                            AuthError(
                                kind = AuthErrorKind.INVALID_OTP,
                                message = "Invalid verification code. Double-check the 6 digits and try again."
                            )
                        )
                    } else {
                        AuthResult.Success(
                            AuthSession(
                                accessToken = "header.payload.accessTok12345",
                                refreshToken = "refresh_tok_12345",
                                expiresAtEpochSeconds = 1_900_000_000L,
                                user = AuthAccountUser("usr_m15", email, true, "2026-12-23T00:00:00Z")
                            )
                        )
                    }
                }
            }
            val repo = SupabaseAuthRepository(
                config = validConfig,
                apiClient = api,
                sessionStore = InMemorySessionStore(),
                nowEpochSeconds = { 1_700_000_000L }
            )
            val vm = AuthViewModel(repo)
            vm.startFlow(AuthOtpMode.REGISTER)
            vm.onEmailChange("user@example.com")
            vm.onTermsAcceptedChange(true)

            var navigated = false
            vm.requestOtpCode(onDispatched = { navigated = true })
            advanceUntilIdle()

            // Auto-navigates to OTP screen with exact non-blocking uncertainty notice & no retry.
            assertTrue(navigated)
            assertEquals("user@example.com", vm.uiState.value.email)
            assertEquals(AuthOtpMode.REGISTER, vm.uiState.value.activeMode)
            assertTrue(vm.uiState.value.isOtpDeliveryUncertain)
            assertTrue(vm.uiState.value.otpDeliveryState is OtpDeliveryState.DeliveryUncertain)
            assertEquals(IntegrationBannerKind.WARNING, vm.uiState.value.emailBanner?.kind)
            assertEquals(IntegrationBannerKind.WARNING, vm.uiState.value.otpBanner?.kind)
            assertEquals(AuthMessages.DELIVERY_UNCERTAIN, vm.uiState.value.otpBanner?.message)
            assertEquals(0, vm.uiState.value.resendSecondsRemaining)
            assertEquals(1, api.otpCallCount.get())

            // Re-emitting same email keeps uncertain warning; typing digits keeps banner visible.
            vm.onEmailChange("user@example.com")
            assertTrue(vm.uiState.value.isOtpDeliveryUncertain)

            vm.prepareManualOtpEntry()
            assertEquals(IntegrationBannerKind.WARNING, vm.uiState.value.otpBanner?.kind)
            assertEquals(AuthMessages.DELIVERY_UNCERTAIN, vm.uiState.value.otpBanner?.message)

            // Rejects non-6-digit OTP without calling API.
            vm.onOtpChange("12345")
            assertEquals(IntegrationBannerKind.WARNING, vm.uiState.value.otpBanner?.kind)
            vm.verifyOtpCode(onVerified = { _, _ -> })
            assertTrue(vm.uiState.value.otpError != null)

            // Failed verification shows actual error without destroying pending email/mode/uncertainty.
            vm.onOtpChange("000000")
            assertEquals(IntegrationBannerKind.WARNING, vm.uiState.value.otpBanner?.kind)
            vm.verifyOtpCode(onVerified = { _, _ -> })
            advanceUntilIdle()

            assertEquals("Invalid verification code. Double-check the 6 digits and try again.", vm.uiState.value.otpError)
            assertEquals("user@example.com", vm.uiState.value.email)
            assertEquals(AuthOtpMode.REGISTER, vm.uiState.value.activeMode)
            assertTrue(vm.uiState.value.isOtpDeliveryUncertain)
            assertEquals(IntegrationBannerKind.WARNING, vm.uiState.value.otpBanner?.kind)
            assertEquals(1, api.otpCallCount.get())

            // Valid 6-digit OTP verifies, completes auth, and clears raw OTP from memory.
            failNextVerify = false
            var verifiedUser: AuthAccountUser? = null
            var verifiedMode: AuthOtpMode? = null
            vm.onOtpChange("654321")
            vm.verifyOtpCode(onVerified = { u, m ->
                verifiedUser = u
                verifiedMode = m
            })
            advanceUntilIdle()

            assertEquals("user@example.com", verifiedUser?.email)
            assertEquals(AuthOtpMode.REGISTER, verifiedMode)
            assertTrue(vm.uiState.value.otpDeliveryState is OtpDeliveryState.Authenticated)
            assertEquals("", vm.uiState.value.otpCode)
            assertFalse(vm.uiState.value.isOtpDeliveryUncertain)
            assertEquals(1, api.otpCallCount.get())
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun viewModelDoesNotStartFakeCountdownOnUnknownRateLimitAndPreservesActiveCountdown() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        try {
            val api = FakeApiClient().apply {
                requestOtpHandler = { _, _ ->
                    AuthResult.Failure(
                        AuthError(
                            kind = AuthErrorKind.RATE_LIMITED,
                            message = AuthMessages.RATE_LIMITED_UNKNOWN_DURATION,
                            retryAfterSeconds = null
                        )
                    )
                }
            }
            val repo = SupabaseAuthRepository(
                config = validConfig,
                apiClient = api,
                sessionStore = InMemorySessionStore(),
                nowEpochSeconds = { 1_700_000_000L }
            )
            val vm = AuthViewModel(repo)
            vm.startFlow(AuthOtpMode.LOGIN)
            vm.onEmailChange("user@example.com")
            var navigated = false
            vm.requestOtpCode(onDispatched = { navigated = true })
            advanceUntilIdle()

            assertFalse(navigated)
            assertTrue(vm.uiState.value.otpDeliveryState is OtpDeliveryState.RateLimited)
            assertEquals(0, vm.uiState.value.resendSecondsRemaining)
            assertNull((vm.uiState.value.otpDeliveryState as OtpDeliveryState.RateLimited).retryAfterSeconds)

            // Navigating back via changeEmail must not clear an active countdown.
            vm.startResendCountdown(30)
            runCurrent()
            vm.changeEmail()
            assertEquals(30, vm.uiState.value.resendSecondsRemaining)
            vm.clearOtp()
            assertEquals(0, vm.uiState.value.resendSecondsRemaining)
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun viewModelEmailChangeHandlesDeliveryUncertainAndManualEntry() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        try {
            val api = FakeApiClient().apply {
                requestEmailChangeHandler = { _, _ ->
                    AuthResult.Failure(
                        AuthError(
                            kind = AuthErrorKind.DELIVERY_UNCERTAIN,
                            message = AuthMessages.DELIVERY_UNCERTAIN,
                            uncertain = true
                        )
                    )
                }
            }
            val sessionStore = InMemorySessionStore().apply {
                save(
                    AuthSession(
                        accessToken = "header.payload.tok12345",
                        refreshToken = "ref_12345",
                        expiresAtEpochSeconds = 1_900_000_000L,
                        user = AuthAccountUser("usr_m15", "old@example.com", true, "2026-12-23T00:00:00Z")
                    )
                )
            }
            val repo = SupabaseAuthRepository(
                config = validConfig,
                apiClient = api,
                sessionStore = sessionStore,
                nowEpochSeconds = { 1_700_000_000L }
            )
            repo.restoreSession()

            val vm = AuthViewModel(repo)
            vm.onPendingEmailChangeInput("new@example.com")
            var navigated = false
            vm.requestEmailChange(onDispatched = { navigated = true })
            advanceUntilIdle()

            assertTrue(navigated)
            assertTrue(vm.uiState.value.isEmailChangeDeliveryUncertain)
            assertEquals(IntegrationBannerKind.WARNING, vm.uiState.value.emailChangeBanner?.kind)
            assertEquals(IntegrationBannerKind.WARNING, vm.uiState.value.emailChangeOtpBanner?.kind)
            assertEquals(AuthMessages.DELIVERY_UNCERTAIN, vm.uiState.value.emailChangeOtpBanner?.message)
            assertEquals(1, api.emailChangeCallCount.get())

            // Typing a digit preserves uncertainty notice.
            vm.onEmailChangeOtpChange("12")
            assertEquals(IntegrationBannerKind.WARNING, vm.uiState.value.emailChangeOtpBanner?.kind)

            vm.prepareManualEmailChangeOtpEntry()
            assertEquals(IntegrationBannerKind.WARNING, vm.uiState.value.emailChangeOtpBanner?.kind)
            assertEquals(AuthMessages.DELIVERY_UNCERTAIN, vm.uiState.value.emailChangeOtpBanner?.message)

            // Blank email resend guard prevents unnecessary API call.
            vm.onPendingEmailChangeInput("")
            vm.resendEmailChangeOtp()
            advanceUntilIdle()
            assertEquals(1, api.emailChangeCallCount.get())
            assertTrue(vm.uiState.value.emailChangeOtpError != null)
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun viewModelResendOtpRejectsBlankEmail() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        try {
            val api = FakeApiClient()
            val repo = SupabaseAuthRepository(
                config = validConfig,
                apiClient = api,
                sessionStore = InMemorySessionStore()
            )
            val vm = AuthViewModel(repo)
            vm.startFlow(AuthOtpMode.LOGIN)
            vm.resendOtpCode()
            advanceUntilIdle()

            assertEquals(0, api.otpCallCount.get())
            assertTrue(vm.uiState.value.otpError != null)
        } finally {
            Dispatchers.resetMain()
        }
    }
}
