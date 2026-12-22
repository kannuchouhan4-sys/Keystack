package com.example

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.auth.AccountSessionState
import com.example.auth.AuthAccountUser
import com.example.auth.AuthError
import com.example.auth.AuthErrorKind
import com.example.auth.AuthOtpMode
import com.example.auth.AuthResult
import com.example.auth.AuthSafeLogger
import com.example.auth.AuthSession
import com.example.auth.InMemorySessionStore
import com.example.auth.KeystoreEncryptedSessionStore
import com.example.auth.RedactingAuthLogFilter
import com.example.auth.SessionRestoreResult
import com.example.auth.SupabaseAuthApiClient
import com.example.auth.SupabaseAuthConfig
import com.example.auth.SupabaseAuthRepository
import com.example.data.local.KeyStackDatabase
import com.example.domain.auth.ProfileAuthRepository
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.vault.CredentialCategory
import com.example.domain.vault.CredentialDraft
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentType
import com.example.domain.vault.EncryptedCredentialRepository
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.security.JceMasterKeyCipher
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import java.io.File
import java.nio.charset.StandardCharsets
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Milestone 8 regression suite verifying all 23 Supabase Email OTP authentication,
 * encrypted session persistence, offline independence, and redaction guarantees.
 *
 * NOTE: These unit tests use mocked Supabase responses — they do NOT prove live email delivery.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone8SupabaseAuthTest {

    private val createdDirs = mutableListOf<File>()
    private val openDbs = mutableListOf<KeyStackDatabase>()

    @After
    fun cleanup() {
        openDbs.forEach { runCatching { it.close() } }
        createdDirs.forEach { runCatching { it.deleteRecursively() } }
    }

    private val validConfig = SupabaseAuthConfig(
        projectUrl = "https://example-project.supabase.co",
        // Base64URL({"alg":"HS256","typ":"JWT"}).Base64URL({"role":"anon","iss":"supabase"}).sig
        anonKey = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiIsImlzcyI6InN1cGFiYXNlIn0.publicTestSignature123456",
        defaultResendCooldownSeconds = 60
    )

    private class FakeSupabaseAuthApiClient : SupabaseAuthApiClient {
        var lastOtpEmail: String? = null
        var lastOtpCreateUser: Boolean? = null
        var otpRequestCount: Int = 0
        var otpRequestGate: CompletableDeferred<Unit>? = null
        var requestOtpHandler: suspend (String, Boolean) -> AuthResult<Int?> = { _, _ -> AuthResult.Success(60) }
        var verifyOtpHandler: suspend (String, String) -> AuthResult<AuthSession> = { email, _ ->
            AuthResult.Success(
                AuthSession(
                    accessToken = "header.payload.signatureAccessToken12345",
                    refreshToken = "refresh_secret_token_987654321",
                    expiresAtEpochSeconds = 1_900_000_000L,
                    user = AuthAccountUser(
                        userId = "usr_123",
                        email = email,
                        emailVerified = true,
                        emailConfirmedAt = "2026-12-21T00:00:00Z"
                    )
                )
            )
        }
        var refreshHandler: suspend (String) -> AuthResult<AuthSession> = { _ ->
            AuthResult.Failure(AuthError(AuthErrorKind.REFRESH_FAILED, "Expired refresh token"))
        }
        var fetchUserHandler: suspend (String) -> AuthResult<AuthAccountUser> = { _ ->
            AuthResult.Success(
                AuthAccountUser("usr_123", "user@example.com", true, "2026-12-21T00:00:00Z")
            )
        }
        var signOutCount: Int = 0
        var signOutHandler: suspend (String) -> AuthResult<Unit> = { AuthResult.Success(Unit) }

        override suspend fun requestEmailOtp(email: String, createUser: Boolean): AuthResult<Int?> {
            otpRequestCount++
            lastOtpEmail = email
            lastOtpCreateUser = createUser
            otpRequestGate?.await()
            return requestOtpHandler(email, createUser)
        }

        override suspend fun verifyEmailOtp(email: String, token: String): AuthResult<AuthSession> =
            verifyOtpHandler(email, token)

        override suspend fun refreshSession(refreshToken: String): AuthResult<AuthSession> =
            refreshHandler(refreshToken)

        override suspend fun fetchUser(accessToken: String): AuthResult<AuthAccountUser> =
            fetchUserHandler(accessToken)

        override suspend fun signOut(accessToken: String): AuthResult<Unit> {
            signOutCount++
            return signOutHandler(accessToken)
        }
    }

    private fun createTempDir(name: String): File {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        return File(ctx.cacheDir, "${name}_${System.nanoTime()}").apply {
            mkdirs()
            createdDirs += this
        }
    }

    private fun createLocalVaultStack(): Triple<ProfileAuthRepository, EncryptedDocumentRepository, EncryptedCredentialRepository> {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val root = createTempDir("m8_vault")
        val db = Room.inMemoryDatabaseBuilder(ctx, KeyStackDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        openDbs += db
        val keyManager = ProfileKeyManager(db.profileDao(), JceMasterKeyCipher())
        val authRepo = ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS
        )
        val docRepo = EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            keyManager = keyManager,
            vaultRootDir = File(root, "encrypted_vault"),
            viewerCacheDir = File(root, "viewer_cache"),
            onDeleteBiometricKey = { com.example.security.BiometricKeyDeletionResult.AlreadyAbsent },
            journalDirectorySyncer = {}
        )
        val credRepo = EncryptedCredentialRepository(
            credentialDao = db.credentialDao(),
            keyManager = keyManager
        )
        return Triple(authRepo, docRepo, credRepo)
    }

    private val sampleDetails = RegisteredProfileDetails(
        firstName = "Aarav",
        lastName = "Mehta",
        email = "aarav@example.com",
        countryCode = "+91",
        mobileNumber = "9876543210",
        dateOfBirthMillis = 900_000_000_000L,
        gender = "Male",
        photoUriString = null,
        securityMethod = ProfileSecurityMethod.PIN
    )

    // 1. Valid registration request
    @Test
    fun test01_validRegistrationRequestSendsCreateUserTrue() = runBlocking {
        val api = FakeSupabaseAuthApiClient()
        val repo = SupabaseAuthRepository(validConfig, api, InMemorySessionStore(), nowEpochSeconds = { 1_700_000_000L })

        val result = repo.requestOtp("Aarav@Example.com", AuthOtpMode.REGISTER, termsAccepted = true)
        assertTrue(result is AuthResult.Success)
        assertEquals("aarav@example.com", api.lastOtpEmail)
        assertEquals(true, api.lastOtpCreateUser)
        assertEquals("a•••v@example.com", (result as AuthResult.Success).value.maskedEmail)
    }

    // 2. Invalid email
    @Test
    fun test02_invalidEmailRejectedBeforeNetworkCall() = runBlocking {
        val api = FakeSupabaseAuthApiClient()
        val repo = SupabaseAuthRepository(validConfig, api, InMemorySessionStore())

        val result = repo.requestOtp("not-an-email", AuthOtpMode.REGISTER, termsAccepted = true)
        assertTrue(result is AuthResult.Failure)
        assertEquals(AuthErrorKind.INVALID_EMAIL, (result as AuthResult.Failure).error.kind)
        assertEquals(0, api.otpRequestCount)
    }

    // 3. OTP request failure
    @Test
    fun test03_otpRequestFailurePropagatesCleanError() = runBlocking {
        val api = FakeSupabaseAuthApiClient().apply {
            requestOtpHandler = { _, _ ->
                AuthResult.Failure(AuthError(AuthErrorKind.SERVICE_UNAVAILABLE, "Mail provider error"))
            }
        }
        val repo = SupabaseAuthRepository(validConfig, api, InMemorySessionStore())

        val result = repo.requestOtp("user@example.com", AuthOtpMode.REGISTER, termsAccepted = true)
        assertTrue(result is AuthResult.Failure)
        assertEquals(AuthErrorKind.SERVICE_UNAVAILABLE, (result as AuthResult.Failure).error.kind)
    }

    // 4. Successful OTP verification
    @Test
    fun test04_successfulOtpVerificationPersistsEncryptedSession() = runBlocking {
        val root = createTempDir("m8_session")
        val sessionFile = File(root, "supabase_session.enc")
        val store = KeystoreEncryptedSessionStore(sessionFile, JceMasterKeyCipher())
        val api = FakeSupabaseAuthApiClient()
        val repo = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })

        val result = repo.verifyOtp("user@example.com", "482910", AuthOtpMode.REGISTER)
        assertTrue(result is AuthResult.Success)
        assertTrue(sessionFile.exists())

        val rawText = sessionFile.readText(StandardCharsets.UTF_8)
        assertFalse(rawText.contains("signatureAccessToken12345"))
        assertFalse(rawText.contains("refresh_secret_token_987654321"))
        assertFalse(rawText.contains("482910"))

        val loaded = store.load()
        assertNotNull(loaded)
        assertEquals("usr_123", loaded?.user?.userId)
        assertEquals(true, loaded?.user?.emailVerified)
    }

    // 5. Incorrect OTP
    @Test
    fun test05_incorrectOtpReturnsInvalidOtpWithoutCreatingSession() = runBlocking {
        val store = InMemorySessionStore()
        val api = FakeSupabaseAuthApiClient().apply {
            verifyOtpHandler = { _, _ ->
                AuthResult.Failure(AuthError(AuthErrorKind.INVALID_OTP, "Invalid verification code."))
            }
        }
        val repo = SupabaseAuthRepository(validConfig, api, store)

        val result = repo.verifyOtp("user@example.com", "000000", AuthOtpMode.LOGIN)
        assertTrue(result is AuthResult.Failure)
        assertEquals(AuthErrorKind.INVALID_OTP, (result as AuthResult.Failure).error.kind)
        assertNull(store.load())
        assertNull(repo.currentUser)
    }

    // 6. Expired OTP
    @Test
    fun test06_expiredOtpReturnsExpiredKind() = runBlocking {
        val api = FakeSupabaseAuthApiClient().apply {
            verifyOtpHandler = { _, _ ->
                AuthResult.Failure(AuthError(AuthErrorKind.EXPIRED_OTP, "Code expired."))
            }
        }
        val repo = SupabaseAuthRepository(validConfig, api, InMemorySessionStore())

        val result = repo.verifyOtp("user@example.com", "123456", AuthOtpMode.LOGIN)
        assertTrue(result is AuthResult.Failure)
        assertEquals(AuthErrorKind.EXPIRED_OTP, (result as AuthResult.Failure).error.kind)
    }

    // 7. Resend cooldown
    @Test
    fun test07_resendCooldownBlocksPrematureRequests() = runBlocking {
        var now = 1_700_000_000L
        val api = FakeSupabaseAuthApiClient()
        val repo = SupabaseAuthRepository(validConfig, api, InMemorySessionStore(), nowEpochSeconds = { now })

        val first = repo.requestOtp("user@example.com", AuthOtpMode.LOGIN)
        assertTrue(first is AuthResult.Success)
        now += 20L
        val second = repo.requestOtp("user@example.com", AuthOtpMode.LOGIN)
        assertTrue(second is AuthResult.Failure)
        assertEquals(AuthErrorKind.RATE_LIMITED, (second as AuthResult.Failure).error.kind)
        assertEquals(40, second.error.retryAfterSeconds)

        now += 41L
        val third = repo.requestOtp("user@example.com", AuthOtpMode.LOGIN)
        assertTrue(third is AuthResult.Success)
        assertEquals(2, api.otpRequestCount)
    }

    // 8. Duplicate OTP requests
    @Test
    fun test08_duplicateInFlightOtpRequestIsBlocked() = runBlocking {
        val gate = CompletableDeferred<Unit>()
        val api = FakeSupabaseAuthApiClient().apply { otpRequestGate = gate }
        val repo = SupabaseAuthRepository(validConfig, api, InMemorySessionStore())

        val first = async { repo.requestOtp("user@example.com", AuthOtpMode.LOGIN) }
        delay(50)
        val duplicate = repo.requestOtp("user@example.com", AuthOtpMode.LOGIN)
        assertTrue(duplicate is AuthResult.Failure)
        assertEquals(AuthErrorKind.DUPLICATE_REQUEST, (duplicate as AuthResult.Failure).error.kind)
        gate.complete(Unit)
        assertTrue(first.await() is AuthResult.Success)
        assertEquals(1, api.otpRequestCount)
    }

    // 9. Existing-account login
    @Test
    fun test09_existingAccountLoginUsesCreateUserFalse() = runBlocking {
        val api = FakeSupabaseAuthApiClient()
        val repo = SupabaseAuthRepository(validConfig, api, InMemorySessionStore())

        val result = repo.requestOtp("existing@example.com", AuthOtpMode.LOGIN)
        assertTrue(result is AuthResult.Success)
        assertEquals(false, api.lastOtpCreateUser)
    }

    // 10. Login must not create an account
    @Test
    fun test10_loginRejectsUnregisteredAccountWithoutCreatingIt() = runBlocking {
        val api = FakeSupabaseAuthApiClient().apply {
            requestOtpHandler = { _, createUser ->
                assertFalse("Login MUST pass create_user=false", createUser)
                AuthResult.Failure(
                    AuthError(
                        AuthErrorKind.ACCOUNT_NOT_AVAILABLE,
                        "Unable to send a sign-in code for this email."
                    )
                )
            }
        }
        val repo = SupabaseAuthRepository(validConfig, api, InMemorySessionStore())

        val result = repo.requestOtp("newuser@example.com", AuthOtpMode.LOGIN)
        assertTrue(result is AuthResult.Failure)
        assertEquals(AuthErrorKind.ACCOUNT_NOT_AVAILABLE, (result as AuthResult.Failure).error.kind)
    }

    // 11. Session restoration
    @Test
    fun test11_sessionRestorationValidatesAndRestoresUser() = runBlocking {
        val store = InMemorySessionStore().apply {
            save(
                AuthSession(
                    accessToken = "valid_access_token",
                    refreshToken = "valid_refresh_token",
                    expiresAtEpochSeconds = 1_800_000_000L,
                    user = AuthAccountUser("usr_1", "user@example.com", true)
                )
            )
        }
        val api = FakeSupabaseAuthApiClient()
        val repo = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })

        val result = repo.restoreSession()
        assertTrue(result is SessionRestoreResult.Restored)
        assertTrue(repo.currentSessionState is AccountSessionState.Authenticated)
    }

    // 12. Expired session
    @Test
    fun test12_expiredSessionRefreshesAutomatically() = runBlocking {
        val store = InMemorySessionStore().apply {
            save(
                AuthSession(
                    accessToken = "old_expired_token",
                    refreshToken = "valid_refresh_token",
                    expiresAtEpochSeconds = 1_699_999_990L,
                    user = AuthAccountUser("usr_1", "user@example.com", true)
                )
            )
        }
        val api = FakeSupabaseAuthApiClient().apply {
            refreshHandler = {
                AuthResult.Success(
                    AuthSession(
                        accessToken = "new_access_token",
                        refreshToken = "new_refresh_token",
                        expiresAtEpochSeconds = 1_700_003_600L,
                        user = AuthAccountUser("usr_1", "user@example.com", true)
                    )
                )
            }
        }
        val repo = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })

        val result = repo.restoreSession()
        assertTrue(result is SessionRestoreResult.Restored)
        assertEquals("new_access_token", store.load()?.accessToken)
    }

    // 13. Refresh failure
    @Test
    fun test13_refreshFailureClearsTokensAndReportsExpired() = runBlocking {
        val store = InMemorySessionStore().apply {
            save(
                AuthSession(
                    accessToken = "old_token",
                    refreshToken = "revoked_refresh_token",
                    expiresAtEpochSeconds = 1_699_999_000L,
                    user = AuthAccountUser("usr_1", "user@example.com", true)
                )
            )
        }
        val api = FakeSupabaseAuthApiClient().apply {
            refreshHandler = {
                AuthResult.Failure(AuthError(AuthErrorKind.REFRESH_FAILED, "Session expired."))
            }
        }
        val repo = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })

        val result = repo.restoreSession()
        assertTrue(result is SessionRestoreResult.Expired)
        assertNull(store.load())
        assertTrue(repo.currentSessionState is AccountSessionState.SessionExpired)
    }

    // 14. Logout
    @Test
    fun test14_logoutClearsMemoryAndEncryptedStore() = runBlocking {
        val store = InMemorySessionStore()
        val api = FakeSupabaseAuthApiClient()
        val repo = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })

        repo.verifyOtp("user@example.com", "654321", AuthOtpMode.LOGIN)
        assertNotNull(store.load())

        val out = repo.signOut()
        assertTrue(out is AuthResult.Success)
        assertEquals(1, api.signOutCount)
        assertNull(store.load())
        assertNull(repo.currentUser)
        assertEquals(AccountSessionState.SignedOut, repo.currentSessionState)
    }

    // 15. Network failure
    @Test
    fun test15_networkFailureHandledGracefully() = runBlocking {
        val api = FakeSupabaseAuthApiClient().apply {
            requestOtpHandler = { _, _ ->
                AuthResult.Failure(AuthError(AuthErrorKind.NETWORK_UNAVAILABLE, "No connection."))
            }
        }
        val repo = SupabaseAuthRepository(validConfig, api, InMemorySessionStore())

        val result = repo.requestOtp("user@example.com", AuthOtpMode.LOGIN)
        assertTrue(result is AuthResult.Failure)
        assertEquals(AuthErrorKind.NETWORK_UNAVAILABLE, (result as AuthResult.Failure).error.kind)
    }

    // 16. Supabase unavailable
    @Test
    fun test16_supabaseUnavailablePreservesOfflineSession() = runBlocking {
        val store = InMemorySessionStore().apply {
            save(
                AuthSession(
                    accessToken = "cached_token",
                    refreshToken = "cached_refresh",
                    expiresAtEpochSeconds = 1_800_000_000L,
                    user = AuthAccountUser("usr_1", "user@example.com", true)
                )
            )
        }
        val api = FakeSupabaseAuthApiClient().apply {
            fetchUserHandler = {
                AuthResult.Failure(AuthError(AuthErrorKind.SERVICE_UNAVAILABLE, "503 Service Unavailable"))
            }
        }
        val repo = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })

        val result = repo.restoreSession()
        assertTrue(result is SessionRestoreResult.UnavailableOffline)
        assertNotNull(store.load())
        val state = repo.currentSessionState as AccountSessionState.Authenticated
        assertTrue(state.isOffline)
    }

    // 17. Local vault remains accessible offline
    @Test
    fun test17_localVaultRemainsAccessibleOfflineWhenSupabaseUnreachable() = runBlocking {
        val (localAuth, _, _) = createLocalVaultStack()
        val reg = localAuth.registerProfile(sampleDetails, "482910".toCharArray()).getOrThrow()
        localAuth.lockAll()

        val api = FakeSupabaseAuthApiClient().apply {
            fetchUserHandler = {
                AuthResult.Failure(AuthError(AuthErrorKind.NETWORK_UNAVAILABLE, "Offline"))
            }
        }
        val supabaseRepo = SupabaseAuthRepository(validConfig, api, InMemorySessionStore())
        assertTrue(supabaseRepo.requestOtp("user@example.com", AuthOtpMode.LOGIN) is AuthResult.Success)
        // Even if Supabase cannot be reached, local PIN unlock succeeds offline.
        val unlock = localAuth.unlockWithSecret(reg.profileId, "482910".toCharArray())
        assertTrue(unlock is com.example.domain.auth.LocalUnlockResult.Unlocked)
    }

    // 18. Successful account login does not unlock local vault
    @Test
    fun test18_successfulAccountLoginDoesNotUnlockLocalVault() = runBlocking {
        val (localAuth, _, _) = createLocalVaultStack()
        val reg = localAuth.registerProfile(sampleDetails, "482910".toCharArray()).getOrThrow()
        localAuth.lockAll()
        assertFalse(localAuth.isProfileUnlocked(reg.profileId))

        val supabaseRepo = SupabaseAuthRepository(validConfig, FakeSupabaseAuthApiClient(), InMemorySessionStore())
        val verified = supabaseRepo.verifyOtp("aarav@example.com", "123456", AuthOtpMode.LOGIN)
        assertTrue(verified is AuthResult.Success)
        assertFalse("Account OTP login MUST NOT unlock local vault", localAuth.isProfileUnlocked(reg.profileId))
    }

    // 19. Existing local PIN authentication remains functional
    @Test
    fun test19_existingLocalPinAuthUnchanged() = runBlocking {
        val (localAuth, _, _) = createLocalVaultStack()
        val reg = localAuth.registerProfile(sampleDetails, "739152".toCharArray()).getOrThrow()
        localAuth.lockAll()

        val bad = localAuth.unlockWithSecret(reg.profileId, "000000".toCharArray())
        assertTrue(bad is com.example.domain.auth.LocalUnlockResult.Failed)
        val ok = localAuth.unlockWithSecret(reg.profileId, "739152".toCharArray())
        assertTrue(ok is com.example.domain.auth.LocalUnlockResult.Unlocked)
    }

    // 20. Existing recovery functionality remains functional
    @Test
    fun test20_existingRecoveryKeyUnchanged() = runBlocking {
        val (localAuth, _, _) = createLocalVaultStack()
        val reg = localAuth.registerProfile(sampleDetails, "482910".toCharArray()).getOrThrow()
        localAuth.lockAll()

        val dekResult = localAuth.unwrapDekForRecovery(reg.profileId, reg.formattedRecoveryKey)
        assertTrue(dekResult.isSuccess)
        val reset = localAuth.completeRecoveryWithNewSecret(
            reg.profileId,
            dekResult.getOrThrow(),
            ProfileSecurityMethod.PIN,
            "918273".toCharArray()
        )
        assertTrue(reset.isSuccess)
        localAuth.lockAll()
        assertTrue(
            localAuth.unlockWithSecret(reg.profileId, "918273".toCharArray()) is
                com.example.domain.auth.LocalUnlockResult.Unlocked
        )
    }

    // 21. Existing document encryption remains unchanged
    @Test
    fun test21_existingDocumentEncryptionUnchanged() = runBlocking {
        val (localAuth, docRepo, _) = createLocalVaultStack()
        val reg = localAuth.registerProfile(sampleDetails, "482910".toCharArray()).getOrThrow()
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val src = File(createTempDir("m8_doc_src"), "id.pdf").apply {
            writeBytes("TOP_SECRET_PDF_DATA".toByteArray(StandardCharsets.UTF_8))
        }
        val saved = docRepo.importAndSaveDocument(
            profileId = reg.profileId,
            name = "ID Card",
            category = DocumentCategory.IDENTITY,
            type = DocumentType.PASSPORT,
            documentNumber = "P1234567",
            issueDateMillis = null,
            expiryDateMillis = null,
            notes = "",
            contentResolver = ctx.contentResolver,
            attachment = com.example.domain.vault.PickedDocumentDraft(
                uri = android.net.Uri.fromFile(src),
                displayName = "id.pdf",
                mimeType = "application/pdf",
                sizeBytes = src.length()
            )
        ).getOrThrow()
        val viewerFile = docRepo.decryptForViewing(reg.profileId, saved.id).getOrThrow()
        assertEquals("TOP_SECRET_PDF_DATA", viewerFile.file.readText(StandardCharsets.UTF_8))
        docRepo.cleanupViewerCache()
    }

    // 22. Existing credential encryption remains unchanged
    @Test
    fun test22_existingCredentialEncryptionUnchanged() = runBlocking {
        val (localAuth, _, credRepo) = createLocalVaultStack()
        val reg = localAuth.registerProfile(sampleDetails, "482910".toCharArray()).getOrThrow()
        val saved = credRepo.saveCredential(
            profileId = reg.profileId,
            draft = CredentialDraft(
                category = CredentialCategory.BANK_ACCOUNTS,
                nickname = "Primary",
                bankName = "HDFC",
                accountNumber = "501009998877"
            )
        ).getOrThrow()
        val loaded = credRepo.getDecryptedCredential(reg.profileId, saved.id).getOrThrow()
        assertEquals(saved.id, loaded.id)
        assertEquals("501009998877", loaded.accountNumber)
    }

    // 23. No sensitive tokens or OTP values are logged
    @Test
    fun test23_noSensitiveTokensOrOtpValuesAreLogged() = runBlocking {
        val capturedLogs = mutableListOf<String>()
        val logger = AuthSafeLogger { event, detail -> capturedLogs += "$event:$detail" }
        val api = FakeSupabaseAuthApiClient()
        val repo = SupabaseAuthRepository(
            config = validConfig,
            apiClient = api,
            sessionStore = InMemorySessionStore(),
            nowEpochSeconds = { 1_700_000_000L },
            logger = logger
        )
        val otp = "839204"
        repo.requestOtp("secretuser@example.com", AuthOtpMode.LOGIN)
        repo.verifyOtp("secretuser@example.com", otp, AuthOtpMode.LOGIN)
        repo.signOut()

        val joined = capturedLogs.joinToString("\n")
        assertFalse(joined.contains(otp))
        assertFalse(joined.contains("signatureAccessToken12345"))
        assertFalse(joined.contains("refresh_secret_token_987654321"))
        assertNotEquals(AuthSession("a", "b", 1L, AuthAccountUser("u", "e@x.com", true)).toString(), "a")
        assertTrue(AuthSession("a", "b", 1L, AuthAccountUser("u", "e@x.com", true)).toString().contains("REDACTED"))
        val redacted = RedactingAuthLogFilter.redact("code=839204 jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk")
        assertFalse(redacted.contains("839204"))
        assertFalse(redacted.contains("eyJhbGciOiJIUzI1NiJ9"))
    }
}
