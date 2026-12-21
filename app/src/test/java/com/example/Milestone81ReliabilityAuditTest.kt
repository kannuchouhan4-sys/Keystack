package com.example

import android.content.Context
import android.util.Base64
import androidx.test.core.app.ApplicationProvider
import com.example.auth.AccountSessionState
import com.example.auth.AuthAccountUser
import com.example.auth.AuthError
import com.example.auth.AuthErrorKind
import com.example.auth.AuthOtpMode
import com.example.auth.AuthResult
import com.example.auth.AuthSession
import com.example.auth.InMemorySessionStore
import com.example.auth.KeystoreEncryptedSessionStore
import com.example.auth.SessionRestoreResult
import com.example.auth.SessionStore
import com.example.auth.SupabaseAuthApiClient
import com.example.auth.SupabaseAuthConfig
import com.example.auth.SupabaseAuthRepository
import com.example.security.AndroidKeystoreMasterKeyCipher
import com.example.security.JceMasterKeyCipher
import com.example.security.KeyInvalidatedException
import com.example.security.MasterKeyCipher
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Milestone 8.1 regression suite auditing Supabase Auth reliability, atomic encrypted session
 * persistence, IO-dispatcher execution, Keystore invalidation behavior, strict config validation,
 * refresh-token rotation persistence, concurrency safety, and offline sign-out.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone81ReliabilityAuditTest {

    private val createdDirs = mutableListOf<File>()

    @After
    fun cleanup() {
        createdDirs.forEach { runCatching { it.deleteRecursively() } }
    }

    private fun createTempDir(name: String): File {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        return File(ctx.cacheDir, "${name}_${System.nanoTime()}").apply {
            mkdirs()
            createdDirs += this
        }
    }

    private fun encodeB64Url(json: String): String =
        Base64.encodeToString(
            json.toByteArray(StandardCharsets.UTF_8),
            Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
        )

    private fun buildJwtWithRole(role: String?): String {
        val header = encodeB64Url("""{"alg":"HS256","typ":"JWT"}""")
        val payload = if (role != null) {
            encodeB64Url("""{"role":"$role","iss":"supabase"}""")
        } else {
            encodeB64Url("""{"iss":"supabase"}""")
        }
        return "$header.$payload.signatureSegment123456"
    }

    private val validAnonJwt by lazy { buildJwtWithRole("anon") }
    private val validConfig by lazy {
        SupabaseAuthConfig(
            projectUrl = "https://example-project.supabase.co",
            anonKey = validAnonJwt,
            defaultResendCooldownSeconds = 60
        )
    }

    private fun sampleSession(
        accessToken: String = "access_token_v1",
        refreshToken: String = "refresh_token_v1",
        expiresAt: Long = 1_900_000_000L,
        email: String = "user@example.com"
    ) = AuthSession(
        accessToken = accessToken,
        refreshToken = refreshToken,
        expiresAtEpochSeconds = expiresAt,
        user = AuthAccountUser(
            userId = "usr_81",
            email = email,
            emailVerified = true,
            emailConfirmedAt = "2026-12-21T00:00:00Z"
        )
    )

    private class FakeApiClient : SupabaseAuthApiClient {
        var lastCreateUser: Boolean? = null
        var lastRefreshTokenUsed: String? = null
        var verifyHandler: suspend (String, String) -> AuthResult<AuthSession> = { email, _ ->
            AuthResult.Success(
                AuthSession(
                    accessToken = "access_from_verify",
                    refreshToken = "refresh_from_verify",
                    expiresAtEpochSeconds = 1_900_000_000L,
                    user = AuthAccountUser("usr_81", email, true, "2026-12-21T00:00:00Z")
                )
            )
        }
        var refreshHandler: suspend (String) -> AuthResult<AuthSession> = {
            AuthResult.Failure(AuthError(AuthErrorKind.REFRESH_FAILED, "Expired"))
        }
        var fetchUserHandler: suspend (String) -> AuthResult<AuthAccountUser> = {
            AuthResult.Success(AuthAccountUser("usr_81", "user@example.com", true, "2026-12-21T00:00:00Z"))
        }
        var signOutHandler: suspend (String) -> AuthResult<Unit> = { AuthResult.Success(Unit) }

        override suspend fun requestEmailOtp(email: String, createUser: Boolean): AuthResult<Int?> {
            lastCreateUser = createUser
            return AuthResult.Success(60)
        }

        override suspend fun verifyEmailOtp(email: String, token: String): AuthResult<AuthSession> =
            verifyHandler(email, token)

        override suspend fun refreshSession(refreshToken: String): AuthResult<AuthSession> {
            lastRefreshTokenUsed = refreshToken
            return refreshHandler(refreshToken)
        }

        override suspend fun fetchUser(accessToken: String): AuthResult<AuthAccountUser> =
            fetchUserHandler(accessToken)

        override suspend fun signOut(accessToken: String): AuthResult<Unit> =
            signOutHandler(accessToken)
    }

    // 1. Session save/load/clear run on IO dispatcher off the caller thread
    @Test
    fun test01_sessionOperationsExecuteOnIoDispatcher() = runBlocking {
        val dir = createTempDir("m81_io")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val observedThreads = mutableListOf<String>()
        val ioExecutor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "vault-test-io-thread")
        }
        try {
            val dispatcher = ioExecutor.asCoroutineDispatcher()
            val recordingCipher = object : MasterKeyCipher {
                private val delegate = JceMasterKeyCipher()
                override fun wrap(plaintextKey: ByteArray, associatedData: ByteArray): ByteArray {
                    observedThreads += Thread.currentThread().name
                    return delegate.wrap(plaintextKey, associatedData)
                }

                override fun unwrap(wrappedPayload: ByteArray, associatedData: ByteArray): ByteArray {
                    observedThreads += Thread.currentThread().name
                    return delegate.unwrap(wrappedPayload, associatedData)
                }
            }
            val store = KeystoreEncryptedSessionStore(file, recordingCipher, ioDispatcher = dispatcher)
            val callerThread = Thread.currentThread().name

            store.save(sampleSession())
            val loaded = store.load()
            store.clear()

            assertNotNull(loaded)
            assertEquals(2, observedThreads.size)
            assertTrue(
                "Expected IO dispatcher thread but saw $observedThreads (caller=$callerThread)",
                observedThreads.all { it.startsWith("vault-test-io-thread") && it != callerThread }
            )
        } finally {
            ioExecutor.shutdownNow()
        }
    }

    // 2. Failed write preserves previous valid session and cleans temp files
    @Test
    fun test02_failedWritePreservesPreviousSessionAndCleansTempFiles() = runBlocking {
        val dir = createTempDir("m81_failed_write")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val cipher = JceMasterKeyCipher()
        val shouldFail = AtomicBoolean(false)

        val store = KeystoreEncryptedSessionStore(
            storageFile = file,
            masterKeyCipher = cipher,
            fileMover = { source, target ->
                if (shouldFail.get()) throw IOException("Simulated disk full during atomic move")
                KeystoreEncryptedSessionStore.atomicReplaceFile(source, target)
            }
        )

        val original = sampleSession(accessToken = "token_original", refreshToken = "refresh_original")
        store.save(original)

        shouldFail.set(true)
        try {
            store.save(sampleSession(accessToken = "token_new", refreshToken = "refresh_new"))
            fail("Expected IOException to propagate on failed write")
        } catch (_: IOException) {
            // Expected
        }

        val filesInDir = dir.listFiles().orEmpty().map { it.name }
        assertEquals(listOf(KeystoreEncryptedSessionStore.SESSION_FILE_NAME), filesInDir)

        val recovered = store.load()
        assertNotNull(recovered)
        assertEquals("token_original", recovered?.accessToken)
        assertEquals("refresh_original", recovered?.refreshToken)
    }

    // 3. Interrupted (cancelled) write propagates CancellationException and cleans temp file
    @Test
    fun test03_interruptedWritePropagatesCancellationAndPreservesSession() = runBlocking {
        val dir = createTempDir("m81_cancel_write")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val cipher = JceMasterKeyCipher()
        val cancelNext = AtomicBoolean(false)

        val store = KeystoreEncryptedSessionStore(
            storageFile = file,
            masterKeyCipher = cipher,
            fileMover = { source, target ->
                if (cancelNext.get()) throw CancellationException("Simulated write interruption")
                KeystoreEncryptedSessionStore.atomicReplaceFile(source, target)
            }
        )

        store.save(sampleSession(accessToken = "stable_token", refreshToken = "stable_refresh"))
        cancelNext.set(true)

        var sawCancellation = false
        try {
            store.save(sampleSession(accessToken = "interrupted_token", refreshToken = "interrupted_refresh"))
        } catch (_: CancellationException) {
            sawCancellation = true
        }
        assertTrue("CancellationException must propagate", sawCancellation)

        val filesInDir = dir.listFiles().orEmpty().map { it.name }
        assertEquals(listOf(KeystoreEncryptedSessionStore.SESSION_FILE_NAME), filesInDir)
        assertEquals("stable_token", store.load()?.accessToken)
    }

    // 4. Atomic replacement updates content cleanly with zero leftover temp files and no plaintext
    @Test
    fun test04_atomicReplacementReplacesSessionCleanlyWithoutTempFiles() = runBlocking {
        val dir = createTempDir("m81_atomic")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val store = KeystoreEncryptedSessionStore(file, JceMasterKeyCipher())

        store.save(sampleSession(accessToken = "first_secret_access", refreshToken = "first_secret_refresh"))
        store.save(sampleSession(accessToken = "second_secret_access", refreshToken = "second_secret_refresh"))

        assertEquals(listOf(KeystoreEncryptedSessionStore.SESSION_FILE_NAME), dir.listFiles().orEmpty().map { it.name })
        val raw = file.readText(StandardCharsets.UTF_8)
        assertFalse(raw.contains("second_secret_access"))
        assertFalse(raw.contains("second_secret_refresh"))

        val loaded = store.load()
        assertEquals("second_secret_access", loaded?.accessToken)
        assertEquals("second_secret_refresh", loaded?.refreshToken)
    }

    // 5. Keystore invalidation fails closed on load and safely resets ONLY session alias on save
    @Test
    fun test05_keystoreInvalidationFailsClosedOnLoadAndRecoversOnSave() = runBlocking {
        val dir = createTempDir("m81_invalidated")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val invalidated = AtomicBoolean(false)
        val deleteCalls = AtomicInteger(0)

        val cipher = object : MasterKeyCipher {
            private var active = JceMasterKeyCipher()

            override fun wrap(plaintextKey: ByteArray, associatedData: ByteArray): ByteArray {
                if (invalidated.get()) throw KeyInvalidatedException("Key invalidated")
                return active.wrap(plaintextKey, associatedData)
            }

            override fun unwrap(wrappedPayload: ByteArray, associatedData: ByteArray): ByteArray {
                if (invalidated.get()) throw KeyInvalidatedException("Key invalidated")
                return active.unwrap(wrappedPayload, associatedData)
            }

            override fun deleteKey(): Boolean {
                deleteCalls.incrementAndGet()
                active = JceMasterKeyCipher()
                invalidated.set(false)
                return true
            }
        }

        val store = KeystoreEncryptedSessionStore(file, cipher)
        store.save(sampleSession(accessToken = "before_invalidation"))
        assertTrue(file.exists())

        // Simulate OS permanently invalidating the session key
        invalidated.set(true)
        assertNull("Load must fail closed on invalidated key", store.load())
        assertFalse("Corrupted/unreadable session file must be deleted", file.exists())

        // Subsequent save rotates ONLY the session alias once and succeeds without plaintext fallback
        store.save(sampleSession(accessToken = "after_recovery"))
        assertEquals(1, deleteCalls.get())
        assertTrue(file.exists())
        assertFalse(file.readText(StandardCharsets.UTF_8).contains("after_recovery"))
        assertEquals("after_recovery", store.load()?.accessToken)

        // Safety guard: AndroidKeystoreMasterKeyCipher MUST refuse to delete the vault master key
        val vaultMasterCipher = AndroidKeystoreMasterKeyCipher(AndroidKeystoreMasterKeyCipher.MASTER_KEY_ALIAS)
        assertFalse(vaultMasterCipher.deleteKey())
    }

    // 6. If Keystore invalidation cannot rotate the key, save propagates failure and writes nothing
    @Test
    fun test06_keystoreInvalidationWithoutDeletePropagatesErrorAndNeverWritesPlaintext() = runBlocking {
        val dir = createTempDir("m81_invalidated_no_delete")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val cipher = object : MasterKeyCipher {
            override fun wrap(plaintextKey: ByteArray, associatedData: ByteArray): ByteArray =
                throw KeyInvalidatedException("Key permanently unavailable")

            override fun unwrap(wrappedPayload: ByteArray, associatedData: ByteArray): ByteArray =
                throw KeyInvalidatedException("Key permanently unavailable")

            override fun deleteKey(): Boolean = false
        }

        val store = KeystoreEncryptedSessionStore(file, cipher)
        try {
            store.save(sampleSession(accessToken = "must_never_touch_disk"))
            fail("Expected KeyInvalidatedException")
        } catch (_: KeyInvalidatedException) {
            // Expected
        }
        assertFalse(file.exists())
        assertTrue(dir.listFiles().orEmpty().isEmpty())
    }

    // 7. Strict Supabase config validation
    @Test
    fun test07_supabaseConfigValidationChecksUrlAndKeyStrictly() {
        val publishableKey = "sb_publishable_1234567890abcdefXYZ"
        val serviceRoleJwt = buildJwtWithRole("service_role")
        val authenticatedJwt = buildJwtWithRole("authenticated")
        val noRoleJwt = buildJwtWithRole(null)

        // Valid configurations
        assertTrue(SupabaseAuthConfig("https://example-project.supabase.co", validAnonJwt).isConfigured)
        assertTrue(SupabaseAuthConfig("https://example-project.supabase.co/", publishableKey).isConfigured)
        assertTrue(SupabaseAuthConfig("https://proj123.supabase.in", publishableKey).isConfigured)

        // Invalid URLs
        val invalidUrls = listOf(
            "",
            "http://example-project.supabase.co",
            "https://YOUR_PROJECT_REF.supabase.co",
            "https://your-project-ref.supabase.co",
            "https://placeholder.supabase.co",
            "https://supabase.co",
            "https://sub.domain.supabase.co",
            "https://example.com",
            "https://localhost",
            "https://127.0.0.1",
            "https://[::1]",
            "https://user:pass@example-project.supabase.co",
            "https://example-project.supabase.co?foo=bar",
            "https://example-project.supabase.co#frag",
            "https://example-project.supabase.co/rest/v1",
            "https://example-project.supabase.co:8443",
            "not a url",
            "https://example project.supabase.co"
        )
        invalidUrls.forEach { badUrl ->
            assertFalse("Expected URL rejected: $badUrl", SupabaseAuthConfig(badUrl, publishableKey).isConfigured)
        }

        // Invalid / privileged keys
        val invalidKeys = listOf(
            "",
            "YOUR_ANON_KEY",
            "placeholder_key_value",
            "sb_secret_1234567890abcdefXYZ",
            "sb_publishable_short",
            "service_role_key_value",
            serviceRoleJwt,
            authenticatedJwt,
            noRoleJwt,
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.publicanonkey",
            "not.a.validjson",
            "sb_publishable_1234567890abcdef withspace"
        )
        invalidKeys.forEach { badKey ->
            assertFalse(
                "Expected key rejected",
                SupabaseAuthConfig("https://example-project.supabase.co", badKey).isConfigured
            )
        }
    }

    // 8. Refresh-token rotation persists updated refresh token across repository restart
    @Test
    fun test08_refreshTokenRotationPersistsAcrossReload() = runBlocking {
        val dir = createTempDir("m81_rotation")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val cipher = JceMasterKeyCipher()
        val store = KeystoreEncryptedSessionStore(file, cipher)

        // Persist an expired session with refresh_token_v1
        store.save(sampleSession(accessToken = "expired_v1", refreshToken = "refresh_v1", expiresAt = 1_699_999_000L))

        val api1 = FakeApiClient().apply {
            refreshHandler = { incomingRefresh ->
                assertEquals("refresh_v1", incomingRefresh)
                AuthResult.Success(
                    sampleSession(
                        accessToken = "fresh_v2",
                        refreshToken = "refresh_v2_rotated",
                        expiresAt = 1_700_003_600L
                    )
                )
            }
        }
        val repo1 = SupabaseAuthRepository(validConfig, api1, store, nowEpochSeconds = { 1_700_000_000L })
        val restore1 = repo1.restoreSession()
        assertTrue(restore1 is SessionRestoreResult.Restored)

        // Fresh repo instance backed by the same encrypted file MUST see refresh_v2_rotated
        val api2 = FakeApiClient().apply {
            refreshHandler = { incomingRefresh ->
                assertEquals("refresh_v2_rotated", incomingRefresh)
                AuthResult.Success(
                    sampleSession(
                        accessToken = "fresh_v3",
                        refreshToken = "refresh_v3_rotated",
                        expiresAt = 1_700_007_200L
                    )
                )
            }
        }
        val repo2 = SupabaseAuthRepository(validConfig, api2, store, nowEpochSeconds = { 1_700_000_000L })
        val refresh2 = repo2.refreshSession()
        assertTrue(refresh2 is AuthResult.Success)
        assertEquals("refresh_v2_rotated", api2.lastRefreshTokenUsed)
        assertEquals("refresh_v3_rotated", store.load()?.refreshToken)
    }

    // 9. Storage write failure during verifyOtp returns STORAGE_ERROR without claiming authenticated
    @Test
    fun test09_storageFailureDuringVerifyOtpDoesNotClaimAuthenticated() = runBlocking {
        val failingStore = object : SessionStore {
            override suspend fun save(session: AuthSession) = throw IOException("Disk error")
            override suspend fun load(): AuthSession? = null
            override suspend fun clear() = Unit
        }
        val repo = SupabaseAuthRepository(validConfig, FakeApiClient(), failingStore, nowEpochSeconds = { 1_700_000_000L })

        val result = repo.verifyOtp("user@example.com", "482910", AuthOtpMode.LOGIN)
        assertTrue(result is AuthResult.Failure)
        assertEquals(AuthErrorKind.STORAGE_ERROR, (result as AuthResult.Failure).error.kind)
        assertNull(repo.currentUser)
        assertEquals(AccountSessionState.SignedOut, repo.currentSessionState)
    }

    // 10. Storage write failure during refresh preserves previous encrypted session file
    @Test
    fun test10_storageFailureDuringRefreshPreservesPreviousSession() = runBlocking {
        val dir = createTempDir("m81_refresh_fail_save")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val failMove = AtomicBoolean(false)
        val store = KeystoreEncryptedSessionStore(
            storageFile = file,
            masterKeyCipher = JceMasterKeyCipher(),
            fileMover = { src, dst ->
                if (failMove.get()) throw IOException("Disk full")
                KeystoreEncryptedSessionStore.atomicReplaceFile(src, dst)
            }
        )
        store.save(sampleSession(accessToken = "old_token", refreshToken = "old_refresh", expiresAt = 1_699_999_000L))
        failMove.set(true)

        val api = FakeApiClient().apply {
            refreshHandler = {
                AuthResult.Success(sampleSession(accessToken = "new_token", refreshToken = "new_refresh", expiresAt = 1_700_003_600L))
            }
        }
        val repo = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })
        val result = repo.refreshSession()
        assertTrue(result is AuthResult.Failure)
        assertEquals(AuthErrorKind.STORAGE_ERROR, (result as AuthResult.Failure).error.kind)

        // Old valid session file was NOT wiped
        assertEquals("old_refresh", store.load()?.refreshToken)
    }

    // 11. Concurrent save/load/refresh/signOut operations complete safely with zero temp files
    @Test
    fun test11_concurrentSessionOperationsRemainConsistent() = runBlocking {
        val dir = createTempDir("m81_concurrent")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val store = KeystoreEncryptedSessionStore(file, JceMasterKeyCipher())
        val counter = AtomicInteger(0)
        val api = FakeApiClient().apply {
            refreshHandler = {
                val n = counter.incrementAndGet()
                AuthResult.Success(
                    sampleSession(
                        accessToken = "tok_$n",
                        refreshToken = "ref_$n",
                        expiresAt = 1_800_000_000L + n
                    )
                )
            }
        }
        val repo = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })
        store.save(sampleSession(accessToken = "seed_tok", refreshToken = "seed_ref"))

        coroutineScope {
            val jobs = (1..20).map { idx ->
                async(Dispatchers.Default) {
                    when (idx % 4) {
                        0 -> store.save(sampleSession(accessToken = "w_$idx", refreshToken = "wr_$idx"))
                        1 -> store.load()
                        2 -> repo.refreshSession()
                        else -> if (idx == 19) repo.signOut() else store.load()
                    }
                }
            }
            jobs.awaitAll()
        }

        val leftoverTemp = dir.listFiles().orEmpty().filter { it.name.contains(".tmp") }
        assertTrue("No temp files should remain: $leftoverTemp", leftoverTemp.isEmpty())
    }

    // 12. Offline sign-out still clears encrypted local session cleanly
    @Test
    fun test12_offlineSignOutClearsLocalEncryptedSession() = runBlocking {
        val dir = createTempDir("m81_offline_signout")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val store = KeystoreEncryptedSessionStore(file, JceMasterKeyCipher())
        val api = FakeApiClient().apply {
            signOutHandler = {
                AuthResult.Failure(AuthError(AuthErrorKind.NETWORK_UNAVAILABLE, "No connection"))
            }
        }
        val repo = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })

        assertTrue(repo.verifyOtp("user@example.com", "482910", AuthOtpMode.LOGIN) is AuthResult.Success)
        assertTrue(file.exists())

        val signOutResult = repo.signOut()
        assertTrue(signOutResult is AuthResult.Success)
        assertFalse("Encrypted session file must be deleted even offline", file.exists())
        assertNull(store.load())
        assertNull(repo.currentUser)
        assertEquals(AccountSessionState.SignedOut, repo.currentSessionState)
    }

    // 13. Existing-account login NEVER sends create_user=true
    @Test
    fun test13_loginNeverCreatesAccount() = runBlocking {
        val api = FakeApiClient()
        val repo = SupabaseAuthRepository(validConfig, api, InMemorySessionStore(), nowEpochSeconds = { 1_700_000_000L })

        val result = repo.requestOtp("existing@example.com", AuthOtpMode.LOGIN)
        assertTrue(result is AuthResult.Success)
        assertEquals(false, api.lastCreateUser)

        val api2 = FakeApiClient()
        val repo2 = SupabaseAuthRepository(validConfig, api2, InMemorySessionStore(), nowEpochSeconds = { 1_700_000_000L })
        repo2.requestEmailOtp("existing2@example.com")
        assertEquals(false, api2.lastCreateUser)
    }
}
