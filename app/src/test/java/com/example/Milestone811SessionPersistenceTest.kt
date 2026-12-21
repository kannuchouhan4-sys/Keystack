package com.example

import android.content.Context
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
import com.example.auth.SupabaseAuthApiClient
import com.example.auth.SupabaseAuthConfig
import com.example.auth.SupabaseAuthRepository
import com.example.security.JceMasterKeyCipher
import com.example.viewmodel.AuthViewModel
import java.io.File
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.CopyOption
import java.nio.file.StandardCopyOption
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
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
 * Milestone 8.1.1 regression suite verifying honest session deletion failure reporting,
 * strict atomic move semantics (no non-atomic fallback), cancellation propagation on remote
 * sign-out, and honest UI error states.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone811SessionPersistenceTest {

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

    private val validConfig = SupabaseAuthConfig(
        projectUrl = "https://example-project.supabase.co",
        anonKey = "sb_publishable_1234567890abcdefXYZ",
        defaultResendCooldownSeconds = 60
    )

    private fun sampleSession(
        accessToken: String = "access_v1",
        refreshToken: String = "refresh_v1",
        expiresAt: Long = 1_900_000_000L
    ) = AuthSession(
        accessToken = accessToken,
        refreshToken = refreshToken,
        expiresAtEpochSeconds = expiresAt,
        user = AuthAccountUser(
            userId = "usr_811",
            email = "user@example.com",
            emailVerified = true,
            emailConfirmedAt = "2026-12-21T00:00:00Z"
        )
    )

    private class FakeApiClient : SupabaseAuthApiClient {
        var verifyHandler: suspend (String, String) -> AuthResult<AuthSession> = { email, _ ->
            AuthResult.Success(
                AuthSession(
                    accessToken = "access_verified",
                    refreshToken = "refresh_verified",
                    expiresAtEpochSeconds = 1_900_000_000L,
                    user = AuthAccountUser("usr_811", email, true, "2026-12-21T00:00:00Z")
                )
            )
        }
        var fetchUserHandler: suspend (String) -> AuthResult<AuthAccountUser> = {
            AuthResult.Success(AuthAccountUser("usr_811", "user@example.com", true, "2026-12-21T00:00:00Z"))
        }
        var signOutHandler: suspend (String) -> AuthResult<Unit> = { AuthResult.Success(Unit) }

        override suspend fun requestEmailOtp(email: String, createUser: Boolean): AuthResult<Int?> =
            AuthResult.Success(60)

        override suspend fun verifyEmailOtp(email: String, token: String): AuthResult<AuthSession> =
            verifyHandler(email, token)

        override suspend fun refreshSession(refreshToken: String): AuthResult<AuthSession> =
            AuthResult.Failure(AuthError(AuthErrorKind.REFRESH_FAILED, "Expired"))

        override suspend fun fetchUser(accessToken: String): AuthResult<AuthAccountUser> =
            fetchUserHandler(accessToken)

        override suspend fun signOut(accessToken: String): AuthResult<Unit> =
            signOutHandler(accessToken)
    }

    // 1. Session file deletion failure propagates IOException
    @Test
    fun test01_sessionFileDeletionFailurePropagatesIOException() = runBlocking {
        val dir = createTempDir("m811_del_fail")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val blockDelete = AtomicBoolean(false)
        val store = KeystoreEncryptedSessionStore(
            storageFile = file,
            masterKeyCipher = JceMasterKeyCipher(),
            fileDeleter = { target ->
                if (blockDelete.get()) throw IOException("Simulated unlink permission failure")
                KeystoreEncryptedSessionStore.deleteFileOrThrow(target)
            }
        )
        store.save(sampleSession())
        assertTrue(file.exists())

        blockDelete.set(true)
        try {
            store.clear()
            fail("Expected IOException when session file cannot be deleted")
        } catch (_: IOException) {
            // Expected
        }
        assertTrue("Session file must remain when deletion failed", file.exists())
    }

    // 2. Leftover temp file deletion failure propagates IOException while removing main file
    @Test
    fun test02_tempFileDeletionFailurePropagatesIOException() = runBlocking {
        val dir = createTempDir("m811_tmp_del_fail")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val leftoverTmp = File(dir, "supabase_session.tmp.stale.part").apply { writeText("stale") }
        val store = KeystoreEncryptedSessionStore(
            storageFile = file,
            masterKeyCipher = JceMasterKeyCipher(),
            fileDeleter = { target ->
                if (target.name == leftoverTmp.name) throw IOException("Simulated temp unlink failure")
                KeystoreEncryptedSessionStore.deleteFileOrThrow(target)
            }
        )
        store.save(sampleSession())

        try {
            store.clear()
            fail("Expected IOException when leftover temp file cannot be deleted")
        } catch (_: IOException) {
            // Expected
        }
        assertFalse("Main session file should still have been deleted", file.exists())
        assertTrue(leftoverTmp.exists())
    }

    // 3. Successful offline sign-out clears persisted encrypted session
    @Test
    fun test03_successfulOfflineSignOutClearsPersistedSession() = runBlocking {
        val dir = createTempDir("m811_offline_ok")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val store = KeystoreEncryptedSessionStore(file, JceMasterKeyCipher())
        val api = FakeApiClient().apply {
            signOutHandler = {
                AuthResult.Failure(AuthError(AuthErrorKind.NETWORK_UNAVAILABLE, "Offline"))
            }
        }
        val repo = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })

        assertTrue(repo.verifyOtp("user@example.com", "482910", AuthOtpMode.LOGIN) is AuthResult.Success)
        assertTrue(file.exists())

        val out = repo.signOut()
        assertTrue(out is AuthResult.Success)
        assertFalse(file.exists())
        assertNull(repo.currentUser)
        assertEquals(AccountSessionState.SignedOut, repo.currentSessionState)
    }

    // 4. Failed sign-out persistence clears in-memory state and reports honest STORAGE_ERROR / SignOutFailed
    @Test
    fun test04_failedSignOutPersistenceReportsFailureAndClearsMemory() = runBlocking {
        val dir = createTempDir("m811_signout_fail")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val blockDelete = AtomicBoolean(false)
        val store = KeystoreEncryptedSessionStore(
            storageFile = file,
            masterKeyCipher = JceMasterKeyCipher(),
            fileDeleter = { target ->
                if (blockDelete.get()) throw IOException("Read-only filesystem")
                KeystoreEncryptedSessionStore.deleteFileOrThrow(target)
            }
        )
        val repo = SupabaseAuthRepository(validConfig, FakeApiClient(), store, nowEpochSeconds = { 1_700_000_000L })

        assertTrue(repo.verifyOtp("user@example.com", "482910", AuthOtpMode.LOGIN) is AuthResult.Success)
        blockDelete.set(true)

        val out = repo.signOut()
        assertTrue("signOut must NOT report Success when deletion failed", out is AuthResult.Failure)
        assertEquals(AuthErrorKind.STORAGE_ERROR, (out as AuthResult.Failure).error.kind)
        assertNull("In-memory user must be cleared", repo.currentUser)
        assertTrue(repo.currentSessionState is AccountSessionState.SignOutFailed)
        assertTrue("Persisted file still exists after failed deletion", file.exists())
    }

    // 5. AuthViewModel exposes SignOutFailed and does not invoke onSignedOut when deletion fails
    @Test
    fun test05_authViewModelExposesSignOutFailedWithoutNavigatingOut() = runTest {
        val testDispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(testDispatcher)
        try {
            val dir = createTempDir("m811_vm_signout_fail")
            val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
            val blockDelete = AtomicBoolean(false)
            val store = KeystoreEncryptedSessionStore(
                storageFile = file,
                masterKeyCipher = JceMasterKeyCipher(),
                ioDispatcher = testDispatcher,
                fileDeleter = { target ->
                    if (blockDelete.get()) throw IOException("Simulated unlink failure")
                    KeystoreEncryptedSessionStore.deleteFileOrThrow(target)
                }
            )
            val repo = SupabaseAuthRepository(validConfig, FakeApiClient(), store, nowEpochSeconds = { 1_700_000_000L })
            assertTrue(repo.verifyOtp("user@example.com", "482910", AuthOtpMode.LOGIN) is AuthResult.Success)

            blockDelete.set(true)
            val vm = AuthViewModel(repo)
            var onSignedOutCalled = false
            vm.signOut(onSignedOut = { onSignedOutCalled = true })
            advanceUntilIdle()

            assertFalse("onSignedOut must NOT fire when sign-out deletion failed", onSignedOutCalled)
            assertFalse(vm.uiState.value.signOutLoading)
            assertTrue(vm.uiState.value.sessionState is AccountSessionState.SignOutFailed)
            assertNotNull(vm.uiState.value.networkNotice)
        } finally {
            Dispatchers.resetMain()
        }
    }

    // 6. Session restoration after a failed deletion attempt honestly reloads the remaining file
    @Test
    fun test06_sessionRestorationAfterFailedDeletionAttempt() = runBlocking {
        val dir = createTempDir("m811_restore_after_del_fail")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val blockDelete = AtomicBoolean(false)
        val cipher = JceMasterKeyCipher()
        val store = KeystoreEncryptedSessionStore(
            storageFile = file,
            masterKeyCipher = cipher,
            fileDeleter = { target ->
                if (blockDelete.get()) throw IOException("Cannot delete file")
                KeystoreEncryptedSessionStore.deleteFileOrThrow(target)
            }
        )
        val api = FakeApiClient()
        val repo1 = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })
        assertTrue(repo1.verifyOtp("user@example.com", "482910", AuthOtpMode.LOGIN) is AuthResult.Success)

        blockDelete.set(true)
        assertTrue(repo1.signOut() is AuthResult.Failure)
        assertNull(repo1.currentUser)

        // App restart with same persisted file: session is honestly restored because file was not deleted.
        val repo2 = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })
        val restored = repo2.restoreSession()
        assertTrue(restored is SessionRestoreResult.Restored)
        assertEquals("user@example.com", repo2.currentUser?.email)

        // Once deletion works again, signOut succeeds and restore returns NoSession.
        blockDelete.set(false)
        assertTrue(repo2.signOut() is AuthResult.Success)
        assertTrue(repo2.restoreSession() is SessionRestoreResult.NoSession)
    }

    // 7. CancellationException during remote sign-out propagates after local session is cleared
    @Test
    fun test07_signOutRemoteCancellationIsNotSwallowed() = runBlocking {
        val dir = createTempDir("m811_remote_cancel")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val store = KeystoreEncryptedSessionStore(file, JceMasterKeyCipher())
        val api = FakeApiClient().apply {
            signOutHandler = { throw CancellationException("Coroutine cancelled during logout") }
        }
        val repo = SupabaseAuthRepository(validConfig, api, store, nowEpochSeconds = { 1_700_000_000L })
        assertTrue(repo.verifyOtp("user@example.com", "482910", AuthOtpMode.LOGIN) is AuthResult.Success)
        assertTrue(file.exists())

        var sawCancellation = false
        try {
            repo.signOut()
        } catch (_: CancellationException) {
            sawCancellation = true
        }
        assertTrue("CancellationException from remote signOut must propagate", sawCancellation)
        assertFalse("Local session must already be cleared", file.exists())
        assertNull(repo.currentUser)
        assertEquals(AccountSessionState.SignedOut, repo.currentSessionState)
    }

    // 8. Atomic move success uses REPLACE_EXISTING + ATOMIC_MOVE and leaves zero temp files
    @Test
    fun test08_atomicMoveSuccessUsesAtomicOptionsAndCleansTempFiles() = runBlocking {
        val dir = createTempDir("m811_atomic_ok")
        val src = File(dir, "supabase_session.tmp.1.part").apply { writeText("new") }
        val dst = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME).apply { writeText("old") }
        val recordedOptions = mutableListOf<CopyOption>()

        KeystoreEncryptedSessionStore.moveAtomicallyApi26Plus(src, dst) { source, target, options ->
            recordedOptions.addAll(options)
            assertEquals(src.toPath(), source)
            assertEquals(dst.toPath(), target)
            target
        }
        assertTrue(recordedOptions.contains(StandardCopyOption.REPLACE_EXISTING))
        assertTrue(recordedOptions.contains(StandardCopyOption.ATOMIC_MOVE))

        // Real filesystem move through store.save()
        src.delete()
        val store = KeystoreEncryptedSessionStore(dst, JceMasterKeyCipher())
        store.save(sampleSession(accessToken = "atomic_token"))
        assertEquals(listOf(KeystoreEncryptedSessionStore.SESSION_FILE_NAME), dir.listFiles().orEmpty().map { it.name })
        assertEquals("atomic_token", store.load()?.accessToken)
    }

    // 9. Atomic move unsupported fails with AtomicMoveNotSupportedException (IOException) and NO fallback
    @Test
    fun test09_atomicMoveUnsupportedThrowsWithoutNonAtomicFallback() = runBlocking {
        val dir = createTempDir("m811_atomic_unsupported")
        val src = File(dir, "supabase_session.tmp.2.part").apply { writeText("new") }
        val dst = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME).apply { writeText("old") }
        val moveAttempts = AtomicInteger(0)

        try {
            KeystoreEncryptedSessionStore.moveAtomicallyApi26Plus(src, dst) { source, target, _ ->
                moveAttempts.incrementAndGet()
                throw AtomicMoveNotSupportedException(source.toString(), target.toString(), "Not supported")
            }
            fail("Expected AtomicMoveNotSupportedException to propagate")
        } catch (_: AtomicMoveNotSupportedException) {
            // Expected — subclass of IOException
        }
        assertEquals("Must NOT fall back to a second non-atomic move", 1, moveAttempts.get())
        assertEquals("old", dst.readText())
    }

    // 10. Replacement failure preserves previous valid session and cleans up temp file
    @Test
    fun test10_replacementFailurePreservesOldSessionAndCleansTempFile() = runBlocking {
        val dir = createTempDir("m811_replace_fail")
        val file = File(dir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val failMove = AtomicBoolean(false)
        val store = KeystoreEncryptedSessionStore(
            storageFile = file,
            masterKeyCipher = JceMasterKeyCipher(),
            fileMover = { src, dst ->
                if (failMove.get()) {
                    throw AtomicMoveNotSupportedException(src.path, dst.path, "Simulated unsupported atomic move")
                }
                KeystoreEncryptedSessionStore.atomicReplaceFile(src, dst)
            }
        )

        store.save(sampleSession(accessToken = "old_valid_token", refreshToken = "old_valid_refresh"))
        failMove.set(true)

        try {
            store.save(sampleSession(accessToken = "new_token", refreshToken = "new_refresh"))
            fail("Expected IOException / AtomicMoveNotSupportedException")
        } catch (_: IOException) {
            // Expected
        }

        val remainingFiles = dir.listFiles().orEmpty().map { it.name }
        assertEquals("Only previous session file must remain", listOf(KeystoreEncryptedSessionStore.SESSION_FILE_NAME), remainingFiles)
        assertEquals("old_valid_token", store.load()?.accessToken)
        assertEquals("old_valid_refresh", store.load()?.refreshToken)
    }

    // 11. clear() never deletes vault encryption data outside the session file
    @Test
    fun test11_clearDoesNotTouchEncryptedVaultFiles() = runBlocking {
        val root = createTempDir("m811_isolation")
        val authDir = File(root, KeystoreEncryptedSessionStore.SECURE_AUTH_DIR).apply { mkdirs() }
        val vaultDir = File(root, "encrypted_vault").apply { mkdirs() }
        val vaultDoc = File(vaultDir, "doc_001.enc").apply { writeText("VAULT_CIPHERTEXT") }
        val sessionFile = File(authDir, KeystoreEncryptedSessionStore.SESSION_FILE_NAME)
        val store = KeystoreEncryptedSessionStore(sessionFile, JceMasterKeyCipher())

        store.save(sampleSession())
        assertTrue(sessionFile.exists())
        store.clear()

        assertFalse(sessionFile.exists())
        assertTrue("Encrypted vault data must never be touched", vaultDoc.exists())
        assertEquals("VAULT_CIPHERTEXT", vaultDoc.readText())
    }
}
