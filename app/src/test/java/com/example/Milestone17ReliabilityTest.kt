package com.example

import android.graphics.Bitmap
import android.graphics.Color
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.example.auth.AccountSessionState
import com.example.auth.AuthAccountUser
import com.example.auth.AuthError
import com.example.auth.AuthErrorKind
import com.example.auth.AuthOtpMode
import com.example.auth.AuthRepository
import com.example.auth.AuthResult
import com.example.auth.EmailChangeOutcome
import com.example.auth.OtpRequestOutcome
import com.example.auth.SessionRestoreResult
import com.example.domain.auth.ProfilePhotoStore
import com.example.navigation.AppRoutes
import com.example.navigation.navigateReplacingAuthEntry
import com.example.security.VaultCryptoEngine
import com.example.ui.components.VaultPinDotsField
import com.example.ui.theme.AppThemeMode
import com.example.ui.theme.KeyStackTheme
import com.example.ui.theme.VaultMotion
import com.example.viewmodel.AuthNavEvent
import com.example.viewmodel.AuthViewModel
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Milestone17ReliabilityTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val testDispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    // ---- 1. Six-digit PIN responsive layout & accessibility ----

    @Test
    fun pinDotsField_rendersAllSixBoxesUnclippedOnNarrow320dpPhone() {
        verifySixPinBoxesFit(screenWidthDp = 320, outerPaddingDp = 44, fontScale = 1.0f)
    }

    @Test
    fun pinDotsField_rendersAllSixBoxesUnclippedOnStandard360dpPhone() {
        verifySixPinBoxesFit(screenWidthDp = 360, outerPaddingDp = 48, fontScale = 1.0f)
    }

    @Test
    fun pinDotsField_rendersAllSixBoxesUnclippedOn412dpPhoneWithLargeFontScale() {
        verifySixPinBoxesFit(screenWidthDp = 412, outerPaddingDp = 48, fontScale = 1.5f)
    }

    @Test
    fun pinDotsField_exposesAccessibleStateDescriptionWithoutRawDigits() {
        composeRule.setContent {
            KeyStackTheme(themeMode = AppThemeMode.DARK) {
                VaultPinDotsField(
                    value = "482",
                    onValueChange = {},
                    length = 6,
                    inputTestTag = "pin_input"
                )
            }
        }
        composeRule.onNodeWithTag("pin_input")
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.StateDescription,
                    "3 of 6 digits entered"
                )
            )
    }

    private fun verifySixPinBoxesFit(screenWidthDp: Int, outerPaddingDp: Int, fontScale: Float) {
        composeRule.setContent {
            val baseDensity = LocalDensity.current
            CompositionLocalProvider(
                LocalDensity provides Density(baseDensity.density, fontScale = fontScale)
            ) {
                KeyStackTheme(themeMode = AppThemeMode.LIGHT) {
                    Box(
                        modifier = Modifier
                            .width(screenWidthDp.dp)
                            .padding(horizontal = outerPaddingDp.dp)
                    ) {
                        VaultPinDotsField(
                            value = "12",
                            onValueChange = {},
                            length = 6,
                            inputTestTag = "pin_field"
                        )
                    }
                }
            }
        }

        val containerBounds = composeRule.onNodeWithTag("pin_field").getUnclippedBoundsInRoot()
        for (index in 0 until 6) {
            val node = composeRule.onNodeWithTag("pin_box_$index", useUnmergedTree = true)
            node.assertIsDisplayed()
            val bounds = node.getUnclippedBoundsInRoot()
            assertTrue(
                "Box $index width should be positive at ${screenWidthDp}dp (got ${bounds.right - bounds.left})",
                bounds.right > bounds.left
            )
            assertTrue(
                "Box $index left edge (${bounds.left}) should stay inside container (${containerBounds.left})",
                bounds.left >= containerBounds.left - 2.dp
            )
            assertTrue(
                "Box $index right edge (${bounds.right}) should stay inside container (${containerBounds.right})",
                bounds.right <= containerBounds.right + 2.dp
            )
        }
    }

    // ---- 2. Navigation stability & OTP stale-async guards ----

    @Test
    fun authViewModel_changeEmailCancelsInFlightOtpRequestAndDropsNavigationEvent() = runTest(testDispatcher) {
        val gate = CompletableDeferred<AuthResult<OtpRequestOutcome>>()
        val fakeRepo = FakeAuthRepository(
            requestOtpHandler = { _, _, _ -> gate.await() }
        )
        val vm = AuthViewModel(fakeRepo)
        val events = mutableListOf<AuthNavEvent>()
        val collector = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            vm.navEvents.collect { events.add(it) }
        }

        vm.startFlow(AuthOtpMode.REGISTER)
        vm.onEmailChange("user@example.com")
        vm.onTermsAcceptedChange(true)
        vm.requestOtpCode()
        advanceUntilIdle()

        // User changes email / backs out while network call is still in flight.
        vm.changeEmail()
        gate.complete(AuthResult.Success(OtpRequestOutcome("u***@example.com", 60, AuthOtpMode.REGISTER)))
        advanceUntilIdle()

        assertTrue("Stale OTP dispatch must never emit navigation event", events.isEmpty())
        assertFalse("emailLoading must be reset on changeEmail", vm.uiState.value.emailLoading)
        collector.cancel()
    }

    @Test
    fun authViewModel_verifyOtpEmitsSingleEventAndPreventsDuplicateSubmission() = runTest(testDispatcher) {
        val verifyGate = CompletableDeferred<AuthResult<AuthAccountUser>>()
        var verifyCalls = 0
        val user = AuthAccountUser("u-1", "alice@example.com", emailVerified = true)
        val fakeRepo = FakeAuthRepository(
            verifyOtpHandler = { _, _, _ ->
                verifyCalls++
                verifyGate.await()
            }
        )
        val vm = AuthViewModel(fakeRepo)
        val events = mutableListOf<AuthNavEvent>()
        val collector = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            vm.navEvents.collect { events.add(it) }
        }

        vm.startFlow(AuthOtpMode.REGISTER)
        vm.onEmailChange("alice@example.com")
        vm.onOtpChange("123456")
        vm.verifyOtpCode()
        vm.verifyOtpCode() // double tap ignored
        advanceUntilIdle()

        verifyGate.complete(AuthResult.Success(user))
        advanceUntilIdle()

        assertEquals(1, verifyCalls)
        assertTrue("Expected authenticated state, got ${vm.uiState.value.sessionState} / otpError=${vm.uiState.value.otpError}", vm.uiState.value.isAuthenticated)
        assertEquals(1, events.size)
        val evt = events.single() as AuthNavEvent.OtpVerified
        assertEquals("alice@example.com", evt.user.email)
        assertEquals(AuthOtpMode.REGISTER, evt.mode)
        assertEquals("", vm.uiState.value.otpCode)
        collector.cancel()
    }

    @Test
    fun authViewModel_lateRestoreSessionDoesNotOverwriteFreshOtpAuthentication() = runTest(testDispatcher) {
        val restoreGate = CompletableDeferred<SessionRestoreResult>()
        val freshUser = AuthAccountUser("u-new", "new@example.com", emailVerified = true)
        val fakeRepo = FakeAuthRepository(
            restoreHandler = { restoreGate.await() },
            verifyOtpHandler = { _, _, _ -> AuthResult.Success(freshUser) }
        )
        val vm = AuthViewModel(fakeRepo)

        vm.restoreSession()
        advanceUntilIdle()

        vm.startFlow(AuthOtpMode.REGISTER)
        vm.onEmailChange("new@example.com")
        vm.onOtpChange("654321")
        vm.verifyOtpCode()
        advanceUntilIdle()

        // Stale restore finishes late reporting NoSession.
        restoreGate.complete(SessionRestoreResult.NoSession)
        advanceUntilIdle()

        val state = vm.uiState.value.sessionState
        assertTrue("Fresh authenticated session must not be clobbered", state is AccountSessionState.Authenticated)
        assertEquals("u-new", (state as AccountSessionState.Authenticated).user.userId)
    }

    @Test
    fun authViewModel_failedOtpVerificationDoesNotEmitNavigationEvent() = runTest(testDispatcher) {
        val fakeRepo = FakeAuthRepository(
            verifyOtpHandler = { _, _, _ ->
                AuthResult.Failure(AuthError(AuthErrorKind.NETWORK_UNAVAILABLE, "No connection."))
            }
        )
        val vm = AuthViewModel(fakeRepo)
        val events = mutableListOf<AuthNavEvent>()
        val collector = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            vm.navEvents.collect { events.add(it) }
        }

        vm.startFlow(AuthOtpMode.REGISTER)
        vm.onEmailChange("bob@example.com")
        vm.onOtpChange("111222")
        vm.verifyOtpCode()
        advanceUntilIdle()

        assertTrue("Failed verification must not navigate", events.isEmpty())
        assertEquals("No connection.", vm.uiState.value.otpError)
        collector.cancel()
    }

    @Test
    fun navigateReplacingAuthEntry_removesOtpAndEmailScreensSoBackNeverReturnsToOtp() {
        lateinit var navController: NavHostController
        composeRule.setContent {
            navController = rememberNavController()
            NavHost(navController = navController, startDestination = AppRoutes.WELCOME) {
                composable(AppRoutes.WELCOME) {}
                composable(AppRoutes.REGISTER_EMAIL) {}
                composable(AppRoutes.LOGIN_EMAIL) {}
                composable(AppRoutes.OTP_VERIFICATION) {}
                composable(AppRoutes.CREATE_PROFILE) {}
                composable(AppRoutes.PROFILE_SELECTION) {}
            }
        }
        composeRule.runOnUiThread {
            navController.navigate(AppRoutes.LOGIN_EMAIL)
            navController.navigate(AppRoutes.OTP_VERIFICATION)

            navigateReplacingAuthEntry(navController, AppRoutes.CREATE_PROFILE)
            assertEquals(AppRoutes.CREATE_PROFILE, navController.currentDestination?.route)

            // Pressing Back from CREATE_PROFILE must go to WELCOME, NOT OTP_VERIFICATION or LOGIN_EMAIL.
            navController.popBackStack()
            assertEquals(AppRoutes.WELCOME, navController.currentDestination?.route)
        }
    }

    // ---- 3. Encrypted ProfilePhotoStore persistence & isolation ----

    @Test
    fun profilePhotoStore_computesSafeInSampleSize() {
        // halfWidth=2000, halfHeight=1500: 1500/4=375 < 384 so canonical power-of-two sample size is 4 (1000x750).
        assertEquals(4, ProfilePhotoStore.computeInSampleSize(4000, 3000, 384, 384))
        // halfWidth=3000, halfHeight=2500: 2500/4=625>=384 -> 8, 2500/8=312<384 -> stops at 8.
        assertEquals(8, ProfilePhotoStore.computeInSampleSize(6000, 5000, 384, 384))
        assertEquals(1, ProfilePhotoStore.computeInSampleSize(320, 240, 384, 384))
        assertEquals(1, ProfilePhotoStore.computeInSampleSize(0, 0, 384, 384))
        assertEquals(1, ProfilePhotoStore.computeInSampleSize(-100, 500, 384, 384))
    }

    @Test
    fun profilePhotoStore_persistsEncryptedPerProfileHandlesReplaceCorruptAndDelete() = runBlocking {
        val dir = Files.createTempDirectory("keystack_photo_test").toFile()
        try {
            val store = ProfilePhotoStore(dir)
            val dekA = VaultCryptoEngine.generateDataKey()
            val dekB = VaultCryptoEngine.generateDataKey()
            val bitmapA = Bitmap.createBitmap(120, 120, Bitmap.Config.ARGB_8888).apply {
                eraseColor(Color.rgb(40, 120, 220))
            }
            val bitmapB = Bitmap.createBitmap(120, 120, Bitmap.Config.ARGB_8888).apply {
                eraseColor(Color.rgb(220, 60, 80))
            }

            // Save for profile A and verify ciphertext on disk is NOT plaintext JPEG.
            val marker1 = store.savePhotoFromBitmap("profile_alpha", dekA, bitmapA).getOrThrow()
            assertTrue(ProfilePhotoStore.isManagedPhotoMarker(marker1))
            val encryptedFile = File(dir, "profile_alpha.enc")
            assertTrue(encryptedFile.exists())
            val rawDisk = encryptedFile.readBytes()
            assertFalse("Disk photo must be encrypted", rawDisk.size >= 2 && rawDisk[0] == 0xFF.toByte() && rawDisk[1] == 0xD8.toByte())

            // Reload after simulated cache eviction (app restart).
            store.clearMemoryCache()
            val reloadedA = store.loadDecryptedPhoto("profile_alpha", dekA, marker1)
            assertNotNull(reloadedA)

            // Cross-profile isolation: profile B DEK must NOT decrypt profile A's photo.
            assertNull(store.loadDecryptedPhoto("profile_alpha", dekB, marker1))
            assertNull(store.loadDecryptedPhoto("profile_beta", dekA, marker1))

            // Replace photo updates marker and survives restart.
            val marker2 = store.savePhotoFromBitmap("profile_alpha", dekA, bitmapB).getOrThrow()
            assertNotEquals(marker1, marker2)
            assertNotNull(store.loadDecryptedPhoto("profile_alpha", dekA, marker2))

            // Corrupt file falls back gracefully to null without throwing.
            encryptedFile.writeBytes(byteArrayOf(1, 2, 3, 4, 5, 6, 7))
            store.clearMemoryCache()
            assertNull(store.loadDecryptedPhoto("profile_alpha", dekA, marker2))

            // Delete cleans up disk file.
            assertTrue(store.deletePhoto("profile_alpha"))
            assertFalse(encryptedFile.exists())

            // Path traversal is rejected.
            assertTrue(store.savePhotoFromBitmap("../evil", dekA, bitmapA).isFailure)
            assertFalse(ProfilePhotoStore.isManagedPhotoMarker("content://media/picker/123"))
        } finally {
            dir.deleteRecursively()
        }
    }

    // ---- 4. Motion timing contracts ----

    @Test
    fun vaultMotion_staysCrispAndRespectsReducedMotion() {
        val screenDurations = listOf(
            VaultMotion.NavEnter,
            VaultMotion.NavExit,
            VaultMotion.TabDuration,
            VaultMotion.ModalEnter,
            VaultMotion.ModalExit,
            VaultMotion.ViewerEnter,
            VaultMotion.ViewerExit,
            VaultMotion.SplashExit,
            VaultMotion.ThemeSwitch
        )
        screenDurations.forEach { ms ->
            assertTrue("Transition duration $ms should be crisp & calm (350..420ms)", ms in 350..420)
        }
        assertEquals(androidx.compose.animation.EnterTransition.None, VaultMotion.forwardEnter(reducedMotion = true))
        assertEquals(androidx.compose.animation.ExitTransition.None, VaultMotion.forwardExit(reducedMotion = true))
    }

    private class FakeAuthRepository(
        private val requestOtpHandler: suspend (String, AuthOtpMode, Boolean) -> AuthResult<OtpRequestOutcome> = { email, mode, _ ->
            AuthResult.Success(OtpRequestOutcome(email, 60, mode))
        },
        private val verifyOtpHandler: suspend (String, String, AuthOtpMode) -> AuthResult<AuthAccountUser> = { email, _, _ ->
            AuthResult.Success(AuthAccountUser("u-1", email, true))
        },
        private val restoreHandler: suspend () -> SessionRestoreResult = { SessionRestoreResult.NoSession }
    ) : AuthRepository {
        override val isConfigured: Boolean = true
        override val currentUser: AuthAccountUser? = null
        override val currentSessionState: AccountSessionState = AccountSessionState.SignedOut

        override suspend fun requestOtp(email: String, mode: AuthOtpMode, termsAccepted: Boolean) =
            requestOtpHandler(email, mode, termsAccepted)

        override suspend fun verifyOtp(email: String, code: String, mode: AuthOtpMode) =
            verifyOtpHandler(email, code, mode)

        override suspend fun restoreSession() = restoreHandler()

        override suspend fun refreshSession() =
            AuthResult.Failure(AuthError(AuthErrorKind.SESSION_EXPIRED, "expired"))

        override suspend fun refreshAccountInfo() =
            AuthResult.Failure(AuthError(AuthErrorKind.SESSION_EXPIRED, "expired"))

        override suspend fun requestEmailChange(newEmail: String): AuthResult<EmailChangeOutcome> =
            AuthResult.Success(EmailChangeOutcome(newEmail, 60))

        override suspend fun verifyEmailChangeOtp(newEmail: String, code: String): AuthResult<AuthAccountUser> =
            AuthResult.Success(AuthAccountUser("u-1", newEmail, true))

        override suspend fun signOut() = AuthResult.Success(Unit)

        override fun clearTransientErrors() = Unit
    }
}
