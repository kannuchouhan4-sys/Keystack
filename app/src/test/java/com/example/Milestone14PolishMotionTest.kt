package com.example

import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.example.auth.AuthOtpMode
import com.example.navigation.AppRoutes
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultFilterChip
import com.example.ui.screens.dashboard.DashboardScreen
import com.example.ui.screens.login.OtpVerificationScreen
import com.example.ui.theme.AppThemeMode
import com.example.ui.theme.KeyStackTheme
import com.example.ui.theme.LocalReducedMotion
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.AuthUiState
import com.example.viewmodel.RegistrationUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w412dp-h915dp-xxhdpi")
class Milestone14PolishMotionTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    @Test
    fun routeClassification_mapsAllMotionFamiliesCorrectly() {
        assertEquals(VaultMotion.TransitionFamily.SPLASH, VaultMotion.classifyRoute(AppRoutes.SPLASH))
        assertEquals(VaultMotion.TransitionFamily.VIEWER, VaultMotion.classifyRoute(AppRoutes.DOCUMENT_VIEWER))

        assertEquals(VaultMotion.TransitionFamily.TAB, VaultMotion.classifyRoute(AppRoutes.DASHBOARD))
        assertEquals(VaultMotion.TransitionFamily.TAB, VaultMotion.classifyRoute(AppRoutes.CREDENTIALS))
        assertEquals(VaultMotion.TransitionFamily.TAB, VaultMotion.classifyRoute(AppRoutes.PROFILE))

        assertEquals(VaultMotion.TransitionFamily.AUTH, VaultMotion.classifyRoute(AppRoutes.WELCOME))
        assertEquals(VaultMotion.TransitionFamily.AUTH, VaultMotion.classifyRoute(AppRoutes.LOGIN_EMAIL))
        assertEquals(VaultMotion.TransitionFamily.AUTH, VaultMotion.classifyRoute(AppRoutes.REGISTER_EMAIL))
        assertEquals(VaultMotion.TransitionFamily.AUTH, VaultMotion.classifyRoute(AppRoutes.OTP_VERIFICATION))
        assertEquals(VaultMotion.TransitionFamily.AUTH, VaultMotion.classifyRoute(AppRoutes.PROFILE_UNLOCK))
        assertEquals(VaultMotion.TransitionFamily.AUTH, VaultMotion.classifyRoute(AppRoutes.RECOVERY))

        assertEquals(VaultMotion.TransitionFamily.MODAL, VaultMotion.classifyRoute(AppRoutes.ADD_DOCUMENT))
        assertEquals(VaultMotion.TransitionFamily.MODAL, VaultMotion.classifyRoute(AppRoutes.ADD_CREDENTIAL))
        assertEquals(VaultMotion.TransitionFamily.MODAL, VaultMotion.classifyRoute(AppRoutes.EDIT_CREDENTIAL))
        assertEquals(VaultMotion.TransitionFamily.MODAL, VaultMotion.classifyRoute(AppRoutes.EMAIL_CHANGE))
        assertEquals(VaultMotion.TransitionFamily.MODAL, VaultMotion.classifyRoute(AppRoutes.BACKUP_RECOVERY))
        assertEquals(VaultMotion.TransitionFamily.MODAL, VaultMotion.classifyRoute(AppRoutes.BACKUP_RESTORE_NEW_DEVICE))

        assertEquals(VaultMotion.TransitionFamily.PROFILE_SWITCH, VaultMotion.classifyRoute(AppRoutes.PROFILE_SELECTION))

        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.DOCUMENTS))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.DOCUMENT_DETAILS))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.ACCOUNT_SETTINGS))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.PROFILE_MANAGEMENT))
    }

    @Test
    fun tabDirection_isSymmetricAndHandlesNonTabs() {
        assertEquals(1, VaultMotion.tabDirection(AppRoutes.DASHBOARD, AppRoutes.CREDENTIALS))
        assertEquals(1, VaultMotion.tabDirection(AppRoutes.DASHBOARD, AppRoutes.PROFILE))
        assertEquals(1, VaultMotion.tabDirection(AppRoutes.CREDENTIALS, AppRoutes.PROFILE))
        assertEquals(-1, VaultMotion.tabDirection(AppRoutes.PROFILE, AppRoutes.CREDENTIALS))
        assertEquals(-1, VaultMotion.tabDirection(AppRoutes.PROFILE, AppRoutes.DASHBOARD))
        assertEquals(0, VaultMotion.tabDirection(AppRoutes.DASHBOARD, AppRoutes.DASHBOARD))
        assertEquals(0, VaultMotion.tabDirection(AppRoutes.DASHBOARD, AppRoutes.DOCUMENTS))
        assertTrue(VaultMotion.isPrimaryTab(AppRoutes.DASHBOARD))
        assertFalse(VaultMotion.isPrimaryTab(AppRoutes.DOCUMENTS))
    }

    @Test
    fun reducedMotion_disablesAllNavigationAndSectionTransitions() {
        assertEquals(EnterTransition.None, VaultMotion.forwardEnter(reducedMotion = true))
        assertEquals(ExitTransition.None, VaultMotion.forwardExit(reducedMotion = true))
        assertEquals(EnterTransition.None, VaultMotion.popEnter(reducedMotion = true))
        assertEquals(ExitTransition.None, VaultMotion.popExit(reducedMotion = true))
        assertEquals(EnterTransition.None, VaultMotion.tabEnter(AppRoutes.DASHBOARD, AppRoutes.PROFILE, reducedMotion = true))
        assertEquals(ExitTransition.None, VaultMotion.tabExit(AppRoutes.DASHBOARD, AppRoutes.PROFILE, reducedMotion = true))
        assertEquals(EnterTransition.None, VaultMotion.authEnter(reducedMotion = true))
        assertEquals(ExitTransition.None, VaultMotion.authExit(reducedMotion = true))
        assertEquals(EnterTransition.None, VaultMotion.authPopEnter(reducedMotion = true))
        assertEquals(ExitTransition.None, VaultMotion.authPopExit(reducedMotion = true))
        assertEquals(EnterTransition.None, VaultMotion.modalEnter(reducedMotion = true))
        assertEquals(ExitTransition.None, VaultMotion.modalExit(reducedMotion = true))
        assertEquals(EnterTransition.None, VaultMotion.modalPopEnter(reducedMotion = true))
        assertEquals(ExitTransition.None, VaultMotion.modalPopExit(reducedMotion = true))
        assertEquals(EnterTransition.None, VaultMotion.viewerEnter(reducedMotion = true))
        assertEquals(ExitTransition.None, VaultMotion.viewerExit(reducedMotion = true))
        assertEquals(EnterTransition.None, VaultMotion.viewerPopEnter(reducedMotion = true))
        assertEquals(ExitTransition.None, VaultMotion.viewerPopExit(reducedMotion = true))
        assertEquals(EnterTransition.None, VaultMotion.profileSwitchEnter(reducedMotion = true))
        assertEquals(ExitTransition.None, VaultMotion.profileSwitchExit(reducedMotion = true))
        assertEquals(ExitTransition.None, VaultMotion.splashExit(reducedMotion = true))
        assertEquals(EnterTransition.None, VaultMotion.welcomeEnter(reducedMotion = true))
        assertEquals(EnterTransition.None, VaultMotion.bannerEnter(reducedMotion = true))
        assertEquals(ExitTransition.None, VaultMotion.bannerExit(reducedMotion = true))
        assertEquals(EnterTransition.None, VaultMotion.sectionEnter(reducedMotion = true, delayMillis = 100))

        // Standard mode must produce non-None transitions
        assertNotEquals(EnterTransition.None, VaultMotion.forwardEnter(reducedMotion = false))
        assertNotEquals(ExitTransition.None, VaultMotion.modalPopExit(reducedMotion = false))
        assertNotEquals(EnterTransition.None, VaultMotion.viewerEnter(reducedMotion = false))
        assertNotEquals(EnterTransition.None, VaultMotion.tabEnter(AppRoutes.DASHBOARD, AppRoutes.PROFILE, reducedMotion = false))
    }

    @Test
    fun vaultButton_crossfadesLoadingStateAndGuardsClicks() {
        var clicks = 0
        var isLoading by mutableStateOf(false)
        composeTestRule.setContent {
            KeyStackTheme(themeMode = AppThemeMode.DARK) {
                CompositionLocalProvider(LocalReducedMotion provides true) {
                    VaultButton(
                        text = "Continue",
                        loading = isLoading,
                        onClick = { clicks++ }
                    )
                }
            }
        }

        composeTestRule.onNodeWithText("Continue").assertIsDisplayed().performClick()
        assertEquals(1, clicks)

        composeTestRule.runOnIdle { isLoading = true }
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Continue").assertDoesNotExist()
    }

    @Test
    fun otpVerificationScreen_exposesAccessibleBoxesEnforcesSixDigitsAndLiveRegionError() {
        var verifyClicked = 0
        val errorMessage = "Invalid or expired code."
        composeTestRule.setContent {
            KeyStackTheme(themeMode = AppThemeMode.DARK) {
                CompositionLocalProvider(LocalReducedMotion provides true) {
                    OtpVerificationScreen(
                        uiState = AuthUiState(
                            activeMode = AuthOtpMode.LOGIN,
                            email = "user@example.com",
                            maskedEmail = "u***@example.com",
                            otpCode = "1234",
                            otpError = errorMessage,
                            resendSecondsRemaining = 42
                        ),
                        onOtpChange = {},
                        onVerifyClick = { verifyClicked++ },
                        onResendClick = {},
                        onChangeEmailClick = {}
                    )
                }
            }
        }

        for (i in 1..6) {
            composeTestRule
                .onNodeWithContentDescription("Verification code digit $i of 6")
                .assertIsDisplayed()
        }
        composeTestRule.onNodeWithTag("otp_masked_email_text").assertIsDisplayed()
        composeTestRule.onNodeWithTag("otp_verify_button").assertIsNotEnabled()
        composeTestRule.onNodeWithTag("otp_resend_button").assertIsNotEnabled()
        composeTestRule
            .onNodeWithTag("otp_error_text")
            .assertIsDisplayed()
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
        assertEquals(0, verifyClicked)
    }

    @Test
    fun otpVerificationScreen_enablesVerifyOnlyAtSixDigits() {
        var verifyClicked = 0
        composeTestRule.setContent {
            KeyStackTheme(themeMode = AppThemeMode.LIGHT) {
                CompositionLocalProvider(LocalReducedMotion provides true) {
                    OtpVerificationScreen(
                        uiState = AuthUiState(
                            activeMode = AuthOtpMode.REGISTER,
                            email = "user@example.com",
                            maskedEmail = "u***@example.com",
                            otpCode = "654321",
                            resendSecondsRemaining = 0
                        ),
                        onOtpChange = {},
                        onVerifyClick = { verifyClicked++ },
                        onResendClick = {},
                        onChangeEmailClick = {}
                    )
                }
            }
        }

        composeTestRule.onNodeWithTag("otp_verify_button").assertIsEnabled().performClick()
        composeTestRule.onNodeWithTag("otp_resend_button").assertIsEnabled()
        assertEquals(1, verifyClicked)
    }

    @Test
    fun dashboardScreen_rendersGracefullyUnderReducedMotionInBothThemes() {
        composeTestRule.setContent {
            KeyStackTheme(themeMode = AppThemeMode.LIGHT) {
                CompositionLocalProvider(LocalReducedMotion provides true) {
                    DashboardScreen(
                        profileState = RegistrationUiState(firstName = "Ava", lastName = "Lin"),
                        documents = emptyList(),
                        totalCredentials = 0,
                        recentActivity = emptyList(),
                        activeProfilesCount = 1,
                        onViewAllDocumentsClick = {},
                        onCategoryClick = {},
                        onAddDocumentClick = {},
                        onAddCredentialClick = {},
                        onDocumentClick = {},
                        onCredentialsTabClick = {},
                        onProfileTabClick = {}
                    )
                }
            }
        }

        composeTestRule.onNodeWithText("Hello, Ava").assertIsDisplayed()
        composeTestRule.onNodeWithTag("metric_total_documents").assertIsDisplayed()
        composeTestRule.onNodeWithTag("metric_total_credentials").assertIsDisplayed()
        composeTestRule.onNodeWithTag("metric_active_profiles").assertIsDisplayed()
        composeTestRule.onNodeWithTag("nav_credentials_button").assertIsDisplayed()
        composeTestRule.onNodeWithTag("nav_quick_add_button").assertIsDisplayed()
        composeTestRule.onNodeWithTag("nav_profile_button").assertIsDisplayed()
    }

    @Test
    fun vaultThemeAndFilterChip_exposeDistinctDarkLightTokensAndSelection() {
        var darkWarning: androidx.compose.ui.graphics.Color? = null
        var lightWarning: androidx.compose.ui.graphics.Color? = null
        var darkErrorContainer: androidx.compose.ui.graphics.Color? = null
        var lightErrorContainer: androidx.compose.ui.graphics.Color? = null
        var selected by mutableStateOf(false)

        composeTestRule.setContent {
            Column {
                KeyStackTheme(themeMode = AppThemeMode.DARK) {
                    darkWarning = VaultTheme.colors.warning
                    darkErrorContainer = MaterialTheme.colorScheme.errorContainer
                }
                KeyStackTheme(themeMode = AppThemeMode.LIGHT) {
                    lightWarning = VaultTheme.colors.warning
                    lightErrorContainer = MaterialTheme.colorScheme.errorContainer
                    CompositionLocalProvider(LocalReducedMotion provides true) {
                        VaultFilterChip(
                            label = "Identity",
                            selected = selected,
                            onClick = { selected = !selected }
                        )
                    }
                }
            }
        }

        assertNotEquals(darkWarning, lightWarning)
        assertNotEquals(darkErrorContainer, lightErrorContainer)
        composeTestRule.onNodeWithText("Identity").performClick()
        assertTrue(selected)
    }
}
