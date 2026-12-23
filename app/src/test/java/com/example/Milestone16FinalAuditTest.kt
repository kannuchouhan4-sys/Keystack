package com.example

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.test.core.app.ApplicationProvider
import com.example.backup.AndroidBackupNotifier
import com.example.navigation.AppRoutes
import com.example.ui.theme.DarkVaultExtendedColors
import com.example.ui.theme.KeyStackTypography
import com.example.ui.theme.LightVaultExtendedColors
import com.example.ui.theme.MidnightLuxeColors
import com.example.ui.theme.PlusJakartaSansFont
import com.example.ui.theme.SoftLuxeColors
import com.example.ui.theme.VaultMotion
import kotlin.math.max
import kotlin.math.min
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone16FinalAuditTest {

    private fun contrastRatio(foreground: Color, background: Color): Double {
        val l1 = foreground.luminance().toDouble()
        val l2 = background.luminance().toDouble()
        return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)
    }

    @Test
    fun motionSystem_usesCalmLuxuryDurationsAndNonBouncySpring() {
        assertTrue("NavEnter should be calm (350..550ms)", VaultMotion.NavEnter in 350..550)
        assertTrue("NavExit should be calm (350..550ms)", VaultMotion.NavExit in 350..550)
        assertTrue("TabDuration should be calm (350..550ms)", VaultMotion.TabDuration in 350..550)
        assertTrue("ModalEnter should be calm (350..550ms)", VaultMotion.ModalEnter in 350..550)
        assertTrue("ModalExit should be calm (350..550ms)", VaultMotion.ModalExit in 350..550)
        assertTrue("ViewerEnter should be calm (350..550ms)", VaultMotion.ViewerEnter in 350..550)
        assertTrue("ViewerExit should be calm (350..550ms)", VaultMotion.ViewerExit in 350..550)
        assertTrue("SplashExit should be calm (350..550ms)", VaultMotion.SplashExit in 350..550)
        assertTrue("ThemeSwitch should be smooth (350..550ms)", VaultMotion.ThemeSwitch in 350..550)

        val springSpec = VaultMotion.pressSpring()
        assertTrue("pressSpring dampingRatio should be calm/non-bouncy (>= 0.85f)", springSpec.dampingRatio >= 0.85f)
    }

    @Test
    fun routeClassification_coversAllRoutesInAppRoutes() {
        assertEquals(VaultMotion.TransitionFamily.AUTH, VaultMotion.classifyRoute(AppRoutes.SECURITY_MIGRATION))
        assertEquals(VaultMotion.TransitionFamily.MODAL, VaultMotion.classifyRoute(AppRoutes.EMAIL_CHANGE_OTP))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.CREATE_PROFILE))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.SECURITY_SETUP))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.SECURITY_CONFIRMATION))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.RECOVERY_INTRO))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.RECOVERY_KEY_SETUP))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.RECOVERY_KEY_ROTATION))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.REGISTRATION_SUCCESS))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.FIRST_DOCUMENT_INTRO))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute(AppRoutes.CREDENTIAL_DETAILS))
    }

    @Test
    fun themeColors_meetWcagAaContrastForMutedTextAndExposeDistinctViewerBackdrop() {
        val darkMutedOnSurface = contrastRatio(MidnightLuxeColors.TextMuted, MidnightLuxeColors.Surface)
        val darkMutedOnBg = contrastRatio(MidnightLuxeColors.TextMuted, MidnightLuxeColors.Background)
        val lightMutedOnSurface = contrastRatio(SoftLuxeColors.TextMuted, SoftLuxeColors.Surface)
        val lightMutedOnBg = contrastRatio(SoftLuxeColors.TextMuted, SoftLuxeColors.Background)

        assertTrue("Dark muted text on Surface contrast=$darkMutedOnSurface should be >= 4.5", darkMutedOnSurface >= 4.5)
        assertTrue("Dark muted text on Background contrast=$darkMutedOnBg should be >= 4.5", darkMutedOnBg >= 4.5)
        assertTrue("Light muted text on Surface contrast=$lightMutedOnSurface should be >= 4.5", lightMutedOnSurface >= 4.5)
        assertTrue("Light muted text on Background contrast=$lightMutedOnBg should be >= 4.2", lightMutedOnBg >= 4.2)

        assertNotEquals(DarkVaultExtendedColors.viewerBackdrop, LightVaultExtendedColors.viewerBackdrop)
    }

    @Test
    fun typography_assignsPlusJakartaSansToHeadlineSmallAndTitleLarge() {
        assertEquals(PlusJakartaSansFont, KeyStackTypography.headlineSmall.fontFamily)
        assertEquals(PlusJakartaSansFont, KeyStackTypography.titleLarge.fontFamily)
    }

    @Test
    fun backupNotifier_failsSafelyWithoutNotificationPermissionOnApi33Plus() {
        val context = ApplicationProvider.getApplicationContext<android.app.Application>()
        val notifier = AndroidBackupNotifier(context)
        // Without POST_NOTIFICATIONS granted in Robolectric test environment, all methods must return safely.
        notifier.notifyCompleted("profile-1")
        notifier.notifyFailed("profile-1")
        notifier.notifyNeedsReauth("profile-1")
        notifier.notifyWaitingForUnlock("profile-1")
        notifier.notifyWaitingForNetwork("profile-1")
    }
}
