package com.example

import android.app.Application
import android.content.Intent
import android.os.Bundle
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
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
import java.io.File
import java.lang.reflect.Modifier
import kotlin.math.max
import kotlin.math.min
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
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

    private fun compositeOver(foreground: Color, alpha: Float, background: Color): Color {
        val inv = 1f - alpha
        return Color(
            red = foreground.red * alpha + background.red * inv,
            green = foreground.green * alpha + background.green * inv,
            blue = foreground.blue * alpha + background.blue * inv,
            alpha = 1f
        )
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
    fun routeRegistry_andMotionClassification_exhaustivelyCoverEveryDeclaredRoute() {
        val reflectedRoutes = AppRoutes::class.java.declaredFields
            .filter { field ->
                Modifier.isStatic(field.modifiers) &&
                    Modifier.isFinal(field.modifiers) &&
                    field.type == String::class.java &&
                    !field.name.endsWith("_ARG")
            }
            .map { field ->
                field.isAccessible = true
                field.name to (field.get(null) as String)
            }

        val reflectedValues = reflectedRoutes.map { it.second }
        val reflectedSet = reflectedValues.toSet()

        // No duplicate route values declared in AppRoutes.
        assertEquals(
            "Duplicate route string values detected in AppRoutes: $reflectedRoutes",
            reflectedValues.size,
            reflectedSet.size
        )
        // AppRoutes.allRoutes must have no duplicates, missing entries, or stale extras.
        assertEquals(
            "Duplicate entries detected in AppRoutes.allRoutes",
            AppRoutes.allRoutes.size,
            AppRoutes.allRoutes.toSet().size
        )
        assertEquals(
            "AppRoutes.allRoutes does not match all declared route constants in AppRoutes",
            reflectedSet,
            AppRoutes.allRoutes.toSet()
        )
        // VaultMotion.routeFamilies must explicitly classify EVERY declared route with zero extras.
        assertEquals(
            "VaultMotion.routeFamilies must match AppRoutes.allRoutes exactly",
            reflectedSet,
            VaultMotion.routeFamilies.keys
        )
        for (route in AppRoutes.allRoutes) {
            assertTrue("Route '$route' must be explicitly classified", VaultMotion.isExplicitlyClassified(route))
            // Calling classifyRoute must succeed for every declared route.
            VaultMotion.classifyRoute(route)
        }
        // Verify all declared routes appear in AppNavigation NavHost composable(...) blocks.
        val navFile = listOf(
            File("src/main/java/com/example/navigation/AppNavigation.kt"),
            File("app/src/main/java/com/example/navigation/AppNavigation.kt")
        ).firstOrNull { it.exists() }
        if (navFile != null) {
            val content = navFile.readText()
            val composableRefs = Regex("""composable\s*\(\s*route\s*=\s*AppRoutes\.([A-Z0-9_]+)""")
                .findAll(content)
                .map { it.groupValues[1] }
                .toList()
            val declaredNames = reflectedRoutes.map { it.first }.toSet()
            assertEquals(
                "Duplicate composable(route = AppRoutes.*) declarations in AppNavigation.kt",
                composableRefs.size,
                composableRefs.toSet().size
            )
            assertEquals(
                "NavHost composable routes in AppNavigation.kt must match AppRoutes constants exactly",
                declaredNames,
                composableRefs.toSet()
            )
        }
    }

    @Test
    fun routeClassification_normalizesAllParameterizedAndResolvedArgumentRoutes() {
        val samplePairs = listOf(
            AppRoutes.documentDetailsRoute("doc-alpha-123") to (AppRoutes.DOCUMENT_DETAILS to VaultMotion.TransitionFamily.DRILL_DOWN),
            AppRoutes.documentViewerRoute("doc-viewer-456") to (AppRoutes.DOCUMENT_VIEWER to VaultMotion.TransitionFamily.VIEWER),
            AppRoutes.credentialDetailsRoute("cred-details-789") to (AppRoutes.CREDENTIAL_DETAILS to VaultMotion.TransitionFamily.DRILL_DOWN),
            AppRoutes.editCredentialRoute("cred-edit-012") to (AppRoutes.EDIT_CREDENTIAL to VaultMotion.TransitionFamily.MODAL)
        )
        assertEquals(
            setOf(
                AppRoutes.DOCUMENT_DETAILS,
                AppRoutes.DOCUMENT_VIEWER,
                AppRoutes.CREDENTIAL_DETAILS,
                AppRoutes.EDIT_CREDENTIAL
            ),
            AppRoutes.parameterizedRoutes.toSet()
        )
        for ((resolved, expected) in samplePairs) {
            val (canonical, family) = expected
            assertEquals(canonical, VaultMotion.normalizeRoutePattern(canonical))
            assertEquals(canonical, VaultMotion.normalizeRoutePattern(resolved))
            assertEquals(family, VaultMotion.classifyRoute(canonical))
            assertEquals(family, VaultMotion.classifyRoute(resolved))
            assertTrue(VaultMotion.isExplicitlyClassified(resolved))
        }
        // Edge cases: null, blank, empty arg suffix, unknown route
        assertNull(VaultMotion.normalizeRoutePattern(null))
        assertNull(VaultMotion.normalizeRoutePattern(""))
        assertNull(VaultMotion.normalizeRoutePattern("document_viewer/"))
        assertFalse(VaultMotion.isExplicitlyClassified("unknown_future_route"))
        assertEquals(VaultMotion.TransitionFamily.DRILL_DOWN, VaultMotion.classifyRoute("unknown_future_route"))
    }

    @Test
    fun transitionResolvers_handleForwardReverseAndReducedMotionConsistently() {
        // Splash -> Welcome & Splash -> Unlock
        assertEquals(
            VaultMotion.NavigationTransitionKind.WELCOME_ENTER,
            VaultMotion.resolveEnterKind(AppRoutes.SPLASH, AppRoutes.WELCOME, reducedMotion = false)
        )
        assertEquals(
            VaultMotion.NavigationTransitionKind.SPLASH_EXIT,
            VaultMotion.resolveExitKind(AppRoutes.SPLASH, AppRoutes.WELCOME, reducedMotion = false)
        )
        assertEquals(
            VaultMotion.NavigationTransitionKind.AUTH_ENTER,
            VaultMotion.resolveEnterKind(AppRoutes.SPLASH, AppRoutes.PROFILE_UNLOCK, reducedMotion = false)
        )

        // Primary tabs (symmetric)
        assertEquals(1, VaultMotion.tabDirection(AppRoutes.DASHBOARD, AppRoutes.CREDENTIALS))
        assertEquals(-1, VaultMotion.tabDirection(AppRoutes.PROFILE, AppRoutes.DASHBOARD))
        assertEquals(
            VaultMotion.NavigationTransitionKind.TAB,
            VaultMotion.resolveEnterKind(AppRoutes.DASHBOARD, AppRoutes.PROFILE, reducedMotion = false)
        )
        assertEquals(
            VaultMotion.NavigationTransitionKind.TAB,
            VaultMotion.resolvePopExitKind(AppRoutes.PROFILE, AppRoutes.DASHBOARD, reducedMotion = false)
        )

        // Viewer using RESOLVED argument route (not just pattern!)
        val viewerResolved = AppRoutes.documentViewerRoute("doc-99")
        val detailsResolved = AppRoutes.documentDetailsRoute("doc-99")
        assertEquals(
            VaultMotion.NavigationTransitionKind.VIEWER_ENTER,
            VaultMotion.resolveEnterKind(detailsResolved, viewerResolved, reducedMotion = false)
        )
        assertEquals(
            VaultMotion.NavigationTransitionKind.VIEWER_EXIT,
            VaultMotion.resolveExitKind(detailsResolved, viewerResolved, reducedMotion = false)
        )
        assertEquals(
            VaultMotion.NavigationTransitionKind.VIEWER_POP_ENTER,
            VaultMotion.resolvePopEnterKind(viewerResolved, detailsResolved, reducedMotion = false)
        )
        assertEquals(
            VaultMotion.NavigationTransitionKind.VIEWER_POP_EXIT,
            VaultMotion.resolvePopExitKind(viewerResolved, detailsResolved, reducedMotion = false)
        )

        // Modal with resolved argument route (edit_credential/{credId})
        val editResolved = AppRoutes.editCredentialRoute("cred-7")
        val credResolved = AppRoutes.credentialDetailsRoute("cred-7")
        assertEquals(
            VaultMotion.NavigationTransitionKind.MODAL_ENTER,
            VaultMotion.resolveEnterKind(credResolved, editResolved, reducedMotion = false)
        )
        assertEquals(
            VaultMotion.NavigationTransitionKind.MODAL_POP_EXIT,
            VaultMotion.resolvePopExitKind(editResolved, credResolved, reducedMotion = false)
        )

        // Profile switching
        assertEquals(
            VaultMotion.NavigationTransitionKind.PROFILE_SWITCH_ENTER,
            VaultMotion.resolveEnterKind(AppRoutes.WELCOME, AppRoutes.PROFILE_SELECTION, reducedMotion = false)
        )
        assertEquals(
            VaultMotion.NavigationTransitionKind.PROFILE_SWITCH_ENTER,
            VaultMotion.resolveEnterKind(AppRoutes.PROFILE_SELECTION, AppRoutes.PROFILE_UNLOCK, reducedMotion = false)
        )
        assertEquals(
            VaultMotion.NavigationTransitionKind.PROFILE_SWITCH_EXIT,
            VaultMotion.resolvePopExitKind(AppRoutes.PROFILE_SELECTION, AppRoutes.WELCOME, reducedMotion = false)
        )

        // Auth & OTP
        assertEquals(
            VaultMotion.NavigationTransitionKind.AUTH_ENTER,
            VaultMotion.resolveEnterKind(AppRoutes.LOGIN_EMAIL, AppRoutes.OTP_VERIFICATION, reducedMotion = false)
        )
        assertEquals(
            VaultMotion.NavigationTransitionKind.AUTH_POP_EXIT,
            VaultMotion.resolvePopExitKind(AppRoutes.OTP_VERIFICATION, AppRoutes.LOGIN_EMAIL, reducedMotion = false)
        )

        // Reduced motion disables ALL enter/exit/popEnter/popExit transitions for EVERY route
        for (route in AppRoutes.allRoutes) {
            assertEquals(
                EnterTransition.None,
                VaultMotion.resolveEnterTransition(AppRoutes.DASHBOARD, route, reducedMotion = true)
            )
            assertEquals(
                ExitTransition.None,
                VaultMotion.resolveExitTransition(AppRoutes.DASHBOARD, route, reducedMotion = true)
            )
            assertEquals(
                EnterTransition.None,
                VaultMotion.resolvePopEnterTransition(route, AppRoutes.DASHBOARD, reducedMotion = true)
            )
            assertEquals(
                ExitTransition.None,
                VaultMotion.resolvePopExitTransition(route, AppRoutes.DASHBOARD, reducedMotion = true)
            )
        }
    }

    @Test
    fun themeColors_strictlyMeetWcagAaFourPointFiveAcrossAllSolidAndCompositedBackgrounds() {
        val lightBackgrounds = mapOf(
            "Background" to SoftLuxeColors.Background,
            "BackgroundSecondary" to SoftLuxeColors.BackgroundSecondary,
            "Surface" to SoftLuxeColors.Surface,
            "SurfaceContainerLow" to Color(0xFFFAFBFD),
            "SurfaceContainerHigh" to Color(0xFFF1F3F8),
            "SurfaceContainerHighest" to Color(0xFFE7EBF3),
            "SecondaryContainer" to Color(0xFFECEFF6),
            "ViewerBackdrop" to SoftLuxeColors.ViewerBackdrop,
            "AccentSoftOnBg" to compositeOver(SoftLuxeColors.PrimaryAccent, 0x14 / 255f, SoftLuxeColors.Background),
            "PrimaryContainerOnSurf" to compositeOver(SoftLuxeColors.PrimaryAccent, 0x1A / 255f, SoftLuxeColors.Surface),
            "ErrorContainerOnSurf" to compositeOver(SoftLuxeColors.Error, 0x1F / 255f, SoftLuxeColors.Surface)
        )
        val lightForegrounds = mapOf(
            "TextPrimary" to SoftLuxeColors.TextPrimary,
            "TextSecondary" to SoftLuxeColors.TextSecondary,
            "TextMuted" to SoftLuxeColors.TextMuted,
            "PrimaryAccent" to SoftLuxeColors.PrimaryAccent,
            "SecondaryAccent" to SoftLuxeColors.SecondaryAccent,
            "Success" to SoftLuxeColors.Success,
            "Warning" to SoftLuxeColors.Warning,
            "Error" to SoftLuxeColors.Error
        )
        for ((fgName, fgColor) in lightForegrounds) {
            for ((bgName, bgColor) in lightBackgrounds) {
                val r = contrastRatio(fgColor, bgColor)
                assertTrue(
                    "SoftLuxe $fgName on $bgName contrast=${"%.2f".format(r)}:1 must be >= 4.5:1",
                    r >= 4.5
                )
            }
        }
        assertTrue(contrastRatio(SoftLuxeColors.OnAccent, SoftLuxeColors.PrimaryAccent) >= 4.5)
        assertTrue(contrastRatio(SoftLuxeColors.OnAccent, SoftLuxeColors.SecondaryAccent) >= 4.5)
        assertTrue(contrastRatio(SoftLuxeColors.OnAccent, SoftLuxeColors.Error) >= 4.5)

        val darkBackgrounds = mapOf(
            "Background" to MidnightLuxeColors.Background,
            "BackgroundSecondary" to MidnightLuxeColors.BackgroundSecondary,
            "Surface" to MidnightLuxeColors.Surface,
            "SurfaceElevated" to MidnightLuxeColors.SurfaceElevated,
            "SurfaceContainerHighest" to Color(0xFF23324D),
            "ViewerBackdrop" to MidnightLuxeColors.ViewerBackdrop,
            "PrimaryContainerOnSurf" to compositeOver(MidnightLuxeColors.PrimaryAccent, 0x28 / 255f, MidnightLuxeColors.Surface),
            "AccentSoftOnSurf" to compositeOver(MidnightLuxeColors.PrimaryAccent, 0x24 / 255f, MidnightLuxeColors.Surface),
            "ErrorContainerOnSurf" to compositeOver(MidnightLuxeColors.Error, 0x2E / 255f, MidnightLuxeColors.Surface)
        )
        val darkForegrounds = mapOf(
            "TextPrimary" to MidnightLuxeColors.TextPrimary,
            "TextSecondary" to MidnightLuxeColors.TextSecondary,
            "TextMuted" to MidnightLuxeColors.TextMuted,
            "PrimaryAccent" to MidnightLuxeColors.PrimaryAccent,
            "SecondaryAccent" to MidnightLuxeColors.SecondaryAccent,
            "Success" to MidnightLuxeColors.Success,
            "Warning" to MidnightLuxeColors.Warning,
            "Error" to MidnightLuxeColors.Error
        )
        for ((fgName, fgColor) in darkForegrounds) {
            for ((bgName, bgColor) in darkBackgrounds) {
                val r = contrastRatio(fgColor, bgColor)
                assertTrue(
                    "MidnightLuxe $fgName on $bgName contrast=${"%.2f".format(r)}:1 must be >= 4.5:1",
                    r >= 4.5
                )
            }
        }
        assertTrue(contrastRatio(MidnightLuxeColors.OnAccent, MidnightLuxeColors.PrimaryAccent) >= 4.5)
        assertTrue(contrastRatio(MidnightLuxeColors.OnAccent, MidnightLuxeColors.SecondaryAccent) >= 4.5)
        assertTrue(contrastRatio(MidnightLuxeColors.OnAccent, MidnightLuxeColors.Error) >= 4.5)

        assertNotEquals(DarkVaultExtendedColors.viewerBackdrop, LightVaultExtendedColors.viewerBackdrop)
    }

    @Test
    fun typography_assignsPlusJakartaSansToHeadlineSmallAndTitleLarge() {
        assertEquals(PlusJakartaSansFont, KeyStackTypography.headlineSmall.fontFamily)
        assertEquals(PlusJakartaSansFont, KeyStackTypography.titleLarge.fontFamily)
    }

    @Test
    fun backupNotifier_failsSafelyWithoutNotificationPermissionOnApi33Plus() {
        val context = ApplicationProvider.getApplicationContext<Application>()
        val notifier = AndroidBackupNotifier(context)
        notifier.notifyCompleted("profile-1")
        notifier.notifyFailed("profile-1")
        notifier.notifyNeedsReauth("profile-1")
        notifier.notifyWaitingForUnlock("profile-1")
        notifier.notifyWaitingForNetwork("profile-1")
    }

    @Test
    fun mainActivity_preservesOpenBackupRequestAcrossRecreation() {
        val intent = Intent(ApplicationProvider.getApplicationContext(), MainActivity::class.java).apply {
            putExtra(AndroidBackupNotifier.EXTRA_OPEN_BACKUP_RECOVERY, true)
        }
        val firstActivity = org.robolectric.Robolectric.buildActivity(MainActivity::class.java, intent).get()
        firstActivity.handleBackupNavigationIntentForTest(intent)
        assertTrue(firstActivity.isOpenBackupRequestedForTest())
        assertFalse(intent.hasExtra(AndroidBackupNotifier.EXTRA_OPEN_BACKUP_RECOVERY))

        val outState = Bundle()
        firstActivity.persistOpenBackupState(outState)
        assertTrue(outState.getBoolean("keystack_open_backup_requested", false))

        val recreatedActivity = org.robolectric.Robolectric.buildActivity(MainActivity::class.java).get()
        recreatedActivity.restoreOpenBackupState(outState)
        assertTrue(recreatedActivity.isOpenBackupRequestedForTest())

        val emptyActivity = org.robolectric.Robolectric.buildActivity(MainActivity::class.java).get()
        emptyActivity.restoreOpenBackupState(null)
        assertFalse(emptyActivity.isOpenBackupRequestedForTest())
    }
}
