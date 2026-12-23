package com.example.ui.theme

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.EaseOutCubic
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.interaction.InteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.IntOffset
import com.example.navigation.AppRoutes

/**
 * Unified Midnight Luxe / Soft Luxe motion design system for KeyStack.
 *
 * Principles:
 * - GPU-friendly transform & alpha animations only (no heavy blur or layout churn).
 * - Calm, intentional luxury feel — never bouncy, cartoonish, or slow.
 * - Strictly honors system reduced-motion settings ([VaultTheme.isReducedMotion]).
 * - Never blocks security gating, encryption, decryption, or back navigation.
 */
object VaultMotion {
    const val Micro = 160
    const val Quick = 220
    const val Standard = 320
    const val ThemeSwitch = 380
    const val NavEnter = 480
    const val NavExit = 380
    const val TabDuration = 400
    const val ModalEnter = 460
    const val ModalExit = 360
    const val ViewerEnter = 440
    const val ViewerExit = 350
    const val SplashExit = 500

    val EmphasizedDecel = CubicBezierEasing(0.22f, 0.61f, 0.36f, 1.0f)
    val StandardEase = FastOutSlowInEasing
    val GentleOut = EaseOutCubic

    private val primaryTabIndices: Map<String, Int> = mapOf(
        AppRoutes.DASHBOARD to 0,
        AppRoutes.CREDENTIALS to 1,
        AppRoutes.PROFILE to 2
    )

    private val authRoutes: Set<String> = setOf(
        AppRoutes.WELCOME,
        AppRoutes.REGISTER_EMAIL,
        AppRoutes.LOGIN_EMAIL,
        AppRoutes.OTP_VERIFICATION,
        AppRoutes.PROFILE_UNLOCK,
        AppRoutes.SECURITY_MIGRATION,
        AppRoutes.RECOVERY
    )

    private val modalRoutes: Set<String> = setOf(
        AppRoutes.ADD_DOCUMENT,
        AppRoutes.ADD_CREDENTIAL,
        AppRoutes.EDIT_CREDENTIAL,
        AppRoutes.EMAIL_CHANGE,
        AppRoutes.EMAIL_CHANGE_OTP,
        AppRoutes.BACKUP_RECOVERY,
        AppRoutes.BACKUP_RESTORE_NEW_DEVICE
    )

    private val profileSwitchRoutes: Set<String> = setOf(
        AppRoutes.PROFILE_SELECTION
    )

    enum class TransitionFamily {
        SPLASH,
        TAB,
        AUTH,
        DRILL_DOWN,
        MODAL,
        VIEWER,
        PROFILE_SWITCH
    }

    /**
     * Classifies a navigation route into its motion family for consistent transitions
     * across the entire app.
     */
    fun classifyRoute(route: String?): TransitionFamily = when {
        route == AppRoutes.SPLASH -> TransitionFamily.SPLASH
        route == AppRoutes.DOCUMENT_VIEWER -> TransitionFamily.VIEWER
        route in primaryTabIndices -> TransitionFamily.TAB
        route in modalRoutes -> TransitionFamily.MODAL
        route in profileSwitchRoutes -> TransitionFamily.PROFILE_SWITCH
        route in authRoutes -> TransitionFamily.AUTH
        else -> TransitionFamily.DRILL_DOWN
    }

    /**
     * Returns +1 when moving right across bottom tabs, -1 when moving left,
     * and 0 when either endpoint is not a primary tab.
     */
    fun tabDirection(fromRoute: String?, toRoute: String?): Int {
        val fromIdx = primaryTabIndices[fromRoute] ?: return 0
        val toIdx = primaryTabIndices[toRoute] ?: return 0
        return when {
            toIdx > fromIdx -> 1
            toIdx < fromIdx -> -1
            else -> 0
        }
    }

    fun isPrimaryTab(route: String?): Boolean = route != null && route in primaryTabIndices

    // ---- Drill-down (lists -> details -> sub-screens, registration steps) ----

    fun forwardEnter(reducedMotion: Boolean): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        return fadeIn(tween(NavEnter, easing = EmphasizedDecel)) +
            slideInHorizontally(tween(NavEnter, easing = EmphasizedDecel)) { (it * 0.22f).toInt() } +
            scaleIn(
                animationSpec = tween(NavEnter, easing = EmphasizedDecel),
                initialScale = 0.985f
            )
    }

    fun forwardExit(reducedMotion: Boolean): ExitTransition {
        if (reducedMotion) return ExitTransition.None
        return fadeOut(tween(NavExit, easing = StandardEase)) +
            slideOutHorizontally(tween(NavExit, easing = StandardEase)) { (-it * 0.08f).toInt() } +
            scaleOut(
                animationSpec = tween(NavExit, easing = StandardEase),
                targetScale = 0.98f
            )
    }

    fun popEnter(reducedMotion: Boolean): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        return fadeIn(tween(NavExit + 40, easing = EmphasizedDecel)) +
            slideInHorizontally(tween(NavExit + 40, easing = EmphasizedDecel)) { (-it * 0.08f).toInt() } +
            scaleIn(
                animationSpec = tween(NavExit + 40, easing = EmphasizedDecel),
                initialScale = 0.98f
            )
    }

    fun popExit(reducedMotion: Boolean): ExitTransition {
        if (reducedMotion) return ExitTransition.None
        return fadeOut(tween(NavExit, easing = StandardEase)) +
            slideOutHorizontally(tween(NavExit, easing = StandardEase)) { (it * 0.20f).toInt() }
    }

    // ---- Primary Tab Switching (Dashboard <-> Credentials <-> Profile) ----

    fun tabEnter(
        fromRoute: String?,
        toRoute: String?,
        reducedMotion: Boolean
    ): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        val direction = tabDirection(fromRoute, toRoute)
        return if (direction == 0) {
            fadeIn(tween(TabDuration, easing = EmphasizedDecel)) +
                scaleIn(tween(TabDuration, easing = EmphasizedDecel), initialScale = 0.98f)
        } else {
            fadeIn(tween(TabDuration, easing = EmphasizedDecel)) +
                slideInHorizontally(tween(TabDuration, easing = EmphasizedDecel)) {
                    direction * (it * 0.07f).toInt()
                } +
                scaleIn(tween(TabDuration, easing = EmphasizedDecel), initialScale = 0.985f)
        }
    }

    fun tabExit(
        fromRoute: String?,
        toRoute: String?,
        reducedMotion: Boolean
    ): ExitTransition {
        if (reducedMotion) return ExitTransition.None
        val direction = tabDirection(fromRoute, toRoute)
        return if (direction == 0) {
            forwardExit(reducedMotion = false)
        } else {
            fadeOut(tween(Quick + 40, easing = StandardEase)) +
                slideOutHorizontally(tween(TabDuration, easing = StandardEase)) {
                    -direction * (it * 0.05f).toInt()
                }
        }
    }

    // ---- Auth / Onboarding (Welcome, Email, OTP, Unlock, Recovery) ----

    fun authEnter(reducedMotion: Boolean): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        return fadeIn(tween(NavEnter, easing = EmphasizedDecel)) +
            slideInVertically(tween(NavEnter, easing = EmphasizedDecel)) { (it * 0.055f).toInt() } +
            scaleIn(tween(NavEnter, easing = EmphasizedDecel), initialScale = 0.975f)
    }

    fun authExit(reducedMotion: Boolean): ExitTransition {
        if (reducedMotion) return ExitTransition.None
        return fadeOut(tween(NavExit, easing = StandardEase)) +
            scaleOut(tween(NavExit, easing = StandardEase), targetScale = 0.975f)
    }

    fun authPopEnter(reducedMotion: Boolean): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        return fadeIn(tween(Standard + 40, easing = EmphasizedDecel)) +
            scaleIn(tween(Standard + 40, easing = EmphasizedDecel), initialScale = 0.98f)
    }

    fun authPopExit(reducedMotion: Boolean): ExitTransition {
        if (reducedMotion) return ExitTransition.None
        return fadeOut(tween(NavExit, easing = StandardEase)) +
            slideOutVertically(tween(NavExit, easing = StandardEase)) { (it * 0.05f).toInt() }
    }

    // ---- Modal / Creation Sheets (Add Document, Add/Edit Credential, Backup, Email Change) ----

    fun modalEnter(reducedMotion: Boolean): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        return fadeIn(tween(ModalEnter, easing = EmphasizedDecel)) +
            slideInVertically(tween(ModalEnter, easing = EmphasizedDecel)) { (it * 0.12f).toInt() } +
            scaleIn(tween(ModalEnter, easing = EmphasizedDecel), initialScale = 0.965f)
    }

    fun modalExit(reducedMotion: Boolean): ExitTransition {
        if (reducedMotion) return ExitTransition.None
        return fadeOut(tween(ModalExit, easing = StandardEase)) +
            scaleOut(tween(ModalExit, easing = StandardEase), targetScale = 0.98f)
    }

    fun modalPopEnter(reducedMotion: Boolean): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        return fadeIn(tween(ModalExit + 40, easing = EmphasizedDecel)) +
            scaleIn(tween(ModalExit + 40, easing = EmphasizedDecel), initialScale = 0.985f)
    }

    fun modalPopExit(reducedMotion: Boolean): ExitTransition {
        if (reducedMotion) return ExitTransition.None
        return fadeOut(tween(ModalExit, easing = StandardEase)) +
            slideOutVertically(tween(ModalExit, easing = StandardEase)) { (it * 0.12f).toInt() } +
            scaleOut(tween(ModalExit, easing = StandardEase), targetScale = 0.97f)
    }

    // ---- Secure Document Viewer (Zoom-Fade) ----

    fun viewerEnter(reducedMotion: Boolean): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        return fadeIn(tween(ViewerEnter, easing = EmphasizedDecel)) +
            scaleIn(tween(ViewerEnter, easing = EmphasizedDecel), initialScale = 0.93f)
    }

    fun viewerExit(reducedMotion: Boolean): ExitTransition {
        if (reducedMotion) return ExitTransition.None
        return fadeOut(tween(ViewerExit, easing = StandardEase))
    }

    fun viewerPopEnter(reducedMotion: Boolean): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        return fadeIn(tween(ViewerExit + 40, easing = EmphasizedDecel))
    }

    fun viewerPopExit(reducedMotion: Boolean): ExitTransition {
        if (reducedMotion) return ExitTransition.None
        return fadeOut(tween(ViewerExit, easing = StandardEase)) +
            scaleOut(tween(ViewerExit, easing = StandardEase), targetScale = 0.94f)
    }

    // ---- Profile Switching (Identity Crossfade) ----

    fun profileSwitchEnter(reducedMotion: Boolean): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        return fadeIn(tween(NavEnter, easing = EmphasizedDecel)) +
            scaleIn(tween(NavEnter, easing = EmphasizedDecel), initialScale = 0.96f)
    }

    fun profileSwitchExit(reducedMotion: Boolean): ExitTransition {
        if (reducedMotion) return ExitTransition.None
        return fadeOut(tween(NavExit, easing = StandardEase)) +
            scaleOut(tween(NavExit, easing = StandardEase), targetScale = 0.97f)
    }

    // ---- Splash / Welcome ----

    fun splashExit(reducedMotion: Boolean): ExitTransition {
        if (reducedMotion) return ExitTransition.None
        return fadeOut(tween(SplashExit, easing = StandardEase)) +
            scaleOut(tween(SplashExit, easing = StandardEase), targetScale = 1.03f)
    }

    fun welcomeEnter(reducedMotion: Boolean): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        return fadeIn(tween(SplashExit + 80, easing = EmphasizedDecel)) +
            scaleIn(tween(SplashExit + 80, easing = EmphasizedDecel), initialScale = 0.98f)
    }

    // ---- Inline Banners & Section Helpers ----

    fun bannerEnter(reducedMotion: Boolean): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        return fadeIn(tween(Standard, easing = EmphasizedDecel)) +
            slideInVertically(tween(Standard, easing = EmphasizedDecel)) { -it / 4 }
    }

    fun bannerExit(reducedMotion: Boolean): ExitTransition {
        if (reducedMotion) return ExitTransition.None
        return fadeOut(tween(Quick, easing = StandardEase)) +
            slideOutVertically(tween(Quick, easing = StandardEase)) { -it / 4 }
    }

    fun sectionEnter(reducedMotion: Boolean, delayMillis: Int = 0): EnterTransition {
        if (reducedMotion) return EnterTransition.None
        val clampedDelay = delayMillis.coerceIn(0, 180)
        return fadeIn(tween(NavEnter, delayMillis = clampedDelay, easing = EmphasizedDecel)) +
            slideInVertically(
                animationSpec = tween(NavEnter, delayMillis = clampedDelay, easing = EmphasizedDecel),
                initialOffsetY = { (it * 0.08f).toInt().coerceAtMost(28) }
            )
    }

    fun pressSpring() = spring<Float>(
        dampingRatio = 0.90f,
        stiffness = Spring.StiffnessMediumLow
    )
}

/**
 * Transform-only tactile press scale micro-interaction using [graphicsLayer]
 * so pressing buttons, cards, and chips never triggers relayout or shadow churn.
 */
fun Modifier.vaultPressScale(
    interactionSource: InteractionSource,
    pressedScale: Float = 0.97f,
    enabled: Boolean = true
): Modifier = composed {
    val pressed by interactionSource.collectIsPressedAsState()
    val reducedMotion = VaultTheme.isReducedMotion
    val scale by animateFloatAsState(
        targetValue = if (pressed && enabled && !reducedMotion) pressedScale else 1f,
        animationSpec = VaultMotion.pressSpring(),
        label = "vault_press_scale"
    )
    this.graphicsLayer {
        scaleX = scale
        scaleY = scale
    }
}

/**
 * Subtle horizontal error shake modifier triggered whenever [triggerKey] changes to a non-null error.
 * Transform-only and completely skipped when reduced motion is enabled.
 */
fun Modifier.vaultErrorShake(
    triggerKey: String?
): Modifier = composed {
    val reducedMotion = VaultTheme.isReducedMotion
    val offsetX = remember { Animatable(0f) }

    LaunchedEffect(triggerKey, reducedMotion) {
        if (!reducedMotion && !triggerKey.isNullOrBlank()) {
            val sequence = listOf(10f, -10f, 7f, -7f, 3f, -3f, 0f)
            for (target in sequence) {
                offsetX.animateTo(
                    targetValue = target,
                    animationSpec = tween(durationMillis = 38, easing = FastOutSlowInEasing)
                )
            }
        } else {
            offsetX.snapTo(0f)
        }
    }

    this.graphicsLayer {
        translationX = offsetX.value * density
    }
}

/**
 * Lightweight, bounded entrance animation for top-level screen sections.
 * Always settles instantly under reduced-motion mode and never blocks interaction.
 */
@Composable
fun VaultEntranceSection(
    visible: Boolean,
    modifier: Modifier = Modifier,
    delayMillis: Int = 0,
    content: @Composable () -> Unit
) {
    val reducedMotion = VaultTheme.isReducedMotion
    AnimatedVisibility(
        visible = visible || reducedMotion,
        enter = VaultMotion.sectionEnter(reducedMotion = reducedMotion, delayMillis = delayMillis),
        exit = ExitTransition.None,
        modifier = modifier
    ) {
        content()
    }
}

/**
 * Helper to create a compact integer vertical offset matching [VaultMotion] conventions.
 */
fun vaultSlideOffset(fraction: Float, fullSize: Int): IntOffset =
    IntOffset(0, (fullSize * fraction).toInt())
