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
     * Explicit, exhaustive motion-family classification for every declared route in [AppRoutes].
     * Adding a new route without declaring its family causes [Milestone16FinalAuditTest] to fail.
     */
    val routeFamilies: Map<String, TransitionFamily> = mapOf(
        AppRoutes.SPLASH to TransitionFamily.SPLASH,
        AppRoutes.WELCOME to TransitionFamily.AUTH,
        AppRoutes.CREATE_PROFILE to TransitionFamily.DRILL_DOWN,
        AppRoutes.SECURITY_SETUP to TransitionFamily.DRILL_DOWN,
        AppRoutes.SECURITY_CONFIRMATION to TransitionFamily.DRILL_DOWN,
        AppRoutes.RECOVERY_INTRO to TransitionFamily.DRILL_DOWN,
        AppRoutes.RECOVERY_KEY_SETUP to TransitionFamily.DRILL_DOWN,
        AppRoutes.RECOVERY_KEY_ROTATION to TransitionFamily.DRILL_DOWN,
        AppRoutes.REGISTRATION_SUCCESS to TransitionFamily.DRILL_DOWN,
        AppRoutes.FIRST_DOCUMENT_INTRO to TransitionFamily.DRILL_DOWN,
        AppRoutes.REGISTER_EMAIL to TransitionFamily.AUTH,
        AppRoutes.LOGIN_EMAIL to TransitionFamily.AUTH,
        AppRoutes.OTP_VERIFICATION to TransitionFamily.AUTH,
        AppRoutes.PROFILE_SELECTION to TransitionFamily.PROFILE_SWITCH,
        AppRoutes.PROFILE_UNLOCK to TransitionFamily.AUTH,
        AppRoutes.SECURITY_MIGRATION to TransitionFamily.AUTH,
        AppRoutes.RECOVERY to TransitionFamily.AUTH,
        AppRoutes.DASHBOARD to TransitionFamily.TAB,
        AppRoutes.DOCUMENTS to TransitionFamily.DRILL_DOWN,
        AppRoutes.ADD_DOCUMENT to TransitionFamily.MODAL,
        AppRoutes.DOCUMENT_DETAILS to TransitionFamily.DRILL_DOWN,
        AppRoutes.DOCUMENT_VIEWER to TransitionFamily.VIEWER,
        AppRoutes.CREDENTIALS to TransitionFamily.TAB,
        AppRoutes.ADD_CREDENTIAL to TransitionFamily.MODAL,
        AppRoutes.CREDENTIAL_DETAILS to TransitionFamily.DRILL_DOWN,
        AppRoutes.EDIT_CREDENTIAL to TransitionFamily.MODAL,
        AppRoutes.PROFILE to TransitionFamily.TAB,
        AppRoutes.PROFILE_MANAGEMENT to TransitionFamily.DRILL_DOWN,
        AppRoutes.ACCOUNT_SETTINGS to TransitionFamily.DRILL_DOWN,
        AppRoutes.EMAIL_CHANGE to TransitionFamily.MODAL,
        AppRoutes.EMAIL_CHANGE_OTP to TransitionFamily.MODAL,
        AppRoutes.BACKUP_RECOVERY to TransitionFamily.MODAL,
        AppRoutes.BACKUP_RESTORE_NEW_DEVICE to TransitionFamily.MODAL
    )

    private val argumentPrefixes: List<Pair<String, String>> = listOf(
        "document_details/" to AppRoutes.DOCUMENT_DETAILS,
        "document_viewer/" to AppRoutes.DOCUMENT_VIEWER,
        "credential_details/" to AppRoutes.CREDENTIAL_DETAILS,
        "edit_credential/" to AppRoutes.EDIT_CREDENTIAL
    )

    /**
     * Maps either a Navigation Compose route pattern (e.g. `document_viewer/{docId}`) or a
     * resolved runtime route with arguments (e.g. `document_viewer/doc-123`) back to its
     * canonical pattern in [AppRoutes].
     */
    fun normalizeRoutePattern(route: String?): String? {
        if (route.isNullOrBlank()) return null
        if (route in routeFamilies) return route
        val base = route.substringBefore('?')
        if (base in routeFamilies) return base
        return argumentPrefixes.firstOrNull { (prefix, _) ->
            base.startsWith(prefix) && base.length > prefix.length
        }?.second
    }

    /**
     * Classifies a navigation route (pattern or resolved argument route) into its motion family.
     * Unrecognized or null routes safely default to [TransitionFamily.DRILL_DOWN] only after
     * checking [routeFamilies].
     */
    fun classifyRoute(route: String?): TransitionFamily {
        val canonical = normalizeRoutePattern(route) ?: return TransitionFamily.DRILL_DOWN
        return routeFamilies[canonical] ?: TransitionFamily.DRILL_DOWN
    }

    /**
     * Returns true only if [route] (pattern or resolved argument route) explicitly maps to a
     * declared entry in [routeFamilies].
     */
    fun isExplicitlyClassified(route: String?): Boolean {
        val canonical = normalizeRoutePattern(route) ?: return false
        return canonical in routeFamilies
    }

    enum class NavigationTransitionKind {
        NONE,
        WELCOME_ENTER,
        SPLASH_EXIT,
        TAB,
        VIEWER_ENTER,
        VIEWER_EXIT,
        VIEWER_POP_ENTER,
        VIEWER_POP_EXIT,
        MODAL_ENTER,
        MODAL_EXIT,
        MODAL_POP_ENTER,
        MODAL_POP_EXIT,
        PROFILE_SWITCH_ENTER,
        PROFILE_SWITCH_EXIT,
        AUTH_ENTER,
        AUTH_EXIT,
        AUTH_POP_ENTER,
        AUTH_POP_EXIT,
        FORWARD_ENTER,
        FORWARD_EXIT,
        POP_ENTER,
        POP_EXIT
    }

    fun resolveEnterKind(from: String?, to: String?, reducedMotion: Boolean): NavigationTransitionKind = when {
        reducedMotion -> NavigationTransitionKind.NONE
        normalizeRoutePattern(from) == AppRoutes.SPLASH && normalizeRoutePattern(to) == AppRoutes.WELCOME ->
            NavigationTransitionKind.WELCOME_ENTER
        normalizeRoutePattern(from) == AppRoutes.SPLASH -> NavigationTransitionKind.AUTH_ENTER
        isPrimaryTab(from) && isPrimaryTab(to) -> NavigationTransitionKind.TAB
        classifyRoute(to) == TransitionFamily.VIEWER -> NavigationTransitionKind.VIEWER_ENTER
        classifyRoute(to) == TransitionFamily.MODAL -> NavigationTransitionKind.MODAL_ENTER
        classifyRoute(to) == TransitionFamily.PROFILE_SWITCH -> NavigationTransitionKind.PROFILE_SWITCH_ENTER
        classifyRoute(from) == TransitionFamily.PROFILE_SWITCH &&
            normalizeRoutePattern(to) == AppRoutes.PROFILE_UNLOCK -> NavigationTransitionKind.PROFILE_SWITCH_ENTER
        classifyRoute(to) == TransitionFamily.AUTH -> NavigationTransitionKind.AUTH_ENTER
        else -> NavigationTransitionKind.FORWARD_ENTER
    }

    fun resolveExitKind(from: String?, to: String?, reducedMotion: Boolean): NavigationTransitionKind = when {
        reducedMotion -> NavigationTransitionKind.NONE
        normalizeRoutePattern(from) == AppRoutes.SPLASH -> NavigationTransitionKind.SPLASH_EXIT
        isPrimaryTab(from) && isPrimaryTab(to) -> NavigationTransitionKind.TAB
        classifyRoute(to) == TransitionFamily.VIEWER -> NavigationTransitionKind.VIEWER_EXIT
        classifyRoute(to) == TransitionFamily.MODAL -> NavigationTransitionKind.MODAL_EXIT
        classifyRoute(from) == TransitionFamily.PROFILE_SWITCH ||
            classifyRoute(to) == TransitionFamily.PROFILE_SWITCH -> NavigationTransitionKind.PROFILE_SWITCH_EXIT
        classifyRoute(to) == TransitionFamily.AUTH -> NavigationTransitionKind.AUTH_EXIT
        else -> NavigationTransitionKind.FORWARD_EXIT
    }

    fun resolvePopEnterKind(from: String?, to: String?, reducedMotion: Boolean): NavigationTransitionKind = when {
        reducedMotion -> NavigationTransitionKind.NONE
        isPrimaryTab(from) && isPrimaryTab(to) -> NavigationTransitionKind.TAB
        classifyRoute(from) == TransitionFamily.VIEWER -> NavigationTransitionKind.VIEWER_POP_ENTER
        classifyRoute(from) == TransitionFamily.MODAL -> NavigationTransitionKind.MODAL_POP_ENTER
        classifyRoute(from) == TransitionFamily.PROFILE_SWITCH ||
            classifyRoute(to) == TransitionFamily.PROFILE_SWITCH -> NavigationTransitionKind.PROFILE_SWITCH_ENTER
        classifyRoute(from) == TransitionFamily.AUTH -> NavigationTransitionKind.AUTH_POP_ENTER
        else -> NavigationTransitionKind.POP_ENTER
    }

    fun resolvePopExitKind(from: String?, to: String?, reducedMotion: Boolean): NavigationTransitionKind = when {
        reducedMotion -> NavigationTransitionKind.NONE
        isPrimaryTab(from) && isPrimaryTab(to) -> NavigationTransitionKind.TAB
        classifyRoute(from) == TransitionFamily.VIEWER -> NavigationTransitionKind.VIEWER_POP_EXIT
        classifyRoute(from) == TransitionFamily.MODAL -> NavigationTransitionKind.MODAL_POP_EXIT
        classifyRoute(from) == TransitionFamily.PROFILE_SWITCH -> NavigationTransitionKind.PROFILE_SWITCH_EXIT
        classifyRoute(from) == TransitionFamily.AUTH -> NavigationTransitionKind.AUTH_POP_EXIT
        else -> NavigationTransitionKind.POP_EXIT
    }

    fun resolveEnterTransition(from: String?, to: String?, reducedMotion: Boolean): EnterTransition =
        when (resolveEnterKind(from, to, reducedMotion)) {
            NavigationTransitionKind.NONE -> EnterTransition.None
            NavigationTransitionKind.WELCOME_ENTER -> welcomeEnter(false)
            NavigationTransitionKind.TAB -> tabEnter(from, to, false)
            NavigationTransitionKind.VIEWER_ENTER -> viewerEnter(false)
            NavigationTransitionKind.MODAL_ENTER -> modalEnter(false)
            NavigationTransitionKind.PROFILE_SWITCH_ENTER -> profileSwitchEnter(false)
            NavigationTransitionKind.AUTH_ENTER -> authEnter(false)
            else -> forwardEnter(false)
        }

    fun resolveExitTransition(from: String?, to: String?, reducedMotion: Boolean): ExitTransition =
        when (resolveExitKind(from, to, reducedMotion)) {
            NavigationTransitionKind.NONE -> ExitTransition.None
            NavigationTransitionKind.SPLASH_EXIT -> splashExit(false)
            NavigationTransitionKind.TAB -> tabExit(from, to, false)
            NavigationTransitionKind.VIEWER_EXIT -> viewerExit(false)
            NavigationTransitionKind.MODAL_EXIT -> modalExit(false)
            NavigationTransitionKind.PROFILE_SWITCH_EXIT -> profileSwitchExit(false)
            NavigationTransitionKind.AUTH_EXIT -> authExit(false)
            else -> forwardExit(false)
        }

    fun resolvePopEnterTransition(from: String?, to: String?, reducedMotion: Boolean): EnterTransition =
        when (resolvePopEnterKind(from, to, reducedMotion)) {
            NavigationTransitionKind.NONE -> EnterTransition.None
            NavigationTransitionKind.TAB -> tabEnter(from, to, false)
            NavigationTransitionKind.VIEWER_POP_ENTER -> viewerPopEnter(false)
            NavigationTransitionKind.MODAL_POP_ENTER -> modalPopEnter(false)
            NavigationTransitionKind.PROFILE_SWITCH_ENTER -> profileSwitchEnter(false)
            NavigationTransitionKind.AUTH_POP_ENTER -> authPopEnter(false)
            else -> popEnter(false)
        }

    fun resolvePopExitTransition(from: String?, to: String?, reducedMotion: Boolean): ExitTransition =
        when (resolvePopExitKind(from, to, reducedMotion)) {
            NavigationTransitionKind.NONE -> ExitTransition.None
            NavigationTransitionKind.TAB -> tabExit(from, to, false)
            NavigationTransitionKind.VIEWER_POP_EXIT -> viewerPopExit(false)
            NavigationTransitionKind.MODAL_POP_EXIT -> modalPopExit(false)
            NavigationTransitionKind.PROFILE_SWITCH_EXIT -> profileSwitchExit(false)
            NavigationTransitionKind.AUTH_POP_EXIT -> authPopExit(false)
            else -> popExit(false)
        }

    /**
     * Returns +1 when moving right across bottom tabs, -1 when moving left,
     * and 0 when either endpoint is not a primary tab.
     */
    fun tabDirection(fromRoute: String?, toRoute: String?): Int {
        val fromIdx = primaryTabIndices[normalizeRoutePattern(fromRoute)] ?: return 0
        val toIdx = primaryTabIndices[normalizeRoutePattern(toRoute)] ?: return 0
        return when {
            toIdx > fromIdx -> 1
            toIdx < fromIdx -> -1
            else -> 0
        }
    }

    fun isPrimaryTab(route: String?): Boolean {
        val canonical = normalizeRoutePattern(route) ?: return false
        return canonical in primaryTabIndices
    }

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
