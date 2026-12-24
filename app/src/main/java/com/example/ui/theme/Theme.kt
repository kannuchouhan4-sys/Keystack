package com.example.ui.theme

import android.app.Activity
import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.compose.animation.core.tween
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat

private val MidnightLuxeColorScheme = darkColorScheme(
    primary = MidnightLuxeColors.PrimaryAccent,
    onPrimary = MidnightLuxeColors.OnAccent,
    primaryContainer = Color(0x28A99BFF),
    onPrimaryContainer = MidnightLuxeColors.TextPrimary,
    secondary = MidnightLuxeColors.SecondaryAccent,
    onSecondary = MidnightLuxeColors.OnAccent,
    secondaryContainer = MidnightLuxeColors.SurfaceElevated,
    onSecondaryContainer = MidnightLuxeColors.TextPrimary,
    background = MidnightLuxeColors.Background,
    onBackground = MidnightLuxeColors.TextPrimary,
    surface = MidnightLuxeColors.Surface,
    onSurface = MidnightLuxeColors.TextPrimary,
    surfaceVariant = MidnightLuxeColors.SurfaceElevated,
    onSurfaceVariant = MidnightLuxeColors.TextSecondary,
    surfaceContainerLowest = MidnightLuxeColors.Background,
    surfaceContainerLow = MidnightLuxeColors.BackgroundSecondary,
    surfaceContainer = MidnightLuxeColors.Surface,
    surfaceContainerHigh = MidnightLuxeColors.SurfaceElevated,
    surfaceContainerHighest = Color(0xFF23324D),
    outline = MidnightLuxeColors.Border,
    outlineVariant = MidnightLuxeColors.BorderSubtle,
    error = MidnightLuxeColors.Error,
    onError = MidnightLuxeColors.OnAccent,
    errorContainer = Color(0x2EE58A98),
    onErrorContainer = MidnightLuxeColors.TextPrimary
)

private val SoftLuxeColorScheme = lightColorScheme(
    primary = SoftLuxeColors.PrimaryAccent,
    onPrimary = SoftLuxeColors.OnAccent,
    primaryContainer = Color(0x1A6356CC),
    onPrimaryContainer = SoftLuxeColors.TextPrimary,
    secondary = SoftLuxeColors.SecondaryAccent,
    onSecondary = SoftLuxeColors.OnAccent,
    secondaryContainer = Color(0xFFECEFF6),
    onSecondaryContainer = SoftLuxeColors.TextPrimary,
    background = SoftLuxeColors.Background,
    onBackground = SoftLuxeColors.TextPrimary,
    surface = SoftLuxeColors.Surface,
    onSurface = SoftLuxeColors.TextPrimary,
    surfaceVariant = SoftLuxeColors.Background,
    onSurfaceVariant = SoftLuxeColors.TextSecondary,
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFAFBFD),
    surfaceContainer = SoftLuxeColors.Surface,
    surfaceContainerHigh = Color(0xFFF1F3F8),
    surfaceContainerHighest = Color(0xFFE7EBF3),
    outline = SoftLuxeColors.Border,
    outlineVariant = SoftLuxeColors.BorderSubtle,
    error = SoftLuxeColors.Error,
    onError = SoftLuxeColors.OnAccent,
    errorContainer = Color(0x1FAF3C53),
    onErrorContainer = SoftLuxeColors.TextPrimary
)

enum class AppThemeMode(val storageKey: String) {
    SYSTEM("system"),
    DARK("dark"),
    LIGHT("light");

    companion object {
        fun fromStorageKey(key: String?): AppThemeMode =
            entries.firstOrNull { it.storageKey == key } ?: DARK
    }
}

val LocalVaultExtendedColors = staticCompositionLocalOf { DarkVaultExtendedColors }
val LocalReducedMotion = staticCompositionLocalOf { false }

object VaultTheme {
    val colors: VaultExtendedColors
        @Composable
        @ReadOnlyComposable
        get() = LocalVaultExtendedColors.current

    val isReducedMotion: Boolean
        @Composable
        @ReadOnlyComposable
        get() = LocalReducedMotion.current
}

private fun lerpColorScheme(from: ColorScheme, to: ColorScheme, fraction: Float): ColorScheme {
    val t = fraction.coerceIn(0f, 1f)
    if (t <= 0f) return from
    if (t >= 1f) return to
    return to.copy(
        primary = androidx.compose.ui.graphics.lerp(from.primary, to.primary, t),
        onPrimary = androidx.compose.ui.graphics.lerp(from.onPrimary, to.onPrimary, t),
        primaryContainer = androidx.compose.ui.graphics.lerp(from.primaryContainer, to.primaryContainer, t),
        onPrimaryContainer = androidx.compose.ui.graphics.lerp(from.onPrimaryContainer, to.onPrimaryContainer, t),
        secondary = androidx.compose.ui.graphics.lerp(from.secondary, to.secondary, t),
        onSecondary = androidx.compose.ui.graphics.lerp(from.onSecondary, to.onSecondary, t),
        secondaryContainer = androidx.compose.ui.graphics.lerp(from.secondaryContainer, to.secondaryContainer, t),
        onSecondaryContainer = androidx.compose.ui.graphics.lerp(from.onSecondaryContainer, to.onSecondaryContainer, t),
        background = androidx.compose.ui.graphics.lerp(from.background, to.background, t),
        onBackground = androidx.compose.ui.graphics.lerp(from.onBackground, to.onBackground, t),
        surface = androidx.compose.ui.graphics.lerp(from.surface, to.surface, t),
        onSurface = androidx.compose.ui.graphics.lerp(from.onSurface, to.onSurface, t),
        surfaceVariant = androidx.compose.ui.graphics.lerp(from.surfaceVariant, to.surfaceVariant, t),
        onSurfaceVariant = androidx.compose.ui.graphics.lerp(from.onSurfaceVariant, to.onSurfaceVariant, t),
        surfaceContainerLowest = androidx.compose.ui.graphics.lerp(from.surfaceContainerLowest, to.surfaceContainerLowest, t),
        surfaceContainerLow = androidx.compose.ui.graphics.lerp(from.surfaceContainerLow, to.surfaceContainerLow, t),
        surfaceContainer = androidx.compose.ui.graphics.lerp(from.surfaceContainer, to.surfaceContainer, t),
        surfaceContainerHigh = androidx.compose.ui.graphics.lerp(from.surfaceContainerHigh, to.surfaceContainerHigh, t),
        surfaceContainerHighest = androidx.compose.ui.graphics.lerp(from.surfaceContainerHighest, to.surfaceContainerHighest, t),
        outline = androidx.compose.ui.graphics.lerp(from.outline, to.outline, t),
        outlineVariant = androidx.compose.ui.graphics.lerp(from.outlineVariant, to.outlineVariant, t),
        error = androidx.compose.ui.graphics.lerp(from.error, to.error, t),
        onError = androidx.compose.ui.graphics.lerp(from.onError, to.onError, t),
        errorContainer = androidx.compose.ui.graphics.lerp(from.errorContainer, to.errorContainer, t),
        onErrorContainer = androidx.compose.ui.graphics.lerp(from.onErrorContainer, to.onErrorContainer, t)
    )
}

private fun lerpExtendedColors(
    from: VaultExtendedColors,
    to: VaultExtendedColors,
    fraction: Float
): VaultExtendedColors {
    val t = fraction.coerceIn(0f, 1f)
    if (t <= 0f) return from
    if (t >= 1f) return to
    return to.copy(
        backgroundSecondary = androidx.compose.ui.graphics.lerp(from.backgroundSecondary, to.backgroundSecondary, t),
        surfaceElevated = androidx.compose.ui.graphics.lerp(from.surfaceElevated, to.surfaceElevated, t),
        secondaryAccent = androidx.compose.ui.graphics.lerp(from.secondaryAccent, to.secondaryAccent, t),
        textMuted = androidx.compose.ui.graphics.lerp(from.textMuted, to.textMuted, t),
        border = androidx.compose.ui.graphics.lerp(from.border, to.border, t),
        borderSubtle = androidx.compose.ui.graphics.lerp(from.borderSubtle, to.borderSubtle, t),
        success = androidx.compose.ui.graphics.lerp(from.success, to.success, t),
        warning = androidx.compose.ui.graphics.lerp(from.warning, to.warning, t),
        error = androidx.compose.ui.graphics.lerp(from.error, to.error, t),
        glassFill = androidx.compose.ui.graphics.lerp(from.glassFill, to.glassFill, t),
        glassFillElevated = androidx.compose.ui.graphics.lerp(from.glassFillElevated, to.glassFillElevated, t),
        glassBorder = androidx.compose.ui.graphics.lerp(from.glassBorder, to.glassBorder, t),
        glowPrimary = androidx.compose.ui.graphics.lerp(from.glowPrimary, to.glowPrimary, t),
        glowSecondary = androidx.compose.ui.graphics.lerp(from.glowSecondary, to.glowSecondary, t),
        accentSoftContainer = androidx.compose.ui.graphics.lerp(from.accentSoftContainer, to.accentSoftContainer, t),
        viewerBackdrop = androidx.compose.ui.graphics.lerp(from.viewerBackdrop, to.viewerBackdrop, t)
    )
}

@Composable
fun KeyStackTheme(
    themeMode: AppThemeMode = AppThemeMode.DARK,
    content: @Composable () -> Unit
) {
    val systemDark = isSystemInDarkTheme()
    val useDark = when (themeMode) {
        AppThemeMode.DARK -> true
        AppThemeMode.LIGHT -> false
        AppThemeMode.SYSTEM -> systemDark
    }

    val context = LocalContext.current
    fun readReducedMotion(): Boolean = try {
        val scale = Settings.Global.getFloat(
            context.contentResolver,
            Settings.Global.ANIMATOR_DURATION_SCALE,
            1f
        )
        scale == 0f
    } catch (_: Exception) {
        false
    }

    var reducedMotion by remember(context) { mutableStateOf(readReducedMotion()) }
    DisposableEffect(context) {
        val resolver = context.contentResolver
        val uri = Settings.Global.getUriFor(Settings.Global.ANIMATOR_DURATION_SCALE)
        val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                reducedMotion = readReducedMotion()
            }
        }
        runCatching { resolver.registerContentObserver(uri, false, observer) }
        onDispose {
            runCatching { resolver.unregisterContentObserver(observer) }
        }
    }

    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window ?: return@SideEffect
            val insetsController = WindowCompat.getInsetsController(window, view)
            insetsController.isAppearanceLightStatusBars = !useDark
            insetsController.isAppearanceLightNavigationBars = !useDark
        }
    }

    // Single Animatable drives theme crossfades (replacing 41 separate root animateColorAsState slots).
    val darkProgress = remember { androidx.compose.animation.core.Animatable(if (useDark) 1f else 0f) }
    val targetProgress = if (useDark) 1f else 0f
    androidx.compose.runtime.LaunchedEffect(useDark, reducedMotion) {
        if (reducedMotion) {
            darkProgress.snapTo(targetProgress)
        } else if (darkProgress.value != targetProgress) {
            darkProgress.animateTo(
                targetValue = targetProgress,
                animationSpec = tween(
                    durationMillis = VaultMotion.ThemeSwitch,
                    easing = VaultMotion.EmphasizedDecel
                )
            )
        }
    }

    val progress = darkProgress.value
    val activeScheme = when {
        progress <= 0f -> SoftLuxeColorScheme
        progress >= 1f -> MidnightLuxeColorScheme
        else -> lerpColorScheme(SoftLuxeColorScheme, MidnightLuxeColorScheme, progress)
    }
    val activeExtended = when {
        progress <= 0f -> LightVaultExtendedColors
        progress >= 1f -> DarkVaultExtendedColors
        else -> lerpExtendedColors(LightVaultExtendedColors, DarkVaultExtendedColors, progress)
    }

    CompositionLocalProvider(
        LocalVaultExtendedColors provides activeExtended,
        LocalReducedMotion provides reducedMotion
    ) {
        MaterialTheme(
            colorScheme = activeScheme,
            typography = KeyStackTypography,
            shapes = KeyStackMaterialShapes,
            content = content
        )
    }
}
