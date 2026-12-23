package com.example.ui.theme

import android.app.Activity
import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.compose.animation.animateColorAsState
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
    primaryContainer = Color(0x1A7165D9),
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
    errorContainer = Color(0x1FC75C70),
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

@Composable
private fun animateVaultColorScheme(target: ColorScheme, reducedMotion: Boolean): ColorScheme {
    val spec = tween<Color>(
        durationMillis = if (reducedMotion) 0 else VaultMotion.ThemeSwitch,
        easing = VaultMotion.EmphasizedDecel
    )
    return target.copy(
        primary = animateColorAsState(target.primary, spec, label = "primary").value,
        onPrimary = animateColorAsState(target.onPrimary, spec, label = "onPrimary").value,
        primaryContainer = animateColorAsState(target.primaryContainer, spec, label = "primaryContainer").value,
        onPrimaryContainer = animateColorAsState(target.onPrimaryContainer, spec, label = "onPrimaryContainer").value,
        secondary = animateColorAsState(target.secondary, spec, label = "secondary").value,
        onSecondary = animateColorAsState(target.onSecondary, spec, label = "onSecondary").value,
        secondaryContainer = animateColorAsState(target.secondaryContainer, spec, label = "secondaryContainer").value,
        onSecondaryContainer = animateColorAsState(target.onSecondaryContainer, spec, label = "onSecondaryContainer").value,
        background = animateColorAsState(target.background, spec, label = "background").value,
        onBackground = animateColorAsState(target.onBackground, spec, label = "onBackground").value,
        surface = animateColorAsState(target.surface, spec, label = "surface").value,
        onSurface = animateColorAsState(target.onSurface, spec, label = "onSurface").value,
        surfaceVariant = animateColorAsState(target.surfaceVariant, spec, label = "surfaceVariant").value,
        onSurfaceVariant = animateColorAsState(target.onSurfaceVariant, spec, label = "onSurfaceVariant").value,
        surfaceContainerLowest = animateColorAsState(target.surfaceContainerLowest, spec, label = "surfaceContainerLowest").value,
        surfaceContainerLow = animateColorAsState(target.surfaceContainerLow, spec, label = "surfaceContainerLow").value,
        surfaceContainer = animateColorAsState(target.surfaceContainer, spec, label = "surfaceContainer").value,
        surfaceContainerHigh = animateColorAsState(target.surfaceContainerHigh, spec, label = "surfaceContainerHigh").value,
        surfaceContainerHighest = animateColorAsState(target.surfaceContainerHighest, spec, label = "surfaceContainerHighest").value,
        outline = animateColorAsState(target.outline, spec, label = "outline").value,
        outlineVariant = animateColorAsState(target.outlineVariant, spec, label = "outlineVariant").value,
        error = animateColorAsState(target.error, spec, label = "error").value,
        onError = animateColorAsState(target.onError, spec, label = "onError").value,
        errorContainer = animateColorAsState(target.errorContainer, spec, label = "errorContainer").value,
        onErrorContainer = animateColorAsState(target.onErrorContainer, spec, label = "onErrorContainer").value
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

    val targetScheme = if (useDark) MidnightLuxeColorScheme else SoftLuxeColorScheme
    val animatedScheme = animateVaultColorScheme(targetScheme, reducedMotion)
    val baseExtended = if (useDark) DarkVaultExtendedColors else LightVaultExtendedColors
    val spec = tween<Color>(
        durationMillis = if (reducedMotion) 0 else VaultMotion.ThemeSwitch,
        easing = VaultMotion.EmphasizedDecel
    )
    val animatedExtended = baseExtended.copy(
        backgroundSecondary = animateColorAsState(baseExtended.backgroundSecondary, spec, label = "bgSec").value,
        surfaceElevated = animateColorAsState(baseExtended.surfaceElevated, spec, label = "surfElev").value,
        secondaryAccent = animateColorAsState(baseExtended.secondaryAccent, spec, label = "secAcc").value,
        textMuted = animateColorAsState(baseExtended.textMuted, spec, label = "txtMuted").value,
        border = animateColorAsState(baseExtended.border, spec, label = "border").value,
        borderSubtle = animateColorAsState(baseExtended.borderSubtle, spec, label = "borderSubtle").value,
        success = animateColorAsState(baseExtended.success, spec, label = "success").value,
        warning = animateColorAsState(baseExtended.warning, spec, label = "warning").value,
        error = animateColorAsState(baseExtended.error, spec, label = "extError").value,
        glassFill = animateColorAsState(baseExtended.glassFill, spec, label = "glassFill").value,
        glassFillElevated = animateColorAsState(baseExtended.glassFillElevated, spec, label = "glassFillElev").value,
        glassBorder = animateColorAsState(baseExtended.glassBorder, spec, label = "glassBorder").value,
        glowPrimary = animateColorAsState(baseExtended.glowPrimary, spec, label = "glowPrimary").value,
        glowSecondary = animateColorAsState(baseExtended.glowSecondary, spec, label = "glowSecondary").value,
        accentSoftContainer = animateColorAsState(baseExtended.accentSoftContainer, spec, label = "accentSoft").value,
        viewerBackdrop = animateColorAsState(baseExtended.viewerBackdrop, spec, label = "viewerBackdrop").value
    )

    CompositionLocalProvider(
        LocalVaultExtendedColors provides animatedExtended,
        LocalReducedMotion provides reducedMotion
    ) {
        MaterialTheme(
            colorScheme = animatedScheme,
            typography = KeyStackTypography,
            shapes = KeyStackMaterialShapes,
            content = content
        )
    }
}
