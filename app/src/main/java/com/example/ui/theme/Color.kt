package com.example.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.ui.graphics.Color

/**
 * Midnight Luxe (Dark) and Soft Luxe (Light) color tokens.
 * Both themes are independently crafted — never auto-inverted.
 */
object MidnightLuxeColors {
    val Background = Color(0xFF090E1A)
    val BackgroundSecondary = Color(0xFF101827)
    val Surface = Color(0xFF151F30)
    val SurfaceElevated = Color(0xFF1B2940)
    val PrimaryAccent = Color(0xFFA99BFF)
    val PrimaryAccentPressed = Color(0xFF9384F2)
    val SecondaryAccent = Color(0xFF8FA1DF)
    val OnAccent = Color(0xFF0B1020)
    val TextPrimary = Color(0xFFF4F5FC)
    val TextSecondary = Color(0xFFA3AEC2)
    val TextMuted = Color(0xFF94A0B6)
    val Border = Color(0xFF29364B)
    val BorderSubtle = Color(0xFF1E2A3D)
    val Success = Color(0xFF70CDA5)
    val Warning = Color(0xFFE6B566)
    val Error = Color(0xFFE58A98)
    val GlassFill = Color(0xA6151F30)       // Translucent deep slate glass
    val GlassFillElevated = Color(0xCC1B2940)
    val GlassBorder = Color(0x38A99BFF)     // Delicate lavender sheen edge
    val GlowPrimary = Color(0x2EA99BFF)
    val GlowSecondary = Color(0x228FA1DF)
    val ViewerBackdrop = Color(0xFF060A14)
}

object SoftLuxeColors {
    val Background = Color(0xFFF5F6FA)
    val BackgroundSecondary = Color(0xFFFFFFFF)
    val Surface = Color(0xFFFFFFFF)
    val SurfaceElevated = Color(0xFFFFFFFF)
    val PrimaryAccent = Color(0xFF6356CC)
    val PrimaryAccentPressed = Color(0xFF5144B8)
    val SecondaryAccent = Color(0xFF4D6085)
    val OnAccent = Color(0xFFFFFFFF)
    val TextPrimary = Color(0xFF192235)
    val TextSecondary = Color(0xFF525D73)
    val TextMuted = Color(0xFF5E697D)
    val Border = Color(0xFFE6E9F0)
    val BorderSubtle = Color(0xFFEEF1F6)
    val Success = Color(0xFF1E7653)
    val Warning = Color(0xFF8F5A0B)
    val Error = Color(0xFFAF3C53)
    val GlassFill = Color(0xCCFFFFFF)       // Crisp translucent pearl surface
    val GlassFillElevated = Color(0xE8FFFFFF)
    val GlassBorder = Color(0x666356CC)     // Hairline indigo-lavender rim
    val GlowPrimary = Color(0x1E6356CC)
    val GlowSecondary = Color(0x184D6085)
    val ViewerBackdrop = Color(0xFFEAEEF6)
}

@Immutable
data class VaultExtendedColors(
    val isDark: Boolean,
    val backgroundSecondary: Color,
    val surfaceElevated: Color,
    val secondaryAccent: Color,
    val textMuted: Color,
    val border: Color,
    val borderSubtle: Color,
    val success: Color,
    val warning: Color,
    val error: Color,
    val glassFill: Color,
    val glassFillElevated: Color,
    val glassBorder: Color,
    val glowPrimary: Color,
    val glowSecondary: Color,
    val accentSoftContainer: Color,
    val viewerBackdrop: Color
)

val DarkVaultExtendedColors = VaultExtendedColors(
    isDark = true,
    backgroundSecondary = MidnightLuxeColors.BackgroundSecondary,
    surfaceElevated = MidnightLuxeColors.SurfaceElevated,
    secondaryAccent = MidnightLuxeColors.SecondaryAccent,
    textMuted = MidnightLuxeColors.TextMuted,
    border = MidnightLuxeColors.Border,
    borderSubtle = MidnightLuxeColors.BorderSubtle,
    success = MidnightLuxeColors.Success,
    warning = MidnightLuxeColors.Warning,
    error = MidnightLuxeColors.Error,
    glassFill = MidnightLuxeColors.GlassFill,
    glassFillElevated = MidnightLuxeColors.GlassFillElevated,
    glassBorder = MidnightLuxeColors.GlassBorder,
    glowPrimary = MidnightLuxeColors.GlowPrimary,
    glowSecondary = MidnightLuxeColors.GlowSecondary,
    accentSoftContainer = Color(0x24A99BFF),
    viewerBackdrop = MidnightLuxeColors.ViewerBackdrop
)

val LightVaultExtendedColors = VaultExtendedColors(
    isDark = false,
    backgroundSecondary = SoftLuxeColors.BackgroundSecondary,
    surfaceElevated = SoftLuxeColors.SurfaceElevated,
    secondaryAccent = SoftLuxeColors.SecondaryAccent,
    textMuted = SoftLuxeColors.TextMuted,
    border = SoftLuxeColors.Border,
    borderSubtle = SoftLuxeColors.BorderSubtle,
    success = SoftLuxeColors.Success,
    warning = SoftLuxeColors.Warning,
    error = SoftLuxeColors.Error,
    glassFill = SoftLuxeColors.GlassFill,
    glassFillElevated = SoftLuxeColors.GlassFillElevated,
    glassBorder = SoftLuxeColors.GlassBorder,
    glowPrimary = SoftLuxeColors.GlowPrimary,
    glowSecondary = SoftLuxeColors.GlowSecondary,
    accentSoftContainer = Color(0x146356CC),
    viewerBackdrop = SoftLuxeColors.ViewerBackdrop
)
