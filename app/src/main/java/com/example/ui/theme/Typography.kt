package com.example.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.example.R

val PlusJakartaSansFont = FontFamily(
    Font(R.font.plus_jakarta_sans, FontWeight.Normal),
    Font(R.font.plus_jakarta_sans, FontWeight.Medium),
    Font(R.font.plus_jakarta_sans, FontWeight.SemiBold)
)

val InterFont = FontFamily(
    Font(R.font.inter, FontWeight.Normal),
    Font(R.font.inter, FontWeight.Medium),
    Font(R.font.inter, FontWeight.SemiBold)
)

/**
 * Refined Midnight Luxe typographic scale:
 * Display: 36sp · Main heading: 29sp · Section heading: 21sp
 * Body: 15sp · Supporting text: 13sp · Small labels: 11sp
 * Uses Medium and SemiBold weights exclusively for an understated, expensive feel.
 */
object VaultTypographyScale {
    val Display = TextStyle(
        fontFamily = PlusJakartaSansFont,
        fontWeight = FontWeight.SemiBold,
        fontSize = 36.sp,
        lineHeight = 42.sp,
        letterSpacing = (-0.9).sp
    )
    val MainHeading = TextStyle(
        fontFamily = PlusJakartaSansFont,
        fontWeight = FontWeight.SemiBold,
        fontSize = 29.sp,
        lineHeight = 36.sp,
        letterSpacing = (-0.6).sp
    )
    val SectionHeading = TextStyle(
        fontFamily = PlusJakartaSansFont,
        fontWeight = FontWeight.Medium,
        fontSize = 21.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.3).sp
    )
    val Title = TextStyle(
        fontFamily = PlusJakartaSansFont,
        fontWeight = FontWeight.Medium,
        fontSize = 16.sp,
        lineHeight = 22.sp,
        letterSpacing = (-0.1).sp
    )
    val Body = TextStyle(
        fontFamily = InterFont,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 23.sp,
        letterSpacing = 0.sp
    )
    val ButtonLabel = TextStyle(
        fontFamily = PlusJakartaSansFont,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.1.sp
    )
    val Supporting = TextStyle(
        fontFamily = InterFont,
        fontWeight = FontWeight.Normal,
        fontSize = 13.sp,
        lineHeight = 19.sp,
        letterSpacing = 0.1.sp
    )
    val SmallLabel = TextStyle(
        fontFamily = InterFont,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 15.sp,
        letterSpacing = 0.6.sp
    )
}

val KeyStackTypography = Typography(
    displayLarge = VaultTypographyScale.Display,
    headlineLarge = VaultTypographyScale.MainHeading,
    headlineMedium = VaultTypographyScale.SectionHeading,
    headlineSmall = VaultTypographyScale.SectionHeading,
    titleLarge = VaultTypographyScale.SectionHeading.copy(fontSize = 19.sp, lineHeight = 25.sp),
    titleMedium = VaultTypographyScale.Title,
    titleSmall = VaultTypographyScale.ButtonLabel,
    bodyLarge = VaultTypographyScale.Body,
    bodyMedium = VaultTypographyScale.Body,
    bodySmall = VaultTypographyScale.Supporting,
    labelLarge = VaultTypographyScale.ButtonLabel,
    labelMedium = VaultTypographyScale.Supporting,
    labelSmall = VaultTypographyScale.SmallLabel
)
