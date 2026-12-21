package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Shapes
import androidx.compose.ui.unit.dp

/**
 * Squircle-inspired rounded corner radii for KeyStack.
 * All spacing adheres to a 4dp baseline rhythm.
 */
object VaultShapes {
    val ButtonSmall = RoundedCornerShape(14.dp)
    val Button = RoundedCornerShape(16.dp)
    val InputField = RoundedCornerShape(17.dp)
    val IconContainer = RoundedCornerShape(17.dp)
    val Card = RoundedCornerShape(22.dp)
    val LargeSurface = RoundedCornerShape(28.dp)
    val Pill = RoundedCornerShape(999.dp)
}

object VaultSpacing {
    val Xxs = 4.dp
    val Xs = 8.dp
    val Sm = 12.dp
    val Md = 16.dp
    val Lg = 20.dp
    val Xl = 24.dp
    val Xxl = 32.dp
    val Xxxl = 40.dp
    val Huge = 48.dp
}

val KeyStackMaterialShapes = Shapes(
    extraSmall = VaultShapes.ButtonSmall,
    small = VaultShapes.ButtonSmall,
    medium = VaultShapes.InputField,
    large = VaultShapes.Card,
    extraLarge = VaultShapes.LargeSurface
)
