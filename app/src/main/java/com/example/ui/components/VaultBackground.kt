package com.example.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import com.example.ui.theme.VaultTheme

/**
 * Full-screen atmospheric background for Midnight Luxe (dark) and Soft Luxe (light).
 * Uses subtle layered gradients and delicate radial glows without heavy blur overhead.
 */
@Composable
fun VaultBackground(
    modifier: Modifier = Modifier,
    accentGlowIntensity: Float = 1f,
    content: @Composable BoxScope.() -> Unit
) {
    val bgTop = MaterialTheme.colorScheme.background
    val bgBottom = VaultTheme.colors.backgroundSecondary
    val glowPrimary = VaultTheme.colors.glowPrimary.copy(
        alpha = (VaultTheme.colors.glowPrimary.alpha * accentGlowIntensity).coerceIn(0f, 1f)
    )
    val glowSecondary = VaultTheme.colors.glowSecondary.copy(
        alpha = (VaultTheme.colors.glowSecondary.alpha * accentGlowIntensity).coerceIn(0f, 1f)
    )

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    colors = listOf(bgTop, bgBottom)
                )
            )
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height

            // Soft upper-right lavender ambient bloom
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(glowPrimary, glowPrimary.copy(alpha = 0f)),
                    center = Offset(w * 0.85f, h * 0.14f),
                    radius = w * 0.72f
                ),
                radius = w * 0.72f,
                center = Offset(w * 0.85f, h * 0.14f)
            )

            // Subtle lower-left muted slate-blue glow
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(glowSecondary, glowSecondary.copy(alpha = 0f)),
                    center = Offset(w * 0.12f, h * 0.78f),
                    radius = w * 0.65f
                ),
                radius = w * 0.65f,
                center = Offset(w * 0.12f, h * 0.78f)
            )
        }
        content()
    }
}
