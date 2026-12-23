package com.example.ui.components

import androidx.compose.animation.core.EaseInOutSine
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultTheme

/**
 * Original Midnight Luxe Compose illustration representing a floating digital document vault:
 * - Soft ambient lavender & slate-blue glow
 * - Two restrained floating translucent document cards
 * - Central elevated translucent vault glass card with document icon & shield symbol
 * - Delicate animated vertical breathing respecting reduced-motion settings
 */
@Composable
fun VaultHeroIllustration(
    modifier: Modifier = Modifier
) {
    val description = stringResource(R.string.cd_vault_illustration)
    val reducedMotion = VaultTheme.isReducedMotion
    val isDark = VaultTheme.colors.isDark
    val accent = MaterialTheme.colorScheme.primary
    val secondary = VaultTheme.colors.secondaryAccent

    val floatOffsetY: Float
    val backFloatOffsetY: Float
    if (reducedMotion) {
        floatOffsetY = 0f
        backFloatOffsetY = 0f
    } else {
        val transition = rememberInfiniteTransition(label = "vault_float")
        val primaryDrift by transition.animateFloat(
            initialValue = -5f,
            targetValue = 5f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 3600, easing = EaseInOutSine),
                repeatMode = RepeatMode.Reverse
            ),
            label = "primary_drift"
        )
        val secondaryDrift by transition.animateFloat(
            initialValue = 4f,
            targetValue = -4f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 4200, easing = EaseInOutSine),
                repeatMode = RepeatMode.Reverse
            ),
            label = "secondary_drift"
        )
        floatOffsetY = primaryDrift
        backFloatOffsetY = secondaryDrift
    }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(260.dp)
            .semantics { contentDescription = description },
        contentAlignment = Alignment.Center
    ) {
        // Soft ambient glow + delicate orbital ring behind the vault
        Canvas(modifier = Modifier.fillMaxSize()) {
            val center = Offset(size.width / 2f, size.height / 2f)
            val glowRadius = minOf(size.width, size.height) * 0.52f

            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        accent.copy(alpha = if (isDark) 0.24f else 0.16f),
                        secondary.copy(alpha = if (isDark) 0.08f else 0.06f),
                        Color.Transparent
                    ),
                    center = center,
                    radius = glowRadius
                ),
                radius = glowRadius,
                center = center
            )

            // Hairline architectural halo ring
            drawCircle(
                color = accent.copy(alpha = if (isDark) 0.16f else 0.14f),
                radius = minOf(size.width, size.height) * 0.43f,
                center = center,
                style = androidx.compose.ui.graphics.drawscope.Stroke(width = 1.dp.toPx())
            )
            // Subtle accent shimmer dot on halo
            drawCircle(
                color = accent.copy(alpha = 0.65f),
                radius = 3.dp.toPx(),
                center = Offset(
                    center.x + minOf(size.width, size.height) * 0.43f * 0.78f,
                    center.y - minOf(size.width, size.height) * 0.43f * 0.62f
                )
            )
        }

        // Left floating translucent document card
        FloatingMiniDocumentCard(
            modifier = Modifier
                .offset(x = (-82).dp, y = (22 + backFloatOffsetY).dp)
                .rotate(-9f),
            accentColor = secondary,
            isDark = isDark
        )

        // Right floating translucent document card
        FloatingMiniDocumentCard(
            modifier = Modifier
                .offset(x = 84.dp, y = (-26 - backFloatOffsetY).dp)
                .rotate(8f),
            accentColor = accent,
            isDark = isDark
        )

        // Central translucent elevated Vault card
        Surface(
            shape = VaultShapes.LargeSurface,
            color = VaultTheme.colors.glassFillElevated,
            border = BorderStroke(
                width = 1.dp,
                color = if (isDark) accent.copy(alpha = 0.34f) else accent.copy(alpha = 0.28f)
            ),
            modifier = Modifier
                .size(width = 186.dp, height = 204.dp)
                .offset(y = floatOffsetY.dp)
                .shadow(
                    elevation = if (isDark) 24.dp else 18.dp,
                    shape = VaultShapes.LargeSurface,
                    ambientColor = if (isDark) Color(0x88000000) else Color(0x1E192235),
                    spotColor = accent.copy(alpha = if (isDark) 0.28f else 0.20f)
                )
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(
                        Brush.linearGradient(
                            colors = if (isDark) {
                                listOf(
                                    Color.White.copy(alpha = 0.08f),
                                    Color.Transparent,
                                    accent.copy(alpha = 0.06f)
                                )
                            } else {
                                listOf(
                                    Color.White.copy(alpha = 0.92f),
                                    Color(0xFFF6F5FE).copy(alpha = 0.72f)
                                )
                            }
                        )
                    )
                    .padding(20.dp)
            ) {
                // Top row: subtle status indicator + verified shield symbol
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(width = 28.dp, height = 6.dp)
                            .clip(CircleShape)
                            .background(accent.copy(alpha = 0.42f))
                    )
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = accent.copy(alpha = if (isDark) 0.16f else 0.12f),
                        border = BorderStroke(1.dp, accent.copy(alpha = 0.26f)),
                        modifier = Modifier.size(34.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Outlined.VerifiedUser,
                                contentDescription = null,
                                tint = accent,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                }

                // Centered minimalist document icon inside a luminous squircle
                Column(
                    modifier = Modifier.align(Alignment.Center),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Surface(
                        shape = VaultShapes.Card,
                        color = if (isDark) VaultTheme.colors.backgroundSecondary.copy(alpha = 0.85f) else MaterialTheme.colorScheme.surface,
                        border = BorderStroke(1.dp, VaultTheme.colors.border),
                        modifier = Modifier.size(66.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Outlined.Description,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onBackground,
                                modifier = Modifier.size(30.dp)
                            )
                        }
                    }
                }

                // Subtle abstract record bars at the bottom (no fake data text)
                Column(
                    modifier = Modifier
                        .align(Alignment.BottomStart)
                        .fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(7.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth(0.76f)
                            .height(7.dp)
                            .clip(CircleShape)
                            .background(
                                if (isDark) Color.White.copy(alpha = 0.18f)
                                else MaterialTheme.colorScheme.onBackground.copy(alpha = 0.14f)
                            )
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth(0.48f)
                                .height(6.dp)
                                .clip(CircleShape)
                                .background(VaultTheme.colors.border)
                        )
                        Spacer(modifier = Modifier.weight(1f))
                        Box(
                            modifier = Modifier
                                .size(8.dp)
                                .clip(CircleShape)
                                .background(VaultTheme.colors.success)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun FloatingMiniDocumentCard(
    accentColor: Color,
    isDark: Boolean,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = RoundedCornerShape(18.dp),
        color = VaultTheme.colors.glassFillElevated,
        border = BorderStroke(
            width = 1.dp,
            color = VaultTheme.colors.border
        ),
        modifier = modifier
            .size(width = 96.dp, height = 118.dp)
            .shadow(
                elevation = if (isDark) 12.dp else 8.dp,
                shape = RoundedCornerShape(18.dp),
                ambientColor = Color(0x14000000),
                spotColor = accentColor.copy(alpha = 0.16f)
            )
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(14.dp),
            verticalArrangement = Arrangement.SpaceBetween
        ) {
            Box(
                modifier = Modifier
                    .size(26.dp)
                    .clip(RoundedCornerShape(9.dp))
                    .background(accentColor.copy(alpha = if (isDark) 0.22f else 0.16f)),
                contentAlignment = Alignment.Center
            ) {
                Box(
                    modifier = Modifier
                        .size(width = 12.dp, height = 2.5.dp)
                        .clip(CircleShape)
                        .background(accentColor)
                )
            }
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth(0.88f)
                        .height(5.dp)
                        .clip(CircleShape)
                        .background(
                            if (isDark) Color.White.copy(alpha = 0.16f)
                            else MaterialTheme.colorScheme.onBackground.copy(alpha = 0.14f)
                        )
                )
                Box(
                    modifier = Modifier
                        .fillMaxWidth(0.62f)
                        .height(5.dp)
                        .clip(CircleShape)
                        .background(VaultTheme.colors.border)
                )
                Box(
                    modifier = Modifier
                        .width(34.dp)
                        .height(5.dp)
                        .clip(CircleShape)
                        .background(accentColor.copy(alpha = 0.48f))
                )
            }
        }
    }
}
