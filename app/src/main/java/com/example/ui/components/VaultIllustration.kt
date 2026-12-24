package com.example.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.R
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultTheme
import kotlin.math.PI
import kotlin.math.sin

/**
 * Original Midnight Luxe Compose illustration representing a floating digital document vault:
 * - Cached ambient lavender & slate-blue glow + halo ring (zero per-frame allocations)
 * - Two restrained floating translucent document cards
 * - Central elevated translucent vault glass card with document icon & shield symbol
 * - GPU-only [graphicsLayer] vertical drift that starts at zero, pauses off-screen,
 *   never recomposes static artwork, and respects reduced-motion settings.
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
    val isStarted = rememberIsLifecycleStarted()
    val animateNow = !reducedMotion && isStarted

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(260.dp)
            .semantics { contentDescription = description },
        contentAlignment = Alignment.Center
    ) {
        VaultAmbientBackdrop(
            accent = accent,
            secondary = secondary,
            isDark = isDark
        )

        // Left floating translucent document card
        FloatingLayer(
            enabled = animateNow,
            amplitudeDp = 4.dp,
            durationMillis = 4800,
            phaseDirection = -1f,
            modifier = Modifier
                .offset(x = (-82).dp, y = 22.dp)
                .graphicsLayer { rotationZ = -9f }
        ) {
            FloatingMiniDocumentCard(
                accentColor = secondary,
                isDark = isDark
            )
        }

        // Right floating translucent document card
        FloatingLayer(
            enabled = animateNow,
            amplitudeDp = 4.dp,
            durationMillis = 5200,
            phaseDirection = 1f,
            modifier = Modifier
                .offset(x = 84.dp, y = (-26).dp)
                .graphicsLayer { rotationZ = 8f }
        ) {
            FloatingMiniDocumentCard(
                accentColor = accent,
                isDark = isDark
            )
        }

        // Central translucent elevated Vault card
        FloatingLayer(
            enabled = animateNow,
            amplitudeDp = 5.dp,
            durationMillis = 4200,
            phaseDirection = 1f
        ) {
            VaultCenterCard(
                accent = accent,
                isDark = isDark
            )
        }
    }
}

@Composable
private fun rememberIsLifecycleStarted(): Boolean {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var isStarted by remember(lifecycle) {
        mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED))
    }
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, _ ->
            isStarted = lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }
    return isStarted
}

/**
 * Isolated draw-phase floating wrapper. Reads animation progress solely inside [graphicsLayer]
 * so the wrapped artwork is never recomposed, re-measured, or re-laid out during drift.
 * Uses a sine wave over a full 0..2π cycle so motion always starts smoothly at 0dp displacement.
 */
@Composable
private fun FloatingLayer(
    enabled: Boolean,
    amplitudeDp: Dp,
    durationMillis: Int,
    phaseDirection: Float,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit
) {
    val amplitudePx = with(LocalDensity.current) { amplitudeDp.toPx() }
    val phaseState: State<Float>? = if (enabled) {
        val transition = rememberInfiniteTransition(label = "vault_float_phase")
        transition.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = durationMillis, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "phase"
        )
    } else {
        null
    }

    Box(
        modifier = modifier.graphicsLayer {
            val phase = phaseState?.value ?: 0f
            translationY = if (enabled) {
                (sin(phase * 2.0 * PI) * amplitudePx * phaseDirection).toFloat()
            } else {
                0f
            }
        }
    ) {
        content()
    }
}

@Composable
private fun VaultAmbientBackdrop(
    accent: Color,
    secondary: Color,
    isDark: Boolean
) {
    Spacer(
        modifier = Modifier
            .fillMaxSize()
            .drawWithCache {
                val center = Offset(size.width / 2f, size.height / 2f)
                val minDim = minOf(size.width, size.height)
                val glowRadius = minDim * 0.52f
                val haloRadius = minDim * 0.43f
                val dotCenter = Offset(
                    center.x + haloRadius * 0.78f,
                    center.y - haloRadius * 0.62f
                )
                val radialBrush = Brush.radialGradient(
                    colors = listOf(
                        accent.copy(alpha = if (isDark) 0.24f else 0.16f),
                        secondary.copy(alpha = if (isDark) 0.08f else 0.06f),
                        Color.Transparent
                    ),
                    center = center,
                    radius = glowRadius
                )
                val haloColor = accent.copy(alpha = if (isDark) 0.16f else 0.14f)
                val haloStroke = Stroke(width = 1.dp.toPx())
                val dotColor = accent.copy(alpha = 0.65f)
                val dotRadius = 3.dp.toPx()

                onDrawBehind {
                    drawCircle(
                        brush = radialBrush,
                        radius = glowRadius,
                        center = center
                    )
                    drawCircle(
                        color = haloColor,
                        radius = haloRadius,
                        center = center,
                        style = haloStroke
                    )
                    drawCircle(
                        color = dotColor,
                        radius = dotRadius,
                        center = dotCenter
                    )
                }
            }
    )
}

@Composable
private fun VaultCenterCard(
    accent: Color,
    isDark: Boolean
) {
    val cardGradient = remember(accent, isDark) {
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
    }

    Surface(
        shape = VaultShapes.LargeSurface,
        color = VaultTheme.colors.glassFillElevated,
        border = BorderStroke(
            width = 1.dp,
            color = if (isDark) accent.copy(alpha = 0.34f) else accent.copy(alpha = 0.28f)
        ),
        modifier = Modifier
            .size(width = 186.dp, height = 204.dp)
            .shadow(
                elevation = if (isDark) 18.dp else 12.dp,
                shape = VaultShapes.LargeSurface,
                ambientColor = if (isDark) Color(0x66000000) else Color(0x18192235),
                spotColor = accent.copy(alpha = if (isDark) 0.22f else 0.16f)
            )
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(cardGradient)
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
                elevation = if (isDark) 8.dp else 6.dp,
                shape = RoundedCornerShape(18.dp),
                ambientColor = Color(0x12000000),
                spotColor = accentColor.copy(alpha = 0.12f)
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
