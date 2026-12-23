package com.example.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.runtime.remember
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultTheme
import com.example.ui.theme.vaultPressScale

/**
 * Refined Midnight Luxe card container with 22dp squircle corners and subtle border.
 */
@Composable
fun VaultCard(
    modifier: Modifier = Modifier,
    shape: Shape = VaultShapes.Card,
    elevated: Boolean = false,
    contentPadding: PaddingValues = PaddingValues(20.dp),
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val containerColor = if (elevated) {
        VaultTheme.colors.surfaceElevated
    } else {
        MaterialTheme.colorScheme.surface
    }
    val border = BorderStroke(
        width = 1.dp,
        color = VaultTheme.colors.border.copy(alpha = if (VaultTheme.colors.isDark) 0.72f else 0.9f)
    )
    val shadowModifier = if (!VaultTheme.colors.isDark) {
        Modifier.shadow(
            elevation = if (elevated) 10.dp else 4.dp,
            shape = shape,
            ambientColor = Color(0x14192235),
            spotColor = Color(0x14192235)
        )
    } else {
        Modifier
    }

    if (onClick != null) {
        val interactionSource = remember { MutableInteractionSource() }
        Surface(
            onClick = onClick,
            interactionSource = interactionSource,
            shape = shape,
            color = containerColor,
            border = border,
            modifier = modifier
                .then(shadowModifier)
                .vaultPressScale(interactionSource = interactionSource, pressedScale = 0.985f)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(contentPadding),
                content = content
            )
        }
    } else {
        Surface(
            shape = shape,
            color = containerColor,
            border = border,
            modifier = modifier.then(shadowModifier)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(contentPadding),
                content = content
            )
        }
    }
}

/**
 * Tasteful translucent glass surface without heavy blur for clarity and smooth performance.
 */
@Composable
fun VaultGlassSurface(
    modifier: Modifier = Modifier,
    shape: Shape = VaultShapes.LargeSurface,
    elevated: Boolean = false,
    borderColor: Color = VaultTheme.colors.border.copy(alpha = if (VaultTheme.colors.isDark) 0.85f else 0.95f),
    contentPadding: PaddingValues = PaddingValues(24.dp),
    content: @Composable ColumnScope.() -> Unit
) {
    val fill = if (elevated) VaultTheme.colors.glassFillElevated else VaultTheme.colors.glassFill
    val sheenTop = if (VaultTheme.colors.isDark) {
        Color.White.copy(alpha = 0.055f)
    } else {
        Color.White.copy(alpha = 0.65f)
    }

    Surface(
        shape = shape,
        color = fill,
        border = BorderStroke(1.dp, borderColor),
        modifier = modifier
            .then(
                if (!VaultTheme.colors.isDark) {
                    Modifier.shadow(
                        elevation = 12.dp,
                        shape = shape,
                        ambientColor = Color(0x12192235),
                        spotColor = Color(0x16192235)
                    )
                } else {
                    Modifier
                }
            )
    ) {
        Box(
            modifier = Modifier
                .clip(shape)
                .background(
                    Brush.verticalGradient(
                        colors = listOf(sheenTop, Color.Transparent)
                    )
                )
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(contentPadding),
                content = content
            )
        }
    }
}
