package com.example.ui.components

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.runtime.remember
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.outlined.BrightnessAuto
import androidx.compose.material.icons.outlined.DarkMode
import androidx.compose.material.icons.outlined.LightMode
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.ui.theme.AppThemeMode
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.ui.theme.vaultPressScale

/**
 * Minimal top bar with accessible back action and optional trailing control.
 */
@Composable
fun VaultTopBar(
    modifier: Modifier = Modifier,
    title: String? = null,
    onBackClick: (() -> Unit)? = null,
    trailing: @Composable (() -> Unit)? = null
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(56.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (onBackClick != null) {
            VaultIconButton(
                icon = Icons.AutoMirrored.Rounded.ArrowBack,
                contentDescription = stringResource(R.string.action_back),
                onClick = onBackClick
            )
        } else {
            Spacer(modifier = Modifier.width(48.dp))
        }

        Box(
            modifier = Modifier
                .weight(1f)
                .padding(horizontal = VaultSpacing.Sm),
            contentAlignment = Alignment.Center
        ) {
            val reducedMotion = VaultTheme.isReducedMotion
            AnimatedContent(
                targetState = title.orEmpty(),
                transitionSpec = {
                    if (reducedMotion) {
                        fadeIn(tween(0)) togetherWith fadeOut(tween(0))
                    } else {
                        fadeIn(tween(VaultMotion.Quick)) togetherWith fadeOut(tween(VaultMotion.Micro))
                    }
                },
                label = "topbar_title"
            ) { currentTitle ->
                if (currentTitle.isNotBlank()) {
                    Text(
                        text = currentTitle,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onBackground,
                        maxLines = 1,
                        overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis
                    )
                }
            }
        }

        if (trailing != null) {
            trailing()
        } else {
            Spacer(modifier = Modifier.width(48.dp))
        }
    }
}

/**
 * Squircle icon container (17dp corner radius) used for subtle feature badges and rows.
 */
@Composable
fun VaultSquircleIcon(
    icon: ImageVector,
    modifier: Modifier = Modifier,
    size: Dp = 44.dp,
    iconSize: Dp = 20.dp,
    tint: Color = MaterialTheme.colorScheme.primary,
    containerColor: Color = VaultTheme.colors.accentSoftContainer,
    borderColor: Color = MaterialTheme.colorScheme.primary.copy(alpha = 0.22f)
) {
    Surface(
        shape = VaultShapes.IconContainer,
        color = containerColor,
        border = BorderStroke(1.dp, borderColor),
        modifier = modifier.size(size)
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = tint,
                modifier = Modifier.size(iconSize)
            )
        }
    }
}

/**
 * Subtle hairline divider matching the active theme border token.
 */
@Composable
fun VaultDivider(modifier: Modifier = Modifier) {
    HorizontalDivider(
        modifier = modifier,
        thickness = 1.dp,
        color = VaultTheme.colors.borderSubtle
    )
}

/**
 * Refined lightweight progress arc for loading states.
 */
@Composable
fun VaultLoadingIndicator(
    modifier: Modifier = Modifier,
    size: Dp = 24.dp,
    color: Color = MaterialTheme.colorScheme.primary
) {
    CircularProgressIndicator(
        modifier = modifier.size(size),
        color = color,
        trackColor = color.copy(alpha = 0.18f),
        strokeWidth = 2.2.dp,
        strokeCap = StrokeCap.Round
    )
}

/**
 * Bottom-sheet appearance selector allowing instant switching between
 * System default, Dark (Midnight Luxe), and Light (Soft Luxe).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultThemeSelector(
    selectedMode: AppThemeMode,
    onSelectMode: (AppThemeMode) -> Unit,
    onDismiss: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
        contentColor = MaterialTheme.colorScheme.onSurface,
        shape = VaultShapes.LargeSurface,
        dragHandle = {
            Box(
                modifier = Modifier
                    .padding(top = 12.dp, bottom = 8.dp)
                    .size(width = 40.dp, height = 4.dp)
                    .clip(CircleShape)
                    .background(VaultTheme.colors.border)
            )
        }
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = VaultSpacing.Xl)
                .padding(bottom = VaultSpacing.Xxl)
        ) {
            Text(
                text = stringResource(R.string.theme_dialog_title),
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Xxs))
            Text(
                text = stringResource(R.string.theme_dialog_subtitle),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Lg))

            ThemeOptionRow(
                icon = Icons.Outlined.DarkMode,
                title = stringResource(R.string.theme_dark),
                subtitle = stringResource(R.string.theme_dark_desc),
                selected = selectedMode == AppThemeMode.DARK,
                onClick = {
                    onSelectMode(AppThemeMode.DARK)
                    onDismiss()
                }
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Sm))
            ThemeOptionRow(
                icon = Icons.Outlined.LightMode,
                title = stringResource(R.string.theme_light),
                subtitle = stringResource(R.string.theme_light_desc),
                selected = selectedMode == AppThemeMode.LIGHT,
                onClick = {
                    onSelectMode(AppThemeMode.LIGHT)
                    onDismiss()
                }
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Sm))
            ThemeOptionRow(
                icon = Icons.Outlined.BrightnessAuto,
                title = stringResource(R.string.theme_system),
                subtitle = stringResource(R.string.theme_system_desc),
                selected = selectedMode == AppThemeMode.SYSTEM,
                onClick = {
                    onSelectMode(AppThemeMode.SYSTEM)
                    onDismiss()
                }
            )
        }
    }
}

@Composable
private fun ThemeOptionRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    val reducedMotion = VaultTheme.isReducedMotion
    val interactionSource = remember { MutableInteractionSource() }
    val borderColor by animateColorAsState(
        targetValue = if (selected) MaterialTheme.colorScheme.primary else VaultTheme.colors.border,
        animationSpec = tween(if (reducedMotion) 0 else VaultMotion.Quick),
        label = "theme_option_border"
    )
    val bgColor by animateColorAsState(
        targetValue = if (selected) VaultTheme.colors.accentSoftContainer else Color.Transparent,
        animationSpec = tween(if (reducedMotion) 0 else VaultMotion.Quick),
        label = "theme_option_bg"
    )

    Surface(
        shape = VaultShapes.Card,
        color = bgColor,
        border = BorderStroke(if (selected) 1.5.dp else 1.dp, borderColor),
        modifier = Modifier
            .fillMaxWidth()
            .vaultPressScale(interactionSource = interactionSource, pressedScale = 0.985f)
            .clip(VaultShapes.Card)
            .clickable(
                interactionSource = interactionSource,
                indication = androidx.compose.foundation.LocalIndication.current,
                onClick = onClick
            )
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            VaultSquircleIcon(
                icon = icon,
                size = 42.dp,
                tint = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                containerColor = if (selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.16f) else VaultTheme.colors.surfaceElevated,
                borderColor = Color.Transparent
            )
            Spacer(modifier = Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            AnimatedVisibility(
                visible = selected,
                enter = if (reducedMotion) fadeIn(tween(0)) else fadeIn(tween(VaultMotion.Quick)) + scaleIn(tween(VaultMotion.Quick), initialScale = 0.7f),
                exit = if (reducedMotion) fadeOut(tween(0)) else fadeOut(tween(VaultMotion.Micro)) + scaleOut(tween(VaultMotion.Micro), targetScale = 0.7f)
            ) {
                Box(
                    modifier = Modifier
                        .size(26.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.primary),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Check,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onPrimary,
                        modifier = Modifier.size(16.dp)
                    )
                }
            }
        }
    }
}
