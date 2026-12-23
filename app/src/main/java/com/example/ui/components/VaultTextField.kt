package com.example.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultTheme
import com.example.ui.theme.VaultSpacing

/**
 * Refined Midnight Luxe input field with 17dp squircle corners, optional prefix/trailing slots,
 * password masking support, and subtle animated focus border.
 */
@Composable
fun VaultTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String,
    modifier: Modifier = Modifier,
    inputTestTag: String? = null,
    leadingIcon: ImageVector? = null,
    prefix: @Composable (() -> Unit)? = null,
    trailing: @Composable (() -> Unit)? = null,
    errorText: String? = null,
    supportingText: String? = null,
    singleLine: Boolean = true,
    enabled: Boolean = true,
    readOnly: Boolean = false,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    keyboardActions: KeyboardActions = KeyboardActions.Default
) {
    val interactionSource = remember { MutableInteractionSource() }
    val focused by interactionSource.collectIsFocusedAsState()

    val borderColor by animateColorAsState(
        targetValue = when {
            errorText != null -> VaultTheme.colors.error
            focused -> MaterialTheme.colorScheme.primary
            else -> VaultTheme.colors.border
        },
        animationSpec = tween(if (VaultTheme.isReducedMotion) 0 else 180),
        label = "field_border"
    )
    val iconTint by animateColorAsState(
        targetValue = if (focused) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
        animationSpec = tween(if (VaultTheme.isReducedMotion) 0 else 180),
        label = "field_icon"
    )

    Column(modifier = modifier.fillMaxWidth()) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(start = 4.dp, bottom = VaultSpacing.Xs)
        )
        Surface(
            shape = VaultShapes.InputField,
            color = if (VaultTheme.colors.isDark) {
                VaultTheme.colors.glassFill
            } else {
                MaterialTheme.colorScheme.surface
            },
            border = BorderStroke(
                width = if (focused || errorText != null) 1.5.dp else 1.dp,
                color = borderColor
            ),
            modifier = Modifier
                .fillMaxWidth()
                .height(if (singleLine) 56.dp else 112.dp)
        ) {
            Row(
                verticalAlignment = if (singleLine) Alignment.CenterVertically else Alignment.Top,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(
                        start = 16.dp,
                        end = if (trailing != null) 4.dp else 6.dp,
                        top = if (singleLine) 0.dp else 14.dp,
                        bottom = if (singleLine) 0.dp else 14.dp
                    )
            ) {
                if (leadingIcon != null) {
                    Icon(
                        imageVector = leadingIcon,
                        contentDescription = null,
                        tint = iconTint,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                }
                if (prefix != null) {
                    prefix()
                    Spacer(modifier = Modifier.width(8.dp))
                }
                BasicTextField(
                    value = value,
                    onValueChange = onValueChange,
                    enabled = enabled,
                    readOnly = readOnly,
                    singleLine = singleLine,
                    visualTransformation = visualTransformation,
                    textStyle = MaterialTheme.typography.bodyLarge.copy(
                        color = MaterialTheme.colorScheme.onSurface
                    ),
                    cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                    keyboardOptions = keyboardOptions,
                    keyboardActions = keyboardActions,
                    interactionSource = interactionSource,
                    modifier = Modifier
                        .weight(1f)
                        .then(if (inputTestTag != null) Modifier.testTag(inputTestTag) else Modifier),
                    decorationBox = { inner ->
                        if (value.isEmpty()) {
                            Text(
                                text = placeholder,
                                style = MaterialTheme.typography.bodyLarge,
                                color = VaultTheme.colors.textMuted
                            )
                        }
                        inner()
                    }
                )
                if (trailing != null) {
                    trailing()
                } else {
                    AnimatedVisibility(
                        visible = value.isNotEmpty() && enabled && !readOnly,
                        enter = fadeIn(tween(150)),
                        exit = fadeOut(tween(150))
                    ) {
                        IconButton(onClick = { onValueChange("") }) {
                            Icon(
                                imageVector = Icons.Rounded.Close,
                                contentDescription = stringResource(R.string.cd_clear_email),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                }
            }
        }
        val reducedMotion = VaultTheme.isReducedMotion
        AnimatedVisibility(
            visible = errorText != null || supportingText != null,
            enter = fadeIn(tween(if (reducedMotion) 0 else VaultMotion.Quick)),
            exit = fadeOut(tween(if (reducedMotion) 0 else VaultMotion.Micro))
        ) {
            Text(
                text = errorText ?: supportingText.orEmpty(),
                style = MaterialTheme.typography.bodySmall,
                color = if (errorText != null) VaultTheme.colors.error else VaultTheme.colors.textMuted,
                modifier = Modifier
                    .padding(start = 6.dp, top = 6.dp)
                    .then(
                        if (errorText != null) {
                            Modifier.semantics { liveRegion = LiveRegionMode.Polite }
                        } else {
                            Modifier
                        }
                    )
            )
        }
    }
}
