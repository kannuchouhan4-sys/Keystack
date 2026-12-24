package com.example.ui.components

import android.graphics.Bitmap
import android.net.Uri
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.EaseOutBack
import androidx.compose.animation.core.EaseOutCubic
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.PersonOutline
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.example.domain.validation.PasswordStrength
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultTheme
import com.example.ui.theme.vaultErrorShake
import com.example.viewmodel.IntegrationBanner
import com.example.viewmodel.IntegrationBannerKind
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Slim progress indicator shown at the top of multi-step registration screens.
 */
@Composable
fun VaultStepProgress(
    currentStep: Int,
    totalSteps: Int,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        for (i in 1..totalSteps) {
            val active = i <= currentStep
            val color by animateColorAsState(
                targetValue = if (active) MaterialTheme.colorScheme.primary else VaultTheme.colors.border,
                animationSpec = tween(if (VaultTheme.isReducedMotion) 0 else 240),
                label = "step_$i"
            )
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(3.5.dp)
                    .clip(CircleShape)
                    .background(color)
            )
        }
    }
}

/**
 * Refined 6-dot numeric PIN indicator bound to an accessible hidden numeric text field.
 * Uses responsive slot sizing so all 6 boxes remain completely visible on narrow phones
 * (320dp–412dp+) and tablets alike. Never logs or exposes raw PIN characters visually.
 */
@Composable
fun VaultPinDotsField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    length: Int = 6,
    isError: Boolean = false,
    errorEventId: Long? = null,
    isSuccess: Boolean = false,
    autoFocus: Boolean = false,
    inputTestTag: String? = null
) {
    val focusRequester = remember { FocusRequester() }
    val reducedMotion = VaultTheme.isReducedMotion
    val enteredCount = value.length.coerceIn(0, length)
    val stateSummary = "$enteredCount of $length digits entered"
    val shakeKey = when {
        !isError -> null
        errorEventId != null -> if (errorEventId != 0L) "pin_err_event_$errorEventId" else null
        else -> "pin_err_static"
    }

    LaunchedEffect(autoFocus) {
        if (autoFocus) {
            focusRequester.requestFocus()
        }
    }

    BasicTextField(
        value = value,
        onValueChange = { raw -> onValueChange(raw.filter { it in '0'..'9' }.take(length)) },
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
        visualTransformation = PasswordVisualTransformation(),
        modifier = modifier
            .fillMaxWidth()
            .vaultErrorShake(shakeKey)
            .focusRequester(focusRequester)
            .semantics {
                contentDescription = "$length-digit PIN input"
                stateDescription = stateSummary
            }
            .let { base -> if (inputTestTag != null) base.testTag(inputTestTag) else base },
        decorationBox = { _ ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 360.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
                verticalAlignment = Alignment.CenterVertically
            ) {
                repeat(length) { index ->
                    val filled = index < value.length
                    val isNextActive = !isSuccess && !isError && index == value.length
                    val targetScale = if (filled && !reducedMotion) 1.03f else 1f
                    val boxScale by animateFloatAsState(
                        targetValue = targetScale,
                        animationSpec = tween(
                            durationMillis = if (reducedMotion) 0 else VaultMotion.Micro,
                            easing = VaultMotion.EmphasizedDecel
                        ),
                        label = "pin_dot_scale_$index"
                    )
                    val borderColor by animateColorAsState(
                        targetValue = when {
                            isSuccess -> VaultTheme.colors.success
                            isError -> VaultTheme.colors.error
                            filled || isNextActive -> MaterialTheme.colorScheme.primary
                            else -> VaultTheme.colors.border
                        },
                        animationSpec = tween(if (reducedMotion) 0 else VaultMotion.Micro),
                        label = "pin_dot_border_$index"
                    )
                    val fillColor by animateColorAsState(
                        targetValue = when {
                            isSuccess && filled -> VaultTheme.colors.success.copy(alpha = 0.16f)
                            isError && filled -> VaultTheme.colors.error.copy(alpha = 0.14f)
                            filled -> VaultTheme.colors.accentSoftContainer
                            else -> if (VaultTheme.colors.isDark) VaultTheme.colors.glassFill else MaterialTheme.colorScheme.surface
                        },
                        animationSpec = tween(if (reducedMotion) 0 else VaultMotion.Micro),
                        label = "pin_dot_fill_$index"
                    )

                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = fillColor,
                        border = BorderStroke(
                            width = if (filled || isNextActive) 1.5.dp else 1.dp,
                            color = borderColor
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .widthIn(max = 52.dp)
                            .height(56.dp)
                            .graphicsLayer {
                                scaleX = boxScale
                                scaleY = boxScale
                            }
                            .testTag("pin_box_$index")
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            val dotScale by animateFloatAsState(
                                targetValue = if (filled) 1f else 0f,
                                animationSpec = tween(
                                    durationMillis = if (reducedMotion) 0 else VaultMotion.Micro,
                                    easing = VaultMotion.EmphasizedDecel
                                ),
                                label = "pin_inner_$index"
                            )
                            Box(
                                modifier = Modifier
                                    .size(12.dp)
                                    .graphicsLayer {
                                        scaleX = dotScale
                                        scaleY = dotScale
                                    }
                                    .clip(CircleShape)
                                    .background(
                                        when {
                                            isSuccess -> VaultTheme.colors.success
                                            isError -> VaultTheme.colors.error
                                            else -> MaterialTheme.colorScheme.primary
                                        }
                                    )
                            )
                        }
                    }
                }
            }
        }
    )
}

/**
 * Animated password strength bar supporting Weak, Fair, and Strong states.
 */
@Composable
fun VaultPasswordStrengthBar(
    strength: PasswordStrength,
    modifier: Modifier = Modifier
) {
    val reducedMotion = VaultTheme.isReducedMotion
    val progress by animateFloatAsState(
        targetValue = strength.score,
        animationSpec = tween(if (reducedMotion) 0 else 280),
        label = "pw_strength_progress"
    )
    val barColor by animateColorAsState(
        targetValue = when (strength) {
            PasswordStrength.EMPTY -> VaultTheme.colors.border
            PasswordStrength.WEAK -> VaultTheme.colors.error
            PasswordStrength.FAIR -> VaultTheme.colors.warning
            PasswordStrength.STRONG -> VaultTheme.colors.success
        },
        animationSpec = tween(if (reducedMotion) 0 else 240),
        label = "pw_strength_color"
    )

    AnimatedVisibility(
        visible = strength != PasswordStrength.EMPTY,
        enter = fadeIn(tween(180)) + expandVertically(tween(180)),
        exit = fadeOut(tween(140)) + shrinkVertically(tween(140)),
        modifier = modifier
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Password strength",
                    style = MaterialTheme.typography.labelSmall,
                    color = VaultTheme.colors.textMuted
                )
                Text(
                    text = strength.label,
                    style = MaterialTheme.typography.labelSmall,
                    color = barColor
                )
            }
            Spacer(modifier = Modifier.height(6.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(5.dp)
                    .clip(CircleShape)
                    .background(VaultTheme.colors.borderSubtle)
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth(progress)
                        .height(5.dp)
                        .clip(CircleShape)
                        .background(barColor)
                )
            }
        }
    }
}

/**
 * Displays honest development-mode, error, or success feedback banners.
 */
@Composable
fun VaultIntegrationBanner(
    banner: IntegrationBanner?,
    modifier: Modifier = Modifier
) {
    val reducedMotion = VaultTheme.isReducedMotion
    AnimatedVisibility(
        visible = banner != null,
        enter = if (reducedMotion) fadeIn(tween(0)) else fadeIn(tween(VaultMotion.Standard)) + expandVertically(tween(VaultMotion.Standard)),
        exit = if (reducedMotion) fadeOut(tween(0)) else fadeOut(tween(VaultMotion.Quick)) + shrinkVertically(tween(VaultMotion.Quick)),
        modifier = modifier
    ) {
        if (banner != null) {
            val tint = when (banner.kind) {
                IntegrationBannerKind.INFO -> MaterialTheme.colorScheme.primary
                IntegrationBannerKind.WARNING -> VaultTheme.colors.warning
                IntegrationBannerKind.ERROR -> VaultTheme.colors.error
                IntegrationBannerKind.SUCCESS -> VaultTheme.colors.success
            }
            val icon = when (banner.kind) {
                IntegrationBannerKind.INFO -> Icons.Outlined.Info
                IntegrationBannerKind.WARNING -> Icons.Outlined.WarningAmber
                IntegrationBannerKind.ERROR -> Icons.Outlined.ErrorOutline
                IntegrationBannerKind.SUCCESS -> Icons.Outlined.CheckCircle
            }
            Surface(
                shape = VaultShapes.InputField,
                color = tint.copy(alpha = if (VaultTheme.colors.isDark) 0.12f else 0.08f),
                border = BorderStroke(1.dp, tint.copy(alpha = 0.28f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .semantics { liveRegion = LiveRegionMode.Polite }
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = tint,
                        modifier = Modifier
                            .padding(top = 1.dp)
                            .size(18.dp)
                    )
                    Text(
                        text = banner.message,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }
    }
}

/**
 * Displays a profile avatar from a picked Photo Picker URI, camera Bitmap, initials, or default icon.
 */
@Composable
fun VaultProfileAvatar(
    photoUri: Uri?,
    cameraBitmap: Bitmap?,
    modifier: Modifier = Modifier,
    initials: String? = null,
    size: Dp = 96.dp
) {
    val context = LocalContext.current
    val loadedBitmap by produceState<Bitmap?>(initialValue = null, photoUri) {
        value = if (photoUri == null || com.example.domain.auth.ProfilePhotoStore.isManagedPhotoMarker(photoUri.toString())) {
            null
        } else {
            withContext(Dispatchers.IO) {
                com.example.domain.auth.ProfilePhotoStore.decodeDownsampledUri(
                    contentResolver = context.contentResolver,
                    uri = photoUri,
                    maxDim = com.example.domain.auth.ProfilePhotoStore.DEFAULT_MAX_DIMENSION_PX
                )
            }
        }
    }
    val displayBitmap = cameraBitmap?.takeUnless { it.isRecycled } ?: loadedBitmap?.takeUnless { it.isRecycled }
    val shape = RoundedCornerShape((size.value * 0.3f).dp)
    val accent = MaterialTheme.colorScheme.primary

    Box(
        modifier = modifier
            .size(size)
            .clip(shape)
            .background(
                Brush.linearGradient(
                    colors = listOf(
                        VaultTheme.colors.accentSoftContainer,
                        VaultTheme.colors.surfaceElevated
                    )
                )
            )
            .border(1.5.dp, accent.copy(alpha = 0.32f), shape),
        contentAlignment = Alignment.Center
    ) {
        if (displayBitmap != null) {
            Image(
                bitmap = displayBitmap.asImageBitmap(),
                contentDescription = "Profile photograph",
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize()
            )
        } else if (!initials.isNullOrBlank()) {
            Text(
                text = initials.take(2).uppercase(),
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.primary
            )
        } else {
            Icon(
                imageVector = Icons.Outlined.PersonOutline,
                contentDescription = "Default profile icon",
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(size * 0.44f)
            )
        }
    }
}

/**
 * Animated Midnight Luxe success checkmark rendered cleanly on Compose Canvas.
 */
@Composable
fun VaultAnimatedCheckmark(
    modifier: Modifier = Modifier,
    size: Dp = 76.dp,
    color: Color = VaultTheme.colors.success
) {
    val reducedMotion = VaultTheme.isReducedMotion
    val circleScale = remember { Animatable(if (reducedMotion) 1f else 0.7f) }
    val checkProgress = remember { Animatable(if (reducedMotion) 1f else 0f) }

    LaunchedEffect(Unit) {
        if (!reducedMotion) {
            circleScale.animateTo(1f, animationSpec = tween(420, easing = EaseOutBack))
            checkProgress.animateTo(1f, animationSpec = tween(360, easing = EaseOutCubic))
        }
    }

    Box(
        modifier = modifier
            .size(size)
            .scale(circleScale.value),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val radius = this.size.minDimension / 2f
            drawCircle(
                color = color.copy(alpha = 0.16f),
                radius = radius
            )
            drawCircle(
                color = color.copy(alpha = 0.42f),
                radius = radius - 1.dp.toPx(),
                style = Stroke(width = 1.5.dp.toPx())
            )
            val p = checkProgress.value
            if (p > 0f) {
                val start = Offset(this.size.width * 0.30f, this.size.height * 0.52f)
                val mid = Offset(this.size.width * 0.44f, this.size.height * 0.66f)
                val end = Offset(this.size.width * 0.71f, this.size.height * 0.37f)
                val path = Path().apply {
                    moveTo(start.x, start.y)
                    if (p < 0.42f) {
                        val t = p / 0.42f
                        lineTo(start.x + (mid.x - start.x) * t, start.y + (mid.y - start.y) * t)
                    } else {
                        lineTo(mid.x, mid.y)
                        val t = (p - 0.42f) / 0.58f
                        lineTo(mid.x + (end.x - mid.x) * t, mid.y + (end.y - mid.y) * t)
                    }
                }
                drawPath(
                    path = path,
                    color = color,
                    style = Stroke(width = 3.5.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                )
            }
        }
    }
}
