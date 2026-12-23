package com.example.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.CreditCard
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.PersonOutline
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.CreditCard
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.graphics.graphicsLayer
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.ui.theme.vaultPressScale

/**
 * Refined Midnight Luxe Canvas illustration representing organized documents resting inside a vault.
 * Adapts automatically to both Dark (Midnight Luxe) and Light (Soft Luxe) themes.
 */
@Composable
fun VaultFirstDocIllustration(
    modifier: Modifier = Modifier
) {
    val primary = MaterialTheme.colorScheme.primary
    val secondary = VaultTheme.colors.secondaryAccent
    val surface = MaterialTheme.colorScheme.surface
    val surfaceElevated = VaultTheme.colors.surfaceElevated
    val surfaceContainerHigh = MaterialTheme.colorScheme.surfaceContainerHigh
    val surfaceContainerHighest = MaterialTheme.colorScheme.surfaceContainerHighest
    val border = VaultTheme.colors.border
    val isDark = VaultTheme.colors.isDark
    val glowPrimary = VaultTheme.colors.glowPrimary
    val glowSecondary = VaultTheme.colors.glowSecondary
    val textMuted = VaultTheme.colors.textMuted

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(210.dp),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.size(width = 260.dp, height = 210.dp)) {
            val w = size.width
            val h = size.height
            val cx = w / 2f
            val cy = h / 2f + 8f

            // Subtle ambient radial halo
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(glowPrimary, Color.Transparent),
                    center = Offset(cx - 18f, cy - 22f),
                    radius = w * 0.50f
                ),
                center = Offset(cx - 18f, cy - 22f),
                radius = w * 0.50f
            )
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(glowSecondary, Color.Transparent),
                    center = Offset(cx + 38f, cy + 16f),
                    radius = w * 0.36f
                ),
                center = Offset(cx + 38f, cy + 16f),
                radius = w * 0.36f
            )

            // Back vault shell
            drawRoundRect(
                color = if (isDark) surface else surfaceContainerHigh,
                topLeft = Offset(cx - 86f, cy - 58f),
                size = Size(172f, 128f),
                cornerRadius = CornerRadius(24f, 24f)
            )
            drawRoundRect(
                color = border.copy(alpha = 0.8f),
                topLeft = Offset(cx - 86f, cy - 58f),
                size = Size(172f, 128f),
                cornerRadius = CornerRadius(24f, 24f),
                style = Stroke(width = 1.6f)
            )

            // Rear floating document card (tilted left)
            rotate(degrees = -9f, pivot = Offset(cx - 26f, cy - 26f)) {
                drawRoundRect(
                    color = surfaceElevated,
                    topLeft = Offset(cx - 64f, cy - 78f),
                    size = Size(82f, 102f),
                    cornerRadius = CornerRadius(14f, 14f)
                )
                drawRoundRect(
                    color = primary.copy(alpha = 0.38f),
                    topLeft = Offset(cx - 64f, cy - 78f),
                    size = Size(82f, 102f),
                    cornerRadius = CornerRadius(14f, 14f),
                    style = Stroke(width = 1.4f)
                )
                // Document lines
                drawRoundRect(
                    color = primary.copy(alpha = 0.45f),
                    topLeft = Offset(cx - 48f, cy - 56f),
                    size = Size(30f, 7f),
                    cornerRadius = CornerRadius(4f, 4f)
                )
                drawRoundRect(
                    color = textMuted.copy(alpha = 0.35f),
                    topLeft = Offset(cx - 48f, cy - 40f),
                    size = Size(48f, 5f),
                    cornerRadius = CornerRadius(3f, 3f)
                )
            }

            // Right floating document card (tilted right)
            rotate(degrees = 10f, pivot = Offset(cx + 28f, cy - 28f)) {
                drawRoundRect(
                    color = surfaceElevated,
                    topLeft = Offset(cx - 10f, cy - 84f),
                    size = Size(84f, 104f),
                    cornerRadius = CornerRadius(14f, 14f)
                )
                drawRoundRect(
                    color = secondary.copy(alpha = 0.45f),
                    topLeft = Offset(cx - 10f, cy - 84f),
                    size = Size(84f, 104f),
                    cornerRadius = CornerRadius(14f, 14f),
                    style = Stroke(width = 1.4f)
                )
                drawRoundRect(
                    color = secondary.copy(alpha = 0.55f),
                    topLeft = Offset(cx + 6f, cy - 62f),
                    size = Size(36f, 7f),
                    cornerRadius = CornerRadius(4f, 4f)
                )
                drawRoundRect(
                    color = textMuted.copy(alpha = 0.32f),
                    topLeft = Offset(cx + 6f, cy - 46f),
                    size = Size(50f, 5f),
                    cornerRadius = CornerRadius(3f, 3f)
                )
            }

            // Center hero document peeking out
            drawRoundRect(
                brush = Brush.verticalGradient(
                    colors = listOf(
                        surfaceElevated,
                        if (isDark) surfaceContainerHighest else surface
                    )
                ),
                topLeft = Offset(cx - 44f, cy - 92f),
                size = Size(88f, 108f),
                cornerRadius = CornerRadius(16f, 16f)
            )
            drawRoundRect(
                brush = Brush.linearGradient(
                    colors = listOf(primary.copy(alpha = 0.85f), secondary.copy(alpha = 0.55f))
                ),
                topLeft = Offset(cx - 44f, cy - 92f),
                size = Size(88f, 108f),
                cornerRadius = CornerRadius(16f, 16f),
                style = Stroke(width = 2f)
            )
            // Small emblem + neat lines on center card
            drawCircle(
                color = primary.copy(alpha = 0.22f),
                radius = 12f,
                center = Offset(cx - 20f, cy - 66f)
            )
            drawCircle(
                color = primary,
                radius = 5f,
                center = Offset(cx - 20f, cy - 66f)
            )
            drawRoundRect(
                color = primary.copy(alpha = 0.72f),
                topLeft = Offset(cx - 2f, cy - 70f),
                size = Size(32f, 6f),
                cornerRadius = CornerRadius(3f, 3f)
            )
            drawRoundRect(
                color = textMuted.copy(alpha = 0.40f),
                topLeft = Offset(cx - 30f, cy - 42f),
                size = Size(58f, 5f),
                cornerRadius = CornerRadius(3f, 3f)
            )
            drawRoundRect(
                color = textMuted.copy(alpha = 0.26f),
                topLeft = Offset(cx - 30f, cy - 28f),
                size = Size(44f, 5f),
                cornerRadius = CornerRadius(3f, 3f)
            )

            // Front vault pocket lid
            drawRoundRect(
                brush = Brush.verticalGradient(
                    colors = if (isDark) {
                        listOf(Color(0xF21B2940), Color(0xF8101827))
                    } else {
                        listOf(Color(0xF5FFFFFF), Color(0xF5EEF1FA))
                    }
                ),
                topLeft = Offset(cx - 94f, cy - 10f),
                size = Size(188f, 84f),
                cornerRadius = CornerRadius(24f, 24f)
            )
            drawRoundRect(
                brush = Brush.linearGradient(
                    colors = listOf(primary.copy(alpha = 0.52f), border)
                ),
                topLeft = Offset(cx - 94f, cy - 10f),
                size = Size(188f, 84f),
                cornerRadius = CornerRadius(24f, 24f),
                style = Stroke(width = 1.8f)
            )

            // Minimal recessed keyhole latch on front vault pocket
            drawRoundRect(
                color = primary.copy(alpha = 0.16f),
                topLeft = Offset(cx - 24f, cy + 16f),
                size = Size(48f, 32f),
                cornerRadius = CornerRadius(12f, 12f)
            )
            drawCircle(
                color = primary,
                radius = 5.5f,
                center = Offset(cx, cy + 28f)
            )
            drawRoundRect(
                color = primary,
                topLeft = Offset(cx - 2.4f, cy + 31f),
                size = Size(4.8f, 10f),
                cornerRadius = CornerRadius(2.4f, 2.4f)
            )
        }
    }
}

enum class VaultBottomDestination {
    DASHBOARD,
    CREDENTIALS,
    PROFILE
}

/**
 * Premium glass-like bottom navigation bar with exactly three primary items:
 * LEFT: Credentials · CENTER: Prominent + button · RIGHT: Profile.
 */
@Composable
fun VaultBottomBar(
    activeDestination: VaultBottomDestination,
    onCredentialsClick: () -> Unit,
    onQuickAddClick: () -> Unit,
    onProfileClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val plusInteraction = remember { MutableInteractionSource() }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = VaultSpacing.Lg, vertical = VaultSpacing.Sm),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            shape = RoundedCornerShape(28.dp),
            color = if (VaultTheme.colors.isDark) {
                VaultTheme.colors.glassFillElevated
            } else {
                MaterialTheme.colorScheme.surface.copy(alpha = 0.96f)
            },
            border = BorderStroke(
                1.dp,
                VaultTheme.colors.border.copy(alpha = if (VaultTheme.colors.isDark) 0.9f else 0.95f)
            ),
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 460.dp)
                .shadow(
                    elevation = if (VaultTheme.colors.isDark) 16.dp else 12.dp,
                    shape = RoundedCornerShape(28.dp),
                    ambientColor = Color(0x28000000),
                    spotColor = Color(0x28000000)
                )
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(68.dp)
                    .padding(horizontal = VaultSpacing.Lg),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                BottomNavItem(
                    label = "Credentials",
                    selected = activeDestination == VaultBottomDestination.CREDENTIALS,
                    selectedIcon = Icons.Rounded.CreditCard,
                    unselectedIcon = Icons.Outlined.CreditCard,
                    onClick = onCredentialsClick,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("nav_credentials_button")
                )

                Box(
                    modifier = Modifier.weight(1f),
                    contentAlignment = Alignment.Center
                ) {
                    Surface(
                        onClick = onQuickAddClick,
                        interactionSource = plusInteraction,
                        shape = RoundedCornerShape(20.dp),
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier
                            .offset(y = (-2).dp)
                            .size(56.dp)
                            .vaultPressScale(interactionSource = plusInteraction, pressedScale = 0.92f)
                            .shadow(
                                elevation = 10.dp,
                                shape = RoundedCornerShape(20.dp),
                                ambientColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.35f),
                                spotColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)
                            )
                            .testTag("nav_quick_add_button")
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.Add,
                                contentDescription = "Add document or credential",
                                tint = MaterialTheme.colorScheme.onPrimary,
                                modifier = Modifier.size(28.dp)
                            )
                        }
                    }
                }

                BottomNavItem(
                    label = "Profile",
                    selected = activeDestination == VaultBottomDestination.PROFILE,
                    selectedIcon = Icons.Rounded.Person,
                    unselectedIcon = Icons.Outlined.PersonOutline,
                    onClick = onProfileClick,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("nav_profile_button")
                )
            }
        }
    }
}

@Composable
private fun BottomNavItem(
    label: String,
    selected: Boolean,
    selectedIcon: ImageVector,
    unselectedIcon: ImageVector,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val reducedMotion = VaultTheme.isReducedMotion
    val interactionSource = remember { MutableInteractionSource() }
    val contentColor by animateColorAsState(
        targetValue = if (selected) {
            MaterialTheme.colorScheme.primary
        } else {
            MaterialTheme.colorScheme.onSurfaceVariant
        },
        animationSpec = tween(if (reducedMotion) 0 else VaultMotion.Quick),
        label = "bottom_nav_tint"
    )
    val pillColor by animateColorAsState(
        targetValue = if (selected) {
            VaultTheme.colors.accentSoftContainer
        } else {
            Color.Transparent
        },
        animationSpec = tween(if (reducedMotion) 0 else VaultMotion.Quick),
        label = "bottom_nav_pill"
    )
    val iconScale by animateFloatAsState(
        targetValue = if (selected && !reducedMotion) 1.08f else 1f,
        animationSpec = VaultMotion.pressSpring(),
        label = "bottom_nav_icon_scale"
    )

    Column(
        modifier = modifier
            .minimumInteractiveComponentSize()
            .vaultPressScale(interactionSource = interactionSource, pressedScale = 0.94f)
            .clip(RoundedCornerShape(18.dp))
            .background(pillColor)
            .clickable(
                interactionSource = interactionSource,
                indication = androidx.compose.foundation.LocalIndication.current,
                onClick = onClick
            )
            .padding(vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Icon(
            imageVector = if (selected) selectedIcon else unselectedIcon,
            contentDescription = label,
            tint = contentColor,
            modifier = Modifier
                .size(22.dp)
                .graphicsLayer {
                    scaleX = iconScale
                    scaleY = iconScale
                }
        )
        Spacer(modifier = Modifier.height(3.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall.copy(
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium
            ),
            color = contentColor,
            maxLines = 1
        )
    }
}

/**
 * Bottom sheet opened by the center + button offering Add Document and Add Credential.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultQuickAddSheet(
    onAddDocument: () -> Unit,
    onAddCredential: () -> Unit,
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
                text = "Add to KeyStack",
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Xxs))
            Text(
                text = "Choose what you would like to organize.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Lg))

            QuickAddOptionRow(
                icon = Icons.Outlined.Description,
                title = "Add Document",
                subtitle = "Save IDs, certificates, statements, or PDFs",
                onClick = {
                    onDismiss()
                    onAddDocument()
                },
                modifier = Modifier.testTag("sheet_add_document_button")
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Sm))
            QuickAddOptionRow(
                icon = Icons.Outlined.CreditCard,
                title = "Add Credential",
                subtitle = "Save encrypted bank accounts, cards, and UPI details",
                onClick = {
                    onDismiss()
                    onAddCredential()
                },
                modifier = Modifier.testTag("sheet_add_credential_button")
            )
        }
    }
}

@Composable
private fun QuickAddOptionRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    VaultCard(
        onClick = onClick,
        elevated = true,
        contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
        modifier = modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            VaultSquircleIcon(
                icon = icon,
                size = 46.dp,
                iconSize = 22.dp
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
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp)
            )
        }
    }
}

/**
 * Calm notice banner clarifying Milestone 3 storage/security boundaries honestly.
 */
@Composable
fun VaultStorageNoticeCard(
    message: String,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = VaultShapes.Card,
        color = VaultTheme.colors.accentSoftContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.25f)),
        modifier = modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.Top
        ) {
            Icon(
                imageVector = Icons.Outlined.Info,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier
                    .padding(top = 2.dp)
                    .size(18.dp)
            )
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }
}

/**
 * Minimal search field matching Midnight Luxe 17dp squircle geometry.
 */
@Composable
fun VaultSearchBar(
    query: String,
    onQueryChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = VaultShapes.InputField,
        color = if (VaultTheme.colors.isDark) VaultTheme.colors.glassFill else MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, VaultTheme.colors.border),
        modifier = modifier
            .fillMaxWidth()
            .height(52.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 16.dp, end = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = Icons.Outlined.Search,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp)
            )
            Spacer(modifier = Modifier.width(10.dp))
            BasicTextField(
                value = query,
                onValueChange = onQueryChange,
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(color = MaterialTheme.colorScheme.onSurface),
                cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                modifier = Modifier.weight(1f),
                decorationBox = { inner ->
                    if (query.isEmpty()) {
                        Text(
                            text = placeholder,
                            style = MaterialTheme.typography.bodyLarge,
                            color = VaultTheme.colors.textMuted
                        )
                    }
                    inner()
                }
            )
            if (query.isNotEmpty()) {
                IconButton(onClick = { onQueryChange("") }) {
                    Icon(
                        imageVector = Icons.Outlined.Close,
                        contentDescription = "Clear search",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }
    }
}

/**
 * Accessible pill filter chip with 48dp touch height reservation.
 */
@Composable
fun VaultFilterChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    leadingIcon: ImageVector? = null
) {
    val reducedMotion = VaultTheme.isReducedMotion
    val interactionSource = remember { MutableInteractionSource() }
    val bgColor by animateColorAsState(
        targetValue = if (selected) {
            MaterialTheme.colorScheme.primary
        } else if (VaultTheme.colors.isDark) {
            VaultTheme.colors.glassFill
        } else {
            MaterialTheme.colorScheme.surface
        },
        animationSpec = tween(if (reducedMotion) 0 else VaultMotion.Quick),
        label = "chip_bg"
    )
    val borderColor by animateColorAsState(
        targetValue = if (selected) MaterialTheme.colorScheme.primary else VaultTheme.colors.border,
        animationSpec = tween(if (reducedMotion) 0 else VaultMotion.Quick),
        label = "chip_border"
    )
    val labelColor by animateColorAsState(
        targetValue = if (selected) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
        animationSpec = tween(if (reducedMotion) 0 else VaultMotion.Quick),
        label = "chip_label"
    )
    val iconTint by animateColorAsState(
        targetValue = if (selected) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurfaceVariant,
        animationSpec = tween(if (reducedMotion) 0 else VaultMotion.Quick),
        label = "chip_icon"
    )

    Surface(
        onClick = onClick,
        interactionSource = interactionSource,
        shape = RoundedCornerShape(24.dp),
        color = bgColor,
        border = BorderStroke(width = 1.dp, color = borderColor),
        modifier = modifier
            .minimumInteractiveComponentSize()
            .vaultPressScale(interactionSource = interactionSource, pressedScale = 0.95f)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (leadingIcon != null) {
                Icon(
                    imageVector = leadingIcon,
                    contentDescription = null,
                    tint = iconTint,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                color = labelColor
            )
        }
    }
}
