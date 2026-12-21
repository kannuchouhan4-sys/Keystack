package com.example.ui.screens.registration

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultStepProgress
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme

/**
 * Recovery introduction screen — explains why recovery keys matter.
 * Intentionally does NOT generate or store a fake recovery key in this UI milestone.
 */
@Composable
fun RecoveryIntroScreen(
    onContinueClick: () -> Unit,
    onBackClick: () -> Unit
) {
    val accent = MaterialTheme.colorScheme.primary
    val secondary = VaultTheme.colors.secondaryAccent

    VaultBackground {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
                .padding(horizontal = VaultSpacing.Xl, vertical = VaultSpacing.Sm),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 520.dp)
            ) {
                VaultTopBar(
                    title = "Recovery",
                    onBackClick = onBackClick
                )
                Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                VaultStepProgress(currentStep = 3, totalSteps = 4)
            }

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .widthIn(max = 520.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(vertical = VaultSpacing.Lg),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                // Premium shield halo illustration
                Box(
                    modifier = Modifier.size(164.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        val c = Offset(size.width / 2f, size.height / 2f)
                        drawCircle(
                            brush = Brush.radialGradient(
                                colors = listOf(accent.copy(alpha = 0.24f), Color.Transparent),
                                center = c,
                                radius = size.minDimension / 2f
                            ),
                            radius = size.minDimension / 2f,
                            center = c
                        )
                        drawCircle(
                            color = secondary.copy(alpha = 0.22f),
                            radius = size.minDimension * 0.42f,
                            center = c,
                            style = Stroke(width = 1.dp.toPx())
                        )
                    }
                    VaultSquircleIcon(
                        icon = Icons.Outlined.Shield,
                        size = 78.dp,
                        iconSize = 36.dp,
                        tint = accent,
                        containerColor = VaultTheme.colors.glassFillElevated,
                        borderColor = accent.copy(alpha = 0.35f)
                    )
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                Text(
                    text = "Your recovery matters",
                    style = MaterialTheme.typography.headlineLarge,
                    color = MaterialTheme.colorScheme.onBackground,
                    textAlign = TextAlign.Center
                )
                Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                Text(
                    text = "Keep a separate recovery method so you can regain access if you forget your password.",
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center
                )

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                VaultGlassSurface(
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(VaultSpacing.Lg)
                ) {
                    Row(
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        VaultSquircleIcon(
                            icon = Icons.Outlined.Key,
                            size = 42.dp,
                            iconSize = 20.dp
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "How recovery keys work",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "In the security milestone, KeyStack will generate a real offline recovery key unique to your vault. Storing it safely outside your phone protects you from lockouts.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Md))

                Surface(
                    shape = VaultShapes.Card,
                    color = VaultTheme.colors.error.copy(alpha = if (VaultTheme.colors.isDark) 0.12f else 0.08f),
                    border = BorderStroke(1.dp, VaultTheme.colors.error.copy(alpha = 0.32f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(16.dp),
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.WarningAmber,
                            contentDescription = null,
                            tint = VaultTheme.colors.error,
                            modifier = Modifier.size(22.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Important warning",
                                style = MaterialTheme.typography.titleMedium,
                                color = VaultTheme.colors.error
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "If you lose both your unlock secret and your recovery key, your encrypted vault cannot be restored by email verification alone.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                VaultButton(
                    text = "Continue",
                    onClick = onContinueClick,
                    showArrow = true,
                    modifier = Modifier.testTag("recovery_intro_continue_button")
                )
            }
        }
    }
}
