package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.EaseOutCubic
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BrightnessAuto
import androidx.compose.material.icons.outlined.CloudDownload
import androidx.compose.material.icons.outlined.DarkMode
import androidx.compose.material.icons.outlined.LightMode
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultBrandHeader
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultHeroIllustration
import com.example.ui.components.VaultIconButton
import com.example.ui.components.VaultOutlinedButton
import com.example.ui.theme.AppThemeMode
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme

/**
 * Primary Welcome Screen showcasing the Midnight Luxe / Soft Luxe identity.
 * Adapts gracefully between a focused single-column phone layout and a
 * balanced two-column showcase composition on tablets (including 16:10).
 */
@Composable
fun WelcomeScreen(
    themeMode: AppThemeMode,
    onOpenThemeSelector: () -> Unit,
    onLoginClick: () -> Unit,
    onRegisterClick: () -> Unit,
    onRestoreFromDriveClick: () -> Unit = {}
) {
    val reducedMotion = VaultTheme.isReducedMotion
    var contentVisible by remember { mutableStateOf(reducedMotion) }

    LaunchedEffect(Unit) {
        if (!reducedMotion) {
            contentVisible = true
        }
    }

    val themeIcon = when (themeMode) {
        AppThemeMode.DARK -> Icons.Outlined.DarkMode
        AppThemeMode.LIGHT -> Icons.Outlined.LightMode
        AppThemeMode.SYSTEM -> Icons.Outlined.BrightnessAuto
    }

    VaultBackground {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
        ) {
            val isWideLayout = maxWidth >= 720.dp
            val scrollState = rememberScrollState()

            if (isWideLayout) {
                // Tablet / landscape balanced two-column hero composition
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = VaultSpacing.Xxxl, vertical = VaultSpacing.Xl),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .widthIn(max = 1040.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        VaultBrandHeader(logoSize = 36.dp)
                        VaultIconButton(
                            icon = themeIcon,
                            contentDescription = stringResource(R.string.cd_toggle_theme),
                            onClick = onOpenThemeSelector,
                            modifier = Modifier.testTag("theme_toggle_button")
                        )
                    }

                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth()
                            .widthIn(max = 1040.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        androidx.compose.animation.AnimatedVisibility(
                            visible = contentVisible,
                            enter = fadeIn(tween(if (reducedMotion) 0 else VaultMotion.NavEnter, easing = VaultMotion.EmphasizedDecel)) +
                                slideInVertically(tween(if (reducedMotion) 0 else VaultMotion.NavEnter + 60, easing = VaultMotion.EmphasizedDecel)) { it / 16 }
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(56.dp)
                            ) {
                                // Showcase illustration pane
                                VaultGlassSurface(
                                    modifier = Modifier.weight(1f),
                                    contentPadding = PaddingValues(32.dp)
                                ) {
                                    VaultHeroIllustration(modifier = Modifier.height(290.dp))
                                }

                                // Copy & actions column (bounded width, never stretched)
                                Column(
                                    modifier = Modifier
                                        .weight(1f)
                                        .widthIn(max = 420.dp),
                                    horizontalAlignment = Alignment.Start
                                ) {
                                    Text(
                                        text = stringResource(R.string.welcome_heading),
                                        style = MaterialTheme.typography.displayLarge,
                                        color = MaterialTheme.colorScheme.onBackground
                                    )
                                    Spacer(modifier = Modifier.height(VaultSpacing.Md))
                                    Text(
                                        text = stringResource(R.string.welcome_body),
                                        style = MaterialTheme.typography.bodyLarge,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Spacer(modifier = Modifier.height(VaultSpacing.Xxl))
                                    VaultButton(
                                        text = stringResource(R.string.action_login),
                                        onClick = onLoginClick,
                                        showArrow = true,
                                        modifier = Modifier.testTag("welcome_login_button")
                                    )
                                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                                    VaultOutlinedButton(
                                        text = stringResource(R.string.action_register),
                                        onClick = onRegisterClick,
                                        modifier = Modifier.testTag("welcome_register_button")
                                    )
                                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                                    TextButton(
                                        onClick = onRestoreFromDriveClick,
                                        modifier = Modifier.testTag("welcome_restore_drive_button")
                                    ) {
                                        Icon(
                                            imageVector = Icons.Outlined.CloudDownload,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp)
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text("Restore from Google Drive")
                                    }
                                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                                    PrivacyFooter(alignment = Alignment.Start)
                                }
                            }
                        }
                    }
                }
            } else {
                // Phone compact / medium single-column composition
                val isCompactHeight = maxHeight < 700.dp
                val heroHeight = if (isCompactHeight) 200.dp else 256.dp
                val sectionGap = if (isCompactHeight) VaultSpacing.Md else VaultSpacing.Xl

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(scrollState)
                        .padding(horizontal = VaultSpacing.Xl, vertical = VaultSpacing.Md),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    // Top bar with logo + wordmark and theme selector toggle
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .widthIn(max = 480.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        VaultBrandHeader(logoSize = 32.dp)
                        VaultIconButton(
                            icon = themeIcon,
                            contentDescription = stringResource(R.string.cd_toggle_theme),
                            onClick = onOpenThemeSelector,
                            modifier = Modifier.testTag("theme_toggle_button")
                        )
                    }

                    Spacer(modifier = Modifier.weight(0.55f))
                    Spacer(modifier = Modifier.height(if (isCompactHeight) VaultSpacing.Xs else VaultSpacing.Md))

                    AnimatedVisibility(
                        visible = contentVisible,
                        enter = fadeIn(tween(if (reducedMotion) 0 else VaultMotion.NavEnter, easing = VaultMotion.EmphasizedDecel)) +
                            slideInVertically(tween(if (reducedMotion) 0 else VaultMotion.NavEnter + 40, easing = VaultMotion.EmphasizedDecel)) { it / 14 }
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .widthIn(max = 440.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            VaultHeroIllustration(modifier = Modifier.height(heroHeight))

                            Spacer(modifier = Modifier.height(sectionGap))

                            Text(
                                text = stringResource(R.string.welcome_heading),
                                style = MaterialTheme.typography.headlineLarge,
                                color = MaterialTheme.colorScheme.onBackground,
                                textAlign = TextAlign.Center
                            )

                            Spacer(modifier = Modifier.height(VaultSpacing.Sm))

                            Text(
                                text = stringResource(R.string.welcome_body),
                                style = MaterialTheme.typography.bodyLarge,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.padding(horizontal = VaultSpacing.Xs)
                            )
                        }
                    }

                    Spacer(modifier = Modifier.weight(1f))
                    Spacer(modifier = Modifier.height(VaultSpacing.Xxl))

                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .widthIn(max = 440.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        VaultButton(
                            text = stringResource(R.string.action_login),
                            onClick = onLoginClick,
                            showArrow = true,
                            modifier = Modifier.testTag("welcome_login_button")
                        )
                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                        VaultOutlinedButton(
                            text = stringResource(R.string.action_register),
                            onClick = onRegisterClick,
                            modifier = Modifier.testTag("welcome_register_button")
                        )
                        Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                        TextButton(
                            onClick = onRestoreFromDriveClick,
                            modifier = Modifier.testTag("welcome_restore_drive_button")
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.CloudDownload,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Restore from Google Drive")
                        }
                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                        PrivacyFooter(alignment = Alignment.CenterHorizontally)
                        Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                    }
                }
            }
        }
    }
}

@Composable
private fun PrivacyFooter(alignment: Alignment.Horizontal) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = if (alignment == Alignment.CenterHorizontally) {
            Arrangement.Center
        } else {
            Arrangement.Start
        },
        modifier = Modifier.fillMaxWidth()
    ) {
        Icon(
            imageVector = Icons.Outlined.Lock,
            contentDescription = null,
            tint = VaultTheme.colors.textMuted,
            modifier = Modifier.size(13.dp)
        )
        Spacer(modifier = Modifier.width(6.dp))
        Text(
            text = stringResource(R.string.privacy_statement),
            style = MaterialTheme.typography.labelSmall,
            color = VaultTheme.colors.textMuted
        )
    }
}
