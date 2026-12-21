package com.example.ui.screens.registration

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Password
import androidx.compose.material.icons.outlined.Pin
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.validation.FormValidators
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultIntegrationBanner
import com.example.ui.components.VaultPasswordStrengthBar
import com.example.ui.components.VaultPinDotsField
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultStepProgress
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.IntegrationBanner
import com.example.viewmodel.IntegrationBannerKind
import com.example.viewmodel.RegistrationUiState

@Composable
fun SecuritySetupScreen(
    uiState: RegistrationUiState,
    secretInput: String,
    onSelectMethod: (ProfileSecurityMethod) -> Unit,
    onSecretChange: (String) -> Unit,
    onContinueClick: () -> Unit,
    onBackClick: () -> Unit
) {
    var passwordVisible by rememberSaveable { mutableStateOf(false) }

    VaultBackground {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
                .imePadding()
                .padding(horizontal = VaultSpacing.Xl, vertical = VaultSpacing.Sm),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 520.dp)
            ) {
                VaultTopBar(
                    title = "Security Setup",
                    onBackClick = onBackClick
                )
                Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                VaultStepProgress(currentStep = 2, totalSteps = 4)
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
                Column(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "Protect your vault",
                        style = MaterialTheme.typography.headlineLarge,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                    Text(
                        text = "Choose how you want to secure your personal space.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)
                ) {
                    SecurityMethodCard(
                        icon = Icons.Outlined.Pin,
                        title = "6-digit PIN",
                        subtitle = "Quick numeric unlock",
                        selected = uiState.securityMethod == ProfileSecurityMethod.PIN,
                        onClick = { onSelectMethod(ProfileSecurityMethod.PIN) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("option_pin_card")
                    )
                    SecurityMethodCard(
                        icon = Icons.Outlined.Password,
                        title = "Password",
                        subtitle = "Custom phrase",
                        selected = uiState.securityMethod == ProfileSecurityMethod.PASSWORD,
                        onClick = { onSelectMethod(ProfileSecurityMethod.PASSWORD) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("option_password_card")
                    )
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                VaultGlassSurface(
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(VaultSpacing.Lg)
                ) {
                    AnimatedContent(
                        targetState = uiState.securityMethod,
                        transitionSpec = { fadeIn(tween(220)) togetherWith fadeOut(tween(180)) },
                        label = "security_input_mode"
                    ) { method ->
                        if (method == ProfileSecurityMethod.PIN) {
                            Column(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalAlignment = Alignment.CenterHorizontally
                            ) {
                                Text(
                                    text = "Create a six-digit PIN",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Spacer(modifier = Modifier.height(VaultSpacing.Xxs))
                                Text(
                                    text = "Tap the boxes below to enter your numeric PIN.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Spacer(modifier = Modifier.height(VaultSpacing.Xl))
                                VaultPinDotsField(
                                    value = secretInput,
                                    onValueChange = onSecretChange,
                                    isError = uiState.secretError != null,
                                    modifier = Modifier.testTag("setup_pin_field")
                                )
                                if (uiState.secretError != null) {
                                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                                    Text(
                                        text = uiState.secretError,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = VaultTheme.colors.error
                                    )
                                }
                            }
                        } else {
                            Column(modifier = Modifier.fillMaxWidth()) {
                                VaultTextField(
                                    value = secretInput,
                                    onValueChange = onSecretChange,
                                    label = "Custom Password",
                                    placeholder = "At least 8 characters",
                                    leadingIcon = Icons.Outlined.Lock,
                                    errorText = uiState.secretError,
                                    supportingText = if (uiState.secretError == null) {
                                        "Use letters, numbers, and symbols for better strength."
                                    } else null,
                                    visualTransformation = if (passwordVisible) {
                                        VisualTransformation.None
                                    } else {
                                        PasswordVisualTransformation()
                                    },
                                    keyboardOptions = KeyboardOptions(
                                        keyboardType = KeyboardType.Password,
                                        imeAction = ImeAction.Done
                                    ),
                                    trailing = {
                                        IconButton(onClick = { passwordVisible = !passwordVisible }) {
                                            Icon(
                                                imageVector = if (passwordVisible) {
                                                    Icons.Outlined.VisibilityOff
                                                } else {
                                                    Icons.Outlined.Visibility
                                                },
                                                contentDescription = if (passwordVisible) "Hide password" else "Show password",
                                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    },
                                    inputTestTag = "setup_password_field"
                                )
                                Spacer(modifier = Modifier.height(VaultSpacing.Md))
                                VaultPasswordStrengthBar(
                                    strength = FormValidators.evaluatePasswordStrength(secretInput)
                                )
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                VaultIntegrationBanner(
                    banner = IntegrationBanner(
                        message = "Your PIN or password derives a unique key with PBKDF2-HMAC-SHA256 to protect your profile's 256-bit vault encryption key. It is never stored in plain text.",
                        kind = IntegrationBannerKind.INFO
                    )
                )

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                VaultButton(
                    text = "Continue",
                    onClick = onContinueClick,
                    showArrow = true,
                    modifier = Modifier.testTag("security_setup_continue_button")
                )
            }
        }
    }
}

@Composable
private fun SecurityMethodCard(
    icon: ImageVector,
    title: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val borderColor by animateColorAsState(
        targetValue = if (selected) MaterialTheme.colorScheme.primary else VaultTheme.colors.border,
        animationSpec = tween(if (VaultTheme.isReducedMotion) 0 else 180),
        label = "method_border"
    )
    val bgColor by animateColorAsState(
        targetValue = if (selected) VaultTheme.colors.accentSoftContainer else VaultTheme.colors.glassFill,
        animationSpec = tween(if (VaultTheme.isReducedMotion) 0 else 180),
        label = "method_bg"
    )

    Surface(
        shape = VaultShapes.Card,
        color = bgColor,
        border = BorderStroke(if (selected) 1.5.dp else 1.dp, borderColor),
        modifier = modifier
            .clip(VaultShapes.Card)
            .clickable(onClick = onClick)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                VaultSquircleIcon(
                    icon = icon,
                    size = 40.dp,
                    iconSize = 20.dp,
                    tint = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                    borderColor = Color.Transparent
                )
                if (selected) {
                    Icon(
                        imageVector = Icons.Rounded.CheckCircle,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
