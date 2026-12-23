package com.example.ui.screens.login

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BrightnessAuto
import androidx.compose.material.icons.outlined.DarkMode
import androidx.compose.material.icons.outlined.Email
import androidx.compose.material.icons.outlined.LightMode
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.auth.AuthOtpMode
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultIconButton
import com.example.ui.components.VaultIntegrationBanner
import com.example.ui.components.VaultLogo
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.AppThemeMode
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.AuthUiState

/**
 * Shared Midnight Luxe / Soft Luxe email entry screen for genuine Supabase Email OTP auth.
 * - [AuthOtpMode.LOGIN] requests an OTP with `create_user = false` (never creates accounts).
 * - [AuthOtpMode.REGISTER] requires Terms/Privacy acceptance and sends `create_user = true`.
 */
@Composable
fun LoginEmailScreen(
    uiState: AuthUiState,
    themeMode: AppThemeMode,
    onOpenThemeSelector: () -> Unit,
    onEmailChange: (String) -> Unit,
    onTermsAcceptedChange: (Boolean) -> Unit = {},
    onSendCodeClick: () -> Unit,
    onContinueToOtpClick: () -> Unit = {},
    onSwitchModeClick: () -> Unit = {},
    onBackClick: () -> Unit
) {
    val focusManager = LocalFocusManager.current
    val isRegister = uiState.activeMode == AuthOtpMode.REGISTER
    var showUncertainResendDialog by remember { mutableStateOf(false) }
    val themeIcon = when (themeMode) {
        AppThemeMode.DARK -> Icons.Outlined.DarkMode
        AppThemeMode.LIGHT -> Icons.Outlined.LightMode
        AppThemeMode.SYSTEM -> Icons.Outlined.BrightnessAuto
    }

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
            VaultTopBar(
                onBackClick = onBackClick,
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 520.dp),
                trailing = {
                    VaultIconButton(
                        icon = themeIcon,
                        contentDescription = stringResource(R.string.cd_toggle_theme),
                        onClick = onOpenThemeSelector
                    )
                }
            )

            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                contentAlignment = Alignment.Center
            ) {
                VaultGlassSurface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .widthIn(max = 460.dp)
                        .padding(vertical = VaultSpacing.Lg)
                        .animateContentSize(),
                    contentPadding = PaddingValues(VaultSpacing.Xl)
                ) {
                    VaultLogo(size = 56.dp)

                    Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                    Text(
                        text = if (isRegister) "Create your account" else "Welcome back",
                        style = MaterialTheme.typography.headlineLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                    Text(
                        text = if (isRegister) {
                            "Enter your email to receive a six-digit verification code. Local vault encryption stays on your device."
                        } else {
                            "Enter your registered email to receive a six-digit sign-in code."
                        },
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                    VaultTextField(
                        value = uiState.email,
                        onValueChange = onEmailChange,
                        label = "Email address",
                        placeholder = "you@example.com",
                        leadingIcon = Icons.Outlined.Email,
                        errorText = uiState.emailError,
                        enabled = !uiState.emailLoading,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Email,
                            imeAction = ImeAction.Done
                        ),
                        keyboardActions = KeyboardActions(
                            onDone = {
                                focusManager.clearFocus()
                                onSendCodeClick()
                            }
                        ),
                        inputTestTag = if (isRegister) "register_email_input" else "login_email_input"
                    )

                    if (isRegister) {
                        Spacer(modifier = Modifier.height(VaultSpacing.Md))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(
                                    enabled = !uiState.emailLoading,
                                    role = Role.Checkbox,
                                    onClick = { onTermsAcceptedChange(!uiState.termsAccepted) }
                                )
                                .padding(vertical = 4.dp)
                                .testTag("register_terms_row"),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = uiState.termsAccepted,
                                onCheckedChange = if (uiState.emailLoading) null else onTermsAcceptedChange,
                                modifier = Modifier.testTag("register_terms_checkbox")
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = "I agree to the Terms of Service and Privacy Policy.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        val reducedMotion = VaultTheme.isReducedMotion
                        AnimatedVisibility(
                            visible = uiState.termsError != null,
                            enter = VaultMotion.bannerEnter(reducedMotion),
                            exit = VaultMotion.bannerExit(reducedMotion)
                        ) {
                            Text(
                                text = uiState.termsError.orEmpty(),
                                style = MaterialTheme.typography.bodySmall,
                                color = VaultTheme.colors.error,
                                modifier = Modifier
                                    .padding(start = 12.dp, top = 2.dp)
                                    .semantics { liveRegion = LiveRegionMode.Polite }
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                    VaultButton(
                        text = when {
                            uiState.isOtpDeliveryUncertain -> "Request Another Code"
                            isRegister -> "Send Signup Code"
                            else -> "Send Sign-In Code"
                        },
                        loading = uiState.emailLoading,
                        enabled = !uiState.emailLoading && uiState.resendSecondsRemaining == 0,
                        onClick = {
                            focusManager.clearFocus()
                            if (uiState.isOtpDeliveryUncertain) {
                                showUncertainResendDialog = true
                            } else {
                                onSendCodeClick()
                            }
                        },
                        showArrow = !uiState.isOtpDeliveryUncertain,
                        modifier = Modifier.testTag(
                            if (isRegister) "register_send_code_button" else "login_send_code_button"
                        )
                    )

                    val reducedMotionBanner = VaultTheme.isReducedMotion
                    AnimatedVisibility(
                        visible = uiState.emailBanner != null,
                        enter = VaultMotion.bannerEnter(reducedMotionBanner),
                        exit = VaultMotion.bannerExit(reducedMotionBanner)
                    ) {
                        Column {
                            Spacer(modifier = Modifier.height(VaultSpacing.Md))
                            VaultIntegrationBanner(banner = uiState.emailBanner)
                        }
                    }

                    AnimatedVisibility(
                        visible = uiState.isOtpDeliveryUncertain,
                        enter = VaultMotion.bannerEnter(reducedMotionBanner),
                        exit = VaultMotion.bannerExit(reducedMotionBanner)
                    ) {
                        Column {
                            Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                            OutlinedButton(
                                onClick = {
                                    focusManager.clearFocus()
                                    onContinueToOtpClick()
                                },
                                enabled = !uiState.emailLoading,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(48.dp)
                                    .testTag("login_enter_otp_manually_button")
                            ) {
                                Text("I received a code — Enter code")
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = if (isRegister) "Already have an account?" else "New to KeyStack?",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        TextButton(
                            onClick = onSwitchModeClick,
                            enabled = !uiState.emailLoading,
                            modifier = Modifier.testTag("auth_switch_mode_button")
                        ) {
                            Text(
                                text = if (isRegister) "Sign in" else "Create account",
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                    }

                    if (!uiState.isConfigured) {
                        Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                        Text(
                            text = "Account sign-in is not configured in this build. Your local encrypted vault remains available offline.",
                            style = MaterialTheme.typography.labelSmall,
                            color = VaultTheme.colors.textMuted
                        )
                    }
                }
            }
        }
    }

    if (showUncertainResendDialog) {
        AlertDialog(
            onDismissRequest = { showUncertainResendDialog = false },
            title = { Text("Request another code?") },
            text = {
                Text(
                    "Your previous request may still be arriving. Check your inbox and spam folder first. Requesting another code may replace the earlier one."
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showUncertainResendDialog = false
                        onSendCodeClick()
                    },
                    modifier = Modifier.testTag("confirm_uncertain_resend_button")
                ) {
                    Text("Request new code")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        showUncertainResendDialog = false
                        onContinueToOtpClick()
                    }
                ) {
                    Text("Enter code")
                }
            }
        )
    }
}
