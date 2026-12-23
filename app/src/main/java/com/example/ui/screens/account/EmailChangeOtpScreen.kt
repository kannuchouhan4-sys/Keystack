package com.example.ui.screens.account

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.MarkEmailRead
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.auth.SupabaseAuthConfig
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultIntegrationBanner
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.AuthUiState

/**
 * Verifies the 6-digit OTP issued by Supabase for an email change (`type = "email_change"`).
 * Cancelling leaves the existing verified account email completely unchanged.
 */
@Composable
fun EmailChangeOtpScreen(
    uiState: AuthUiState,
    onOtpChange: (String) -> Unit,
    onVerifyClick: () -> Unit,
    onResendClick: () -> Unit,
    onCancelClick: () -> Unit
) {
    val focusManager = LocalFocusManager.current
    val reducedMotion = VaultTheme.isReducedMotion
    var showUncertainResendDialog by remember { mutableStateOf(false) }
    val maskedTarget = uiState.pendingEmailChangeMasked.ifBlank {
        SupabaseAuthConfig.maskEmail(uiState.pendingEmailChange)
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
                title = "Verify New Email",
                onBackClick = onCancelClick,
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 520.dp)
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
                        .widthIn(max = 520.dp)
                        .animateContentSize()
                ) {
                    VaultSquircleIcon(
                        icon = Icons.Outlined.MarkEmailRead,
                        size = 52.dp,
                        iconSize = 24.dp,
                        tint = MaterialTheme.colorScheme.primary,
                        containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                        borderColor = Color.Transparent
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Md))
                    Text(
                        text = "Enter 6-digit code",
                        style = MaterialTheme.typography.headlineSmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = if (uiState.isEmailChangeDeliveryUncertain) {
                            "Enter the verification code if received at $maskedTarget. Your existing email remains unchanged until confirmed."
                        } else {
                            "Enter the verification code sent to $maskedTarget. Your existing email remains unchanged until confirmed."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                    AnimatedVisibility(
                        visible = uiState.emailChangeOtpBanner != null,
                        enter = VaultMotion.bannerEnter(reducedMotion),
                        exit = VaultMotion.bannerExit(reducedMotion)
                    ) {
                        Column {
                            VaultIntegrationBanner(
                                banner = uiState.emailChangeOtpBanner,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(modifier = Modifier.height(VaultSpacing.Md))
                        }
                    }

                    VaultTextField(
                        value = uiState.emailChangeOtpCode,
                        onValueChange = onOtpChange,
                        label = "6-digit verification code",
                        placeholder = "000000",
                        errorText = uiState.emailChangeOtpError,
                        enabled = !uiState.emailChangeOtpLoading,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.NumberPassword,
                            imeAction = ImeAction.Done
                        ),
                        keyboardActions = KeyboardActions(
                            onDone = {
                                focusManager.clearFocus()
                                onVerifyClick()
                            }
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("email_change_otp_input")
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                    VaultButton(
                        text = if (uiState.emailChangeOtpLoading) "Verifying..." else "Verify & Update Email",
                        loading = uiState.emailChangeOtpLoading,
                        onClick = {
                            focusManager.clearFocus()
                            onVerifyClick()
                        },
                        enabled = !uiState.emailChangeOtpLoading && uiState.emailChangeOtpCode.length == 6,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("email_change_verify_button")
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        TextButton(
                            onClick = onCancelClick,
                            modifier = Modifier.testTag("email_change_cancel_button")
                        ) {
                            Text("Cancel")
                        }
                        TextButton(
                            onClick = {
                                if (uiState.isEmailChangeDeliveryUncertain) {
                                    showUncertainResendDialog = true
                                } else {
                                    onResendClick()
                                }
                            },
                            enabled = uiState.emailChangeResendSeconds == 0 && !uiState.emailChangeOtpLoading,
                            modifier = Modifier.testTag("email_change_resend_button")
                        ) {
                            Text(
                                if (uiState.emailChangeResendSeconds > 0) {
                                    "Resend in ${uiState.emailChangeResendSeconds}s"
                                } else {
                                    "Resend Code"
                                }
                            )
                        }
                    }
                }
            }
        }
    }

    if (showUncertainResendDialog) {
        AlertDialog(
            onDismissRequest = { showUncertainResendDialog = false },
            title = { Text("Request a new verification code?") },
            text = {
                Text(
                    "Your previous email-change code may still be arriving. Check the newest email and use the currently valid 6-digit code before requesting another."
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showUncertainResendDialog = false
                        onResendClick()
                    },
                    modifier = Modifier.testTag("email_change_otp_confirm_resend_button")
                ) {
                    Text("Resend code")
                }
            },
            dismissButton = {
                TextButton(onClick = { showUncertainResendDialog = false }) {
                    Text("Keep waiting")
                }
            }
        )
    }
}
