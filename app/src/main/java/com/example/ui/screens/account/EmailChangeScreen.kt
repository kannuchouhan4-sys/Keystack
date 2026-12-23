package com.example.ui.screens.account

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.outlined.Email
import androidx.compose.material3.AlertDialog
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
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultIntegrationBanner
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.AuthUiState

/**
 * Initiates Supabase's official email-change OTP verification flow.
 * Never mutates the locally stored account email before server OTP confirmation.
 */
@Composable
fun EmailChangeScreen(
    uiState: AuthUiState,
    onNewEmailChange: (String) -> Unit,
    onSendCodeClick: () -> Unit,
    onContinueToOtpClick: () -> Unit = {},
    onBackClick: () -> Unit
) {
    val focusManager = LocalFocusManager.current
    val currentEmail = uiState.authenticatedUser?.email.orEmpty()
    val reducedMotion = VaultTheme.isReducedMotion
    var showUncertainResendDialog by remember { mutableStateOf(false) }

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
                title = "Change Email",
                onBackClick = onBackClick,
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
                    Text(
                        text = "Update account email",
                        style = MaterialTheme.typography.headlineSmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = if (currentEmail.isNotBlank()) {
                            "Current verified email: $currentEmail\nYour current email stays active until the new address is verified via OTP."
                        } else {
                            "Enter your new email address to receive a verification code."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                    AnimatedVisibility(
                        visible = uiState.emailChangeBanner != null,
                        enter = VaultMotion.bannerEnter(reducedMotion),
                        exit = VaultMotion.bannerExit(reducedMotion)
                    ) {
                        Column {
                            VaultIntegrationBanner(
                                banner = uiState.emailChangeBanner,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(modifier = Modifier.height(VaultSpacing.Md))
                        }
                    }

                    VaultTextField(
                        value = uiState.pendingEmailChange,
                        onValueChange = onNewEmailChange,
                        label = "New email address",
                        placeholder = "name@example.com",
                        leadingIcon = Icons.Outlined.Email,
                        errorText = uiState.emailChangeError,
                        enabled = !uiState.emailChangeLoading,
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
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("email_change_input")
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                    VaultButton(
                        text = when {
                            uiState.emailChangeLoading -> "Sending Code..."
                            uiState.isEmailChangeDeliveryUncertain -> "Request Another Code"
                            else -> "Send Verification Code"
                        },
                        loading = uiState.emailChangeLoading,
                        onClick = {
                            focusManager.clearFocus()
                            if (uiState.isEmailChangeDeliveryUncertain) {
                                showUncertainResendDialog = true
                            } else {
                                onSendCodeClick()
                            }
                        },
                        enabled = !uiState.emailChangeLoading &&
                            uiState.pendingEmailChange.isNotBlank() &&
                            uiState.emailChangeResendSeconds == 0,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("email_change_send_button")
                    )

                    AnimatedVisibility(
                        visible = uiState.isEmailChangeDeliveryUncertain,
                        enter = VaultMotion.bannerEnter(reducedMotion),
                        exit = VaultMotion.bannerExit(reducedMotion)
                    ) {
                        Column {
                            Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                            OutlinedButton(
                                onClick = {
                                    focusManager.clearFocus()
                                    onContinueToOtpClick()
                                },
                                enabled = !uiState.emailChangeLoading,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(48.dp)
                                    .testTag("email_change_enter_otp_manually_button")
                            ) {
                                Text("I received a code — Enter code")
                            }
                        }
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
                    "Your previous email-change code may still be arriving. Check your inbox and spam folder before requesting another."
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showUncertainResendDialog = false
                        onSendCodeClick()
                    },
                    modifier = Modifier.testTag("email_change_confirm_uncertain_resend_button")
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
