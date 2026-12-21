package com.example.ui.screens.account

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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import com.example.ui.theme.VaultSpacing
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
    onBackClick: () -> Unit
) {
    val focusManager = LocalFocusManager.current
    val currentEmail = uiState.authenticatedUser?.email.orEmpty()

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

                    uiState.emailChangeBanner?.let { banner ->
                        VaultIntegrationBanner(
                            banner = banner,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(modifier = Modifier.height(VaultSpacing.Md))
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
                        text = if (uiState.emailChangeLoading) "Sending Code..." else "Send Verification Code",
                        onClick = {
                            focusManager.clearFocus()
                            onSendCodeClick()
                        },
                        enabled = !uiState.emailChangeLoading && uiState.pendingEmailChange.isNotBlank(),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("email_change_send_button")
                    )
                }
            }
        }
    }
}
