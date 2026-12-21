package com.example.ui.screens.registration

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.example.domain.auth.ProfileSecurityMethod
import com.example.ui.components.VaultAnimatedCheckmark
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultPinDotsField
import com.example.ui.components.VaultStepProgress
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.RegistrationUiState

@Composable
fun SecurityConfirmationScreen(
    uiState: RegistrationUiState,
    confirmInput: String,
    isLoading: Boolean = false,
    externalError: String? = null,
    onConfirmChange: (String) -> Unit,
    onContinueClick: () -> Unit,
    onBackClick: () -> Unit
) {
    var passwordVisible by rememberSaveable { mutableStateOf(false) }
    val isPin = uiState.securityMethod == ProfileSecurityMethod.PIN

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
                    title = if (isPin) "Confirm PIN" else "Confirm Password",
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
                        text = if (isPin) "Re-enter your PIN" else "Re-enter your password",
                        style = MaterialTheme.typography.headlineLarge,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                    Text(
                        text = "Enter the same ${if (isPin) "six-digit PIN" else "password"} again to make sure there are no typos.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                VaultGlassSurface(
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(VaultSpacing.Lg)
                ) {
                    if (isPin) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            VaultPinDotsField(
                                value = confirmInput,
                                onValueChange = onConfirmChange,
                                isError = uiState.confirmError != null,
                                isSuccess = uiState.secretConfirmed,
                                autoFocus = true,
                                modifier = Modifier.testTag("confirm_pin_field")
                            )
                            if (uiState.confirmError != null) {
                                Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                                Text(
                                    text = uiState.confirmError,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = VaultTheme.colors.error
                                )
                            }
                        }
                    } else {
                        VaultTextField(
                            value = confirmInput,
                            onValueChange = onConfirmChange,
                            label = "Confirm Password",
                            placeholder = "Re-enter your password",
                            leadingIcon = Icons.Outlined.Lock,
                            errorText = uiState.confirmError,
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
                            inputTestTag = "confirm_password_field"
                        )
                    }

                    AnimatedVisibility(
                        visible = uiState.secretConfirmed,
                        enter = fadeIn(tween(220)),
                        exit = fadeOut(tween(160))
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = VaultSpacing.Lg),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            VaultAnimatedCheckmark(size = 48.dp)
                            Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                            Text(
                                text = if (isPin) "PIN entries match" else "Passwords match",
                                style = MaterialTheme.typography.labelMedium,
                                color = VaultTheme.colors.success
                            )
                        }
                    }
                }

                if (!externalError.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                    Text(
                        text = externalError,
                        style = MaterialTheme.typography.bodySmall,
                        color = VaultTheme.colors.error
                    )
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                VaultButton(
                    text = "Create Vault Profile",
                    loading = isLoading,
                    onClick = onContinueClick,
                    showArrow = true,
                    modifier = Modifier.testTag("security_confirm_continue_button")
                )
            }
        }
    }
}
