package com.example.ui.screens.login

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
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
import com.example.ui.components.VaultPinDotsField
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.AuthSessionUiState
import com.example.viewmodel.IntegrationBanner
import com.example.viewmodel.IntegrationBannerKind

/**
 * Functional Milestone 6 recovery screen (`FLAG_SECURE`):
 * Step 1: Enter the 52-character offline Base32 recovery key to unwrap the profile's existing DEK.
 * Step 2: Set & confirm a new PIN or password wrapped around that EXACT same DEK so all existing
 * documents and credentials remain intact.
 */
@Composable
fun RecoveryScreen(
    profileLabel: String,
    authState: AuthSessionUiState,
    onVerifyRecoveryKey: (String) -> Unit,
    onCompleteReset: (newMethod: ProfileSecurityMethod, newSecret: String) -> Unit,
    onCancelRecovery: () -> Unit,
    onClearRecoveryState: () -> Unit = {}
) {
    val context = LocalContext.current
    var recoveryInput by remember { mutableStateOf("") }
    var newMethod by rememberSaveable { mutableStateOf(ProfileSecurityMethod.PIN) }
    var newSecret by remember { mutableStateOf("") }
    var confirmSecret by remember { mutableStateOf("") }
    var showPassword by rememberSaveable { mutableStateOf(false) }
    var localError by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        val window = context.findRecoveryActivity()?.window
        val hadSecureFlag = window != null &&
            (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose {
            recoveryInput = ""
            newSecret = ""
            confirmSecret = ""
            onClearRecoveryState()
            if (!hadSecureFlag) {
                window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }

    BackHandler {
        recoveryInput = ""
        newSecret = ""
        confirmSecret = ""
        onCancelRecovery()
    }

    val errorToShow = localError ?: authState.errorMessage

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
                title = "Vault Recovery",
                onBackClick = {
                    recoveryInput = ""
                    newSecret = ""
                    confirmSecret = ""
                    onCancelRecovery()
                },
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
                        .widthIn(max = 460.dp)
                        .padding(vertical = VaultSpacing.Lg)
                        .animateContentSize(),
                    contentPadding = PaddingValues(VaultSpacing.Xl)
                ) {
                    VaultSquircleIcon(
                        icon = if (authState.recoveryKeyVerified) Icons.Outlined.Lock else Icons.Outlined.Shield,
                        size = 54.dp,
                        iconSize = 26.dp
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                    if (!authState.recoveryKeyVerified) {
                        Text(
                            text = "Recover \"$profileLabel\"",
                            style = MaterialTheme.typography.headlineLarge,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                        Text(
                            text = "Enter your 52-character offline recovery key. It decrypts your existing vault key so you can set a new PIN or password without losing any data.",
                            style = MaterialTheme.typography.bodyLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                        VaultTextField(
                            value = recoveryInput,
                            onValueChange = {
                                recoveryInput = it.uppercase()
                                localError = null
                            },
                            label = "Recovery key",
                            placeholder = "XXXX-XXXX-XXXX-...",
                            leadingIcon = Icons.Outlined.Key,
                            errorText = errorToShow,
                            singleLine = false,
                            inputTestTag = "recovery_key_input"
                        )

                        Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                        VaultButton(
                            text = "Verify Recovery Key",
                            loading = authState.isLoading,
                            onClick = {
                                val err = FormValidators.validateRecoveryInput(recoveryInput)
                                if (err != null) {
                                    localError = err
                                } else {
                                    val candidate = recoveryInput
                                    onVerifyRecoveryKey(candidate)
                                }
                            },
                            showArrow = true,
                            modifier = Modifier.testTag("recovery_submit_button")
                        )
                    } else {
                        Text(
                            text = "Set a new unlock method",
                            style = MaterialTheme.typography.headlineLarge,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                        Text(
                            text = "Your recovery key matched. Choose a new PIN or password to restore access to your existing documents and credentials.",
                            style = MaterialTheme.typography.bodyLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        if (!authState.infoMessage.isNullOrBlank()) {
                            Spacer(modifier = Modifier.height(VaultSpacing.Md))
                            VaultIntegrationBanner(
                                banner = IntegrationBanner(
                                    message = authState.infoMessage,
                                    kind = IntegrationBannerKind.SUCCESS
                                )
                            )
                        }

                        Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                        Row(horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)) {
                            FilterChip(
                                selected = newMethod == ProfileSecurityMethod.PIN,
                                onClick = {
                                    newMethod = ProfileSecurityMethod.PIN
                                    newSecret = ""
                                    confirmSecret = ""
                                    localError = null
                                },
                                label = { Text("6-digit PIN") },
                                modifier = Modifier.testTag("recovery_method_pin_chip")
                            )
                            FilterChip(
                                selected = newMethod == ProfileSecurityMethod.PASSWORD,
                                onClick = {
                                    newMethod = ProfileSecurityMethod.PASSWORD
                                    newSecret = ""
                                    confirmSecret = ""
                                    localError = null
                                },
                                label = { Text("Password") },
                                modifier = Modifier.testTag("recovery_method_password_chip")
                            )
                        }

                        Spacer(modifier = Modifier.height(VaultSpacing.Md))

                        if (newMethod == ProfileSecurityMethod.PIN) {
                            Text(
                                text = "New 6-digit PIN",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                            VaultPinDotsField(
                                value = newSecret,
                                onValueChange = {
                                    newSecret = it.filter { ch -> ch in '0'..'9' }.take(6)
                                    localError = null
                                },
                                isError = errorToShow != null,
                                modifier = Modifier.testTag("recovery_new_pin_field")
                            )
                            Spacer(modifier = Modifier.height(VaultSpacing.Md))
                            Text(
                                text = "Confirm PIN",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                            VaultPinDotsField(
                                value = confirmSecret,
                                onValueChange = {
                                    confirmSecret = it.filter { ch -> ch in '0'..'9' }.take(6)
                                    localError = null
                                },
                                isError = errorToShow != null,
                                isSuccess = confirmSecret.length == 6 && confirmSecret == newSecret,
                                modifier = Modifier.testTag("recovery_confirm_pin_field")
                            )
                            if (errorToShow != null) {
                                Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                                Text(
                                    text = errorToShow,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = VaultTheme.colors.error
                                )
                            }
                        } else {
                            VaultTextField(
                                value = newSecret,
                                onValueChange = {
                                    newSecret = it.take(64)
                                    localError = null
                                },
                                label = "New Password",
                                placeholder = "At least 8 characters",
                                leadingIcon = Icons.Outlined.Lock,
                                visualTransformation = if (showPassword) {
                                    VisualTransformation.None
                                } else {
                                    PasswordVisualTransformation()
                                },
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Password,
                                    imeAction = ImeAction.Next
                                ),
                                trailing = {
                                    IconButton(onClick = { showPassword = !showPassword }) {
                                        Icon(
                                            imageVector = if (showPassword) {
                                                Icons.Outlined.VisibilityOff
                                            } else {
                                                Icons.Outlined.Visibility
                                            },
                                            contentDescription = if (showPassword) "Hide password" else "Show password"
                                        )
                                    }
                                },
                                inputTestTag = "recovery_new_password_field"
                            )
                            Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                            VaultTextField(
                                value = confirmSecret,
                                onValueChange = {
                                    confirmSecret = it.take(64)
                                    localError = null
                                },
                                label = "Confirm Password",
                                placeholder = "Re-enter password",
                                leadingIcon = Icons.Outlined.Lock,
                                errorText = errorToShow,
                                visualTransformation = if (showPassword) {
                                    VisualTransformation.None
                                } else {
                                    PasswordVisualTransformation()
                                },
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Password,
                                    imeAction = ImeAction.Done
                                ),
                                inputTestTag = "recovery_confirm_password_field"
                            )
                        }

                        Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                        VaultButton(
                            text = "Restore Vault Access",
                            loading = authState.isLoading,
                            onClick = {
                                val err = if (newMethod == ProfileSecurityMethod.PIN) {
                                    FormValidators.validatePin(newSecret)
                                } else {
                                    FormValidators.validatePassword(newSecret)
                                }
                                if (err != null) {
                                    localError = err
                                } else if (newSecret != confirmSecret) {
                                    localError = if (newMethod == ProfileSecurityMethod.PIN) {
                                        "PIN entries do not match."
                                    } else {
                                        "Passwords do not match."
                                    }
                                } else {
                                    val chosen = newSecret
                                    recoveryInput = ""
                                    newSecret = ""
                                    confirmSecret = ""
                                    onCompleteReset(newMethod, chosen)
                                }
                            },
                            showArrow = true,
                            modifier = Modifier.testTag("recovery_finish_reset_button")
                        )
                    }
                }
            }
        }
    }
}

private tailrec fun Context.findRecoveryActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findRecoveryActivity()
    else -> null
}
