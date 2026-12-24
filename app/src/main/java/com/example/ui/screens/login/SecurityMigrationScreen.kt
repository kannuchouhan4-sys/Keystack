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
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Security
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
import com.example.ui.components.VaultPinDotsField
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.AuthSessionUiState

/**
 * One-time security setup screen for pre-Milestone-6 legacy profiles (`securityMethod == UNSET`).
 * Wraps the profile's EXACT existing DEK into PBKDF2-HMAC-SHA256 + recovery-key envelopes and
 * clears the legacy Keystore copy so zero existing documents or credentials are lost.
 */
@Composable
fun SecurityMigrationScreen(
    profileLabel: String,
    authState: AuthSessionUiState,
    onSubmitMigration: (method: ProfileSecurityMethod, secret: String) -> Unit,
    onBackClick: () -> Unit
) {
    val context = LocalContext.current
    var method by rememberSaveable { mutableStateOf(ProfileSecurityMethod.PIN) }
    var secretInput by remember { mutableStateOf("") }
    var confirmInput by remember { mutableStateOf("") }
    var showPassword by rememberSaveable { mutableStateOf(false) }
    var localError by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        val window = context.findMigrationActivity()?.window
        val hadSecureFlag = window != null &&
            (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose {
            secretInput = ""
            confirmInput = ""
            if (!hadSecureFlag) {
                window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }

    BackHandler {
        secretInput = ""
        confirmInput = ""
        onBackClick()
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
                title = "Secure Your Profile",
                onBackClick = {
                    secretInput = ""
                    confirmInput = ""
                    onBackClick()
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
                        icon = Icons.Outlined.Security,
                        size = 54.dp,
                        iconSize = 26.dp
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Md))
                    Text(
                        text = "Protect \"$profileLabel\"",
                        style = MaterialTheme.typography.headlineLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                    Text(
                        text = "Set a PIN or password to upgrade this existing profile. All of your saved documents and credentials stay intact and encrypted with the same vault key.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                    Row(horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)) {
                        FilterChip(
                            selected = method == ProfileSecurityMethod.PIN,
                            onClick = {
                                method = ProfileSecurityMethod.PIN
                                secretInput = ""
                                confirmInput = ""
                                localError = null
                            },
                            label = { Text("6-digit PIN") },
                            modifier = Modifier.testTag("migration_pin_chip")
                        )
                        FilterChip(
                            selected = method == ProfileSecurityMethod.PASSWORD,
                            onClick = {
                                method = ProfileSecurityMethod.PASSWORD
                                secretInput = ""
                                confirmInput = ""
                                localError = null
                            },
                            label = { Text("Password") },
                            modifier = Modifier.testTag("migration_password_chip")
                        )
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    if (method == ProfileSecurityMethod.PIN) {
                        Text(
                            text = "New 6-digit PIN",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                        VaultPinDotsField(
                            value = secretInput,
                            onValueChange = {
                                secretInput = it.filter { ch -> ch in '0'..'9' }.take(6)
                                localError = null
                            },
                            isError = errorToShow != null,
                            modifier = Modifier.testTag("migration_pin_field")
                        )
                        Spacer(modifier = Modifier.height(VaultSpacing.Md))
                        Text(
                            text = "Confirm PIN",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                        VaultPinDotsField(
                            value = confirmInput,
                            onValueChange = {
                                confirmInput = it.filter { ch -> ch in '0'..'9' }.take(6)
                                localError = null
                            },
                            isError = errorToShow != null,
                            isSuccess = confirmInput.length == 6 && confirmInput == secretInput,
                            modifier = Modifier.testTag("migration_confirm_pin_field")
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
                            value = secretInput,
                            onValueChange = {
                                secretInput = it.take(64)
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
                            inputTestTag = "migration_password_field"
                        )
                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                        VaultTextField(
                            value = confirmInput,
                            onValueChange = {
                                confirmInput = it.take(64)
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
                            inputTestTag = "migration_confirm_password_field"
                        )
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                    VaultButton(
                        text = "Protect & Generate Recovery Key",
                        loading = authState.isLoading,
                        onClick = {
                            val err = if (method == ProfileSecurityMethod.PIN) {
                                FormValidators.validatePin(secretInput)
                            } else {
                                FormValidators.validatePassword(secretInput)
                            }
                            if (err != null) {
                                localError = err
                            } else if (secretInput != confirmInput) {
                                localError = if (method == ProfileSecurityMethod.PIN) {
                                    "PIN entries do not match."
                                } else {
                                    "Passwords do not match."
                                }
                            } else {
                                val chosen = secretInput
                                secretInput = ""
                                confirmInput = ""
                                onSubmitMigration(method, chosen)
                            }
                        },
                        showArrow = true,
                        modifier = Modifier.testTag("migration_submit_button")
                    )
                }
            }
        }
    }
}

private tailrec fun Context.findMigrationActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findMigrationActivity()
    else -> null
}
