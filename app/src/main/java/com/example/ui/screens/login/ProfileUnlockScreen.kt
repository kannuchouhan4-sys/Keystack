package com.example.ui.screens.login

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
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
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.ProfileSecuritySummary
import com.example.security.BiometricAvailability
import com.example.security.BiometricKeyHelper
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultIntegrationBanner
import com.example.ui.components.VaultOutlinedButton
import com.example.ui.components.VaultPinDotsField
import com.example.ui.components.VaultProfileAvatar
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.AuthSessionUiState
import com.example.viewmodel.IntegrationBanner
import com.example.viewmodel.IntegrationBannerKind

/**
 * Production Milestone 6 profile unlock screen backed by real PBKDF2-HMAC-SHA256 DEK unwrapping,
 * escalating local lockout delays, and optional BiometricPrompt CryptoObject unlock.
 */
@Composable
fun ProfileUnlockScreen(
    profile: ProfileSecuritySummary?,
    authState: AuthSessionUiState,
    totalProfilesCount: Int,
    onUnlockSubmit: (secret: String) -> Unit,
    onBiometricUnlockClick: () -> Unit,
    onSwitchProfileClick: () -> Unit,
    onForgotClick: () -> Unit,
    onBackClick: () -> Unit,
    onClearAuthError: () -> Unit = {}
) {
    val context = LocalContext.current
    var secretInput by remember { mutableStateOf("") }
    var passwordVisible by rememberSaveable { mutableStateOf(false) }
    var localError by remember { mutableStateOf<String?>(null) }
    var localErrorEventId by remember { mutableStateOf(0L) }

    val biometricAvailability = remember(context) { BiometricKeyHelper.checkAvailability(context) }
    val activeMethod = profile?.securityMethod ?: ProfileSecurityMethod.PIN
    val displayName = profile?.displayLabel ?: "Locked Profile"
    val initials = profile?.initials ?: "KS"
    val isLockedOut = authState.lockoutRemainingSeconds > 0
    val combinedError = localError ?: authState.errorMessage
    val activeErrorEventId = when {
        localError != null -> -localErrorEventId
        authState.errorMessage != null -> authState.errorEventId
        else -> 0L
    }

    DisposableEffect(Unit) {
        val window = context.findUnlockActivity()?.window
        val hadSecureFlag = window != null &&
            (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose {
            secretInput = ""
            if (!hadSecureFlag) {
                window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }

    // Back can never bypass lock into protected screens.
    BackHandler {
        secretInput = ""
        onBackClick()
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
                title = "Unlock Vault",
                onBackClick = if (totalProfilesCount > 1) {
                    {
                        secretInput = ""
                        onSwitchProfileClick()
                    }
                } else null,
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
                        .padding(vertical = VaultSpacing.Lg),
                    contentPadding = PaddingValues(VaultSpacing.Lg)
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        VaultProfileAvatar(
                            photoUri = null,
                            cameraBitmap = null,
                            initials = initials,
                            size = 82.dp
                        )
                        Spacer(modifier = Modifier.height(VaultSpacing.Md))
                        Text(
                            text = "Unlock your vault",
                            style = MaterialTheme.typography.headlineLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center
                        )
                        Spacer(modifier = Modifier.height(VaultSpacing.Xxs))
                        Text(
                            text = displayName,
                            style = MaterialTheme.typography.bodyLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center
                        )

                        if (profile != null && !profile.isSecurityConfigured) {
                            Spacer(modifier = Modifier.height(VaultSpacing.Md))
                            VaultIntegrationBanner(
                                banner = IntegrationBanner(
                                    message = "This profile needs a PIN or password setup to protect your existing documents and credentials.",
                                    kind = IntegrationBannerKind.INFO
                                )
                            )
                        }

                        Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                        val reducedMotion = VaultTheme.isReducedMotion
                        AnimatedContent(
                            targetState = activeMethod,
                            transitionSpec = {
                                fadeIn(tween(if (reducedMotion) 0 else 200)) togetherWith
                                    fadeOut(tween(if (reducedMotion) 0 else 160))
                            },
                            label = "unlock_method_content"
                        ) { method ->
                            if (method == ProfileSecurityMethod.PIN) {
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    VaultPinDotsField(
                                        value = secretInput,
                                        onValueChange = { raw ->
                                            secretInput = raw.filter { it in '0'..'9' }.take(6)
                                            if (localError != null) localError = null
                                            if (authState.errorMessage != null) onClearAuthError()
                                        },
                                        isError = combinedError != null,
                                        errorEventId = activeErrorEventId,
                                        inputTestTag = "unlock_pin_field"
                                    )
                                    if (combinedError != null) {
                                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                                        Text(
                                            text = combinedError,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = VaultTheme.colors.error,
                                            textAlign = TextAlign.Center,
                                            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
                                        )
                                    }
                                }
                            } else {
                                VaultTextField(
                                    value = secretInput,
                                    onValueChange = {
                                        secretInput = it.take(64)
                                        if (localError != null) localError = null
                                        if (authState.errorMessage != null) onClearAuthError()
                                    },
                                    label = "Vault Password",
                                    placeholder = "Enter your password",
                                    leadingIcon = Icons.Outlined.Lock,
                                    errorText = combinedError,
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
                                    inputTestTag = "unlock_password_field"
                                )
                            }
                        }

                        Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                        val unlockLabel = if (isLockedOut) {
                            "Try again in ${authState.lockoutRemainingSeconds}s"
                        } else {
                            "Unlock"
                        }
                        VaultButton(
                            text = unlockLabel,
                            enabled = !isLockedOut && profile != null,
                            loading = authState.isLoading,
                            onClick = {
                                val err = if (activeMethod == ProfileSecurityMethod.PIN) {
                                    if (secretInput.length != 6) "Enter your 6-digit PIN." else null
                                } else {
                                    if (secretInput.isEmpty()) "Enter your vault password." else null
                                }
                                if (err != null) {
                                    localError = err
                                    localErrorEventId += 1L
                                } else {
                                    localError = null
                                    val candidate = secretInput
                                    secretInput = ""
                                    onUnlockSubmit(candidate)
                                }
                            },
                            showArrow = !isLockedOut,
                            modifier = Modifier.testTag("unlock_submit_button")
                        )

                        if (profile?.biometricEnabled == true) {
                            Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                            VaultOutlinedButton(
                                text = "Use Biometrics",
                                leadingIcon = Icons.Outlined.Fingerprint,
                                enabled = !isLockedOut,
                                onClick = {
                                    when (biometricAvailability) {
                                        is BiometricAvailability.Available -> onBiometricUnlockClick()
                                        is BiometricAvailability.Unavailable -> {
                                            localError = biometricAvailability.reason
                                            localErrorEventId += 1L
                                        }
                                    }
                                },
                                height = 48.dp,
                                modifier = Modifier.testTag("unlock_biometric_button")
                            )
                        }

                        if (!authState.infoMessage.isNullOrBlank()) {
                            Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                            VaultIntegrationBanner(
                                banner = IntegrationBanner(
                                    message = authState.infoMessage,
                                    kind = IntegrationBannerKind.INFO
                                )
                            )
                        }

                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.Center
                        ) {
                            TextButton(
                                onClick = {
                                    secretInput = ""
                                    onForgotClick()
                                },
                                modifier = Modifier.testTag("unlock_forgot_button")
                            ) {
                                Text(
                                    text = "Forgot PIN or password?",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                        }

                        if (totalProfilesCount > 1) {
                            TextButton(
                                onClick = {
                                    secretInput = ""
                                    onSwitchProfileClick()
                                },
                                modifier = Modifier.testTag("unlock_switch_profile_button")
                            ) {
                                Text(
                                    text = "Switch profile",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

private tailrec fun Context.findUnlockActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findUnlockActivity()
    else -> null
}
