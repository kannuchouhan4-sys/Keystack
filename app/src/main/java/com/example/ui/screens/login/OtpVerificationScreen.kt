package com.example.ui.screens.login

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.MarkEmailRead
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onKeyEvent
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.auth.AuthOtpMode
import com.example.auth.SupabaseAuthConfig
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultIntegrationBanner
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.PlusJakartaSansFont
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.AuthUiState

/**
 * Polished six-digit email OTP verification screen supporting:
 * - Six separate digit positions with auto-focus advancement
 * - Numeric keyboard and full 6-digit paste support
 * - Backspace navigation between positions
 * - Partially masked email address display
 * - Resend countdown enforced alongside Supabase server rate limits
 * - Zero OTP logging, persistence, or fake verification bypasses
 */
@Composable
fun OtpVerificationScreen(
    uiState: AuthUiState,
    onOtpChange: (String) -> Unit,
    onVerifyClick: () -> Unit,
    onResendClick: () -> Unit,
    onChangeEmailClick: () -> Unit
) {
    val requesters = remember { List(6) { FocusRequester() } }
    val displayMaskedEmail = remember(uiState.maskedEmail, uiState.email) {
        uiState.maskedEmail.ifBlank { SupabaseAuthConfig.maskEmail(uiState.email) }
    }
    val isRegister = uiState.activeMode == AuthOtpMode.REGISTER

    LaunchedEffect(Unit) {
        requesters.first().requestFocus()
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
                title = "Verification",
                onBackClick = onChangeEmailClick,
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
                        icon = Icons.Outlined.MarkEmailRead,
                        size = 56.dp,
                        iconSize = 26.dp
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                    Text(
                        text = if (isRegister) "Confirm your email" else "Verify sign-in",
                        style = MaterialTheme.typography.headlineLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                    Text(
                        text = "Enter the 6-digit verification code sent to:",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (displayMaskedEmail.isNotBlank()) {
                        Spacer(modifier = Modifier.height(VaultSpacing.Xxs))
                        Text(
                            text = displayMaskedEmail,
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.testTag("otp_masked_email_text")
                        )
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally)
                    ) {
                        for (index in 0 until 6) {
                            val digit = uiState.otpCode.getOrNull(index)?.toString().orEmpty()
                            val borderColor by animateColorAsState(
                                targetValue = when {
                                    uiState.otpError != null -> VaultTheme.colors.error
                                    digit.isNotEmpty() -> MaterialTheme.colorScheme.primary
                                    else -> VaultTheme.colors.border
                                },
                                animationSpec = tween(if (VaultTheme.isReducedMotion) 0 else 160),
                                label = "otp_border_$index"
                            )

                            Surface(
                                shape = RoundedCornerShape(15.dp),
                                color = if (digit.isNotEmpty()) {
                                    VaultTheme.colors.accentSoftContainer
                                } else {
                                    MaterialTheme.colorScheme.surface
                                },
                                border = BorderStroke(if (digit.isNotEmpty()) 1.5.dp else 1.dp, borderColor),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(58.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    BasicTextField(
                                        value = digit,
                                        enabled = !uiState.otpLoading,
                                        onValueChange = { input ->
                                            val cleanDigits = input.filter { it.isDigit() }
                                            when {
                                                cleanDigits.length >= 6 -> {
                                                    onOtpChange(cleanDigits.take(6))
                                                    requesters[5].requestFocus()
                                                }
                                                cleanDigits.length > 1 -> {
                                                    val chars = uiState.otpCode.padEnd(6, ' ').toCharArray()
                                                    cleanDigits.forEachIndexed { offset, ch ->
                                                        val target = index + offset
                                                        if (target < 6) chars[target] = ch
                                                    }
                                                    val merged = String(chars).filter { it.isDigit() }.take(6)
                                                    onOtpChange(merged)
                                                    val nextFocus = (index + cleanDigits.length).coerceAtMost(5)
                                                    requesters[nextFocus].requestFocus()
                                                }
                                                cleanDigits.length == 1 -> {
                                                    val chars = uiState.otpCode.padEnd(6, ' ').toCharArray()
                                                    chars[index] = cleanDigits.first()
                                                    onOtpChange(String(chars).filter { it.isDigit() }.take(6))
                                                    if (index < 5) requesters[index + 1].requestFocus()
                                                }
                                                cleanDigits.isEmpty() -> {
                                                    val chars = uiState.otpCode.padEnd(6, ' ').toCharArray()
                                                    chars[index] = ' '
                                                    onOtpChange(String(chars).replace(" ", ""))
                                                }
                                            }
                                        },
                                        singleLine = true,
                                        textStyle = TextStyle(
                                            fontFamily = PlusJakartaSansFont,
                                            fontWeight = FontWeight.SemiBold,
                                            fontSize = 22.sp,
                                            color = MaterialTheme.colorScheme.onSurface,
                                            textAlign = TextAlign.Center
                                        ),
                                        cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .focusRequester(requesters[index])
                                            .onKeyEvent { event ->
                                                if (event.key == Key.Backspace && digit.isEmpty() && index > 0) {
                                                    val chars = uiState.otpCode.padEnd(6, ' ').toCharArray()
                                                    chars[index - 1] = ' '
                                                    onOtpChange(String(chars).replace(" ", ""))
                                                    requesters[index - 1].requestFocus()
                                                    true
                                                } else {
                                                    false
                                                }
                                            }
                                            .semantics {
                                                contentDescription = "Verification code digit ${index + 1} of 6"
                                            }
                                            .testTag("otp_box_$index")
                                    )
                                }
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Schedule,
                            contentDescription = null,
                            tint = VaultTheme.colors.textMuted,
                            modifier = Modifier.size(14.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "Codes expire after ${uiState.otpExpiryMinutesHint} minutes. Never share this code.",
                            style = MaterialTheme.typography.labelSmall,
                            color = VaultTheme.colors.textMuted
                        )
                    }

                    if (uiState.otpError != null) {
                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                        Text(
                            text = uiState.otpError,
                            style = MaterialTheme.typography.bodySmall,
                            color = VaultTheme.colors.error,
                            modifier = Modifier.testTag("otp_error_text")
                        )
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                    VaultButton(
                        text = if (uiState.otpLoading) "Verifying..." else "Verify Code",
                        loading = uiState.otpLoading,
                        enabled = !uiState.otpLoading && uiState.otpCode.length == 6,
                        onClick = onVerifyClick,
                        showArrow = true,
                        modifier = Modifier.testTag("otp_verify_button")
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        TextButton(
                            onClick = onChangeEmailClick,
                            enabled = !uiState.otpLoading,
                            modifier = Modifier.testTag("otp_change_email_button")
                        ) {
                            Text("Change email", color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        TextButton(
                            onClick = onResendClick,
                            enabled = uiState.resendSecondsRemaining == 0 && !uiState.otpLoading,
                            modifier = Modifier.testTag("otp_resend_button")
                        ) {
                            Text(
                                text = if (uiState.resendSecondsRemaining > 0) {
                                    "Resend in ${uiState.resendSecondsRemaining}s"
                                } else {
                                    "Resend code"
                                },
                                color = if (uiState.resendSecondsRemaining == 0 && !uiState.otpLoading) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    VaultTheme.colors.textMuted
                                }
                            )
                        }
                    }

                    if (uiState.otpBanner != null) {
                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                        VaultIntegrationBanner(banner = uiState.otpBanner)
                    }
                }
            }
        }
    }
}
