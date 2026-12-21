package com.example.ui.screens.registration

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.example.ui.components.VaultAnimatedCheckmark
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultProfileAvatar
import com.example.ui.components.VaultStepProgress
import com.example.ui.theme.VaultSpacing
import com.example.viewmodel.RegistrationUiState

@Composable
fun RegistrationSuccessScreen(
    uiState: RegistrationUiState,
    onContinueClick: () -> Unit
) {
    val initials = listOf(uiState.firstName, uiState.lastName)
        .mapNotNull { it.trim().firstOrNull()?.uppercaseChar() }
        .joinToString("")
        .ifEmpty { "KS" }

    VaultBackground(accentGlowIntensity = 1.2f) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
                .padding(horizontal = VaultSpacing.Xl, vertical = VaultSpacing.Lg),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            VaultStepProgress(
                currentStep = 4,
                totalSteps = 4,
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 520.dp)
            )

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .widthIn(max = 460.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                VaultAnimatedCheckmark(size = 84.dp)

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                Text(
                    text = "Your journey starts here",
                    style = MaterialTheme.typography.headlineLarge,
                    color = MaterialTheme.colorScheme.onBackground,
                    textAlign = TextAlign.Center
                )
                Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                Text(
                    text = "Your profile setup is complete.",
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center
                )

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                VaultGlassSurface(
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(VaultSpacing.Xl)
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        VaultProfileAvatar(
                            photoUri = uiState.photoUri,
                            cameraBitmap = uiState.cameraPreviewBitmap,
                            initials = initials,
                            size = 92.dp
                        )
                        Spacer(modifier = Modifier.height(VaultSpacing.Md))
                        Text(
                            text = uiState.fullName,
                            style = MaterialTheme.typography.headlineMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center
                        )
                        if (uiState.email.isNotBlank()) {
                            Spacer(modifier = Modifier.height(VaultSpacing.Xxs))
                            Text(
                                text = uiState.email.trim(),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center
                            )
                        }
                    }
                }
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 460.dp)
            ) {
                VaultButton(
                    text = "Continue",
                    onClick = onContinueClick,
                    showArrow = true,
                    modifier = Modifier.testTag("reg_success_continue_button")
                )
            }
        }
    }
}
