package com.example.ui.screens.registration

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Save
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.security.ProfileKeyEnvelopes
import com.example.security.RecoveryExportResult
import com.example.security.RecoveryKeyExportHelper
import com.example.security.SensitiveClipboardHelper
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultOutlinedButton
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultStepProgress
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import kotlinx.coroutines.launch

/**
 * FLAG_SECURE Recovery Key Creation & Rotation screen.
 *
 * Displays a 256-bit CSPRNG Base32 recovery key in memory only, supports show/hide,
 * auto-clearing sensitive clipboard copy, SAF save-to-file after explicit consent,
 * 2-block verification challenge, and a clearly warned Skip option.
 */
@Composable
fun RecoveryKeySetupScreen(
    recoveryKey: String,
    isRotation: Boolean = false,
    onVerifiedContinue: () -> Unit,
    onSkipConfirmed: () -> Unit,
    onClearPendingKey: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var isKeyVisible by remember { mutableStateOf(false) }
    var statusBanner by remember { mutableStateOf<String?>(null) }
    var showSaveConsentDialog by rememberSaveable { mutableStateOf(false) }
    var showSkipWarningDialog by rememberSaveable { mutableStateOf(false) }
    var challengeStep by rememberSaveable { mutableStateOf(false) }
    var firstAnswer by remember { mutableStateOf("") }
    var secondAnswer by remember { mutableStateOf("") }
    var verificationError by remember { mutableStateOf<String?>(null) }

    val groups = remember(recoveryKey) { ProfileKeyEnvelopes.recoveryGroups(recoveryKey) }
    val challengeIndices = remember(recoveryKey) {
        ProfileKeyEnvelopes.pickVerificationGroupIndices(groups.size, count = 2)
    }

    val saveDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri != null) {
            scope.launch {
                statusBanner = when (
                    val result = RecoveryKeyExportHelper.exportToUri(
                        contentResolver = context.contentResolver,
                        uri = uri,
                        recoveryKey = recoveryKey,
                        allowOverwriteExisting = false
                    )
                ) {
                    is RecoveryExportResult.SavedDurable ->
                        "Recovery key saved and synced to the file you selected. Move it to secure offline storage."
                    is RecoveryExportResult.SavedSyncUnsupported ->
                        "Recovery key was written, but this storage provider could not confirm disk sync. Open and verify the file before continuing."
                    is RecoveryExportResult.RefusedExistingFile ->
                        "Selected file already contains data and was not overwritten. Choose a new filename."
                    is RecoveryExportResult.RefusedUnverifiedDestination ->
                        "Could not verify that the selected file is empty. No file was overwritten; choose a new empty location or write the key down."
                    is RecoveryExportResult.Failed ->
                        result.safeMessage
                }
            }
        }
    }

    // Apply FLAG_SECURE while the recovery key is displayed and wipe in-memory key on exit.
    DisposableEffect(Unit) {
        val window = context.findActivity()?.window
        val hadSecureFlag = window != null &&
            (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose {
            if (!hadSecureFlag) {
                window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
            onClearPendingKey()
        }
    }

    BackHandler {
        showSkipWarningDialog = true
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
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 520.dp)
            ) {
                VaultTopBar(
                    title = if (isRotation) "New Recovery Key" else "Recovery Key",
                    onBackClick = { showSkipWarningDialog = true }
                )
                if (!isRotation) {
                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                    VaultStepProgress(currentStep = 3, totalSteps = 4)
                }
            }

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .widthIn(max = 520.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(vertical = VaultSpacing.Lg)
                    .animateContentSize(),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                if (!challengeStep) {
                    VaultSquircleIcon(
                        icon = Icons.Outlined.Key,
                        size = 56.dp,
                        iconSize = 26.dp
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Md))
                    Text(
                        text = if (isRotation) "Save your new recovery key" else "Save your recovery key",
                        style = MaterialTheme.typography.headlineLarge,
                        color = MaterialTheme.colorScheme.onBackground,
                        textAlign = TextAlign.Center
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                    Text(
                        text = "This key is the only way to unlock your encrypted documents and credentials if you forget your PIN or password.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = VaultTheme.colors.warning.copy(alpha = 0.12f),
                        border = BorderStroke(1.dp, VaultTheme.colors.warning.copy(alpha = 0.45f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier.padding(14.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.WarningAmber,
                                contentDescription = null,
                                tint = VaultTheme.colors.warning,
                                modifier = Modifier.size(20.dp)
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    text = "Store it outside your phone",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = "KeyStack cannot recover your vault if both your PIN/password and recovery key are lost. Never share this key.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                    VaultGlassSurface(
                        modifier = Modifier.fillMaxWidth(),
                        contentPadding = PaddingValues(VaultSpacing.Lg)
                    ) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            val displayedText = if (isKeyVisible) {
                                recoveryKey
                            } else {
                                groups.joinToString("-") { "••••" }
                            }
                            Text(
                                text = displayedText,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 15.sp,
                                lineHeight = 24.sp,
                                color = MaterialTheme.colorScheme.onSurface,
                                textAlign = TextAlign.Center,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("recovery_key_value_text")
                            )

                            Spacer(modifier = Modifier.height(VaultSpacing.Md))

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)
                            ) {
                                VaultOutlinedButton(
                                    text = if (isKeyVisible) "Hide" else "Reveal",
                                    leadingIcon = if (isKeyVisible) {
                                        Icons.Outlined.VisibilityOff
                                    } else {
                                        Icons.Outlined.Visibility
                                    },
                                    height = 48.dp,
                                    onClick = { isKeyVisible = !isKeyVisible },
                                    modifier = Modifier
                                        .weight(1f)
                                        .testTag("recovery_reveal_button")
                                )
                                VaultOutlinedButton(
                                    text = "Copy",
                                    leadingIcon = Icons.Outlined.ContentCopy,
                                    height = 48.dp,
                                    onClick = {
                                        SensitiveClipboardHelper.copySensitiveText(context, recoveryKey)
                                        statusBanner = "Copied securely. Clipboard clears automatically in 30 seconds."
                                    },
                                    modifier = Modifier
                                        .weight(1f)
                                        .testTag("recovery_copy_button")
                                )
                            }

                            Spacer(modifier = Modifier.height(VaultSpacing.Sm))

                            VaultOutlinedButton(
                                text = "Save to File",
                                leadingIcon = Icons.Outlined.Save,
                                height = 48.dp,
                                onClick = { showSaveConsentDialog = true },
                                modifier = Modifier.testTag("recovery_save_file_button")
                            )
                        }
                    }

                    if (statusBanner != null) {
                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                        Text(
                            text = statusBanner.orEmpty(),
                            style = MaterialTheme.typography.bodySmall,
                            color = VaultTheme.colors.success,
                            textAlign = TextAlign.Center
                        )
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                    VaultButton(
                        text = "I've Saved It — Verify",
                        onClick = {
                            isKeyVisible = false
                            challengeStep = true
                        },
                        showArrow = true,
                        modifier = Modifier.testTag("recovery_start_verify_button")
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))

                    TextButton(
                        onClick = { showSkipWarningDialog = true },
                        modifier = Modifier.testTag("recovery_skip_button")
                    ) {
                        Text(
                            text = "Skip for now",
                            style = MaterialTheme.typography.labelLarge,
                            color = VaultTheme.colors.warning
                        )
                    }
                } else {
                    Text(
                        text = "Confirm your backup",
                        style = MaterialTheme.typography.headlineLarge,
                        color = MaterialTheme.colorScheme.onBackground,
                        textAlign = TextAlign.Center
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                    Text(
                        text = "Enter the two requested 4-character blocks from your saved recovery key.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                    VaultGlassSurface(
                        modifier = Modifier.fillMaxWidth(),
                        contentPadding = PaddingValues(VaultSpacing.Lg)
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(VaultSpacing.Md)) {
                            val idxA = challengeIndices.getOrElse(0) { 0 }
                            val idxB = challengeIndices.getOrElse(1) { 1 }
                            VaultTextField(
                                value = firstAnswer,
                                onValueChange = {
                                    firstAnswer = it.uppercase().filter { ch -> ch.isLetterOrDigit() }.take(4)
                                    verificationError = null
                                },
                                label = "Block #${idxA + 1}",
                                placeholder = "4 characters",
                                inputTestTag = "recovery_verify_block_1"
                            )
                            VaultTextField(
                                value = secondAnswer,
                                onValueChange = {
                                    secondAnswer = it.uppercase().filter { ch -> ch.isLetterOrDigit() }.take(4)
                                    verificationError = null
                                },
                                label = "Block #${idxB + 1}",
                                placeholder = "4 characters",
                                errorText = verificationError,
                                inputTestTag = "recovery_verify_block_2"
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                    VaultButton(
                        text = "Verify & Continue",
                        onClick = {
                            val expectedA = groups.getOrNull(challengeIndices.getOrElse(0) { 0 }).orEmpty()
                            val expectedB = groups.getOrNull(challengeIndices.getOrElse(1) { 1 }).orEmpty()
                            if (firstAnswer.trim().uppercase() == expectedA &&
                                secondAnswer.trim().uppercase() == expectedB
                            ) {
                                verificationError = null
                                onVerifiedContinue()
                            } else {
                                verificationError = "Those blocks do not match your recovery key. Please double-check."
                            }
                        },
                        showArrow = true,
                        modifier = Modifier.testTag("recovery_confirm_verify_button")
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))

                    TextButton(
                        onClick = {
                            challengeStep = false
                            verificationError = null
                        }
                    ) {
                        Text("Back to Recovery Key")
                    }
                }
            }
        }
    }

    if (showSaveConsentDialog) {
        AlertDialog(
            onDismissRequest = { showSaveConsentDialog = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Save plain-text recovery key?") },
            text = {
                Text("This writes your recovery key to a file you choose. Anyone who accesses that file can decrypt your vault. Move it off this device immediately after saving.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showSaveConsentDialog = false
                        saveDocumentLauncher.launch("keystack-recovery-key.txt")
                    }
                ) {
                    Text("Choose Location")
                }
            },
            dismissButton = {
                TextButton(onClick = { showSaveConsentDialog = false }) { Text("Cancel") }
            }
        )
    }

    if (showSkipWarningDialog) {
        AlertDialog(
            onDismissRequest = { showSkipWarningDialog = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Skip recovery verification?") },
            text = {
                Text("If you forget your PIN or password without saving this recovery key, your encrypted documents and credentials will be permanently unrecoverable. You can generate a new key anytime in Profile > Security.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showSkipWarningDialog = false
                        onSkipConfirmed()
                    }
                ) {
                    Text("Skip Anyway", color = VaultTheme.colors.warning)
                }
            },
            dismissButton = {
                TextButton(onClick = { showSkipWarningDialog = false }) { Text("Stay & Save") }
            }
        )
    }
}

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}
