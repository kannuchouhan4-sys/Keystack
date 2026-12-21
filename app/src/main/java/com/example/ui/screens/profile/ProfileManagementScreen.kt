package com.example.ui.screens.profile

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.SwapHoriz
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.ProfileSecuritySummary
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.vault.ProfileDeletionResult
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultCard
import com.example.ui.components.VaultIntegrationBanner
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.IntegrationBanner
import com.example.viewmodel.IntegrationBannerKind

/**
 * Full Local Vault Profile Management screen (Milestone 9):
 * - Create independent profiles with separate 256-bit DEKs (routes into full secure registration).
 * - Rename active unlocked profile strictly inside its encrypted metadata blob.
 * - Switch profiles by locking current DEKs/caches and requiring target profile authentication.
 * - Delete a profile only after explicit vault-label confirmation AND local PIN/password re-auth.
 * - Displays honest partial-failure messages without claiming flash physical erasure.
 */
@Composable
fun ProfileManagementScreen(
    profiles: List<ProfileSecuritySummary>,
    activeProfileId: String,
    unlockedProfileId: String?,
    decryptedActiveDetails: RegisteredProfileDetails?,
    onBackClick: () -> Unit,
    onCreateNewProfileClick: () -> Unit,
    onRenameActiveProfile: (firstName: String, lastName: String, onResult: (Boolean, String) -> Unit) -> Unit,
    onSwitchProfileClick: (profileId: String) -> Unit,
    onDeleteProfileWithReauth: (
        profileId: String,
        confirmationInput: String,
        expectedConfirmation: String,
        secret: String,
        onResult: (ProfileDeletionResult) -> Unit
    ) -> Unit
) {
    var statusMessage by remember { mutableStateOf<Pair<String, IntegrationBannerKind>?>(null) }
    var showRenameDialog by remember { mutableStateOf(false) }
    var switchTarget by remember { mutableStateOf<ProfileSecuritySummary?>(null) }
    var deleteTarget by remember { mutableStateOf<ProfileSecuritySummary?>(null) }

    VaultBackground {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
                .padding(horizontal = VaultSpacing.Xl, vertical = VaultSpacing.Sm),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            VaultTopBar(
                title = "Vault Profiles",
                onBackClick = onBackClick,
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 600.dp)
            )

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .widthIn(max = 600.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(VaultSpacing.Md)
            ) {
                Text(
                    text = "Each profile has an isolated 256-bit encryption key, encrypted documents, credentials, recovery key, and backup schedule.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                statusMessage?.let { (message, kind) ->
                    VaultIntegrationBanner(
                        banner = IntegrationBanner(message = message, kind = kind),
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                VaultButton(
                    text = "Create New Vault Profile",
                    onClick = onCreateNewProfileClick,
                    leadingIcon = Icons.Outlined.Add,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("manage_profiles_create_button")
                )

                profiles.forEach { profile ->
                    val isActive = profile.profileId == activeProfileId
                    val isUnlocked = profile.profileId == unlockedProfileId
                    val displayName = if (isActive && isUnlocked && decryptedActiveDetails != null) {
                        decryptedActiveDetails.fullName
                    } else {
                        profile.displayLabel
                    }
                    val securityLabel = buildString {
                        append(
                            when {
                                !profile.isSecurityConfigured -> "Security setup needed"
                                profile.securityMethod == ProfileSecurityMethod.PIN -> "PIN protected"
                                else -> "Password protected"
                            }
                        )
                        if (profile.pinHardwareBound) append(" · HW-bound")
                        if (profile.biometricEnabled) append(" · Biometric")
                    }

                    VaultCard(
                        contentPadding = PaddingValues(16.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("manage_profile_card_${profile.profileId}")
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            VaultSquircleIcon(
                                icon = if (isUnlocked) Icons.Outlined.Shield else Icons.Outlined.Lock,
                                size = 44.dp,
                                iconSize = 20.dp,
                                tint = if (isActive) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                containerColor = if (isActive) {
                                    MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
                                } else {
                                    MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
                                },
                                borderColor = Color.Transparent
                            )
                            Spacer(modifier = Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = displayName,
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = buildString {
                                        append(profile.displayLabel)
                                        if (isActive && isUnlocked) append(" · Unlocked")
                                        else if (isActive) append(" · Locked")
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (isUnlocked) VaultTheme.colors.success else MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = securityLabel,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }

                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            if (isActive && isUnlocked) {
                                TextButton(
                                    onClick = { showRenameDialog = true },
                                    modifier = Modifier.testTag("manage_profile_rename_button")
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Edit,
                                        contentDescription = "Rename profile",
                                        modifier = Modifier.size(18.dp)
                                    )
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("Rename")
                                }
                            } else {
                                TextButton(
                                    onClick = { switchTarget = profile },
                                    modifier = Modifier.testTag("manage_profile_switch_${profile.profileId}")
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.SwapHoriz,
                                        contentDescription = "Switch profile",
                                        modifier = Modifier.size(18.dp)
                                    )
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("Switch")
                                }
                            }

                            if (profiles.size > 1) {
                                IconButton(
                                    onClick = { deleteTarget = profile },
                                    modifier = Modifier.testTag("manage_profile_delete_${profile.profileId}")
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.DeleteOutline,
                                        contentDescription = "Delete profile",
                                        tint = VaultTheme.colors.error,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))
            }
        }
    }

    if (showRenameDialog) {
        RenameProfileDialog(
            initialFirstName = decryptedActiveDetails?.firstName.orEmpty(),
            initialLastName = decryptedActiveDetails?.lastName.orEmpty(),
            onDismiss = { showRenameDialog = false },
            onConfirm = { first, last ->
                showRenameDialog = false
                onRenameActiveProfile(first, last) { ok, msg ->
                    statusMessage = msg to if (ok) IntegrationBannerKind.SUCCESS else IntegrationBannerKind.ERROR
                }
            }
        )
    }

    switchTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { switchTarget = null },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Switch to ${target.displayLabel}?") },
            text = {
                Text("Your current vault will lock immediately and all decrypted data will be cleared from memory. You will need to unlock ${target.displayLabel} with its own PIN, password, or biometric key.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val id = target.profileId
                        switchTarget = null
                        onSwitchProfileClick(id)
                    },
                    modifier = Modifier.testTag("manage_profile_confirm_switch_button")
                ) {
                    Text("Lock & Switch")
                }
            },
            dismissButton = {
                TextButton(onClick = { switchTarget = null }) { Text("Cancel") }
            }
        )
    }

    deleteTarget?.let { target ->
        DeleteProfileReauthDialog(
            profile = target,
            onDismiss = { deleteTarget = null },
            onConfirmDelete = { confirmation, secret ->
                onDeleteProfileWithReauth(
                    target.profileId,
                    confirmation,
                    target.displayLabel,
                    secret
                ) { result ->
                    when (result) {
                        is ProfileDeletionResult.Success -> {
                            deleteTarget = null
                            statusMessage = "Profile ${target.displayLabel} and its local vault records were deleted. Your Supabase account was not affected." to IntegrationBannerKind.SUCCESS
                        }
                        is ProfileDeletionResult.PartialFailure -> {
                            deleteTarget = null
                            statusMessage = result.message to IntegrationBannerKind.ERROR
                        }
                        is ProfileDeletionResult.Failure -> {
                            statusMessage = result.message to IntegrationBannerKind.ERROR
                        }
                    }
                }
            }
        )
    }
}

@Composable
private fun RenameProfileDialog(
    initialFirstName: String,
    initialLastName: String,
    onDismiss: () -> Unit,
    onConfirm: (String, String) -> Unit
) {
    var firstName by remember(initialFirstName) { mutableStateOf(initialFirstName) }
    var lastName by remember(initialLastName) { mutableStateOf(initialLastName) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = { Text("Rename profile") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Your profile name is encrypted inside this profile's vault metadata and never stored in plaintext.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedTextField(
                    value = firstName,
                    onValueChange = { firstName = it.take(60) },
                    label = { Text("First name") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("rename_profile_first_input")
                )
                OutlinedTextField(
                    value = lastName,
                    onValueChange = { lastName = it.take(60) },
                    label = { Text("Last name (optional)") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("rename_profile_last_input")
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onConfirm(firstName, lastName) },
                enabled = firstName.trim().isNotEmpty(),
                modifier = Modifier.testTag("rename_profile_save_button")
            ) {
                Text("Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun DeleteProfileReauthDialog(
    profile: ProfileSecuritySummary,
    onDismiss: () -> Unit,
    onConfirmDelete: (confirmationText: String, secret: String) -> Unit
) {
    var confirmation by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    val secretLabel = if (profile.securityMethod == ProfileSecurityMethod.PIN) "Profile PIN" else "Profile password"
    val matchesConfirmation = confirmation.trim() == profile.displayLabel

    AlertDialog(
        onDismissRequest = {
            secret = ""
            onDismiss()
        },
        containerColor = MaterialTheme.colorScheme.surface,
        title = { Text("Delete ${profile.displayLabel}?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "This permanently removes ${profile.displayLabel}'s local encrypted documents, credentials, metadata, keys, and scheduled backup records. Existing cloud backups may be affected. Physical flash-storage erasure cannot be guaranteed. Your Supabase account will NOT be deleted.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedTextField(
                    value = confirmation,
                    onValueChange = { confirmation = it },
                    label = { Text("Type ${profile.displayLabel} to confirm") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("delete_profile_confirm_text_input")
                )
                OutlinedTextField(
                    value = secret,
                    onValueChange = { secret = it },
                    label = { Text(secretLabel) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = if (profile.securityMethod == ProfileSecurityMethod.PIN) {
                            KeyboardType.NumberPassword
                        } else {
                            KeyboardType.Password
                        }
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("delete_profile_reauth_input")
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val capturedConfirm = confirmation
                    val capturedSecret = secret
                    secret = ""
                    onConfirmDelete(capturedConfirm, capturedSecret)
                },
                enabled = matchesConfirmation && secret.isNotEmpty(),
                modifier = Modifier.testTag("delete_profile_confirm_button")
            ) {
                Text("Delete Profile", color = VaultTheme.colors.error)
            }
        },
        dismissButton = {
            TextButton(
                onClick = {
                    secret = ""
                    onDismiss()
                }
            ) {
                Text("Cancel")
            }
        }
    )
}
