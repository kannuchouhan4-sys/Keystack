package com.example.ui.screens.profile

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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Logout
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.CloudUpload
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.ManageAccounts
import androidx.compose.material.icons.outlined.Palette
import androidx.compose.material.icons.outlined.PersonOutline
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Timer
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.example.auth.AccountSessionState
import com.example.domain.auth.AutoLockTimeout
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.ProfileSecuritySummary
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.validation.FormValidators
import com.example.domain.vault.VaultStorageNotices
import com.example.security.BiometricAvailability
import com.example.security.BiometricKeyHelper
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultBottomBar
import com.example.ui.components.VaultBottomDestination
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultCard
import com.example.ui.components.VaultDivider
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultProfileAvatar
import com.example.ui.components.VaultQuickAddSheet
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultStorageNoticeCard
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.AppThemeMode
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.RegistrationUiState

/**
 * Profile & Security Settings screen (Milestone 6):
 * - Displays decrypted profile details when unlocked.
 * - Real Security Status (PIN/Password, Recovery Verified, Biometric, Auto-Lock).
 * - Lock Now, Change PIN/Password, real BiometricPrompt CryptoObject toggle,
 *   Regenerate Recovery Key (verify-before-replace), Auto-Lock Timeout picker.
 * - Isolated Profile Management routing creation through real secured registration and
 *   locking previous profiles on switch.
 */
@Composable
fun ProfileScreen(
    profileState: RegistrationUiState,
    decryptedProfile: RegisteredProfileDetails?,
    profiles: List<ProfileSecuritySummary>,
    activeProfileId: String,
    themeMode: AppThemeMode,
    onCreateNewProfileClick: () -> Unit,
    onSwitchProfileClick: (String) -> Unit,
    onDeleteProfile: (String) -> Unit,
    onChangeSecret: (
        currentSecret: String,
        newMethod: ProfileSecurityMethod,
        newSecret: String,
        onResult: (Boolean, String) -> Unit
    ) -> Unit,
    onEnableBiometricClick: (onResult: (Boolean, String) -> Unit) -> Unit,
    onDisableBiometricClick: () -> Unit,
    onRegenerateRecoveryKeyClick: (onError: (String) -> Unit) -> Unit,
    onSelectAutoLockTimeout: (AutoLockTimeout) -> Unit,
    onLockNowClick: () -> Unit,
    onBackupRecoveryClick: () -> Unit = {},
    accountSessionState: AccountSessionState = AccountSessionState.SignedOut,
    onAccountSignInClick: () -> Unit = {},
    onAccountSignOutClick: () -> Unit = {},
    onOpenThemeSelector: () -> Unit,
    onAddDocumentClick: () -> Unit,
    onAddCredentialClick: () -> Unit,
    onCredentialsTabClick: () -> Unit,
    onBackClick: () -> Unit
) {
    val context = LocalContext.current
    var showQuickAddSheet by rememberSaveable { mutableStateOf(false) }
    var showAboutDialog by rememberSaveable { mutableStateOf(false) }
    var showSecurityDialog by rememberSaveable { mutableStateOf(false) }
    var showProfilesSheet by rememberSaveable { mutableStateOf(false) }
    var showChangeSecretSheet by rememberSaveable { mutableStateOf(false) }
    var showAutoLockSheet by rememberSaveable { mutableStateOf(false) }
    var showRegenerateDialog by rememberSaveable { mutableStateOf(false) }
    var showSignOutAccountDialog by rememberSaveable { mutableStateOf(false) }
    var profileToDelete by rememberSaveable { mutableStateOf<String?>(null) }
    var securityFeedback by remember { mutableStateOf<String?>(null) }

    val biometricAvailability = remember(context) { BiometricKeyHelper.checkAvailability(context) }
    val activeProfile = profiles.firstOrNull { it.profileId == activeProfileId }

    val fullName = decryptedProfile?.fullName
        ?: activeProfile?.displayLabel
        ?: profileState.fullName
    val emailText = decryptedProfile?.email?.ifBlank { null }
        ?: profileState.email.ifBlank { "Local encrypted profile" }
    val mobileText = if (decryptedProfile != null && decryptedProfile.mobileNumber.isNotBlank()) {
        "${decryptedProfile.countryCode} ${decryptedProfile.mobileNumber}"
    } else if (profileState.mobileNumber.isNotBlank()) {
        "${profileState.selectedCountry.dialCode} ${profileState.mobileNumber}"
    } else {
        "Active vault: ${activeProfile?.displayLabel ?: "Personal"}"
    }
    val initials = decryptedProfile?.fullName
        ?.trim()
        ?.split(Regex("\\s+"))
        ?.filter { it.isNotEmpty() }
        ?.take(2)
        ?.joinToString("") { it.first().uppercase() }
        ?.ifEmpty { null }
        ?: activeProfile?.initials
        ?: "KS"

    val themeLabel = when (themeMode) {
        AppThemeMode.DARK -> "Midnight Luxe (Dark)"
        AppThemeMode.LIGHT -> "Soft Luxe (Light)"
        AppThemeMode.SYSTEM -> "System Default"
    }
    val unlockMethodLabel = when (activeProfile?.securityMethod) {
        ProfileSecurityMethod.PASSWORD -> "Password"
        ProfileSecurityMethod.PIN -> "6-digit PIN"
        null -> "Unconfigured"
    }
    val pinProtectionLabel = when {
        activeProfile == null || !activeProfile.isSecurityConfigured -> "Unconfigured"
        activeProfile.pinHardwareBound ->
            "$unlockMethodLabel (${activeProfile.pinHardwareSecurityLevel.displayLabel})"
        else -> "$unlockMethodLabel (PBKDF2 only — no device Keystore layer)"
    }
    val recoveryStatusLabel = if (activeProfile?.recoveryVerified == true) {
        "Verified offline backup"
    } else {
        "Not verified yet"
    }
    val autoLockLabel = activeProfile?.autoLockTimeout?.label ?: AutoLockTimeout.IMMEDIATELY.label
    val biometricSubtitle = when {
        activeProfile?.biometricEnabled == true -> "Enabled (Strong biometric)"
        biometricAvailability is BiometricAvailability.Unavailable -> biometricAvailability.reason
        else -> "Off · Tap to enable with hardware key"
    }

    VaultBackground {
        Box(modifier = Modifier.fillMaxSize()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .statusBarsPadding()
                    .padding(horizontal = VaultSpacing.Lg),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                VaultTopBar(
                    title = "Profile",
                    onBackClick = onBackClick,
                    modifier = Modifier.widthIn(max = 640.dp)
                )

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .widthIn(max = 640.dp)
                        .weight(1f)
                        .verticalScroll(rememberScrollState())
                        .padding(top = VaultSpacing.Sm, bottom = 112.dp)
                ) {
                    VaultGlassSurface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = VaultShapes.Card,
                        contentPadding = PaddingValues(VaultSpacing.Lg)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            VaultProfileAvatar(
                                photoUri = profileState.photoUri,
                                cameraBitmap = profileState.cameraPreviewBitmap,
                                initials = initials,
                                size = 72.dp
                            )
                            Spacer(modifier = Modifier.width(16.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = fullName,
                                    style = MaterialTheme.typography.headlineSmall,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = emailText,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = mobileText,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = VaultTheme.colors.textMuted
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    VaultGlassSurface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = VaultShapes.Card,
                        contentPadding = PaddingValues(VaultSpacing.Md)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Security Status",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = "$pinProtectionLabel · $recoveryStatusLabel · Auto-lock: $autoLockLabel",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (activeProfile?.recoveryVerified == true && activeProfile.pinHardwareBound) {
                                        VaultTheme.colors.success
                                    } else {
                                        VaultTheme.colors.warning
                                    }
                                )
                            }
                            TextButton(
                                onClick = onLockNowClick,
                                modifier = Modifier.testTag("profile_lock_now_top_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Lock,
                                    contentDescription = "Lock Vault Now",
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("Lock")
                            }
                        }
                    }

                    if (securityFeedback != null) {
                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                        VaultStorageNoticeCard(message = securityFeedback.orEmpty())
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    VaultCard(
                        contentPadding = PaddingValues(vertical = 6.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        ProfileMenuRow(
                            icon = Icons.Outlined.Lock,
                            title = "Change PIN or Password",
                            subtitle = "Current method: $unlockMethodLabel",
                            onClick = {
                                securityFeedback = null
                                showChangeSecretSheet = true
                            },
                            modifier = Modifier.testTag("profile_change_secret_button")
                        )
                        VaultDivider(modifier = Modifier.padding(horizontal = 16.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            VaultSquircleIcon(
                                icon = Icons.Outlined.Fingerprint,
                                size = 42.dp,
                                iconSize = 20.dp,
                                tint = MaterialTheme.colorScheme.primary,
                                containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                                borderColor = Color.Transparent
                            )
                            Spacer(modifier = Modifier.width(14.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Biometric Unlock",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = biometricSubtitle,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Switch(
                                checked = activeProfile?.biometricEnabled == true,
                                enabled = activeProfile?.biometricEnabled == true ||
                                    biometricAvailability is BiometricAvailability.Available,
                                onCheckedChange = { enable ->
                                    securityFeedback = null
                                    if (enable) {
                                        onEnableBiometricClick { _, message ->
                                            securityFeedback = message
                                        }
                                    } else {
                                        onDisableBiometricClick()
                                        securityFeedback = "Biometric unlock disabled."
                                    }
                                },
                                modifier = Modifier.testTag("profile_biometric_switch")
                            )
                        }
                        VaultDivider(modifier = Modifier.padding(horizontal = 16.dp))
                        ProfileMenuRow(
                            icon = Icons.Outlined.Key,
                            title = "Regenerate Recovery Key",
                            subtitle = recoveryStatusLabel,
                            onClick = {
                                securityFeedback = null
                                showRegenerateDialog = true
                            },
                            modifier = Modifier.testTag("profile_regenerate_recovery_button")
                        )
                        VaultDivider(modifier = Modifier.padding(horizontal = 16.dp))
                        ProfileMenuRow(
                            icon = Icons.Outlined.Timer,
                            title = "Auto-Lock Timeout",
                            subtitle = autoLockLabel,
                            onClick = { showAutoLockSheet = true },
                            modifier = Modifier.testTag("profile_autolock_button")
                        )
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    VaultCard(
                        contentPadding = PaddingValues(vertical = 6.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        ProfileMenuRow(
                            icon = Icons.Outlined.CloudUpload,
                            title = "Backup & Recovery",
                            subtitle = "Encrypted Google Drive backup (appDataFolder)",
                            onClick = onBackupRecoveryClick,
                            modifier = Modifier.testTag("profile_backup_recovery_button")
                        )
                        VaultDivider(modifier = Modifier.padding(horizontal = 16.dp))
                        ProfileMenuRow(
                            icon = Icons.Outlined.ManageAccounts,
                            title = "Profile Management",
                            subtitle = "${profiles.size.coerceAtLeast(1)} isolated local ${if (profiles.size == 1) "profile" else "profiles"}",
                            onClick = { showProfilesSheet = true },
                            modifier = Modifier.testTag("profile_manage_button")
                        )
                        VaultDivider(modifier = Modifier.padding(horizontal = 16.dp))
                        ProfileMenuRow(
                            icon = Icons.Outlined.Security,
                            title = "Local Encryption Details",
                            subtitle = "AES-256-GCM · PBKDF2-HMAC-SHA256 wrapped",
                            onClick = { showSecurityDialog = true },
                            modifier = Modifier.testTag("profile_security_button")
                        )
                        VaultDivider(modifier = Modifier.padding(horizontal = 16.dp))
                        ProfileMenuRow(
                            icon = Icons.Outlined.Palette,
                            title = "Appearance",
                            subtitle = themeLabel,
                            onClick = onOpenThemeSelector,
                            modifier = Modifier.testTag("profile_theme_button")
                        )
                        VaultDivider(modifier = Modifier.padding(horizontal = 16.dp))
                        ProfileMenuRow(
                            icon = Icons.Outlined.Info,
                            title = "About KeyStack",
                            subtitle = "Milestone 8 · Supabase Email OTP & encrypted vaults",
                            onClick = { showAboutDialog = true },
                            modifier = Modifier.testTag("profile_about_button")
                        )
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    val accountTitle = when (accountSessionState) {
                        is AccountSessionState.Authenticated -> accountSessionState.user.email
                        is AccountSessionState.SessionExpired -> "Account session expired"
                        is AccountSessionState.SignOutFailed -> "Sign-out incomplete"
                        AccountSessionState.Restoring -> "Checking account session..."
                        AccountSessionState.SignedOut -> "Not signed in to an account"
                    }
                    val accountSubtitle = when (accountSessionState) {
                        is AccountSessionState.Authenticated -> when {
                            accountSessionState.isOffline -> "Offline — local encrypted vault remains accessible"
                            accountSessionState.user.emailVerified -> "Email verified · Separate from local vault keys"
                            else -> "Email verification pending · Separate from vault keys"
                        }
                        is AccountSessionState.SessionExpired -> accountSessionState.message
                        is AccountSessionState.SignOutFailed -> accountSessionState.message
                        AccountSessionState.Restoring -> "Restoring encrypted account session"
                        AccountSessionState.SignedOut -> "Sign in with email OTP without affecting local encryption"
                    }
                    VaultCard(
                        contentPadding = PaddingValues(vertical = 6.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        ProfileMenuRow(
                            icon = Icons.Outlined.PersonOutline,
                            title = accountTitle,
                            subtitle = accountSubtitle,
                            onClick = {
                                if (accountSessionState is AccountSessionState.Authenticated ||
                                    accountSessionState is AccountSessionState.SignOutFailed
                                ) {
                                    showSignOutAccountDialog = true
                                } else {
                                    onAccountSignInClick()
                                }
                            },
                            modifier = Modifier.testTag("profile_account_session_row")
                        )
                        if (accountSessionState is AccountSessionState.Authenticated) {
                            VaultDivider(modifier = Modifier.padding(horizontal = 16.dp))
                            ProfileMenuRow(
                                icon = Icons.AutoMirrored.Outlined.Logout,
                                title = "Sign Out of Account",
                                subtitle = "Clears session tokens only — keeps local vault & backups",
                                tint = VaultTheme.colors.warning,
                                onClick = { showSignOutAccountDialog = true },
                                modifier = Modifier.testTag("profile_sign_out_account_button")
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    VaultCard(
                        contentPadding = PaddingValues(vertical = 6.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        ProfileMenuRow(
                            icon = Icons.AutoMirrored.Outlined.Logout,
                            title = "Lock Vault Now",
                            subtitle = "Clears session decryption keys from memory immediately",
                            tint = VaultTheme.colors.error,
                            onClick = onLockNowClick,
                            modifier = Modifier.testTag("profile_logout_button")
                        )
                    }
                }
            }

            VaultBottomBar(
                activeDestination = VaultBottomDestination.PROFILE,
                onCredentialsClick = onCredentialsTabClick,
                onQuickAddClick = { showQuickAddSheet = true },
                onProfileClick = {},
                modifier = Modifier.align(Alignment.BottomCenter)
            )
        }
    }

    if (showQuickAddSheet) {
        VaultQuickAddSheet(
            onAddDocument = onAddDocumentClick,
            onAddCredential = onAddCredentialClick,
            onDismiss = { showQuickAddSheet = false }
        )
    }

    if (showProfilesSheet) {
        LocalProfilesSheet(
            profiles = profiles,
            activeProfileId = activeProfileId,
            onCreateNewProfileClick = {
                showProfilesSheet = false
                onCreateNewProfileClick()
            },
            onSwitchProfile = {
                showProfilesSheet = false
                onSwitchProfileClick(it)
            },
            onRequestDeleteProfile = { id ->
                profileToDelete = id
            },
            onDismiss = { showProfilesSheet = false }
        )
    }

    if (showChangeSecretSheet) {
        ChangeSecretSheet(
            onDismiss = { showChangeSecretSheet = false },
            onSubmit = { current, method, next, callback ->
                onChangeSecret(current, method, next) { ok, msg ->
                    callback(ok, msg)
                    if (ok) {
                        securityFeedback = msg
                        showChangeSecretSheet = false
                    }
                }
            }
        )
    }

    if (showAutoLockSheet) {
        AutoLockTimeoutSheet(
            selected = activeProfile?.autoLockTimeout ?: AutoLockTimeout.IMMEDIATELY,
            onSelect = {
                onSelectAutoLockTimeout(it)
                securityFeedback = "Auto-lock set to ${it.label}."
                showAutoLockSheet = false
            },
            onDismiss = { showAutoLockSheet = false }
        )
    }

    if (showRegenerateDialog) {
        AlertDialog(
            onDismissRequest = { showRegenerateDialog = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Regenerate recovery key?") },
            text = {
                Text("A new recovery key will be generated, encrypted, and verified before replacing your previous key. Once replaced, your old recovery key will no longer unlock this profile.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showRegenerateDialog = false
                        onRegenerateRecoveryKeyClick { err ->
                            securityFeedback = err
                        }
                    }
                ) {
                    Text("Generate New Key")
                }
            },
            dismissButton = {
                TextButton(onClick = { showRegenerateDialog = false }) { Text("Cancel") }
            }
        )
    }

    if (profileToDelete != null) {
        val target = profiles.firstOrNull { it.profileId == profileToDelete }
        AlertDialog(
            onDismissRequest = { profileToDelete = null },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Delete profile \"${target?.displayLabel.orEmpty()}\"?") },
            text = {
                Text("This permanently removes that profile's encryption envelopes, biometric key, and all encrypted documents and credentials scoped to it. Other profiles are unaffected.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val id = profileToDelete
                        profileToDelete = null
                        if (id != null) onDeleteProfile(id)
                    }
                ) {
                    Text("Delete", color = VaultTheme.colors.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { profileToDelete = null }) { Text("Cancel") }
            }
        )
    }

    if (showSecurityDialog) {
        AlertDialog(
            onDismissRequest = { showSecurityDialog = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Local Encryption Details") },
            text = {
                Text(
                    "Each profile owns an independent 256-bit Data Encryption Key (DEK) wrapped with:\n" +
                        "• PBKDF2-HMAC-SHA256 (210,000 iterations, random salt) + AES-256-GCM for your PIN or password\n" +
                        "• HKDF-SHA256 + AES-256-GCM for your 256-bit offline recovery key\n" +
                        "• Optional hardware-backed Android Keystore key gated by BIOMETRIC_STRONG\n\n" +
                        "No unrestricted legacy key is retained once setup completes. Local rate-limiting slows repeated guesses across restarts, though it cannot stop an attacker with root/physical access copying app storage.\n\n" +
                        VaultStorageNotices.DATA_LOSS_WARNING
                )
            },
            confirmButton = {
                TextButton(onClick = { showSecurityDialog = false }) { Text("Close") }
            }
        )
    }

    if (showSignOutAccountDialog) {
        AlertDialog(
            onDismissRequest = { showSignOutAccountDialog = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Sign out of account?") },
            text = {
                Text(
                    "This clears your encrypted account session tokens from memory and this device. " +
                        "Your local encrypted profiles, documents, credentials, recovery keys, and Google Drive backups will NOT be deleted."
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showSignOutAccountDialog = false
                        onAccountSignOutClick()
                    },
                    modifier = Modifier.testTag("confirm_sign_out_account_button")
                ) {
                    Text("Sign Out", color = VaultTheme.colors.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { showSignOutAccountDialog = false }) { Text("Cancel") }
            }
        )
    }

    if (showAboutDialog) {
        AlertDialog(
            onDismissRequest = { showAboutDialog = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("About KeyStack") },
            text = {
                Text("KeyStack Milestone 8 combines Supabase Email OTP account authentication (kept strictly separate from vault encryption) with hardware-bound local profile authentication, offline recovery keys, optional hardware biometric unlock, encrypted local document/credential vaults, and zero-plaintext encrypted Google Drive backups.")
            },
            confirmButton = {
                TextButton(onClick = { showAboutDialog = false }) { Text("Close") }
            }
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ChangeSecretSheet(
    onDismiss: () -> Unit,
    onSubmit: (
        currentSecret: String,
        newMethod: ProfileSecurityMethod,
        newSecret: String,
        onResult: (Boolean, String) -> Unit
    ) -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var currentSecret by remember { mutableStateOf("") }
    var newMethod by rememberSaveable { mutableStateOf(ProfileSecurityMethod.PIN) }
    var newSecret by remember { mutableStateOf("") }
    var confirmSecret by remember { mutableStateOf("") }
    var showText by rememberSaveable { mutableStateOf(false) }
    var errorText by remember { mutableStateOf<String?>(null) }
    var isSaving by remember { mutableStateOf(false) }

    ModalBottomSheet(
        onDismissRequest = {
            currentSecret = ""
            newSecret = ""
            confirmSecret = ""
            onDismiss()
        },
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
        shape = VaultShapes.LargeSurface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = VaultSpacing.Xl)
                .padding(bottom = VaultSpacing.Xxl),
            verticalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)
        ) {
            Text(
                text = "Change PIN or Password",
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            VaultTextField(
                value = currentSecret,
                onValueChange = {
                    currentSecret = it.take(64)
                    errorText = null
                },
                label = "Current PIN or Password",
                placeholder = "Verify current unlock secret",
                leadingIcon = Icons.Outlined.Lock,
                visualTransformation = if (showText) VisualTransformation.None else PasswordVisualTransformation(),
                trailing = {
                    IconButton(onClick = { showText = !showText }) {
                        Icon(
                            imageVector = if (showText) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                            contentDescription = if (showText) "Hide" else "Show"
                        )
                    }
                },
                inputTestTag = "change_secret_current_input"
            )
            Row(horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)) {
                FilterChip(
                    selected = newMethod == ProfileSecurityMethod.PIN,
                    onClick = {
                        newMethod = ProfileSecurityMethod.PIN
                        newSecret = ""
                        confirmSecret = ""
                        errorText = null
                    },
                    label = { Text("6-digit PIN") }
                )
                FilterChip(
                    selected = newMethod == ProfileSecurityMethod.PASSWORD,
                    onClick = {
                        newMethod = ProfileSecurityMethod.PASSWORD
                        newSecret = ""
                        confirmSecret = ""
                        errorText = null
                    },
                    label = { Text("Password") }
                )
            }
            VaultTextField(
                value = newSecret,
                onValueChange = {
                    newSecret = if (newMethod == ProfileSecurityMethod.PIN) {
                        it.filter { ch -> ch.isDigit() }.take(6)
                    } else it.take(64)
                    errorText = null
                },
                label = if (newMethod == ProfileSecurityMethod.PIN) "New 6-digit PIN" else "New Password",
                placeholder = if (newMethod == ProfileSecurityMethod.PIN) "6 digits" else "At least 8 characters",
                leadingIcon = Icons.Outlined.Lock,
                visualTransformation = if (showText) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = if (newMethod == ProfileSecurityMethod.PIN) KeyboardType.NumberPassword else KeyboardType.Password,
                    imeAction = ImeAction.Next
                ),
                inputTestTag = "change_secret_new_input"
            )
            VaultTextField(
                value = confirmSecret,
                onValueChange = {
                    confirmSecret = if (newMethod == ProfileSecurityMethod.PIN) {
                        it.filter { ch -> ch.isDigit() }.take(6)
                    } else it.take(64)
                    errorText = null
                },
                label = "Confirm New Secret",
                placeholder = "Re-enter",
                leadingIcon = Icons.Outlined.Lock,
                errorText = errorText,
                visualTransformation = if (showText) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = if (newMethod == ProfileSecurityMethod.PIN) KeyboardType.NumberPassword else KeyboardType.Password,
                    imeAction = ImeAction.Done
                ),
                inputTestTag = "change_secret_confirm_input"
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Xs))
            VaultButton(
                text = "Save New Unlock Method",
                loading = isSaving,
                onClick = {
                    val formatErr = if (newMethod == ProfileSecurityMethod.PIN) {
                        FormValidators.validatePin(newSecret)
                    } else {
                        FormValidators.validatePassword(newSecret)
                    }
                    when {
                        currentSecret.isEmpty() -> errorText = "Enter your current PIN or password."
                        formatErr != null -> errorText = formatErr
                        newSecret != confirmSecret -> errorText = "New entries do not match."
                        else -> {
                            isSaving = true
                            val cur = currentSecret
                            val nxt = newSecret
                            onSubmit(cur, newMethod, nxt) { ok, msg ->
                                isSaving = false
                                if (ok) {
                                    currentSecret = ""
                                    newSecret = ""
                                    confirmSecret = ""
                                } else {
                                    errorText = msg
                                }
                            }
                        }
                    }
                },
                height = 50.dp,
                modifier = Modifier.testTag("change_secret_submit_button")
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AutoLockTimeoutSheet(
    selected: AutoLockTimeout,
    onSelect: (AutoLockTimeout) -> Unit,
    onDismiss: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
        shape = VaultShapes.LargeSurface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = VaultSpacing.Xl)
                .padding(bottom = VaultSpacing.Xxl)
        ) {
            Text(
                text = "Auto-Lock Timeout",
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = "Locks your session and zeroes decryption keys after leaving the app.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Md))
            AutoLockTimeout.entries.forEach { option ->
                val active = option == selected
                Surface(
                    onClick = { onSelect(option) },
                    shape = RoundedCornerShape(14.dp),
                    color = if (active) VaultTheme.colors.accentSoftContainer else Color.Transparent,
                    border = BorderStroke(
                        1.dp,
                        if (active) MaterialTheme.colorScheme.primary else VaultTheme.colors.border
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 14.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = option.label,
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        if (active) {
                            Icon(
                                imageVector = Icons.Rounded.Check,
                                contentDescription = "Selected",
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LocalProfilesSheet(
    profiles: List<ProfileSecuritySummary>,
    activeProfileId: String,
    onCreateNewProfileClick: () -> Unit,
    onSwitchProfile: (String) -> Unit,
    onRequestDeleteProfile: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
        contentColor = MaterialTheme.colorScheme.onSurface,
        shape = VaultShapes.LargeSurface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = VaultSpacing.Xl)
                .padding(bottom = VaultSpacing.Xxl)
        ) {
            Text(
                text = "Isolated Local Profiles",
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = "Switching profiles locks the current vault immediately and requires unlocking the selected profile.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Md))

            profiles.forEach { profile ->
                val isActive = profile.profileId == activeProfileId
                Surface(
                    onClick = { onSwitchProfile(profile.profileId) },
                    shape = RoundedCornerShape(16.dp),
                    color = if (isActive) VaultTheme.colors.accentSoftContainer else Color.Transparent,
                    border = BorderStroke(
                        1.dp,
                        if (isActive) MaterialTheme.colorScheme.primary else VaultTheme.colors.border
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp)
                        .testTag("profile_row_${profile.profileId}")
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                            Icon(
                                imageVector = Icons.Outlined.PersonOutline,
                                contentDescription = null,
                                tint = if (isActive) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(20.dp)
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Column {
                                Text(
                                    text = profile.displayLabel,
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = if (profile.isSecurityConfigured) {
                                        if (profile.securityMethod == ProfileSecurityMethod.PIN) "PIN protected" else "Password protected"
                                    } else {
                                        "Needs security setup"
                                    },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            if (isActive) {
                                Icon(
                                    imageVector = Icons.Rounded.Check,
                                    contentDescription = "Active profile",
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(20.dp)
                                )
                            }
                            if (profiles.size > 1) {
                                IconButton(onClick = { onRequestDeleteProfile(profile.profileId) }) {
                                    Icon(
                                        imageVector = Icons.Outlined.DeleteOutline,
                                        contentDescription = "Delete profile ${profile.displayLabel}",
                                        tint = VaultTheme.colors.error,
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(VaultSpacing.Lg))
            VaultButton(
                text = "Create New Secured Profile",
                leadingIcon = Icons.Outlined.Add,
                onClick = onCreateNewProfileClick,
                height = 50.dp,
                modifier = Modifier.testTag("create_profile_submit_button")
            )
        }
    }
}

@Composable
private fun ProfileMenuRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tint: Color = MaterialTheme.colorScheme.primary
) {
    Surface(
        onClick = onClick,
        color = Color.Transparent,
        modifier = modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            VaultSquircleIcon(
                icon = icon,
                size = 42.dp,
                iconSize = 20.dp,
                tint = tint,
                containerColor = tint.copy(alpha = 0.14f),
                borderColor = Color.Transparent
            )
            Spacer(modifier = Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp)
            )
        }
    }
}
