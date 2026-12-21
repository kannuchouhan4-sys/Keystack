package com.example.ui.screens.login

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.CloudDownload
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.PersonAddAlt1
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.example.auth.AccountSessionState
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.ProfileSecuritySummary
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultOutlinedButton
import com.example.ui.components.VaultProfileAvatar
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme

/**
 * Local profile selection screen populated directly from Room encrypted profiles.
 * Selecting a profile locks any previously unlocked profile and opens unlock/migration.
 */
@Composable
fun ProfileSelectionScreen(
    profiles: List<ProfileSecuritySummary>,
    activeProfileId: String,
    accountSessionState: AccountSessionState = AccountSessionState.SignedOut,
    onAccountSignOutClick: () -> Unit = {},
    onSelectProfile: (String) -> Unit,
    onContinueClick: (String) -> Unit,
    onCreateNewProfileClick: () -> Unit,
    onRestoreFromDriveClick: () -> Unit = {},
    onBackClick: () -> Unit
) {
    val selectedId = if (profiles.any { it.profileId == activeProfileId }) {
        activeProfileId
    } else {
        profiles.firstOrNull()?.profileId.orEmpty()
    }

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
                title = "Select Profile",
                onBackClick = onBackClick,
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 520.dp)
            )

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .widthIn(max = 480.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(vertical = VaultSpacing.Lg),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "Choose your vault",
                        style = MaterialTheme.typography.headlineLarge,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                    Text(
                        text = "Each profile is isolated with its own encrypted key and unlock secret.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (accountSessionState is AccountSessionState.Authenticated) {
                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                        Surface(
                            shape = VaultShapes.Card,
                            color = VaultTheme.colors.glassFill,
                            border = BorderStroke(1.dp, VaultTheme.colors.border),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(start = 14.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = accountSessionState.user.email,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Text(
                                        text = when {
                                            accountSessionState.isOffline -> "Offline · Local vaults available"
                                            accountSessionState.user.emailVerified -> "Account verified · Local unlock required"
                                            else -> "Account connected · Local unlock required"
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (accountSessionState.isOffline) {
                                            VaultTheme.colors.warning
                                        } else {
                                            VaultTheme.colors.success
                                        }
                                    )
                                }
                                TextButton(
                                    onClick = onAccountSignOutClick,
                                    modifier = Modifier.testTag("profile_selection_sign_out_button")
                                ) {
                                    Text("Sign out")
                                }
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                if (profiles.isNotEmpty()) {
                    Column(verticalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)) {
                        profiles.forEach { profile ->
                            RealProfileSelectCard(
                                profile = profile,
                                selected = selectedId == profile.profileId,
                                onClick = { onSelectProfile(profile.profileId) }
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                    VaultButton(
                        text = "Unlock Selected Profile",
                        enabled = selectedId.isNotBlank(),
                        onClick = { onContinueClick(selectedId) },
                        showArrow = true,
                        modifier = Modifier.testTag("profile_select_continue_button")
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))

                    VaultOutlinedButton(
                        text = "Create New Profile",
                        leadingIcon = Icons.Outlined.Add,
                        height = 48.dp,
                        onClick = onCreateNewProfileClick,
                        modifier = Modifier.testTag("profile_select_create_button")
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))

                    TextButton(
                        onClick = onRestoreFromDriveClick,
                        modifier = Modifier.testTag("profile_select_restore_drive_button")
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.CloudDownload,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Restore from Google Drive")
                    }
                } else {
                    VaultGlassSurface(
                        modifier = Modifier.fillMaxWidth(),
                        contentPadding = PaddingValues(VaultSpacing.Xl)
                    ) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            VaultSquircleIcon(
                                icon = Icons.Outlined.PersonAddAlt1,
                                size = 64.dp,
                                iconSize = 28.dp
                            )
                            Spacer(modifier = Modifier.height(VaultSpacing.Lg))
                            Text(
                                text = "No local profiles yet",
                                style = MaterialTheme.typography.headlineMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                                textAlign = TextAlign.Center
                            )
                            Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                            Text(
                                text = "Create your first KeyStack profile to encrypt documents and credentials on this device.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))
                    VaultButton(
                        text = "Create Profile",
                        onClick = onCreateNewProfileClick,
                        showArrow = true,
                        modifier = Modifier.testTag("profile_select_create_empty_button")
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                    TextButton(
                        onClick = onRestoreFromDriveClick,
                        modifier = Modifier.testTag("profile_select_restore_drive_empty_button")
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.CloudDownload,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Restore from Google Drive")
                    }
                }
            }
        }
    }
}

@Composable
private fun RealProfileSelectCard(
    profile: ProfileSecuritySummary,
    selected: Boolean,
    onClick: () -> Unit
) {
    val borderColor by animateColorAsState(
        targetValue = if (selected) MaterialTheme.colorScheme.primary else VaultTheme.colors.border,
        animationSpec = tween(if (VaultTheme.isReducedMotion) 0 else 180),
        label = "profile_border"
    )
    val bgColor by animateColorAsState(
        targetValue = if (selected) VaultTheme.colors.accentSoftContainer else VaultTheme.colors.glassFill,
        animationSpec = tween(if (VaultTheme.isReducedMotion) 0 else 180),
        label = "profile_bg"
    )
    val subtitle = buildString {
        if (!profile.isSecurityConfigured) {
            append("Security setup required")
        } else {
            append(if (profile.securityMethod == ProfileSecurityMethod.PIN) "6-digit PIN" else "Password")
            append(" · Locked")
            if (!profile.recoveryVerified) append(" · Backup pending")
        }
    }

    Surface(
        shape = VaultShapes.Card,
        color = bgColor,
        border = BorderStroke(if (selected) 1.5.dp else 1.dp, borderColor),
        modifier = Modifier
            .fillMaxWidth()
            .clip(VaultShapes.Card)
            .clickable(onClick = onClick)
            .testTag("profile_select_card_${profile.profileId}")
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            VaultProfileAvatar(
                photoUri = null,
                cameraBitmap = null,
                initials = profile.initials,
                size = 52.dp
            )
            Spacer(modifier = Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = profile.displayLabel,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(2.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(
                        imageVector = if (profile.biometricEnabled) {
                            Icons.Outlined.Fingerprint
                        } else {
                            Icons.Outlined.Lock
                        },
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(14.dp)
                    )
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (!profile.isSecurityConfigured) {
                            VaultTheme.colors.warning
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        }
                    )
                }
            }
            if (selected) {
                Icon(
                    imageVector = Icons.Rounded.CheckCircle,
                    contentDescription = "Selected",
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(22.dp)
                )
            }
        }
    }
}
