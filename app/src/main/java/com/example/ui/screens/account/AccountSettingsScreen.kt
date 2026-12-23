package com.example.ui.screens.account

import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.material.icons.automirrored.outlined.Logout
import androidx.compose.material.icons.outlined.CloudOff
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Email
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.MarkEmailRead
import androidx.compose.material.icons.outlined.PersonOutline
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.unit.dp
import com.example.auth.AccountSessionState
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultCard
import com.example.ui.components.VaultDivider
import com.example.ui.components.VaultIntegrationBanner
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultTopBar
import com.example.ui.screens.profile.ProfileMenuRow
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.AuthUiState

/**
 * Real Supabase Auth account settings screen (Milestone 9).
 *
 * SECURITY:
 * - Strictly separate from local vault locking, encryption keys, and deletion.
 * - Never fakes account deletion or password reset.
 */
@Composable
fun AccountSettingsScreen(
    uiState: AuthUiState,
    onBackClick: () -> Unit,
    onRefreshClick: () -> Unit,
    onChangeEmailClick: () -> Unit,
    onSignInClick: () -> Unit,
    onSignOutConfirm: () -> Unit
) {
    var showSignOutDialog by remember { mutableStateOf(false) }
    val session = uiState.sessionState
    val authenticated = session as? AccountSessionState.Authenticated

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
                title = "Account Settings",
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
                Spacer(modifier = Modifier.height(VaultSpacing.Xs))

                // Current account summary card
                VaultCard(modifier = Modifier.fillMaxWidth()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        VaultSquircleIcon(
                            icon = when {
                                authenticated?.isOffline == true -> Icons.Outlined.CloudOff
                                authenticated?.user?.emailVerified == true -> Icons.Outlined.MarkEmailRead
                                else -> Icons.Outlined.PersonOutline
                            },
                            size = 48.dp,
                            iconSize = 22.dp,
                            tint = when {
                                authenticated?.isOffline == true -> VaultTheme.colors.warning
                                authenticated?.user?.emailVerified == true -> VaultTheme.colors.success
                                else -> MaterialTheme.colorScheme.primary
                            },
                            containerColor = when {
                                authenticated?.isOffline == true -> VaultTheme.colors.warning.copy(alpha = 0.14f)
                                authenticated?.user?.emailVerified == true -> VaultTheme.colors.success.copy(alpha = 0.14f)
                                else -> MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
                            },
                            borderColor = Color.Transparent
                        )
                        Spacer(modifier = Modifier.width(14.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = when (session) {
                                    is AccountSessionState.Authenticated -> session.user.email
                                    is AccountSessionState.SessionExpired -> "Session Expired"
                                    is AccountSessionState.SignOutFailed -> "Sign-out Incomplete"
                                    AccountSessionState.Restoring -> "Checking Session..."
                                    AccountSessionState.SignedOut -> "Not Signed In"
                                },
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = when (session) {
                                    is AccountSessionState.Authenticated -> when {
                                        session.isOffline -> "Offline — showing cached account status. Local vaults remain usable."
                                        session.user.emailVerified -> "Email verified · Online session active"
                                        else -> "Email verification pending · Online session active"
                                    }
                                    is AccountSessionState.SessionExpired -> session.message
                                    is AccountSessionState.SignOutFailed -> session.message
                                    AccountSessionState.Restoring -> "Restoring encrypted account session"
                                    AccountSessionState.SignedOut -> "Sign in with email OTP without affecting local vault keys"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = when {
                                    session is AccountSessionState.Authenticated && session.isOffline -> VaultTheme.colors.warning
                                    session is AccountSessionState.SignOutFailed -> VaultTheme.colors.error
                                    session is AccountSessionState.SessionExpired -> VaultTheme.colors.warning
                                    session is AccountSessionState.Authenticated && session.user.emailVerified -> VaultTheme.colors.success
                                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                                }
                            )
                        }
                    }

                    if (!uiState.isConfigured) {
                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                        Text(
                            text = "Supabase Auth is not configured in this build. Local encrypted vaults remain fully functional offline.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                val reducedMotion = VaultTheme.isReducedMotion
                AnimatedVisibility(
                    visible = uiState.accountBanner != null,
                    enter = VaultMotion.bannerEnter(reducedMotion),
                    exit = VaultMotion.bannerExit(reducedMotion)
                ) {
                    uiState.accountBanner?.let { banner ->
                        VaultIntegrationBanner(
                            banner = banner,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }

                if (authenticated != null) {
                    VaultCard(
                        contentPadding = PaddingValues(vertical = 6.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            VaultSquircleIcon(
                                icon = Icons.Outlined.VerifiedUser,
                                size = 40.dp,
                                iconSize = 20.dp,
                                tint = MaterialTheme.colorScheme.primary,
                                containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                                borderColor = Color.Transparent
                            )
                            Spacer(modifier = Modifier.width(14.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Verification Status",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = if (authenticated.user.emailVerified) {
                                        "Confirmed by Supabase Auth"
                                    } else {
                                        "Pending verification"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }

                        VaultDivider(modifier = Modifier.padding(horizontal = 16.dp))

                        ProfileMenuRow(
                            icon = Icons.Outlined.Refresh,
                            title = if (uiState.accountRefreshing) "Refreshing Account..." else "Refresh Account Info",
                            subtitle = "Fetch latest verification status from Supabase",
                            onClick = { if (!uiState.accountRefreshing) onRefreshClick() },
                            modifier = Modifier.testTag("account_refresh_button")
                        )

                        VaultDivider(modifier = Modifier.padding(horizontal = 16.dp))

                        ProfileMenuRow(
                            icon = Icons.Outlined.Email,
                            title = "Change Email Address",
                            subtitle = "Requires OTP verification before email updates",
                            onClick = onChangeEmailClick,
                            modifier = Modifier.testTag("account_change_email_button")
                        )
                    }

                    // Honest statement for unsupported client-side operations
                    VaultCard(
                        contentPadding = PaddingValues(vertical = 6.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            VaultSquircleIcon(
                                icon = Icons.Outlined.DeleteOutline,
                                size = 40.dp,
                                iconSize = 20.dp,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                                borderColor = Color.Transparent
                            )
                            Spacer(modifier = Modifier.width(14.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Account Deletion (Unavailable)",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = "Deleting a Supabase Auth account requires a privileged server-side endpoint, which is not configured in this app.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }

                    VaultCard(
                        contentPadding = PaddingValues(vertical = 6.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        ProfileMenuRow(
                            icon = Icons.AutoMirrored.Outlined.Logout,
                            title = if (uiState.signOutLoading) "Signing Out..." else "Sign Out of Account",
                            subtitle = "Clears session tokens only — keeps local vaults & backups",
                            tint = VaultTheme.colors.warning,
                            onClick = { if (!uiState.signOutLoading) showSignOutDialog = true },
                            modifier = Modifier.testTag("account_sign_out_button")
                        )
                    }
                } else {
                    if (session is AccountSessionState.SignOutFailed) {
                        VaultButton(
                            text = if (uiState.signOutLoading) "Retrying..." else "Retry Clearing Session",
                            onClick = { showSignOutDialog = true },
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("account_retry_sign_out_button")
                        )
                    }
                    VaultButton(
                        text = "Sign In with Email OTP",
                        onClick = onSignInClick,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("account_sign_in_button")
                    )
                }

                // Separation guarantee note
                VaultCard(modifier = Modifier.fillMaxWidth()) {
                    Row(verticalAlignment = Alignment.Top) {
                        VaultSquircleIcon(
                            icon = Icons.Outlined.Info,
                            size = 36.dp,
                            iconSize = 18.dp,
                            tint = MaterialTheme.colorScheme.primary,
                            containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                            borderColor = Color.Transparent
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Text(
                            text = "Your account session is strictly separate from local vault encryption. Signing out or losing your session never locks, resets, or deletes local encrypted profiles.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                if (uiState.accountRefreshing) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.Center
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))
            }
        }
    }

    if (showSignOutDialog) {
        AlertDialog(
            onDismissRequest = { showSignOutDialog = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Sign out of account?") },
            text = {
                Text("This clears your Supabase account session tokens from this device. Your local encrypted vault profiles, documents, credentials, recovery keys, and backups will NOT be deleted.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showSignOutDialog = false
                        onSignOutConfirm()
                    },
                    modifier = Modifier.testTag("account_confirm_sign_out_button")
                ) {
                    Text("Sign Out", color = VaultTheme.colors.warning)
                }
            },
            dismissButton = {
                TextButton(onClick = { showSignOutDialog = false }) { Text("Cancel") }
            }
        )
    }
}
