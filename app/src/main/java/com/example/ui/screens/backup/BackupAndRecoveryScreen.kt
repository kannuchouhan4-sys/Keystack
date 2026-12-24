package com.example.ui.screens.backup

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.view.WindowManager
import androidx.core.content.ContextCompat
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CloudDone
import androidx.compose.material.icons.outlined.CloudDownload
import androidx.compose.material.icons.outlined.CloudOff
import androidx.compose.material.icons.outlined.CloudUpload
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.NotificationsActive
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Restore
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.backup.BackupJobStatus
import com.example.backup.BackupProfileStateSummary
import com.example.backup.BackupSchedule
import com.example.backup.BackupStatus
import com.example.backup.BackupVersionSummary
import com.example.backup.DriveConnectionState
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.validation.FormValidators
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultCard
import com.example.ui.components.VaultDivider
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultOutlinedButton
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.BackupUiState
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Encrypted Google Drive Backup & Recovery screen (Milestone 7).
 *
 * Supports both:
 * - Authenticated vault management (opened from Profile Settings): connect/disconnect Drive,
 *   manual backup, automatic schedule (`Manual only`, `Daily`, `Weekly`), version history,
 *   delete with confirmation, and same-device restore.
 * - New-device restore (opened from Welcome / Profile Selection with zero local profiles):
 *   authorize Google Drive with `drive.appdata`, inspect all KeyStack backups, verify recovery
 *   key first, and create a fresh local PIN/password envelope.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun BackupAndRecoveryScreen(
    uiState: BackupUiState,
    activeProfileId: String?,
    existingProfileIds: Set<String>,
    isNewDeviceMode: Boolean,
    onConnectClick: () -> Unit,
    onConsumeConsentIntent: () -> Unit,
    onAuthResolutionResult: (Intent?) -> Unit,
    onDisconnectClick: () -> Unit,
    onRefreshBackupsClick: () -> Unit,
    onBackupNowClick: () -> Unit,
    onSelectSchedule: (BackupSchedule) -> Unit,
    onDeleteBackupClick: (BackupVersionSummary) -> Unit,
    onRestoreSubmit: (
        summary: BackupVersionSummary,
        recoveryKey: String,
        newMethod: ProfileSecurityMethod,
        newSecret: String,
        allowOverwriteExisting: Boolean,
        onError: (String) -> Unit
    ) -> Unit,
    onDismissMessages: () -> Unit,
    onBackClick: () -> Unit
) {
    val context = LocalContext.current
    var selectedRestoreBackup by remember { mutableStateOf<BackupVersionSummary?>(null) }
    var backupToDelete by remember { mutableStateOf<BackupVersionSummary?>(null) }
    var hasNotificationPermission by remember {
        mutableStateOf(
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS
                ) == PackageManager.PERMISSION_GRANTED
            } else {
                true
            }
        )
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasNotificationPermission = granted
    }

    val consentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartIntentSenderForResult()
    ) { result ->
        onAuthResolutionResult(result.data)
    }

    LaunchedEffect(uiState.pendingConsentIntent) {
        val pending = uiState.pendingConsentIntent ?: return@LaunchedEffect
        onConsumeConsentIntent()
        val request = IntentSenderRequest.Builder(pending.intentSender).build()
        consentLauncher.launch(request)
    }

    val durableState = uiState.profileBackupState
    val effectiveSchedule = durableState?.schedule ?: uiState.preferences.schedule
    val isConnected = uiState.connectionState is DriveConnectionState.Connected
    val hasBlockingRecovery = uiState.hasBlockingRestoreRecovery
    val verifiedCountForActive = remember(uiState.backups, activeProfileId) {
        uiState.backups.count {
            it.status == BackupStatus.VERIFIED &&
                (activeProfileId.isNullOrBlank() || it.profileId == activeProfileId)
        }
    }

    VaultBackground {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
                .padding(horizontal = VaultSpacing.Lg),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            VaultTopBar(
                title = if (isNewDeviceMode) "Restore from Drive" else "Backup & Recovery",
                onBackClick = onBackClick,
                modifier = Modifier.widthIn(max = 640.dp),
                trailing = if (isConnected) {
                    {
                        IconButton(
                            onClick = onRefreshBackupsClick,
                            enabled = !uiState.isLoadingBackups && !uiState.progress.isRunning,
                            modifier = Modifier.testTag("backup_refresh_button")
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Refresh,
                                contentDescription = "Refresh backup list",
                                tint = MaterialTheme.colorScheme.onBackground
                            )
                        }
                    }
                } else {
                    null
                }
            )

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 640.dp)
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    .padding(top = VaultSpacing.Sm, bottom = VaultSpacing.Xxl)
                    .animateContentSize(),
                verticalArrangement = Arrangement.spacedBy(VaultSpacing.Md)
            ) {
                // Non-dismissible blocking recovery warning (strictly non-sensitive text)
                if (hasBlockingRecovery) {
                    val durabilityNote = uiState.restoreRecoveryIssues.any { it.durabilityUncertain }
                    BlockingRecoveryBanner(
                        message = if (durabilityNote) {
                            "Encrypted vault recovery is pending and storage durability could not be confirmed. " +
                                "Your encrypted files have been preserved untouched. Backup and restore are paused until recovery completes."
                        } else {
                            "Encrypted vault recovery is pending after an interrupted restore. " +
                                "Your encrypted files have been preserved untouched. Backup and restore are paused until recovery completes."
                        }
                    )
                }

                // Status / error banners
                uiState.errorMessage?.let { msg ->
                    FeedbackBanner(
                        message = msg,
                        isError = true,
                        onDismiss = onDismissMessages,
                        testTag = "backup_error_banner"
                    )
                }
                if (!hasBlockingRecovery) {
                    uiState.bannerMessage?.let { msg ->
                        FeedbackBanner(
                            message = msg,
                            isError = false,
                            onDismiss = onDismissMessages,
                            testTag = "backup_status_banner"
                        )
                    }
                }

                // 1. Google Drive Connection Card
                DriveConnectionCard(
                    state = uiState.connectionState,
                    onConnectClick = onConnectClick,
                    onDisconnectClick = onDisconnectClick
                )

                // 2. Progress Indicator (visible during backup or restore)
                if (uiState.progress.isRunning) {
                    BackupProgressCard(
                        stageLabel = uiState.progress.stage.label,
                        completedObjects = uiState.progress.completedObjects,
                        totalObjects = uiState.progress.totalObjects,
                        transferredBytes = uiState.progress.transferredBytes,
                        totalBytes = uiState.progress.totalBytes,
                        fraction = uiState.progress.fraction
                    )
                }

                // 3. Durable Status & Manual Backup Controls (only when unlocked inside active vault)
                if (!isNewDeviceMode && !activeProfileId.isNullOrBlank()) {
                    DurableBackupStatusCard(
                        profileState = durableState,
                        fallbackLastSuccessMillis = uiState.preferences.lastBackupAtMillis,
                        fallbackDocCount = uiState.preferences.lastBackupDocCount,
                        fallbackCredCount = uiState.preferences.lastBackupCredCount,
                        fallbackSizeBytes = uiState.preferences.lastBackupSizeBytes,
                        isConnected = isConnected,
                        isRunning = uiState.progress.isRunning,
                        isBackupBlocked = hasBlockingRecovery,
                        onBackupNowClick = onBackupNowClick,
                        onConnectClick = onConnectClick
                    )

                    // 4. Automatic Backup Schedule Card
                    VaultCard(
                        modifier = Modifier.fillMaxWidth(),
                        contentPadding = PaddingValues(VaultSpacing.Lg)
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Schedule,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(20.dp)
                                )
                                Text(
                                    text = "Automatic Backup Schedule",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                            }
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Sm),
                                verticalArrangement = Arrangement.spacedBy(VaultSpacing.Xs)
                            ) {
                                BackupSchedule.entries.forEach { option ->
                                    FilterChip(
                                        selected = effectiveSchedule == option,
                                        onClick = { onSelectSchedule(option) },
                                        label = { Text(option.label) },
                                        modifier = Modifier.testTag("backup_schedule_${option.storageKey.lowercase()}")
                                    )
                                }
                            }
                            Text(
                                text = effectiveSchedule.description +
                                    " Keeps your latest ${uiState.preferences.retentionCount} verified versions. " +
                                    "Your vault encryption key stays strictly in memory and locks when the process stops, so Android may defer scheduled runs until you unlock or reopen KeyStack.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )

                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                                effectiveSchedule != BackupSchedule.MANUAL_ONLY &&
                                !hasNotificationPermission
                            ) {
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.08f),
                                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.25f)),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = 12.dp, vertical = 10.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                                    ) {
                                        Icon(
                                            imageVector = Icons.Outlined.NotificationsActive,
                                            contentDescription = null,
                                            tint = MaterialTheme.colorScheme.primary,
                                            modifier = Modifier.size(20.dp)
                                        )
                                        Text(
                                            text = "Allow notifications to get alerted if a scheduled backup needs unlock or sign-in.",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurface,
                                            modifier = Modifier.weight(1f)
                                        )
                                        TextButton(
                                            onClick = {
                                                notificationPermissionLauncher.launch(
                                                    Manifest.permission.POST_NOTIFICATIONS
                                                )
                                            },
                                            modifier = Modifier.testTag("backup_enable_notifications_button")
                                        ) {
                                            Text("Allow")
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // 5. Version History / Available Backups Card
                VaultCard(
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(VaultSpacing.Lg)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.History,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(20.dp)
                                )
                                Text(
                                    text = if (isNewDeviceMode) "Available Cloud Backups" else "Backup Version History",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                            }
                            if (uiState.isLoadingBackups) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    strokeWidth = 2.dp
                                )
                            }
                        }

                        when {
                            !isConnected -> {
                                Text(
                                    text = "Connect your Google account to view encrypted backups stored in Google Drive's private app data folder.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            uiState.backups.isEmpty() && !uiState.isLoadingBackups -> {
                                Text(
                                    text = if (isNewDeviceMode) {
                                        "No KeyStack backups were found in this Google account's private app data folder."
                                    } else {
                                        "No backup versions yet. Tap Backup Now to create your first verified snapshot."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            else -> {
                                uiState.backups.forEachIndexed { index, summary ->
                                    if (index > 0) {
                                        VaultDivider()
                                    }
                                    val isLastVerified = summary.status == BackupStatus.VERIFIED &&
                                        uiState.backups.count {
                                            it.status == BackupStatus.VERIFIED && it.profileId == summary.profileId
                                        } <= 1
                                    BackupVersionRow(
                                        summary = summary,
                                        enabled = !uiState.progress.isRunning && !hasBlockingRecovery,
                                        canDelete = !isLastVerified,
                                        showProfileTag = isNewDeviceMode,
                                        onRestoreClick = { selectedRestoreBackup = summary },
                                        onDeleteClick = { backupToDelete = summary }
                                    )
                                }
                                if (verifiedCountForActive == 1 && !isNewDeviceMode) {
                                    Text(
                                        text = "Retention protection keeps your last verified backup from accidental deletion.",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = VaultTheme.colors.textMuted
                                    )
                                }
                            }
                        }
                    }
                }

                // 6. Zero-Plaintext Encryption Transparency Card
                VaultGlassSurface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = VaultShapes.Card,
                    contentPadding = PaddingValues(VaultSpacing.Md)
                ) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Shield,
                            contentDescription = null,
                            tint = VaultTheme.colors.success,
                            modifier = Modifier
                                .padding(top = 2.dp)
                                .size(20.dp)
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                text = "Zero-Plaintext & Device-Key Safe",
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "Only AES-256-GCM encrypted files, encrypted metadata, encrypted credentials, SHA-256 checksums, and your portable recovery-key envelope are uploaded to the hidden drive.appdata folder.\n\n" +
                                    "Your PIN/password, recovery key, device Android Keystore keys, hardware PIN envelope, and biometric keys never leave this device.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }
    }

    // Delete confirmation dialog
    backupToDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { backupToDelete = null },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Delete backup version?") },
            text = {
                Text(
                    "This permanently deletes the encrypted snapshot from ${formatBackupDate(target.createdAtMillis)} " +
                        "(${formatBytes(target.totalSizeBytes)}) from Google Drive. Your local vault is unaffected."
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        backupToDelete = null
                        onDeleteBackupClick(target)
                    },
                    modifier = Modifier.testTag("backup_delete_confirm_button")
                ) {
                    Text("Delete", color = VaultTheme.colors.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { backupToDelete = null }) { Text("Cancel") }
            }
        )
    }

    // Secure restore modal bottom sheet (FLAG_SECURE enabled)
    selectedRestoreBackup?.let { target ->
        val profileAlreadyExists = existingProfileIds.contains(target.profileId)
        RestoreBackupSheet(
            summary = target,
            profileAlreadyExists = profileAlreadyExists,
            isRunning = uiState.progress.isRunning,
            onDismiss = {
                if (!uiState.progress.isRunning) {
                    selectedRestoreBackup = null
                }
            },
            onSubmit = { recoveryKey, method, newSecret, allowOverwrite, onErr ->
                onRestoreSubmit(target, recoveryKey, method, newSecret, allowOverwrite) { errMsg ->
                    onErr(errMsg)
                }
            }
        )
    }
}

@Composable
private fun DriveConnectionCard(
    state: DriveConnectionState,
    onConnectClick: () -> Unit,
    onDisconnectClick: () -> Unit
) {
    VaultGlassSurface(
        modifier = Modifier.fillMaxWidth(),
        shape = VaultShapes.Card,
        contentPadding = PaddingValues(VaultSpacing.Lg)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                val (icon, tint, title, subtitle) = when (state) {
                    DriveConnectionState.Disconnected -> Quadruple(
                        Icons.Outlined.CloudOff,
                        MaterialTheme.colorScheme.onSurfaceVariant,
                        "Google Drive Not Connected",
                        "Uses narrow drive.appdata scope only — cannot access your personal Drive files."
                    )
                    DriveConnectionState.Connecting -> Quadruple(
                        Icons.Outlined.CloudUpload,
                        MaterialTheme.colorScheme.primary,
                        "Connecting to Google Drive…",
                        "Waiting for Google authorization."
                    )
                    is DriveConnectionState.Connected -> {
                        val acctLabel = state.account?.emailAddress?.ifBlank { null }
                            ?: state.account?.displayName?.ifBlank { null }
                            ?: "Authorized account"
                        Quadruple(
                            Icons.Outlined.CloudDone,
                            VaultTheme.colors.success,
                            "Google Drive Connected",
                            "$acctLabel · Scope: appDataFolder (private)"
                        )
                    }
                    is DriveConnectionState.NeedsReauth -> Quadruple(
                        Icons.Outlined.WarningAmber,
                        VaultTheme.colors.warning,
                        "Authorization Expired",
                        state.reason
                    )
                }

                VaultSquircleIcon(
                    icon = icon,
                    size = 46.dp,
                    iconSize = 22.dp,
                    tint = tint,
                    containerColor = tint.copy(alpha = 0.14f),
                    borderColor = Color.Transparent
                )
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
            }

            when (state) {
                is DriveConnectionState.Connected -> {
                    VaultOutlinedButton(
                        text = "Disconnect Google Drive",
                        leadingIcon = Icons.Outlined.CloudOff,
                        height = 48.dp,
                        onClick = onDisconnectClick,
                        modifier = Modifier.testTag("backup_disconnect_button")
                    )
                }
                DriveConnectionState.Connecting -> {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
                DriveConnectionState.Disconnected,
                is DriveConnectionState.NeedsReauth -> {
                    VaultButton(
                        text = if (state is DriveConnectionState.NeedsReauth) {
                            "Reconnect Google Drive"
                        } else {
                            "Connect Google Drive"
                        },
                        leadingIcon = Icons.Outlined.CloudDone,
                        height = 48.dp,
                        onClick = onConnectClick,
                        modifier = Modifier.testTag("backup_connect_button")
                    )
                }
            }
        }
    }
}

@Composable
private fun DurableBackupStatusCard(
    profileState: BackupProfileStateSummary?,
    fallbackLastSuccessMillis: Long?,
    fallbackDocCount: Int,
    fallbackCredCount: Int,
    fallbackSizeBytes: Long,
    isConnected: Boolean,
    isRunning: Boolean,
    isBackupBlocked: Boolean,
    onBackupNowClick: () -> Unit,
    onConnectClick: () -> Unit
) {
    val jobStatus = profileState?.status ?: BackupJobStatus.IDLE
    val statusColor = when (jobStatus) {
        BackupJobStatus.SUCCESS -> VaultTheme.colors.success
        BackupJobStatus.RUNNING,
        BackupJobStatus.SCHEDULED -> MaterialTheme.colorScheme.primary
        BackupJobStatus.WAITING_FOR_NETWORK,
        BackupJobStatus.WAITING_FOR_UNLOCK,
        BackupJobStatus.RETRY_PENDING,
        BackupJobStatus.NEEDS_REAUTHENTICATION -> VaultTheme.colors.warning
        BackupJobStatus.FAILED -> VaultTheme.colors.error
        BackupJobStatus.IDLE -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    val lastSuccessMillis = profileState?.lastSuccessfulBackupAtMillis ?: fallbackLastSuccessMillis
    val lastAttemptedMillis = profileState?.lastAttemptedAtMillis
    val scheduleLabel = when (val s = profileState?.schedule ?: BackupSchedule.MANUAL_ONLY) {
        BackupSchedule.MANUAL_ONLY -> "Disabled (Manual only)"
        BackupSchedule.DAILY -> "Enabled (${s.label})"
        BackupSchedule.WEEKLY -> "Enabled (${s.label})"
    }

    VaultCard(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("backup_durable_status_card"),
        contentPadding = PaddingValues(VaultSpacing.Lg)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                VaultSquircleIcon(
                    icon = Icons.Outlined.CloudUpload,
                    size = 44.dp,
                    iconSize = 22.dp,
                    tint = MaterialTheme.colorScheme.primary,
                    containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                    borderColor = Color.Transparent
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Encrypted Cloud Backup",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = "Automatic backup: $scheduleLabel",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = statusColor.copy(alpha = 0.14f),
                    border = BorderStroke(1.dp, statusColor.copy(alpha = 0.4f)),
                    modifier = Modifier.testTag("backup_durable_status_badge")
                ) {
                    Text(
                        text = jobStatus.displayLabel,
                        style = MaterialTheme.typography.labelSmall,
                        color = statusColor,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                    )
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = if (lastSuccessMillis != null) {
                        val sizePart = if (fallbackSizeBytes > 0L || fallbackDocCount > 0 || fallbackCredCount > 0) {
                            " · $fallbackDocCount docs, $fallbackCredCount creds · ${formatBytes(fallbackSizeBytes)}"
                        } else {
                            ""
                        }
                        "Last successful backup: ${formatBackupDate(lastSuccessMillis)}$sizePart"
                    } else {
                        "Last successful backup: None yet"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = if (lastAttemptedMillis != null) {
                        "Last attempted backup: ${formatBackupDate(lastAttemptedMillis)}"
                    } else {
                        "Last attempted backup: Never"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            val detailMessage = profileState?.lastErrorMessage
            if (!detailMessage.isNullOrBlank() &&
                jobStatus != BackupJobStatus.SUCCESS &&
                jobStatus != BackupJobStatus.IDLE
            ) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = statusColor.copy(alpha = 0.10f),
                    border = BorderStroke(1.dp, statusColor.copy(alpha = 0.30f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = detailMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                    )
                }
            }

            if (profileState?.requiresReauth == true && !isConnected) {
                VaultOutlinedButton(
                    text = "Reconnect Google Drive",
                    leadingIcon = Icons.Outlined.CloudDone,
                    height = 48.dp,
                    onClick = onConnectClick,
                    modifier = Modifier.testTag("backup_status_reconnect_button")
                )
            }

            VaultButton(
                text = if (isConnected) "Backup Now" else "Connect Drive to Back Up",
                leadingIcon = if (isConnected) Icons.Outlined.CloudUpload else Icons.Outlined.Lock,
                enabled = !isRunning && !(isConnected && isBackupBlocked),
                loading = isRunning,
                onClick = {
                    if (isConnected) onBackupNowClick() else onConnectClick()
                },
                height = 50.dp,
                modifier = Modifier.testTag("backup_now_button")
            )
        }
    }
}

@Composable
private fun BackupProgressCard(
    stageLabel: String,
    completedObjects: Int,
    totalObjects: Int,
    transferredBytes: Long,
    totalBytes: Long,
    fraction: Float
) {
    VaultGlassSurface(
        modifier = Modifier.fillMaxWidth(),
        shape = VaultShapes.Card,
        contentPadding = PaddingValues(VaultSpacing.Md)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = stageLabel,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f)
                )
                if (totalObjects > 0) {
                    Text(
                        text = "$completedObjects/$totalObjects files",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            if (totalBytes > 0L) {
                LinearProgressIndicator(
                    progress = { fraction },
                    modifier = Modifier.fillMaxWidth()
                )
                Text(
                    text = "${formatBytes(transferredBytes)} of ${formatBytes(totalBytes)}",
                    style = MaterialTheme.typography.labelSmall,
                    color = VaultTheme.colors.textMuted
                )
            } else {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
        }
    }
}

@Composable
private fun BackupVersionRow(
    summary: BackupVersionSummary,
    enabled: Boolean,
    canDelete: Boolean,
    showProfileTag: Boolean,
    onRestoreClick: () -> Unit,
    onDeleteClick: () -> Unit
) {
    val statusColor = when (summary.status) {
        BackupStatus.VERIFIED -> VaultTheme.colors.success
        BackupStatus.IN_PROGRESS -> MaterialTheme.colorScheme.primary
        BackupStatus.INCOMPLETE -> VaultTheme.colors.warning
        BackupStatus.FAILED -> VaultTheme.colors.error
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 8.dp)
            .testTag("backup_version_row_${summary.backupId}"),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = formatBackupDate(summary.createdAtMillis),
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = buildString {
                        append("${summary.documentCount} docs · ${summary.credentialCount} creds · ")
                        append(formatBytes(summary.totalSizeBytes))
                        append(" · Format v${summary.formatVersion}")
                        if (showProfileTag && summary.profileId.isNotBlank()) {
                            append(" · ${summary.profileId.takeLast(6)}")
                        }
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = statusColor.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, statusColor.copy(alpha = 0.4f))
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    if (summary.status == BackupStatus.VERIFIED) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            tint = statusColor,
                            modifier = Modifier.size(12.dp)
                        )
                    }
                    Text(
                        text = summary.status.displayLabel,
                        style = MaterialTheme.typography.labelSmall,
                        color = statusColor
                    )
                }
            }
        }

        summary.statusNote?.let { note ->
            Text(
                text = note,
                style = MaterialTheme.typography.labelSmall,
                color = VaultTheme.colors.warning
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
            verticalAlignment = Alignment.CenterVertically
        ) {
            TextButton(
                onClick = onDeleteClick,
                enabled = enabled && canDelete,
                modifier = Modifier.testTag("backup_delete_${summary.backupId}")
            ) {
                Icon(
                    imageVector = Icons.Outlined.DeleteOutline,
                    contentDescription = "Delete backup",
                    modifier = Modifier.size(16.dp),
                    tint = if (enabled && canDelete) VaultTheme.colors.error else VaultTheme.colors.textMuted
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text(
                    text = if (canDelete) "Delete" else "Protected",
                    color = if (enabled && canDelete) VaultTheme.colors.error else VaultTheme.colors.textMuted
                )
            }
            Spacer(modifier = Modifier.width(4.dp))
            TextButton(
                onClick = onRestoreClick,
                enabled = enabled && summary.status == BackupStatus.VERIFIED,
                modifier = Modifier.testTag("backup_restore_${summary.backupId}")
            ) {
                Icon(
                    imageVector = Icons.Outlined.Restore,
                    contentDescription = "Restore backup",
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text("Restore")
            }
        }
    }
}

@Composable
private fun BlockingRecoveryBanner(
    message: String
) {
    val accent = VaultTheme.colors.warning
    Surface(
        shape = VaultShapes.Card,
        color = accent.copy(alpha = 0.14f),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.45f)),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("backup_blocking_recovery_banner")
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                imageVector = Icons.Outlined.WarningAmber,
                contentDescription = "Recovery pending",
                tint = accent,
                modifier = Modifier
                    .padding(top = 2.dp)
                    .size(20.dp)
            )
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = "Vault Recovery Pending",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
        }
    }
}

@Composable
private fun FeedbackBanner(
    message: String,
    isError: Boolean,
    onDismiss: () -> Unit,
    testTag: String
) {
    val accent = if (isError) VaultTheme.colors.error else VaultTheme.colors.success
    Surface(
        shape = VaultShapes.Card,
        color = accent.copy(alpha = 0.12f),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.35f)),
        modifier = Modifier
            .fillMaxWidth()
            .testTag(testTag)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f)
            )
            TextButton(onClick = onDismiss) {
                Text("Dismiss", color = accent)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RestoreBackupSheet(
    summary: BackupVersionSummary,
    profileAlreadyExists: Boolean,
    isRunning: Boolean,
    onDismiss: () -> Unit,
    onSubmit: (
        recoveryKey: String,
        newMethod: ProfileSecurityMethod,
        newSecret: String,
        allowOverwriteExisting: Boolean,
        onError: (String) -> Unit
    ) -> Unit
) {
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var recoveryKey by remember { mutableStateOf("") }
    var newMethod by rememberSaveable { mutableStateOf(ProfileSecurityMethod.PIN) }
    var newSecret by remember { mutableStateOf("") }
    var confirmSecret by remember { mutableStateOf("") }
    var showSecrets by rememberSaveable { mutableStateOf(false) }
    var overwriteConfirmed by rememberSaveable { mutableStateOf(false) }
    var errorText by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        val window = context.findHostActivity()?.window
        val hadSecure = window != null &&
            (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose {
            recoveryKey = ""
            newSecret = ""
            confirmSecret = ""
            if (!hadSecure) {
                window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
        shape = VaultShapes.LargeSurface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .imePadding()
                .padding(horizontal = VaultSpacing.Xl)
                .padding(bottom = VaultSpacing.Xxl),
            verticalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Icon(
                    imageVector = Icons.Outlined.CloudDownload,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "Restore Encrypted Backup",
                    style = MaterialTheme.typography.headlineSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
            Text(
                text = "${formatBackupDate(summary.createdAtMillis)} · ${summary.documentCount} docs · " +
                    "${summary.credentialCount} creds · ${formatBytes(summary.totalSizeBytes)}. " +
                    "Your recovery key is verified first before any local vault data is modified.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            VaultTextField(
                value = recoveryKey,
                onValueChange = {
                    recoveryKey = it.take(80)
                    errorText = null
                },
                label = "52-character Recovery Key",
                placeholder = "XXXX-XXXX-XXXX-…",
                leadingIcon = Icons.Outlined.Key,
                visualTransformation = if (showSecrets) VisualTransformation.None else PasswordVisualTransformation(),
                trailing = {
                    IconButton(onClick = { showSecrets = !showSecrets }) {
                        Icon(
                            imageVector = if (showSecrets) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                            contentDescription = if (showSecrets) "Hide recovery key" else "Show recovery key"
                        )
                    }
                },
                inputTestTag = "restore_recovery_key_input"
            )

            Text(
                text = "Set a new local unlock method for this device",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurface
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
                    label = { Text("6-digit PIN") },
                    modifier = Modifier.testTag("restore_method_pin_chip")
                )
                FilterChip(
                    selected = newMethod == ProfileSecurityMethod.PASSWORD,
                    onClick = {
                        newMethod = ProfileSecurityMethod.PASSWORD
                        newSecret = ""
                        confirmSecret = ""
                        errorText = null
                    },
                    label = { Text("Password") },
                    modifier = Modifier.testTag("restore_method_password_chip")
                )
            }

            VaultTextField(
                value = newSecret,
                onValueChange = {
                    newSecret = if (newMethod == ProfileSecurityMethod.PIN) {
                        it.filter { ch -> ch in '0'..'9' }.take(6)
                    } else {
                        it.take(64)
                    }
                    errorText = null
                },
                label = if (newMethod == ProfileSecurityMethod.PIN) "New 6-digit PIN" else "New Password",
                placeholder = if (newMethod == ProfileSecurityMethod.PIN) "6 digits" else "At least 8 characters",
                leadingIcon = Icons.Outlined.Lock,
                visualTransformation = if (showSecrets) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = if (newMethod == ProfileSecurityMethod.PIN) {
                        KeyboardType.NumberPassword
                    } else {
                        KeyboardType.Password
                    },
                    imeAction = ImeAction.Next
                ),
                inputTestTag = "restore_new_secret_input"
            )

            VaultTextField(
                value = confirmSecret,
                onValueChange = {
                    confirmSecret = if (newMethod == ProfileSecurityMethod.PIN) {
                        it.filter { ch -> ch in '0'..'9' }.take(6)
                    } else {
                        it.take(64)
                    }
                    errorText = null
                },
                label = "Confirm New Secret",
                placeholder = "Re-enter secret",
                leadingIcon = Icons.Outlined.Lock,
                errorText = errorText,
                visualTransformation = if (showSecrets) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = if (newMethod == ProfileSecurityMethod.PIN) {
                        KeyboardType.NumberPassword
                    } else {
                        KeyboardType.Password
                    },
                    imeAction = ImeAction.Done
                ),
                inputTestTag = "restore_confirm_secret_input"
            )

            if (profileAlreadyExists) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = VaultTheme.colors.warning.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, VaultTheme.colors.warning.copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 8.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Checkbox(
                            checked = overwriteConfirmed,
                            onCheckedChange = {
                                overwriteConfirmed = it
                                errorText = null
                            },
                            modifier = Modifier.testTag("restore_overwrite_checkbox")
                        )
                        Text(
                            text = "Replace the existing local vault copy for this profile after integrity verification succeeds.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(VaultSpacing.Xs))
            VaultButton(
                text = "Verify & Restore Vault",
                leadingIcon = Icons.Outlined.Restore,
                loading = isRunning,
                enabled = !isRunning,
                onClick = {
                    val formatErr = if (newMethod == ProfileSecurityMethod.PIN) {
                        FormValidators.validatePin(newSecret)
                    } else {
                        FormValidators.validatePassword(newSecret)
                    }
                    when {
                        recoveryKey.isBlank() -> errorText = "Enter your offline recovery key."
                        formatErr != null -> errorText = formatErr
                        newSecret != confirmSecret -> errorText = "New unlock entries do not match."
                        profileAlreadyExists && !overwriteConfirmed -> {
                            errorText = "Confirm replacing your existing local vault copy to continue."
                        }
                        else -> {
                            onSubmit(
                                recoveryKey,
                                newMethod,
                                newSecret,
                                profileAlreadyExists && overwriteConfirmed
                            ) { err ->
                                errorText = err
                            }
                        }
                    }
                },
                height = 50.dp,
                modifier = Modifier.testTag("restore_submit_button")
            )
        }
    }
}

private data class Quadruple<A, B, C, D>(
    val first: A,
    val second: B,
    val third: C,
    val fourth: D
)

private fun formatBackupDate(millis: Long): String {
    if (millis <= 0L) return "Unknown date"
    val formatter = SimpleDateFormat("dd MMM yyyy, hh:mm a", Locale.getDefault())
    return formatter.format(Date(millis))
}

private fun formatBytes(bytes: Long): String = when {
    bytes >= 1024L * 1024L -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
    bytes >= 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> "$bytes B"
}

private tailrec fun Context.findHostActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findHostActivity()
    else -> null
}
