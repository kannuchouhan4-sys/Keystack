package com.example.viewmodel

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.backup.AppBackupContainer
import com.example.backup.BackupErrorCategory
import com.example.backup.BackupErrorSanitizer
import com.example.backup.BackupPreferences
import com.example.backup.BackupPreferencesStore
import com.example.backup.BackupProfileStateSummary
import com.example.backup.BackupProgressState
import com.example.backup.BackupSchedule
import com.example.backup.BackupScheduler
import com.example.backup.BackupStateRepository
import com.example.backup.BackupVersionSummary
import com.example.backup.DriveAccountInfo
import com.example.backup.DriveAuthOutcome
import com.example.backup.DriveAuthTokenProvider
import com.example.backup.DriveConnectionState
import com.example.backup.DriveNetworkException
import com.example.backup.DriveUnauthorizedException
import com.example.backup.EncryptedBackupRepository
import com.example.backup.RestoreJournalEntry
import com.example.domain.auth.ProfileSecurityMethod
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class BackupUiState(
    val connectionState: DriveConnectionState = DriveConnectionState.Disconnected,
    val preferences: BackupPreferences = BackupPreferences(),
    val profileBackupState: BackupProfileStateSummary? = null,
    val progress: BackupProgressState = BackupProgressState(),
    val backups: List<BackupVersionSummary> = emptyList(),
    val isLoadingBackups: Boolean = false,
    val pendingConsentIntent: PendingIntent? = null,
    val restoreRecoveryIssues: List<RestoreJournalEntry> = emptyList(),
    val bannerMessage: String? = null,
    val errorMessage: String? = null
) {
    val hasBlockingRestoreRecovery: Boolean
        get() = restoreRecoveryIssues.isNotEmpty()
}

class BackupViewModel(
    private val backupRepository: EncryptedBackupRepository,
    private val authProvider: DriveAuthTokenProvider,
    private val preferencesStore: BackupPreferencesStore,
    private val stateRepository: BackupStateRepository,
    private val scheduler: BackupScheduler?
) : ViewModel() {

    private val _uiState = MutableStateFlow(BackupUiState())
    val uiState: StateFlow<BackupUiState> = _uiState.asStateFlow()

    private var observedProfileJob: Job? = null
    private var observedProfileId: String? = null

    init {
        viewModelScope.launch {
            preferencesStore.preferencesFlow.collect { prefs ->
                _uiState.update { it.copy(preferences = prefs) }
            }
        }
        viewModelScope.launch {
            backupRepository.pendingRestoreIssues.collect { issues ->
                _uiState.update { current ->
                    current.copy(
                        restoreRecoveryIssues = issues,
                        bannerMessage = if (issues.isNotEmpty()) null else current.bannerMessage
                    )
                }
            }
        }
        // Reflect existing in-memory session if already authorized during this app run.
        if (authProvider.getValidAccessTokenOrNull() != null) {
            viewModelScope.launch {
                loadAccountAndBackups(profileIdFilter = null)
            }
        }
    }

    fun observeProfileState(profileId: String?) {
        if (profileId.isNullOrBlank()) {
            observedProfileJob?.cancel()
            observedProfileJob = null
            observedProfileId = null
            _uiState.update { it.copy(profileBackupState = null) }
            return
        }
        if (observedProfileId == profileId && observedProfileJob?.isActive == true) {
            return
        }
        observedProfileId = profileId
        observedProfileJob?.cancel()
        observedProfileJob = viewModelScope.launch {
            stateRepository.observeProfileState(profileId).collect { summary ->
                _uiState.update { current ->
                    val nextConnection = if (
                        summary.requiresReauth &&
                        current.connectionState !is DriveConnectionState.Connected &&
                        current.connectionState !is DriveConnectionState.Connecting
                    ) {
                        DriveConnectionState.NeedsReauth(
                            summary.lastErrorMessage
                                ?: "Reconnect Google Drive to resume automatic encrypted backups."
                        )
                    } else {
                        current.connectionState
                    }
                    current.copy(
                        profileBackupState = summary,
                        connectionState = nextConnection
                    )
                }
            }
        }
    }

    fun connectDrive(profileIdFilter: String?) {
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    connectionState = DriveConnectionState.Connecting,
                    errorMessage = null,
                    bannerMessage = null
                )
            }
            handleAuthOutcome(authProvider.authorize(), profileIdFilter)
        }
    }

    fun consumeConsentIntent() {
        _uiState.update { it.copy(pendingConsentIntent = null) }
    }

    fun handleAuthResolution(resultData: Intent?, profileIdFilter: String?) {
        viewModelScope.launch {
            handleAuthOutcome(authProvider.handleResolutionResult(resultData), profileIdFilter)
        }
    }

    private suspend fun handleAuthOutcome(outcome: DriveAuthOutcome, profileIdFilter: String?) {
        when (outcome) {
            is DriveAuthOutcome.Authorized -> {
                if (!profileIdFilter.isNullOrBlank()) {
                    stateRepository.setDriveAuthGranted(profileIdFilter, true)
                }
                loadAccountAndBackups(profileIdFilter)
            }
            is DriveAuthOutcome.NeedsUserConsent -> {
                _uiState.update {
                    it.copy(
                        connectionState = DriveConnectionState.Disconnected,
                        pendingConsentIntent = outcome.pendingIntent
                    )
                }
            }
            is DriveAuthOutcome.Revoked -> {
                val safeMsg = BackupErrorSanitizer.sanitizeMessage(
                    outcome.message,
                    "Google Drive access was revoked. Please reconnect."
                )
                if (!profileIdFilter.isNullOrBlank()) {
                    stateRepository.markNeedsReauth(
                        profileId = profileIdFilter,
                        category = BackupErrorCategory.AUTH_REVOKED,
                        message = safeMsg,
                        keepAuthGrantedFlag = false
                    )
                }
                _uiState.update {
                    it.copy(
                        connectionState = DriveConnectionState.NeedsReauth(safeMsg),
                        errorMessage = safeMsg
                    )
                }
            }
            is DriveAuthOutcome.NetworkUnavailable -> {
                val safeMsg = BackupErrorSanitizer.sanitizeMessage(
                    outcome.message,
                    "Network unavailable. Check your connection and try again."
                )
                _uiState.update {
                    it.copy(
                        connectionState = DriveConnectionState.Disconnected,
                        errorMessage = safeMsg
                    )
                }
            }
            is DriveAuthOutcome.Failed -> {
                val safeMsg = BackupErrorSanitizer.sanitizeMessage(
                    outcome.message,
                    "Google authorization could not be completed."
                )
                _uiState.update {
                    it.copy(
                        connectionState = DriveConnectionState.Disconnected,
                        errorMessage = safeMsg
                    )
                }
            }
        }
    }

    fun disconnectDrive(profileIdFilter: String?) {
        viewModelScope.launch {
            authProvider.disconnect()
            if (!profileIdFilter.isNullOrBlank()) {
                stateRepository.setDriveAuthGranted(profileIdFilter, false)
            }
            _uiState.update {
                it.copy(
                    connectionState = DriveConnectionState.Disconnected,
                    backups = emptyList(),
                    bannerMessage = "Disconnected from Google Drive. Your local vault is untouched.",
                    errorMessage = null
                )
            }
        }
    }

    fun refreshBackups(profileIdFilter: String?) {
        if (authProvider.getValidAccessTokenOrNull() == null) {
            _uiState.update {
                it.copy(
                    connectionState = DriveConnectionState.NeedsReauth(
                        "Connect your Google account to view encrypted backups."
                    )
                )
            }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(isLoadingBackups = true, errorMessage = null) }
            backupRepository.listBackups(profileIdFilter).fold(
                onSuccess = { list ->
                    _uiState.update {
                        it.copy(backups = list, isLoadingBackups = false)
                    }
                },
                onFailure = { err ->
                    handleDriveFailure(err, "Unable to list backups from Google Drive.", profileIdFilter)
                    _uiState.update { it.copy(isLoadingBackups = false) }
                }
            )
        }
    }

    fun runManualBackup(profileId: String) {
        if (_uiState.value.progress.isRunning) return
        if (_uiState.value.hasBlockingRestoreRecovery) {
            _uiState.update {
                it.copy(
                    bannerMessage = null,
                    errorMessage = BLOCKING_RECOVERY_USER_MESSAGE
                )
            }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(errorMessage = null, bannerMessage = null) }
            if (authProvider.getValidAccessTokenOrNull() != null) {
                stateRepository.setDriveAuthGranted(profileId, true)
            }
            stateRepository.markRunning(profileId)
            val result = backupRepository.performBackup(profileId) { progress ->
                _uiState.update { it.copy(progress = progress) }
            }
            result.fold(
                onSuccess = { summary ->
                    stateRepository.markSuccess(
                        profileId = profileId,
                        backupId = summary.backupId,
                        completedAtMillis = summary.createdAtMillis
                    )
                    val prunedNote = if (summary.prunedBackupsCount > 0) {
                        " (${summary.prunedBackupsCount} older version(s) pruned)"
                    } else {
                        ""
                    }
                    _uiState.update {
                        it.copy(
                            bannerMessage = "Encrypted backup verified: ${summary.documentCount} docs, ${summary.credentialCount} credentials$prunedNote."
                        )
                    }
                    refreshBackups(profileId)
                },
                onFailure = { err ->
                    val message = BackupErrorSanitizer.sanitizeThrowable(err, "Encrypted backup failed.")
                    when (err) {
                        is DriveUnauthorizedException -> {
                            stateRepository.markNeedsReauth(
                                profileId = profileId,
                                category = BackupErrorCategory.AUTH_EXPIRED,
                                message = message,
                                keepAuthGrantedFlag = _uiState.value.profileBackupState?.driveAuthPreviouslyGranted == true
                            )
                        }
                        is DriveNetworkException -> {
                            stateRepository.markWaitingForNetwork(profileId, message)
                        }
                        else -> {
                            stateRepository.markFailed(
                                profileId = profileId,
                                category = BackupErrorSanitizer.classifyBackupError(err),
                                message = message,
                                keepPending = false
                            )
                        }
                    }
                    handleDriveFailure(err, "Encrypted backup failed.", profileId)
                }
            )
        }
    }

    fun setSchedule(profileId: String, schedule: BackupSchedule) {
        if (profileId.isBlank()) return
        viewModelScope.launch {
            preferencesStore.setSchedule(schedule)
            stateRepository.setSchedule(profileId, schedule)
            scheduler?.applyScheduleForProfile(profileId, schedule)
            _uiState.update {
                it.copy(
                    bannerMessage = when (schedule) {
                        BackupSchedule.MANUAL_ONLY -> "Automatic backup turned off."
                        BackupSchedule.DAILY -> "Daily backup scheduled (network + battery not low, when unlocked)."
                        BackupSchedule.WEEKLY -> "Weekly backup scheduled (network + battery not low, when unlocked)."
                    },
                    errorMessage = null
                )
            }
        }
    }

    fun deleteBackup(summary: BackupVersionSummary, profileIdFilter: String?) {
        viewModelScope.launch {
            _uiState.update { it.copy(errorMessage = null, bannerMessage = null) }
            backupRepository.deleteBackup(summary).fold(
                onSuccess = {
                    _uiState.update { it.copy(bannerMessage = "Backup version deleted from Google Drive.") }
                    refreshBackups(profileIdFilter)
                },
                onFailure = { err ->
                    handleDriveFailure(err, "Could not delete backup version.", profileIdFilter)
                }
            )
        }
    }

    fun restoreBackup(
        summary: BackupVersionSummary,
        recoveryKey: String,
        newMethod: ProfileSecurityMethod,
        newSecret: String,
        allowOverwriteExisting: Boolean,
        onRestored: (profileId: String) -> Unit,
        onError: (String) -> Unit
    ) {
        if (_uiState.value.progress.isRunning) {
            onError("Another backup or restore operation is already running.")
            return
        }
        if (_uiState.value.hasBlockingRestoreRecovery) {
            _uiState.update {
                it.copy(
                    bannerMessage = null,
                    errorMessage = BLOCKING_RECOVERY_USER_MESSAGE
                )
            }
            onError(BLOCKING_RECOVERY_USER_MESSAGE)
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(errorMessage = null, bannerMessage = null) }
            val result = backupRepository.restoreBackup(
                summary = summary,
                recoveryKeyInput = recoveryKey,
                newMethod = newMethod,
                newSecretChars = newSecret.toCharArray(),
                allowOverwriteExisting = allowOverwriteExisting
            ) { progress ->
                _uiState.update { it.copy(progress = progress) }
            }
            result.fold(
                onSuccess = { restored ->
                    _uiState.update {
                        it.copy(
                            bannerMessage = "Restored ${restored.documentCount} documents and ${restored.credentialCount} credentials."
                        )
                    }
                    onRestored(restored.profileId)
                },
                onFailure = { err ->
                    val message = handleDriveFailure(
                        err,
                        "Restore failed. Your existing local vault is unchanged.",
                        summary.profileId
                    )
                    onError(message)
                }
            )
        }
    }

    fun dismissMessages() {
        _uiState.update { it.copy(bannerMessage = null, errorMessage = null) }
    }

    private suspend fun loadAccountAndBackups(profileIdFilter: String?) {
        var accountInfo: DriveAccountInfo? = null
        backupRepository.fetchConnectedAccount().fold(
            onSuccess = { accountInfo = it },
            onFailure = { err ->
                if (err is DriveUnauthorizedException) {
                    handleDriveFailure(err, "Google Drive session expired.", profileIdFilter)
                    return
                }
            }
        )
        _uiState.update {
            it.copy(
                connectionState = DriveConnectionState.Connected(accountInfo),
                bannerMessage = null,
                errorMessage = null
            )
        }
        refreshBackups(profileIdFilter)
    }

    private fun handleDriveFailure(
        err: Throwable,
        fallback: String,
        profileIdFilter: String?
    ): String {
        val message = BackupErrorSanitizer.sanitizeThrowable(err, fallback)
        if (err is DriveUnauthorizedException) {
            authProvider.clearToken()
            if (!profileIdFilter.isNullOrBlank()) {
                viewModelScope.launch {
                    stateRepository.markNeedsReauth(
                        profileId = profileIdFilter,
                        category = BackupErrorCategory.AUTH_EXPIRED,
                        message = message,
                        keepAuthGrantedFlag = _uiState.value.profileBackupState?.driveAuthPreviouslyGranted == true
                    )
                }
            }
            _uiState.update {
                it.copy(
                    connectionState = DriveConnectionState.NeedsReauth(message),
                    errorMessage = message
                )
            }
        } else {
            _uiState.update { it.copy(errorMessage = message) }
        }
        return message
    }

    companion object {
        const val BLOCKING_RECOVERY_USER_MESSAGE =
            "Encrypted vault recovery is pending. Your preserved vault files were kept safe. Backup and restore are paused until recovery completes."

        fun factory(context: Context): ViewModelProvider.Factory {
            val appContext = context.applicationContext
            return object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    val container = AppBackupContainer.get(appContext)
                    return BackupViewModel(
                        backupRepository = container.backupRepository,
                        authProvider = container.driveAuthManager,
                        preferencesStore = container.preferencesStore,
                        stateRepository = container.stateRepository,
                        scheduler = container.scheduler
                    ) as T
                }
            }
        }
    }
}
