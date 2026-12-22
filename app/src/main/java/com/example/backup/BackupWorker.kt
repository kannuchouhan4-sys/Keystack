package com.example.backup

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.ListenableWorker
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequest
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequest
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.example.security.ProfileKeyManager
import com.google.common.util.concurrent.ListenableFuture
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

/**
 * Custom [WorkerFactory] reconstructing all dependencies deterministically from
 * `appContext` via [AppBackupContainer]. Never relies on any foreground ViewModel
 * or populated UI singleton.
 */
class BackupWorkerFactory(
    private val dependenciesProvider: (Context) -> BackupWorkerDependencies = { ctx ->
        val container = AppBackupContainer.get(ctx.applicationContext)
        BackupWorkerDependencies(
            keyManager = container.keyManager,
            authProvider = container.driveAuthManager,
            backupRepository = container.backupRepository,
            stateRepository = container.stateRepository,
            networkChecker = container.networkChecker,
            notifier = container.notifier
        )
    }
) : WorkerFactory() {

    override fun createWorker(
        appContext: Context,
        workerClassName: String,
        workerParameters: WorkerParameters
    ): ListenableWorker? {
        return when (workerClassName) {
            BackupWorker::class.java.name -> {
                val deps = dependenciesProvider(appContext.applicationContext)
                BackupWorker(appContext, workerParameters, deps)
            }
            else -> null
        }
    }
}

data class BackupWorkerDependencies(
    val keyManager: ProfileKeyManager,
    val authProvider: DriveAuthTokenProvider,
    val backupRepository: EncryptedBackupRepository,
    val stateRepository: BackupStateRepository,
    val networkChecker: NetworkConnectivityChecker,
    val notifier: BackupNotificationSink
)

/**
 * Manages unique per-profile periodic WorkManager schedules and one-time pending backup resume
 * jobs. Work input data contains strictly non-sensitive keys (`profileId`, `trigger`) — NEVER
 * tokens, keys, emails, or secrets.
 */
data class BackupCancellationResult(
    val cancelled: Boolean,
    val remainingWorkNames: List<String> = emptyList(),
    val errorMessage: String? = null
)

class BackupScheduler(
    private val context: Context,
    private val stateRepository: BackupStateRepository? = null
) {

    private val workManager: WorkManager by lazy { WorkManager.getInstance(context.applicationContext) }

    fun applyScheduleForProfile(profileId: String, schedule: BackupSchedule) {
        val uniqueName = periodicWorkName(profileId)
        val request = buildPeriodicRequest(profileId, schedule)
        if (request == null) {
            workManager.cancelUniqueWork(uniqueName)
        } else {
            workManager.enqueueUniquePeriodicWork(
                uniqueName,
                ExistingPeriodicWorkPolicy.UPDATE,
                request
            )
        }
    }

    /**
     * Enqueues a unique one-time backup resume request when a profile has a pending backup
     * (for example after unlocking a profile that hit `WAITING_FOR_UNLOCK`).
     */
    fun enqueuePendingResume(profileId: String) {
        if (profileId.isBlank()) return
        val request = buildResumeRequest(profileId)
        workManager.enqueueUniqueWork(
            resumeWorkName(profileId),
            ExistingWorkPolicy.KEEP,
            request
        )
    }

    suspend fun resumePendingBackupIfNeeded(profileId: String) {
        if (profileId.isBlank()) return
        val repo = stateRepository ?: return
        val state = repo.getProfileState(profileId)
        if (state.requiresUnlock || state.pendingBackupRequested) {
            if (!state.requiresReauth) {
                repo.clearPendingAfterUnlockIfNotNeeded(profileId)
                enqueuePendingResume(profileId)
            }
        }
    }

    fun cancelAllForProfile(profileId: String) {
        if (profileId.isBlank()) return
        workManager.cancelUniqueWork(periodicWorkName(profileId))
        workManager.cancelUniqueWork(resumeWorkName(profileId))
    }

    /**
     * Cancels all profile-specific unique periodic and one-time resume work, awaits WorkManager
     * cancellation operations, and verifies no work for this profile remains ENQUEUED, RUNNING,
     * or BLOCKED. Never touches any other profile's work.
     */
    suspend fun cancelAllForProfileAndVerify(profileId: String): BackupCancellationResult =
        withContext(Dispatchers.IO) {
            if (profileId.isBlank()) {
                return@withContext BackupCancellationResult(cancelled = true)
            }
            val workNames = listOf(periodicWorkName(profileId), resumeWorkName(profileId))
            try {
                for (name in workNames) {
                    workManager.cancelUniqueWork(name).result.awaitResult()
                }
                val remainingActive = mutableListOf<String>()
                for (name in workNames) {
                    val infos = workManager.getWorkInfosForUniqueWork(name).awaitResult()
                    val stillActive = infos.any { info ->
                        info.state == WorkInfo.State.ENQUEUED ||
                            info.state == WorkInfo.State.RUNNING ||
                            info.state == WorkInfo.State.BLOCKED
                    }
                    if (stillActive) {
                        remainingActive += name
                    }
                }
                if (remainingActive.isNotEmpty()) {
                    BackupCancellationResult(
                        cancelled = false,
                        remainingWorkNames = remainingActive,
                        errorMessage = "Profile backup work is still active or enqueued: ${remainingActive.joinToString(", ")}."
                    )
                } else {
                    BackupCancellationResult(cancelled = true)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                BackupCancellationResult(
                    cancelled = false,
                    errorMessage = BackupErrorSanitizer.sanitizeThrowable(
                        e,
                        fallback = "Failed to cancel and verify scheduled backup work."
                    )
                )
            }
        }

    private suspend fun <T> ListenableFuture<T>.awaitResult(): T =
        suspendCancellableCoroutine { cont ->
            val directExecutor = Executor { command -> command.run() }
            addListener(
                {
                    try {
                        cont.resume(get())
                    } catch (e: Exception) {
                        cont.resumeWithException(e.cause ?: e)
                    }
                },
                directExecutor
            )
            cont.invokeOnCancellation { cancel(false) }
        }

    companion object {
        const val KEY_PROFILE_ID = "profile_id"
        const val KEY_TRIGGER = "trigger"
        const val TRIGGER_PERIODIC = "PERIODIC"
        const val TRIGGER_PENDING_RESUME = "PENDING_RESUME"
        const val MAX_RETRY_ATTEMPTS = 3
        const val INITIAL_BACKOFF_MINUTES = 15L

        private const val PERIODIC_PREFIX = "keystack_backup_periodic_"
        private const val RESUME_PREFIX = "keystack_backup_resume_"

        fun periodicWorkName(profileId: String): String = "$PERIODIC_PREFIX$profileId"
        fun resumeWorkName(profileId: String): String = "$RESUME_PREFIX$profileId"

        data class BackupScheduleSpec(
            val intervalDays: Long,
            val requiresNetwork: Boolean,
            val requiresBatteryNotLow: Boolean
        )

        fun scheduleSpec(schedule: BackupSchedule): BackupScheduleSpec? = when (schedule) {
            BackupSchedule.MANUAL_ONLY -> null
            BackupSchedule.DAILY -> BackupScheduleSpec(
                intervalDays = 1L,
                requiresNetwork = true,
                requiresBatteryNotLow = true
            )
            BackupSchedule.WEEKLY -> BackupScheduleSpec(
                intervalDays = 7L,
                requiresNetwork = true,
                requiresBatteryNotLow = true
            )
        }

        fun buildPeriodicRequest(profileId: String, schedule: BackupSchedule): PeriodicWorkRequest? {
            val spec = scheduleSpec(schedule) ?: return null
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(
                    if (spec.requiresNetwork) NetworkType.CONNECTED else NetworkType.NOT_REQUIRED
                )
                .setRequiresBatteryNotLow(spec.requiresBatteryNotLow)
                .build()
            return PeriodicWorkRequestBuilder<BackupWorker>(spec.intervalDays, TimeUnit.DAYS)
                .setConstraints(constraints)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, INITIAL_BACKOFF_MINUTES, TimeUnit.MINUTES)
                .setInputData(
                    workDataOf(
                        KEY_PROFILE_ID to profileId,
                        KEY_TRIGGER to TRIGGER_PERIODIC
                    )
                )
                .addTag(periodicWorkName(profileId))
                .build()
        }

        fun buildResumeRequest(profileId: String): OneTimeWorkRequest {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            return OneTimeWorkRequestBuilder<BackupWorker>()
                .setConstraints(constraints)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, INITIAL_BACKOFF_MINUTES, TimeUnit.MINUTES)
                .setInputData(
                    workDataOf(
                        KEY_PROFILE_ID to profileId,
                        KEY_TRIGGER to TRIGGER_PENDING_RESUME
                    )
                )
                .addTag(resumeWorkName(profileId))
                .build()
        }
    }
}

/**
 * Process-death-safe WorkManager worker for scheduled and pending-resume encrypted backups.
 *
 * Security & reliability contract:
 * - Reconstructs every dependency from [applicationContext] via [BackupWorkerFactory] /
 *   [AppBackupContainer] (zero ViewModel or UI singleton dependencies).
 * - NEVER unlocks a profile or touches its DEK while locked; records `WAITING_FOR_UNLOCK` and
 *   exits cleanly without draining battery in a retry loop.
 * - Checks persisted `driveAuthPreviouslyGranted`, then attempts supported silent authorization
 *   via Google Identity Services without launching interactive UI from the background.
 * - Cleans up orphaned incomplete Drive uploads before starting a fresh safe backup.
 * - Caps retries to prevent infinite loops and distinguishes `lastSuccessfulBackupAtMillis` from
 *   `lastAttemptedAtMillis`.
 */
class BackupWorker(
    appContext: Context,
    params: WorkerParameters,
    private val deps: BackupWorkerDependencies
) : CoroutineWorker(appContext, params) {

    // Fallback constructor if WorkManager ever instantiates reflectively without custom factory.
    constructor(appContext: Context, params: WorkerParameters) : this(
        appContext = appContext,
        params = params,
        deps = AppBackupContainer.get(appContext.applicationContext).let { container ->
            BackupWorkerDependencies(
                keyManager = container.keyManager,
                authProvider = container.driveAuthManager,
                backupRepository = container.backupRepository,
                stateRepository = container.stateRepository,
                networkChecker = container.networkChecker,
                notifier = container.notifier
            )
        }
    )

    override suspend fun doWork(): Result {
        val profileId = inputData.getString(BackupScheduler.KEY_PROFILE_ID).orEmpty()
        if (profileId.isBlank()) {
            return Result.success()
        }

        val state = deps.stateRepository.getProfileState(profileId)
        val shouldRun = state.schedule != BackupSchedule.MANUAL_ONLY || state.pendingBackupRequested
        if (!shouldRun) {
            return Result.success()
        }

        // 1. Check network connectivity before touching auth or Drive.
        if (!deps.networkChecker.isNetworkAvailable()) {
            deps.stateRepository.markWaitingForNetwork(profileId)
            deps.notifier.notifyWaitingForNetwork(profileId)
            return if (runAttemptCount < BackupScheduler.MAX_RETRY_ATTEMPTS) {
                Result.retry()
            } else {
                Result.success()
            }
        }

        // 2. Enforce hard local authentication gate: NEVER unlock or touch DEK while locked.
        if (!deps.keyManager.isProfileUnlocked(profileId)) {
            deps.stateRepository.markWaitingForUnlock(profileId)
            deps.notifier.notifyWaitingForUnlock(profileId)
            return Result.success()
        }

        // 3. Check whether Drive authorization was previously granted; attempt silent token recovery.
        if (!state.driveAuthPreviouslyGranted && deps.authProvider.getValidAccessTokenOrNull() == null) {
            deps.stateRepository.markNeedsReauth(
                profileId = profileId,
                category = BackupErrorCategory.AUTH_REQUIRED,
                message = "Connect Google Drive to enable automatic encrypted backups.",
                keepAuthGrantedFlag = false
            )
            deps.notifier.notifyNeedsReauth(profileId)
            return Result.success()
        }

        val authOutcome = deps.authProvider.authorizeSilent()
        when (authOutcome) {
            is DriveAuthOutcome.Authorized -> Unit
            is DriveAuthOutcome.NeedsUserConsent -> {
                deps.stateRepository.markNeedsReauth(
                    profileId = profileId,
                    category = BackupErrorCategory.AUTH_REQUIRED,
                    message = "Google Drive requires sign-in confirmation before backing up.",
                    keepAuthGrantedFlag = state.driveAuthPreviouslyGranted
                )
                deps.notifier.notifyNeedsReauth(profileId)
                return Result.success()
            }
            is DriveAuthOutcome.Revoked -> {
                deps.authProvider.clearToken()
                deps.stateRepository.markNeedsReauth(
                    profileId = profileId,
                    category = BackupErrorCategory.AUTH_REVOKED,
                    message = BackupErrorSanitizer.sanitizeMessage(
                        authOutcome.message,
                        "Google Drive access was revoked. Please reconnect."
                    ),
                    keepAuthGrantedFlag = false
                )
                deps.notifier.notifyNeedsReauth(profileId)
                return Result.success()
            }
            is DriveAuthOutcome.NetworkUnavailable -> {
                deps.stateRepository.markWaitingForNetwork(
                    profileId,
                    BackupErrorSanitizer.sanitizeMessage(
                        authOutcome.message,
                        "Network unavailable. Check your connection and try again."
                    )
                )
                deps.notifier.notifyWaitingForNetwork(profileId)
                return if (runAttemptCount < BackupScheduler.MAX_RETRY_ATTEMPTS) {
                    Result.retry()
                } else {
                    Result.success()
                }
            }
            is DriveAuthOutcome.Failed -> {
                return handleTransientOrTerminalFailure(
                    profileId = profileId,
                    category = BackupErrorCategory.AUTH_EXPIRED,
                    message = BackupErrorSanitizer.sanitizeMessage(
                        authOutcome.message,
                        "Google Drive authorization could not be completed."
                    ),
                    allowRetry = runAttemptCount < BackupScheduler.MAX_RETRY_ATTEMPTS
                )
            }
        }

        // 4. Recover any interrupted restore before checking whether backup is safe to execute.
        deps.backupRepository.recoverInterruptedRestores()
        if (deps.backupRepository.hasBlockingRestoreRecovery(profileId)) {
            return handleTransientOrTerminalFailure(
                profileId = profileId,
                category = BackupErrorCategory.INTEGRITY,
                message = "An interrupted restore requires recovery before running a backup.",
                allowRetry = false
            )
        }

        // 5. Execute verified encrypted backup (includes cleanup of any prior interrupted uploads).
        deps.stateRepository.markRunning(profileId)
        val result = deps.backupRepository.performBackup(profileId)

        return result.fold(
            onSuccess = { summary ->
                deps.stateRepository.markSuccess(
                    profileId = profileId,
                    backupId = summary.backupId,
                    completedAtMillis = summary.createdAtMillis
                )
                deps.notifier.notifyCompleted(profileId)
                Result.success()
            },
            onFailure = { error ->
                when (error) {
                    is DriveUnauthorizedException -> {
                        deps.authProvider.clearToken()
                        deps.stateRepository.markNeedsReauth(
                            profileId = profileId,
                            category = BackupErrorCategory.AUTH_EXPIRED,
                            message = BackupErrorSanitizer.sanitizeThrowable(
                                error,
                                "Google Drive authorization expired. Please reconnect."
                            ),
                            keepAuthGrantedFlag = state.driveAuthPreviouslyGranted
                        )
                        deps.notifier.notifyNeedsReauth(profileId)
                        Result.success()
                    }
                    is DriveNetworkException -> {
                        if (runAttemptCount < BackupScheduler.MAX_RETRY_ATTEMPTS) {
                            deps.stateRepository.markRetryPending(
                                profileId = profileId,
                                category = BackupErrorCategory.NETWORK,
                                message = "Temporary network error. Will retry automatically.",
                                attemptCount = runAttemptCount + 1
                            )
                            Result.retry()
                        } else {
                            deps.stateRepository.markWaitingForNetwork(
                                profileId = profileId,
                                message = "Backup paused after network failures. It will run when connectivity stabilizes."
                            )
                            deps.notifier.notifyWaitingForNetwork(profileId)
                            Result.success()
                        }
                    }
                    is IllegalStateException -> {
                        // Another backup/restore is already running; do not overwrite its state or spin.
                        Result.success()
                    }
                    else -> {
                        handleTransientOrTerminalFailure(
                            profileId = profileId,
                            category = BackupErrorSanitizer.classifyBackupError(error),
                            message = BackupErrorSanitizer.sanitizeThrowable(
                                error,
                                "Encrypted backup could not be completed."
                            ),
                            allowRetry = false
                        )
                    }
                }
            }
        )
    }

    private suspend fun handleTransientOrTerminalFailure(
        profileId: String,
        category: BackupErrorCategory,
        message: String,
        allowRetry: Boolean
    ): Result {
        return if (allowRetry) {
            deps.stateRepository.markRetryPending(
                profileId = profileId,
                category = category,
                message = message,
                attemptCount = runAttemptCount + 1
            )
            Result.retry()
        } else {
            deps.stateRepository.markFailed(
                profileId = profileId,
                category = category,
                message = message,
                keepPending = true
            )
            deps.notifier.notifyFailed(profileId)
            Result.success()
        }
    }
}
