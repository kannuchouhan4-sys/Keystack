package com.example.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Copies sensitive credential fields to the system clipboard with Android 13+ sensitive-preview
 * suppression and schedules automatic best-effort clearing after [autoClearDelayMillis].
 *
 * Concurrency & platform-limitation notes:
 * - Uses `applicationContext` so pending clear callbacks never leak an Activity.
 * - Serializes in-process clipboard writes, active label/generation tracking, and check-and-clear
 *   operations behind a single short lock ([stateLock]) so concurrent copies and stale delayed
 *   cleanup tasks cannot race to wipe a newer sensitive value or leave stale tracking state.
 * - Scheduling and cancellation callbacks execute outside [stateLock] to prevent deadlocks or
 *   re-entrancy hazards with custom schedulers.
 * - Android's [ClipboardManager] does NOT expose an atomic OS-level compare-and-clear API.
 *   Therefore, between inspecting [ClipboardManager.getPrimaryClipDescription] and calling
 *   [ClipboardManager.clearPrimaryClip], an external application could still replace the system
 *   clipboard. This helper provides conservative best-effort mitigation inside this process and
 *   never clears ordinary non-sensitive clipboard contents whose label does not match.
 */
object SensitiveClipboardHelper {

    const val DEFAULT_AUTO_CLEAR_MS: Long = 30_000L // 30 seconds
    private const val CLIP_LABEL_PREFIX = "keystack_sensitive_"

    internal interface CancellableTask {
        fun cancel()
    }

    internal interface ClipboardBackend {
        fun setPrimaryClip(context: Context, clip: ClipData)
        fun getPrimaryClipLabel(context: Context): String?
        fun clearPrimaryClip(context: Context)
    }

    internal interface ClearScheduler {
        fun schedule(delayMillis: Long, task: Runnable): CancellableTask
    }

    private object AndroidClipboardBackend : ClipboardBackend {
        override fun setPrimaryClip(context: Context, clip: ClipData) {
            val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                ?: return
            clipboard.setPrimaryClip(clip)
        }

        override fun getPrimaryClipLabel(context: Context): String? {
            val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                ?: return null
            return runCatching { clipboard.primaryClipDescription?.label?.toString() }.getOrNull()
        }

        override fun clearPrimaryClip(context: Context) {
            val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                ?: return
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    clipboard.clearPrimaryClip()
                } else {
                    clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            }
        }
    }

    private class MainHandlerScheduler(
        private val handler: Handler = Handler(Looper.getMainLooper())
    ) : ClearScheduler {
        override fun schedule(delayMillis: Long, task: Runnable): CancellableTask {
            val cancelled = AtomicBoolean(false)
            val wrapped = Runnable {
                if (!cancelled.get()) {
                    task.run()
                }
            }
            handler.postDelayed(wrapped, delayMillis)
            return object : CancellableTask {
                override fun cancel() {
                    if (cancelled.compareAndSet(false, true)) {
                        handler.removeCallbacks(wrapped)
                    }
                }
            }
        }
    }

    private val defaultScheduler: ClearScheduler by lazy { MainHandlerScheduler() }

    private class PendingClearHandle(
        val generation: Long,
        val label: String,
        val cancelled: AtomicBoolean = AtomicBoolean(false),
        @Volatile var scheduledTask: CancellableTask? = null
    ) {
        fun cancel() {
            if (cancelled.compareAndSet(false, true)) {
                scheduledTask?.cancel()
            }
        }
    }

    private val stateLock = Any()
    private var activeGeneration: Long = 0L
    private var activeSensitiveLabel: String? = null
    private var pendingHandle: PendingClearHandle? = null

    @Volatile
    private var clipboardBackend: ClipboardBackend = AndroidClipboardBackend

    @Volatile
    private var clearScheduler: ClearScheduler? = null

    private fun currentScheduler(): ClearScheduler = clearScheduler ?: defaultScheduler

    fun copySensitiveText(
        context: Context,
        text: String,
        autoClearDelayMillis: Long = DEFAULT_AUTO_CLEAR_MS
    ) {
        if (text.isEmpty()) return
        val appContext = context.applicationContext
        val safeDelayMillis = autoClearDelayMillis.coerceAtLeast(0L)
        val backend = clipboardBackend
        val scheduler = currentScheduler()

        val label = "$CLIP_LABEL_PREFIX${UUID.randomUUID()}"
        val clip = buildSensitiveClip(label, text)

        val previousHandle: PendingClearHandle?
        val newHandle: PendingClearHandle
        synchronized(stateLock) {
            previousHandle = pendingHandle
            val generation = ++activeGeneration
            activeSensitiveLabel = label
            newHandle = PendingClearHandle(generation = generation, label = label)
            pendingHandle = newHandle
            backend.setPrimaryClip(appContext, clip)
        }

        // Cancel previous timer outside stateLock to avoid holding the lock across scheduler calls.
        previousHandle?.cancel()

        // If this write was already superseded or cancelled before scheduling, do not schedule it.
        if (newHandle.cancelled.get()) return

        val clearRunnable = Runnable {
            if (!newHandle.cancelled.get()) {
                clearIfLabelMatchesInternal(
                    context = appContext,
                    expectedLabel = newHandle.label,
                    expectedGeneration = newHandle.generation
                )
            }
        }
        val scheduledTask = scheduler.schedule(safeDelayMillis, clearRunnable)
        val shouldCancelImmediately: Boolean
        synchronized(stateLock) {
            if (pendingHandle === newHandle && !newHandle.cancelled.get()) {
                newHandle.scheduledTask = scheduledTask
                shouldCancelImmediately = false
            } else {
                shouldCancelImmediately = true
            }
        }
        if (shouldCancelImmediately) {
            scheduledTask.cancel()
        }
    }

    /**
     * Clears the clipboard if and only if the currently active clipboard entry matches
     * [expectedLabel] (or the helper's currently active sensitive label when [expectedLabel] is
     * null). Ordinary non-sensitive clipboard entries and newer sensitive entries are preserved.
     */
    fun clearIfLabelMatches(context: Context, expectedLabel: String? = null) {
        clearIfLabelMatchesInternal(
            context = context.applicationContext,
            expectedLabel = expectedLabel,
            expectedGeneration = null
        )
    }

    /**
     * Cancels any pending auto-clear timer without modifying the current clipboard contents.
     */
    fun cancelPendingClear() {
        val handleToCancel: PendingClearHandle?
        synchronized(stateLock) {
            handleToCancel = pendingHandle
            pendingHandle = null
            activeSensitiveLabel = null
            activeGeneration++
        }
        handleToCancel?.cancel()
    }

    private fun clearIfLabelMatchesInternal(
        context: Context,
        expectedLabel: String?,
        expectedGeneration: Long?
    ) {
        val backend = clipboardBackend
        val handleToCancel: PendingClearHandle?
        synchronized(stateLock) {
            if (expectedGeneration != null && expectedGeneration != activeGeneration) {
                return
            }
            val labelToClear = expectedLabel ?: activeSensitiveLabel ?: return
            if (expectedGeneration != null && labelToClear != activeSensitiveLabel) {
                return
            }

            val currentLabel = backend.getPrimaryClipLabel(context)
            if (currentLabel == labelToClear) {
                backend.clearPrimaryClip(context)
            }

            if (activeSensitiveLabel == labelToClear) {
                handleToCancel = pendingHandle
                pendingHandle = null
                activeSensitiveLabel = null
                activeGeneration++
            } else {
                handleToCancel = null
            }
        }
        handleToCancel?.cancel()
    }

    private fun buildSensitiveClip(label: String, text: String): ClipData {
        val clip = ClipData.newPlainText(label, text)
        clip.description.extras = PersistableBundle().apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            } else {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
        return clip
    }

    internal fun installTestSeams(
        backend: ClipboardBackend,
        scheduler: ClearScheduler
    ) {
        val handleToCancel: PendingClearHandle?
        synchronized(stateLock) {
            handleToCancel = pendingHandle
            pendingHandle = null
            activeSensitiveLabel = null
            activeGeneration = 0L
            clipboardBackend = backend
            clearScheduler = scheduler
        }
        handleToCancel?.cancel()
    }

    internal fun resetTestSeams() {
        val handleToCancel: PendingClearHandle?
        synchronized(stateLock) {
            handleToCancel = pendingHandle
            pendingHandle = null
            activeSensitiveLabel = null
            activeGeneration = 0L
            clipboardBackend = AndroidClipboardBackend
            clearScheduler = null
        }
        handleToCancel?.cancel()
    }
}
