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

/**
 * Copies sensitive credential fields to the system clipboard with Android 13+ sensitive-preview
 * suppression and schedules automatic best-effort clearing after [autoClearDelayMillis].
 *
 * Uses applicationContext so pending clear callbacks never leak an Activity.
 */
object SensitiveClipboardHelper {

    const val DEFAULT_AUTO_CLEAR_MS: Long = 30_000L // 30 seconds
    private const val CLIP_LABEL_PREFIX = "keystack_sensitive_"

    private val mainHandler = Handler(Looper.getMainLooper())
    private var pendingClearRunnable: Runnable? = null
    private var activeSensitiveLabel: String? = null

    fun copySensitiveText(
        context: Context,
        text: String,
        autoClearDelayMillis: Long = DEFAULT_AUTO_CLEAR_MS
    ) {
        if (text.isEmpty()) return
        val appContext = context.applicationContext
        val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            ?: return

        val label = "$CLIP_LABEL_PREFIX${UUID.randomUUID()}"
        val clip = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        } else {
            clip.description.extras = PersistableBundle().apply {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }

        clipboard.setPrimaryClip(clip)
        activeSensitiveLabel = label

        pendingClearRunnable?.let { mainHandler.removeCallbacks(it) }
        val clearTask = Runnable {
            clearIfLabelMatches(appContext, label)
        }
        pendingClearRunnable = clearTask
        mainHandler.postDelayed(clearTask, autoClearDelayMillis)
    }

    fun clearIfLabelMatches(context: Context, expectedLabel: String? = activeSensitiveLabel) {
        if (expectedLabel == null) return
        val clipboard = context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            ?: return
        val currentLabel = runCatching { clipboard.primaryClipDescription?.label?.toString() }.getOrNull()
        if (currentLabel == expectedLabel) {
            clearClipboardNow(clipboard)
        }
        if (activeSensitiveLabel == expectedLabel) {
            activeSensitiveLabel = null
            pendingClearRunnable = null
        }
    }

    private fun clearClipboardNow(clipboard: ClipboardManager) {
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                clipboard.clearPrimaryClip()
            } else {
                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
    }
}
