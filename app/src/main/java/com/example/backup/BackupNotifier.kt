package com.example.backup

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import com.example.MainActivity
import com.example.R

/**
 * Posts safe, throttled backup notifications without ever exposing profile names, document titles,
 * filenames, emails, tokens, or credentials.
 */
interface BackupNotificationSink {
    fun notifyCompleted(profileId: String)
    fun notifyFailed(profileId: String)
    fun notifyNeedsReauth(profileId: String)
    fun notifyWaitingForUnlock(profileId: String)
    fun notifyWaitingForNetwork(profileId: String)
}

class AndroidBackupNotifier(
    context: Context,
    private val nowMillis: () -> Long = { System.currentTimeMillis() }
) : BackupNotificationSink {

    private val appContext = context.applicationContext
    private val throttlePrefs by lazy {
        appContext.getSharedPreferences(THROTTLE_PREFS_NAME, Context.MODE_PRIVATE)
    }

    fun ensureChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = appContext.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                ?: return
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Backup Status",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "Encrypted Google Drive backup completion and action alerts."
                setShowBadge(false)
            }
            manager.createNotificationChannel(channel)
        }
    }

    override fun notifyCompleted(profileId: String) {
        postNotification(
            profileId = profileId,
            kind = "completed",
            title = "Encrypted backup verified",
            body = "Your scheduled KeyStack backup completed and passed integrity checks.",
            throttleWindowMillis = 0L
        )
    }

    override fun notifyFailed(profileId: String) {
        postNotification(
            profileId = profileId,
            kind = "failed",
            title = "Encrypted backup failed",
            body = "A scheduled KeyStack backup could not complete. Open Backup & Recovery for details.",
            throttleWindowMillis = WAITING_THROTTLE_MILLIS
        )
    }

    override fun notifyNeedsReauth(profileId: String) {
        postNotification(
            profileId = profileId,
            kind = "reauth",
            title = "Google Drive sign-in needed",
            body = "Reconnect Google Drive to resume automatic encrypted backups.",
            throttleWindowMillis = ACTION_THROTTLE_MILLIS
        )
    }

    override fun notifyWaitingForUnlock(profileId: String) {
        postNotification(
            profileId = profileId,
            kind = "unlock",
            title = "Unlock vault to finish backup",
            body = "A scheduled backup is waiting. Unlock KeyStack when ready to continue.",
            throttleWindowMillis = WAITING_THROTTLE_MILLIS
        )
    }

    override fun notifyWaitingForNetwork(profileId: String) {
        postNotification(
            profileId = profileId,
            kind = "network",
            title = "Backup waiting for network",
            body = "Your encrypted backup will resume automatically when connectivity returns.",
            throttleWindowMillis = WAITING_THROTTLE_MILLIS
        )
    }

    private fun postNotification(
        profileId: String,
        kind: String,
        title: String,
        body: String,
        throttleWindowMillis: Long
    ) {
        if (!hasNotificationPermission()) return
        ensureChannels()

        val key = "${profileId.hashCode()}_$kind"
        val now = nowMillis()
        if (throttleWindowMillis > 0L) {
            val lastSent = throttlePrefs.getLong(key, 0L)
            if (now - lastSent < throttleWindowMillis) {
                return
            }
        }

        val openIntent = Intent(appContext, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_OPEN_BACKUP_RECOVERY, true)
        }
        val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val pendingIntent = PendingIntent.getActivity(
            appContext,
            notificationIdFor(profileId),
            openIntent,
            pendingFlags
        )

        val notification = NotificationCompat.Builder(appContext, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .addAction(
                0,
                "Open Backup Settings",
                pendingIntent
            )
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(
                appContext,
                Manifest.permission.POST_NOTIFICATIONS
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }

        try {
            NotificationManagerCompat.from(appContext).notify(notificationIdFor(profileId), notification)
            throttlePrefs.edit { putLong(key, now) }
        } catch (_: SecurityException) {
            // Permission revoked concurrently between check and notify; fail safely without crashing.
        }
    }

    private fun hasNotificationPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                appContext,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    private fun notificationIdFor(profileId: String): Int =
        NOTIFICATION_ID_BASE + (profileId.hashCode() and 0x0FFF)

    companion object {
        const val CHANNEL_ID = "keystack_backup_status"
        const val EXTRA_OPEN_BACKUP_RECOVERY = "com.example.action.OPEN_BACKUP_RECOVERY"
        private const val THROTTLE_PREFS_NAME = "keystack_backup_notify_throttle"
        private const val NOTIFICATION_ID_BASE = 7100
        private const val WAITING_THROTTLE_MILLIS = 6L * 60L * 60L * 1000L // 6 hours
        private const val ACTION_THROTTLE_MILLIS = 4L * 60L * 60L * 1000L // 4 hours
    }
}
