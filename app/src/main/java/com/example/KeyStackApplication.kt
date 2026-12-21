package com.example

import android.app.Application
import androidx.work.Configuration
import com.example.backup.AppBackupContainer
import com.example.backup.BackupWorkerFactory

/**
 * Custom Application providing a process-death-safe [BackupWorkerFactory] to WorkManager and
 * ensuring backup notification channels exist before any background worker executes.
 */
class KeyStackApplication : Application(), Configuration.Provider {

    override fun onCreate() {
        super.onCreate()
        AppBackupContainer.get(this).notifier.ensureChannels()
    }

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder()
            .setWorkerFactory(BackupWorkerFactory())
            .build()
}
