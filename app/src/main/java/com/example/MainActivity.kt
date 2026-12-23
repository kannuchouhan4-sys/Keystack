package com.example

import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.backup.AndroidBackupNotifier
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.navigation.AppNavigation
import com.example.ui.state.ThemeViewModel
import com.example.ui.theme.KeyStackTheme
import java.io.File

class MainActivity : FragmentActivity() {

    private val themeViewModel: ThemeViewModel by viewModels()
    private var openBackupRequested by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        openBackupRequested = savedInstanceState?.getBoolean(KEY_OPEN_BACKUP_REQUESTED, false) == true
        handleBackupNavigationIntent(intent)
        cleanupSecureViewerCache()
        enableEdgeToEdge()
        setContent {
            val themeMode by themeViewModel.themeMode.collectAsStateWithLifecycle()
            KeyStackTheme(themeMode = themeMode) {
                AppNavigation(
                    themeMode = themeMode,
                    onSelectThemeMode = themeViewModel::setThemeMode,
                    openBackupRequested = openBackupRequested,
                    onConsumeOpenBackupRequest = { openBackupRequested = false }
                )
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(KEY_OPEN_BACKUP_REQUESTED, openBackupRequested)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleBackupNavigationIntent(intent)
    }

    override fun onDestroy() {
        cleanupSecureViewerCache()
        super.onDestroy()
    }

    private fun handleBackupNavigationIntent(intent: Intent?) {
        if (intent?.getBooleanExtra(AndroidBackupNotifier.EXTRA_OPEN_BACKUP_RECOVERY, false) == true) {
            openBackupRequested = true
            intent.removeExtra(AndroidBackupNotifier.EXTRA_OPEN_BACKUP_RECOVERY)
        }
    }

    private fun cleanupSecureViewerCache() {
        runCatching {
            File(cacheDir, EncryptedDocumentRepository.VIEWER_CACHE_DIR)
                .listFiles()
                ?.forEach { it.delete() }
        }
    }

    companion object {
        private const val KEY_OPEN_BACKUP_REQUESTED = "keystack_open_backup_requested"
    }
}
