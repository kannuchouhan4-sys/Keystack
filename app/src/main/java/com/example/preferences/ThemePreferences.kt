package com.example.preferences

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.ui.theme.AppThemeMode
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.keyStackDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "keystack_ui_preferences"
)

/**
 * Persists lightweight UI preferences (theme mode) locally using Jetpack DataStore.
 */
class ThemePreferences(private val context: Context) {

    private val themeModeKey = stringPreferencesKey("theme_mode")

    val themeModeFlow: Flow<AppThemeMode> = context.keyStackDataStore.data.map { prefs ->
        AppThemeMode.fromStorageKey(prefs[themeModeKey])
    }

    suspend fun setThemeMode(mode: AppThemeMode) {
        context.keyStackDataStore.edit { prefs ->
            prefs[themeModeKey] = mode.storageKey
        }
    }
}
