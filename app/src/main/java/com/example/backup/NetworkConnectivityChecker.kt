package com.example.backup

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities

/**
 * Checks whether validated/usable network connectivity is currently available without requiring
 * any foreground UI state.
 */
interface NetworkConnectivityChecker {
    fun isNetworkAvailable(): Boolean
}

class AndroidNetworkConnectivityChecker(context: Context) : NetworkConnectivityChecker {

    private val appContext = context.applicationContext

    override fun isNetworkAvailable(): Boolean {
        val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return false
        val network = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    }
}
