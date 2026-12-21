package com.example.auth

import com.example.BuildConfig

/**
 * Runtime configuration for Supabase Auth.
 *
 * SECURITY:
 * - Only the public project URL and publishable/anon key are permitted on Android.
 * - NEVER include service_role keys, SMTP passwords, or email provider secrets.
 */
data class SupabaseAuthConfig(
    val projectUrl: String,
    val anonKey: String,
    val otpExpiryMinutesHint: Int = 10,
    val defaultResendCooldownSeconds: Int = 60
) {
    val normalizedUrl: String
        get() = projectUrl.trim().trimEnd('/')

    val normalizedAnonKey: String
        get() = anonKey.trim()

    val isConfigured: Boolean
        get() = normalizedUrl.startsWith("https://", ignoreCase = true) &&
            !normalizedUrl.contains("YOUR_PROJECT_REF", ignoreCase = true) &&
            !normalizedUrl.contains("PLACEHOLDER", ignoreCase = true) &&
            normalizedAnonKey.isNotEmpty() &&
            !normalizedAnonKey.startsWith("YOUR_", ignoreCase = true) &&
            !normalizedAnonKey.contains("PLACEHOLDER", ignoreCase = true) &&
            !normalizedAnonKey.contains("service_role", ignoreCase = true)

    companion object {
        fun fromBuildConfig(): SupabaseAuthConfig = SupabaseAuthConfig(
            projectUrl = BuildConfig.SUPABASE_URL,
            anonKey = BuildConfig.SUPABASE_ANON_KEY
        )

        /**
         * Partially masks an email address for UI display (e.g., "a•••v@example.com").
         * Never logs or exposes raw OTP codes.
         */
        fun maskEmail(email: String): String {
            val trimmed = email.trim()
            val atIndex = trimmed.indexOf('@')
            if (atIndex <= 0 || atIndex == trimmed.lastIndex) return trimmed
            val local = trimmed.substring(0, atIndex)
            val domain = trimmed.substring(atIndex + 1)
            val maskedLocal = when {
                local.length == 1 -> "${local}•••"
                local.length == 2 -> "${local.first()}•••"
                else -> "${local.first()}•••${local.last()}"
            }
            return "$maskedLocal@$domain"
        }
    }
}
