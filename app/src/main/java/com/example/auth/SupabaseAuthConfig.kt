package com.example.auth

import com.example.BuildConfig

import java.net.URI
import org.json.JSONObject

/**
 * Runtime configuration for Supabase Auth.
 *
 * SECURITY:
 * - Only the public project URL and publishable/anon key are permitted on Android.
 * - NEVER include service_role keys, sb_secret_ keys, SMTP passwords, or email provider secrets.
 * - Validation failures never log or echo URL or key values.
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
        get() = isValidSupabaseProjectUrl(normalizedUrl) && isValidPublicApiKey(normalizedAnonKey)

    companion object {
        private val PROJECT_REF_REGEX = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
        private val PUBLISHABLE_KEY_REGEX = Regex("^sb_publishable_[A-Za-z0-9_-]{16,}$")
        private val JWT_SEGMENT_REGEX = Regex("^[A-Za-z0-9_-]+$")
        private val IPV4_REGEX = Regex("^\\d{1,3}(?:\\.\\d{1,3}){3}$")
        private val ALLOWED_SUPABASE_SUFFIXES = listOf(".supabase.co", ".supabase.in")

        fun fromBuildConfig(): SupabaseAuthConfig = SupabaseAuthConfig(
            projectUrl = BuildConfig.SUPABASE_URL,
            anonKey = BuildConfig.SUPABASE_ANON_KEY
        )

        /**
         * Validates that [rawUrl] is a clean HTTPS Supabase project URL with no userinfo,
         * query parameters, fragments, path garbage, placeholders, localhost, or IP literals.
         */
        fun isValidSupabaseProjectUrl(rawUrl: String): Boolean {
            val candidate = rawUrl.trim().trimEnd('/')
            if (candidate.isEmpty()) return false
            if (candidate.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }) return false

            val lower = candidate.lowercase()
            if (lower.contains("your_project_ref") ||
                lower.contains("your-project-ref") ||
                lower.contains("placeholder") ||
                lower.contains("example_ref") ||
                candidate.contains('<') ||
                candidate.contains('>')
            ) {
                return false
            }

            val uri = runCatching { URI(candidate) }.getOrNull() ?: return false
            if (!uri.scheme.equals("https", ignoreCase = true)) return false
            if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return false
            if (uri.port != -1 && uri.port != 443) return false

            val path = uri.rawPath.orEmpty()
            if (path.isNotEmpty() && path != "/") return false

            val host = uri.host?.lowercase() ?: return false
            if (host == "localhost" || host.endsWith(".local") || host.contains(':') || IPV4_REGEX.matches(host)) {
                return false
            }

            val matchedSuffix = ALLOWED_SUPABASE_SUFFIXES.firstOrNull { host.endsWith(it) } ?: return false
            val projectRef = host.removeSuffix(matchedSuffix)
            if (projectRef.isEmpty() || projectRef.contains('.')) return false
            return PROJECT_REF_REGEX.matches(projectRef)
        }

        /**
         * Validates that [rawKey] is a public client key (`sb_publishable_...` or legacy anon JWT
         * with `role == "anon"`). Rejects `service_role` keys, `sb_secret_` keys, placeholders,
         * malformed keys, and any JWT carrying a non-anon role.
         */
        fun isValidPublicApiKey(rawKey: String): Boolean {
            val candidate = rawKey.trim()
            if (candidate.isEmpty()) return false
            if (candidate.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }) return false

            val lower = candidate.lowercase()
            if (lower.startsWith("your_") ||
                lower.startsWith("sb_secret_") ||
                lower.contains("placeholder") ||
                lower.contains("service_role") ||
                candidate.contains('<') ||
                candidate.contains('>')
            ) {
                return false
            }

            if (PUBLISHABLE_KEY_REGEX.matches(candidate)) {
                return true
            }

            val parts = candidate.split('.')
            if (parts.size != 3) return false
            if (parts.any { it.isEmpty() || !JWT_SEGMENT_REGEX.matches(it) }) return false

            val payloadBytes = decodeBase64Url(parts[1]) ?: return false
            val role = runCatching {
                JSONObject(String(payloadBytes, Charsets.UTF_8)).optString("role", "")
            }.getOrNull() ?: return false

            return role.equals("anon", ignoreCase = true)
        }

        private fun decodeBase64Url(input: String): ByteArray? {
            if (input.length % 4 == 1) return null
            val out = ByteArray((input.length * 3) / 4)
            var outIdx = 0
            var buffer = 0
            var bitsCollected = 0
            for (ch in input) {
                val value = when (ch) {
                    in 'A'..'Z' -> ch - 'A'
                    in 'a'..'z' -> ch - 'a' + 26
                    in '0'..'9' -> ch - '0' + 52
                    '-' -> 62
                    '_' -> 63
                    else -> return null
                }
                buffer = (buffer shl 6) or value
                bitsCollected += 6
                if (bitsCollected >= 8) {
                    bitsCollected -= 8
                    if (outIdx >= out.size) return null
                    out[outIdx++] = ((buffer shr bitsCollected) and 0xFF).toByte()
                }
            }
            return if (outIdx == out.size) out else out.copyOf(outIdx)
        }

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
