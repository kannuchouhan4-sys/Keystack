package com.example.backup

import com.example.security.VaultCryptoException
import java.io.IOException

/**
 * Sanitizes backup and restore errors before persisting them to Room or surfacing them in UI.
 *
 * Guarantees:
 * - Never exposes OAuth tokens, JWTs, Authorization headers, credentials, recovery keys,
 *   absolute filesystem paths, stack traces, or raw JSON/HTML response bodies.
 * - Preserves clear, actionable error categories so users know how to proceed.
 * - Never converts unknown failures into misleading success messages.
 */
internal object BackupErrorSanitizer {

    private const val MAX_SAFE_MESSAGE_LENGTH = 180

    private val sensitivePatterns: List<Regex> = listOf(
        Regex("""\bbearer\s+\S+""", RegexOption.IGNORE_CASE),
        Regex("""\bya29\.[A-Za-z0-9._-]+"""),
        Regex("""\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}"""),
        Regex("""\bauthorization\s*[:=]""", RegexOption.IGNORE_CASE),
        Regex("""\b(access_?token|refresh_?token|id_?token|client_?secret|api_?key|secret|password|pin)\s*[:=]""", RegexOption.IGNORE_CASE),
        // Hyphenated recovery-key style blocks (4+ groups of 4 alphanumeric chars)
        Regex("""\b[A-Za-z0-9]{4}(?:-[A-Za-z0-9]{4}){3,}\b"""),
        // Long opaque token-like runs
        Regex("""[A-Za-z0-9+/=_-]{40,}"""),
        // Filesystem / URI paths
        Regex("""(?:/data/|/storage/|/sdcard/|/Users/|/home/|/app/|file://|content://|[A-Za-z]:\\)""", RegexOption.IGNORE_CASE),
        // Stack traces or raw structured response bodies
        Regex("""\n\s*at\s+[\w.$]+\("""),
        Regex("""<!doctype|<html|\{["']""", RegexOption.IGNORE_CASE)
    )

    fun classifyBackupError(error: Throwable): BackupErrorCategory = when (error) {
        is DriveUnauthorizedException -> BackupErrorCategory.AUTH_EXPIRED
        is DriveNetworkException -> BackupErrorCategory.NETWORK
        is DriveHttpException -> when (error.statusCode) {
            401 -> BackupErrorCategory.AUTH_EXPIRED
            403 -> BackupErrorCategory.AUTH_REVOKED
            else -> BackupErrorCategory.INTERRUPTED
        }
        is RestoreJournalDurabilityException -> BackupErrorCategory.INTEGRITY
        is VaultCryptoException -> BackupErrorCategory.INTEGRITY
        else -> {
            val raw = error.message.orEmpty()
            if (raw.contains("integrity", ignoreCase = true) ||
                raw.contains("mismatch", ignoreCase = true) ||
                raw.contains("checksum", ignoreCase = true)
            ) {
                BackupErrorCategory.INTEGRITY
            } else {
                BackupErrorCategory.INTERRUPTED
            }
        }
    }

    fun sanitizeThrowable(
        error: Throwable,
        fallback: String = "Encrypted backup could not be completed."
    ): String = when (error) {
        is DriveUnauthorizedException ->
            "Google Drive authorization expired. Please reconnect your account."
        is DriveNotFoundException ->
            "Backup file was not found in Google Drive."
        is DriveNetworkException ->
            "Network error while communicating with Google Drive. Check your connection and try again."
        is DriveHttpException -> sanitizeHttpStatus(error.statusCode)
        is RestoreJournalDurabilityException ->
            "Vault recovery durability could not be confirmed. Your preserved vault files remain protected."
        is VaultCryptoException -> sanitizeCryptoError(error.message)
        is IllegalStateException -> {
            val msg = error.message.orEmpty()
            if (msg.contains("already running", ignoreCase = true)) {
                "Another backup or restore operation is already running."
            } else {
                fallback
            }
        }
        is IOException -> sanitizeMessage(error.message, fallback)
        else -> sanitizeMessage(error.message, fallback)
    }

    fun sanitizeMessage(rawMessage: String?, fallback: String): String {
        val trimmed = rawMessage?.trim().orEmpty()
        if (trimmed.isEmpty()) return fallback
        if (trimmed.length > MAX_SAFE_MESSAGE_LENGTH) return fallback
        if (containsSensitiveContent(trimmed)) return fallback
        // Reject raw multi-line internal messages or exception class dumps.
        if (trimmed.contains('\n') || trimmed.contains('\r')) return fallback
        if (trimmed.contains("Exception") || trimmed.contains("Throwable")) return fallback
        return trimmed
    }

    private fun sanitizeHttpStatus(statusCode: Int): String = when (statusCode) {
        401 -> "Google Drive authorization expired. Please reconnect your account."
        403 -> "Google Drive denied access to backup storage. Please reconnect your account."
        404 -> "Backup file was not found in Google Drive."
        429 -> "Google Drive rate limit reached. Please try again in a moment."
        in 500..599 -> "Google Drive is temporarily unavailable. Please try again later."
        else -> "Google Drive request failed (HTTP $statusCode)."
    }

    private fun sanitizeCryptoError(rawMessage: String?): String {
        val msg = rawMessage.orEmpty()
        return when {
            msg.contains("recovery key", ignoreCase = true) ->
                "The recovery key did not match this backup."
            msg.contains("forbidden field", ignoreCase = true) ->
                "Backup was rejected because it contained disallowed sensitive data."
            msg.contains("version", ignoreCase = true) ->
                "This backup format version is not supported by this app."
            msg.contains("checksum", ignoreCase = true) || msg.contains("mismatch", ignoreCase = true) ->
                "Backup integrity verification failed. Your existing local vault is unchanged."
            else ->
                "Encrypted backup integrity check failed. Your existing local vault is unchanged."
        }
    }

    internal fun containsSensitiveContent(text: String): Boolean {
        if (text.contains('{') || text.contains('}')) return true
        return sensitivePatterns.any { it.containsMatchIn(text) }
    }
}
