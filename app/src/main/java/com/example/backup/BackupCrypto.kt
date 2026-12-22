package com.example.backup

import android.util.Base64
import com.example.security.VaultCryptoEngine
import com.example.security.VaultCryptoException
import java.io.BufferedInputStream
import java.io.File
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import org.json.JSONArray
import org.json.JSONObject

/**
 * Cryptographic helpers for KeyStack encrypted backups.
 *
 * Reuses [VaultCryptoEngine] AES-256-GCM encryption with a fresh 12-byte random nonce and
 * backup-specific AAD binding `(profileId, backupId, formatVersion, schemaVersion)`.
 * Also provides streaming 64 KiB SHA-256 checksumming and strict forbidden-field enforcement
 * so device-specific keys and plaintext secrets can never enter a backup package.
 */
object BackupCrypto {

    /**
     * Keys strictly forbidden anywhere inside an uploaded backup manifest or encrypted payload.
     */
    val FORBIDDEN_BACKUP_KEYS: Set<String> = setOf(
        "pinkeyenvelope",
        "pinkeyenvelopebase64",
        "biometrickeyenvelopebase64",
        "biometrickeyenvelope",
        "wrappeddekbase64",
        "wrappeddek",
        "pin",
        "password",
        "recoverykey",
        "rawdek",
        "accesstoken",
        "refreshtoken",
        "refresh_token",
        "hwivb64"
    )

    fun manifestAad(
        profileId: String,
        backupId: String,
        formatVersion: Int = BACKUP_FORMAT_VERSION,
        schemaVersion: Int = BACKUP_SCHEMA_VERSION
    ): ByteArray =
        "keystack:backup:manifest:$profileId:$backupId:fmt$formatVersion:sch$schemaVersion"
            .toByteArray(StandardCharsets.UTF_8)

    fun encryptManifest(
        dekBytes: ByteArray,
        profileId: String,
        backupId: String,
        plaintextJsonBytes: ByteArray,
        formatVersion: Int = BACKUP_FORMAT_VERSION,
        schemaVersion: Int = BACKUP_SCHEMA_VERSION
    ): String {
        val encrypted = VaultCryptoEngine.encryptBytes(
            keyBytes = dekBytes,
            plaintext = plaintextJsonBytes,
            associatedData = manifestAad(profileId, backupId, formatVersion, schemaVersion)
        )
        return Base64.encodeToString(encrypted, Base64.NO_WRAP)
    }

    fun decryptManifest(
        dekBytes: ByteArray,
        profileId: String,
        backupId: String,
        encryptedManifestBase64: String,
        formatVersion: Int = BACKUP_FORMAT_VERSION,
        schemaVersion: Int = BACKUP_SCHEMA_VERSION
    ): ByteArray {
        val envelope = try {
            Base64.decode(encryptedManifestBase64, Base64.NO_WRAP)
        } catch (e: Exception) {
            throw VaultCryptoException("Backup manifest encoding is corrupted.", e)
        }
        return VaultCryptoEngine.decryptBytes(
            keyBytes = dekBytes,
            envelope = envelope,
            associatedData = manifestAad(profileId, backupId, formatVersion, schemaVersion)
        )
    }

    fun sha256Hex(file: File): String =
        file.inputStream().use { sha256Hex(it) }

    fun sha256Hex(input: InputStream): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffered = BufferedInputStream(input, BACKUP_STREAM_BUFFER_BYTES)
        val buffer = ByteArray(BACKUP_STREAM_BUFFER_BYTES)
        while (true) {
            val read = buffered.read(buffer)
            if (read == -1) break
            digest.update(buffer, 0, read)
        }
        return digest.digest().toLowerHex()
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        return digest.digest(bytes).toLowerHex()
    }

    /**
     * Constant-time SHA-256 hex digest comparison preventing timing side-channels.
     */
    fun verifySha256Hex(expectedHex: String, actualHex: String): Boolean {
        val a = expectedHex.trim().lowercase().toByteArray(StandardCharsets.US_ASCII)
        val b = actualHex.trim().lowercase().toByteArray(StandardCharsets.US_ASCII)
        if (a.size != 64 || b.size != 64) return false
        return MessageDigest.isEqual(a, b)
    }

    /**
     * Recursively inspects a JSON object/array string and throws [VaultCryptoException] if any
     * forbidden device-key or plaintext-secret key appears anywhere in the payload.
     */
    fun assertNoForbiddenFields(jsonString: String) {
        val trimmed = jsonString.trim()
        if (trimmed.isEmpty()) {
            throw VaultCryptoException("Backup JSON payload is empty.")
        }
        try {
            if (trimmed.startsWith("[")) {
                inspectArray(JSONArray(trimmed))
            } else {
                inspectObject(JSONObject(trimmed))
            }
        } catch (e: VaultCryptoException) {
            throw e
        } catch (e: Exception) {
            throw VaultCryptoException("Backup JSON payload is malformed.", e)
        }
    }

    private fun inspectObject(obj: JSONObject) {
        val keys = obj.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            val normalized = key.lowercase()
            if (normalized in FORBIDDEN_BACKUP_KEYS) {
                throw VaultCryptoException("Backup rejected: forbidden field '$key' detected.")
            }
            val value: Any? = obj.opt(key)
            if (value is JSONObject) {
                inspectObject(value)
            } else if (value is JSONArray) {
                inspectArray(value)
            }
        }
    }

    private fun inspectArray(arr: JSONArray) {
        for (i in 0 until arr.length()) {
            val value: Any? = arr.opt(i)
            if (value is JSONObject) {
                inspectObject(value)
            } else if (value is JSONArray) {
                inspectArray(value)
            }
        }
    }

    private fun ByteArray.toLowerHex(): String {
        val chars = CharArray(size * 2)
        val hex = "0123456789abcdef"
        for (i in indices) {
            val v = this[i].toInt() and 0xFF
            chars[i * 2] = hex[v ushr 4]
            chars[i * 2 + 1] = hex[v and 0x0F]
        }
        return String(chars)
    }
}
