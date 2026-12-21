package com.example.auth

import android.content.Context
import android.util.Base64
import com.example.security.AndroidKeystoreMasterKeyCipher
import com.example.security.MasterKeyCipher
import com.example.security.VaultCryptoEngine
import java.io.File
import java.nio.charset.StandardCharsets
import org.json.JSONObject

/**
 * Persistence contract for Supabase Auth sessions.
 * Production builds MUST use [KeystoreEncryptedSessionStore].
 */
interface SessionStore {
    fun save(session: AuthSession)
    fun load(): AuthSession?
    fun clear()
}

/**
 * Stores Supabase Auth sessions encrypted at rest with envelope encryption:
 * - A fresh random 256-bit AES-GCM session DEK encrypts the serialized session JSON.
 * - That 256-bit DEK is wrapped by [MasterKeyCipher] (`AndroidKeystoreMasterKeyCipher` in production,
 *   non-exportable hardware-backed AES-256-GCM key).
 * - Stored under `filesDir/secure_auth/supabase_session.enc`, excluded from Android Auto Backup
 *   and device transfer in `backup_rules.xml` and `data_extraction_rules.xml`.
 * - Zero plaintext tokens in SharedPreferences, DataStore, Room, or WorkManager.
 */
class KeystoreEncryptedSessionStore(
    private val storageFile: File,
    private val masterKeyCipher: MasterKeyCipher
) : SessionStore {

    constructor(context: Context) : this(
        storageFile = File(
            File(context.applicationContext.filesDir, SECURE_AUTH_DIR),
            SESSION_FILE_NAME
        ),
        masterKeyCipher = AndroidKeystoreMasterKeyCipher(SESSION_KEYSTORE_ALIAS)
    )

    override fun save(session: AuthSession) {
        val parent = storageFile.parentFile ?: return
        if (!parent.exists()) parent.mkdirs()

        val json = JSONObject().apply {
            put("accessToken", session.accessToken)
            put("refreshToken", session.refreshToken)
            put("expiresAtEpochSeconds", session.expiresAtEpochSeconds)
            put("userId", session.user.userId)
            put("email", session.user.email)
            put("emailVerified", session.user.emailVerified)
            if (session.user.emailConfirmedAt != null) {
                put("emailConfirmedAt", session.user.emailConfirmedAt)
            }
        }.toString()

        val plaintextBytes = json.toByteArray(StandardCharsets.UTF_8)
        val sessionDek = VaultCryptoEngine.generateDataKey()
        try {
            val wrappedDek = masterKeyCipher.wrap(sessionDek, SESSION_KEY_AAD)
            val encryptedPayload = VaultCryptoEngine.encryptBytes(
                keyBytes = sessionDek,
                plaintext = plaintextBytes,
                associatedData = SESSION_PAYLOAD_AAD
            )
            val envelope = JSONObject().apply {
                put("v", ENVELOPE_VERSION)
                put("wrappedDek", Base64.encodeToString(wrappedDek, Base64.NO_WRAP))
                put("payload", Base64.encodeToString(encryptedPayload, Base64.NO_WRAP))
            }.toString()

            val tempFile = File(parent, "${storageFile.name}.tmp")
            tempFile.writeBytes(envelope.toByteArray(StandardCharsets.UTF_8))
            if (!tempFile.renameTo(storageFile)) {
                storageFile.writeBytes(tempFile.readBytes())
                tempFile.delete()
            }
        } finally {
            plaintextBytes.fill(0)
            sessionDek.fill(0)
        }
    }

    override fun load(): AuthSession? {
        if (!storageFile.exists() || !storageFile.isFile) return null
        return try {
            val envelope = JSONObject(String(storageFile.readBytes(), StandardCharsets.UTF_8))
            if (envelope.optInt("v", -1) != ENVELOPE_VERSION) {
                clear()
                return null
            }
            val wrappedDek = Base64.decode(envelope.getString("wrappedDek"), Base64.NO_WRAP)
            val encryptedPayload = Base64.decode(envelope.getString("payload"), Base64.NO_WRAP)
            val sessionDek = masterKeyCipher.unwrap(wrappedDek, SESSION_KEY_AAD)
            try {
                val plaintext = VaultCryptoEngine.decryptBytes(
                    keyBytes = sessionDek,
                    envelope = encryptedPayload,
                    associatedData = SESSION_PAYLOAD_AAD
                )
                try {
                    val json = JSONObject(String(plaintext, StandardCharsets.UTF_8))
                    val accessToken = json.optString("accessToken", "")
                    val refreshToken = json.optString("refreshToken", "")
                    val userId = json.optString("userId", "")
                    val email = json.optString("email", "")
                    if (accessToken.isBlank() || refreshToken.isBlank() || userId.isBlank() || email.isBlank()) {
                        clear()
                        return null
                    }
                    AuthSession(
                        accessToken = accessToken,
                        refreshToken = refreshToken,
                        expiresAtEpochSeconds = json.optLong("expiresAtEpochSeconds", 0L),
                        user = AuthAccountUser(
                            userId = userId,
                            email = email,
                            emailVerified = json.optBoolean("emailVerified", false),
                            emailConfirmedAt = json.optString("emailConfirmedAt", "").ifBlank { null }
                        )
                    )
                } finally {
                    plaintext.fill(0)
                }
            } finally {
                sessionDek.fill(0)
            }
        } catch (_: Exception) {
            // Corrupted or Keystore-invalidated session file — fail closed by clearing it.
            clear()
            null
        }
    }

    override fun clear() {
        runCatching {
            if (storageFile.exists()) {
                // Overwrite before deleting on a best-effort basis.
                val length = storageFile.length().coerceIn(0L, 64_000L).toInt()
                if (length > 0) {
                    storageFile.writeBytes(ByteArray(length))
                }
                storageFile.delete()
            }
            val tmp = storageFile.parentFile?.let { File(it, "${storageFile.name}.tmp") }
            if (tmp != null && tmp.exists()) {
                tmp.delete()
            }
        }
    }

    companion object {
        const val SECURE_AUTH_DIR = "secure_auth"
        const val SESSION_FILE_NAME = "supabase_session.enc"
        const val SESSION_KEYSTORE_ALIAS = "keystack_supabase_session_key_v1"
        private const val ENVELOPE_VERSION = 1
        private val SESSION_KEY_AAD = "keystack:auth:session_dek:v1".toByteArray(StandardCharsets.UTF_8)
        private val SESSION_PAYLOAD_AAD = "keystack:auth:session_payload:v1".toByteArray(StandardCharsets.UTF_8)
    }
}

/**
 * In-memory [SessionStore] strictly for JVM unit tests.
 */
class InMemorySessionStore : SessionStore {
    private var saved: AuthSession? = null
    override fun save(session: AuthSession) {
        saved = session
    }
    override fun load(): AuthSession? = saved
    override fun clear() {
        saved = null
    }
}
