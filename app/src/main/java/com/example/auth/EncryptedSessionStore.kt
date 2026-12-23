package com.example.auth

import android.content.Context
import android.os.Build
import android.util.Base64
import com.example.security.AndroidKeystoreMasterKeyCipher
import com.example.security.KeyInvalidatedException
import com.example.security.MasterKeyCipher
import com.example.security.VaultCryptoEngine
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.CopyOption
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Asynchronous persistence contract for Supabase Auth sessions.
 * All disk I/O and cryptographic operations execute off the Android main thread.
 * Production builds MUST use [KeystoreEncryptedSessionStore].
 */
interface SessionStore {
    suspend fun save(session: AuthSession)
    suspend fun load(): AuthSession?

    /**
     * Removes the persisted session file and any temporary session files.
     * MUST throw [IOException] if removal fails rather than silently succeeding.
     */
    suspend fun clear()
}

/**
 * Stores Supabase Auth sessions encrypted at rest with envelope encryption:
 * - A fresh random 256-bit AES-GCM session DEK encrypts the serialized session JSON.
 * - That 256-bit DEK is wrapped by [MasterKeyCipher] (`AndroidKeystoreMasterKeyCipher` in production,
 *   non-exportable hardware-backed AES-256-GCM key).
 * - All reads, writes, encryption, decryption, and deletions run on [ioDispatcher] (`Dispatchers.IO`)
 *   and are serialized with a [Mutex] to prevent races between save, load, refresh, and sign-out.
 * - Writes go to a unique temp file in the same directory, flush + `fd.sync()`, and perform a strict
 *   atomic move without falling back to non-atomic replacement. If `ATOMIC_MOVE` is unsupported on
 *   API 26+, replacement fails with [IOException] and preserves the previous valid session file.
 * - On flash storage, overwriting file bytes does not guarantee physical media erasure; session
 *   confidentiality relies on AES-256-GCM encryption under the non-exportable Keystore key.
 * - Never falls back to plaintext storage or an insecure software key.
 */
class KeystoreEncryptedSessionStore(
    private val storageFile: File,
    private val masterKeyCipher: MasterKeyCipher,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val fileMover: (source: File, target: File) -> Unit = ::atomicReplaceFile,
    private val fileDeleter: (file: File) -> Unit = ::deleteFileOrThrow
) : SessionStore {

    private val mutex = Mutex()

    constructor(context: Context) : this(
        storageFile = File(
            File(context.applicationContext.filesDir, SECURE_AUTH_DIR),
            SESSION_FILE_NAME
        ),
        masterKeyCipher = AndroidKeystoreMasterKeyCipher(SESSION_KEYSTORE_ALIAS)
    )

    override suspend fun save(session: AuthSession): Unit = withContext(ioDispatcher) {
        mutex.withLock {
            saveLocked(session, allowKeyResetOnInvalidation = true)
        }
    }

    override suspend fun load(): AuthSession? = withContext(ioDispatcher) {
        mutex.withLock {
            loadLocked()
        }
    }

    override suspend fun clear(): Unit = withContext(ioDispatcher) {
        mutex.withLock {
            clearLocked()
        }
    }

    private fun saveLocked(session: AuthSession, allowKeyResetOnInvalidation: Boolean) {
        val parent = storageFile.parentFile
            ?: throw IOException("Session storage parent directory is missing.")
        if (!parent.exists() && !parent.mkdirs()) {
            throw IOException("Unable to create session storage directory.")
        }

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
        var envelopeBytes: ByteArray? = null
        var tempFile: File? = null
        try {
            val wrappedDek = try {
                masterKeyCipher.wrap(sessionDek, SESSION_KEY_AAD)
            } catch (e: KeyInvalidatedException) {
                if (allowKeyResetOnInvalidation && masterKeyCipher.deleteKey()) {
                    // Only the dedicated Supabase session alias is rotated — NEVER the vault master key.
                    clearLocked()
                    masterKeyCipher.wrap(sessionDek, SESSION_KEY_AAD)
                } else {
                    throw e
                }
            }

            val encryptedPayload = VaultCryptoEngine.encryptBytes(
                keyBytes = sessionDek,
                plaintext = plaintextBytes,
                associatedData = SESSION_PAYLOAD_AAD
            )
            val envelopeJson = JSONObject().apply {
                put("v", ENVELOPE_VERSION)
                put("wrappedDek", Base64.encodeToString(wrappedDek, Base64.NO_WRAP))
                put("payload", Base64.encodeToString(encryptedPayload, Base64.NO_WRAP))
            }.toString()
            envelopeBytes = envelopeJson.toByteArray(StandardCharsets.UTF_8)

            tempFile = File.createTempFile(TEMP_PREFIX, TEMP_SUFFIX, parent)
            FileOutputStream(tempFile).use { fos ->
                fos.write(envelopeBytes)
                fos.flush()
                fos.fd.sync()
            }

            fileMover(tempFile, storageFile)
        } catch (ce: CancellationException) {
            throw ce
        } finally {
            plaintextBytes.fill(0)
            sessionDek.fill(0)
            envelopeBytes?.fill(0)
            if (tempFile != null && tempFile.exists()) {
                runCatching { fileDeleter(tempFile) }
            }
        }
    }

    private fun loadLocked(): AuthSession? {
        if (!storageFile.exists() || !storageFile.isFile) return null
        return try {
            val envelope = JSONObject(String(storageFile.readBytes(), StandardCharsets.UTF_8))
            if (envelope.optInt("v", -1) != ENVELOPE_VERSION) {
                clearLocked()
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
                        clearLocked()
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
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            // Corrupted, tampered, or Keystore-invalidated session file — fail closed by clearing it.
            // Deletion failures propagate as IOException rather than being silently swallowed.
            clearLocked()
            null
        }
    }

    private fun clearLocked() {
        var firstFailure: IOException? = null
        try {
            fileDeleter(storageFile)
        } catch (e: IOException) {
            firstFailure = e
        }

        val tempFiles = storageFile.parentFile?.listFiles()?.filter { file ->
            file.isFile && (
                file.name == "${storageFile.name}.tmp" ||
                    (file.name.startsWith(TEMP_PREFIX) && file.name.endsWith(TEMP_SUFFIX))
                )
        }.orEmpty()

        for (tmp in tempFiles) {
            try {
                fileDeleter(tmp)
            } catch (e: IOException) {
                if (firstFailure == null) {
                    firstFailure = e
                }
            }
        }

        if (firstFailure != null) {
            throw firstFailure
        }
    }

    companion object {
        const val SECURE_AUTH_DIR = "secure_auth"
        const val SESSION_FILE_NAME = "supabase_session.enc"
        const val SESSION_KEYSTORE_ALIAS = "keystack_supabase_session_key_v1"
        private const val TEMP_PREFIX = "supabase_session.tmp."
        private const val TEMP_SUFFIX = ".part"
        private const val ENVELOPE_VERSION = 1
        private val SESSION_KEY_AAD = "keystack:auth:session_dek:v1".toByteArray(StandardCharsets.UTF_8)
        private val SESSION_PAYLOAD_AAD = "keystack:auth:session_payload:v1".toByteArray(StandardCharsets.UTF_8)

        /**
         * Deletes [file] or throws [IOException] if it still exists after deletion attempt.
         * Does not claim physical flash-storage erasure; encryption protects data at rest.
         */
        internal fun deleteFileOrThrow(file: File) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                Files.deleteIfExists(file.toPath())
            } else if (file.exists() && !file.delete() && file.exists()) {
                throw IOException("Failed to delete session file: ${file.name}")
            }
        }

        /**
         * Strictly atomic same-directory replacement.
         *
         * - On API 26+, requires [StandardCopyOption.ATOMIC_MOVE] with
         *   [StandardCopyOption.REPLACE_EXISTING]. If the filesystem does not support atomic move,
         *   [java.nio.file.AtomicMoveNotSupportedException] (an [IOException]) propagates without
         *   falling back to a non-atomic move or overwriting the active session file.
         * - On API 24–25, relies on POSIX `rename(2)` via [File.renameTo] within the same directory;
         *   if it returns `false`, throws [IOException] without modifying [target].
         */
        internal fun atomicReplaceFile(source: File, target: File) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                moveAtomicallyApi26Plus(source, target) { src, dst, options ->
                    Files.move(src, dst, *options)
                }
            } else if (!source.renameTo(target)) {
                throw IOException("Failed to atomically replace session file.")
            }
        }

        @androidx.annotation.RequiresApi(Build.VERSION_CODES.O)
        internal fun moveAtomicallyApi26Plus(
            source: File,
            target: File,
            mover: (source: Path, target: Path, options: Array<out CopyOption>) -> Path
        ) {
            mover(
                source.toPath(),
                target.toPath(),
                arrayOf(StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            )
        }
    }
}

/**
 * Thread-safe in-memory [SessionStore] strictly for JVM unit tests.
 */
class InMemorySessionStore : SessionStore {
    private val mutex = Mutex()
    private var saved: AuthSession? = null

    override suspend fun save(session: AuthSession) {
        mutex.withLock { saved = session }
    }

    override suspend fun load(): AuthSession? = mutex.withLock { saved }

    override suspend fun clear() {
        mutex.withLock { saved = null }
    }
}
