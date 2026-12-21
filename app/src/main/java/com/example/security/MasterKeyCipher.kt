package com.example.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

open class VaultCryptoException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Thrown when an Android Keystore key has been permanently invalidated (for example,
 * after lock-screen credential changes or hardware keystore reset).
 */
class KeyInvalidatedException(message: String, cause: Throwable? = null) : VaultCryptoException(message, cause)

/**
 * Abstraction for wrapping/unwrapping per-profile 256-bit data encryption keys.
 * Production builds ALWAYS use [AndroidKeystoreMasterKeyCipher]; JVM unit tests can
 * supply a real in-memory AES-256-GCM implementation without weakening encryption.
 */
interface MasterKeyCipher {
    fun wrap(plaintextKey: ByteArray, associatedData: ByteArray): ByteArray
    fun unwrap(wrappedPayload: ByteArray, associatedData: ByteArray): ByteArray

    /**
     * Deletes the underlying key alias if supported.
     *
     * CRITICAL: NEVER invoke this on the vault master key ([AndroidKeystoreMasterKeyCipher.MASTER_KEY_ALIAS]).
     * Only ephemeral/account-session aliases (such as Supabase session storage) may rotate after invalidation.
     */
    fun deleteKey(): Boolean = false
}

/**
 * Non-exportable AES-256-GCM installation-level master key backed by Android Keystore.
 */
class AndroidKeystoreMasterKeyCipher(
    private val keyAlias: String = MASTER_KEY_ALIAS
) : MasterKeyCipher {

    private fun getOrCreateMasterKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    override fun deleteKey(): Boolean {
        if (keyAlias == MASTER_KEY_ALIAS) {
            return false
        }
        return runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(keyAlias)) {
                keyStore.deleteEntry(keyAlias)
            }
            true
        }.getOrDefault(false)
    }

    override fun wrap(plaintextKey: ByteArray, associatedData: ByteArray): ByteArray {
        if (plaintextKey.size != 32) {
            throw VaultCryptoException("Invalid data encryption key length.")
        }
        return try {
            val masterKey = getOrCreateMasterKey()
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, masterKey)
            cipher.updateAAD(associatedData)
            val iv = cipher.iv
            val ciphertext = cipher.doFinal(plaintextKey)
            ByteBuffer.allocate(2 + iv.size + ciphertext.size)
                .put(ENVELOPE_VERSION)
                .put(iv.size.toByte())
                .put(iv)
                .put(ciphertext)
                .array()
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw KeyInvalidatedException("Android Keystore key has been permanently invalidated.", e)
        } catch (e: VaultCryptoException) {
            throw e
        } catch (e: Exception) {
            throw VaultCryptoException("Failed to wrap key with Android Keystore.", e)
        }
    }

    override fun unwrap(wrappedPayload: ByteArray, associatedData: ByteArray): ByteArray {
        return try {
            val buffer = ByteBuffer.wrap(wrappedPayload)
            if (buffer.remaining() < 2) {
                throw VaultCryptoException("Wrapped key payload is truncated.")
            }
            val version = buffer.get()
            if (version != ENVELOPE_VERSION) {
                throw VaultCryptoException("Unsupported wrapped key version.")
            }
            val ivLen = buffer.get().toInt() and 0xFF
            if (ivLen !in 12..16 || buffer.remaining() <= ivLen + GCM_TAG_BYTES) {
                throw VaultCryptoException("Invalid wrapped key IV metadata.")
            }
            val iv = ByteArray(ivLen)
            buffer.get(iv)
            val ciphertext = ByteArray(buffer.remaining())
            buffer.get(ciphertext)

            val masterKey = getOrCreateMasterKey()
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, masterKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(associatedData)
            cipher.doFinal(ciphertext)
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw KeyInvalidatedException("Android Keystore key has been permanently invalidated.", e)
        } catch (e: AEADBadTagException) {
            throw VaultCryptoException("Key authentication failed. Keystore key may have changed.", e)
        } catch (e: VaultCryptoException) {
            throw e
        } catch (e: Exception) {
            throw VaultCryptoException("Unable to unwrap key.", e)
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val MASTER_KEY_ALIAS = "keystack_master_key_v1"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val GCM_TAG_BYTES = 16
        private const val ENVELOPE_VERSION: Byte = 1
    }
}

/**
 * Software AES-256-GCM [MasterKeyCipher] used strictly in local JVM/Robolectric tests
 * where the hardware AndroidKeyStore provider is unavailable.
 */
class JceMasterKeyCipher(
    keyBytes: ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }
) : MasterKeyCipher {

    private val masterKey: SecretKey = SecretKeySpec(keyBytes.copyOf(), "AES")
    private val random = SecureRandom()

    override fun wrap(plaintextKey: ByteArray, associatedData: ByteArray): ByteArray {
        val iv = ByteArray(12).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, masterKey, GCMParameterSpec(128, iv))
        cipher.updateAAD(associatedData)
        val ciphertext = cipher.doFinal(plaintextKey)
        return ByteBuffer.allocate(2 + iv.size + ciphertext.size)
            .put(1.toByte())
            .put(iv.size.toByte())
            .put(iv)
            .put(ciphertext)
            .array()
    }

    override fun unwrap(wrappedPayload: ByteArray, associatedData: ByteArray): ByteArray {
        return try {
            val buffer = ByteBuffer.wrap(wrappedPayload)
            if (buffer.remaining() < 2) throw VaultCryptoException("Wrapped key truncated.")
            val version = buffer.get()
            if (version != 1.toByte()) throw VaultCryptoException("Unsupported wrapped key version.")
            val ivLen = buffer.get().toInt() and 0xFF
            if (ivLen != 12 || buffer.remaining() <= ivLen) throw VaultCryptoException("Invalid wrapped key IV.")
            val iv = ByteArray(ivLen)
            buffer.get(iv)
            val ciphertext = ByteArray(buffer.remaining())
            buffer.get(ciphertext)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, masterKey, GCMParameterSpec(128, iv))
            cipher.updateAAD(associatedData)
            cipher.doFinal(ciphertext)
        } catch (e: AEADBadTagException) {
            throw VaultCryptoException("Wrapped key authentication failed.", e)
        }
    }
}
