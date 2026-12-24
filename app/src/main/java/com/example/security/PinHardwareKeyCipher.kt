package com.example.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Truthful, KeyInfo-verified hardware backing classification for device-bound Android Keystore keys.
 * StrongBox and TEE are reported ONLY when explicitly confirmed by Android's KeyInfo API.
 */
enum class HardwareSecurityLevel(val storageKey: String, val displayLabel: String) {
    STRONGBOX("STRONGBOX", "StrongBox hardware"),
    TEE("TEE", "TEE secure hardware"),
    HARDWARE_UNSPECIFIED("HARDWARE_UNSPECIFIED", "Secure hardware"),
    SOFTWARE("SOFTWARE", "Software Keystore"),
    UNAVAILABLE("UNAVAILABLE", "Hardware Keystore unavailable"),
    UNVERIFIED("UNVERIFIED", "Keystore level unverified");

    val isHardwareBacked: Boolean
        get() = this == STRONGBOX || this == TEE || this == HARDWARE_UNSPECIFIED

    companion object {
        fun fromStorageKey(raw: String?): HardwareSecurityLevel =
            entries.firstOrNull { it.storageKey == raw } ?: UNVERIFIED
    }
}

data class HardwareWrapResult(
    val iv: ByteArray,
    val ciphertext: ByteArray,
    val securityLevel: HardwareSecurityLevel
)

enum class HardwareKeyFailureKind {
    MISSING,
    INVALIDATED,
    TAG_MISMATCH
}

class PinHardwareUnavailableException(message: String, cause: Throwable? = null) :
    VaultCryptoException(message, cause)

class PinHardwareKeyInvalidatedException(
    message: String,
    cause: Throwable? = null,
    val kind: HardwareKeyFailureKind = HardwareKeyFailureKind.INVALIDATED
) : VaultCryptoException(message, cause)

/**
 * Non-exportable device-bound AES-256-GCM key wrapper protecting the inner PBKDF2 PIN envelope.
 *
 * Key hierarchy (v2):
 * - K_hw[profileId]: non-exportable Android Keystore key (`userAuthenticationRequired = false`
 *   so PIN unlock does NOT depend on biometric enrollment). Never exported or stored in Room,
 *   DataStore, or SharedPreferences.
 * - K_pin: PBKDF2-HMAC-SHA256(PIN/password, random 16B salt, 210,000 iterations).
 * - inner = AES-256-GCM(K_pin, 12B nonce, AAD = "keystack:env:pin:<profileId>:v2", DEK)
 * - outer = AES-256-GCM(K_hw[profileId], 12B nonce, AAD = "keystack:env:pin-hw:<profileId>:v2", inner)
 *
 * Threat model defense:
 * - A copied Room database + PIN envelope alone CANNOT be used to verify PIN guesses offline
 *   because `inner` (nonce + ciphertext) is encrypted under the non-exportable device key.
 * - Recovery remains completely independent via `recoveryKeyEnvelopeBase64` (256-bit CSPRNG key).
 */
interface PinHardwareKeyCipher {
    fun wrap(profileId: String, plaintext: ByteArray, associatedData: ByteArray): HardwareWrapResult
    fun unwrap(profileId: String, iv: ByteArray, ciphertext: ByteArray, associatedData: ByteArray): ByteArray
    fun getSecurityLevel(profileId: String): HardwareSecurityLevel
    fun deleteKey(profileId: String)
}

class AndroidKeystorePinKeyCipher(
    context: Context? = null
) : PinHardwareKeyCipher {

    private val hasStrongBoxFeature: Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context?.packageManager?.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE) == true

    private fun keyAlias(profileId: String): String =
        "$KEY_ALIAS_PREFIX${profileId.replace(Regex("[^A-Za-z0-9_-]"), "_")}"

    private fun loadKeyStore(): KeyStore =
        try {
            KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        } catch (e: Exception) {
            throw PinHardwareUnavailableException("Android Keystore is unavailable on this device.", e)
        }

    private fun getOrCreateKey(profileId: String): SecretKey {
        val alias = keyAlias(profileId)
        val keyStore = loadKeyStore()
        val existing = try {
            keyStore.getEntry(alias, null) as? KeyStore.SecretKeyEntry
        } catch (e: Exception) {
            throw PinHardwareUnavailableException("Unable to read device Keystore entry.", e)
        }
        if (existing != null) return existing.secretKey

        return generateKey(alias, preferStrongBox = hasStrongBoxFeature)
    }

    private fun generateKey(alias: String, preferStrongBox: Boolean): SecretKey {
        return try {
            val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                // Keep PIN independent of biometric enrollment changes.
                .setUserAuthenticationRequired(false)

            if (preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }

            keyGenerator.init(builder.build())
            keyGenerator.generateKey()
        } catch (e: Exception) {
            if (preferStrongBox &&
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                e.javaClass.name == "android.security.keystore.StrongBoxUnavailableException"
            ) {
                generateKey(alias, preferStrongBox = false)
            } else {
                throw PinHardwareUnavailableException("Unable to create device-bound Keystore key.", e)
            }
        }
    }

    override fun wrap(
        profileId: String,
        plaintext: ByteArray,
        associatedData: ByteArray
    ): HardwareWrapResult {
        val key = getOrCreateKey(profileId)
        return try {
            val cipher = Cipher.getInstance(AES_GCM)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(associatedData)
            val iv = cipher.iv
            val ciphertext = cipher.doFinal(plaintext)
            HardwareWrapResult(
                iv = iv,
                ciphertext = ciphertext,
                securityLevel = inspectKeySecurityLevel(key)
            )
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw PinHardwareKeyInvalidatedException(
                message = "Device PIN protection key was invalidated.",
                cause = e,
                kind = HardwareKeyFailureKind.INVALIDATED
            )
        } catch (e: Exception) {
            throw PinHardwareUnavailableException("Unable to protect PIN envelope with device Keystore.", e)
        }
    }

    override fun unwrap(
        profileId: String,
        iv: ByteArray,
        ciphertext: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        val alias = keyAlias(profileId)
        val keyStore = loadKeyStore()
        val entry = try {
            keyStore.getEntry(alias, null) as? KeyStore.SecretKeyEntry
        } catch (e: Exception) {
            throw PinHardwareUnavailableException("Unable to access device Keystore entry.", e)
        } ?: throw PinHardwareKeyInvalidatedException(
            message = "Device PIN protection key is missing or was removed. Use your recovery key to restore access.",
            kind = HardwareKeyFailureKind.MISSING
        )

        return try {
            val cipher = Cipher.getInstance(AES_GCM)
            cipher.init(Cipher.DECRYPT_MODE, entry.secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(associatedData)
            cipher.doFinal(ciphertext)
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw PinHardwareKeyInvalidatedException(
                message = "Device PIN protection key was invalidated. Use your recovery key to restore access.",
                cause = e,
                kind = HardwareKeyFailureKind.INVALIDATED
            )
        } catch (e: AEADBadTagException) {
            throw PinHardwareKeyInvalidatedException(
                message = "Device PIN envelope failed authentication. Key material may have changed or database was copied from another device.",
                cause = e,
                kind = HardwareKeyFailureKind.TAG_MISMATCH
            )
        } catch (e: Exception) {
            throw PinHardwareUnavailableException("Unable to decrypt device PIN envelope.", e)
        }
    }

    override fun getSecurityLevel(profileId: String): HardwareSecurityLevel {
        return try {
            val keyStore = loadKeyStore()
            val entry = keyStore.getEntry(keyAlias(profileId), null) as? KeyStore.SecretKeyEntry
                ?: return HardwareSecurityLevel.UNAVAILABLE
            inspectKeySecurityLevel(entry.secretKey)
        } catch (_: Exception) {
            HardwareSecurityLevel.UNVERIFIED
        }
    }

    override fun deleteKey(profileId: String) {
        runCatching {
            val keyStore = loadKeyStore()
            val alias = keyAlias(profileId)
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS_PREFIX = "keystack_pin_hw_"
        private const val AES_GCM = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128

        /**
         * Queries Android's [KeyInfo] API to report truthful hardware backing.
         * Never claims StrongBox or TEE unless explicitly returned by KeyInfo.
         */
        fun inspectKeySecurityLevel(key: SecretKey): HardwareSecurityLevel {
            return try {
                val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
                val info = factory.getKeySpec(key, KeyInfo::class.java) as? KeyInfo
                    ?: return HardwareSecurityLevel.UNVERIFIED
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    when (info.securityLevel) {
                        KeyProperties.SECURITY_LEVEL_STRONGBOX -> HardwareSecurityLevel.STRONGBOX
                        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> HardwareSecurityLevel.TEE
                        KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> HardwareSecurityLevel.HARDWARE_UNSPECIFIED
                        KeyProperties.SECURITY_LEVEL_SOFTWARE -> HardwareSecurityLevel.SOFTWARE
                        else -> HardwareSecurityLevel.UNVERIFIED
                    }
                } else {
                    @Suppress("DEPRECATION")
                    if (info.isInsideSecureHardware) {
                        HardwareSecurityLevel.HARDWARE_UNSPECIFIED
                    } else {
                        HardwareSecurityLevel.SOFTWARE
                    }
                }
            } catch (_: Exception) {
                HardwareSecurityLevel.UNVERIFIED
            }
        }
    }
}

/**
 * In-memory per-profile device key simulator strictly for local JVM/Robolectric tests where
 * AndroidKeyStore is absent. Supports testing copied-database offline resistance, key loss, and
 * key invalidation without weakening production security.
 */
class JcePinHardwareKeyCipher(
    private val reportedLevel: HardwareSecurityLevel = HardwareSecurityLevel.SOFTWARE
) : PinHardwareKeyCipher {
    private val keys = HashMap<String, SecretKey>()
    private val random = SecureRandom()

    private fun getOrCreate(profileId: String): SecretKey =
        keys.getOrPut(profileId) {
            val raw = ByteArray(32).also { random.nextBytes(it) }
            try {
                SecretKeySpec(raw, "AES")
            } finally {
                raw.fill(0)
            }
        }

    override fun wrap(
        profileId: String,
        plaintext: ByteArray,
        associatedData: ByteArray
    ): HardwareWrapResult {
        val key = getOrCreate(profileId)
        val iv = ByteArray(12).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        cipher.updateAAD(associatedData)
        return HardwareWrapResult(iv = iv, ciphertext = cipher.doFinal(plaintext), securityLevel = reportedLevel)
    }

    override fun unwrap(
        profileId: String,
        iv: ByteArray,
        ciphertext: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        val key = keys[profileId]
            ?: throw PinHardwareKeyInvalidatedException(
                message = "Device PIN protection key is missing or was removed. Use your recovery key to restore access.",
                kind = HardwareKeyFailureKind.MISSING
            )
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            cipher.updateAAD(associatedData)
            cipher.doFinal(ciphertext)
        } catch (e: AEADBadTagException) {
            throw PinHardwareKeyInvalidatedException(
                message = "Device PIN envelope failed authentication. Use your recovery key to restore access.",
                cause = e,
                kind = HardwareKeyFailureKind.TAG_MISMATCH
            )
        }
    }

    override fun getSecurityLevel(profileId: String): HardwareSecurityLevel =
        if (keys.containsKey(profileId)) reportedLevel else HardwareSecurityLevel.UNAVAILABLE

    override fun deleteKey(profileId: String) {
        keys.remove(profileId)
    }
}

/**
 * Always-unavailable implementation for honestly verifying behavior on devices without a working
 * Android Keystore provider.
 */
object UnavailablePinHardwareKeyCipher : PinHardwareKeyCipher {
    override fun wrap(
        profileId: String,
        plaintext: ByteArray,
        associatedData: ByteArray
    ): HardwareWrapResult {
        throw PinHardwareUnavailableException("Hardware Keystore is unavailable on this device.")
    }

    override fun unwrap(
        profileId: String,
        iv: ByteArray,
        ciphertext: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        throw PinHardwareUnavailableException("Hardware Keystore is unavailable on this device.")
    }

    override fun getSecurityLevel(profileId: String): HardwareSecurityLevel =
        HardwareSecurityLevel.UNAVAILABLE

    override fun deleteKey(profileId: String) = Unit
}
