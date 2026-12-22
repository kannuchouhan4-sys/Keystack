package com.example.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

sealed interface BiometricAvailability {
    data object Available : BiometricAvailability
    data class Unavailable(val reason: String) : BiometricAvailability
}

sealed interface BiometricKeyDeletionResult {
    data object Deleted : BiometricKeyDeletionResult
    data object AlreadyAbsent : BiometricKeyDeletionResult
    data class Failed(val safeMessage: String) : BiometricKeyDeletionResult

    val isConfirmedRemoved: Boolean
        get() = this is Deleted || this is AlreadyAbsent
}

/**
 * Hardware-gated biometric DEK protection using Android Keystore + AndroidX BiometricPrompt
 * `CryptoObject`. Never simulates biometric authentication.
 */
object BiometricKeyHelper {

    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS_PREFIX = "keystack_bio_key_"
    private const val AES_GCM = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val ENVELOPE_VERSION = 1

    internal const val SAFE_KEYSTORE_DELETE_FAILURE =
        "Biometric key cleanup could not be confirmed in device Keystore. Try again or continue using your PIN/password."

    internal interface BiometricKeyStoreBackend {
        fun containsAlias(alias: String): Boolean
        fun deleteEntry(alias: String)
        fun getSecretKey(alias: String): SecretKey?
        fun generateKey(alias: String): SecretKey
    }

    private object AndroidBiometricKeyStoreBackend : BiometricKeyStoreBackend {
        private fun openKeyStore(): KeyStore =
            KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

        override fun containsAlias(alias: String): Boolean =
            openKeyStore().containsAlias(alias)

        override fun deleteEntry(alias: String) {
            openKeyStore().deleteEntry(alias)
        }

        override fun getSecretKey(alias: String): SecretKey? {
            val entry = openKeyStore().getEntry(alias, null) as? KeyStore.SecretKeyEntry
            return entry?.secretKey
        }

        override fun generateKey(alias: String): SecretKey {
            val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }

            keyGenerator.init(builder.build())
            return keyGenerator.generateKey()
        }
    }

    @Volatile
    private var keyStoreBackend: BiometricKeyStoreBackend = AndroidBiometricKeyStoreBackend

    internal fun installTestBackend(backend: BiometricKeyStoreBackend) {
        keyStoreBackend = backend
    }

    internal fun resetTestBackend() {
        keyStoreBackend = AndroidBiometricKeyStoreBackend
    }

    fun checkAvailability(context: Context): BiometricAvailability {
        val manager = BiometricManager.from(context)
        return when (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> BiometricAvailability.Available
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE ->
                BiometricAvailability.Unavailable("This device does not have strong biometric hardware.")
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
                BiometricAvailability.Unavailable("Biometric hardware is currently unavailable.")
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
                BiometricAvailability.Unavailable("No biometric credential is enrolled on this device.")
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
                BiometricAvailability.Unavailable("A device security update is required before using biometrics.")
            else ->
                BiometricAvailability.Unavailable("Strong biometric unlock is unavailable on this device.")
        }
    }

    fun keyAliasForProfile(profileId: String): String =
        "$KEY_ALIAS_PREFIX${profileId.replace(Regex("[^A-Za-z0-9_-]"), "_")}"

    fun biometricAad(profileId: String): ByteArray =
        "keystack:env:bio:$profileId:v$ENVELOPE_VERSION".toByteArray(StandardCharsets.UTF_8)

    private fun createBiometricKey(profileId: String): SecretKey {
        val alias = keyAliasForProfile(profileId)
        val deletion = deleteBiometricKey(profileId)
        if (!deletion.isConfirmedRemoved) {
            throw VaultCryptoException(SAFE_KEYSTORE_DELETE_FAILURE)
        }
        return keyStoreBackend.generateKey(alias)
    }

    private fun getExistingBiometricKey(profileId: String): SecretKey? =
        keyStoreBackend.getSecretKey(keyAliasForProfile(profileId))

    /**
     * Deletes the profile's biometric Keystore entry and verifies the alias is no longer present.
     * Never silently swallows Keystore deletion failures or leaks raw exception messages.
     */
    fun deleteBiometricKey(profileId: String): BiometricKeyDeletionResult {
        val alias = keyAliasForProfile(profileId)
        return try {
            val backend = keyStoreBackend
            if (!backend.containsAlias(alias)) {
                return BiometricKeyDeletionResult.AlreadyAbsent
            }
            backend.deleteEntry(alias)
            if (backend.containsAlias(alias)) {
                BiometricKeyDeletionResult.Failed(SAFE_KEYSTORE_DELETE_FAILURE)
            } else {
                BiometricKeyDeletionResult.Deleted
            }
        } catch (_: Exception) {
            BiometricKeyDeletionResult.Failed(SAFE_KEYSTORE_DELETE_FAILURE)
        }
    }

    /**
     * Queries Android's KeyInfo API to classify the biometric key honestly without claiming
     * StrongBox or TEE unless explicitly confirmed.
     */
    fun getKeySecurityLevel(profileId: String): HardwareSecurityLevel {
        return try {
            val key = getExistingBiometricKey(profileId) ?: return HardwareSecurityLevel.UNAVAILABLE
            AndroidKeystorePinKeyCipher.inspectKeySecurityLevel(key)
        } catch (_: Exception) {
            HardwareSecurityLevel.UNVERIFIED
        }
    }

    /**
     * Parses and validates a biometric envelope payload without touching the Keystore.
     * Exposed internally for deterministic JVM unit testing of corruption handling.
     */
    internal fun parseEnvelopeOrThrow(envelopeJson: String): Pair<ByteArray, ByteArray> {
        val json = JSONObject(envelopeJson)
        if (json.optInt("ver", -1) != ENVELOPE_VERSION) {
            throw VaultCryptoException("Unsupported biometric envelope version.")
        }
        val ivBytes = Base64.decode(json.getString("ivB64"), Base64.NO_WRAP)
        val ctBytes = Base64.decode(json.getString("ctB64"), Base64.NO_WRAP)
        if (ivBytes.size !in 12..16 || ctBytes.size <= GCM_TAG_BITS / 8) {
            throw VaultCryptoException("Biometric envelope metadata is invalid.")
        }
        return ivBytes to ctBytes
    }

    /**
     * Prompts the user with [BiometricPrompt] using a `CryptoObject` bound to a freshly created
     * authentication-required Android Keystore key, then encrypts [dekBytes] inside
     * `onAuthenticationSucceeded`.
     */
    fun enrollBiometricEnvelope(
        activity: FragmentActivity,
        profileId: String,
        dekBytes: ByteArray,
        onSuccess: (envelopeJson: String) -> Unit,
        onError: (String) -> Unit,
        onKeyRemoved: () -> Unit = {}
    ) {
        if (dekBytes.size != 32) {
            onError("Invalid profile encryption key.")
            return
        }
        val availability = checkAvailability(activity)
        if (availability is BiometricAvailability.Unavailable) {
            onError(availability.reason)
            return
        }

        val cipher = try {
            val key = createBiometricKey(profileId)
            Cipher.getInstance(AES_GCM).apply {
                init(Cipher.ENCRYPT_MODE, key)
            }
        } catch (_: Exception) {
            val deletion = deleteBiometricKey(profileId)
            if (deletion.isConfirmedRemoved) {
                onKeyRemoved()
                onError("Unable to initialize biometric Keystore key.")
            } else {
                onError("Unable to initialize biometric Keystore key. $SAFE_KEYSTORE_DELETE_FAILURE")
            }
            return
        }

        val dekCopy = dekBytes.copyOf()
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher == null) {
                        dekCopy.fill(0)
                        val deletion = deleteBiometricKey(profileId)
                        if (deletion.isConfirmedRemoved) {
                            onKeyRemoved()
                            onError("Biometric cryptographic object was missing.")
                        } else {
                            onError("Biometric cryptographic object was missing. $SAFE_KEYSTORE_DELETE_FAILURE")
                        }
                        return
                    }
                    try {
                        authedCipher.updateAAD(biometricAad(profileId))
                        val iv = authedCipher.iv
                        val ciphertext = authedCipher.doFinal(dekCopy)
                        val envelope = JSONObject().apply {
                            put("ver", ENVELOPE_VERSION)
                            put("ivB64", Base64.encodeToString(iv, Base64.NO_WRAP))
                            put("ctB64", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
                        }.toString()
                        onSuccess(envelope)
                    } catch (_: Exception) {
                        val deletion = deleteBiometricKey(profileId)
                        if (deletion.isConfirmedRemoved) {
                            onKeyRemoved()
                            onError("Failed to encrypt biometric key envelope.")
                        } else {
                            onError("Failed to encrypt biometric key envelope. $SAFE_KEYSTORE_DELETE_FAILURE")
                        }
                    } finally {
                        dekCopy.fill(0)
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    dekCopy.fill(0)
                    val deletion = deleteBiometricKey(profileId)
                    if (deletion.isConfirmedRemoved) {
                        onKeyRemoved()
                        onError(errString.toString())
                    } else {
                        onError("${errString.toString()} $SAFE_KEYSTORE_DELETE_FAILURE")
                    }
                }
            }
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Enable Biometric Unlock")
            .setSubtitle("Verify your identity to protect your vault key")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    }

    /**
     * Prompts the user with [BiometricPrompt] using a decrypt `CryptoObject` initialized with the
     * envelope IV. On biometric success, decrypts and returns the 32-byte profile DEK.
     */
    fun unlockWithBiometricEnvelope(
        activity: FragmentActivity,
        profileId: String,
        envelopeJson: String,
        onSuccess: (dekBytes: ByteArray) -> Unit,
        onError: (String, keyInvalidated: Boolean) -> Unit
    ) {
        val availability = checkAvailability(activity)
        if (availability is BiometricAvailability.Unavailable) {
            onError(availability.reason, false)
            return
        }

        val (iv, ciphertext) = try {
            parseEnvelopeOrThrow(envelopeJson)
        } catch (_: Exception) {
            val deletion = deleteBiometricKey(profileId)
            val msg = if (deletion.isConfirmedRemoved) {
                "Biometric envelope is corrupted and has been disabled. Unlock with your PIN or password."
            } else {
                "Biometric envelope is corrupted. $SAFE_KEYSTORE_DELETE_FAILURE"
            }
            onError(msg, deletion.isConfirmedRemoved)
            return
        }

        val cipher = try {
            val key = getExistingBiometricKey(profileId)
                ?: run {
                    onError("Biometric key is unavailable. Use your PIN or password.", true)
                    return
                }
            Cipher.getInstance(AES_GCM).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            val deletion = deleteBiometricKey(profileId)
            val msg = if (deletion.isConfirmedRemoved) {
                "Biometric enrollment changed on this device. Unlock with PIN/password and re-enable biometrics."
            } else {
                "Biometric enrollment changed on this device. $SAFE_KEYSTORE_DELETE_FAILURE"
            }
            onError(msg, true)
            return
        } catch (_: Exception) {
            onError("Unable to start biometric unlock. Use your PIN or password.", false)
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher == null) {
                        onError("Biometric cryptographic object was missing.", false)
                        return
                    }
                    try {
                        authedCipher.updateAAD(biometricAad(profileId))
                        val dek = authedCipher.doFinal(ciphertext)
                        if (dek.size != 32) {
                            dek.fill(0)
                            onError("Decrypted biometric key had an invalid length.", false)
                            return
                        }
                        onSuccess(dek)
                    } catch (_: Exception) {
                        onError("Biometric key decryption failed. Use your PIN or password.", false)
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString(), false)
                }
            }
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock KeyStack")
            .setSubtitle("Authenticate to decrypt your profile key")
            .setNegativeButtonText("Use PIN / Password")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    }
}
