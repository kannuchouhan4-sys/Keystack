package com.example.security

import android.util.Base64
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.security.NoSuchAlgorithmException
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

/**
 * Cryptographic envelopes protecting each profile's 256-bit Data Encryption Key (DEK).
 *
 * - PIN/Password envelope: PBKDF2-HMAC-SHA256 (unique 16-byte random salt, stored parameters)
 *   -> AES-256-GCM wrapping with fresh 12-byte nonce and profile-bound AAD.
 * - Recovery key envelope: 256-bit CSPRNG secret encoded as human-readable grouped Base32
 *   -> HKDF-SHA256 (RFC 5869, unique 16-byte random salt, domain-separated info)
 *   -> AES-256-GCM wrapping with fresh 12-byte nonce and profile-bound AAD.
 *
 * Raw PINs, passwords, recovery secrets, and derived wrapping keys are NEVER stored or logged,
 * and temporary buffers are zeroed in `finally` blocks.
 */
class InvalidSecretException(message: String, cause: Throwable? = null) :
    VaultCryptoException(message, cause)

class CorruptedEnvelopeException(message: String, cause: Throwable? = null) :
    VaultCryptoException(message, cause)

object ProfileKeyEnvelopes {

    const val ENVELOPE_VERSION: Int = 1
    const val ENVELOPE_VERSION_HW_V2: Int = 2
    const val KDF_PBKDF2_HMAC_SHA256: String = "PBKDF2-HMAC-SHA256"
    const val KDF_PBKDF2_HW_V2: String = "PBKDF2-HMAC-SHA256+AKS-AES256GCM"
    const val KDF_HKDF_SHA256: String = "HKDF-SHA256"

    /**
     * Calibrated PBKDF2-HMAC-SHA256 iteration count (OWASP baseline = 210,000+ for HMAC-SHA256).
     * Tests may pass a smaller explicit count only via [MIN_ACCEPTED_PBKDF2_ITERATIONS] validation;
     * production always uses [DEFAULT_PBKDF2_ITERATIONS].
     */
    const val DEFAULT_PBKDF2_ITERATIONS: Int = 210_000
    const val MIN_ACCEPTED_PBKDF2_ITERATIONS: Int = 10_000
    private const val MAX_ACCEPTED_PBKDF2_ITERATIONS: Int = 5_000_000

    private const val SALT_LENGTH_BYTES = 16
    private const val KEY_LENGTH_BYTES = 32
    private const val NONCE_LENGTH_BYTES = 12
    private const val GCM_TAG_BITS = 128
    private const val AES_GCM = "AES/GCM/NoPadding"

    private const val BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private val secureRandom = SecureRandom()

    fun pinEnvelopeAad(profileId: String, version: Int = ENVELOPE_VERSION): ByteArray =
        "keystack:env:pin:$profileId:v$version".toByteArray(StandardCharsets.UTF_8)

    fun pinHwOuterAad(profileId: String, version: Int = ENVELOPE_VERSION_HW_V2): ByteArray =
        "keystack:env:pin-hw:$profileId:v$version".toByteArray(StandardCharsets.UTF_8)

    fun recoveryEnvelopeAad(profileId: String, version: Int = ENVELOPE_VERSION): ByteArray =
        "keystack:env:rec:$profileId:v$version".toByteArray(StandardCharsets.UTF_8)

    fun envelopeVersion(envelopeJson: String?): Int = runCatching {
        if (envelopeJson.isNullOrBlank()) -1 else JSONObject(envelopeJson).optInt("ver", -1)
    }.getOrDefault(-1)

    fun isHardwareBoundEnvelope(envelopeJson: String?): Boolean = runCatching {
        if (envelopeJson.isNullOrBlank()) false
        else {
            val json = JSONObject(envelopeJson)
            json.optInt("ver", -1) == ENVELOPE_VERSION_HW_V2 &&
                json.optBoolean("hwBound", false) &&
                json.optString("alg", "") == KDF_PBKDF2_HW_V2
        }
    }.getOrDefault(false)

    fun envelopeHardwareSecurityLevel(envelopeJson: String?): HardwareSecurityLevel = runCatching {
        if (envelopeJson.isNullOrBlank()) return HardwareSecurityLevel.UNAVAILABLE
        val json = JSONObject(envelopeJson)
        if (json.optInt("ver", -1) != ENVELOPE_VERSION_HW_V2 || !json.optBoolean("hwBound", false)) {
            return HardwareSecurityLevel.UNAVAILABLE
        }
        HardwareSecurityLevel.fromStorageKey(json.optString("hwSecurityLevel", ""))
    }.getOrDefault(HardwareSecurityLevel.UNVERIFIED)

    // ---- PIN / Password Envelope ----

    fun wrapDekWithSecret(
        profileId: String,
        secretChars: CharArray,
        dekBytes: ByteArray,
        iterations: Int = DEFAULT_PBKDF2_ITERATIONS
    ): String {
        if (dekBytes.size != KEY_LENGTH_BYTES) {
            throw VaultCryptoException("Invalid DEK length.")
        }
        if (secretChars.isEmpty()) {
            throw VaultCryptoException("Unlock secret must not be empty.")
        }
        require(iterations in MIN_ACCEPTED_PBKDF2_ITERATIONS..MAX_ACCEPTED_PBKDF2_ITERATIONS) {
            "PBKDF2 iteration count out of safe bounds."
        }

        val salt = ByteArray(SALT_LENGTH_BYTES).also { secureRandom.nextBytes(it) }
        val wrappingKey = derivePbkdf2HmacSha256(secretChars, salt, iterations, KEY_LENGTH_BYTES)
        val nonce = ByteArray(NONCE_LENGTH_BYTES).also { secureRandom.nextBytes(it) }

        return try {
            val cipher = Cipher.getInstance(AES_GCM)
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(wrappingKey, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, nonce)
            )
            cipher.updateAAD(pinEnvelopeAad(profileId, ENVELOPE_VERSION))
            val ciphertext = cipher.doFinal(dekBytes)

            JSONObject().apply {
                put("ver", ENVELOPE_VERSION)
                put("alg", KDF_PBKDF2_HMAC_SHA256)
                put("iterations", iterations)
                put("saltB64", Base64.encodeToString(salt, Base64.NO_WRAP))
                put("nonceB64", Base64.encodeToString(nonce, Base64.NO_WRAP))
                put("ctB64", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            }.toString()
        } finally {
            wrappingKey.fill(0)
        }
    }

    /**
     * Wraps [dekBytes] in a two-layer v2 PIN/password envelope:
     * - Inner: AES-256-GCM(PBKDF2-HMAC-SHA256(secret, random 16B salt, iterations), random 12B nonce, DEK)
     * - Outer: AES-256-GCM(non-exportable device AndroidKeyStore key, innerNonce || innerCiphertext)
     *
     * Because even the inner nonce + ciphertext are encrypted under the non-exportable device key,
     * a copied Room database alone cannot be used to test PIN guesses offline.
     */
    fun wrapDekWithSecretAndHardware(
        profileId: String,
        secretChars: CharArray,
        dekBytes: ByteArray,
        pinHardwareKeyCipher: PinHardwareKeyCipher,
        iterations: Int = DEFAULT_PBKDF2_ITERATIONS
    ): String {
        if (dekBytes.size != KEY_LENGTH_BYTES) {
            throw VaultCryptoException("Invalid DEK length.")
        }
        if (secretChars.isEmpty()) {
            throw VaultCryptoException("Unlock secret must not be empty.")
        }
        require(iterations in MIN_ACCEPTED_PBKDF2_ITERATIONS..MAX_ACCEPTED_PBKDF2_ITERATIONS) {
            "PBKDF2 iteration count out of safe bounds."
        }

        val salt = ByteArray(SALT_LENGTH_BYTES).also { secureRandom.nextBytes(it) }
        val wrappingKey = derivePbkdf2HmacSha256(secretChars, salt, iterations, KEY_LENGTH_BYTES)
        val innerNonce = ByteArray(NONCE_LENGTH_BYTES).also { secureRandom.nextBytes(it) }
        var innerPayload: ByteArray? = null

        return try {
            val innerCipher = Cipher.getInstance(AES_GCM)
            innerCipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(wrappingKey, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, innerNonce)
            )
            innerCipher.updateAAD(pinEnvelopeAad(profileId, ENVELOPE_VERSION_HW_V2))
            val innerCiphertext = innerCipher.doFinal(dekBytes)

            val packed = ByteArray(NONCE_LENGTH_BYTES + innerCiphertext.size)
            System.arraycopy(innerNonce, 0, packed, 0, NONCE_LENGTH_BYTES)
            System.arraycopy(innerCiphertext, 0, packed, NONCE_LENGTH_BYTES, innerCiphertext.size)
            innerPayload = packed

            val hwWrap = pinHardwareKeyCipher.wrap(
                profileId = profileId,
                plaintext = packed,
                associatedData = pinHwOuterAad(profileId, ENVELOPE_VERSION_HW_V2)
            )

            JSONObject().apply {
                put("ver", ENVELOPE_VERSION_HW_V2)
                put("alg", KDF_PBKDF2_HW_V2)
                put("hwBound", true)
                put("hwSecurityLevel", hwWrap.securityLevel.storageKey)
                put("iterations", iterations)
                put("saltB64", Base64.encodeToString(salt, Base64.NO_WRAP))
                put("hwIvB64", Base64.encodeToString(hwWrap.iv, Base64.NO_WRAP))
                put("ctB64", Base64.encodeToString(hwWrap.ciphertext, Base64.NO_WRAP))
            }.toString()
        } finally {
            wrappingKey.fill(0)
            innerPayload?.fill(0)
        }
    }

    fun unwrapDekWithSecret(
        profileId: String,
        secretChars: CharArray,
        envelopeJson: String,
        pinHardwareKeyCipher: PinHardwareKeyCipher? = null
    ): ByteArray {
        val json = try {
            JSONObject(envelopeJson)
        } catch (e: Exception) {
            throw CorruptedEnvelopeException("Authentication envelope is corrupted.", e)
        }
        val version = json.optInt("ver", -1)
        return when (version) {
            ENVELOPE_VERSION -> unwrapDekWithSecretV1(profileId, secretChars, json)
            ENVELOPE_VERSION_HW_V2 -> unwrapDekWithSecretV2(profileId, secretChars, json, pinHardwareKeyCipher)
            else -> throw CorruptedEnvelopeException("Unsupported authentication envelope version.")
        }
    }

    private fun unwrapDekWithSecretV1(
        profileId: String,
        secretChars: CharArray,
        json: JSONObject
    ): ByteArray {
        val alg = json.optString("alg", "")
        if (alg != KDF_PBKDF2_HMAC_SHA256) {
            throw CorruptedEnvelopeException("Unsupported key derivation algorithm.")
        }
        val iterations = json.optInt("iterations", 0)
        if (iterations !in MIN_ACCEPTED_PBKDF2_ITERATIONS..MAX_ACCEPTED_PBKDF2_ITERATIONS) {
            throw CorruptedEnvelopeException("Invalid key derivation parameters.")
        }

        val salt = decodeField(json, "saltB64")
        val nonce = decodeField(json, "nonceB64")
        val ciphertext = decodeField(json, "ctB64")
        if (salt.size < 12 || nonce.size != NONCE_LENGTH_BYTES || ciphertext.size <= GCM_TAG_BITS / 8) {
            throw CorruptedEnvelopeException("Authentication envelope metadata is invalid.")
        }

        return decryptInnerPinPayload(profileId, ENVELOPE_VERSION, secretChars, salt, iterations, nonce, ciphertext)
    }

    private fun unwrapDekWithSecretV2(
        profileId: String,
        secretChars: CharArray,
        json: JSONObject,
        pinHardwareKeyCipher: PinHardwareKeyCipher?
    ): ByteArray {
        val alg = json.optString("alg", "")
        if (alg != KDF_PBKDF2_HW_V2 || !json.optBoolean("hwBound", false)) {
            throw CorruptedEnvelopeException("Unsupported hardware PIN envelope configuration.")
        }
        if (pinHardwareKeyCipher == null) {
            throw PinHardwareUnavailableException(
                "Device Keystore protection is required to unlock this profile."
            )
        }
        val iterations = json.optInt("iterations", 0)
        if (iterations !in MIN_ACCEPTED_PBKDF2_ITERATIONS..MAX_ACCEPTED_PBKDF2_ITERATIONS) {
            throw CorruptedEnvelopeException("Invalid key derivation parameters.")
        }
        val salt = decodeField(json, "saltB64")
        val hwIv = decodeField(json, "hwIvB64")
        val outerCt = decodeField(json, "ctB64")
        if (salt.size < 12 || hwIv.size !in 12..16 || outerCt.size <= GCM_TAG_BITS / 8) {
            throw CorruptedEnvelopeException("Hardware PIN envelope metadata is invalid.")
        }

        val innerPayload = pinHardwareKeyCipher.unwrap(
            profileId = profileId,
            iv = hwIv,
            ciphertext = outerCt,
            associatedData = pinHwOuterAad(profileId, ENVELOPE_VERSION_HW_V2)
        )
        return try {
            val minInner = NONCE_LENGTH_BYTES + KEY_LENGTH_BYTES + (GCM_TAG_BITS / 8)
            if (innerPayload.size < minInner) {
                throw CorruptedEnvelopeException("Inner PIN envelope is corrupted.")
            }
            val nonce = innerPayload.copyOfRange(0, NONCE_LENGTH_BYTES)
            val ciphertext = innerPayload.copyOfRange(NONCE_LENGTH_BYTES, innerPayload.size)
            decryptInnerPinPayload(
                profileId = profileId,
                version = ENVELOPE_VERSION_HW_V2,
                secretChars = secretChars,
                salt = salt,
                iterations = iterations,
                nonce = nonce,
                ciphertext = ciphertext
            )
        } finally {
            innerPayload.fill(0)
        }
    }

    private fun decryptInnerPinPayload(
        profileId: String,
        version: Int,
        secretChars: CharArray,
        salt: ByteArray,
        iterations: Int,
        nonce: ByteArray,
        ciphertext: ByteArray
    ): ByteArray {
        val wrappingKey = derivePbkdf2HmacSha256(secretChars, salt, iterations, KEY_LENGTH_BYTES)
        return try {
            val cipher = Cipher.getInstance(AES_GCM)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(wrappingKey, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, nonce)
            )
            cipher.updateAAD(pinEnvelopeAad(profileId, version))
            val dek = cipher.doFinal(ciphertext)
            if (dek.size != KEY_LENGTH_BYTES) {
                dek.fill(0)
                throw CorruptedEnvelopeException("Unwrapped DEK has invalid length.")
            }
            dek
        } catch (e: AEADBadTagException) {
            throw InvalidSecretException("Incorrect PIN or password.", e)
        } catch (e: VaultCryptoException) {
            throw e
        } catch (e: Exception) {
            throw VaultCryptoException("Unable to verify PIN or password.", e)
        } finally {
            wrappingKey.fill(0)
        }
    }

    // ---- Recovery Key Generation & Envelope ----

    /**
     * Generates a 256-bit cryptographically random recovery key encoded as grouped Base32
     * (52 characters in 13 hyphen-separated groups of 4 for reliable offline storage).
     */
    fun generateRecoveryKey(): String {
        val raw = ByteArray(KEY_LENGTH_BYTES).also { secureRandom.nextBytes(it) }
        return try {
            val base32 = encodeBase32(raw)
            base32.chunked(4).joinToString("-")
        } finally {
            raw.fill(0)
        }
    }

    /**
     * Normalizes a user-entered recovery key and validates it decodes to an exact 256-bit secret.
     * Returns null if format or length is invalid.
     */
    fun decodeRecoveryKeyOrNull(userInput: String): ByteArray? {
        val normalized = userInput
            .uppercase()
            .filter { it != '-' && it != ' ' && it != '\n' && it != '\r' && it != '\t' }
        if (normalized.length != 52) return null
        val decoded = decodeBase32OrNull(normalized) ?: return null
        return if (decoded.size == KEY_LENGTH_BYTES) decoded else {
            decoded.fill(0)
            null
        }
    }

    fun isValidRecoveryKeyFormat(userInput: String): Boolean {
        val bytes = decodeRecoveryKeyOrNull(userInput) ?: return false
        bytes.fill(0)
        return true
    }

    fun recoveryGroups(formattedKey: String): List<String> =
        formattedKey.trim().uppercase().split("-").filter { it.isNotEmpty() }

    /**
     * Selects deterministic-count unique group indices (0-based) for confirming the user backed up
     * their recovery key offline.
     */
    fun pickVerificationGroupIndices(totalGroups: Int, count: Int = 2): List<Int> {
        if (totalGroups <= 0) return emptyList()
        val target = count.coerceAtMost(totalGroups)
        val pool = (0 until totalGroups).toMutableList()
        val chosen = mutableListOf<Int>()
        repeat(target) {
            val pick = secureRandom.nextInt(pool.size)
            chosen += pool.removeAt(pick)
        }
        return chosen.sorted()
    }

    fun wrapDekWithRecoveryKey(
        profileId: String,
        formattedRecoveryKey: String,
        dekBytes: ByteArray
    ): String {
        if (dekBytes.size != KEY_LENGTH_BYTES) {
            throw VaultCryptoException("Invalid DEK length.")
        }
        val recoveryBytes = decodeRecoveryKeyOrNull(formattedRecoveryKey)
            ?: throw VaultCryptoException("Invalid recovery key format.")
        val salt = ByteArray(SALT_LENGTH_BYTES).also { secureRandom.nextBytes(it) }
        val info = "keystack:recovery-wrap:v$ENVELOPE_VERSION:$profileId".toByteArray(StandardCharsets.UTF_8)
        val wrappingKey = hkdfSha256(recoveryBytes, salt, info, KEY_LENGTH_BYTES)
        val nonce = ByteArray(NONCE_LENGTH_BYTES).also { secureRandom.nextBytes(it) }

        return try {
            val cipher = Cipher.getInstance(AES_GCM)
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(wrappingKey, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, nonce)
            )
            cipher.updateAAD(recoveryEnvelopeAad(profileId, ENVELOPE_VERSION))
            val ciphertext = cipher.doFinal(dekBytes)

            JSONObject().apply {
                put("ver", ENVELOPE_VERSION)
                put("alg", KDF_HKDF_SHA256)
                put("saltB64", Base64.encodeToString(salt, Base64.NO_WRAP))
                put("nonceB64", Base64.encodeToString(nonce, Base64.NO_WRAP))
                put("ctB64", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            }.toString()
        } finally {
            recoveryBytes.fill(0)
            wrappingKey.fill(0)
        }
    }

    fun unwrapDekWithRecoveryKey(
        profileId: String,
        userRecoveryInput: String,
        envelopeJson: String
    ): ByteArray {
        val recoveryBytes = decodeRecoveryKeyOrNull(userRecoveryInput)
            ?: throw VaultCryptoException("Invalid recovery key format. Enter the 52-character recovery key.")
        val version: Int
        val wrappingKey: ByteArray
        val nonce: ByteArray
        val ciphertext: ByteArray
        try {
            val json = try {
                JSONObject(envelopeJson)
            } catch (e: Exception) {
                throw VaultCryptoException("Recovery envelope is corrupted.", e)
            }
            version = json.optInt("ver", -1)
            if (version != ENVELOPE_VERSION || json.optString("alg") != KDF_HKDF_SHA256) {
                throw VaultCryptoException("Unsupported recovery envelope version.")
            }
            val salt = decodeField(json, "saltB64")
            nonce = decodeField(json, "nonceB64")
            ciphertext = decodeField(json, "ctB64")
            if (salt.size < 12 || nonce.size != NONCE_LENGTH_BYTES || ciphertext.size <= GCM_TAG_BITS / 8) {
                throw VaultCryptoException("Recovery envelope metadata is invalid.")
            }
            val info = "keystack:recovery-wrap:v$version:$profileId".toByteArray(StandardCharsets.UTF_8)
            wrappingKey = hkdfSha256(recoveryBytes, salt, info, KEY_LENGTH_BYTES)
        } finally {
            recoveryBytes.fill(0)
        }
        return try {
            val cipher = Cipher.getInstance(AES_GCM)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(wrappingKey, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, nonce)
            )
            cipher.updateAAD(recoveryEnvelopeAad(profileId, version))
            val dek = cipher.doFinal(ciphertext)
            if (dek.size != KEY_LENGTH_BYTES) {
                dek.fill(0)
                throw VaultCryptoException("Unwrapped DEK has invalid length.")
            }
            dek
        } catch (e: AEADBadTagException) {
            throw VaultCryptoException("Recovery key did not match this profile.", e)
        } catch (e: VaultCryptoException) {
            throw e
        } catch (e: Exception) {
            throw VaultCryptoException("Unable to verify recovery key.", e)
        } finally {
            recoveryBytes.fill(0)
            wrappingKey.fill(0)
        }
    }

    // ---- Vetted KDF primitives ----

    internal fun derivePbkdf2HmacSha256(
        password: CharArray,
        salt: ByteArray,
        iterations: Int,
        outputLengthBytes: Int
    ): ByteArray {
        return try {
            val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            val spec = PBEKeySpec(password, salt, iterations, outputLengthBytes * 8)
            try {
                factory.generateSecret(spec).encoded
            } finally {
                spec.clearPassword()
            }
        } catch (_: NoSuchAlgorithmException) {
            // API 24–25 compatibility fallback: standard RFC 2898 PBKDF2-HMAC-SHA256
            rfc2898Pbkdf2HmacSha256(password, salt, iterations, outputLengthBytes)
        }
    }

    private fun rfc2898Pbkdf2HmacSha256(
        password: CharArray,
        salt: ByteArray,
        iterations: Int,
        outputLengthBytes: Int
    ): ByteArray {
        val byteBuffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password))
        val passwordBytes = ByteArray(byteBuffer.remaining()).also { byteBuffer.get(it) }
        return try {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(passwordBytes, "HmacSHA256"))
            val hLen = mac.macLength
            val blocks = (outputLengthBytes + hLen - 1) / hLen
            val dk = ByteArray(outputLengthBytes)
            val intBuf = ByteArray(4)

            for (block in 1..blocks) {
                intBuf[0] = (block ushr 24).toByte()
                intBuf[1] = (block ushr 16).toByte()
                intBuf[2] = (block ushr 8).toByte()
                intBuf[3] = block.toByte()

                mac.reset()
                mac.update(salt)
                mac.update(intBuf)
                var u = mac.doFinal()
                val t = u.copyOf()

                for (i in 2..iterations) {
                    mac.reset()
                    u = mac.doFinal(u)
                    for (j in t.indices) {
                        t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
                    }
                }
                val offset = (block - 1) * hLen
                val toCopy = minOf(hLen, outputLengthBytes - offset)
                System.arraycopy(t, 0, dk, offset, toCopy)
            }
            dk
        } finally {
            passwordBytes.fill(0)
            if (byteBuffer.hasArray()) {
                byteBuffer.array().fill(0)
            }
        }
    }

    /**
     * Standard RFC 5869 HKDF-SHA256 Extract-then-Expand construction.
     */
    internal fun hkdfSha256(
        ikm: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        outputLengthBytes: Int
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        val actualSalt = if (salt.isEmpty()) ByteArray(mac.macLength) else salt
        mac.init(SecretKeySpec(actualSalt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        return try {
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            val result = ByteArray(outputLengthBytes)
            var t = ByteArray(0)
            var counter = 1
            var offset = 0
            while (offset < outputLengthBytes) {
                mac.reset()
                mac.update(t)
                mac.update(info)
                mac.update(counter.toByte())
                t = mac.doFinal()
                val toCopy = minOf(t.size, outputLengthBytes - offset)
                System.arraycopy(t, 0, result, offset, toCopy)
                offset += toCopy
                counter++
            }
            result
        } finally {
            prk.fill(0)
        }
    }

    private fun decodeField(json: JSONObject, key: String): ByteArray {
        val b64 = json.optString(key, "")
        if (b64.isEmpty()) throw CorruptedEnvelopeException("Missing field in key envelope.")
        return try {
            Base64.decode(b64, Base64.NO_WRAP)
        } catch (e: Exception) {
            throw CorruptedEnvelopeException("Invalid Base64 in key envelope.", e)
        }
    }

    internal fun encodeBase32(bytes: ByteArray): String {
        val out = StringBuilder((bytes.size * 8 + 4) / 5)
        var buffer = 0
        var bitsLeft = 0
        for (b in bytes) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                out.append(BASE32_ALPHABET[(buffer ushr (bitsLeft - 5)) and 0x1F])
                bitsLeft -= 5
            }
        }
        if (bitsLeft > 0) {
            out.append(BASE32_ALPHABET[(buffer shl (5 - bitsLeft)) and 0x1F])
        }
        return out.toString()
    }

    private fun decodeBase32OrNull(input: String): ByteArray? {
        var buffer = 0
        var bitsLeft = 0
        val out = ByteBuffer.allocate((input.length * 5) / 8)
        for (ch in input) {
            val idx = BASE32_ALPHABET.indexOf(ch)
            if (idx < 0) return null
            buffer = (buffer shl 5) or idx
            bitsLeft += 5
            if (bitsLeft >= 8) {
                out.put(((buffer ushr (bitsLeft - 8)) and 0xFF).toByte())
                bitsLeft -= 8
            }
        }
        return out.array().copyOf(out.position())
    }
}
