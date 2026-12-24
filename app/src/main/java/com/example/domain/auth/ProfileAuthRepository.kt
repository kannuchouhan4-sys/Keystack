package com.example.domain.auth

import android.content.ContentResolver
import android.graphics.Bitmap
import android.net.Uri
import android.util.Base64
import com.example.data.local.ProfileDao
import com.example.data.local.ProfileEntity
import com.example.security.BiometricKeyDeletionResult
import com.example.security.BiometricKeyHelper
import com.example.security.CorruptedEnvelopeException
import com.example.security.HardwareKeyFailureKind
import com.example.security.HardwareSecurityLevel
import com.example.security.InvalidSecretException
import com.example.security.PinHardwareKeyCipher
import com.example.security.PinHardwareKeyInvalidatedException
import com.example.security.PinHardwareUnavailableException
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoEngine
import com.example.security.VaultCryptoException
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import org.json.JSONObject

enum class AutoLockTimeout(val seconds: Int, val label: String) {
    IMMEDIATELY(0, "Immediately"),
    SECONDS_30(30, "After 30 seconds"),
    MINUTE_1(60, "After 1 minute"),
    MINUTES_5(300, "After 5 minutes");

    companion object {
        fun fromSeconds(seconds: Int): AutoLockTimeout =
            entries.firstOrNull { it.seconds == seconds } ?: IMMEDIATELY
    }
}

sealed interface BiometricDisableResult {
    data object Disabled : BiometricDisableResult
    data class KeystoreCleanupFailed(val safeMessage: String) : BiometricDisableResult
    data class DatabaseUpdateFailed(val safeMessage: String) : BiometricDisableResult
}

data class RegisteredProfileDetails(
    val firstName: String,
    val lastName: String,
    val email: String,
    val countryCode: String,
    val mobileNumber: String,
    val dateOfBirthMillis: Long?,
    val gender: String,
    val photoUriString: String?,
    val securityMethod: ProfileSecurityMethod,
    val createdAtMillis: Long = System.currentTimeMillis()
) {
    val fullName: String
        get() = listOf(firstName.trim(), lastName.trim())
            .filter { it.isNotEmpty() }
            .joinToString(" ")
            .ifEmpty { "KeyStack Profile" }
}

data class ProfileSecuritySummary(
    val profileId: String,
    val displayLabel: String,
    val isSecurityConfigured: Boolean,
    val securityMethod: ProfileSecurityMethod,
    val biometricEnabled: Boolean,
    val recoveryVerified: Boolean,
    val failedAttempts: Int,
    val lockoutUntilMillis: Long,
    val autoLockTimeout: AutoLockTimeout,
    val createdAtMillis: Long,
    val lastActiveAtMillis: Long,
    val pinHardwareBound: Boolean = false,
    val pinHardwareSecurityLevel: HardwareSecurityLevel = HardwareSecurityLevel.UNAVAILABLE
) {
    val initials: String
        get() = displayLabel
            .removePrefix("Vault #")
            .trim()
            .take(2)
            .uppercase()
            .ifEmpty { "KS" }
}

data class ProfileRegistrationResult(
    val profileId: String,
    val formattedRecoveryKey: String
)

enum class UnlockFailureReason {
    INVALID_PIN_OR_PASSWORD,
    MISSING_HARDWARE_KEY,
    INVALIDATED_HARDWARE_KEY,
    KEYSTORE_UNAVAILABLE,
    CORRUPTED_ENVELOPE,
    PROFILE_NOT_FOUND,
    UNEXPECTED_ERROR
}

sealed interface LocalUnlockResult {
    data class Unlocked(val profileId: String) : LocalUnlockResult
    data class NeedsSecuritySetup(val profileId: String) : LocalUnlockResult
    data class RateLimited(val remainingMillis: Long, val attempts: Int) : LocalUnlockResult
    data class Failed(
        val message: String,
        val attempts: Int,
        val lockoutMillis: Long = 0L,
        val reason: UnlockFailureReason = UnlockFailureReason.INVALID_PIN_OR_PASSWORD
    ) : LocalUnlockResult
}

/**
 * Local profile registration, authentication, recovery-key, biometric envelope, and rate-limiting
 * repository backed by Room + [ProfileKeyManager] + [ProfileKeyEnvelopes].
 *
 * SECURITY:
 * - Zero plaintext PINs, passwords, recovery keys, or DEKs persisted anywhere.
 * - Zero unrestricted legacy `wrappedDekBase64` retained once PIN/password + recovery setup completes.
 * - Note: local Room rate-limiting resists casual guessing across app restarts, but cannot prevent
 *   an attacker with root/physical access who copies or edits app database files.
 */
class ProfileAuthRepository(
    private val profileDao: ProfileDao,
    private val keyManager: ProfileKeyManager,
    private val kdfIterations: Int = ProfileKeyEnvelopes.DEFAULT_PBKDF2_ITERATIONS,
    private val pinHardwareKeyCipher: PinHardwareKeyCipher? = null,
    private val profilePhotoStore: ProfilePhotoStore? = null
) {

    fun observeProfiles(): Flow<List<ProfileSecuritySummary>> =
        profileDao.observeProfiles().map { list -> list.map { it.toSummary() } }

    suspend fun getAllProfiles(): List<ProfileSecuritySummary> = withContext(Dispatchers.IO) {
        profileDao.getAllProfiles().map { it.toSummary() }
    }

    suspend fun getProfileSummary(profileId: String): ProfileSecuritySummary? = withContext(Dispatchers.IO) {
        profileDao.getProfileById(profileId)?.toSummary()
    }

    /**
     * Creates a genuine new profile with an independent random 256-bit DEK wrapped into BOTH
     * a PBKDF2-HMAC-SHA256 PIN/password envelope AND an HKDF-SHA256 recovery-key envelope.
     * Verifies both envelopes before persisting, encrypts profile details, and leaves
     * `wrappedDekBase64` strictly empty so authentication can never be bypassed.
     */
    suspend fun registerProfile(
        details: RegisteredProfileDetails,
        secretChars: CharArray,
        initialPhotoUri: Uri? = null,
        initialPhotoBitmap: Bitmap? = null,
        contentResolver: ContentResolver? = null
    ): Result<ProfileRegistrationResult> = withContext(Dispatchers.IO) {
        val profileId = "profile_${UUID.randomUUID().toString().replace("-", "").take(16)}"
        val dek = VaultCryptoEngine.generateDataKey()
        val recoveryKey = ProfileKeyEnvelopes.generateRecoveryKey()
        try {
            val now = System.currentTimeMillis()
            val persistedPhotoMarker = persistInitialPhotoOrNull(
                profileId = profileId,
                dek = dek,
                photoUri = initialPhotoUri,
                photoBitmap = initialPhotoBitmap,
                contentResolver = contentResolver,
                fallbackMarker = details.photoUriString?.takeIf(ProfilePhotoStore::isManagedPhotoMarker)
            )
            val normalizedDetails = details.copy(
                photoUriString = persistedPhotoMarker ?: details.photoUriString?.takeIf(ProfilePhotoStore::isManagedPhotoMarker),
                createdAtMillis = now
            )

            val pinEnvelope = wrapPinEnvelopeWithOptionalHardware(
                profileId = profileId,
                secretChars = secretChars,
                dekBytes = dek
            )
            val recoveryEnvelope = ProfileKeyEnvelopes.wrapDekWithRecoveryKey(
                profileId = profileId,
                formattedRecoveryKey = recoveryKey,
                dekBytes = dek
            )

            // Verify both envelopes decrypt back to the exact DEK before saving
            verifyEnvelopeMatchesDek(profileId, secretChars.copyOf(), pinEnvelope, dek, isRecovery = false)
            verifyEnvelopeMatchesDek(profileId, recoveryKey.toCharArray(), recoveryEnvelope, dek, isRecovery = true)

            val encryptedInfo = encryptProfileDetails(profileId, normalizedDetails, dek)
            // Verify profile metadata decrypts cleanly before persisting so partial profiles cannot appear usable.
            val verifiedDetails = decryptProfileDetailsOrNull(profileId, encryptedInfo, dek)
                ?: throw VaultCryptoException("Encrypted profile metadata verification failed.")
            if (verifiedDetails.firstName != normalizedDetails.firstName.trim()) {
                throw VaultCryptoException("Encrypted profile metadata verification failed.")
            }
            // Store ONLY a random non-sensitive identifier in plaintext Room column.
            val opaqueDisplayTag = generateOpaqueVaultTag()
            val methodStr = when (normalizedDetails.securityMethod) {
                ProfileSecurityMethod.PIN -> ProfileEntity.SECURITY_METHOD_PIN
                ProfileSecurityMethod.PASSWORD -> ProfileEntity.SECURITY_METHOD_PASSWORD
            }

            val entity = ProfileEntity(
                profileId = profileId,
                displayLabel = opaqueDisplayTag,
                wrappedDekBase64 = "", // NO unrestricted legacy key!
                keyVersion = VaultCryptoEngine.ENCRYPTION_VERSION,
                createdAtMillis = now,
                lastActiveAtMillis = now,
                encryptedProfileInfoBase64 = encryptedInfo,
                securityMethod = methodStr,
                pinKeyEnvelopeBase64 = pinEnvelope,
                recoveryKeyEnvelopeBase64 = recoveryEnvelope,
                biometricKeyEnvelopeBase64 = null,
                biometricEnabled = false,
                recoveryVerified = false,
                failedAttempts = 0,
                lockoutUntilMillis = 0L,
                autoLockTimeoutSeconds = AutoLockTimeout.IMMEDIATELY.seconds
            )

            profileDao.upsertProfile(entity)
            keyManager.unlockWithDek(profileId, dek)

            Result.success(ProfileRegistrationResult(profileId = profileId, formattedRecoveryKey = recoveryKey))
        } catch (ce: CancellationException) {
            runCatching { pinHardwareKeyCipher?.deleteKey(profileId) }
            runCatching { profilePhotoStore?.deletePhoto(profileId) }
            throw ce
        } catch (e: Exception) {
            runCatching { pinHardwareKeyCipher?.deleteKey(profileId) }
            runCatching { profilePhotoStore?.deletePhoto(profileId) }
            Result.failure(e)
        } finally {
            dek.fill(0)
            secretChars.fill('\u0000')
        }
    }

    /**
     * Migrates a pre-Milestone-6 legacy profile (`securityMethod == UNSET`) to real PIN/password
     * and recovery-key DEK envelopes using the EXACT existing DEK so zero documents or credentials
     * are lost. Clears `wrappedDekBase64` atomically once verified.
     */
    suspend fun migrateLegacyProfile(
        profileId: String,
        method: ProfileSecurityMethod,
        secretChars: CharArray,
        optionalDetails: RegisteredProfileDetails? = null
    ): Result<ProfileRegistrationResult> = withContext(Dispatchers.IO) {
        var existingDek: ByteArray? = null
        val recoveryKey = ProfileKeyEnvelopes.generateRecoveryKey()
        try {
            val entity = profileDao.getProfileById(profileId)
                ?: return@withContext Result.failure(IllegalArgumentException("Profile not found."))
            if (entity.isSecurityConfigured) {
                return@withContext Result.failure(IllegalStateException("Profile security is already configured."))
            }

            val dek = keyManager.unwrapLegacyDekForMigration(profileId)
            existingDek = dek

            val pinEnvelope = wrapPinEnvelopeWithOptionalHardware(
                profileId = profileId,
                secretChars = secretChars,
                dekBytes = dek
            )
            val recoveryEnvelope = ProfileKeyEnvelopes.wrapDekWithRecoveryKey(
                profileId = profileId,
                formattedRecoveryKey = recoveryKey,
                dekBytes = dek
            )

            verifyEnvelopeMatchesDek(profileId, secretChars.copyOf(), pinEnvelope, dek, isRecovery = false)
            verifyEnvelopeMatchesDek(profileId, recoveryKey.toCharArray(), recoveryEnvelope, dek, isRecovery = true)

            val detailsToEncrypt = optionalDetails?.copy(
                securityMethod = method,
                createdAtMillis = entity.createdAtMillis
            ) ?: RegisteredProfileDetails(
                firstName = entity.displayLabel,
                lastName = "",
                email = "",
                countryCode = "+91",
                mobileNumber = "",
                dateOfBirthMillis = null,
                gender = "",
                photoUriString = null,
                securityMethod = method,
                createdAtMillis = entity.createdAtMillis
            )
            val encryptedInfo = encryptProfileDetails(profileId, detailsToEncrypt, dek)
            val methodStr = if (method == ProfileSecurityMethod.PIN) {
                ProfileEntity.SECURITY_METHOD_PIN
            } else {
                ProfileEntity.SECURITY_METHOD_PASSWORD
            }

            val migrated = entity.copy(
                // Scrub plaintext legacy label now that profile details are encrypted.
                displayLabel = generateOpaqueVaultTag(),
                wrappedDekBase64 = "", // Eliminate unrestricted legacy bypass!
                encryptedProfileInfoBase64 = encryptedInfo,
                securityMethod = methodStr,
                pinKeyEnvelopeBase64 = pinEnvelope,
                recoveryKeyEnvelopeBase64 = recoveryEnvelope,
                recoveryVerified = false,
                failedAttempts = 0,
                lockoutUntilMillis = 0L
            )
            profileDao.updateProfile(migrated)
            keyManager.unlockWithDek(profileId, dek)

            Result.success(ProfileRegistrationResult(profileId = profileId, formattedRecoveryKey = recoveryKey))
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            existingDek?.fill(0)
            secretChars.fill('\u0000')
        }
    }

    suspend fun unlockWithSecret(
        profileId: String,
        secretChars: CharArray,
        nowMillis: Long = System.currentTimeMillis()
    ): LocalUnlockResult = withContext(Dispatchers.IO) {
        try {
            val entity = profileDao.getProfileById(profileId)
                ?: return@withContext LocalUnlockResult.Failed(
                    message = "Profile not found.",
                    attempts = 0,
                    reason = UnlockFailureReason.PROFILE_NOT_FOUND
                )
            if (!entity.isSecurityConfigured) {
                return@withContext LocalUnlockResult.NeedsSecuritySetup(profileId)
            }
            if (entity.lockoutUntilMillis > nowMillis) {
                return@withContext LocalUnlockResult.RateLimited(
                    remainingMillis = entity.lockoutUntilMillis - nowMillis,
                    attempts = entity.failedAttempts
                )
            }

            val pinEnvelope = entity.pinKeyEnvelopeBase64
                ?: return@withContext LocalUnlockResult.Failed(
                    message = "Authentication record is corrupted. Use your recovery key.",
                    attempts = entity.failedAttempts,
                    reason = UnlockFailureReason.CORRUPTED_ENVELOPE
                )

            val dek = try {
                ProfileKeyEnvelopes.unwrapDekWithSecret(
                    profileId = profileId,
                    secretChars = secretChars,
                    envelopeJson = pinEnvelope,
                    pinHardwareKeyCipher = pinHardwareKeyCipher
                )
            } catch (e: PinHardwareKeyInvalidatedException) {
                // Hardware key issue is NOT a wrong PIN guess — do not penalize lockout counter.
                val reason = if (e.kind == HardwareKeyFailureKind.MISSING) {
                    UnlockFailureReason.MISSING_HARDWARE_KEY
                } else {
                    UnlockFailureReason.INVALIDATED_HARDWARE_KEY
                }
                val fallbackMsg = if (e.kind == HardwareKeyFailureKind.MISSING) {
                    "Device PIN protection key is missing. Use your recovery key to restore access."
                } else {
                    "Device PIN protection key was invalidated. Use your recovery key to restore access."
                }
                return@withContext LocalUnlockResult.Failed(
                    message = e.message ?: fallbackMsg,
                    attempts = entity.failedAttempts,
                    reason = reason
                )
            } catch (e: PinHardwareUnavailableException) {
                return@withContext LocalUnlockResult.Failed(
                    message = e.message ?: "Device Keystore is currently unavailable.",
                    attempts = entity.failedAttempts,
                    reason = UnlockFailureReason.KEYSTORE_UNAVAILABLE
                )
            } catch (e: CorruptedEnvelopeException) {
                // Corrupted or incompatible envelope metadata is NOT a wrong PIN guess.
                return@withContext LocalUnlockResult.Failed(
                    message = e.message ?: "Authentication record is corrupted. Use your recovery key.",
                    attempts = entity.failedAttempts,
                    reason = UnlockFailureReason.CORRUPTED_ENVELOPE
                )
            } catch (e: InvalidSecretException) {
                val nextAttempts = entity.failedAttempts + 1
                val delayMs = computeLockoutDelayMillis(nextAttempts)
                val lockoutUntil = if (delayMs > 0L) nowMillis + delayMs else 0L
                profileDao.updateFailureState(profileId, nextAttempts, lockoutUntil)
                val msg = if (delayMs > 0L) {
                    "Incorrect PIN or password. Try again in ${delayMs / 1000}s."
                } else {
                    e.message ?: "Incorrect PIN or password."
                }
                return@withContext LocalUnlockResult.Failed(
                    message = msg,
                    attempts = nextAttempts,
                    lockoutMillis = delayMs,
                    reason = UnlockFailureReason.INVALID_PIN_OR_PASSWORD
                )
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: VaultCryptoException) {
                return@withContext LocalUnlockResult.Failed(
                    message = "Unable to verify credentials due to a security error. Try again or use your recovery key.",
                    attempts = entity.failedAttempts,
                    reason = UnlockFailureReason.UNEXPECTED_ERROR
                )
            } catch (_: Exception) {
                return@withContext LocalUnlockResult.Failed(
                    message = "Unable to unlock right now. Please try again.",
                    attempts = entity.failedAttempts,
                    reason = UnlockFailureReason.UNEXPECTED_ERROR
                )
            }

            try {
                // Transparently upgrade pre-6.1 v1 envelopes to v2 hardware-bound when possible.
                if (!ProfileKeyEnvelopes.isHardwareBoundEnvelope(pinEnvelope) && pinHardwareKeyCipher != null) {
                    runCatching {
                        val upgradedEnvelope = ProfileKeyEnvelopes.wrapDekWithSecretAndHardware(
                            profileId = profileId,
                            secretChars = secretChars,
                            dekBytes = dek,
                            pinHardwareKeyCipher = pinHardwareKeyCipher,
                            iterations = kdfIterations
                        )
                        verifyEnvelopeMatchesDek(
                            profileId = profileId,
                            secretOrRecovery = secretChars.copyOf(),
                            envelopeJson = upgradedEnvelope,
                            expectedDek = dek,
                            isRecovery = false
                        )
                        profileDao.updatePinEnvelope(profileId, entity.securityMethod, upgradedEnvelope)
                    }
                }
                profileDao.updateFailureState(profileId, 0, 0L)
                profileDao.updateLastActive(profileId, nowMillis)
                keyManager.unlockWithDek(profileId, dek)
                LocalUnlockResult.Unlocked(profileId)
            } finally {
                dek.fill(0)
            }
        } finally {
            secretChars.fill('\u0000')
        }
    }

    suspend fun unlockWithBiometricDek(
        profileId: String,
        decryptedDek: ByteArray,
        nowMillis: Long = System.currentTimeMillis()
    ): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            val entity = profileDao.getProfileById(profileId)
                ?: return@withContext Result.failure(IllegalArgumentException("Profile not found."))
            if (!entity.biometricEnabled || entity.biometricKeyEnvelopeBase64.isNullOrBlank()) {
                return@withContext Result.failure(IllegalStateException("Biometric unlock is not enabled."))
            }
            profileDao.updateFailureState(profileId, 0, 0L)
            profileDao.updateLastActive(profileId, nowMillis)
            keyManager.unlockWithDek(profileId, decryptedDek)
            Result.success(Unit)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            decryptedDek.fill(0)
        }
    }

    /**
     * Verifies and decrypts the profile's existing DEK using the recovery key.
     * Does NOT overwrite or replace existing data.
     */
    suspend fun unwrapDekForRecovery(
        profileId: String,
        recoveryInput: String
    ): Result<ByteArray> = withContext(Dispatchers.IO) {
        try {
            val entity = profileDao.getProfileById(profileId)
                ?: return@withContext Result.failure(IllegalArgumentException("Profile not found."))
            val envelope = entity.recoveryKeyEnvelopeBase64
                ?: return@withContext Result.failure(VaultCryptoException("No recovery key is configured for this profile."))
            val dek = ProfileKeyEnvelopes.unwrapDekWithRecoveryKey(profileId, recoveryInput, envelope)
            Result.success(dek)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Finishes recovery by wrapping the SAME recovered DEK with a new PIN/password envelope,
     * preserving the existing recovery envelope, resetting lockout counters, and unlocking.
     */
    suspend fun completeRecoveryWithNewSecret(
        profileId: String,
        recoveredDek: ByteArray,
        newMethod: ProfileSecurityMethod,
        newSecretChars: CharArray
    ): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            if (newSecretChars.isEmpty()) {
                return@withContext Result.failure(IllegalArgumentException("PIN or password must not be empty."))
            }
            if (recoveredDek.size != 32) {
                return@withContext Result.failure(VaultCryptoException("Recovered encryption key has invalid length."))
            }
            val entity = profileDao.getProfileById(profileId)
                ?: return@withContext Result.failure(IllegalArgumentException("Profile not found."))
            // Preserve the existing hardware key unless it is genuinely invalidated.
            val newPinEnvelope = wrapPinEnvelopeWithOptionalHardware(
                profileId = profileId,
                secretChars = newSecretChars,
                dekBytes = recoveredDek,
                recreateIfInvalidated = true
            )
            verifyEnvelopeMatchesDek(profileId, newSecretChars.copyOf(), newPinEnvelope, recoveredDek, isRecovery = false)

            val methodStr = if (newMethod == ProfileSecurityMethod.PIN) {
                ProfileEntity.SECURITY_METHOD_PIN
            } else {
                ProfileEntity.SECURITY_METHOD_PASSWORD
            }
            profileDao.updatePinEnvelope(profileId, methodStr, newPinEnvelope)

            // Update encrypted profile metadata securityMethod field if present (never touch displayLabel)
            val currentDetails = decryptProfileDetailsOrNull(profileId, entity.encryptedProfileInfoBase64, recoveredDek)
            if (currentDetails != null) {
                val updatedEnc = encryptProfileDetails(
                    profileId,
                    currentDetails.copy(securityMethod = newMethod),
                    recoveredDek
                )
                profileDao.updateEncryptedProfileInfo(profileId, updatedEnc)
            }

            keyManager.unlockWithDek(profileId, recoveredDek)
            Result.success(Unit)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            newSecretChars.fill('\u0000')
        }
    }

    suspend fun changeSecret(
        profileId: String,
        currentSecretChars: CharArray,
        newMethod: ProfileSecurityMethod,
        newSecretChars: CharArray
    ): Result<Unit> = withContext(Dispatchers.IO) {
        var dek: ByteArray? = null
        try {
            val entity = profileDao.getProfileById(profileId)
                ?: return@withContext Result.failure(IllegalArgumentException("Profile not found."))
            val currentEnvelope = entity.pinKeyEnvelopeBase64
                ?: return@withContext Result.failure(VaultCryptoException("Profile security is not configured."))

            val unwrapped = ProfileKeyEnvelopes.unwrapDekWithSecret(
                profileId = profileId,
                secretChars = currentSecretChars,
                envelopeJson = currentEnvelope,
                pinHardwareKeyCipher = pinHardwareKeyCipher
            )
            dek = unwrapped

            val newEnvelope = wrapPinEnvelopeWithOptionalHardware(
                profileId = profileId,
                secretChars = newSecretChars,
                dekBytes = unwrapped
            )
            verifyEnvelopeMatchesDek(profileId, newSecretChars.copyOf(), newEnvelope, unwrapped, isRecovery = false)

            val methodStr = if (newMethod == ProfileSecurityMethod.PIN) {
                ProfileEntity.SECURITY_METHOD_PIN
            } else {
                ProfileEntity.SECURITY_METHOD_PASSWORD
            }
            profileDao.updatePinEnvelope(profileId, methodStr, newEnvelope)

            val currentDetails = decryptProfileDetailsOrNull(profileId, entity.encryptedProfileInfoBase64, unwrapped)
            if (currentDetails != null) {
                val updatedEnc = encryptProfileDetails(
                    profileId,
                    currentDetails.copy(securityMethod = newMethod),
                    unwrapped
                )
                profileDao.updateEncryptedProfileInfo(profileId, updatedEnc)
            }
            Result.success(Unit)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            dek?.fill(0)
            currentSecretChars.fill('\u0000')
            newSecretChars.fill('\u0000')
        }
    }

    /**
     * Generates, wraps, and verifies a NEW recovery-key envelope BEFORE replacing the old one.
     */
    suspend fun rotateRecoveryKey(profileId: String): Result<String> = withContext(Dispatchers.IO) {
        try {
            val newRecoveryKey = ProfileKeyEnvelopes.generateRecoveryKey()
            val newEnvelope = keyManager.withProfileKey(profileId) { dek ->
                val wrapped = ProfileKeyEnvelopes.wrapDekWithRecoveryKey(profileId, newRecoveryKey, dek)
                verifyEnvelopeMatchesDek(profileId, newRecoveryKey.toCharArray(), wrapped, dek, isRecovery = true)
                wrapped
            }
            profileDao.updateRecoveryEnvelope(profileId, newEnvelope, verified = false)
            Result.success(newRecoveryKey)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun markRecoveryVerified(profileId: String, verified: Boolean = true) = withContext(Dispatchers.IO) {
        profileDao.updateRecoveryVerified(profileId, verified)
    }

    suspend fun enableBiometricEnvelope(profileId: String, envelopeJson: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            try {
                profileDao.updateBiometricState(profileId, enabled = true, envelope = envelopeJson)
                Result.success(Unit)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    /**
     * Removes the profile's Keystore biometric key and clears the database enrollment ONLY after
     * Keystore removal is confirmed. Never clears DB state to pretend Keystore deletion succeeded.
     */
    suspend fun disableBiometric(profileId: String): BiometricDisableResult = withContext(Dispatchers.IO) {
        when (val deletion = BiometricKeyHelper.deleteBiometricKey(profileId)) {
            is BiometricKeyDeletionResult.Failed ->
                BiometricDisableResult.KeystoreCleanupFailed(deletion.safeMessage)
            is BiometricKeyDeletionResult.Deleted,
            is BiometricKeyDeletionResult.AlreadyAbsent -> {
                try {
                    profileDao.updateBiometricState(profileId, enabled = false, envelope = null)
                    BiometricDisableResult.Disabled
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    BiometricDisableResult.DatabaseUpdateFailed(
                        "Biometric key was removed from device Keystore, but profile settings could not be updated. Retry disabling biometrics to finish syncing; your PIN or password still works."
                    )
                }
            }
        }
    }

    fun deleteHardwarePinKey(profileId: String) {
        pinHardwareKeyCipher?.deleteKey(profileId)
    }

    suspend fun getBiometricEnvelope(profileId: String): String? = withContext(Dispatchers.IO) {
        profileDao.getProfileById(profileId)?.biometricKeyEnvelopeBase64
    }

    suspend fun setAutoLockTimeout(profileId: String, timeout: AutoLockTimeout) = withContext(Dispatchers.IO) {
        profileDao.updateAutoLockTimeout(profileId, timeout.seconds)
    }

    suspend fun getDecryptedProfileDetails(profileId: String): Result<RegisteredProfileDetails?> =
        withContext(Dispatchers.IO) {
            try {
                val entity = profileDao.getProfileById(profileId)
                    ?: return@withContext Result.failure(IllegalArgumentException("Profile not found."))
                val encrypted = entity.encryptedProfileInfoBase64 ?: return@withContext Result.success(null)
                val details = keyManager.withProfileKey(profileId) { dek ->
                    decryptProfileDetailsOrNull(profileId, encrypted, dek)
                }
                Result.success(details)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    /**
     * Securely renames an unlocked profile by updating its encrypted metadata blob ONLY.
     * Never writes the personal name to plaintext `displayLabel`, logs, or notifications.
     */
    suspend fun renameProfile(
        profileId: String,
        newFirstName: String,
        newLastName: String = ""
    ): Result<RegisteredProfileDetails> = withContext(Dispatchers.IO) {
        try {
            val cleanFirst = newFirstName.trim()
            val cleanLast = newLastName.trim()
            if (cleanFirst.isEmpty()) {
                return@withContext Result.failure(IllegalArgumentException("Profile name is required."))
            }
            if (cleanFirst.length > 60 || cleanLast.length > 60) {
                return@withContext Result.failure(IllegalArgumentException("Profile name must be 60 characters or fewer."))
            }
            val entity = profileDao.getProfileById(profileId)
                ?: return@withContext Result.failure(IllegalArgumentException("Profile not found."))
            if (!entity.isSecurityConfigured) {
                return@withContext Result.failure(IllegalStateException("Configure profile security before renaming."))
            }

            val updatedDetailsAndCipher = keyManager.withProfileKey(profileId) { dek ->
                val current = decryptProfileDetailsOrNull(profileId, entity.encryptedProfileInfoBase64, dek)
                    ?: RegisteredProfileDetails(
                        firstName = cleanFirst,
                        lastName = cleanLast,
                        email = "",
                        countryCode = "+91",
                        mobileNumber = "",
                        dateOfBirthMillis = null,
                        gender = "",
                        photoUriString = null,
                        securityMethod = if (entity.securityMethod == ProfileEntity.SECURITY_METHOD_PASSWORD) {
                            ProfileSecurityMethod.PASSWORD
                        } else {
                            ProfileSecurityMethod.PIN
                        },
                        createdAtMillis = entity.createdAtMillis
                    )
                val updated = current.copy(firstName = cleanFirst, lastName = cleanLast)
                val encrypted = encryptProfileDetails(profileId, updated, dek)
                // Verify round-trip before persisting to Room.
                val roundTrip = decryptProfileDetailsOrNull(profileId, encrypted, dek)
                    ?: throw VaultCryptoException("Renamed profile metadata verification failed.")
                if (roundTrip.firstName != cleanFirst || roundTrip.lastName != cleanLast) {
                    throw VaultCryptoException("Renamed profile metadata verification failed.")
                }
                updated to encrypted
            }

            profileDao.updateEncryptedProfileInfo(profileId, updatedDetailsAndCipher.second)
            Result.success(updatedDetailsAndCipher.first)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Encrypts and stores a replacement avatar photo inside the profile's private encrypted store
     * and atomically updates the encrypted profile metadata marker.
     */
    suspend fun updateProfilePhoto(
        profileId: String,
        contentResolver: ContentResolver? = null,
        photoUri: Uri? = null,
        photoBitmap: Bitmap? = null
    ): Result<RegisteredProfileDetails> = withContext(Dispatchers.IO) {
        try {
            val store = profilePhotoStore
                ?: return@withContext Result.failure(IllegalStateException("Profile photo storage is unavailable."))
            val entity = profileDao.getProfileById(profileId)
                ?: return@withContext Result.failure(IllegalArgumentException("Profile not found."))
            if (photoUri == null && photoBitmap == null) {
                return@withContext Result.failure(IllegalArgumentException("No photo selected."))
            }

            val updatedDetailsAndCipher = keyManager.withProfileKey(profileId) { dek ->
                val marker = when {
                    photoBitmap != null -> store.savePhotoFromBitmap(profileId, dek, photoBitmap).getOrThrow()
                    photoUri != null && contentResolver != null ->
                        store.savePhotoFromUri(contentResolver, profileId, dek, photoUri).getOrThrow()
                    else -> throw IllegalArgumentException("Could not read selected photo.")
                }
                val current = decryptProfileDetailsOrNull(profileId, entity.encryptedProfileInfoBase64, dek)
                    ?: throw VaultCryptoException("Could not decrypt profile metadata.")
                val updated = current.copy(photoUriString = marker)
                val encrypted = encryptProfileDetails(profileId, updated, dek)
                updated to encrypted
            }
            profileDao.updateEncryptedProfileInfo(profileId, updatedDetailsAndCipher.second)
            Result.success(updatedDetailsAndCipher.first)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun removeProfilePhoto(profileId: String): Result<RegisteredProfileDetails> =
        withContext(Dispatchers.IO) {
            try {
                val entity = profileDao.getProfileById(profileId)
                    ?: return@withContext Result.failure(IllegalArgumentException("Profile not found."))
                val updatedDetailsAndCipher = keyManager.withProfileKey(profileId) { dek ->
                    val current = decryptProfileDetailsOrNull(profileId, entity.encryptedProfileInfoBase64, dek)
                        ?: throw VaultCryptoException("Could not decrypt profile metadata.")
                    val updated = current.copy(photoUriString = null)
                    val encrypted = encryptProfileDetails(profileId, updated, dek)
                    updated to encrypted
                }
                profileDao.updateEncryptedProfileInfo(profileId, updatedDetailsAndCipher.second)
                profilePhotoStore?.deletePhoto(profileId)
                Result.success(updatedDetailsAndCipher.first)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    suspend fun loadDecryptedProfilePhoto(profileId: String, photoMarker: String?): Bitmap? =
        withContext(Dispatchers.IO) {
            val store = profilePhotoStore ?: return@withContext null
            if (!ProfilePhotoStore.isManagedPhotoMarker(photoMarker)) return@withContext null
            runCatching {
                keyManager.withProfileKey(profileId) { dek ->
                    store.loadDecryptedPhoto(profileId, dek, photoMarker)
                }
            }.getOrNull()
        }

    fun deleteProfilePhoto(profileId: String) {
        profilePhotoStore?.deletePhoto(profileId)
    }

    private suspend fun persistInitialPhotoOrNull(
        profileId: String,
        dek: ByteArray,
        photoUri: Uri?,
        photoBitmap: Bitmap?,
        contentResolver: ContentResolver?,
        fallbackMarker: String?
    ): String? {
        val store = profilePhotoStore ?: return fallbackMarker
        return try {
            when {
                photoBitmap != null -> store.savePhotoFromBitmap(profileId, dek, photoBitmap).getOrNull()
                photoUri != null && contentResolver != null ->
                    store.savePhotoFromUri(contentResolver, profileId, dek, photoUri).getOrNull()
                else -> fallbackMarker
            }
        } catch (_: Exception) {
            fallbackMarker
        }
    }

    /**
     * Re-authenticates the profile's PIN/password specifically for destructive actions such as
     * profile deletion, enforcing existing rate limits without retaining the unwrapped DEK in memory.
     */
    suspend fun verifyLocalSecretForDeletion(
        profileId: String,
        secretChars: CharArray,
        nowMillis: Long = System.currentTimeMillis()
    ): LocalUnlockResult = withContext(Dispatchers.IO) {
        try {
            val entity = profileDao.getProfileById(profileId)
                ?: return@withContext LocalUnlockResult.Failed(
                    message = "Profile not found.",
                    attempts = 0,
                    reason = UnlockFailureReason.PROFILE_NOT_FOUND
                )
            if (!entity.isSecurityConfigured) {
                return@withContext LocalUnlockResult.NeedsSecuritySetup(profileId)
            }
            if (entity.lockoutUntilMillis > nowMillis) {
                return@withContext LocalUnlockResult.RateLimited(
                    remainingMillis = entity.lockoutUntilMillis - nowMillis,
                    attempts = entity.failedAttempts
                )
            }
            val pinEnvelope = entity.pinKeyEnvelopeBase64
                ?: return@withContext LocalUnlockResult.Failed(
                    message = "Authentication record is corrupted. Use your recovery key.",
                    attempts = entity.failedAttempts,
                    reason = UnlockFailureReason.CORRUPTED_ENVELOPE
                )

            val dek = try {
                ProfileKeyEnvelopes.unwrapDekWithSecret(
                    profileId = profileId,
                    secretChars = secretChars,
                    envelopeJson = pinEnvelope,
                    pinHardwareKeyCipher = pinHardwareKeyCipher
                )
            } catch (e: PinHardwareKeyInvalidatedException) {
                val reason = if (e.kind == HardwareKeyFailureKind.MISSING) {
                    UnlockFailureReason.MISSING_HARDWARE_KEY
                } else {
                    UnlockFailureReason.INVALIDATED_HARDWARE_KEY
                }
                return@withContext LocalUnlockResult.Failed(
                    message = e.message ?: "Device PIN protection key was invalidated.",
                    attempts = entity.failedAttempts,
                    reason = reason
                )
            } catch (e: PinHardwareUnavailableException) {
                return@withContext LocalUnlockResult.Failed(
                    message = e.message ?: "Device Keystore is currently unavailable.",
                    attempts = entity.failedAttempts,
                    reason = UnlockFailureReason.KEYSTORE_UNAVAILABLE
                )
            } catch (e: CorruptedEnvelopeException) {
                return@withContext LocalUnlockResult.Failed(
                    message = e.message ?: "Authentication record is corrupted. Use your recovery key.",
                    attempts = entity.failedAttempts,
                    reason = UnlockFailureReason.CORRUPTED_ENVELOPE
                )
            } catch (e: InvalidSecretException) {
                val nextAttempts = entity.failedAttempts + 1
                val delayMs = computeLockoutDelayMillis(nextAttempts)
                val lockoutUntil = if (delayMs > 0L) nowMillis + delayMs else 0L
                profileDao.updateFailureState(profileId, nextAttempts, lockoutUntil)
                val msg = if (delayMs > 0L) {
                    "Incorrect PIN or password. Try again in ${delayMs / 1000}s."
                } else {
                    e.message ?: "Incorrect PIN or password."
                }
                return@withContext LocalUnlockResult.Failed(
                    message = msg,
                    attempts = nextAttempts,
                    lockoutMillis = delayMs,
                    reason = UnlockFailureReason.INVALID_PIN_OR_PASSWORD
                )
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: VaultCryptoException) {
                return@withContext LocalUnlockResult.Failed(
                    message = "Unable to verify credentials due to a security error.",
                    attempts = entity.failedAttempts,
                    reason = UnlockFailureReason.UNEXPECTED_ERROR
                )
            } catch (_: Exception) {
                return@withContext LocalUnlockResult.Failed(
                    message = "Unable to verify credentials right now. Please try again.",
                    attempts = entity.failedAttempts,
                    reason = UnlockFailureReason.UNEXPECTED_ERROR
                )
            }

            try {
                profileDao.updateFailureState(profileId, 0, 0L)
                LocalUnlockResult.Unlocked(profileId)
            } finally {
                dek.fill(0)
            }
        } finally {
            secretChars.fill('\u0000')
        }
    }

    fun lockAll() {
        profilePhotoStore?.clearMemoryCache()
        keyManager.lockAll()
    }

    fun isProfileUnlocked(profileId: String): Boolean = keyManager.isProfileUnlocked(profileId)

    private fun wrapPinEnvelopeWithOptionalHardware(
        profileId: String,
        secretChars: CharArray,
        dekBytes: ByteArray,
        recreateIfInvalidated: Boolean = false
    ): String {
        val hwCipher = pinHardwareKeyCipher
        if (hwCipher != null) {
            try {
                return ProfileKeyEnvelopes.wrapDekWithSecretAndHardware(
                    profileId = profileId,
                    secretChars = secretChars,
                    dekBytes = dekBytes,
                    pinHardwareKeyCipher = hwCipher,
                    iterations = kdfIterations
                )
            } catch (invalidated: PinHardwareKeyInvalidatedException) {
                if (!recreateIfInvalidated) throw invalidated
                hwCipher.deleteKey(profileId)
                try {
                    return ProfileKeyEnvelopes.wrapDekWithSecretAndHardware(
                        profileId = profileId,
                        secretChars = secretChars,
                        dekBytes = dekBytes,
                        pinHardwareKeyCipher = hwCipher,
                        iterations = kdfIterations
                    )
                } catch (_: PinHardwareUnavailableException) {
                    // Honest fallback: device Keystore unavailable; envelope records hwBound=false.
                }
            } catch (_: PinHardwareUnavailableException) {
                // Honest fallback: device Keystore unavailable; envelope records hwBound=false.
            }
        }
        return ProfileKeyEnvelopes.wrapDekWithSecret(
            profileId = profileId,
            secretChars = secretChars,
            dekBytes = dekBytes,
            iterations = kdfIterations
        )
    }

    private fun verifyEnvelopeMatchesDek(
        profileId: String,
        secretOrRecovery: CharArray,
        envelopeJson: String,
        expectedDek: ByteArray,
        isRecovery: Boolean
    ) {
        val unwrapped = try {
            if (isRecovery) {
                ProfileKeyEnvelopes.unwrapDekWithRecoveryKey(profileId, String(secretOrRecovery), envelopeJson)
            } else {
                ProfileKeyEnvelopes.unwrapDekWithSecret(
                    profileId = profileId,
                    secretChars = secretOrRecovery,
                    envelopeJson = envelopeJson,
                    pinHardwareKeyCipher = pinHardwareKeyCipher
                )
            }
        } finally {
            secretOrRecovery.fill('\u0000')
        }
        try {
            if (!unwrapped.contentEquals(expectedDek)) {
                throw VaultCryptoException("Envelope verification failed.")
            }
        } finally {
            unwrapped.fill(0)
        }
    }

    private fun encryptProfileDetails(
        profileId: String,
        details: RegisteredProfileDetails,
        dek: ByteArray
    ): String {
        val json = JSONObject().apply {
            put("firstName", details.firstName.trim())
            put("lastName", details.lastName.trim())
            put("email", details.email.trim())
            put("countryCode", details.countryCode)
            put("mobileNumber", details.mobileNumber.trim())
            if (details.dateOfBirthMillis != null) put("dateOfBirthMillis", details.dateOfBirthMillis)
            put("gender", details.gender)
            if (!details.photoUriString.isNullOrBlank()) put("photoUriString", details.photoUriString)
            put("securityMethod", details.securityMethod.name)
            put("createdAtMillis", details.createdAtMillis)
        }.toString()
        val plaintext = json.toByteArray(StandardCharsets.UTF_8)
        return try {
            val encrypted = VaultCryptoEngine.encryptBytes(
                keyBytes = dek,
                plaintext = plaintext,
                associatedData = VaultCryptoEngine.profileInfoAad(profileId)
            )
            Base64.encodeToString(encrypted, Base64.NO_WRAP)
        } finally {
            plaintext.fill(0)
        }
    }

    private fun decryptProfileDetailsOrNull(
        profileId: String,
        encryptedBase64: String?,
        dek: ByteArray
    ): RegisteredProfileDetails? {
        if (encryptedBase64.isNullOrBlank()) return null
        val envelope = Base64.decode(encryptedBase64, Base64.NO_WRAP)
        val plaintext = VaultCryptoEngine.decryptBytes(
            keyBytes = dek,
            envelope = envelope,
            associatedData = VaultCryptoEngine.profileInfoAad(profileId)
        )
        return try {
            val json = JSONObject(String(plaintext, StandardCharsets.UTF_8))
            val method = runCatching {
                ProfileSecurityMethod.valueOf(json.optString("securityMethod", "PIN"))
            }.getOrDefault(ProfileSecurityMethod.PIN)
            RegisteredProfileDetails(
                firstName = json.optString("firstName", ""),
                lastName = json.optString("lastName", ""),
                email = json.optString("email", ""),
                countryCode = json.optString("countryCode", "+91"),
                mobileNumber = json.optString("mobileNumber", ""),
                dateOfBirthMillis = if (json.has("dateOfBirthMillis") && !json.isNull("dateOfBirthMillis")) {
                    json.getLong("dateOfBirthMillis")
                } else null,
                gender = json.optString("gender", ""),
                photoUriString = json.optString("photoUriString", "").ifBlank { null },
                securityMethod = method,
                createdAtMillis = json.optLong("createdAtMillis", System.currentTimeMillis())
            )
        } finally {
            plaintext.fill(0)
        }
    }

    private fun ProfileEntity.toSummary(): ProfileSecuritySummary {
        val method = when (securityMethod) {
            ProfileEntity.SECURITY_METHOD_PASSWORD -> ProfileSecurityMethod.PASSWORD
            else -> ProfileSecurityMethod.PIN
        }
        return ProfileSecuritySummary(
            profileId = profileId,
            displayLabel = displayLabel,
            isSecurityConfigured = isSecurityConfigured,
            securityMethod = method,
            biometricEnabled = biometricEnabled,
            recoveryVerified = recoveryVerified,
            failedAttempts = failedAttempts,
            lockoutUntilMillis = lockoutUntilMillis,
            autoLockTimeout = AutoLockTimeout.fromSeconds(autoLockTimeoutSeconds),
            createdAtMillis = createdAtMillis,
            lastActiveAtMillis = lastActiveAtMillis,
            pinHardwareBound = ProfileKeyEnvelopes.isHardwareBoundEnvelope(pinKeyEnvelopeBase64),
            pinHardwareSecurityLevel = ProfileKeyEnvelopes.envelopeHardwareSecurityLevel(pinKeyEnvelopeBase64)
        )
    }

    companion object {
        private const val TAG_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        private val tagRandom = SecureRandom()

        /**
         * Generates a random, non-sensitive opaque vault label (e.g. "Vault #4K9M") so no
         * plaintext personal name is ever persisted in Room.
         */
        fun generateOpaqueVaultTag(): String {
            val suffix = buildString(4) {
                repeat(4) { append(TAG_ALPHABET[tagRandom.nextInt(TAG_ALPHABET.length)]) }
            }
            return "Vault #$suffix"
        }

        /**
         * Escalating delay schedule resisting repeated local guesses without permanent lockout.
         */
        fun computeLockoutDelayMillis(attempts: Int): Long = when {
            attempts <= 3 -> 0L
            attempts == 4 -> 15_000L
            attempts == 5 -> 30_000L
            attempts == 6 -> 60_000L
            attempts == 7 -> 120_000L
            else -> 300_000L // 5-minute cap
        }
    }
}
