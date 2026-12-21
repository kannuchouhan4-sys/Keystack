package com.example.security

import android.util.Base64
import com.example.data.local.ProfileDao
import com.example.data.local.ProfileEntity
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Manages per-profile 256-bit Data Encryption Keys (DEK) and the active in-memory unlocked session.
 *
 * SECURITY MODEL (Milestone 6):
 * - Secured profiles (`isSecurityConfigured == true`) have NO unrestricted legacy Keystore DEK.
 *   Their `wrappedDekBase64` is cleared to `""` once PIN/password + recovery envelopes are verified.
 * - Normal `withProfileKey(...)` calls require the profile's DEK to be present in the short-lived
 *   in-memory session map populated ONLY by successful PIN/password, recovery-key, or biometric
 *   `CryptoObject` decryption.
 * - `lockProfile(...)` and `lockAll()` immediately zero every byte of in-memory DEKs.
 * - Legacy pre-Milestone-6 profiles (`securityMethod == UNSET`) can only be migrated via
 *   [withLegacyKeyForMigration] while enrolling a real PIN/password + recovery key.
 */
class ProfileKeyManager(
    private val profileDao: ProfileDao,
    private val masterKeyCipher: MasterKeyCipher
) {

    private val stateLock = Any()
    private val unlockedDeks = ConcurrentHashMap<String, ByteArray>()

    private val _unlockedProfileId = MutableStateFlow<String?>(null)
    val unlockedProfileId: StateFlow<String?> = _unlockedProfileId.asStateFlow()

    fun isProfileUnlocked(profileId: String): Boolean = synchronized(stateLock) {
        unlockedDeks.containsKey(profileId)
    }

    /**
     * Unlocks [profileId] in memory using a DEK genuinely decrypted by PIN/password, recovery key,
     * or biometric CryptoObject. Locks and zeroes any previously unlocked profile first.
     */
    fun unlockWithDek(profileId: String, dekBytes: ByteArray) {
        if (dekBytes.size != 32) {
            throw VaultCryptoException("Invalid DEK length.")
        }
        synchronized(stateLock) {
            lockAllLocked()
            unlockedDeks[profileId] = dekBytes.copyOf()
            _unlockedProfileId.value = profileId
        }
    }

    fun lockProfile(profileId: String) {
        synchronized(stateLock) {
            unlockedDeks.remove(profileId)?.fill(0)
            if (_unlockedProfileId.value == profileId) {
                _unlockedProfileId.value = null
            }
        }
    }

    fun lockAll() {
        synchronized(stateLock) {
            lockAllLocked()
        }
    }

    private fun lockAllLocked() {
        val keys = unlockedDeks.keys.toList()
        keys.forEach { key ->
            unlockedDeks.remove(key)?.fill(0)
        }
        _unlockedProfileId.value = null
    }

    /**
     * Runs [block] with a defensive copy of the unlocked session DEK (or, strictly for legacy
     * unsecured test/pre-migration profiles when [allowLegacyUnsecured] is enabled, unwraps the
     * legacy envelope). Secured profiles ALWAYS require active unlock in memory.
     */
    suspend fun <T> withProfileKey(
        profileId: String,
        allowLegacyUnsecured: Boolean = false,
        block: (ByteArray) -> T
    ): T {
        val copy = synchronized(stateLock) {
            unlockedDeks[profileId]?.copyOf()
        }
        if (copy != null) {
            return try {
                block(copy)
            } finally {
                copy.fill(0)
            }
        }

        val profile = profileDao.getProfileById(profileId)
            ?: throw VaultCryptoException("Active profile encryption key not found.")

        if (profile.isSecurityConfigured) {
            throw VaultCryptoException("Profile is locked. Authenticate to unlock.")
        }

        if (!allowLegacyUnsecured || profile.wrappedDekBase64.isBlank()) {
            throw VaultCryptoException("Profile security setup required before accessing vault data.")
        }

        val rawDek = unwrapLegacyDek(profile)
        return try {
            block(rawDek)
        } finally {
            rawDek.fill(0)
        }
    }

    /**
     * Returns a defensive copy of an already-unlocked session DEK strictly for encrypting
     * into a hardware-gated BiometricPrompt CryptoObject envelope. Caller MUST zero it.
     */
    fun copyUnlockedDekOrNull(profileId: String): ByteArray? = synchronized(stateLock) {
        unlockedDeks[profileId]?.copyOf()
    }

    /**
     * One-time unwrap used strictly while migrating a legacy unsecured profile to PIN/password
     * + recovery-key envelopes.
     */
    suspend fun unwrapLegacyDekForMigration(profileId: String): ByteArray {
        val profile = profileDao.getProfileById(profileId)
            ?: throw VaultCryptoException("Profile not found.")
        if (profile.isSecurityConfigured || profile.wrappedDekBase64.isBlank()) {
            throw VaultCryptoException("No legacy key available for migration.")
        }
        return unwrapLegacyDek(profile)
    }

    private fun unwrapLegacyDek(profile: ProfileEntity): ByteArray {
        val wrapped = try {
            Base64.decode(profile.wrappedDekBase64, Base64.NO_WRAP)
        } catch (e: Exception) {
            throw VaultCryptoException("Stored profile key encoding is invalid.", e)
        }
        val rawDek = masterKeyCipher.unwrap(wrapped, VaultCryptoEngine.profileKeyAad(profile.profileId))
        if (rawDek.size != 32) {
            rawDek.fill(0)
            throw VaultCryptoException("Unwrapped profile key has invalid length.")
        }
        return rawDek
    }

    /**
     * Preserved for pre-Milestone-6 unit tests and legacy-profile fixture creation.
     * Production registration uses `ProfileAuthRepository.registerProfile(...)` which creates
     * PIN/password + recovery envelopes and clears `wrappedDekBase64`.
     */
    suspend fun ensureDefaultProfile(defaultLabel: String = "Personal"): ProfileEntity {
        val existing = profileDao.getAllProfiles().firstOrNull()
        if (existing != null) return existing
        return createProfile(displayLabel = defaultLabel, explicitProfileId = DEFAULT_PROFILE_ID)
    }

    suspend fun createProfile(
        displayLabel: String,
        explicitProfileId: String? = null
    ): ProfileEntity {
        val profileId = explicitProfileId ?: "profile_${UUID.randomUUID().toString().replace("-", "").take(16)}"
        val now = System.currentTimeMillis()
        val rawDek = VaultCryptoEngine.generateDataKey()
        val wrapped = try {
            masterKeyCipher.wrap(rawDek, VaultCryptoEngine.profileKeyAad(profileId))
        } finally {
            rawDek.fill(0)
        }
        val entity = ProfileEntity(
            profileId = profileId,
            displayLabel = displayLabel.trim().ifEmpty { "Personal" },
            wrappedDekBase64 = Base64.encodeToString(wrapped, Base64.NO_WRAP),
            keyVersion = VaultCryptoEngine.ENCRYPTION_VERSION,
            createdAtMillis = now,
            lastActiveAtMillis = now,
            securityMethod = ProfileEntity.SECURITY_METHOD_UNSET
        )
        profileDao.upsertProfile(entity)
        return entity
    }

    companion object {
        const val DEFAULT_PROFILE_ID = "local_personal_v1"
    }
}
