package com.example.data.local

import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * Local profile record.
 *
 * - For Milestone 6 secured profiles, [wrappedDekBase64] is cleared to empty string ("") once
 *   the PIN/password and recovery-key DEK envelopes are verified and saved, so NO normal app code
 *   can access the profile DEK without authenticating.
 * - Sensitive profile details (first/last name, email, phone, DOB, gender, photo URI) are stored
 *   exclusively inside [encryptedProfileInfoBase64], encrypted with the profile's own 256-bit DEK.
 *   For secured profiles, [displayLabel] contains ONLY a random non-sensitive identifier
 *   (e.g. "Vault #4A9F") — never a personal name.
 * - Plaintext PINs, passwords, recovery secrets, and DEKs are NEVER stored in Room.
 */
@Entity(tableName = "profiles")
data class ProfileEntity(
    @PrimaryKey val profileId: String,
    val displayLabel: String,
    val wrappedDekBase64: String,
    val keyVersion: Int,
    val createdAtMillis: Long,
    val lastActiveAtMillis: Long,
    val encryptedProfileInfoBase64: String? = null,
    val securityMethod: String = SECURITY_METHOD_UNSET,
    val pinKeyEnvelopeBase64: String? = null,
    val recoveryKeyEnvelopeBase64: String? = null,
    val biometricKeyEnvelopeBase64: String? = null,
    val biometricEnabled: Boolean = false,
    val recoveryVerified: Boolean = false,
    val failedAttempts: Int = 0,
    val lockoutUntilMillis: Long = 0L,
    val autoLockTimeoutSeconds: Int = 0
) {
    val isSecurityConfigured: Boolean
        get() = securityMethod != SECURITY_METHOD_UNSET && !pinKeyEnvelopeBase64.isNullOrBlank()

    companion object {
        const val SECURITY_METHOD_UNSET = "UNSET"
        const val SECURITY_METHOD_PIN = "PIN"
        const val SECURITY_METHOD_PASSWORD = "PASSWORD"
    }
}

/**
 * Encrypted document database row.
 * Sensitive metadata (name, category, type, document number, dates, notes, original filename,
 * MIME type, byte size) is stored strictly inside [encryptedMetadataBase64].
 */
@Entity(
    tableName = "documents",
    foreignKeys = [
        ForeignKey(
            entity = ProfileEntity::class,
            parentColumns = ["profileId"],
            childColumns = ["profileId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index(value = ["profileId"])]
)
data class EncryptedDocumentEntity(
    @PrimaryKey val documentId: String,
    val profileId: String,
    val encryptedMetadataBase64: String,
    val encryptedFileName: String,
    val createdAtMillis: Long,
    val updatedAtMillis: Long,
    val encryptionVersion: Int
)

/**
 * Encrypted credential database row.
 * ALL credential fields (category, nicknames, bank/card/UPI details, identifiers, secrets, notes)
 * are stored exclusively inside [encryptedPayloadBase64] encrypted with the owning profile's DEK.
 */
@Entity(
    tableName = "credentials",
    foreignKeys = [
        ForeignKey(
            entity = ProfileEntity::class,
            parentColumns = ["profileId"],
            childColumns = ["profileId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index(value = ["profileId"])]
)
data class EncryptedCredentialEntity(
    @PrimaryKey val credentialId: String,
    val profileId: String,
    val encryptedPayloadBase64: String,
    val createdAtMillis: Long,
    val updatedAtMillis: Long,
    val encryptionVersion: Int
)
