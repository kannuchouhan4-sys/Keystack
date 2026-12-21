package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface ProfileDao {
    @Query("SELECT * FROM profiles ORDER BY lastActiveAtMillis DESC")
    fun observeProfiles(): Flow<List<ProfileEntity>>

    @Query("SELECT * FROM profiles ORDER BY lastActiveAtMillis DESC")
    suspend fun getAllProfiles(): List<ProfileEntity>

    @Query("SELECT * FROM profiles WHERE profileId = :profileId LIMIT 1")
    suspend fun getProfileById(profileId: String): ProfileEntity?

    /**
     * Insert a BRAND-NEW profile row. Never call on an existing profile with child documents or
     * credentials — SQLite `REPLACE` deletes and re-inserts the row, triggering `ON DELETE CASCADE`.
     */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertProfile(profile: ProfileEntity)

    /** Safely updates an existing profile row in-place without triggering foreign-key cascades. */
    @Update
    suspend fun updateProfile(profile: ProfileEntity)

    @Query("UPDATE profiles SET lastActiveAtMillis = :timestampMillis WHERE profileId = :profileId")
    suspend fun updateLastActive(profileId: String, timestampMillis: Long)

    @Query(
        "UPDATE profiles SET failedAttempts = :attempts, lockoutUntilMillis = :lockoutUntilMillis WHERE profileId = :profileId"
    )
    suspend fun updateFailureState(profileId: String, attempts: Int, lockoutUntilMillis: Long)

    @Query("UPDATE profiles SET recoveryVerified = :verified WHERE profileId = :profileId")
    suspend fun updateRecoveryVerified(profileId: String, verified: Boolean)

    @Query(
        "UPDATE profiles SET biometricEnabled = :enabled, biometricKeyEnvelopeBase64 = :envelope WHERE profileId = :profileId"
    )
    suspend fun updateBiometricState(profileId: String, enabled: Boolean, envelope: String?)

    @Query("UPDATE profiles SET autoLockTimeoutSeconds = :timeoutSeconds WHERE profileId = :profileId")
    suspend fun updateAutoLockTimeout(profileId: String, timeoutSeconds: Int)

    @Query(
        "UPDATE profiles SET securityMethod = :method, pinKeyEnvelopeBase64 = :pinEnvelope, " +
            "wrappedDekBase64 = '', failedAttempts = 0, lockoutUntilMillis = 0 WHERE profileId = :profileId"
    )
    suspend fun updatePinEnvelope(profileId: String, method: String, pinEnvelope: String)

    @Query(
        "UPDATE profiles SET recoveryKeyEnvelopeBase64 = :recoveryEnvelope, recoveryVerified = :verified WHERE profileId = :profileId"
    )
    suspend fun updateRecoveryEnvelope(profileId: String, recoveryEnvelope: String, verified: Boolean)

    @Query("UPDATE profiles SET encryptedProfileInfoBase64 = :encryptedInfo WHERE profileId = :profileId")
    suspend fun updateEncryptedProfileInfo(profileId: String, encryptedInfo: String)

    @Query("DELETE FROM profiles WHERE profileId = :profileId")
    suspend fun deleteProfileById(profileId: String)
}

@Dao
interface DocumentDao {
    @Query("SELECT * FROM documents WHERE profileId = :profileId ORDER BY createdAtMillis DESC")
    fun observeDocumentsForProfile(profileId: String): Flow<List<EncryptedDocumentEntity>>

    @Query("SELECT * FROM documents WHERE profileId = :profileId ORDER BY createdAtMillis DESC")
    suspend fun getDocumentsForProfile(profileId: String): List<EncryptedDocumentEntity>

    @Query("SELECT * FROM documents WHERE profileId = :profileId AND documentId = :documentId LIMIT 1")
    suspend fun getDocumentForProfile(profileId: String, documentId: String): EncryptedDocumentEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertDocument(document: EncryptedDocumentEntity)

    @Query("DELETE FROM documents WHERE profileId = :profileId AND documentId = :documentId")
    suspend fun deleteDocumentForProfile(profileId: String, documentId: String)

    @Query("DELETE FROM documents WHERE profileId = :profileId")
    suspend fun deleteAllDocumentsForProfile(profileId: String)
}

@Dao
interface CredentialDao {
    @Query("SELECT * FROM credentials WHERE profileId = :profileId ORDER BY createdAtMillis DESC")
    fun observeCredentialsForProfile(profileId: String): Flow<List<EncryptedCredentialEntity>>

    @Query("SELECT * FROM credentials WHERE profileId = :profileId ORDER BY createdAtMillis DESC")
    suspend fun getCredentialsForProfile(profileId: String): List<EncryptedCredentialEntity>

    @Query("SELECT * FROM credentials WHERE profileId = :profileId AND credentialId = :credentialId LIMIT 1")
    suspend fun getCredentialForProfile(profileId: String, credentialId: String): EncryptedCredentialEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertCredential(credential: EncryptedCredentialEntity)

    @Query("DELETE FROM credentials WHERE profileId = :profileId AND credentialId = :credentialId")
    suspend fun deleteCredentialForProfile(profileId: String, credentialId: String)

    @Query("DELETE FROM credentials WHERE profileId = :profileId")
    suspend fun deleteAllCredentialsForProfile(profileId: String)
}
