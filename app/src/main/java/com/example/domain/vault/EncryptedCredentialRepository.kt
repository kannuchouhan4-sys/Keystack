package com.example.domain.vault

import android.content.Context
import android.util.Base64
import com.example.data.local.CredentialDao
import com.example.data.local.EncryptedCredentialEntity
import com.example.data.local.KeyStackDatabase
import com.example.security.AndroidKeystoreMasterKeyCipher
import com.example.security.MasterKeyCipher
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoEngine
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Contract for profile-isolated encrypted local credential persistence.
 */
interface CredentialRepository {
    fun observeCredentials(profileId: String): Flow<List<VaultCredential>>
    suspend fun saveCredential(profileId: String, draft: CredentialDraft): Result<VaultCredential>
    suspend fun getDecryptedCredential(profileId: String, credentialId: String): Result<VaultCredential>
    suspend fun deleteCredential(profileId: String, credentialId: String): Result<Unit>
}

/**
 * Room + Android Keystore + AES-256-GCM credential repository.
 *
 * - Reuses the existing [ProfileKeyManager] and per-profile 256-bit DEKs.
 * - Uses credential-specific AAD (`keystack:cred:<profileId>:<credentialId>:v1`).
 * - Generates a fresh 12-byte random CSPRNG nonce on every create and edit.
 * - Stores ZERO plaintext credential attributes in Room; only `encryptedPayloadBase64` holds fields.
 * - Zeroes decrypted plaintext byte buffers inside `finally` blocks.
 */
class EncryptedCredentialRepository(
    private val credentialDao: CredentialDao,
    private val keyManager: ProfileKeyManager
) : CredentialRepository {

    override fun observeCredentials(profileId: String): Flow<List<VaultCredential>> =
        credentialDao.observeCredentialsForProfile(profileId).map { entities ->
            if (!keyManager.isProfileUnlocked(profileId)) {
                emptyList()
            } else {
                withContext(Dispatchers.IO) {
                    entities.map { entity -> decryptEntitySafely(entity) }
                }
            }
        }

    override suspend fun saveCredential(
        profileId: String,
        draft: CredentialDraft
    ): Result<VaultCredential> = withContext(Dispatchers.IO) {
        try {
            val validation = CredentialValidator.validate(draft)
            if (validation.hasErrors) {
                val firstError = listOfNotNull(
                    validation.primaryTitleError,
                    validation.bankNameError,
                    validation.accountNumberError,
                    validation.ifscError,
                    validation.cardNumberError,
                    validation.expiryError,
                    validation.upiIdError,
                    validation.secretValueError
                ).firstOrNull() ?: "Please check the entered credential details."
                return@withContext Result.failure(IllegalArgumentException(firstError))
            }

            val isEdit = !draft.id.isNullOrBlank()
            val credentialId = draft.id?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
            val existingEntity = if (isEdit) {
                credentialDao.getCredentialForProfile(profileId, credentialId)
                    ?: return@withContext Result.failure(IOException("Credential not found in this profile."))
            } else {
                null
            }

            val now = System.currentTimeMillis()
            val createdAt = existingEntity?.createdAtMillis ?: now
            val normalizedDraft = normalizeDraft(draft)

            val payloadJson = serializeCredential(normalizedDraft)
            val plaintextBytes = payloadJson.toByteArray(StandardCharsets.UTF_8)
            val encryptedBytes = try {
                keyManager.withProfileKey(profileId) { dek ->
                    VaultCryptoEngine.encryptBytes(
                        keyBytes = dek,
                        plaintext = plaintextBytes,
                        associatedData = VaultCryptoEngine.credentialAad(profileId, credentialId)
                    )
                }
            } finally {
                plaintextBytes.fill(0)
            }

            val entity = EncryptedCredentialEntity(
                credentialId = credentialId,
                profileId = profileId,
                encryptedPayloadBase64 = Base64.encodeToString(encryptedBytes, Base64.NO_WRAP),
                createdAtMillis = createdAt,
                updatedAtMillis = now,
                encryptionVersion = VaultCryptoEngine.ENCRYPTION_VERSION
            )

            credentialDao.upsertCredential(entity)

            Result.success(
                toDomain(
                    id = credentialId,
                    profileId = profileId,
                    draft = normalizedDraft,
                    createdAtMillis = createdAt,
                    updatedAtMillis = now,
                    encryptionVersion = VaultCryptoEngine.ENCRYPTION_VERSION
                )
            )
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    override suspend fun getDecryptedCredential(
        profileId: String,
        credentialId: String
    ): Result<VaultCredential> = withContext(Dispatchers.IO) {
        try {
            val entity = credentialDao.getCredentialForProfile(profileId, credentialId)
                ?: return@withContext Result.failure(IOException("Credential not found in this profile."))
            Result.success(decryptEntityOrThrow(entity))
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    override suspend fun deleteCredential(
        profileId: String,
        credentialId: String
    ): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            credentialDao.getCredentialForProfile(profileId, credentialId)
                ?: return@withContext Result.failure(NoSuchElementException("Credential not found in this profile."))
            credentialDao.deleteCredentialForProfile(profileId, credentialId)
            Result.success(Unit)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private suspend fun decryptEntitySafely(entity: EncryptedCredentialEntity): VaultCredential {
        return try {
            decryptEntityOrThrow(entity)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            VaultCredential(
                id = entity.credentialId,
                profileId = entity.profileId,
                category = CredentialCategory.OTHER,
                createdAtMillis = entity.createdAtMillis,
                updatedAtMillis = entity.updatedAtMillis,
                encryptionVersion = entity.encryptionVersion,
                isCorrupted = true,
                corruptionMessage = e.message ?: "Unable to verify AES-GCM authentication tag."
            )
        }
    }

    private suspend fun decryptEntityOrThrow(entity: EncryptedCredentialEntity): VaultCredential {
        val envelope = Base64.decode(entity.encryptedPayloadBase64, Base64.NO_WRAP)
        val plaintextBytes = keyManager.withProfileKey(entity.profileId) { dek ->
            VaultCryptoEngine.decryptBytes(
                keyBytes = dek,
                envelope = envelope,
                associatedData = VaultCryptoEngine.credentialAad(entity.profileId, entity.credentialId)
            )
        }
        return try {
            val json = JSONObject(String(plaintextBytes, StandardCharsets.UTF_8))
            val category = runCatching { CredentialCategory.valueOf(json.optString("category")) }
                .getOrDefault(CredentialCategory.OTHER)
            val accountType = runCatching { BankAccountType.valueOf(json.optString("accountType")) }
                .getOrDefault(BankAccountType.SAVINGS)
            val cardNetwork = runCatching { CardNetwork.valueOf(json.optString("cardNetwork")) }
                .getOrDefault(CardNetwork.VISA)

            VaultCredential(
                id = entity.credentialId,
                profileId = entity.profileId,
                category = category,
                nickname = json.optString("nickname", ""),
                bankName = json.optString("bankName", ""),
                accountHolderName = json.optString("accountHolderName", ""),
                accountNumber = json.optString("accountNumber", ""),
                ifscCode = json.optString("ifscCode", ""),
                branchName = json.optString("branchName", ""),
                accountType = accountType,
                cardholderName = json.optString("cardholderName", ""),
                cardNumber = json.optString("cardNumber", ""),
                cardNetwork = cardNetwork,
                expiryMonth = json.optString("expiryMonth", ""),
                expiryYear = json.optString("expiryYear", ""),
                upiId = json.optString("upiId", ""),
                providerName = json.optString("providerName", ""),
                title = json.optString("title", ""),
                username = json.optString("username", ""),
                secretValue = json.optString("secretValue", ""),
                website = json.optString("website", ""),
                notes = json.optString("notes", ""),
                createdAtMillis = entity.createdAtMillis,
                updatedAtMillis = entity.updatedAtMillis,
                encryptionVersion = entity.encryptionVersion
            )
        } finally {
            plaintextBytes.fill(0)
        }
    }

    private fun normalizeDraft(draft: CredentialDraft): CredentialDraft = draft.copy(
        nickname = draft.nickname.trim(),
        bankName = draft.bankName.trim(),
        accountHolderName = draft.accountHolderName.trim(),
        accountNumber = draft.accountNumber.replace(Regex("[\\s-]"), ""),
        ifscCode = draft.ifscCode.trim().uppercase(),
        branchName = draft.branchName.trim(),
        cardholderName = draft.cardholderName.trim(),
        cardNumber = draft.cardNumber.filter { it.isDigit() },
        expiryMonth = draft.expiryMonth.filter { it.isDigit() }.take(2),
        expiryYear = draft.expiryYear.filter { it.isDigit() }.take(4),
        upiId = draft.upiId.trim(),
        providerName = draft.providerName.trim(),
        title = draft.title.trim(),
        username = draft.username.trim(),
        website = draft.website.trim(),
        notes = draft.notes.trim()
    )

    private fun serializeCredential(draft: CredentialDraft): String {
        val json = JSONObject()
        json.put("category", draft.category.name)
        json.put("notes", draft.notes)
        when (draft.category) {
            CredentialCategory.BANK_ACCOUNTS -> {
                json.put("nickname", draft.nickname)
                json.put("bankName", draft.bankName)
                json.put("accountHolderName", draft.accountHolderName)
                json.put("accountNumber", draft.accountNumber)
                json.put("ifscCode", draft.ifscCode)
                json.put("branchName", draft.branchName)
                json.put("accountType", draft.accountType.name)
            }
            CredentialCategory.CREDIT_CARDS,
            CredentialCategory.DEBIT_CARDS -> {
                json.put("nickname", draft.nickname)
                json.put("bankName", draft.bankName)
                json.put("cardholderName", draft.cardholderName)
                json.put("cardNumber", draft.cardNumber)
                json.put("cardNetwork", draft.cardNetwork.name)
                json.put("expiryMonth", draft.expiryMonth)
                json.put("expiryYear", draft.expiryYear)
            }
            CredentialCategory.UPI -> {
                json.put("nickname", draft.nickname)
                json.put("upiId", draft.upiId)
                json.put("providerName", draft.providerName)
            }
            CredentialCategory.OTHER -> {
                json.put("title", draft.title)
                json.put("username", draft.username)
                json.put("secretValue", draft.secretValue)
                json.put("website", draft.website)
            }
        }
        return json.toString()
    }

    private fun toDomain(
        id: String,
        profileId: String,
        draft: CredentialDraft,
        createdAtMillis: Long,
        updatedAtMillis: Long,
        encryptionVersion: Int
    ): VaultCredential = VaultCredential(
        id = id,
        profileId = profileId,
        category = draft.category,
        nickname = draft.nickname,
        bankName = draft.bankName,
        accountHolderName = draft.accountHolderName,
        accountNumber = draft.accountNumber,
        ifscCode = draft.ifscCode,
        branchName = draft.branchName,
        accountType = draft.accountType,
        cardholderName = draft.cardholderName,
        cardNumber = draft.cardNumber,
        cardNetwork = draft.cardNetwork,
        expiryMonth = draft.expiryMonth,
        expiryYear = draft.expiryYear,
        upiId = draft.upiId,
        providerName = draft.providerName,
        title = draft.title,
        username = draft.username,
        secretValue = draft.secretValue,
        website = draft.website,
        notes = draft.notes,
        createdAtMillis = createdAtMillis,
        updatedAtMillis = updatedAtMillis,
        encryptionVersion = encryptionVersion
    )

    companion object {
        fun createDefault(
            context: Context,
            masterKeyCipher: MasterKeyCipher = AndroidKeystoreMasterKeyCipher()
        ): EncryptedCredentialRepository {
            val db = KeyStackDatabase.getInstance(context.applicationContext)
            val keyManager = ProfileKeyManager(db.profileDao(), masterKeyCipher)
            return EncryptedCredentialRepository(
                credentialDao = db.credentialDao(),
                keyManager = keyManager
            )
        }
    }
}
