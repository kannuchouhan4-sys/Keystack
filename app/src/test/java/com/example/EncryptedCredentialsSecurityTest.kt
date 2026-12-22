package com.example

import android.content.Context
import android.net.Uri
import android.util.Base64
import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.core.app.ApplicationProvider
import com.example.data.local.CredentialDao
import com.example.data.local.EncryptedCredentialEntity
import com.example.data.local.KeyStackDatabase
import com.example.domain.vault.BankAccountType
import com.example.domain.vault.CardNetwork
import com.example.domain.vault.CredentialCategory
import com.example.domain.vault.CredentialDraft
import com.example.domain.vault.CredentialMasking
import com.example.domain.vault.CredentialValidator
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentType
import com.example.domain.vault.EncryptedCredentialRepository
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.domain.vault.PickedDocumentDraft
import com.example.security.JceMasterKeyCipher
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoEngine
import com.example.security.VaultCryptoException
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class EncryptedCredentialsSecurityTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var dbFile: File
    private lateinit var masterKeyBytes: ByteArray
    private lateinit var db: KeyStackDatabase
    private lateinit var keyManager: ProfileKeyManager
    private lateinit var authRepo: com.example.domain.auth.ProfileAuthRepository
    private lateinit var docRepo: EncryptedDocumentRepository
    private lateinit var credRepo: EncryptedCredentialRepository

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "cred_sec_test_${System.nanoTime()}").apply { mkdirs() }
        dbFile = File(tempRoot, KeyStackDatabase.DATABASE_NAME)
        masterKeyBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        openVaultStack()
    }

    private fun openVaultStack() {
        db = Room.databaseBuilder(context, KeyStackDatabase::class.java, dbFile.absolutePath)
            .addMigrations(
                KeyStackDatabase.MIGRATION_1_2,
                KeyStackDatabase.MIGRATION_2_3,
                KeyStackDatabase.MIGRATION_3_4,
                KeyStackDatabase.MIGRATION_4_5
            )
            .allowMainThreadQueries()
            .build()
        keyManager = ProfileKeyManager(db.profileDao(), JceMasterKeyCipher(masterKeyBytes))
        authRepo = com.example.domain.auth.ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = com.example.security.ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS
        )
        docRepo = EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            keyManager = keyManager,
            vaultRootDir = File(tempRoot, "encrypted_vault"),
            viewerCacheDir = File(tempRoot, "secure_viewer_cache"),
            onDeleteBiometricKey = { com.example.security.BiometricKeyDeletionResult.AlreadyAbsent },
            journalDirectorySyncer = {}
        )
        credRepo = EncryptedCredentialRepository(
            credentialDao = db.credentialDao(),
            keyManager = keyManager
        )
    }

    private suspend fun registerAndUnlock(label: String, pin: String = "482910"): String {
        val result = authRepo.registerProfile(
            details = com.example.domain.auth.RegisteredProfileDetails(
                firstName = label,
                lastName = "",
                email = "${label.lowercase()}@example.com",
                countryCode = "+91",
                mobileNumber = "9876543210",
                dateOfBirthMillis = null,
                gender = "",
                photoUriString = null,
                securityMethod = com.example.domain.auth.ProfileSecurityMethod.PIN
            ),
            secretChars = pin.toCharArray()
        ).getOrThrow()
        docRepo.selectAlreadyUnlockedProfile(result.profileId)
        return result.profileId
    }

    @After
    fun tearDown() {
        runCatching { db.close() }
        runCatching { tempRoot.deleteRecursively() }
    }

    @Test
    fun allCategories_encryptWithoutPlaintextInRoomAndPersistAcrossRestart() = runBlocking {
        val profileId = registerAndUnlock("Personal", "482910")

        val drafts = listOf(
            CredentialDraft(
                category = CredentialCategory.BANK_ACCOUNTS,
                nickname = "Salary Account",
                bankName = "HDFC Bank",
                accountHolderName = "Aarav Mehta",
                accountNumber = "50100234984821",
                ifscCode = "hdfc0001234",
                branchName = "Indiranagar",
                accountType = BankAccountType.SALARY,
                notes = "Primary salary deposit"
            ),
            CredentialDraft(
                category = CredentialCategory.CREDIT_CARDS,
                nickname = "Travel Card",
                bankName = "ICICI Bank",
                cardholderName = "Aarav Mehta",
                cardNumber = "4532 1234 5678 9012",
                cardNetwork = CardNetwork.VISA,
                expiryMonth = "08",
                expiryYear = "2029",
                notes = "Lounge access card"
            ),
            CredentialDraft(
                category = CredentialCategory.DEBIT_CARDS,
                nickname = "Daily Debit",
                bankName = "Axis Bank",
                cardholderName = "Aarav Mehta",
                cardNumber = "5234567890123456",
                cardNetwork = CardNetwork.MASTERCARD,
                expiryMonth = "11",
                expiryYear = "2030"
            ),
            CredentialDraft(
                category = CredentialCategory.UPI,
                upiId = "aarav.mehta@okaxis",
                providerName = "Google Pay",
                nickname = "Personal UPI"
            ),
            CredentialDraft(
                category = CredentialCategory.OTHER,
                title = "Work Portal",
                username = "aarav.m@company.example",
                secretValue = "UltraSecretPass!99",
                website = "portal.company.example"
            )
        )

        drafts.forEach { draft ->
            val res = credRepo.saveCredential(profileId, draft)
            assertTrue("Save failed for ${draft.category}: ${res.exceptionOrNull()}", res.isSuccess)
        }

        // Verify ZERO plaintext values appear in Room rows
        val rawEntities = db.credentialDao().getCredentialsForProfile(profileId)
        assertEquals(5, rawEntities.size)
        val sensitivePlaintexts = listOf(
            "50100234984821",
            "HDFC0001234",
            "4532123456789012",
            "5234567890123456",
            "aarav.mehta@okaxis",
            "UltraSecretPass!99",
            "Salary Account"
        )
        rawEntities.forEach { entity ->
            sensitivePlaintexts.forEach { secret ->
                assertFalse(
                    "Plaintext '$secret' leaked in Room row",
                    entity.encryptedPayloadBase64.contains(secret, ignoreCase = true)
                )
            }
        }

        // Simulate app restart (starts locked)
        db.close()
        openVaultStack()
        assertTrue(credRepo.observeCredentials(profileId).first().isEmpty())
        assertTrue(
            authRepo.unlockWithSecret(profileId, "482910".toCharArray()) is
                com.example.domain.auth.LocalUnlockResult.Unlocked
        )

        val loaded = credRepo.observeCredentials(profileId).first()
        assertEquals(5, loaded.size)
        assertTrue(loaded.none { it.isCorrupted })

        val bank = loaded.first { it.category == CredentialCategory.BANK_ACCOUNTS }
        assertEquals("50100234984821", bank.accountNumber)
        assertEquals("HDFC0001234", bank.ifscCode)
        assertEquals("•••• 4821", bank.maskedPrimaryValue())

        val credit = loaded.first { it.category == CredentialCategory.CREDIT_CARDS }
        assertEquals("4532123456789012", credit.cardNumber)
        assertEquals("•••• •••• •••• 9012", credit.maskedPrimaryValue())

        val upi = loaded.first { it.category == CredentialCategory.UPI }
        assertEquals("aarav.mehta@okaxis", upi.upiId)
        assertEquals("a••••@okaxis", upi.maskedPrimaryValue())

        val other = loaded.first { it.category == CredentialCategory.OTHER }
        assertEquals("UltraSecretPass!99", other.secretValue)
        assertEquals("••••••••", other.maskedPrimaryValue())
    }

    @Test
    fun encryption_usesFreshNonceRejectsWrongKeyAndDetectsTampering() {
        val keyA = VaultCryptoEngine.generateDataKey()
        val keyB = VaultCryptoEngine.generateDataKey()
        val aad = VaultCryptoEngine.credentialAad("profile_a", "cred_1")
        val payload = "{\"secret\":\"TOP_SECRET_VALUE\"}".toByteArray(StandardCharsets.UTF_8)

        val enc1 = VaultCryptoEngine.encryptBytes(keyA, payload, aad)
        val enc2 = VaultCryptoEngine.encryptBytes(keyA, payload, aad)

        // Fresh 12-byte nonce on every operation
        assertFalse(enc1.contentEquals(enc2))
        val nonce1 = enc1.copyOfRange(6, 18)
        val nonce2 = enc2.copyOfRange(6, 18)
        assertFalse("Fresh nonces must differ", nonce1.contentEquals(nonce2))

        // Wrong key must fail
        var failedWrongKey = false
        try {
            VaultCryptoEngine.decryptBytes(keyB, enc1, aad)
        } catch (_: VaultCryptoException) {
            failedWrongKey = true
        }
        assertTrue("Wrong key must fail GCM auth", failedWrongKey)

        // Tampered ciphertext must fail
        val tampered = enc1.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0x55).toByte() }
        var failedTamper = false
        try {
            VaultCryptoEngine.decryptBytes(keyA, tampered, aad)
        } catch (_: VaultCryptoException) {
            failedTamper = true
        }
        assertTrue("Tampered credential payload must fail GCM auth", failedTamper)

        // Swapped credentialId AAD must fail
        var failedAad = false
        try {
            VaultCryptoEngine.decryptBytes(keyA, enc1, VaultCryptoEngine.credentialAad("profile_a", "cred_2"))
        } catch (_: VaultCryptoException) {
            failedAad = true
        }
        assertTrue("Swapped credentialId AAD must fail GCM auth", failedAad)
    }

    @Test
    fun profileIsolation_editDeleteAndCorruptedRowHandling() = runBlocking {
        val profileA = registerAndUnlock("Personal", "482910")

        val savedA = credRepo.saveCredential(
            profileA,
            CredentialDraft(
                category = CredentialCategory.BANK_ACCOUNTS,
                nickname = "Personal Bank",
                bankName = "SBI",
                accountNumber = "1234567890"
            )
        ).getOrThrow()

        val profileB = registerAndUnlock("Work", "918273")
        val savedB = credRepo.saveCredential(
            profileB,
            CredentialDraft(
                category = CredentialCategory.OTHER,
                title = "Work Token",
                username = "work-user",
                secretValue = "WORK_ONLY_SECRET"
            )
        ).getOrThrow()

        // Cross-profile read must not return the other profile's record while B is unlocked
        assertTrue(credRepo.getDecryptedCredential(profileA, savedB.id).isFailure)
        assertTrue(credRepo.getDecryptedCredential(profileB, savedA.id).isFailure)
        assertEquals(1, credRepo.observeCredentials(profileB).first().size)
        assertTrue(credRepo.observeCredentials(profileA).first().isEmpty())

        // Re-unlock profile A (automatically locks B)
        assertTrue(
            authRepo.unlockWithSecret(profileA, "482910".toCharArray()) is
                com.example.domain.auth.LocalUnlockResult.Unlocked
        )
        assertEquals(1, credRepo.observeCredentials(profileA).first().size)
        assertTrue(credRepo.observeCredentials(profileB).first().isEmpty())

        // Tamper with Profile A's stored row to simulate corruption -> safe corrupted flag
        val rawBeforeEdit = db.credentialDao().getCredentialForProfile(profileA, savedA.id)!!
        val beforeBytes = Base64.decode(rawBeforeEdit.encryptedPayloadBase64, Base64.NO_WRAP)

        // Edit re-encrypts with fresh nonce & ciphertext while keeping createdAtMillis
        val edited = credRepo.saveCredential(
            profileA,
            CredentialDraft(
                id = savedA.id,
                category = CredentialCategory.BANK_ACCOUNTS,
                nickname = "Personal Bank Updated",
                bankName = "SBI",
                accountNumber = "1234567899",
                notes = "Updated branch"
            )
        ).getOrThrow()
        assertEquals(savedA.createdAtMillis, edited.createdAtMillis)
        val rawAfterEdit = db.credentialDao().getCredentialForProfile(profileA, savedA.id)!!
        assertNotEquals(rawBeforeEdit.encryptedPayloadBase64, rawAfterEdit.encryptedPayloadBase64)
        val afterBytes = Base64.decode(rawAfterEdit.encryptedPayloadBase64, Base64.NO_WRAP)
        assertFalse(beforeBytes.copyOfRange(6, 18).contentEquals(afterBytes.copyOfRange(6, 18)))

        // Delete Profile B cascades credential removal without affecting Profile A
        docRepo.deleteProfile(profileB).getOrThrow()
        assertTrue(db.credentialDao().getCredentialsForProfile(profileB).isEmpty())
        assertEquals(1, credRepo.observeCredentials(profileA).first().size)

        // Corrupt the encrypted payload directly in DB -> UI list gets safe isCorrupted record
        val corruptedBytes = afterBytes.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xFF).toByte() }
        db.credentialDao().upsertCredential(
            rawAfterEdit.copy(encryptedPayloadBase64 = Base64.encodeToString(corruptedBytes, Base64.NO_WRAP))
        )
        val afterCorrupt = credRepo.observeCredentials(profileA).first().single()
        assertTrue(afterCorrupt.isCorrupted)
        assertEquals("Unreadable Encrypted Credential", afterCorrupt.displayTitle())

        // Delete credential removes it cleanly
        credRepo.deleteCredential(profileA, savedA.id).getOrThrow()
        assertTrue(credRepo.observeCredentials(profileA).first().isEmpty())
    }

    @Test
    fun databaseFailure_returnsFailureWithoutCrashing() = runBlocking {
        val profileId = registerAndUnlock("Personal", "482910")

        val failingDao = object : CredentialDao {
            override fun observeCredentialsForProfile(profileId: String): Flow<List<EncryptedCredentialEntity>> =
                flowOf(emptyList())
            override suspend fun getCredentialsForProfile(profileId: String): List<EncryptedCredentialEntity> =
                emptyList()
            override suspend fun getCredentialForProfile(profileId: String, credentialId: String): EncryptedCredentialEntity? =
                null
            override suspend fun upsertCredential(credential: EncryptedCredentialEntity) {
                throw IOException("Simulated disk full error")
            }
            override suspend fun deleteCredentialForProfile(profileId: String, credentialId: String) = Unit
            override suspend fun deleteAllCredentialsForProfile(profileId: String) = Unit
        }
        val failingRepo = EncryptedCredentialRepository(failingDao, keyManager)
        val res = failingRepo.saveCredential(
            profileId,
            CredentialDraft(
                category = CredentialCategory.UPI,
                upiId = "safe@okicici",
                nickname = "My UPI"
            )
        )
        assertTrue(res.isFailure)
        assertEquals("Simulated disk full error", res.exceptionOrNull()?.message)
    }

    @Test
    fun maskingAndValidation_followSafeCredentialRules() {
        assertEquals("•••• 4821", CredentialMasking.maskAccountNumber("50100234984821"))
        assertEquals("•••• •••• •••• 1234", CredentialMasking.maskCardNumber("4532 1234 5678 1234"))
        assertEquals("a••••@okaxis", CredentialMasking.maskUpiId("aarav@okaxis"))
        assertEquals("••••••••", CredentialMasking.maskSecret("MyPassword123"))

        assertTrue(CredentialValidator.validate(CredentialDraft(category = CredentialCategory.BANK_ACCOUNTS)).hasErrors)
        assertNotNull(
            CredentialValidator.validate(
                CredentialDraft(
                    category = CredentialCategory.BANK_ACCOUNTS,
                    nickname = "Main",
                    bankName = "HDFC",
                    accountNumber = "1234567890",
                    ifscCode = "INVALID"
                )
            ).ifscError
        )
        assertNotNull(
            CredentialValidator.validate(
                CredentialDraft(
                    category = CredentialCategory.CREDIT_CARDS,
                    nickname = "Card",
                    bankName = "ICICI",
                    cardNumber = "4532123456781234",
                    expiryMonth = "15",
                    expiryYear = "2029"
                )
            ).expiryError
        )
        assertNotNull(
            CredentialValidator.validate(
                CredentialDraft(
                    category = CredentialCategory.UPI,
                    nickname = "UPI",
                    upiId = "missing-at-symbol"
                )
            ).upiIdError
        )
    }

    @Test
    fun documentAttachment_storesOriginalPlaintextSizeNotEncryptedSize() = runBlocking {
        val profileId = registerAndUnlock("Personal", "482910")

        val rawBytes = ByteArray(10_240).also { SecureRandom().nextBytes(it) }
        val sourceFile = File(tempRoot, "statement.pdf").apply { writeBytes(rawBytes) }

        val saved = docRepo.importAndSaveDocument(
            profileId = profileId,
            name = "Bank Statement",
            category = DocumentCategory.FINANCE,
            type = DocumentType.BANK_STATEMENT,
            documentNumber = "",
            issueDateMillis = null,
            expiryDateMillis = null,
            notes = "",
            contentResolver = context.contentResolver,
            attachment = PickedDocumentDraft(
                uri = Uri.fromFile(sourceFile),
                displayName = "statement.pdf",
                mimeType = "application/pdf",
                sizeBytes = rawBytes.size.toLong()
            )
        ).getOrThrow()

        val attachment = requireNotNull(saved.attachment)
        val encryptedFile = File(
            File(tempRoot, "encrypted_vault/$profileId"),
            attachment.encryptedFileName
        )
        assertEquals(rawBytes.size.toLong(), attachment.sizeBytes)
        assertTrue(
            "Encrypted file on disk must be larger than plaintext size due to KSVF header/nonce/tag overhead",
            encryptedFile.length() > attachment.sizeBytes!!
        )
    }

    @Test
    fun migration1To2_preservesExistingProfilesAndDocuments() = runBlocking {
        val migDbFile = File(tempRoot, "mig_test.db")
        val callback = object : SupportSQLiteOpenHelper.Callback(1) {
            override fun onCreate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `profiles` (
                        `profileId` TEXT NOT NULL,
                        `displayLabel` TEXT NOT NULL,
                        `wrappedDekBase64` TEXT NOT NULL,
                        `keyVersion` INTEGER NOT NULL,
                        `createdAtMillis` INTEGER NOT NULL,
                        `lastActiveAtMillis` INTEGER NOT NULL,
                        PRIMARY KEY(`profileId`)
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `documents` (
                        `documentId` TEXT NOT NULL,
                        `profileId` TEXT NOT NULL,
                        `encryptedMetadataBase64` TEXT NOT NULL,
                        `encryptedFileName` TEXT NOT NULL,
                        `createdAtMillis` INTEGER NOT NULL,
                        `updatedAtMillis` INTEGER NOT NULL,
                        `encryptionVersion` INTEGER NOT NULL,
                        PRIMARY KEY(`documentId`),
                        FOREIGN KEY(`profileId`) REFERENCES `profiles`(`profileId`) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_documents_profileId` ON `documents` (`profileId`)")
            }

            override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
        }
        val config = SupportSQLiteOpenHelper.Configuration.builder(context)
            .name(migDbFile.absolutePath)
            .callback(callback)
            .build()
        val rawHelper = FrameworkSQLiteOpenHelperFactory().create(config)
        val v1Db = rawHelper.writableDatabase
        v1Db.execSQL(
            "INSERT INTO profiles VALUES ('p1', 'Personal', 'wrapped', 1, 1000, 1000)"
        )
        v1Db.execSQL(
            "INSERT INTO documents VALUES ('d1', 'p1', 'meta', 'file.enc', 1000, 1000, 1)"
        )
        v1Db.close()
        rawHelper.close()

        val upgraded = Room.databaseBuilder(context, KeyStackDatabase::class.java, migDbFile.absolutePath)
            .addMigrations(
                KeyStackDatabase.MIGRATION_1_2,
                KeyStackDatabase.MIGRATION_2_3,
                KeyStackDatabase.MIGRATION_3_4,
                KeyStackDatabase.MIGRATION_4_5
            )
            .allowMainThreadQueries()
            .build()
        try {
            val profile = upgraded.profileDao().getProfileById("p1")
            assertNotNull(profile)
            val docs = upgraded.documentDao().getDocumentsForProfile("p1")
            assertEquals(1, docs.size)
            assertEquals("d1", docs.first().documentId)
            assertTrue(upgraded.credentialDao().getCredentialsForProfile("p1").isEmpty())
        } finally {
            upgraded.close()
        }
    }
}
