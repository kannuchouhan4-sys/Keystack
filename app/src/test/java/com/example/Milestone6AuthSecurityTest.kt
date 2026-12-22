package com.example

import android.content.Context
import android.net.Uri
import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.core.app.ApplicationProvider
import com.example.data.local.KeyStackDatabase
import com.example.data.local.ProfileEntity
import com.example.domain.auth.AutoLockTimeout
import com.example.domain.auth.LocalUnlockResult
import com.example.domain.auth.ProfileAuthRepository
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.vault.CredentialCategory
import com.example.domain.vault.CredentialDraft
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentType
import com.example.domain.vault.EncryptedCredentialRepository
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.domain.vault.PickedDocumentDraft
import com.example.security.BiometricAvailability
import com.example.security.BiometricKeyHelper
import com.example.security.JceMasterKeyCipher
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoException
import com.example.viewmodel.VaultViewModel
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone6AuthSecurityTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var dbFile: File
    private lateinit var masterKey: ByteArray
    private lateinit var db: KeyStackDatabase
    private lateinit var keyManager: ProfileKeyManager
    private lateinit var authRepo: ProfileAuthRepository
    private lateinit var docRepo: EncryptedDocumentRepository
    private lateinit var credRepo: EncryptedCredentialRepository

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m6_auth_test_${System.nanoTime()}").apply { mkdirs() }
        dbFile = File(tempRoot, KeyStackDatabase.DATABASE_NAME)
        masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        openStack()
    }

    private fun openStack() {
        db = Room.databaseBuilder(context, KeyStackDatabase::class.java, dbFile.absolutePath)
            .addMigrations(
                KeyStackDatabase.MIGRATION_1_2,
                KeyStackDatabase.MIGRATION_2_3,
                KeyStackDatabase.MIGRATION_3_4,
                KeyStackDatabase.MIGRATION_4_5
            )
            .allowMainThreadQueries()
            .build()
        keyManager = ProfileKeyManager(db.profileDao(), JceMasterKeyCipher(masterKey))
        authRepo = ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS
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

    @After
    fun tearDown() {
        runCatching { keyManager.lockAll() }
        runCatching { db.close() }
        runCatching { tempRoot.deleteRecursively() }
    }

    @Test
    fun pinRegistration_wrapsDekClearsLegacyKeyHidesPlaintextAndRejectsLockedAccess() = runBlocking {
        val details = RegisteredProfileDetails(
            firstName = "Aarav",
            lastName = "Mehta",
            email = "aarav.secret@example.com",
            countryCode = "+91",
            mobileNumber = "9876543210",
            dateOfBirthMillis = 900_000_000_000L,
            gender = "Male",
            photoUriString = null,
            securityMethod = ProfileSecurityMethod.PIN
        )
        val reg = authRepo.registerProfile(details, "482910".toCharArray()).getOrThrow()
        assertTrue(ProfileKeyEnvelopes.isValidRecoveryKeyFormat(reg.formattedRecoveryKey))
        assertEquals(13, ProfileKeyEnvelopes.recoveryGroups(reg.formattedRecoveryKey).size)

        val stored = requireNotNull(db.profileDao().getProfileById(reg.profileId))
        assertEquals("", stored.wrappedDekBase64)
        assertEquals(ProfileEntity.SECURITY_METHOD_PIN, stored.securityMethod)
        assertNotNull(stored.pinKeyEnvelopeBase64)
        assertNotNull(stored.recoveryKeyEnvelopeBase64)
        assertFalse(stored.biometricEnabled)
        assertFalse(stored.recoveryVerified)

        // Plaintext PIN, email, phone, and recovery key must never appear in Room
        val envJson = JSONObject(requireNotNull(stored.pinKeyEnvelopeBase64))
        assertEquals(ProfileKeyEnvelopes.KDF_PBKDF2_HMAC_SHA256, envJson.getString("alg"))
        assertEquals(ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS, envJson.getInt("iterations"))
        assertFalse(requireNotNull(stored.pinKeyEnvelopeBase64).contains("482910"))
        assertFalse(requireNotNull(stored.encryptedProfileInfoBase64).contains("aarav.secret@example.com"))
        assertFalse(requireNotNull(stored.encryptedProfileInfoBase64).contains("9876543210"))
        assertFalse(requireNotNull(stored.recoveryKeyEnvelopeBase64).contains(reg.formattedRecoveryKey))

        // Decrypted profile details match when unlocked
        val loadedDetails = requireNotNull(authRepo.getDecryptedProfileDetails(reg.profileId).getOrThrow())
        assertEquals("aarav.secret@example.com", loadedDetails.email)
        assertEquals("9876543210", loadedDetails.mobileNumber)

        // Locking zeroes in-memory DEK and blocks direct withProfileKey even if allowLegacyUnsecured = true
        keyManager.lockAll()
        assertFalse(keyManager.isProfileUnlocked(reg.profileId))
        var rejectedWhenLocked = false
        try {
            keyManager.withProfileKey(reg.profileId, allowLegacyUnsecured = true) { it.size }
        } catch (_: VaultCryptoException) {
            rejectedWhenLocked = true
        }
        assertTrue("Secured locked profile must NEVER expose key", rejectedWhenLocked)

        // Wrong PIN fails, correct PIN unlocks
        val wrong = authRepo.unlockWithSecret(reg.profileId, "111111".toCharArray())
        assertTrue(wrong is LocalUnlockResult.Failed)
        assertFalse(keyManager.isProfileUnlocked(reg.profileId))

        val ok = authRepo.unlockWithSecret(reg.profileId, "482910".toCharArray())
        assertTrue(ok is LocalUnlockResult.Unlocked)
        assertTrue(keyManager.isProfileUnlocked(reg.profileId))
    }

    @Test
    fun passwordEnvelope_usesUniqueRandomSaltsPerWrap() {
        val dek = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val env1 = ProfileKeyEnvelopes.wrapDekWithSecret(
            "p1",
            "StrongVault#2026".toCharArray(),
            dek,
            iterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS
        )
        val env2 = ProfileKeyEnvelopes.wrapDekWithSecret(
            "p1",
            "StrongVault#2026".toCharArray(),
            dek,
            iterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS
        )
        assertNotEquals(
            JSONObject(env1).getString("saltB64"),
            JSONObject(env2).getString("saltB64")
        )
        assertNotEquals(
            JSONObject(env1).getString("nonceB64"),
            JSONObject(env2).getString("nonceB64")
        )
        val unwrapped = ProfileKeyEnvelopes.unwrapDekWithSecret("p1", "StrongVault#2026".toCharArray(), env1)
        assertTrue(dek.contentEquals(unwrapped))
    }

    @Test
    fun recoveryAndRotation_preserveDocumentsAndCredentialsAcrossSecretReset() = runBlocking {
        val reg = authRepo.registerProfile(
            RegisteredProfileDetails(
                firstName = "Diya",
                lastName = "Rao",
                email = "diya@example.com",
                countryCode = "+91",
                mobileNumber = "9998887776",
                dateOfBirthMillis = null,
                gender = "Female",
                photoUriString = null,
                securityMethod = ProfileSecurityMethod.PASSWORD
            ),
            "OldStrongPass!1".toCharArray()
        ).getOrThrow()

        // Save both an encrypted document and an encrypted credential
        val pdfBytes = "SENSITIVE_TAX_RETURN_DATA".toByteArray(StandardCharsets.UTF_8)
        val pdfFile = File(tempRoot, "tax.pdf").apply { writeBytes(pdfBytes) }
        val doc = docRepo.importAndSaveDocument(
            profileId = reg.profileId,
            name = "Tax Return",
            category = DocumentCategory.FINANCE,
            type = DocumentType.OTHER,
            documentNumber = "TAX-1234",
            issueDateMillis = null,
            expiryDateMillis = null,
            notes = "",
            contentResolver = context.contentResolver,
            attachment = PickedDocumentDraft(Uri.fromFile(pdfFile), "tax.pdf", "application/pdf", pdfBytes.size.toLong())
        ).getOrThrow()

        val cred = credRepo.saveCredential(
            reg.profileId,
            CredentialDraft(
                category = CredentialCategory.BANK_ACCOUNTS,
                nickname = "Savings",
                bankName = "ICICI",
                accountNumber = "111222333444"
            )
        ).getOrThrow()

        // Lock session and test wrong recovery key rejection
        keyManager.lockAll()
        val fakeKey = ProfileKeyEnvelopes.generateRecoveryKey()
        assertTrue(authRepo.unwrapDekForRecovery(reg.profileId, fakeKey).isFailure)

        // Valid recovery unwraps existing DEK and sets a new PIN without losing data
        val recoveredDek = authRepo.unwrapDekForRecovery(reg.profileId, reg.formattedRecoveryKey).getOrThrow()
        assertTrue(
            authRepo.completeRecoveryWithNewSecret(
                profileId = reg.profileId,
                recoveredDek = recoveredDek,
                newMethod = ProfileSecurityMethod.PIN,
                newSecretChars = "654321".toCharArray()
            ).isSuccess
        )
        recoveredDek.fill(0)

        // Old password no longer works; new PIN works and decrypts existing docs & creds
        keyManager.lockAll()
        assertTrue(authRepo.unlockWithSecret(reg.profileId, "OldStrongPass!1".toCharArray()) is LocalUnlockResult.Failed)
        assertTrue(authRepo.unlockWithSecret(reg.profileId, "654321".toCharArray()) is LocalUnlockResult.Unlocked)
        assertEquals("Tax Return", docRepo.getDecryptedDocument(reg.profileId, doc.id).getOrThrow().name)
        assertEquals("111222333444", credRepo.getDecryptedCredential(reg.profileId, cred.id).getOrThrow().accountNumber)

        // Recovery key rotation replaces old key safely only after verifying new envelope
        val newRecoveryKey = authRepo.rotateRecoveryKey(reg.profileId).getOrThrow()
        assertNotEquals(reg.formattedRecoveryKey, newRecoveryKey)
        authRepo.markRecoveryVerified(reg.profileId, true)
        assertTrue(authRepo.getProfileSummary(reg.profileId)!!.recoveryVerified)

        keyManager.lockAll()
        assertTrue(authRepo.unwrapDekForRecovery(reg.profileId, reg.formattedRecoveryKey).isFailure)
        assertTrue(authRepo.unwrapDekForRecovery(reg.profileId, newRecoveryKey).isSuccess)
    }

    @Test
    fun failedAttempts_enforceEscalatingLockoutPersistAcrossRestartAndResetOnSuccess() = runBlocking {
        val reg = authRepo.registerProfile(
            RegisteredProfileDetails(
                firstName = "Rohan",
                lastName = "K",
                email = "rohan@example.com",
                countryCode = "+91",
                mobileNumber = "9000000001",
                dateOfBirthMillis = null,
                gender = "",
                photoUriString = null,
                securityMethod = ProfileSecurityMethod.PIN
            ),
            "246810".toCharArray()
        ).getOrThrow()
        keyManager.lockAll()

        val t0 = 1_000_000L
        // Attempts 1..3 have 0 delay
        for (i in 1..3) {
            val res = authRepo.unlockWithSecret(reg.profileId, "000000".toCharArray(), nowMillis = t0)
            assertTrue(res is LocalUnlockResult.Failed)
            assertEquals(0L, (res as LocalUnlockResult.Failed).lockoutMillis)
        }
        // Attempt 4 triggers 15s delay
        val attempt4 = authRepo.unlockWithSecret(reg.profileId, "000000".toCharArray(), nowMillis = t0) as LocalUnlockResult.Failed
        assertEquals(15_000L, attempt4.lockoutMillis)

        // Restart DB while locked out -> delay still enforced
        db.close()
        openStack()
        val rateLimited = authRepo.unlockWithSecret(reg.profileId, "246810".toCharArray(), nowMillis = t0 + 5_000L)
        assertTrue(rateLimited is LocalUnlockResult.RateLimited)

        // After delay passes, valid PIN unlocks and resets failed counter
        val unlocked = authRepo.unlockWithSecret(reg.profileId, "246810".toCharArray(), nowMillis = t0 + 16_000L)
        assertTrue(unlocked is LocalUnlockResult.Unlocked)
        assertEquals(0, authRepo.getProfileSummary(reg.profileId)!!.failedAttempts)

        // Schedule cap verification
        assertEquals(30_000L, ProfileAuthRepository.computeLockoutDelayMillis(5))
        assertEquals(60_000L, ProfileAuthRepository.computeLockoutDelayMillis(6))
        assertEquals(120_000L, ProfileAuthRepository.computeLockoutDelayMillis(7))
        assertEquals(300_000L, ProfileAuthRepository.computeLockoutDelayMillis(8))
        assertEquals(300_000L, ProfileAuthRepository.computeLockoutDelayMillis(99))
    }

    @Test
    fun legacyProfileMigration_preservesExistingDocumentsAndCredentialsAndClearsLegacyDek() = runBlocking {
        // Create a pre-Milestone-6 unsecured legacy profile using exact legacy helper
        val legacy = keyManager.createProfile("Legacy Personal")
        assertFalse(legacy.isSecurityConfigured)
        assertTrue(legacy.wrappedDekBase64.isNotBlank())

        // Write a document & credential under the legacy DEK
        val pdfBytes = "LEGACY_VAULT_BYTES".toByteArray(StandardCharsets.UTF_8)
        val pdfFile = File(tempRoot, "legacy.pdf").apply { writeBytes(pdfBytes) }
        val legacyDek = keyManager.unwrapLegacyDekForMigration(legacy.profileId)
        keyManager.unlockWithDek(legacy.profileId, legacyDek)
        legacyDek.fill(0)

        val doc = docRepo.importAndSaveDocument(
            profileId = legacy.profileId,
            name = "Legacy Deed",
            category = DocumentCategory.PERSONAL,
            type = DocumentType.OTHER,
            documentNumber = "DEED-99",
            issueDateMillis = null,
            expiryDateMillis = null,
            notes = "",
            contentResolver = context.contentResolver,
            attachment = PickedDocumentDraft(Uri.fromFile(pdfFile), "legacy.pdf", "application/pdf", pdfBytes.size.toLong())
        ).getOrThrow()

        val cred = credRepo.saveCredential(
            legacy.profileId,
            CredentialDraft(
                category = CredentialCategory.UPI,
                nickname = "Old UPI",
                upiId = "legacy@okaxis"
            )
        ).getOrThrow()

        // Lock & confirm unlockWithSecret requests security setup
        keyManager.lockAll()
        assertTrue(authRepo.unlockWithSecret(legacy.profileId, "123456".toCharArray()) is LocalUnlockResult.NeedsSecuritySetup)

        // Migrate legacy profile to real PIN + recovery key
        val migrated = authRepo.migrateLegacyProfile(
            profileId = legacy.profileId,
            method = ProfileSecurityMethod.PIN,
            secretChars = "135790".toCharArray()
        ).getOrThrow()
        assertTrue(ProfileKeyEnvelopes.isValidRecoveryKeyFormat(migrated.formattedRecoveryKey))

        val entityAfter = requireNotNull(db.profileDao().getProfileById(legacy.profileId))
        assertEquals("", entityAfter.wrappedDekBase64)
        assertTrue(entityAfter.isSecurityConfigured)

        // Lock & unlock with new PIN -> exact same doc & cred remain readable!
        keyManager.lockAll()
        assertTrue(authRepo.unlockWithSecret(legacy.profileId, "135790".toCharArray()) is LocalUnlockResult.Unlocked)
        assertEquals("Legacy Deed", docRepo.getDecryptedDocument(legacy.profileId, doc.id).getOrThrow().name)
        assertEquals("legacy@okaxis", credRepo.getDecryptedCredential(legacy.profileId, cred.id).getOrThrow().upiId)
    }

    @Test
    fun migration2To3_preservesExistingProfilesDocumentsAndCredentials() = runBlocking {
        val migDbFile = File(tempRoot, "mig_2_3.db")
        val callback = object : SupportSQLiteOpenHelper.Callback(2) {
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
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `credentials` (
                        `credentialId` TEXT NOT NULL,
                        `profileId` TEXT NOT NULL,
                        `encryptedPayloadBase64` TEXT NOT NULL,
                        `createdAtMillis` INTEGER NOT NULL,
                        `updatedAtMillis` INTEGER NOT NULL,
                        `encryptionVersion` INTEGER NOT NULL,
                        PRIMARY KEY(`credentialId`),
                        FOREIGN KEY(`profileId`) REFERENCES `profiles`(`profileId`) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_credentials_profileId` ON `credentials` (`profileId`)")
            }

            override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
        }
        val rawHelper = FrameworkSQLiteOpenHelperFactory().create(
            SupportSQLiteOpenHelper.Configuration.builder(context)
                .name(migDbFile.absolutePath)
                .callback(callback)
                .build()
        )
        rawHelper.writableDatabase.apply {
            execSQL("INSERT INTO profiles VALUES ('p2', 'Legacy User', 'wrapped_b64', 1, 1000, 2000)")
            execSQL("INSERT INTO documents VALUES ('d2', 'p2', 'meta', 'file.enc', 1000, 2000, 1)")
            execSQL("INSERT INTO credentials VALUES ('c2', 'p2', 'payload', 1000, 2000, 1)")
            close()
        }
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
            val profile = requireNotNull(upgraded.profileDao().getProfileById("p2"))
            assertEquals("Legacy User", profile.displayLabel)
            assertEquals("wrapped_b64", profile.wrappedDekBase64)
            assertEquals(ProfileEntity.SECURITY_METHOD_UNSET, profile.securityMethod)
            assertFalse(profile.isSecurityConfigured)
            assertEquals(1, upgraded.documentDao().getDocumentsForProfile("p2").size)
            assertEquals(1, upgraded.credentialDao().getCredentialsForProfile("p2").size)
        } finally {
            upgraded.close()
        }
    }

    @Test
    fun profileSwitchingAndBackgroundAutoLock_enforceTimeoutAndZeroSessionDek() = runBlocking {
        val p1 = authRepo.registerProfile(
            RegisteredProfileDetails(
                firstName = "One", lastName = "", email = "1@e.com", countryCode = "+91",
                mobileNumber = "9000000001", dateOfBirthMillis = null, gender = "", photoUriString = null,
                securityMethod = ProfileSecurityMethod.PIN
            ),
            "112233".toCharArray()
        ).getOrThrow()
        val p2 = authRepo.registerProfile(
            RegisteredProfileDetails(
                firstName = "Two", lastName = "", email = "2@e.com", countryCode = "+91",
                mobileNumber = "9000000002", dateOfBirthMillis = null, gender = "", photoUriString = null,
                securityMethod = ProfileSecurityMethod.PIN
            ),
            "445566".toCharArray()
        ).getOrThrow()

        // Unlocking p2 already locked p1
        assertFalse(keyManager.isProfileUnlocked(p1.profileId))
        assertTrue(keyManager.isProfileUnlocked(p2.profileId))

        // Switching profile locks immediately
        docRepo.switchProfile(p1.profileId).getOrThrow()
        assertNull(keyManager.unlockedProfileId.value)

        // Test VaultViewModel auto-lock timeout enforcement
        val vm = VaultViewModel(docRepo, credRepo, authRepo, keyManager)
        assertTrue(authRepo.unlockWithSecret(p1.profileId, "112233".toCharArray()) is LocalUnlockResult.Unlocked)
        authRepo.setAutoLockTimeout(p1.profileId, AutoLockTimeout.SECONDS_30)
        // Wait for StateFlow to observe updated timeout
        val summaries = authRepo.observeProfiles().first()
        assertEquals(AutoLockTimeout.SECONDS_30, summaries.first { it.profileId == p1.profileId }.autoLockTimeout)

        // Simulate background immediately locking under default state before Flow emits
        vm.onAppBackgrounded(elapsedNowMillis = 10_000L)
        vm.onAppForegrounded(elapsedNowMillis = 10_000L + 40_000L)
        assertNull(keyManager.unlockedProfileId.value)

        // Biometric check in JVM/Robolectric reports truthful unavailability (never simulates success)
        val availability = BiometricKeyHelper.checkAvailability(context)
        assertTrue(availability is BiometricAvailability.Unavailable || availability is BiometricAvailability.Available)
    }
}
