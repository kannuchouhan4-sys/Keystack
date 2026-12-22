package com.example

import android.content.Context
import android.net.Uri
import android.os.Looper
import android.util.Base64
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
import com.example.security.BiometricKeyHelper
import com.example.security.HardwareSecurityLevel
import com.example.security.JceMasterKeyCipher
import com.example.security.JcePinHardwareKeyCipher
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import com.example.security.UnavailablePinHardwareKeyCipher
import com.example.security.VaultCryptoException
import com.example.viewmodel.VaultViewModel
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import kotlinx.coroutines.launch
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
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone61HardeningTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var dbFile: File
    private lateinit var masterKey: ByteArray
    private lateinit var hwCipher: JcePinHardwareKeyCipher
    private lateinit var db: KeyStackDatabase
    private lateinit var keyManager: ProfileKeyManager
    private lateinit var authRepo: ProfileAuthRepository
    private lateinit var docRepo: EncryptedDocumentRepository
    private lateinit var credRepo: EncryptedCredentialRepository

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m61_hardening_${System.nanoTime()}").apply { mkdirs() }
        dbFile = File(tempRoot, KeyStackDatabase.DATABASE_NAME)
        masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        hwCipher = JcePinHardwareKeyCipher(reportedLevel = HardwareSecurityLevel.SOFTWARE)
        openStack(hwCipher)
    }

    private fun openStack(pinHw: com.example.security.PinHardwareKeyCipher? = hwCipher) {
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
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            pinHardwareKeyCipher = pinHw
        )
        docRepo = EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            keyManager = keyManager,
            vaultRootDir = File(tempRoot, "encrypted_vault"),
            viewerCacheDir = File(tempRoot, "secure_viewer_cache"),
            onDeleteHardwarePinKey = { id -> pinHw?.deleteKey(id) },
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

    private fun sampleDetails(first: String = "Priya", last: String = "Sharma") = RegisteredProfileDetails(
        firstName = first,
        lastName = last,
        email = "priya.private@example.com",
        countryCode = "+91",
        mobileNumber = "9123456789",
        dateOfBirthMillis = 850_000_000_000L,
        gender = "Female",
        photoUriString = null,
        securityMethod = ProfileSecurityMethod.PIN
    )

    @Test
    fun hardwareBackedPinEnvelope_blocksOfflineGuessingFromCopiedDatabase() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails(), "741852".toCharArray()).getOrThrow()
        val stored = requireNotNull(db.profileDao().getProfileById(reg.profileId))
        val pinEnvelope = requireNotNull(stored.pinKeyEnvelopeBase64)

        assertTrue(ProfileKeyEnvelopes.isHardwareBoundEnvelope(pinEnvelope))
        assertEquals(ProfileKeyEnvelopes.ENVELOPE_VERSION_HW_V2, ProfileKeyEnvelopes.envelopeVersion(pinEnvelope))
        assertEquals(HardwareSecurityLevel.SOFTWARE, ProfileKeyEnvelopes.envelopeHardwareSecurityLevel(pinEnvelope))
        // Inner nonce is NOT stored in plaintext JSON metadata
        assertFalse(JSONObject(pinEnvelope).has("nonceB64"))
        assertEquals("", stored.wrappedDekBase64)

        // Attack 1: Offline attacker copies DB without device Keystore key -> even RIGHT PIN fails!
        var failedWithoutKey = false
        try {
            ProfileKeyEnvelopes.unwrapDekWithSecret(reg.profileId, "741852".toCharArray(), pinEnvelope, null)
        } catch (_: VaultCryptoException) {
            failedWithoutKey = true
        }
        assertTrue("Copied DB without hardware key must reject even correct PIN", failedWithoutKey)

        // Attack 2: Attacker tries on another device with a different hardware key -> still fails!
        val attackerDeviceHw = JcePinHardwareKeyCipher(HardwareSecurityLevel.SOFTWARE)
        var failedWrongDevice = false
        try {
            ProfileKeyEnvelopes.unwrapDekWithSecret(
                reg.profileId,
                "741852".toCharArray(),
                pinEnvelope,
                attackerDeviceHw
            )
        } catch (_: VaultCryptoException) {
            failedWrongDevice = true
        }
        assertTrue("Different device hardware key must fail outer GCM authentication", failedWrongDevice)

        // Legitimate device unlocks cleanly
        keyManager.lockAll()
        assertTrue(authRepo.unlockWithSecret(reg.profileId, "741852".toCharArray()) is LocalUnlockResult.Unlocked)
    }

    @Test
    fun hardwareKeyUnavailable_fallsBackHonestlyAndUpgradesWhenAvailable() = runBlocking {
        db.close()
        openStack(pinHw = UnavailablePinHardwareKeyCipher)

        val reg = authRepo.registerProfile(sampleDetails(), "123987".toCharArray()).getOrThrow()
        val summaryV1 = requireNotNull(authRepo.getProfileSummary(reg.profileId))
        assertFalse(summaryV1.pinHardwareBound)
        assertEquals(HardwareSecurityLevel.UNAVAILABLE, summaryV1.pinHardwareSecurityLevel)

        // Restart with a working hardware cipher -> unlocking transparently upgrades v1 -> v2!
        db.close()
        val newHw = JcePinHardwareKeyCipher(HardwareSecurityLevel.TEE)
        openStack(pinHw = newHw)
        assertTrue(authRepo.unlockWithSecret(reg.profileId, "123987".toCharArray()) is LocalUnlockResult.Unlocked)

        val summaryV2 = requireNotNull(authRepo.getProfileSummary(reg.profileId))
        assertTrue(summaryV2.pinHardwareBound)
        assertEquals(HardwareSecurityLevel.TEE, summaryV2.pinHardwareSecurityLevel)
    }

    @Test
    fun hardwareKeyInvalidated_doesNotIncrementLockoutAndRecoveryRestoresAllData() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails(), "556677".toCharArray()).getOrThrow()
        val docBytes = "PASSPORT_BYTES_V61".toByteArray(StandardCharsets.UTF_8)
        val docFile = File(tempRoot, "p.pdf").apply { writeBytes(docBytes) }
        val doc = docRepo.importAndSaveDocument(
            profileId = reg.profileId,
            name = "Passport",
            category = DocumentCategory.IDENTITY,
            type = DocumentType.PASSPORT,
            documentNumber = "P9876543",
            issueDateMillis = null,
            expiryDateMillis = null,
            notes = "",
            contentResolver = context.contentResolver,
            attachment = PickedDocumentDraft(Uri.fromFile(docFile), "p.pdf", "application/pdf", docBytes.size.toLong())
        ).getOrThrow()
        val cred = credRepo.saveCredential(
            reg.profileId,
            CredentialDraft(
                category = CredentialCategory.BANK_ACCOUNTS,
                nickname = "Primary",
                bankName = "HDFC",
                accountNumber = "998877665544"
            )
        ).getOrThrow()

        // Simulate hardware key deletion/invalidation
        keyManager.lockAll()
        hwCipher.deleteKey(reg.profileId)

        val hwErr = authRepo.unlockWithSecret(reg.profileId, "556677".toCharArray())
        assertTrue(hwErr is LocalUnlockResult.Failed)
        assertEquals(0, (hwErr as LocalUnlockResult.Failed).attempts) // NOT counted as a wrong PIN guess
        assertTrue(hwErr.message.contains("recovery key", ignoreCase = true))

        // Recovery key is independent of hardware PIN key and restores the EXACT existing DEK + data!
        val recoveredDek = authRepo.unwrapDekForRecovery(reg.profileId, reg.formattedRecoveryKey).getOrThrow()
        assertTrue(
            authRepo.completeRecoveryWithNewSecret(
                profileId = reg.profileId,
                recoveredDek = recoveredDek,
                newMethod = ProfileSecurityMethod.PIN,
                newSecretChars = "990011".toCharArray()
            ).isSuccess
        )
        recoveredDek.fill(0)

        // Lock, simulate process restart, unlock with new PIN -> v2 hardware key recreated + data intact!
        keyManager.lockAll()
        db.close()
        openStack(hwCipher)
        assertTrue(authRepo.unlockWithSecret(reg.profileId, "990011".toCharArray()) is LocalUnlockResult.Unlocked)
        assertTrue(requireNotNull(authRepo.getProfileSummary(reg.profileId)).pinHardwareBound)
        assertEquals("Passport", docRepo.getDecryptedDocument(reg.profileId, doc.id).getOrThrow().name)
        assertEquals("998877665544", credRepo.getDecryptedCredential(reg.profileId, cred.id).getOrThrow().accountNumber)
        assertEquals("Priya Sharma", requireNotNull(authRepo.getDecryptedProfileDetails(reg.profileId).getOrThrow()).fullName)
    }

    @Test
    fun noPlaintextProfileInformationRemainsInRoom() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Ananya", "Verma"), "314159".toCharArray()).getOrThrow()
        val raw = requireNotNull(db.profileDao().getProfileById(reg.profileId))

        assertTrue("displayLabel must be opaque vault tag, got: ${raw.displayLabel}", raw.displayLabel.matches(Regex("^Vault #[A-Z0-9]{4}$")))
        assertFalse(raw.displayLabel.contains("Ananya", ignoreCase = true))
        assertFalse(raw.displayLabel.contains("Verma", ignoreCase = true))
        assertFalse(requireNotNull(raw.encryptedProfileInfoBase64).contains("Ananya"))
        assertFalse(requireNotNull(raw.encryptedProfileInfoBase64).contains("priya.private@example.com"))
        assertFalse(requireNotNull(raw.encryptedProfileInfoBase64).contains("9123456789"))

        // After changing secret, displayLabel MUST stay opaque!
        assertTrue(
            authRepo.changeSecret(reg.profileId, "314159".toCharArray(), ProfileSecurityMethod.PASSWORD, "NewStrong#99".toCharArray()).isSuccess
        )
        val afterChange = requireNotNull(db.profileDao().getProfileById(reg.profileId))
        assertEquals(raw.displayLabel, afterChange.displayLabel)
    }

    @Test
    fun migration3To4_scrubsSecuredPlaintextLabelAndPreservesLegacyUnsetProfile() = runBlocking {
        val migDbFile = File(tempRoot, "mig_3_4.db")
        val callback = object : SupportSQLiteOpenHelper.Callback(3) {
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
                        `encryptedProfileInfoBase64` TEXT,
                        `securityMethod` TEXT NOT NULL,
                        `pinKeyEnvelopeBase64` TEXT,
                        `recoveryKeyEnvelopeBase64` TEXT,
                        `biometricKeyEnvelopeBase64` TEXT,
                        `biometricEnabled` INTEGER NOT NULL,
                        `recoveryVerified` INTEGER NOT NULL,
                        `failedAttempts` INTEGER NOT NULL,
                        `lockoutUntilMillis` INTEGER NOT NULL,
                        `autoLockTimeoutSeconds` INTEGER NOT NULL,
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
        val helper = FrameworkSQLiteOpenHelperFactory().create(
            SupportSQLiteOpenHelper.Configuration.builder(context)
                .name(migDbFile.absolutePath)
                .callback(callback)
                .build()
        )
        helper.writableDatabase.apply {
            execSQL(
                "INSERT INTO profiles VALUES ('sec_1', 'Aarav Mehta', '', 1, 1000, 2000, 'enc_info_b64', 'PIN', 'pin_env', 'rec_env', NULL, 0, 1, 0, 0, 0)"
            )
            execSQL(
                "INSERT INTO profiles VALUES ('leg_1', 'Legacy User', 'wrapped_b64', 1, 1000, 2000, NULL, 'UNSET', NULL, NULL, NULL, 0, 0, 0, 0, 0)"
            )
            execSQL("INSERT INTO documents VALUES ('d1', 'sec_1', 'meta', 'f.enc', 1000, 2000, 1)")
            execSQL("INSERT INTO credentials VALUES ('c1', 'sec_1', 'cred', 1000, 2000, 1)")
            close()
        }
        helper.close()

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
            val sec = requireNotNull(upgraded.profileDao().getProfileById("sec_1"))
            assertNotEquals("Aarav Mehta", sec.displayLabel)
            assertTrue(sec.displayLabel.matches(Regex("^Vault #[A-F0-9]{4}$")))
            assertEquals("enc_info_b64", sec.encryptedProfileInfoBase64)
            assertEquals(1, upgraded.documentDao().getDocumentsForProfile("sec_1").size)
            assertEquals(1, upgraded.credentialDao().getCredentialsForProfile("sec_1").size)

            // Legacy UNSET profile preserves its label safely until migrated and encrypted
            val leg = requireNotNull(upgraded.profileDao().getProfileById("leg_1"))
            assertEquals("Legacy User", leg.displayLabel)
            assertEquals(ProfileEntity.SECURITY_METHOD_UNSET, leg.securityMethod)
        } finally {
            upgraded.close()
        }
    }

    @Test
    fun monotonicAutoLock_screenOff_andStateClearingPreventSessionLeaks() = runBlocking {
        var fakeElapsedMs = 500_000L
        val vm = VaultViewModel(
            repository = docRepo,
            credentialRepository = credRepo,
            profileAuthRepository = authRepo,
            keyManager = keyManager,
            monotonicNowMillis = { fakeElapsedMs }
        )
        val reg = authRepo.registerProfile(sampleDetails(), "224466".toCharArray()).getOrThrow()
        docRepo.selectAlreadyUnlockedProfile(reg.profileId)

        // Add document so recentActivity is non-empty
        val bytes = "DATA".toByteArray()
        val f = File(tempRoot, "a.pdf").apply { writeBytes(bytes) }
        docRepo.importAndSaveDocument(
            reg.profileId, "Secret Doc", DocumentCategory.IDENTITY, DocumentType.OTHER,
            "", null, null, "", context.contentResolver,
            PickedDocumentDraft(Uri.fromFile(f), "a.pdf", "application/pdf", bytes.size.toLong())
        ).getOrThrow()
        assertTrue(docRepo.recentActivity.value.isNotEmpty())
        vm.onDocSearchChange("Secret")
        vm.onCredentialSearchChange("HDFC")

        // Verify 30s timeout with monotonic elapsed clock while StateFlow is actively subscribed
        val sub = launch { vm.profileSummaries.collect {} }
        try {
            authRepo.setAutoLockTimeout(reg.profileId, AutoLockTimeout.SECONDS_30)
            var updated = false
            repeat(50) {
                shadowOf(Looper.getMainLooper()).idle()
                if (vm.profileSummaries.value.firstOrNull { it.profileId == reg.profileId }?.autoLockTimeout == AutoLockTimeout.SECONDS_30) {
                    updated = true
                    return@repeat
                }
                Thread.sleep(20)
            }
            assertTrue("Expected profileSummaries to emit SECONDS_30", updated)
            vm.onAppBackgrounded(elapsedNowMillis = 500_000L)
            vm.onAppForegrounded(elapsedNowMillis = 529_000L) // 29s elapsed -> stays unlocked
            assertTrue(keyManager.isProfileUnlocked(reg.profileId))

            // Screen off locks immediately and wipes recentActivity + search queries
            vm.onScreenOff()
        } finally {
            sub.cancel()
        }
        assertNull(keyManager.unlockedProfileId.value)
        assertTrue(docRepo.recentActivity.value.isEmpty())
        assertEquals("", vm.uiState.value.docSearchQuery)
        assertEquals("", vm.uiState.value.credentialSearchQuery)
        assertNull(vm.uiState.value.auth.decryptedProfileDetails)

        // Verify 1m & 5m timeout options exist and map accurately
        assertEquals(AutoLockTimeout.IMMEDIATELY, AutoLockTimeout.fromSeconds(0))
        assertEquals(AutoLockTimeout.SECONDS_30, AutoLockTimeout.fromSeconds(30))
        assertEquals(AutoLockTimeout.MINUTE_1, AutoLockTimeout.fromSeconds(60))
        assertEquals(AutoLockTimeout.MINUTES_5, AutoLockTimeout.fromSeconds(300))
    }

    @Test
    fun biometricEnvelopeCorruption_isRejectedCleanly() {
        val badCases = listOf(
            "not-json",
            JSONObject().put("ver", 99).put("ivB64", Base64.encodeToString(ByteArray(12), Base64.NO_WRAP))
                .put("ctB64", Base64.encodeToString(ByteArray(48), Base64.NO_WRAP)).toString(),
            JSONObject().put("ver", 1).put("ivB64", Base64.encodeToString(ByteArray(4), Base64.NO_WRAP))
                .put("ctB64", Base64.encodeToString(ByteArray(48), Base64.NO_WRAP)).toString(),
            JSONObject().put("ver", 1).put("ivB64", Base64.encodeToString(ByteArray(12), Base64.NO_WRAP))
                .put("ctB64", Base64.encodeToString(ByteArray(10), Base64.NO_WRAP)).toString()
        )
        badCases.forEach { bad ->
            var rejected = false
            try {
                BiometricKeyHelper.parseEnvelopeOrThrow(bad)
            } catch (_: Exception) {
                rejected = true
            }
            assertTrue("Corrupted biometric envelope must be rejected: $bad", rejected)
        }
    }

    @Test
    fun recoveryKey_has256BitEntropyAndUniqueSaltsAndNoncesPerWrap() {
        val k1 = ProfileKeyEnvelopes.generateRecoveryKey()
        val k2 = ProfileKeyEnvelopes.generateRecoveryKey()
        assertNotEquals(k1, k2)
        val raw1 = requireNotNull(ProfileKeyEnvelopes.decodeRecoveryKeyOrNull(k1))
        assertEquals(32, raw1.size) // exact 256 bits of entropy
        raw1.fill(0)

        val dek = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val e1 = ProfileKeyEnvelopes.wrapDekWithRecoveryKey("p1", k1, dek)
        val e2 = ProfileKeyEnvelopes.wrapDekWithRecoveryKey("p1", k1, dek)
        assertNotEquals(JSONObject(e1).getString("saltB64"), JSONObject(e2).getString("saltB64"))
        assertNotEquals(JSONObject(e1).getString("nonceB64"), JSONObject(e2).getString("nonceB64"))
        assertTrue(dek.contentEquals(ProfileKeyEnvelopes.unwrapDekWithRecoveryKey("p1", k1, e1)))
        assertTrue(dek.contentEquals(ProfileKeyEnvelopes.unwrapDekWithRecoveryKey("p1", k1, e2)))
    }
}
