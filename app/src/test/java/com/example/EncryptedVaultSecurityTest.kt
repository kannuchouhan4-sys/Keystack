package com.example

import android.content.Context
import android.net.Uri
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.data.local.KeyStackDatabase
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentType
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.domain.vault.PickedDocumentDraft
import com.example.security.JceMasterKeyCipher
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoEngine
import com.example.security.VaultCryptoException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class EncryptedVaultSecurityTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var vaultDir: File
    private lateinit var cacheDir: File
    private lateinit var dbFile: File
    private lateinit var masterKeyBytes: ByteArray
    private lateinit var masterCipher: JceMasterKeyCipher
    private lateinit var database: KeyStackDatabase
    private lateinit var keyManager: ProfileKeyManager
    private lateinit var authRepo: com.example.domain.auth.ProfileAuthRepository
    private lateinit var repository: EncryptedDocumentRepository

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "vault_security_test_${System.nanoTime()}").apply { mkdirs() }
        vaultDir = File(tempRoot, "encrypted_vault").apply { mkdirs() }
        cacheDir = File(tempRoot, "secure_viewer_cache").apply { mkdirs() }
        dbFile = File(tempRoot, "test_vault.db")
        masterKeyBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        masterCipher = JceMasterKeyCipher(masterKeyBytes)
        database = openDb()
        repository = createRepo(database)
    }

    @After
    fun tearDown() {
        runCatching { database.close() }
        runCatching { tempRoot.deleteRecursively() }
    }

    private fun openDb(): KeyStackDatabase =
        Room.databaseBuilder(context, KeyStackDatabase::class.java, dbFile.absolutePath)
            .addMigrations(
                KeyStackDatabase.MIGRATION_1_2,
                KeyStackDatabase.MIGRATION_2_3,
                KeyStackDatabase.MIGRATION_3_4,
                KeyStackDatabase.MIGRATION_4_5
            )
            .allowMainThreadQueries()
            .build()

    private fun createRepo(db: KeyStackDatabase): EncryptedDocumentRepository {
        keyManager = ProfileKeyManager(db.profileDao(), masterCipher)
        authRepo = com.example.domain.auth.ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = com.example.security.ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS
        )
        return EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            keyManager = keyManager,
            vaultRootDir = vaultDir,
            viewerCacheDir = cacheDir,
            onDeleteBiometricKey = { com.example.security.BiometricKeyDeletionResult.AlreadyAbsent },
            journalDirectorySyncer = {}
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
        repository.selectAlreadyUnlockedProfile(result.profileId)
        return result.profileId
    }

    @Test
    fun metadataEncryption_roundTripsUsesFreshNoncesAndRejectsWrongKeyOrTamper() {
        val key = VaultCryptoEngine.generateDataKey()
        val wrongKey = VaultCryptoEngine.generateDataKey()
        val plaintext = """{"name":"Passport","number":"Z1234567"}""".toByteArray(StandardCharsets.UTF_8)
        val aad = VaultCryptoEngine.metadataAad("profile_a", "doc_1")

        val enc1 = VaultCryptoEngine.encryptBytes(key, plaintext, aad)
        val enc2 = VaultCryptoEngine.encryptBytes(key, plaintext, aad)
        assertFalse("Fresh random nonces must produce distinct ciphertexts", enc1.contentEquals(enc2))
        assertArrayEquals(plaintext, VaultCryptoEngine.decryptBytes(key, enc1, aad))

        // Wrong key must fail
        var failed = false
        try {
            VaultCryptoEngine.decryptBytes(wrongKey, enc1, aad)
        } catch (_: VaultCryptoException) {
            failed = true
        }
        assertTrue("Wrong key must fail AES-GCM authentication", failed)

        // Tampered byte must fail
        val tampered = enc1.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xFF).toByte() }
        failed = false
        try {
            VaultCryptoEngine.decryptBytes(key, tampered, aad)
        } catch (_: VaultCryptoException) {
            failed = true
        }
        assertTrue("Tampered ciphertext must fail authentication", failed)

        // Wrong AAD (cross-profile swap) must fail
        failed = false
        try {
            VaultCryptoEngine.decryptBytes(key, enc1, VaultCryptoEngine.metadataAad("profile_b", "doc_1"))
        } catch (_: VaultCryptoException) {
            failed = true
        }
        assertTrue("Swapped profile AAD must fail authentication", failed)
    }

    @Test
    fun fileStreamEncryption_handlesMultiChunkAndDetectsCorruptionAndTruncation() {
        val key = VaultCryptoEngine.generateDataKey()
        val sourceData = ByteArray(150_000).also { SecureRandom().nextBytes(it) }
        val encryptedOut = ByteArrayOutputStream()

        val bytesEncrypted = VaultCryptoEngine.encryptStream(
            keyBytes = key,
            input = ByteArrayInputStream(sourceData),
            output = encryptedOut,
            profileId = "profile_a",
            documentId = "doc_stream",
            chunkSize = 40_000 // Forces 4 authenticated chunks
        )
        assertEquals(sourceData.size.toLong(), bytesEncrypted)
        val encryptedBytes = encryptedOut.toByteArray()

        // Valid round trip
        val decryptedOut = ByteArrayOutputStream()
        val bytesDecrypted = VaultCryptoEngine.decryptStream(
            keyBytes = key,
            input = ByteArrayInputStream(encryptedBytes),
            output = decryptedOut,
            profileId = "profile_a",
            documentId = "doc_stream"
        )
        assertEquals(sourceData.size.toLong(), bytesDecrypted)
        assertArrayEquals(sourceData, decryptedOut.toByteArray())

        // Truncated file fails
        var failed = false
        try {
            VaultCryptoEngine.decryptStream(
                keyBytes = key,
                input = ByteArrayInputStream(encryptedBytes.copyOf(encryptedBytes.size - 10)),
                output = ByteArrayOutputStream(),
                profileId = "profile_a",
                documentId = "doc_stream"
            )
        } catch (_: VaultCryptoException) {
            failed = true
        }
        assertTrue("Truncated encrypted stream must fail", failed)

        // Trailing garbage bytes fail
        val withTrailing = encryptedBytes + byteArrayOf(0x01, 0x02)
        failed = false
        try {
            VaultCryptoEngine.decryptStream(
                keyBytes = key,
                input = ByteArrayInputStream(withTrailing),
                output = ByteArrayOutputStream(),
                profileId = "profile_a",
                documentId = "doc_stream"
            )
        } catch (_: VaultCryptoException) {
            failed = true
        }
        assertTrue("Trailing garbage bytes must fail", failed)
    }

    @Test
    fun repository_importsPersistsAcrossRestartIsolatesProfilesEditsAndDeletesCleanly() = runBlocking {
        val profileA = registerAndUnlock("Personal", "482910")

        // Write a real source PDF-like file on disk to import via Uri.fromFile
        val secretContent = "CONFIDENTIAL_PASSPORT_SECRET_BYTES_12345".toByteArray(StandardCharsets.UTF_8)
        val sourceFile = File(tempRoot, "original_passport.pdf").apply { writeBytes(secretContent) }

        val importResult = repository.importAndSaveDocument(
            profileId = profileA,
            name = "My Passport",
            category = DocumentCategory.IDENTITY,
            type = DocumentType.PASSPORT,
            documentNumber = "Z8492019",
            issueDateMillis = 1_700_000_000_000L,
            expiryDateMillis = 2_000_000_000_000L,
            notes = "Keep safe",
            contentResolver = context.contentResolver,
            attachment = PickedDocumentDraft(
                uri = Uri.fromFile(sourceFile),
                displayName = "original_passport.pdf",
                mimeType = "application/pdf",
                sizeBytes = secretContent.size.toLong()
            )
        )
        assertTrue("Import should succeed: ${importResult.exceptionOrNull()}", importResult.isSuccess)
        val savedDoc = importResult.getOrThrow()

        // Verify raw encrypted file uses random name and contains NO plaintext bytes
        val encFile = File(File(vaultDir, profileA), savedDoc.attachment!!.encryptedFileName)
        assertTrue(encFile.exists())
        assertNotEquals("original_passport.pdf", encFile.name)
        val rawEncBytes = encFile.readBytes()
        assertFalse(
            "Encrypted file must not contain plaintext document bytes",
            String(rawEncBytes, StandardCharsets.ISO_8859_1).contains("CONFIDENTIAL_PASSPORT_SECRET_BYTES")
        )

        // Simulate app restart: close DB and reopen fresh database + repository (starts locked)
        database.close()
        database = openDb()
        repository = createRepo(database)
        assertTrue("Locked secured profile must not expose documents", repository.observeDocuments(profileA).first().isEmpty())

        // Unlock with valid PIN to restore access
        assertTrue(
            authRepo.unlockWithSecret(profileA, "482910".toCharArray()) is
                com.example.domain.auth.LocalUnlockResult.Unlocked
        )
        val docsAfterRestart = repository.observeDocuments(profileA).first()
        assertEquals(1, docsAfterRestart.size)
        assertEquals("My Passport", docsAfterRestart.first().name)
        assertEquals("Z8492019", docsAfterRestart.first().documentNumber)
        assertEquals("original_passport.pdf", docsAfterRestart.first().attachment?.displayName)

        // Create second isolated profile B and confirm A's documents never appear in B
        val profileB = registerAndUnlock("Work", "918273")
        assertNotEquals(profileA, profileB)
        assertTrue(repository.observeDocuments(profileB).first().isEmpty())

        // Verify unrestricted legacy key is cleared and envelopes are distinct
        val entityA = database.profileDao().getProfileById(profileA)!!
        val entityB = database.profileDao().getProfileById(profileB)!!
        assertEquals("", entityA.wrappedDekBase64)
        assertEquals("", entityB.wrappedDekBase64)
        assertNotEquals(entityA.pinKeyEnvelopeBase64, entityB.pinKeyEnvelopeBase64)
        assertNotEquals(entityA.recoveryKeyEnvelopeBase64, entityB.recoveryKeyEnvelopeBase64)

        // Switch back and unlock profile A to edit/view/delete
        assertTrue(
            authRepo.unlockWithSecret(profileA, "482910".toCharArray()) is
                com.example.domain.auth.LocalUnlockResult.Unlocked
        )

        // Edit metadata for A (re-encrypts with fresh nonce)
        val originalCipher = database.documentDao().getDocumentForProfile(profileA, savedDoc.id)!!.encryptedMetadataBase64
        val updated = repository.updateDocumentMetadata(
            profileId = profileA,
            documentId = savedDoc.id,
            name = "Passport Renewed",
            category = DocumentCategory.PERSONAL,
            type = DocumentType.PASSPORT,
            documentNumber = "Z9998888",
            issueDateMillis = 1_700_000_000_000L,
            expiryDateMillis = 2_050_000_000_000L,
            notes = "Updated notes"
        )
        assertTrue(updated.isSuccess)
        val updatedCipher = database.documentDao().getDocumentForProfile(profileA, savedDoc.id)!!.encryptedMetadataBase64
        assertNotEquals(originalCipher, updatedCipher)
        assertEquals("Passport Renewed", repository.observeDocuments(profileA).first().first().name)

        // Decrypt to viewer cache and verify plaintext matches exactly, then clean up
        val viewerResult = repository.decryptForViewing(profileA, savedDoc.id)
        assertTrue(viewerResult.isSuccess)
        val viewerFile = viewerResult.getOrThrow().file
        assertTrue(viewerFile.parentFile == cacheDir)
        assertArrayEquals(secretContent, viewerFile.readBytes())
        repository.cleanupViewerCache()
        assertFalse(viewerFile.exists())

        // Deleting profile B must NOT affect profile A's documents
        assertTrue(repository.deleteProfile(profileB).isSuccess)
        assertEquals(1, repository.observeDocuments(profileA).first().size)

        // Deleting document from A removes both Room row and internal .enc file
        assertTrue(repository.deleteDocument(profileA, savedDoc.id).isSuccess)
        assertFalse(encFile.exists())
        assertTrue(repository.observeDocuments(profileA).first().isEmpty())
    }

    @Test
    fun repository_cleansUpPartialTempFileWhenImportFails() = runBlocking {
        val profileA = registerAndUnlock("Personal", "482910")
        val emptyFile = File(tempRoot, "empty.pdf").apply { writeBytes(ByteArray(0)) }

        val failed = repository.importAndSaveDocument(
            profileId = profileA,
            name = "Empty File",
            category = DocumentCategory.OTHER,
            type = DocumentType.OTHER,
            documentNumber = "",
            issueDateMillis = null,
            expiryDateMillis = null,
            notes = "",
            contentResolver = context.contentResolver,
            attachment = PickedDocumentDraft(
                uri = Uri.fromFile(emptyFile),
                displayName = "empty.pdf",
                mimeType = "application/pdf",
                sizeBytes = 0L
            )
        )
        assertTrue(failed.isFailure)
        assertTrue(repository.observeDocuments(profileA).first().isEmpty())
        val leftoverFiles = File(vaultDir, profileA).listFiles().orEmpty()
        assertTrue("No partial .tmp or .enc files should remain", leftoverFiles.isEmpty())
    }
}
