package com.example

import android.content.Context
import android.content.pm.ApplicationInfo
import android.view.WindowManager
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.auth.AuthAccountUser
import com.example.auth.AuthError
import com.example.auth.AuthErrorKind
import android.content.Intent
import com.example.auth.AuthOtpMode
import com.example.auth.AuthResult
import com.example.auth.AuthSession
import com.example.auth.SessionStore
import com.example.auth.SupabaseAuthApiClient
import com.example.auth.SupabaseAuthConfig
import com.example.auth.SupabaseAuthRepository
import com.example.backup.BACKUP_FORMAT_VERSION
import com.example.backup.BACKUP_SCHEMA_VERSION
import com.example.backup.BackupCrypto
import com.example.backup.BackupDriveFile
import com.example.backup.BackupPreferences
import com.example.backup.BackupPreferencesStore
import com.example.backup.BackupSchedule
import com.example.backup.BackupStatus
import com.example.backup.BackupVersionSummary
import com.example.backup.DriveAccountInfo
import com.example.backup.DriveAppDataClient
import com.example.backup.DriveAuthOutcome
import com.example.backup.DriveAuthTokenProvider
import com.example.backup.DriveHttpException
import com.example.backup.EncryptedBackupRepository
import com.example.backup.OkHttpDriveAppDataClient
import com.example.data.local.EncryptedDocumentEntity
import com.example.data.local.KeyStackDatabase
import com.example.domain.auth.ProfileAuthRepository
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentType
import com.example.domain.vault.EncryptedCredentialRepository
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.security.HardwareSecurityLevel
import com.example.security.HardwareWrapResult
import com.example.security.JceMasterKeyCipher
import com.example.security.JcePinHardwareKeyCipher
import com.example.security.PinHardwareKeyCipher
import com.example.security.PinHardwareKeyInvalidatedException
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoEngine
import com.example.security.VaultCryptoException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone10SecurityAuditTest {

    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var db: KeyStackDatabase
    private lateinit var keyManager: ProfileKeyManager
    private lateinit var masterCipher: JceMasterKeyCipher
    private lateinit var vaultRoot: File
    private lateinit var viewerCache: File
    private lateinit var stageRoot: File

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m10_audit_${System.nanoTime()}").apply { mkdirs() }
        vaultRoot = File(tempRoot, "vault").apply { mkdirs() }
        viewerCache = File(tempRoot, "viewer").apply { mkdirs() }
        stageRoot = File(tempRoot, "stage").apply { mkdirs() }
        db = Room.databaseBuilder(
            context,
            KeyStackDatabase::class.java,
            File(tempRoot, "m10_test.db").absolutePath
        ).allowMainThreadQueries().build()
        val masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        masterCipher = JceMasterKeyCipher(masterKey)
        keyManager = ProfileKeyManager(db.profileDao(), masterCipher)
    }

    @After
    fun tearDown() {
        keyManager.lockAll()
        db.close()
        tempRoot.deleteRecursively()
    }

    @Test
    fun restoreBackup_rejectsBackupIdPathTraversal_andPreservesSiblingDir() = runBlocking {
        val sibling = File(tempRoot, "sibling_victim").apply { mkdirs() }
        val sentinel = File(sibling, "keep.txt").apply { writeText("do-not-delete") }

        val repo = EncryptedBackupRepository(
            database = db,
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            credentialDao = db.credentialDao(),
            keyManager = keyManager,
            pinHardwareKeyCipher = null,
            driveClient = SimpleFakeDriveClient(),
            authProvider = SimpleFakeAuthProvider("tok"),
            preferencesStore = SimpleInMemoryBackupPrefsStore(),
            vaultRootDir = vaultRoot,
            restoreStageRootDir = stageRoot
        )
        val summary = BackupVersionSummary(
            backupId = "../sibling_victim",
            profileId = "profile_a",
            remoteManifestFileId = "manifest_1",
            createdAtMillis = 1_750_000_000_000L,
            totalSizeBytes = 0L,
            documentCount = 0,
            credentialCount = 0,
            objectCount = 0,
            status = BackupStatus.VERIFIED,
            formatVersion = BACKUP_FORMAT_VERSION,
            schemaVersion = BACKUP_SCHEMA_VERSION
        )
        val result = repo.restoreBackup(
            summary = summary,
            recoveryKeyInput = "AAAA-BBBB-CCCC-DDDD",
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "123456".toCharArray(),
            allowOverwriteExisting = true
        )
        assertTrue(result.isFailure)
        assertTrue(result.exceptionOrNull() is VaultCryptoException)
        assertTrue(sibling.exists())
        assertTrue(sentinel.exists())
        assertEquals("do-not-delete", sentinel.readText())
    }

    @Test
    fun restoreBackup_rejectsCrossProfileAndBlobListMismatch() = runBlocking {
        val hw = JcePinHardwareKeyCipher(reportedLevel = HardwareSecurityLevel.TEE)
        val authRepo = ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            pinHardwareKeyCipher = hw
        )
        val reg = authRepo.registerProfile(
            details = sampleDetails("Alice"),
            secretChars = "123456".toCharArray()
        ).getOrThrow()

        val fakeDrive = SimpleFakeDriveClient()
        val repo = EncryptedBackupRepository(
            database = db,
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            credentialDao = db.credentialDao(),
            keyManager = keyManager,
            pinHardwareKeyCipher = hw,
            driveClient = fakeDrive,
            authProvider = SimpleFakeAuthProvider("tok"),
            preferencesStore = SimpleInMemoryBackupPrefsStore(),
            vaultRootDir = vaultRoot,
            restoreStageRootDir = stageRoot,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS
        )

        val backup = repo.performBackup(reg.profileId).getOrThrow()
        val summaries = repo.listBackups(reg.profileId).getOrThrow()
        val validSummary = summaries.single { it.backupId == backup.backupId }

        // 1. Mismatched profileId must fail
        val wrongProfile = repo.restoreBackup(
            summary = validSummary.copy(profileId = "profile_other"),
            recoveryKeyInput = reg.formattedRecoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )
        assertTrue(wrongProfile.isFailure)
        assertTrue(wrongProfile.exceptionOrNull() is VaultCryptoException)

        // 2. Mismatched backupId must fail
        val wrongBackupId = repo.restoreBackup(
            summary = validSummary.copy(backupId = "bkp_wrong_id"),
            recoveryKeyInput = reg.formattedRecoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )
        assertTrue(wrongBackupId.isFailure)
        assertTrue(wrongBackupId.exceptionOrNull() is VaultCryptoException)

        // 3. Tampered expectedBlobs in header (when sensitive.objects is empty) must fail
        val rawManifest = String(fakeDrive.files[backup.remoteManifestFileId]!!.bytes, StandardCharsets.UTF_8)
        val manifestObj = JSONObject(rawManifest)
        manifestObj.put(
            "expectedBlobs",
            JSONArray().put(JSONObject().put("remoteFileId", "blob_unexpected").put("sizeBytes", 42L))
        )
        fakeDrive.putBytes(
            backup.remoteManifestFileId,
            manifestObj.toString().toByteArray(StandardCharsets.UTF_8)
        )
        val blobMismatch = repo.restoreBackup(
            summary = validSummary,
            recoveryKeyInput = reg.formattedRecoveryKey,
            newMethod = ProfileSecurityMethod.PIN,
            newSecretChars = "654321".toCharArray(),
            allowOverwriteExisting = true
        )
        assertTrue(blobMismatch.isFailure)
        assertTrue(blobMismatch.exceptionOrNull() is VaultCryptoException)
    }

    @Test
    fun googleDriveApiClient_escapesBackslashAndQuote_andRejectsInvalidFileIds() = runBlocking {
        val capturedQuery = AtomicReference<String?>(null)
        val mockClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                capturedQuery.set(req.url.queryParameter("q"))
                Response.Builder()
                    .request(req)
                    .protocol(Protocol.HTTP_1_1)
                    .code(200)
                    .message("OK")
                    .body("{\"files\":[]}".toResponseBody("application/json".toMediaType()))
                    .build()
            }
            .build()
        val api = OkHttpDriveAppDataClient(mockClient)

        api.listFiles("tok", "foo\\'bar")
        val q = capturedQuery.get().orEmpty()
        assertTrue("Expected escaped backslash and quote in query, got: $q", q.contains("foo\\\\\\'bar"))

        // Control chars in prefix rejected
        try {
            api.listFiles("tok", "bad\nname")
            fail("Expected control character rejection")
        } catch (e: DriveHttpException) {
            assertEquals(400, e.statusCode)
        }

        // Traversal/slash fileIds rejected without making network requests
        listOf("../secret", "a/b", "a\\b", ".", "..", " ").forEach { badId ->
            try {
                api.downloadBytes("tok", badId)
                fail("Expected DriveHttpException for fileId='$badId'")
            } catch (e: DriveHttpException) {
                assertEquals(400, e.statusCode)
            }
            try {
                api.deleteFile("tok", badId)
                fail("Expected DriveHttpException for deleteFile fileId='$badId'")
            } catch (e: DriveHttpException) {
                assertEquals(400, e.statusCode)
            }
        }
    }

    @Test
    fun supabaseAuthRepository_verifyEmailChangeOtp_requiresActiveSessionAndMatchingUserId() = runBlocking {
        val api = SimpleFakeSupabaseApi()
        val store = SimpleInMemorySessionStore()
        val config = SupabaseAuthConfig("https://example.supabase.co", "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig")
        val repo = SupabaseAuthRepository(config = config, apiClient = api, sessionStore = store)

        // 1. Signed out must fail before calling API
        api.verifyEmailChangeHandler = { _, _ ->
            fail("API must not be called when signed out")
            error("unreachable")
        }
        val signedOut = repo.verifyEmailChangeOtp("new@example.com", "123456")
        assertTrue(signedOut is AuthResult.Failure)
        assertEquals(AuthErrorKind.SESSION_EXPIRED, (signedOut as AuthResult.Failure).error.kind)

        // 2. Sign in as usr_A; API returns usr_B -> must reject and preserve usr_A session
        val sessionA = AuthSession(
            accessToken = "acc_a",
            refreshToken = "ref_a",
            expiresAtEpochSeconds = (System.currentTimeMillis() / 1000L) + 3600L,
            user = AuthAccountUser("usr_A", "alice@example.com", true, "2026-01-01T00:00:00Z")
        )
        store.save(sessionA)
        api.verifyEmailChangeHandler = { newEmail, _ ->
            AuthResult.Success(
                AuthSession(
                    accessToken = "acc_b",
                    refreshToken = "ref_b",
                    expiresAtEpochSeconds = (System.currentTimeMillis() / 1000L) + 3600L,
                    user = AuthAccountUser("usr_B", newEmail, true, "2026-01-01T00:00:00Z")
                )
            )
        }
        val mismatch = repo.verifyEmailChangeOtp("new@example.com", "123456")
        assertTrue(mismatch is AuthResult.Failure)
        assertEquals("usr_A", store.load()?.user?.userId)
        assertEquals("alice@example.com", store.load()?.user?.email)
    }

    @Test
    fun profileKeyManager_concurrentAccess_neverReadsZeroedDekOrLeavesDesync() {
        val dekA = ByteArray(32) { (it + 1).toByte() }
        val dekB = ByteArray(32) { (it + 33).toByte() }
        val zeroDek = ByteArray(32)
        val errors = CopyOnWriteArrayList<Throwable>()
        val stop = AtomicBoolean(false)
        val latch = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(4)

        val tasks = listOf(
            Runnable {
                latch.await()
                while (!stop.get()) {
                    keyManager.unlockWithDek("pA", dekA)
                    keyManager.unlockWithDek("pB", dekB)
                }
            },
            Runnable {
                latch.await()
                while (!stop.get()) {
                    keyManager.lockProfile("pA")
                    keyManager.lockAll()
                }
            },
            Runnable {
                latch.await()
                while (!stop.get()) {
                    val copy = keyManager.copyUnlockedDekOrNull("pA")
                    if (copy != null) {
                        if (copy.contentEquals(zeroDek)) {
                            errors += AssertionError("Observed zeroed DEK for pA")
                        }
                        if (!copy.contentEquals(dekA)) {
                            errors += AssertionError("Observed corrupted DEK for pA")
                        }
                        copy.fill(0)
                    }
                }
            },
            Runnable {
                latch.await()
                while (!stop.get()) {
                    runBlocking {
                        try {
                            keyManager.withProfileKey("pB") { bytes ->
                                if (!bytes.contentEquals(dekB)) {
                                    errors += AssertionError("Observed corrupted/zeroed DEK in withProfileKey for pB")
                                }
                            }
                        } catch (_: VaultCryptoException) {
                            // Expected when locked concurrently
                        }
                    }
                }
            }
        )
        tasks.forEach { pool.submit(it) }
        latch.countDown()
        Thread.sleep(300)
        stop.set(true)
        pool.shutdown()
        assertTrue(pool.awaitTermination(5, TimeUnit.SECONDS))
        assertTrue("Unexpected concurrency errors: $errors", errors.isEmpty())

        keyManager.lockAll()
        assertEquals(null, keyManager.unlockedProfileId.value)
        assertFalse(keyManager.isProfileUnlocked("pA"))
        assertFalse(keyManager.isProfileUnlocked("pB"))
    }

    @Test
    fun completeRecoveryWithNewSecret_preservesHardwareKeyUnlessInvalidated() = runBlocking {
        val delegate = JcePinHardwareKeyCipher(reportedLevel = HardwareSecurityLevel.TEE)
        val countingCipher = CountingPinHardwareKeyCipher(delegate)
        val authRepo = ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            pinHardwareKeyCipher = countingCipher
        )
        val reg = authRepo.registerProfile(sampleDetails("Bob"), "112233".toCharArray()).getOrThrow()
        val recoveredDek = authRepo.unwrapDekForRecovery(reg.profileId, reg.formattedRecoveryKey).getOrThrow()

        // Invalid secret must fail without deleting existing hardware key
        val badSecret = authRepo.completeRecoveryWithNewSecret(
            reg.profileId,
            recoveredDek,
            ProfileSecurityMethod.PIN,
            charArrayOf()
        )
        assertTrue(badSecret.isFailure)
        assertEquals(0, countingCipher.deleteCount.get())

        // Invalid DEK length must fail without deleting existing hardware key
        val badDek = authRepo.completeRecoveryWithNewSecret(
            reg.profileId,
            ByteArray(16),
            ProfileSecurityMethod.PIN,
            "445566".toCharArray()
        )
        assertTrue(badDek.isFailure)
        assertEquals(0, countingCipher.deleteCount.get())

        // Healthy hardware key must be reused without deleteKey
        val healthyReset = authRepo.completeRecoveryWithNewSecret(
            reg.profileId,
            recoveredDek,
            ProfileSecurityMethod.PIN,
            "445566".toCharArray()
        )
        assertTrue(healthyReset.isSuccess)
        assertEquals(0, countingCipher.deleteCount.get())

        // Invalidated hardware key triggers deleteKey + recreate cleanly
        countingCipher.failNextWrapWithInvalidated.set(true)
        val invalidatedReset = authRepo.completeRecoveryWithNewSecret(
            reg.profileId,
            recoveredDek,
            ProfileSecurityMethod.PIN,
            "778899".toCharArray()
        )
        assertTrue(invalidatedReset.isSuccess)
        assertEquals(1, countingCipher.deleteCount.get())
    }

    @Test
    fun backupCrypto_rejectsRefreshTokens_andVaultCryptoRejectsInvalidChunkSizes() {
        try {
            BackupCrypto.assertNoForbiddenFields("""{"refreshToken":"secret"}""")
            fail("Expected refreshToken rejection")
        } catch (_: VaultCryptoException) {
            // Expected
        }
        try {
            BackupCrypto.assertNoForbiddenFields("""{"nested":{"refresh_token":"secret"}}""")
            fail("Expected refresh_token rejection")
        } catch (_: VaultCryptoException) {
            // Expected
        }

        val key = VaultCryptoEngine.generateDataKey()
        listOf(0, -1, 16 * 1024 * 1024 + 1).forEach { badChunk ->
            try {
                VaultCryptoEngine.encryptStream(
                    keyBytes = key,
                    input = ByteArrayInputStream(byteArrayOf(1, 2, 3)),
                    output = ByteArrayOutputStream(),
                    profileId = "p1",
                    documentId = "d1",
                    chunkSize = badChunk
                )
                fail("Expected VaultCryptoException for chunkSize=$badChunk")
            } catch (_: VaultCryptoException) {
                // Expected
            }
        }
    }

    @Test
    fun encryptedDocumentRepository_rejectsEncryptedFileNameTraversal() = runBlocking {
        val hw = JcePinHardwareKeyCipher(reportedLevel = HardwareSecurityLevel.TEE)
        val authRepo = ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            pinHardwareKeyCipher = hw
        )
        val reg = authRepo.registerProfile(sampleDetails("Cara"), "223344".toCharArray()).getOrThrow()

        // Create a file outside the profile directory
        val outsideFile = File(vaultRoot, "escape.enc").apply { writeText("outside-secret") }

        val metaJson = JSONObject()
            .put("name", "Doc")
            .put("category", DocumentCategory.IDENTITY.name)
            .put("type", DocumentType.OTHER.name)
            .put("documentNumber", "")
            .put("notes", "")
            .put(
                "attachment",
                JSONObject()
                    .put("displayName", "escape.pdf")
                    .put("mimeType", "application/pdf")
                    .put("sizeBytes", 14L)
                    .put("encryptedFileName", "../escape.enc")
            )
            .toString()

        val encMeta = keyManager.withProfileKey(reg.profileId) { dek ->
            VaultCryptoEngine.encryptBytes(
                keyBytes = dek,
                plaintext = metaJson.toByteArray(StandardCharsets.UTF_8),
                associatedData = VaultCryptoEngine.metadataAad(reg.profileId, "doc_bad")
            )
        }
        db.documentDao().upsertDocument(
            EncryptedDocumentEntity(
                documentId = "doc_bad",
                profileId = reg.profileId,
                encryptedMetadataBase64 = android.util.Base64.encodeToString(encMeta, android.util.Base64.NO_WRAP),
                encryptedFileName = "../escape.enc",
                createdAtMillis = 1L,
                updatedAtMillis = 1L,
                encryptionVersion = VaultCryptoEngine.ENCRYPTION_VERSION
            )
        )

        val docRepo = EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            keyManager = keyManager,
            vaultRootDir = vaultRoot,
            viewerCacheDir = viewerCache,
            database = db
        )

        val viewResult = docRepo.decryptForViewing(reg.profileId, "doc_bad")
        assertTrue(viewResult.isFailure)
        assertTrue(viewResult.exceptionOrNull() is IOException)

        val deleteResult = docRepo.deleteDocument(reg.profileId, "doc_bad")
        assertTrue(deleteResult.isFailure)
        assertTrue(deleteResult.exceptionOrNull() is IOException)
        assertTrue(outsideFile.exists())
        assertEquals("outside-secret", outsideFile.readText())
    }

    @Test
    fun cancellationException_propagatesAcrossRepositories() = runBlocking {
        val cancelingBackupRepo = EncryptedBackupRepository(
            database = db,
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            credentialDao = db.credentialDao(),
            keyManager = keyManager,
            pinHardwareKeyCipher = null,
            driveClient = object : SimpleFakeDriveClient() {
                override suspend fun fetchAccountInfo(accessToken: String): DriveAccountInfo {
                    throw CancellationException("cancelled")
                }
            },
            authProvider = SimpleFakeAuthProvider("tok"),
            preferencesStore = SimpleInMemoryBackupPrefsStore(),
            vaultRootDir = vaultRoot,
            restoreStageRootDir = stageRoot
        )
        assertThrowsCancellation { cancelingBackupRepo.fetchConnectedAccount() }

        val cancelingCredRepo = EncryptedCredentialRepository(
            credentialDao = db.credentialDao(),
            keyManager = keyManager
        )
        // Use a cancelling profileDao wrapper for ProfileAuthRepository
        val cancelingProfileDao = object : com.example.data.local.ProfileDao by db.profileDao() {
            override suspend fun getProfileById(profileId: String): com.example.data.local.ProfileEntity? {
                throw CancellationException("cancelled")
            }
        }
        val cancelingAuthRepo = ProfileAuthRepository(
            profileDao = cancelingProfileDao,
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS
        )
        assertThrowsCancellation { cancelingAuthRepo.unwrapDekForRecovery("p1", "ABCD-EFGH") }
        assertThrowsCancellation { cancelingAuthRepo.renameProfile("p1", "New") }
        assertThrowsCancellation {
            cancelingAuthRepo.completeRecoveryWithNewSecret("p1", ByteArray(32), ProfileSecurityMethod.PIN, "123456".toCharArray())
        }

        val cancelingDocDao = object : com.example.data.local.DocumentDao by db.documentDao() {
            override suspend fun getDocumentForProfile(profileId: String, documentId: String): EncryptedDocumentEntity? {
                throw CancellationException("cancelled")
            }
        }
        val cancelingDocRepo = EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = cancelingDocDao,
            keyManager = keyManager,
            vaultRootDir = vaultRoot,
            viewerCacheDir = viewerCache,
            database = db
        )
        assertThrowsCancellation { cancelingDocRepo.getDecryptedDocument("p1", "d1") }
        assertThrowsCancellation { cancelingDocRepo.decryptForViewing("p1", "d1") }

        val cancelingCredDao = object : com.example.data.local.CredentialDao by db.credentialDao() {
            override suspend fun getCredentialForProfile(profileId: String, credentialId: String): com.example.data.local.EncryptedCredentialEntity? {
                throw CancellationException("cancelled")
            }
        }
        val cancelingCredRepoWithDao = EncryptedCredentialRepository(
            credentialDao = cancelingCredDao,
            keyManager = keyManager
        )
        assertThrowsCancellation { cancelingCredRepoWithDao.getDecryptedCredential("p1", "c1") }
        assertThrowsCancellation { cancelingCredRepoWithDao.deleteCredential("p1", "c1") }
        assertTrue(cancelingCredRepo.deleteCredential("missing", "missing").isFailure)
    }

    @Test
    fun androidPlatformSecurity_allowBackupDisabled_workDbExcluded_andMainActivityLaunches() {
        val allowBackupEnabled = (context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        assertFalse("android:allowBackup must be false", allowBackupEnabled)

        val backupRulesFile = listOf(
            File("src/main/res/xml/backup_rules.xml"),
            File("app/src/main/res/xml/backup_rules.xml")
        ).firstOrNull { it.exists() }
        val dataExtractionFile = listOf(
            File("src/main/res/xml/data_extraction_rules.xml"),
            File("app/src/main/res/xml/data_extraction_rules.xml")
        ).firstOrNull { it.exists() }
        assertTrue("backup_rules.xml should exist", backupRulesFile != null)
        assertTrue("data_extraction_rules.xml should exist", dataExtractionFile != null)

        val backupRulesXml = backupRulesFile!!.readText()
        assertTrue(backupRulesXml.contains("androidx.work.workdb"))
        assertTrue(backupRulesXml.contains("secure_auth"))
        assertTrue(backupRulesXml.contains("encrypted_vault"))

        val extractionXml = dataExtractionFile!!.readText()
        assertTrue(extractionXml.contains("androidx.work.workdb"))
        assertTrue(extractionXml.contains("keystack_vault.db"))

        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val activity = controller.get()
        val isGlobalSecure = (activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        assertFalse("MainActivity must not force global FLAG_SECURE so non-sensitive screens remain visible in screen-cast previews", isGlobalSecure)
        controller.destroy()
    }

    private suspend fun assertThrowsCancellation(block: suspend () -> Unit) {
        try {
            block()
            fail("Expected CancellationException to propagate")
        } catch (_: CancellationException) {
            // Expected
        }
    }

    private fun sampleDetails(firstName: String) = RegisteredProfileDetails(
        firstName = firstName,
        lastName = "Tester",
        email = "${firstName.lowercase()}@example.com",
        countryCode = "+91",
        mobileNumber = "9876543210",
        dateOfBirthMillis = null,
        gender = "Prefer not to say",
        photoUriString = null,
        securityMethod = ProfileSecurityMethod.PIN
    )

    private class CountingPinHardwareKeyCipher(
        private val delegate: PinHardwareKeyCipher
    ) : PinHardwareKeyCipher {
        val deleteCount = AtomicInteger(0)
        val failNextWrapWithInvalidated = AtomicBoolean(false)

        override fun wrap(profileId: String, plaintext: ByteArray, associatedData: ByteArray): HardwareWrapResult {
            if (failNextWrapWithInvalidated.compareAndSet(true, false)) {
                throw PinHardwareKeyInvalidatedException("Simulated invalidated hardware key")
            }
            return delegate.wrap(profileId, plaintext, associatedData)
        }

        override fun unwrap(profileId: String, iv: ByteArray, ciphertext: ByteArray, associatedData: ByteArray): ByteArray =
            delegate.unwrap(profileId, iv, ciphertext, associatedData)

        override fun getSecurityLevel(profileId: String): HardwareSecurityLevel =
            delegate.getSecurityLevel(profileId)

        override fun deleteKey(profileId: String) {
            deleteCount.incrementAndGet()
            delegate.deleteKey(profileId)
        }
    }

    private class SimpleFakeAuthProvider(private val token: String) : DriveAuthTokenProvider {
        override suspend fun authorize(): DriveAuthOutcome = DriveAuthOutcome.Authorized(token)
        override fun handleResolutionResult(data: Intent?): DriveAuthOutcome = DriveAuthOutcome.Authorized(token)
        override fun getValidAccessTokenOrNull(): String = token
        override fun clearToken() = Unit
        override suspend fun disconnect() = Unit
    }

    private class SimpleInMemoryBackupPrefsStore : BackupPreferencesStore {
        private val state = kotlinx.coroutines.flow.MutableStateFlow(BackupPreferences())
        override val preferencesFlow: kotlinx.coroutines.flow.Flow<BackupPreferences> = state
        override suspend fun getPreferences(): BackupPreferences = state.value
        override suspend fun setSchedule(schedule: BackupSchedule) {
            state.value = state.value.copy(schedule = schedule)
        }
        override suspend fun setRetentionCount(count: Int) {
            state.value = state.value.copy(retentionCount = count)
        }
        override suspend fun recordCompletedBackup(
            createdAtMillis: Long,
            totalSizeBytes: Long,
            documentCount: Int,
            credentialCount: Int
        ) {
            state.value = state.value.copy(
                lastBackupAtMillis = createdAtMillis,
                lastBackupSizeBytes = totalSizeBytes,
                lastBackupDocCount = documentCount,
                lastBackupCredCount = credentialCount
            )
        }
    }

    private open class SimpleFakeDriveClient : DriveAppDataClient {
        data class Entry(val file: BackupDriveFile, val bytes: ByteArray)
        val files = ConcurrentHashMap<String, Entry>()

        fun putBytes(fileId: String, bytes: ByteArray) {
            val existing = files[fileId] ?: return
            files[fileId] = Entry(existing.file.copy(sizeBytes = bytes.size.toLong()), bytes)
        }

        override suspend fun fetchAccountInfo(accessToken: String): DriveAccountInfo =
            DriveAccountInfo("user@example.com", "User")

        override suspend fun listFiles(accessToken: String, namePrefix: String?): List<BackupDriveFile> =
            files.values.map { it.file }.filter { namePrefix.isNullOrBlank() || it.name.startsWith(namePrefix) }

        override suspend fun uploadFile(
            accessToken: String,
            fileName: String,
            mimeType: String,
            appProperties: Map<String, String>,
            sourceFile: File,
            expectedSizeBytes: Long,
            onBytesWritten: (Long) -> Unit
        ): BackupDriveFile {
            val id = "f_${UUID.randomUUID().toString().take(8)}"
            val bytes = sourceFile.readBytes()
            onBytesWritten(bytes.size.toLong())
            val meta = BackupDriveFile(id, fileName, bytes.size.toLong(), 1_750_000_000_000L, appProperties)
            files[id] = Entry(meta, bytes)
            return meta
        }

        override suspend fun uploadBytes(
            accessToken: String,
            fileName: String,
            mimeType: String,
            appProperties: Map<String, String>,
            content: ByteArray
        ): BackupDriveFile {
            val id = "f_${UUID.randomUUID().toString().take(8)}"
            val meta = BackupDriveFile(id, fileName, content.size.toLong(), 1_750_000_000_000L, appProperties)
            files[id] = Entry(meta, content.copyOf())
            return meta
        }

        override suspend fun updateFileMetadataAndContent(
            accessToken: String,
            fileId: String,
            mimeType: String,
            appProperties: Map<String, String>,
            content: ByteArray
        ): BackupDriveFile {
            val existing = files[fileId] ?: throw IOException("Not found")
            val meta = existing.file.copy(sizeBytes = content.size.toLong(), appProperties = appProperties)
            files[fileId] = Entry(meta, content.copyOf())
            return meta
        }

        override suspend fun downloadFile(
            accessToken: String,
            fileId: String,
            destinationFile: File,
            onBytesRead: (Long) -> Unit
        ): Long {
            val bytes = files[fileId]?.bytes ?: throw IOException("Not found")
            destinationFile.parentFile?.mkdirs()
            destinationFile.writeBytes(bytes)
            onBytesRead(bytes.size.toLong())
            return bytes.size.toLong()
        }

        override suspend fun downloadBytes(accessToken: String, fileId: String, maxBytes: Long): ByteArray =
            files[fileId]?.bytes?.copyOf() ?: throw IOException("Not found")

        override suspend fun getFileMetadata(accessToken: String, fileId: String): BackupDriveFile =
            files[fileId]?.file ?: throw IOException("Not found")

        override suspend fun deleteFile(accessToken: String, fileId: String) {
            files.remove(fileId)
        }
    }

    private class SimpleInMemorySessionStore : SessionStore {
        private var current: AuthSession? = null
        override suspend fun load(): AuthSession? = current
        override suspend fun save(session: AuthSession) { current = session }
        override suspend fun clear() { current = null }
    }

    private class SimpleFakeSupabaseApi : SupabaseAuthApiClient {
        var verifyEmailChangeHandler: suspend (String, String) -> AuthResult<AuthSession> = { _, _ ->
            AuthResult.Failure(AuthError(AuthErrorKind.UNKNOWN, "Not stubbed"))
        }

        override suspend fun requestEmailOtp(email: String, createUser: Boolean): AuthResult<Int?> =
            AuthResult.Success(null)

        override suspend fun verifyEmailOtp(email: String, token: String): AuthResult<AuthSession> =
            AuthResult.Failure(AuthError(AuthErrorKind.UNKNOWN, "Not stubbed"))

        override suspend fun refreshSession(refreshToken: String): AuthResult<AuthSession> =
            AuthResult.Failure(AuthError(AuthErrorKind.UNKNOWN, "Not stubbed"))

        override suspend fun fetchUser(accessToken: String): AuthResult<AuthAccountUser> =
            AuthResult.Failure(AuthError(AuthErrorKind.UNKNOWN, "Not stubbed"))

        override suspend fun requestEmailChange(accessToken: String, newEmail: String): AuthResult<Int?> =
            AuthResult.Success(null)

        override suspend fun verifyEmailChangeOtp(email: String, token: String): AuthResult<AuthSession> =
            verifyEmailChangeHandler(email, token)

        override suspend fun signOut(accessToken: String): AuthResult<Unit> =
            AuthResult.Success(Unit)
    }
}
