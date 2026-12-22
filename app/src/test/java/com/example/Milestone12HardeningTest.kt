package com.example

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.util.Base64
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.auth.AuthErrorKind
import com.example.auth.AuthOtpMode
import com.example.auth.AuthResult
import com.example.auth.AuthSession
import com.example.auth.OkHttpSupabaseAuthApiClient
import com.example.auth.SessionStore
import com.example.auth.SupabaseAuthConfig
import com.example.auth.SupabaseAuthRepository
import com.example.backup.BackupDriveFile
import com.example.backup.BackupPreferences
import com.example.backup.BackupPreferencesStore
import com.example.backup.BackupSchedule
import com.example.backup.DefaultRestoreFileOps
import com.example.backup.DriveAccountInfo
import com.example.backup.DriveAppDataClient
import com.example.backup.DriveAuthOutcome
import com.example.backup.DriveAuthTokenProvider
import com.example.backup.EncryptedBackupRepository
import com.example.backup.RestoreFileOps
import com.example.backup.RestoreJournalCodec
import com.example.backup.RestoreJournalConstants
import com.example.backup.RestoreJournalState
import com.example.data.local.KeyStackDatabase
import com.example.domain.vault.VaultStorageNotices
import com.example.security.BiometricKeyHelper
import com.example.security.JceMasterKeyCipher
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import com.example.security.SensitiveClipboardHelper
import com.example.security.VaultCryptoException
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.runTest
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * Targeted Milestone 12 regression suite verifying audit fixes:
 * - Accurate VaultStorageNotices user-facing copy
 * - Recovery key buffer handling on malformed Base64 envelope fields
 * - RestoreJournalCodec explicit JSON null handling
 * - Scoped HTTP 400 error mapping & clean end-user auth messages
 * - SensitiveClipboardHelper synchronized label-matched clearing
 * - BiometricKeyHelper envelope validation
 * - Clearing transient unreadable restore-journal warning after durable recovery
 */
@RunWith(RobolectricTestRunner::class)
class Milestone12HardeningTest {

    @Test
    fun vaultStorageNotices_reflectsCurrentProductionCapabilities() {
        val combined = listOf(
            VaultStorageNotices.ENCRYPTED_LOCAL_INFO,
            VaultStorageNotices.DATA_LOSS_WARNING,
            VaultStorageNotices.FLAG_SECURE_NOTE,
            VaultStorageNotices.AUTH_NOT_CONNECTED_NOTE
        ).joinToString(" ").lowercase()

        assertFalse(combined.contains("no cloud backup"))
        assertFalse(combined.contains("later milestone"))
        assertFalse(combined.contains("ui previews"))
        assertFalse(combined.contains("do not gate"))
        assertFalse(combined.contains("flag_secure"))
        assertTrue(VaultStorageNotices.ENCRYPTED_LOCAL_INFO.contains("Google Drive"))
        assertTrue(VaultStorageNotices.AUTH_NOT_CONNECTED_NOTE.contains("gated"))
    }

    @Test
    fun recoveryEnvelopeUnwrap_rejectsMalformedBase64AndBadMetadataCleanly() {
        val formatted = ProfileKeyEnvelopes.generateRecoveryKey()
        val badSaltJson = JSONObject().apply {
            put("ver", 1)
            put("alg", "HKDF-SHA256")
            put("saltB64", "!!!not-valid-base64!!!")
            put("nonceB64", Base64.encodeToString(ByteArray(12), Base64.NO_WRAP))
            put("ctB64", Base64.encodeToString(ByteArray(48), Base64.NO_WRAP))
        }.toString()

        try {
            ProfileKeyEnvelopes.unwrapDekWithRecoveryKey("profile-a", formatted, badSaltJson)
            fail("Expected VaultCryptoException for malformed saltB64")
        } catch (_: VaultCryptoException) {
            // Expected
        }

        val badVersionJson = JSONObject().apply {
            put("ver", 99)
            put("alg", "HKDF-SHA256")
        }.toString()
        try {
            ProfileKeyEnvelopes.unwrapDekWithRecoveryKey("profile-a", formatted, badVersionJson)
            fail("Expected VaultCryptoException for unsupported envelope version")
        } catch (_: VaultCryptoException) {
            // Expected
        }
    }

    @Test
    fun restoreJournalCodec_parsesExplicitJsonNullOptionalNumbers() {
        val root = JSONObject().apply {
            put("version", RestoreJournalConstants.JOURNAL_VERSION)
            put(
                "entries",
                JSONArray().put(
                    JSONObject().apply {
                        put("profileId", "profile-1")
                        put("backupId", "backup-1")
                        put("state", RestoreJournalState.RECOVERY_REQUIRED.name)
                        put("destProfileDirName", "profile-1")
                        put("newStageDirName", "profile-1.__new__")
                        put("expectedOldCredCount", JSONObject.NULL)
                        put("expectedNewCredCount", JSONObject.NULL)
                        put("expectedOldProfileLastActiveMillis", JSONObject.NULL)
                        put("expectedNewProfileLastActiveMillis", JSONObject.NULL)
                    }
                )
            )
        }.toString()

        val parsed = RestoreJournalCodec.parse(root)
        assertEquals(1, parsed.size)
        val entry = parsed.first()
        assertNull(entry.expectedOldCredCount)
        assertNull(entry.expectedNewCredCount)
        assertNull(entry.expectedOldProfileLastActiveMillis)
        assertNull(entry.expectedNewProfileLastActiveMillis)
    }

    @Test
    fun supabaseApiClient_scopesInvalidOtpErrorOnlyToVerifyCalls() = runTest {
        val config = SupabaseAuthConfig(
            projectUrl = "https://example-project.supabase.co",
            anonKey = "sb_publishable_test_key_1234567890"
        )

        fun clientReturning(statusCode: Int, jsonBody: String): OkHttpSupabaseAuthApiClient {
            val http = OkHttpClient.Builder()
                .addInterceptor { chain ->
                    Response.Builder()
                        .request(chain.request())
                        .protocol(Protocol.HTTP_1_1)
                        .code(statusCode)
                        .message("Mock")
                        .body(jsonBody.toResponseBody("application/json".toMediaType()))
                        .build()
                }
                .build()
            return OkHttpSupabaseAuthApiClient(config = config, httpClient = http)
        }

        // Non-OTP email request with HTTP 400 + "invalid email" must NOT report INVALID_OTP
        val emailResult = clientReturning(400, """{"msg":"Invalid email format"}""")
            .requestEmailOtp("bad@example.com", createUser = false)
        assertTrue(emailResult is AuthResult.Failure)
        assertEquals(AuthErrorKind.INVALID_EMAIL, (emailResult as AuthResult.Failure).error.kind)

        // Non-OTP fetchUser with HTTP 400 + "invalid request" must NOT report INVALID_OTP or INVALID_EMAIL
        val userResult = clientReturning(400, """{"msg":"Invalid request payload"}""")
            .fetchUser("token")
        assertTrue(userResult is AuthResult.Failure)
        assertEquals(AuthErrorKind.UNKNOWN, (userResult as AuthResult.Failure).error.kind)

        // OTP verification call with HTTP 400 + "invalid token" MUST still report INVALID_OTP
        val verifyResult = clientReturning(400, """{"msg":"Invalid token"}""")
            .verifyEmailOtp("user@example.com", "123456")
        assertTrue(verifyResult is AuthResult.Failure)
        assertEquals(AuthErrorKind.INVALID_OTP, (verifyResult as AuthResult.Failure).error.kind)
    }

    @Test
    fun supabaseAuth_unconfiguredErrorsDoNotLeakDeveloperSetupStrings() = runTest {
        val unconfigured = SupabaseAuthConfig(projectUrl = "", anonKey = "")
        val api = OkHttpSupabaseAuthApiClient(config = unconfigured)
        val repo = SupabaseAuthRepository(
            config = unconfigured,
            apiClient = api,
            sessionStore = object : SessionStore {
                override suspend fun save(session: AuthSession) = Unit
                override suspend fun load(): AuthSession? = null
                override suspend fun clear() = Unit
            }
        )

        val apiResult = api.requestEmailOtp("user@example.com", createUser = false)
        val repoOtpResult = repo.requestOtp("user@example.com", AuthOtpMode.LOGIN, termsAccepted = true)
        val repoVerifyResult = repo.verifyOtp("user@example.com", "123456", AuthOtpMode.LOGIN)

        listOf(apiResult, repoOtpResult, repoVerifyResult).forEach { result ->
            assertTrue(result is AuthResult.Failure)
            val err = (result as AuthResult.Failure).error
            assertEquals(AuthErrorKind.NOT_CONFIGURED, err.kind)
            assertTrue(err.message.contains("not configured", ignoreCase = true))
            assertFalse(err.message.contains("AI Studio", ignoreCase = true))
            assertFalse(err.message.contains("SUPABASE_SETUP", ignoreCase = true))
        }
    }

    @Test
    fun sensitiveClipboardHelper_clearsMatchingLabelOnly() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

        SensitiveClipboardHelper.copySensitiveText(context, "top-secret-value", autoClearDelayMillis = 60_000L)
        assertTrue(clipboard.hasPrimaryClip())

        // Mismatched label must NOT clear active sensitive clip
        SensitiveClipboardHelper.clearIfLabelMatches(context, expectedLabel = "different_label")
        assertTrue(clipboard.hasPrimaryClip())

        // Default matching active label MUST clear clip
        SensitiveClipboardHelper.clearIfLabelMatches(context)
        assertFalse(clipboard.hasPrimaryClip())
    }

    @Test
    fun biometricEnvelopeParser_rejectsInvalidVersionAndShortFields() {
        val badVer = JSONObject().apply {
            put("ver", 2)
            put("ivB64", Base64.encodeToString(ByteArray(12), Base64.NO_WRAP))
            put("ctB64", Base64.encodeToString(ByteArray(32), Base64.NO_WRAP))
        }.toString()
        try {
            BiometricKeyHelper.parseEnvelopeOrThrow(badVer)
            fail("Expected VaultCryptoException for unsupported version")
        } catch (_: VaultCryptoException) {
            // Expected
        }

        val shortIv = JSONObject().apply {
            put("ver", 1)
            put("ivB64", Base64.encodeToString(ByteArray(4), Base64.NO_WRAP))
            put("ctB64", Base64.encodeToString(ByteArray(32), Base64.NO_WRAP))
        }.toString()
        try {
            BiometricKeyHelper.parseEnvelopeOrThrow(shortIv)
            fail("Expected VaultCryptoException for short IV")
        } catch (_: VaultCryptoException) {
            // Expected
        }
    }

    @Test
    fun backupRecovery_clearsTransientUnreadableJournalWarningAfterLaterCleanRead() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val tempRoot = Files.createTempDirectory("m12_restore_warn").toFile()
        val vaultDir = File(tempRoot, "vault").apply { mkdirs() }
        val stageDir = File(tempRoot, "stage").apply { mkdirs() }
        val journalFile = File(vaultDir, RestoreJournalConstants.JOURNAL_FILE_NAME)
        val db = Room.inMemoryDatabaseBuilder(context, KeyStackDatabase::class.java)
            .allowMainThreadQueries()
            .build()

        try {
            var failSync = true
            val controllableFileOps = object : RestoreFileOps by DefaultRestoreFileOps {
                override fun syncDirectory(directory: File) {
                    if (failSync) throw java.io.IOException("Simulated fsync failure")
                }
            }
            val masterKey = ByteArray(32) { (it + 7).toByte() }
            val repo = EncryptedBackupRepository(
                database = db,
                profileDao = db.profileDao(),
                documentDao = db.documentDao(),
                credentialDao = db.credentialDao(),
                keyManager = ProfileKeyManager(db.profileDao(), JceMasterKeyCipher(masterKey)),
                pinHardwareKeyCipher = null,
                vaultRootDir = vaultDir,
                restoreStageRootDir = stageDir,
                driveClient = NoOpDriveClient,
                authProvider = NoOpAuthProvider,
                preferencesStore = InMemoryPrefsStore(),
                restoreFileOps = controllableFileOps
            )

            // 1. Corrupt journal triggers unresolved durabilityUncertain warning.
            journalFile.writeText("{corrupt-json")
            val firstReport = repo.recoverInterruptedRestores()
            assertTrue(firstReport.unresolved.any { it.durabilityUncertain })
            assertTrue(repo.pendingRestoreIssues.value.any { it.durabilityUncertain })

            // 2. Clean/absent journal while fsync STILL fails must keep warning intact.
            assertTrue(journalFile.delete())
            val failingSyncReport = repo.recoverInterruptedRestores()
            assertTrue(failingSyncReport.unresolved.any { it.durabilityUncertain })
            assertTrue(repo.pendingRestoreIssues.value.any { it.durabilityUncertain })

            // 3. Once fsync succeeds, stale unreadable-journal warning clears cleanly.
            failSync = false
            val secondReport = repo.recoverInterruptedRestores()
            assertTrue(secondReport.unresolved.isEmpty())
            assertTrue(repo.pendingRestoreIssues.value.isEmpty())
        } finally {
            db.close()
            tempRoot.deleteRecursively()
        }
    }

    private class InMemoryPrefsStore : BackupPreferencesStore {
        private val flow = MutableStateFlow(BackupPreferences())
        override val preferencesFlow: Flow<BackupPreferences> = flow
        override suspend fun getPreferences(): BackupPreferences = flow.value
        override suspend fun setSchedule(schedule: BackupSchedule) {
            flow.value = flow.value.copy(schedule = schedule)
        }
        override suspend fun setRetentionCount(count: Int) {
            flow.value = flow.value.copy(retentionCount = count)
        }
        override suspend fun recordCompletedBackup(
            createdAtMillis: Long,
            totalSizeBytes: Long,
            documentCount: Int,
            credentialCount: Int
        ) {
            flow.value = flow.value.copy(
                lastBackupAtMillis = createdAtMillis,
                lastBackupSizeBytes = totalSizeBytes,
                lastBackupDocCount = documentCount,
                lastBackupCredCount = credentialCount
            )
        }
    }

    private object NoOpDriveClient : DriveAppDataClient {
        override suspend fun fetchAccountInfo(accessToken: String): DriveAccountInfo = error("unused")
        override suspend fun uploadBytes(
            accessToken: String,
            fileName: String,
            mimeType: String,
            appProperties: Map<String, String>,
            content: ByteArray
        ): BackupDriveFile = error("unused")
        override suspend fun updateFileMetadataAndContent(
            accessToken: String,
            fileId: String,
            mimeType: String,
            appProperties: Map<String, String>,
            content: ByteArray
        ): BackupDriveFile = error("unused")
        override suspend fun uploadFile(
            accessToken: String,
            fileName: String,
            mimeType: String,
            appProperties: Map<String, String>,
            sourceFile: File,
            expectedSizeBytes: Long,
            onBytesWritten: (Long) -> Unit
        ): BackupDriveFile = error("unused")
        override suspend fun listFiles(accessToken: String, namePrefix: String?): List<BackupDriveFile> = emptyList()
        override suspend fun downloadBytes(accessToken: String, fileId: String, maxBytes: Long): ByteArray = error("unused")
        override suspend fun downloadFile(
            accessToken: String,
            fileId: String,
            destinationFile: File,
            onBytesRead: (Long) -> Unit
        ): Long = error("unused")
        override suspend fun getFileMetadata(accessToken: String, fileId: String): BackupDriveFile = error("unused")
        override suspend fun deleteFile(accessToken: String, fileId: String) = Unit
    }

    private object NoOpAuthProvider : DriveAuthTokenProvider {
        override suspend fun authorize(): DriveAuthOutcome = error("unused")
        override fun handleResolutionResult(data: Intent?): DriveAuthOutcome = error("unused")
        override fun getValidAccessTokenOrNull(): String? = null
        override fun clearToken() = Unit
        override suspend fun disconnect() = Unit
    }
}
