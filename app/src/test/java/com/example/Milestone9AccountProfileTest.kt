package com.example

import android.content.Context
import android.net.Uri
import android.os.Looper
import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.core.app.ApplicationProvider
import com.example.auth.AccountSessionState
import com.example.auth.AuthAccountUser
import com.example.auth.AuthError
import com.example.auth.AuthErrorKind
import com.example.auth.AuthOtpMode
import com.example.auth.AuthResult
import com.example.auth.AuthSession
import com.example.auth.InMemorySessionStore
import com.example.auth.SupabaseAuthApiClient
import com.example.auth.SupabaseAuthConfig
import com.example.auth.SupabaseAuthRepository
import com.example.data.local.BackupStateEntity
import com.example.data.local.KeyStackDatabase
import com.example.data.local.PendingRemoteUploadEntity
import com.example.data.local.ProfileEntity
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
import com.example.domain.vault.ProfileDeletionResult
import com.example.security.HardwareSecurityLevel
import com.example.security.JceMasterKeyCipher
import com.example.security.JcePinHardwareKeyCipher
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoEngine
import com.example.security.VaultCryptoException
import com.example.viewmodel.VaultViewModel
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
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

/**
 * Milestone 9 test suite covering account management, email-change OTP verification,
 * local vault profile creation/DEK isolation/renaming/switching/re-authenticated deletion,
 * partial-failure honesty, account/vault independence, recovery & backup compatibility,
 * and Room v5 migration preservation.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Milestone9AccountProfileTest {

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
    private val cancelledBackupProfiles = mutableListOf<String>()
    private val deletedHwKeyProfiles = mutableListOf<String>()
    private val blockFileDelete = AtomicBoolean(false)

    private val validSupabaseConfig = SupabaseAuthConfig(
        projectUrl = "https://example-vault.supabase.co",
        anonKey = "sb_publishable_m9_test_key_1234567890",
        defaultResendCooldownSeconds = 60
    )

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m9_profile_mgmt_${System.nanoTime()}").apply { mkdirs() }
        dbFile = File(tempRoot, KeyStackDatabase.DATABASE_NAME)
        masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        hwCipher = JcePinHardwareKeyCipher(reportedLevel = HardwareSecurityLevel.TEE)
        cancelledBackupProfiles.clear()
        deletedHwKeyProfiles.clear()
        blockFileDelete.set(false)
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
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            pinHardwareKeyCipher = hwCipher
        )
        docRepo = EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            keyManager = keyManager,
            vaultRootDir = File(tempRoot, "encrypted_vault"),
            viewerCacheDir = File(tempRoot, "secure_viewer_cache"),
            onDeleteHardwarePinKey = { id ->
                deletedHwKeyProfiles += id
                hwCipher.deleteKey(id)
            },
            onDeleteBiometricKey = { com.example.security.BiometricKeyDeletionResult.AlreadyAbsent },
            journalDirectorySyncer = {},
            onCancelProfileBackups = { id ->
                cancelledBackupProfiles += id
                com.example.backup.BackupCancellationResult(cancelled = true)
            },
            fileDeleter = { target ->
                if (blockFileDelete.get()) false else target.delete()
            }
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

    private fun sampleDetails(
        first: String,
        last: String,
        email: String = "$first.$last@example.com".lowercase(),
        method: ProfileSecurityMethod = ProfileSecurityMethod.PIN
    ) = RegisteredProfileDetails(
        firstName = first,
        lastName = last,
        email = email,
        countryCode = "+91",
        mobileNumber = "9000012345",
        dateOfBirthMillis = 820_000_000_000L,
        gender = "Prefer not to say",
        photoUriString = null,
        securityMethod = method
    )

    private fun saveSampleDoc(profileId: String, name: String, content: String) = runBlocking {
        val bytes = content.toByteArray(StandardCharsets.UTF_8)
        val tmp = File(tempRoot, "${name.replace(" ", "_")}_${System.nanoTime()}.pdf").apply { writeBytes(bytes) }
        docRepo.importAndSaveDocument(
            profileId = profileId,
            name = name,
            category = DocumentCategory.IDENTITY,
            type = DocumentType.PASSPORT,
            documentNumber = "DOC-${System.nanoTime() % 10000}",
            issueDateMillis = null,
            expiryDateMillis = null,
            notes = "Secret note for $name",
            contentResolver = context.contentResolver,
            attachment = PickedDocumentDraft(Uri.fromFile(tmp), tmp.name, "application/pdf", bytes.size.toLong())
        ).getOrThrow()
    }

    private fun saveSampleCred(profileId: String, nickname: String, secret: String) = runBlocking {
        credRepo.saveCredential(
            profileId = profileId,
            draft = CredentialDraft(
                category = CredentialCategory.BANK_ACCOUNTS,
                nickname = nickname,
                bankName = "Vault Bank",
                accountNumber = secret
            )
        ).getOrThrow()
    }

    private class FakeAccountApiClient : SupabaseAuthApiClient {
        var currentUser = AuthAccountUser("usr_m9", "initial@example.com", true, "2026-12-20T00:00:00Z")
        var fetchUserHandler: suspend (String) -> AuthResult<AuthAccountUser> = { AuthResult.Success(currentUser) }
        var emailChangeRequestHandler: suspend (String, String) -> AuthResult<Int?> = { _, _ -> AuthResult.Success(60) }
        var verifyEmailChangeHandler: suspend (String, String) -> AuthResult<AuthSession> = { newEmail, _ ->
            currentUser = currentUser.copy(email = newEmail, emailVerified = true, emailConfirmedAt = "2026-12-21T05:00:00Z")
            AuthResult.Success(AuthSession("acc_new", "ref_new", 1_900_000_000L, currentUser))
        }
        var signOutHandler: suspend (String) -> AuthResult<Unit> = { AuthResult.Success(Unit) }

        override suspend fun requestEmailOtp(email: String, createUser: Boolean): AuthResult<Int?> =
            AuthResult.Success(60)

        override suspend fun verifyEmailOtp(email: String, token: String): AuthResult<AuthSession> =
            AuthResult.Success(AuthSession("acc_v1", "ref_v1", 1_900_000_000L, currentUser.copy(email = email)))

        override suspend fun refreshSession(refreshToken: String): AuthResult<AuthSession> =
            AuthResult.Failure(AuthError(AuthErrorKind.REFRESH_FAILED, "Session expired"))

        override suspend fun fetchUser(accessToken: String): AuthResult<AuthAccountUser> =
            fetchUserHandler(accessToken)

        override suspend fun requestEmailChange(accessToken: String, newEmail: String): AuthResult<Int?> =
            emailChangeRequestHandler(accessToken, newEmail)

        override suspend fun verifyEmailChangeOtp(email: String, token: String): AuthResult<AuthSession> =
            verifyEmailChangeHandler(email, token)

        override suspend fun signOut(accessToken: String): AuthResult<Unit> =
            signOutHandler(accessToken)
    }

    private fun waitForIdle(condition: () -> Boolean) {
        repeat(60) {
            shadowOf(Looper.getMainLooper()).idle()
            if (condition()) return
            Thread.sleep(20)
        }
    }

    // 1. Creating multiple independent profiles
    @Test
    fun test01_createMultipleIndependentProfiles_opaqueLabelsNoPlaintextInRoom() = runBlocking {
        val regA = authRepo.registerProfile(sampleDetails("Aarav", "Mehta"), "135790".toCharArray()).getOrThrow()
        keyManager.lockAll()
        val regB = authRepo.registerProfile(sampleDetails("Diya", "Kapoor"), "246810".toCharArray()).getOrThrow()

        assertNotEquals(regA.profileId, regB.profileId)
        val rawA = requireNotNull(db.profileDao().getProfileById(regA.profileId))
        val rawB = requireNotNull(db.profileDao().getProfileById(regB.profileId))

        assertTrue(rawA.displayLabel.matches(Regex("^Vault #[A-Z0-9]{4}$")))
        assertTrue(rawB.displayLabel.matches(Regex("^Vault #[A-Z0-9]{4}$")))
        assertEquals("", rawA.wrappedDekBase64)
        assertEquals("", rawB.wrappedDekBase64)
        assertFalse(rawA.displayLabel.contains("Aarav", ignoreCase = true))
        assertFalse(rawB.displayLabel.contains("Diya", ignoreCase = true))
        assertFalse(requireNotNull(rawA.encryptedProfileInfoBase64).contains("Aarav"))
        assertFalse(requireNotNull(rawB.encryptedProfileInfoBase64).contains("Diya"))
    }

    // 2. Profile DEK separation
    @Test
    fun test02_profileDekSeparation_crossProfileDecryptionFails() = runBlocking {
        val regA = authRepo.registerProfile(sampleDetails("Alpha", "One"), "112233".toCharArray()).getOrThrow()
        keyManager.lockAll()
        val regB = authRepo.registerProfile(sampleDetails("Beta", "Two"), "445566".toCharArray()).getOrThrow()

        val rawA = requireNotNull(db.profileDao().getProfileById(regA.profileId))
        val rawB = requireNotNull(db.profileDao().getProfileById(regB.profileId))

        val dekA = ProfileKeyEnvelopes.unwrapDekWithSecret(
            regA.profileId, "112233".toCharArray(), requireNotNull(rawA.pinKeyEnvelopeBase64), hwCipher
        )
        val dekB = ProfileKeyEnvelopes.unwrapDekWithSecret(
            regB.profileId, "445566".toCharArray(), requireNotNull(rawB.pinKeyEnvelopeBase64), hwCipher
        )

        try {
            assertEquals(32, dekA.size)
            assertEquals(32, dekB.size)
            assertFalse("Each profile must have a unique 256-bit DEK", dekA.contentEquals(dekB))

            val metaB = android.util.Base64.decode(requireNotNull(rawB.encryptedProfileInfoBase64), android.util.Base64.NO_WRAP)
            var crossDecryptFailed = false
            try {
                VaultCryptoEngine.decryptBytes(
                    keyBytes = dekA,
                    envelope = metaB,
                    associatedData = "profile_info:${regB.profileId}".toByteArray(StandardCharsets.UTF_8)
                )
            } catch (_: VaultCryptoException) {
                crossDecryptFailed = true
            }
            assertTrue("Profile A DEK must not decrypt Profile B metadata", crossDecryptFailed)
        } finally {
            dekA.fill(0)
            dekB.fill(0)
        }
    }

    // 3. Secure profile renaming
    @Test
    fun test03_secureProfileRename_updatesEncryptedMetadataOnly() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Rohan", "Nair"), "123456".toCharArray()).getOrThrow()
        val originalLabel = requireNotNull(db.profileDao().getProfileById(reg.profileId)).displayLabel

        val renamed = authRepo.renameProfile(reg.profileId, "Vikram", "Rao").getOrThrow()
        assertEquals("Vikram Rao", renamed.fullName)

        val rawAfter = requireNotNull(db.profileDao().getProfileById(reg.profileId))
        assertEquals("Plaintext displayLabel must never change on rename", originalLabel, rawAfter.displayLabel)
        assertFalse(requireNotNull(rawAfter.encryptedProfileInfoBase64).contains("Vikram"))
        assertEquals("Vikram Rao", requireNotNull(authRepo.getDecryptedProfileDetails(reg.profileId).getOrThrow()).fullName)

        // Blank name rejected
        assertTrue(authRepo.renameProfile(reg.profileId, "   ", "Last").isFailure)

        // Locked profile rename rejected
        keyManager.lockAll()
        assertTrue(authRepo.renameProfile(reg.profileId, "Blocked", "Name").isFailure)
    }

    // 4. Switching profiles clears session & requires target authentication
    @Test
    fun test04_switchingProfiles_locksPreviousAndRequiresTargetAuth() = runBlocking {
        val regA = authRepo.registerProfile(sampleDetails("Profile", "Alpha"), "111222".toCharArray()).getOrThrow()
        saveSampleDoc(regA.profileId, "Alpha Doc", "ALPHA_SECRET")
        keyManager.lockAll()
        val regB = authRepo.registerProfile(sampleDetails("Profile", "Beta"), "333444".toCharArray()).getOrThrow()
        saveSampleDoc(regB.profileId, "Beta Doc", "BETA_SECRET")

        // Unlock Profile A in ViewModel
        val vm = VaultViewModel(docRepo, credRepo, authRepo, keyManager)
        keyManager.lockAll()
        assertTrue(authRepo.unlockWithSecret(regA.profileId, "111222".toCharArray()) is LocalUnlockResult.Unlocked)
        docRepo.selectAlreadyUnlockedProfile(regA.profileId)
        vm.onDocSearchChange("Alpha")

        // Switch to Profile B
        vm.switchProfile(regB.profileId)
        waitForIdle { vm.activeProfileId.value == regB.profileId }

        assertNull("Previous DEK must be locked after switch", keyManager.unlockedProfileId.value)
        assertFalse(keyManager.isProfileUnlocked(regA.profileId))
        assertFalse("Target profile must NOT auto-unlock on switch", keyManager.isProfileUnlocked(regB.profileId))
        assertEquals("", vm.uiState.value.docSearchQuery)
        assertNull(vm.pendingRecoveryKey.value)
        assertNull(vm.uiState.value.auth.decryptedProfileDetails)
        assertTrue(docRepo.recentActivity.value.isEmpty())

        // Wrong PIN fails; right PIN unlocks Profile B only
        assertTrue(authRepo.unlockWithSecret(regB.profileId, "111222".toCharArray()) is LocalUnlockResult.Failed)
        assertTrue(authRepo.unlockWithSecret(regB.profileId, "333444".toCharArray()) is LocalUnlockResult.Unlocked)
        assertFalse(keyManager.isProfileUnlocked(regA.profileId))
    }

    // 5. Rejection of unauthorized profile access
    @Test
    fun test05_unauthorizedProfileAccess_rejectedAndRateLimited() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Owner", "One"), "654321".toCharArray()).getOrThrow()
        val doc = saveSampleDoc(reg.profileId, "Private ID", "SECRET")
        val cred = saveSampleCred(reg.profileId, "Bank", "999988887777")
        keyManager.lockAll()

        assertTrue(docRepo.getDecryptedDocument(reg.profileId, doc.id).isFailure)
        assertTrue(credRepo.getDecryptedCredential(reg.profileId, cred.id).isFailure)
        assertTrue(authRepo.getDecryptedProfileDetails(reg.profileId).isFailure)

        val bad = authRepo.unlockWithSecret(reg.profileId, "000000".toCharArray())
        assertTrue(bad is LocalUnlockResult.Failed)
        assertEquals(1, (bad as LocalUnlockResult.Failed).attempts)
    }

    // 6. Profile-scoped document and credential isolation
    @Test
    fun test06_crossProfileDocumentAndCredentialIsolation() = runBlocking {
        val regA = authRepo.registerProfile(sampleDetails("Alice", "A"), "101010".toCharArray()).getOrThrow()
        val docA = saveSampleDoc(regA.profileId, "Alice Passport", "ALICE_BYTES")
        val credA = saveSampleCred(regA.profileId, "Alice Bank", "987654321234")
        keyManager.lockAll()

        val regB = authRepo.registerProfile(sampleDetails("Bob", "B"), "202020".toCharArray()).getOrThrow()
        saveSampleDoc(regB.profileId, "Bob License", "BOB_BYTES")
        saveSampleCred(regB.profileId, "Bob Card", "111122225678")

        // Profile B is unlocked; attempting to read/delete Profile A's records under B must fail.
        assertTrue(docRepo.getDecryptedDocument(regB.profileId, docA.id).isFailure)
        assertTrue(credRepo.getDecryptedCredential(regB.profileId, credA.id).isFailure)
        assertTrue(docRepo.deleteDocument(regB.profileId, docA.id).isFailure)
        assertTrue(credRepo.deleteCredential(regB.profileId, credA.id).isFailure)

        // Confirm Profile A's records remain completely intact.
        assertNotNull(db.documentDao().getDocumentForProfile(regA.profileId, docA.id))
        assertNotNull(db.credentialDao().getCredentialForProfile(regA.profileId, credA.id))
    }

    // 7. Profile deletion confirmation and local re-authentication
    @Test
    fun test07_profileDeletion_requiresExactConfirmationAndValidLocalSecret() = runBlocking {
        val regA = authRepo.registerProfile(sampleDetails("Keep", "Me"), "121212".toCharArray()).getOrThrow()
        keyManager.lockAll()
        val regB = authRepo.registerProfile(sampleDetails("Delete", "Me"), "343434".toCharArray()).getOrThrow()
        val labelB = requireNotNull(db.profileDao().getProfileById(regB.profileId)).displayLabel

        // Seed a legacy UNSET profile as well
        db.profileDao().upsertProfile(
            ProfileEntity(
                profileId = "legacy_unset",
                displayLabel = "Legacy Vault",
                wrappedDekBase64 = "dummy",
                keyVersion = 1,
                createdAtMillis = 1000L,
                lastActiveAtMillis = 1000L,
                securityMethod = ProfileEntity.SECURITY_METHOD_UNSET
            )
        )

        val vm = VaultViewModel(docRepo, credRepo, authRepo, keyManager)

        // Mismatched confirmation rejected
        var res: ProfileDeletionResult? = null
        vm.deleteProfileWithReauth(regB.profileId, "WRONG", labelB, "343434") { res = it }
        assertTrue(res is ProfileDeletionResult.Failure)
        assertNotNull(db.profileDao().getProfileById(regB.profileId))

        // Legacy UNSET profile rejected
        res = null
        vm.deleteProfileWithReauth("legacy_unset", "Legacy Vault", "Legacy Vault", "343434") { res = it }
        waitForIdle { res != null }
        assertTrue(res is ProfileDeletionResult.Failure)
        assertNotNull(db.profileDao().getProfileById("legacy_unset"))

        // Wrong PIN rejected and increments failed attempts
        res = null
        vm.deleteProfileWithReauth(regB.profileId, labelB, labelB, "999999") { res = it }
        waitForIdle { res != null }
        assertTrue(res is ProfileDeletionResult.Failure)
        assertEquals(1, requireNotNull(db.profileDao().getProfileById(regB.profileId)).failedAttempts)
        assertNotNull(db.profileDao().getProfileById(regB.profileId))

        // Exact label + valid PIN succeeds and leaves Profile A intact
        res = null
        vm.deleteProfileWithReauth(regB.profileId, labelB, labelB, "343434") { res = it }
        waitForIdle { res != null }
        assertTrue(res is ProfileDeletionResult.Success)
        assertNull(db.profileDao().getProfileById(regB.profileId))
        assertNotNull(db.profileDao().getProfileById(regA.profileId))
        assertTrue(cancelledBackupProfiles.contains(regB.profileId))
        assertTrue(deletedHwKeyProfiles.contains(regB.profileId))
    }

    // 8. Partial failure honesty when post-commit staged-file cleanup fails
    @Test
    fun test08_profileDeletionPartialFailure_reportsOrphanedEncryptedFilesHonestly() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Safe", "Vault"), "565656".toCharArray()).getOrThrow()
        saveSampleDoc(reg.profileId, "Important", "KEEP_REPORTING_ORPHAN")
        saveSampleCred(reg.profileId, "Savings", "123400009999")

        blockFileDelete.set(true)
        val result = docRepo.deleteProfileWithReport(reg.profileId)
        assertTrue("Expected honest PartialFailure when post-commit file cleanup fails", result is ProfileDeletionResult.PartialFailure)
        val partial = result as ProfileDeletionResult.PartialFailure
        assertTrue("Must flag orphaned encrypted files honestly", partial.orphanedEncryptedFilesRemain)
        assertTrue(partial.message.contains("orphaned", ignoreCase = true))
        assertNull("Room transaction already committed profile deletion", db.profileDao().getProfileById(reg.profileId))
        assertTrue("Staged orphan directory must be discoverable for retry", docRepo.listOrphanedStagedDirectories().isNotEmpty())
        assertTrue("Hardware PIN key cleanup still executes after DB commit", deletedHwKeyProfiles.contains(reg.profileId))

        // Cleanup orphaned staged directory manually once deletion succeeds again.
        blockFileDelete.set(false)
        docRepo.listOrphanedStagedDirectories().forEach { it.deleteRecursively() }
        assertTrue(docRepo.listOrphanedStagedDirectories().isEmpty())
    }

    // 9. Account sign-out never deletes or corrupts local vaults
    @Test
    fun test09_accountSignOut_preservesLocalVaultDataAndKeys() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Local", "User"), "787878".toCharArray()).getOrThrow()
        val doc = saveSampleDoc(reg.profileId, "Local Deed", "DEED_BYTES")
        val cred = saveSampleCred(reg.profileId, "Local Bank", "444455556666")

        val api = FakeAccountApiClient()
        val authAccountRepo = SupabaseAuthRepository(validSupabaseConfig, api, InMemorySessionStore(), nowEpochSeconds = { 1_700_000_000L })
        assertTrue(authAccountRepo.verifyOtp("owner@example.com", "123456", AuthOtpMode.LOGIN) is AuthResult.Success)
        assertTrue(authAccountRepo.signOut() is AuthResult.Success)
        assertEquals(AccountSessionState.SignedOut, authAccountRepo.currentSessionState)

        // Local vault remains completely intact and unlockable.
        keyManager.lockAll()
        assertTrue(authRepo.unlockWithSecret(reg.profileId, "787878".toCharArray()) is LocalUnlockResult.Unlocked)
        assertEquals("Local Deed", docRepo.getDecryptedDocument(reg.profileId, doc.id).getOrThrow().name)
        assertEquals("444455556666", credRepo.getDecryptedCredential(reg.profileId, cred.id).getOrThrow().accountNumber)
    }

    // 10. Account session expiration never unlocks or deletes local vaults
    @Test
    fun test10_accountSessionExpiration_neverUnlocksOrDeletesLocalVault() = runBlocking {
        val reg = authRepo.registerProfile(sampleDetails("Locked", "Vault"), "898989".toCharArray()).getOrThrow()
        keyManager.lockAll()

        val api = FakeAccountApiClient().apply {
            fetchUserHandler = { AuthResult.Failure(AuthError(AuthErrorKind.SESSION_EXPIRED, "Token expired")) }
        }
        val store = InMemorySessionStore()
        val authAccountRepo = SupabaseAuthRepository(validSupabaseConfig, api, store, nowEpochSeconds = { 1_700_000_000L })
        assertTrue(authAccountRepo.verifyOtp("owner@example.com", "123456", AuthOtpMode.LOGIN) is AuthResult.Success)

        val refresh = authAccountRepo.refreshAccountInfo()
        assertTrue(refresh is AuthResult.Failure)
        assertTrue(authAccountRepo.currentSessionState is AccountSessionState.SessionExpired)
        assertFalse("Expired account session must NEVER unlock local vault", keyManager.isProfileUnlocked(reg.profileId))
        assertNotNull("Expired account session must NEVER delete local vault", db.profileDao().getProfileById(reg.profileId))
    }

    // 11. Email-change OTP success, failure, rate limit, offline, same email, refresh, and cancellation
    @Test
    fun test11_emailChangeOtp_andAccountRefresh_behaveHonestAndSafe() = runBlocking {
        val api = FakeAccountApiClient()
        val store = InMemorySessionStore()
        var clock = 1_700_000_000L
        val repo = SupabaseAuthRepository(validSupabaseConfig, api, store, nowEpochSeconds = { clock })

        assertTrue(repo.verifyOtp("initial@example.com", "123456", AuthOtpMode.LOGIN) is AuthResult.Success)

        // Same email rejected
        val same = repo.requestEmailChange("initial@example.com")
        assertTrue(same is AuthResult.Failure)
        assertEquals(AuthErrorKind.INVALID_EMAIL, (same as AuthResult.Failure).error.kind)

        // Requesting email change must NOT mutate stored email prior to OTP confirmation
        val req = repo.requestEmailChange("updated@example.com")
        assertTrue(req is AuthResult.Success)
        assertEquals("initial@example.com", repo.currentUser?.email)
        assertEquals("initial@example.com", store.load()?.user?.email)

        // Immediate resend blocked by cooldown (rate limit)
        val cooldownBlocked = repo.requestEmailChange("updated@example.com")
        assertTrue(cooldownBlocked is AuthResult.Failure)
        assertEquals(AuthErrorKind.RATE_LIMITED, (cooldownBlocked as AuthResult.Failure).error.kind)

        // Expired/invalid OTP keeps original email untouched
        api.verifyEmailChangeHandler = { _, _ ->
            AuthResult.Failure(AuthError(AuthErrorKind.EXPIRED_OTP, "Verification code expired."))
        }
        val badOtp = repo.verifyEmailChangeOtp("updated@example.com", "111111")
        assertTrue(badOtp is AuthResult.Failure)
        assertEquals(AuthErrorKind.EXPIRED_OTP, (badOtp as AuthResult.Failure).error.kind)
        assertEquals("initial@example.com", repo.currentUser?.email)

        // Cancellation propagates cleanly without mutating email
        api.verifyEmailChangeHandler = { _, _ -> throw CancellationException("User cancelled") }
        var sawCancel = false
        try {
            repo.verifyEmailChangeOtp("updated@example.com", "222222")
        } catch (_: CancellationException) {
            sawCancel = true
        }
        assertTrue(sawCancel)
        assertEquals("initial@example.com", repo.currentUser?.email)

        // Valid OTP confirms and persists updated verified email
        api.verifyEmailChangeHandler = { newEmail, _ ->
            val u = AuthAccountUser("usr_m9", newEmail, true, "2026-12-21T05:05:00Z")
            AuthResult.Success(AuthSession("acc_confirmed", "ref_confirmed", 1_900_000_000L, u))
        }
        val confirmed = repo.verifyEmailChangeOtp("updated@example.com", "654321")
        assertTrue(confirmed is AuthResult.Success)
        assertEquals("updated@example.com", repo.currentUser?.email)
        assertEquals("updated@example.com", store.load()?.user?.email)

        // Offline refresh preserves cached authenticated state with isOffline = true
        api.fetchUserHandler = { AuthResult.Failure(AuthError(AuthErrorKind.NETWORK_UNAVAILABLE, "No connection")) }
        val offlineRefresh = repo.refreshAccountInfo()
        assertTrue(offlineRefresh is AuthResult.Failure)
        val state = repo.currentSessionState as AccountSessionState.Authenticated
        assertTrue(state.isOffline)
        assertEquals("updated@example.com", state.user.email)
    }

    // 12. Existing recovery & backup cascade isolation
    @Test
    fun test12_recoveryAndBackupIsolation_afterRenameAndSiblingDelete() = runBlocking {
        val regA = authRepo.registerProfile(sampleDetails("Survivor", "One"), "111111".toCharArray()).getOrThrow()
        assertTrue(authRepo.renameProfile(regA.profileId, "Renamed", "Survivor").isSuccess)
        db.backupStateDao().upsert(BackupStateEntity(profileId = regA.profileId, schedule = "DAILY", status = "IDLE", updatedAtMillis = 100L))
        db.backupStateDao().recordPendingRemoteUpload(PendingRemoteUploadEntity("bk_a", "remote_a", regA.profileId, 100L))
        keyManager.lockAll()

        val regB = authRepo.registerProfile(sampleDetails("Temp", "Two"), "222222".toCharArray()).getOrThrow()
        db.backupStateDao().upsert(BackupStateEntity(profileId = regB.profileId, schedule = "WEEKLY", status = "IDLE", updatedAtMillis = 200L))
        db.backupStateDao().recordPendingRemoteUpload(PendingRemoteUploadEntity("bk_b", "remote_b", regB.profileId, 200L))

        assertTrue(docRepo.deleteProfileWithReport(regB.profileId) is ProfileDeletionResult.Success)

        // Profile B backup rows cascaded; Profile A backup rows untouched.
        assertNull(db.backupStateDao().getByProfile(regB.profileId))
        assertTrue(db.backupStateDao().getPendingRemoteUploadsForProfile(regB.profileId).isEmpty())
        assertNotNull(db.backupStateDao().getByProfile(regA.profileId))
        assertEquals(1, db.backupStateDao().getPendingRemoteUploadsForProfile(regA.profileId).size)

        // Recovery key still unlocks renamed Profile A.
        val recoveredDek = authRepo.unwrapDekForRecovery(regA.profileId, regA.formattedRecoveryKey).getOrThrow()
        assertTrue(authRepo.completeRecoveryWithNewSecret(regA.profileId, recoveredDek, ProfileSecurityMethod.PIN, "909090".toCharArray()).isSuccess)
        recoveredDek.fill(0)
        keyManager.lockAll()
        assertTrue(authRepo.unlockWithSecret(regA.profileId, "909090".toCharArray()) is LocalUnlockResult.Unlocked)
        assertEquals("Renamed Survivor", requireNotNull(authRepo.getDecryptedProfileDetails(regA.profileId).getOrThrow()).fullName)
    }

    // 13. Room database migrations 3 -> 4 -> 5 preserve profile, document, and credential data
    @Test
    fun test13_roomMigrations3To4To5_preserveEncryptedProfilesAndRecords() = runBlocking {
        val migDbFile = File(tempRoot, "mig_m9_3_5.db")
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
            execSQL("INSERT INTO profiles VALUES ('p_m9', 'Plain Name', '', 1, 1000, 2000, 'enc_meta_blob', 'PIN', 'pin_env', 'rec_env', NULL, 0, 1, 0, 0, 30)")
            execSQL("INSERT INTO documents VALUES ('d_m9', 'p_m9', 'doc_meta', 'doc.enc', 1000, 2000, 1)")
            execSQL("INSERT INTO credentials VALUES ('c_m9', 'p_m9', 'cred_blob', 1000, 2000, 1)")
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
            val profile = requireNotNull(upgraded.profileDao().getProfileById("p_m9"))
            assertTrue(profile.displayLabel.matches(Regex("^Vault #[A-F0-9]{4}$")))
            assertEquals("enc_meta_blob", profile.encryptedProfileInfoBase64)
            assertEquals(1, upgraded.documentDao().getDocumentsForProfile("p_m9").size)
            assertEquals(1, upgraded.credentialDao().getCredentialsForProfile("p_m9").size)
            assertTrue(upgraded.backupStateDao().getAll().isEmpty())
        } finally {
            upgraded.close()
        }
    }
}
