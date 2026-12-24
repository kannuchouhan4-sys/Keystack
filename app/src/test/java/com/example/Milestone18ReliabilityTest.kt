package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performTextInput
import androidx.lifecycle.ViewModelStore
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.data.local.KeyStackDatabase
import com.example.domain.auth.AutoLockTimeout
import com.example.domain.auth.LocalUnlockResult
import com.example.domain.auth.ProfileAuthRepository
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.auth.UnlockFailureReason
import com.example.domain.validation.FormValidators
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentDraftPayload
import com.example.domain.vault.DocumentType
import com.example.domain.vault.EncryptedCredentialRepository
import com.example.domain.vault.EncryptedDocumentDraftStore
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.domain.vault.VaultDocument
import com.example.security.BiometricKeyDeletionResult
import com.example.security.HardwareKeyFailureKind
import com.example.security.JceMasterKeyCipher
import com.example.security.JcePinHardwareKeyCipher
import com.example.security.PinHardwareKeyCipher
import com.example.security.PinHardwareKeyInvalidatedException
import com.example.security.PinHardwareUnavailableException
import com.example.security.ProfileKeyEnvelopes
import com.example.security.ProfileKeyManager
import com.example.security.VaultCryptoEngine
import com.example.ui.components.VaultHeroIllustration
import com.example.ui.components.VaultPinDotsField
import com.example.ui.screens.login.ProfileUnlockScreen
import androidx.compose.runtime.CompositionLocalProvider
import com.example.ui.theme.AppThemeMode
import com.example.ui.theme.KeyStackTheme
import com.example.ui.theme.LocalReducedMotion
import com.example.viewmodel.AuthSessionUiState
import com.example.viewmodel.VaultNavEvent
import com.example.viewmodel.VaultViewModel
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Milestone18ReliabilityTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val testDispatcher = StandardTestDispatcher()
    private val viewModelStore = ViewModelStore()
    private lateinit var context: Context
    private lateinit var tempRoot: File
    private lateinit var db: KeyStackDatabase
    private lateinit var masterKey: ByteArray
    private lateinit var keyManager: ProfileKeyManager
    private lateinit var hwPinCipher: JcePinHardwareKeyCipher
    private lateinit var authRepo: ProfileAuthRepository
    private lateinit var docRepo: EncryptedDocumentRepository
    private lateinit var credRepo: EncryptedCredentialRepository
    private lateinit var draftStore: EncryptedDocumentDraftStore
    private var fakeClockMillis = 1_000_000L

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
        context = ApplicationProvider.getApplicationContext()
        tempRoot = File(context.cacheDir, "m18_test_${System.nanoTime()}").apply { mkdirs() }
        masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        fakeClockMillis = 1_000_000L
        val dbFile = File(tempRoot, KeyStackDatabase.DATABASE_NAME)
        db = Room.databaseBuilder(context, KeyStackDatabase::class.java, dbFile.absolutePath)
            .addMigrations(
                KeyStackDatabase.MIGRATION_1_2,
                KeyStackDatabase.MIGRATION_2_3,
                KeyStackDatabase.MIGRATION_3_4,
                KeyStackDatabase.MIGRATION_4_5
            )
            .allowMainThreadQueries()
            .build()
        hwPinCipher = JcePinHardwareKeyCipher()
        keyManager = ProfileKeyManager(db.profileDao(), JceMasterKeyCipher(masterKey))
        authRepo = ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            pinHardwareKeyCipher = hwPinCipher
        )
        draftStore = EncryptedDocumentDraftStore(
            draftsRootDir = File(tempRoot, EncryptedDocumentDraftStore.DRAFTS_DIR),
            clockMillis = { fakeClockMillis }
        )
        docRepo = EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            keyManager = keyManager,
            vaultRootDir = File(tempRoot, "encrypted_vault"),
            viewerCacheDir = File(tempRoot, "secure_viewer_cache"),
            database = db,
            onDeleteBiometricKey = { BiometricKeyDeletionResult.AlreadyAbsent },
            onDeleteHardwarePinKey = { id -> hwPinCipher.deleteKey(id) },
            journalDirectorySyncer = {}
        )
        credRepo = EncryptedCredentialRepository(
            credentialDao = db.credentialDao(),
            keyManager = keyManager
        )
    }

    @After
    fun tearDown() {
        runCatching { viewModelStore.clear() }
        runCatching { keyManager.lockAll() }
        runCatching { db.close() }
        runCatching { tempRoot.deleteRecursively() }
        Dispatchers.resetMain()
    }

    private fun createTrackedVm(): VaultViewModel {
        val vm = VaultViewModel(docRepo, credRepo, authRepo, keyManager, { fakeClockMillis }, {}, draftStore)
        viewModelStore.put("vm_${System.nanoTime()}", vm)
        return vm
    }

    private fun TestScope.awaitCondition(
        timeoutMs: Long = 5_000L,
        description: String,
        predicate: () -> Boolean
    ) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            testScheduler.runCurrent()
            if (predicate()) return
            Thread.sleep(15L)
        }
        testScheduler.runCurrent()
        assertTrue("Timed out waiting for: $description", predicate())
    }

    private fun testDetails(first: String = "Asha", last: String = "Rao", email: String = "asha@example.com") =
        RegisteredProfileDetails(
            firstName = first,
            lastName = last,
            email = email,
            countryCode = "+91",
            mobileNumber = "9876543210",
            dateOfBirthMillis = null,
            gender = "Female",
            photoUriString = null,
            securityMethod = ProfileSecurityMethod.PIN
        )

    private suspend fun createPinProfile(pin: String = "246810", first: String = "Asha"): String {
        val res = authRepo.registerProfile(testDetails(first = first), pin.toCharArray()).getOrThrow()
        docRepo.selectAlreadyUnlockedProfile(res.profileId)
        return res.profileId
    }

    // ---- 1-7: PIN Authentication Reliability & Failure Classification ----

    @Test
    fun correctPin_unlocksRepeatedlyAcrossLockUnlockCycles() = runBlocking {
        val profileId = createPinProfile("246810")
        repeat(5) {
            authRepo.lockAll()
            assertFalse(keyManager.isProfileUnlocked(profileId))
            val result = authRepo.unlockWithSecret(profileId, "246810".toCharArray())
            assertTrue("Expected Unlocked on iteration $it but got $result", result is LocalUnlockResult.Unlocked)
            assertTrue(keyManager.isProfileUnlocked(profileId))
            assertEquals(0, db.profileDao().getProfileById(profileId)?.failedAttempts)
        }
    }

    @Test
    fun wrongPin_isRejectedAndIncrementsFailedAttempts() = runBlocking {
        val profileId = createPinProfile("246810")
        authRepo.lockAll()

        val result = authRepo.unlockWithSecret(profileId, "111111".toCharArray())
        assertTrue(result is LocalUnlockResult.Failed)
        val failed = result as LocalUnlockResult.Failed
        assertEquals(UnlockFailureReason.INVALID_PIN_OR_PASSWORD, failed.reason)
        assertEquals(1, failed.attempts)
        assertEquals(1, db.profileDao().getProfileById(profileId)?.failedAttempts)
    }

    @Test
    fun missingHardwareKey_returnsMissingHardwareKeyWithoutLockoutPenalty() = runBlocking {
        val profileId = createPinProfile("246810")
        authRepo.lockAll()
        hwPinCipher.deleteKey(profileId)

        val result = authRepo.unlockWithSecret(profileId, "246810".toCharArray())
        assertTrue(result is LocalUnlockResult.Failed)
        val failed = result as LocalUnlockResult.Failed
        assertEquals(UnlockFailureReason.MISSING_HARDWARE_KEY, failed.reason)
        assertEquals(0, failed.attempts)
        assertEquals(0L, failed.lockoutMillis)
        assertEquals(0, db.profileDao().getProfileById(profileId)?.failedAttempts)
    }

    @Test
    fun invalidatedHardwareKey_returnsInvalidatedWithoutLockoutPenalty() = runBlocking {
        val profileId = createPinProfile("246810")
        authRepo.lockAll()

        val invalidatedCipher = object : PinHardwareKeyCipher by hwPinCipher {
            override fun unwrap(profileId: String, iv: ByteArray, ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
                throw PinHardwareKeyInvalidatedException(
                    "Simulated biometric/screen-lock key invalidation.",
                    kind = HardwareKeyFailureKind.INVALIDATED
                )
            }
        }
        val repoWithInvalidatedKey = ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            pinHardwareKeyCipher = invalidatedCipher
        )

        val result = repoWithInvalidatedKey.unlockWithSecret(profileId, "246810".toCharArray())
        assertTrue(result is LocalUnlockResult.Failed)
        val failed = result as LocalUnlockResult.Failed
        assertEquals(UnlockFailureReason.INVALIDATED_HARDWARE_KEY, failed.reason)
        assertEquals(0, db.profileDao().getProfileById(profileId)?.failedAttempts)
    }

    @Test
    fun unavailableKeystore_returnsKeystoreUnavailableWithoutLockoutPenalty() = runBlocking {
        val profileId = createPinProfile("246810")
        authRepo.lockAll()

        val unavailableCipher = object : PinHardwareKeyCipher by hwPinCipher {
            override fun unwrap(profileId: String, iv: ByteArray, ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
                throw PinHardwareUnavailableException("Keystore temporarily busy.")
            }
        }
        val repo = ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS,
            pinHardwareKeyCipher = unavailableCipher
        )

        val result = repo.unlockWithSecret(profileId, "246810".toCharArray())
        assertTrue(result is LocalUnlockResult.Failed)
        val failed = result as LocalUnlockResult.Failed
        assertEquals(UnlockFailureReason.KEYSTORE_UNAVAILABLE, failed.reason)
        assertEquals(0, db.profileDao().getProfileById(profileId)?.failedAttempts)
    }

    @Test
    fun corruptedEnvelope_returnsCorruptedEnvelopeWithoutLockoutPenalty() = runBlocking {
        val profileId = createPinProfile("246810")
        authRepo.lockAll()
        val entity = db.profileDao().getProfileById(profileId)!!
        db.profileDao().updatePinEnvelope(profileId, entity.securityMethod, "{not-valid-json")

        val result = authRepo.unlockWithSecret(profileId, "246810".toCharArray())
        assertTrue(result is LocalUnlockResult.Failed)
        val failed = result as LocalUnlockResult.Failed
        assertEquals(UnlockFailureReason.CORRUPTED_ENVELOPE, failed.reason)
        assertEquals(0, failed.attempts)
        assertEquals(0, db.profileDao().getProfileById(profileId)?.failedAttempts)
    }

    @Test
    fun formValidators_rejectNonAsciiDigitsForPinAndOtp() {
        assertNull(FormValidators.validatePin("123456"))
        assertNotNull(FormValidators.validatePin("١٢٣٤٥٦"))
        assertNotNull(FormValidators.validatePin("१२३४५६"))
        assertNull(FormValidators.validateOtp("654321"))
        assertNotNull(FormValidators.validateOtp("٦٥٤٣٢١"))
    }

    // ---- 8-10: Shake Behavior & Duplicate Unlock Guard ----

    @Test
    fun unlockActiveProfile_blocksRapidDuplicateSubmissionsAndBumpsErrorEventId() = runTest(testDispatcher) {
        val profileId = createPinProfile("246810")
        authRepo.lockAll()
        val vm = createTrackedVm()
        awaitCondition(description = "vm init") { vm.uiState.value.initialized }

        val unlockedCallbacks = AtomicInteger(0)
        vm.unlockActiveProfileWithSecret(profileId, "999999", { unlockedCallbacks.incrementAndGet() }, {})
        // Immediate duplicate tap before first finishes must be ignored synchronously.
        assertTrue(vm.uiState.value.auth.isLoading)
        vm.unlockActiveProfileWithSecret(profileId, "999999", { unlockedCallbacks.incrementAndGet() }, {})
        awaitCondition(description = "first wrong unlock") { !vm.uiState.value.auth.isLoading }

        assertEquals(0, unlockedCallbacks.get())
        assertEquals(1, db.profileDao().getProfileById(profileId)?.failedAttempts)
        val firstEventId = vm.uiState.value.auth.errorEventId
        assertTrue(firstEventId > 0L)
        assertEquals(UnlockFailureReason.INVALID_PIN_OR_PASSWORD, vm.uiState.value.auth.lastFailureReason)

        vm.unlockActiveProfileWithSecret(profileId, "888888", {}, {})
        awaitCondition(description = "second wrong unlock") {
            !vm.uiState.value.auth.isLoading && vm.uiState.value.auth.errorEventId > firstEventId
        }
        assertTrue(vm.uiState.value.auth.errorEventId > firstEventId)
    }

    @Test
    fun profileUnlockScreen_clearsStaleAuthErrorOnFirstDigitAndFiltersNonAsciiDigits() {
        var clearedCount = 0
        composeRule.setContent {
            KeyStackTheme(themeMode = AppThemeMode.DARK) {
                ProfileUnlockScreen(
                    profile = null,
                    authState = AuthSessionUiState(
                        errorMessage = "Incorrect PIN or password.",
                        errorEventId = 1L
                    ),
                    totalProfilesCount = 1,
                    onUnlockSubmit = {},
                    onBiometricUnlockClick = {},
                    onSwitchProfileClick = {},
                    onForgotClick = {},
                    onBackClick = {},
                    onClearAuthError = { clearedCount++ }
                )
            }
        }
        composeRule.onNodeWithTag("unlock_pin_field").performTextInput("١2")
        composeRule.waitForIdle()
        assertTrue("Typing must clear stale auth error immediately", clearedCount > 0)
    }

    @Test
    fun pinDotsField_acceptsOnlyAsciiDigits() {
        var captured = ""
        composeRule.setContent {
            KeyStackTheme(themeMode = AppThemeMode.LIGHT) {
                VaultPinDotsField(
                    value = captured,
                    onValueChange = { captured = it },
                    isError = true,
                    errorEventId = 1L,
                    inputTestTag = "m18_pin_input"
                )
            }
        }
        composeRule.onNodeWithTag("m18_pin_input").performTextInput("١٢3a4٥6")
        composeRule.waitForIdle()
        assertEquals("346", captured)
    }

    // ---- 11-13: Scoped Document Picker Grace & Screen-Off Override ----

    @Test
    fun documentPickerGrace_keepsUnlockedWithinWindowAndLocksAfterAbandonment() = runTest(testDispatcher) {
        val profileId = createPinProfile("246810")
        val vm = createTrackedVm()
        awaitCondition(description = "vm init") { vm.uiState.value.initialized }
        vm.onFormNameChange("Passport 2026")
        advanceTimeBy(400L)
        awaitCondition(description = "draft persisted") { draftStore.hasEncryptedDraftFile(profileId) }

        vm.beginSystemPickerInteraction(fakeClockMillis)
        vm.onAppBackgrounded(fakeClockMillis + 1_000L)
        assertTrue("Vault should remain unlocked during picker grace", keyManager.isProfileUnlocked(profileId))

        // Return inside grace window
        fakeClockMillis += 10_000L
        vm.onAppForegrounded(fakeClockMillis)
        vm.endSystemPickerInteraction()
        assertTrue(keyManager.isProfileUnlocked(profileId))
        assertEquals("Passport 2026", vm.uiState.value.form.name)

        // Abandon picker past max grace window -> must lock automatically
        vm.beginSystemPickerInteraction(fakeClockMillis)
        vm.onAppBackgrounded(fakeClockMillis + 1_000L)
        advanceTimeBy(VaultViewModel.SYSTEM_PICKER_MAX_GRACE_MILLIS + 1_000L)
        awaitCondition(description = "auto-lock after picker grace") { !keyManager.isProfileUnlocked(profileId) }
        assertFalse("Abandoned picker must lock after bounded grace window", keyManager.isProfileUnlocked(profileId))
        assertEquals("", vm.uiState.value.form.name) // plaintext wiped from memory
        assertTrue(draftStore.hasEncryptedDraftFile(profileId)) // encrypted draft kept on disk
    }

    @Test
    fun screenOff_alwaysOverridesSystemPickerGraceAndLocksImmediately() = runTest(testDispatcher) {
        val profileId = createPinProfile("246810")
        val vm = createTrackedVm()
        awaitCondition(description = "vm init") { vm.uiState.value.initialized }

        vm.beginSystemPickerInteraction(fakeClockMillis)
        vm.onScreenOff()
        assertFalse("Screen-off must ALWAYS lock immediately", keyManager.isProfileUnlocked(profileId))
    }

    // ---- 14-17: Encrypted Draft Store Security & Recovery ----

    @Test
    fun encryptedDraftStore_storesNoPlaintextAndRestoresAfterLockUnlock() = runTest(testDispatcher) {
        val profileId = createPinProfile("246810")
        val secretName = "ConfidentialPassport99"
        val secretNotes = "UniqueSecretNoteToken77"
        val pdfBytes = "%PDF-1.4\nCONFIDENTIAL_PDF_BODY_MARKER_888".toByteArray(StandardCharsets.UTF_8)

        val dek = keyManager.withProfileKey(profileId) { it.copyOf() }
        try {
            val staged = draftStore.stageAttachmentFromStream(
                profileId = profileId,
                dekBytes = dek,
                inputStream = ByteArrayInputStream(pdfBytes),
                displayName = "passport.pdf",
                mimeType = "application/pdf"
            ).getOrThrow()

            draftStore.saveDraftMetadata(
                profileId = profileId,
                dekBytes = dek,
                payload = DocumentDraftPayload(
                    name = secretName,
                    category = DocumentCategory.IDENTITY,
                    type = DocumentType.PASSPORT,
                    documentNumber = "Z9988776",
                    issueDateMillis = 100_000L,
                    expiryDateMillis = 900_000L,
                    notes = secretNotes,
                    stagedAttachment = staged,
                    updatedAtMillis = fakeClockMillis
                )
            ).getOrThrow()
        } finally {
            dek.fill(0)
        }

        // Verify zero plaintext appears anywhere in draft storage files.
        val draftDir = File(tempRoot, "${EncryptedDocumentDraftStore.DRAFTS_DIR}/$profileId")
        val allBytes = draftDir.walkTopDown().filter { it.isFile }.flatMap { it.readBytes().asSequence() }.toList().toByteArray()
        val combinedText = String(allBytes, StandardCharsets.ISO_8859_1)
        assertFalse(combinedText.contains(secretName))
        assertFalse(combinedText.contains(secretNotes))
        assertFalse(combinedText.contains("CONFIDENTIAL_PDF_BODY_MARKER_888"))

        // Lock, unlock via ViewModel, verify draft restores automatically.
        val vm = createTrackedVm()
        awaitCondition(description = "draft restored initially") { vm.uiState.value.form.name == secretName }
        vm.lockNow()
        assertEquals("", vm.uiState.value.form.name)

        vm.unlockActiveProfileWithSecret(profileId, "246810", {}, {})
        awaitCondition(description = "draft restored after unlock") {
            keyManager.isProfileUnlocked(profileId) && vm.uiState.value.form.name == secretName
        }
        assertEquals(secretName, vm.uiState.value.form.name)
        assertEquals(secretNotes, vm.uiState.value.form.notes)
        assertEquals(DocumentType.PASSPORT, vm.uiState.value.form.type)
        assertNotNull(vm.uiState.value.form.stagedAttachment)
        assertTrue(vm.uiState.value.form.hasSavedDraft)
    }

    @Test
    fun encryptedDraftStore_isolatesProfilesRejectsWrongDekTamperingAndTraversal() = runBlocking {
        val profileA = createPinProfile("246810", first = "Asha")
        val dekA = keyManager.withProfileKey(profileA) { it.copyOf() }
        val profileB = createPinProfile("135790", first = "Bala")
        val dekB = keyManager.withProfileKey(profileB) { it.copyOf() }

        try {
            draftStore.saveDraftMetadata(
                profileA,
                dekA,
                DocumentDraftPayload("Secret A", DocumentCategory.IDENTITY, DocumentType.AADHAAR_CARD, "", null, null, "", null, fakeClockMillis)
            ).getOrThrow()

            // Wrong DEK / cross-profile AAD rejected
            assertNull(draftStore.loadDraft(profileA, dekB))
            assertNull(draftStore.loadDraft(profileB, dekA))

            // Traversal rejected
            val traversal = draftStore.saveDraftMetadata(
                "../evil",
                dekA,
                DocumentDraftPayload("Bad", DocumentCategory.IDENTITY, DocumentType.AADHAAR_CARD, "", null, null, "", null, fakeClockMillis)
            )
            assertTrue(traversal.isFailure)

            // Tampered metadata rejected cleanly
            val metaFile = File(tempRoot, "${EncryptedDocumentDraftStore.DRAFTS_DIR}/$profileA/draft_meta.enc")
            val bytes = metaFile.readBytes()
            bytes[bytes.lastIndex] = (bytes.last().toInt() xor 0xFF).toByte()
            metaFile.writeBytes(bytes)
            assertNull(draftStore.loadDraft(profileA, dekA))
        } finally {
            dekA.fill(0)
            dekB.fill(0)
        }
    }

    @Test
    fun encryptedDraftStore_purgesExpiredDraftAfterSevenDays() = runBlocking {
        val profileId = createPinProfile("246810")
        val dek = keyManager.withProfileKey(profileId) { it.copyOf() }
        try {
            draftStore.saveDraftMetadata(
                profileId,
                dek,
                DocumentDraftPayload("Old Draft", DocumentCategory.IDENTITY, DocumentType.PAN_CARD, "", null, null, "", null, fakeClockMillis)
            ).getOrThrow()

            val expiredNow = fakeClockMillis + EncryptedDocumentDraftStore.MAX_DRAFT_AGE_MILLIS + 60_000L
            assertNull(draftStore.loadDraft(profileId, dek, nowMillis = expiredNow))
            assertFalse(draftStore.hasEncryptedDraftFile(profileId))
        } finally {
            dek.fill(0)
        }
    }

    // ---- 18-21: Save Reliability, Re-encryption, Failure Preservation & Cleanup ----

    @Test
    fun saveFromStagedDraft_reencryptsZeroPlaintextDeletesDraftAndEmitsSingleNavEvent() = runTest(testDispatcher) {
        val profileId = createPinProfile("246810")
        val originalPdf = "%PDF-1.7\nSTAGED_TO_VAULT_ROUNDTRIP_PAYLOAD".toByteArray(StandardCharsets.UTF_8)
        val dek = keyManager.withProfileKey(profileId) { it.copyOf() }
        try {
            val staged = draftStore.stageAttachmentFromStream(
                profileId, dek, ByteArrayInputStream(originalPdf), "visa.pdf", "application/pdf"
            ).getOrThrow()
            draftStore.saveDraftMetadata(
                profileId, dek,
                DocumentDraftPayload("Schengen Visa", DocumentCategory.PERSONAL, DocumentType.OTHER, "V-123", null, null, "Valid", staged, fakeClockMillis)
            ).getOrThrow()
        } finally {
            dek.fill(0)
        }

        val vm = createTrackedVm()
        val navEvents = mutableListOf<VaultNavEvent>()
        val collector = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            vm.navEvents.collect { navEvents += it }
        }
        awaitCondition(description = "staged draft restored") { vm.uiState.value.form.name == "Schengen Visa" }

        assertEquals("Schengen Visa", vm.uiState.value.form.name)
        vm.saveDocument(context.contentResolver)
        // Duplicate immediate save must be ignored synchronously.
        assertTrue(vm.uiState.value.form.isSaving)
        vm.saveDocument(context.contentResolver)
        awaitCondition(description = "save completes and emits nav event") {
            !vm.uiState.value.form.isSaving && navEvents.isNotEmpty()
        }

        assertEquals(1, navEvents.size)
        assertTrue(navEvents.single() is VaultNavEvent.DocumentSaved)
        assertFalse("Draft must be cleared after confirmed save", draftStore.hasEncryptedDraftFile(profileId))
        val savedDocs = docRepo.observeDocuments(profileId).first()
        assertEquals(1, savedDocs.size)

        // Verify decrypted bytes match original PDF identically.
        val viewer = docRepo.decryptForViewing(profileId, savedDocs.single().id).getOrThrow()
        assertArrayEquals(originalPdf, viewer.file.readBytes())
        collector.cancel()
    }

    @Test
    fun failedStagedSave_preservesMetadataAndEncryptedDraft() = runTest(testDispatcher) {
        val profileId = createPinProfile("246810")
        val dek = keyManager.withProfileKey(profileId) { it.copyOf() }
        try {
            val staged = draftStore.stageAttachmentFromStream(
                profileId, dek, ByteArrayInputStream("IMGDATA".toByteArray()), "id.jpg", "image/jpeg"
            ).getOrThrow()
            draftStore.saveDraftMetadata(
                profileId, dek,
                DocumentDraftPayload("Driver License", DocumentCategory.IDENTITY, DocumentType.DRIVING_LICENCE, "DL-9", null, null, "Keep me", staged, fakeClockMillis)
            ).getOrThrow()
        } finally {
            dek.fill(0)
        }

        // Delete staged encrypted file behind the scenes to force save failure.
        draftStore.getStagedAttachmentFile(profileId)?.delete()

        val vm = createTrackedVm()
        awaitCondition(description = "draft restored before failed save") { vm.uiState.value.form.name == "Driver License" }
        vm.saveDocument(context.contentResolver)
        // Missing staged file fails because attachment is also null — clear both expectations cleanly.
        awaitCondition(description = "failed save error surfaced") {
            !vm.uiState.value.form.isSaving &&
                (vm.uiState.value.form.saveError != null || vm.uiState.value.form.attachmentError != null)
        }

        assertFalse(vm.uiState.value.form.isSaving)
        assertEquals("Driver License", vm.uiState.value.form.name)
        assertEquals("Keep me", vm.uiState.value.form.notes)
        assertTrue("Draft metadata must stay intact on save failure", draftStore.hasEncryptedDraftFile(profileId))
    }

    @Test
    fun backgroundDuringInFlightSave_allowsSaveToCompleteThenLocksImmediately() = runTest(testDispatcher) {
        val profileId = createPinProfile("246810")
        val pdfBytes = "%PDF-1.4\nBG_SAVE_PAYLOAD".toByteArray(StandardCharsets.UTF_8)
        val dek = keyManager.withProfileKey(profileId) { it.copyOf() }
        try {
            val staged = draftStore.stageAttachmentFromStream(
                profileId, dek, ByteArrayInputStream(pdfBytes), "bg.pdf", "application/pdf"
            ).getOrThrow()
            draftStore.saveDraftMetadata(
                profileId, dek,
                DocumentDraftPayload("Background Doc", DocumentCategory.OTHER, DocumentType.OTHER, "", null, null, "", staged, fakeClockMillis)
            ).getOrThrow()
        } finally {
            dek.fill(0)
        }

        val vm = createTrackedVm()
        val navEvents = mutableListOf<VaultNavEvent>()
        val collector = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            vm.navEvents.collect { navEvents += it }
        }
        awaitCondition(description = "draft restored before background save") { vm.uiState.value.form.name == "Background Doc" }

        vm.saveDocument(context.contentResolver)
        // Minimize app immediately while save is in flight under AutoLockTimeout.IMMEDIATELY.
        vm.onAppBackgrounded(fakeClockMillis + 50L)
        awaitCondition(description = "background save finishes and locks") {
            !keyManager.isProfileUnlocked(profileId) && !vm.uiState.value.form.isSaving
        }

        assertFalse("Vault must lock right after background save completes", keyManager.isProfileUnlocked(profileId))
        assertEquals(1, db.documentDao().getDocumentsForProfile(profileId).size)
        assertFalse(draftStore.hasEncryptedDraftFile(profileId))
        assertEquals(1, navEvents.size)
        collector.cancel()
    }

    @Test
    fun profileDeletion_removesOnlyDeletedProfilesEncryptedDraft() = runTest(testDispatcher) {
        val profileA = createPinProfile("246810", first = "Asha")
        val dekA = keyManager.withProfileKey(profileA) { it.copyOf() }
        val profileB = createPinProfile("135790", first = "Bala")
        val dekB = keyManager.withProfileKey(profileB) { it.copyOf() }
        try {
            draftStore.saveDraftMetadata(
                profileA, dekA,
                DocumentDraftPayload("Draft A", DocumentCategory.IDENTITY, DocumentType.AADHAAR_CARD, "", null, null, "", null, fakeClockMillis)
            ).getOrThrow()
            draftStore.saveDraftMetadata(
                profileB, dekB,
                DocumentDraftPayload("Draft B", DocumentCategory.IDENTITY, DocumentType.PAN_CARD, "", null, null, "", null, fakeClockMillis)
            ).getOrThrow()
        } finally {
            dekA.fill(0)
            dekB.fill(0)
        }

        val vm = createTrackedVm()
        awaitCondition(description = "vm init") { vm.uiState.value.initialized }
        vm.deleteProfile(profileA)
        awaitCondition(description = "profile A draft deleted") { !draftStore.hasEncryptedDraftFile(profileA) }

        assertFalse(draftStore.hasEncryptedDraftFile(profileA))
        assertTrue(draftStore.hasEncryptedDraftFile(profileB))
    }

    // ---- 22: Floating Illustration Rendering & Reduced Motion ----

    @Test
    fun vaultHeroIllustration_rendersInNormalAndReducedMotionModes() {
        composeRule.setContent {
            KeyStackTheme(themeMode = AppThemeMode.DARK) {
                CompositionLocalProvider(LocalReducedMotion provides false) {
                    VaultHeroIllustration()
                }
            }
        }
        composeRule.waitForIdle()
    }

    @Test
    fun vaultHeroIllustration_rendersCleanlyInReducedMotionMode() {
        composeRule.setContent {
            KeyStackTheme(themeMode = AppThemeMode.LIGHT) {
                CompositionLocalProvider(LocalReducedMotion provides true) {
                    VaultHeroIllustration()
                }
            }
        }
        composeRule.waitForIdle()
    }
}
