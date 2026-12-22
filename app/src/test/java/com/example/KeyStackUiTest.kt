package com.example

import android.content.Context
import android.net.Uri
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.data.local.KeyStackDatabase
import com.example.domain.validation.FormValidators
import com.example.domain.validation.PasswordStrength
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentType
import com.example.domain.vault.EncryptedCredentialRepository
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.domain.vault.PickedDocumentDraft
import com.example.domain.vault.VaultDocument
import com.example.navigation.AppNavigation
import com.example.security.JceMasterKeyCipher
import com.example.security.ProfileKeyManager
import com.example.auth.AccountSessionState
import com.example.auth.AuthAccountUser
import com.example.auth.AuthOtpMode
import com.example.auth.AuthRepository
import com.example.auth.AuthResult
import com.example.auth.OtpRequestOutcome
import com.example.auth.SessionRestoreResult
import com.example.auth.SupabaseAuthConfig
import com.example.ui.theme.AppThemeMode
import com.example.ui.theme.KeyStackTheme
import com.example.viewmodel.AuthViewModel
import com.example.viewmodel.RegistrationViewModel
import com.example.viewmodel.VaultViewModel
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Calendar
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w412dp-h915dp-xxhdpi")
class KeyStackUiTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    private var testDb: KeyStackDatabase? = null
    private var testDir: File? = null

    @After
    fun cleanup() {
        runCatching { testDb?.close() }
        runCatching { testDir?.deleteRecursively() }
    }

    private fun createTestVaultViewModel(): VaultViewModel {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val root = File(context.cacheDir, "ui_vault_${System.nanoTime()}").apply { mkdirs() }
        testDir = root
        val db = Room.inMemoryDatabaseBuilder(context, KeyStackDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        testDb = db
        val keyManager = ProfileKeyManager(db.profileDao(), JceMasterKeyCipher())
        val authRepo = com.example.domain.auth.ProfileAuthRepository(
            profileDao = db.profileDao(),
            keyManager = keyManager,
            kdfIterations = com.example.security.ProfileKeyEnvelopes.MIN_ACCEPTED_PBKDF2_ITERATIONS
        )
        val repo = EncryptedDocumentRepository(
            profileDao = db.profileDao(),
            documentDao = db.documentDao(),
            keyManager = keyManager,
            vaultRootDir = File(root, "encrypted_vault"),
            viewerCacheDir = File(root, "secure_viewer_cache"),
            onDeleteBiometricKey = { com.example.security.BiometricKeyDeletionResult.AlreadyAbsent },
            journalDirectorySyncer = {}
        )
        val credRepo = EncryptedCredentialRepository(
            credentialDao = db.credentialDao(),
            keyManager = keyManager
        )
        return VaultViewModel(repo, credRepo, authRepo, keyManager)
    }

    @Test
    fun appThemeMode_parsesStorageKeysAndDefaultsToDark() {
        assertEquals(AppThemeMode.DARK, AppThemeMode.fromStorageKey("dark"))
        assertEquals(AppThemeMode.LIGHT, AppThemeMode.fromStorageKey("light"))
        assertEquals(AppThemeMode.SYSTEM, AppThemeMode.fromStorageKey("system"))
        assertEquals(AppThemeMode.DARK, AppThemeMode.fromStorageKey(null))
        assertEquals(AppThemeMode.DARK, AppThemeMode.fromStorageKey("unknown"))
    }

    @Test
    fun vaultDocument_masksSensitiveNumbersForListDisplay() {
        val doc = VaultDocument(
            name = "My Passport",
            category = DocumentCategory.IDENTITY,
            type = DocumentType.PASSPORT,
            documentNumber = "Z8492019"
        )
        assertEquals("•••• 2019", doc.maskedDocumentNumber())
        assertEquals("••••", doc.copy(documentNumber = "123").maskedDocumentNumber())
        assertEquals("", doc.copy(documentNumber = "").maskedDocumentNumber())
    }

    @Test
    fun formValidators_validateRegistrationLoginAndRecoveryInputs() {
        assertNotNull(FormValidators.validateName("", "First name"))
        assertNotNull(FormValidators.validateName("A1", "First name"))
        assertNull(FormValidators.validateName("Aarav", "First name"))

        assertNotNull(FormValidators.validateGender(""))
        assertNull(FormValidators.validateGender("Male"))

        val validDob = Calendar.getInstance().apply { set(1998, Calendar.MAY, 12) }.timeInMillis
        val futureDob = Calendar.getInstance().apply { add(Calendar.YEAR, 2) }.timeInMillis
        assertNull(FormValidators.validateDateOfBirth(validDob))
        assertNotNull(FormValidators.validateDateOfBirth(futureDob))

        assertEquals("+91", FormValidators.defaultCountry.dialCode)
        assertNotNull(FormValidators.validateMobile("+91", "12345"))
        assertNull(FormValidators.validateMobile("+91", "9876543210"))

        assertNotNull(FormValidators.validateEmail("not-an-email"))
        assertNull(FormValidators.validateEmail("aarav@example.com"))

        assertNotNull(FormValidators.validatePin("12345"))
        assertNull(FormValidators.validatePin("482910"))

        assertEquals(PasswordStrength.WEAK, FormValidators.evaluatePasswordStrength("abc"))
        assertEquals(PasswordStrength.STRONG, FormValidators.evaluatePasswordStrength("KeyStack#2026"))
        assertNotNull(FormValidators.validatePassword("short1"))
        assertNull(FormValidators.validatePassword("VaultKey2026"))

        assertNotNull(FormValidators.validateOtp("123"))
        assertNull(FormValidators.validateOtp("123456"))

        assertNotNull(FormValidators.validateRecoveryInput("short"))
        assertNull(FormValidators.validateRecoveryInput("ABCD-EFGH-IJKL"))
    }

    @Test
    fun milestone4Flow_registrationToDashboardEncryptedSaveListDetailsCredentialsAndProfile() {
        val regViewModel = RegistrationViewModel()
        val authViewModel = createFakeAuthViewModel()
        val vaultViewModel = createTestVaultViewModel()
        val validDob = Calendar.getInstance().apply { set(1998, Calendar.MAY, 12) }.timeInMillis
        val sampleFile = File(testDir!!, "passport.pdf").apply {
            writeBytes("PDF_TEST_BYTES".toByteArray(StandardCharsets.UTF_8))
        }

        composeTestRule.setContent {
            KeyStackTheme(themeMode = AppThemeMode.DARK) {
                AppNavigation(
                    themeMode = AppThemeMode.DARK,
                    onSelectThemeMode = {},
                    registrationViewModel = regViewModel,
                    authViewModel = authViewModel,
                    vaultViewModel = vaultViewModel
                )
            }
        }

        advancePastSplash()

        // Account Email OTP registration -> Create local profile flow
        completeEmailOtpRegistration("aarav@example.com")
        regViewModel.onDateOfBirthSelected(validDob)
        composeTestRule.onNodeWithTag("reg_first_name_input").performScrollTo().performTextInput("Aarav")
        composeTestRule.onNodeWithTag("reg_last_name_input").performScrollTo().performTextInput("Mehta")
        composeTestRule.onNodeWithTag("reg_gender_selector").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Male").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("reg_mobile_input").performScrollTo().performTextInput("9876543210")
        composeTestRule.onNodeWithTag("reg_profile_continue_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()

        regViewModel.onSecretInputChange("482910")
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("security_setup_continue_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        regViewModel.onConfirmInputChange("482910")
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("security_confirm_continue_button").performScrollTo().performClick()
        waitForTag("recovery_skip_button")
        composeTestRule.onNodeWithTag("recovery_skip_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Skip Anyway").performClick()
        composeTestRule.waitForIdle()

        assertTrue(regViewModel.secretInput.value.isEmpty())
        assertTrue(regViewModel.confirmInput.value.isEmpty())

        composeTestRule.onNodeWithTag("reg_success_continue_button").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("first_doc_later_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()

        // Dashboard shows honest AES-256-GCM status & empty state
        composeTestRule.onNodeWithText("Hello, Aarav").assertIsDisplayed()
        composeTestRule.onNodeWithText("Encrypted locally · AES-256-GCM").assertIsDisplayed()
        composeTestRule.onNodeWithText("Your vault is waiting.").assertIsDisplayed()

        // Open + sheet -> Add Document
        composeTestRule.onNodeWithTag("nav_quick_add_button").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("sheet_add_document_button").performClick()
        composeTestRule.waitForIdle()

        // Confirm attachment is required
        composeTestRule.onNodeWithTag("add_doc_name_input").performScrollTo().performTextInput("My Passport")
        composeTestRule.onNodeWithTag("add_doc_save_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Please attach a PDF or image before saving.").performScrollTo().assertIsDisplayed()

        // Attach real file and encrypt + save
        vaultViewModel.onFormAttachmentPicked(
            PickedDocumentDraft(
                uri = Uri.fromFile(sampleFile),
                displayName = "passport.pdf",
                mimeType = "application/pdf",
                sizeBytes = sampleFile.length()
            )
        )
        composeTestRule.onNodeWithTag("add_doc_number_input").performScrollTo().performTextInput("Z8492019")
        composeTestRule.onNodeWithTag("add_doc_save_button").performScrollTo().performClick()

        // Wait for async IO encryption + Room insert to navigate to DocumentListScreen
        repeat(30) {
            if (composeTestRule.onAllNodesWithTag("doc_list_search_bar").fetchSemanticsNodes().isNotEmpty()) {
                return@repeat
            }
            composeTestRule.waitForIdle()
            Thread.sleep(50)
        }

        composeTestRule.onNodeWithText("My Passport").assertIsDisplayed()
        composeTestRule.onNodeWithText("PDF").assertIsDisplayed()

        // Open Details -> reveal masked number
        composeTestRule.onNodeWithText("My Passport").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("•••• 2019").performScrollTo().assertIsDisplayed()
        composeTestRule.onNodeWithTag("doc_detail_toggle_number_button").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Z8492019").assertIsDisplayed()

        // Back to Dashboard -> Profile tab
        composeTestRule.onNodeWithContentDescription("Back").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithContentDescription("Back").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("nav_profile_button").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Aarav Mehta").assertIsDisplayed()
        composeTestRule.onNodeWithTag("profile_manage_button").assertIsDisplayed()
    }

    @Test
    fun milestone5Flow_credentialAddMaskedListRevealEditAndDelete() {
        val regViewModel = RegistrationViewModel()
        val authViewModel = createFakeAuthViewModel()
        val vaultViewModel = createTestVaultViewModel()

        composeTestRule.setContent {
            KeyStackTheme(themeMode = AppThemeMode.DARK) {
                AppNavigation(
                    themeMode = AppThemeMode.DARK,
                    onSelectThemeMode = {},
                    registrationViewModel = regViewModel,
                    authViewModel = authViewModel,
                    vaultViewModel = vaultViewModel
                )
            }
        }

        advancePastSplash()

        // Navigate directly into Credentials flow via Account Email OTP -> Create Profile -> Dashboard -> Credentials
        val validDob = Calendar.getInstance().apply { set(1998, Calendar.MAY, 12) }.timeInMillis
        completeEmailOtpRegistration("aarav@example.com")
        regViewModel.onDateOfBirthSelected(validDob)
        composeTestRule.onNodeWithTag("reg_first_name_input").performScrollTo().performTextInput("Aarav")
        composeTestRule.onNodeWithTag("reg_last_name_input").performScrollTo().performTextInput("Mehta")
        composeTestRule.onNodeWithTag("reg_gender_selector").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Male").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("reg_mobile_input").performScrollTo().performTextInput("9876543210")
        composeTestRule.onNodeWithTag("reg_profile_continue_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        regViewModel.onSecretInputChange("482910")
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("security_setup_continue_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        regViewModel.onConfirmInputChange("482910")
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("security_confirm_continue_button").performScrollTo().performClick()
        waitForTag("recovery_skip_button")
        composeTestRule.onNodeWithTag("recovery_skip_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Skip Anyway").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("reg_success_continue_button").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("first_doc_later_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()

        // Open Credentials tab -> empty state -> Add Credential
        composeTestRule.onNodeWithTag("nav_credentials_button").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("No credentials stored yet").assertIsDisplayed()
        composeTestRule.onNodeWithTag("credentials_add_button").performClick()
        composeTestRule.waitForIdle()

        // Fill Bank Account form
        composeTestRule.onNodeWithTag("add_cred_nickname_input").performScrollTo().performTextInput("Primary Checking")
        composeTestRule.onNodeWithTag("add_cred_bank_input").performScrollTo().performTextInput("HDFC Bank")
        composeTestRule.onNodeWithTag("add_cred_account_number_input").performScrollTo().performTextInput("501009994821")
        composeTestRule.onNodeWithTag("add_cred_save_button").performScrollTo().performClick()

        // Wait for async encrypt + Room save -> CredentialsScreen
        repeat(30) {
            if (composeTestRule.onAllNodesWithTag("credentials_search_bar").fetchSemanticsNodes().isNotEmpty() &&
                composeTestRule.onAllNodesWithTag("credentials_add_button").fetchSemanticsNodes().isEmpty()
            ) {
                return@repeat
            }
            composeTestRule.waitForIdle()
            Thread.sleep(50)
        }

        // Masked account number appears in list; full number does NOT
        composeTestRule.onNodeWithText("Primary Checking").assertIsDisplayed()
        composeTestRule.onNodeWithText("•••• 4821").assertIsDisplayed()

        // Open Details -> default masked, eye reveal toggles full value
        composeTestRule.onNodeWithText("Primary Checking").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("cred_field_value_account_number").performScrollTo()
        composeTestRule.onNodeWithText("•••• 4821").assertIsDisplayed()
        composeTestRule.onNodeWithTag("cred_field_toggle_account_number").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("501009994821").assertIsDisplayed()

        // Delete with confirmation
        composeTestRule.onNodeWithTag("cred_detail_delete_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Delete").performClick()
        repeat(30) {
            if (composeTestRule.onAllNodesWithTag("credentials_add_button").fetchSemanticsNodes().isNotEmpty()) {
                return@repeat
            }
            composeTestRule.waitForIdle()
            Thread.sleep(50)
        }
        composeTestRule.onNodeWithText("No credentials stored yet").assertIsDisplayed()
    }

    @Test
    fun loginAndRecoveryFlow_enforcesRealUnlockGatingAndRecoveryScreen() {
        val regViewModel = RegistrationViewModel()
        val authViewModel = createFakeAuthViewModel()
        val vaultViewModel = createTestVaultViewModel()
        var selectedMode = AppThemeMode.DARK
        val validDob = Calendar.getInstance().apply { set(1998, Calendar.MAY, 12) }.timeInMillis

        composeTestRule.setContent {
            KeyStackTheme(themeMode = selectedMode) {
                AppNavigation(
                    themeMode = selectedMode,
                    onSelectThemeMode = { selectedMode = it },
                    registrationViewModel = regViewModel,
                    authViewModel = authViewModel,
                    vaultViewModel = vaultViewModel
                )
            }
        }

        advancePastSplash()

        // Theme toggle still works on Welcome
        composeTestRule.onNodeWithTag("theme_toggle_button").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Appearance").assertIsDisplayed()
        composeTestRule.onNodeWithText("Light").performClick()
        composeTestRule.waitForIdle()
        assertEquals(AppThemeMode.LIGHT, selectedMode)

        // Register a real secured profile after email OTP verification
        completeEmailOtpRegistration("aarav@example.com")
        regViewModel.onDateOfBirthSelected(validDob)
        composeTestRule.onNodeWithTag("reg_first_name_input").performScrollTo().performTextInput("Aarav")
        composeTestRule.onNodeWithTag("reg_last_name_input").performScrollTo().performTextInput("Mehta")
        composeTestRule.onNodeWithTag("reg_gender_selector").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Male").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("reg_mobile_input").performScrollTo().performTextInput("9876543210")
        composeTestRule.onNodeWithTag("reg_profile_continue_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        regViewModel.onSecretInputChange("482910")
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("security_setup_continue_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        regViewModel.onConfirmInputChange("482910")
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("security_confirm_continue_button").performScrollTo().performClick()
        waitForTag("recovery_skip_button")
        composeTestRule.onNodeWithTag("recovery_skip_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Skip Anyway").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("reg_success_continue_button").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("first_doc_later_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()

        // Lock vault -> hard navigation gate redirects immediately to ProfileUnlockScreen
        vaultViewModel.lockNow()
        waitForTag("unlock_submit_button")
        composeTestRule.onNodeWithTag("unlock_submit_button").assertIsDisplayed()

        // Forgot PIN opens real recovery key screen
        composeTestRule.onNodeWithTag("unlock_forgot_button").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("recovery_key_input").assertIsDisplayed()
        composeTestRule.onNodeWithContentDescription("Back").performClick()
        waitForTag("unlock_submit_button")

        // Wrong PIN is rejected and stays locked
        waitForTag("unlock_pin_field")
        composeTestRule.onNodeWithTag("unlock_pin_field").performTextInput("000000")
        composeTestRule.onNodeWithTag("unlock_submit_button").performScrollTo().performClick()
        waitForText("Incorrect PIN or password.")
        composeTestRule.onNodeWithTag("unlock_submit_button").assertIsDisplayed()

        // Correct PIN unlocks and navigates to Dashboard
        composeTestRule.onNodeWithTag("unlock_pin_field").performTextInput("482910")
        composeTestRule.onNodeWithTag("unlock_submit_button").performScrollTo().performClick()
        waitForTag("nav_profile_button")
        composeTestRule.onNodeWithText("Hello, Aarav").assertIsDisplayed()
    }

    private fun waitForText(text: String) {
        repeat(40) {
            if (composeTestRule.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()) {
                return
            }
            composeTestRule.waitForIdle()
            Thread.sleep(50)
        }
    }

    private fun waitForTag(tag: String) {
        repeat(40) {
            if (composeTestRule.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()) {
                return
            }
            composeTestRule.waitForIdle()
            Thread.sleep(50)
        }
    }

    private fun advancePastSplash() {
        repeat(40) {
            if (composeTestRule.onAllNodesWithTag("welcome_login_button").fetchSemanticsNodes().isNotEmpty()) {
                return
            }
            composeTestRule.mainClock.advanceTimeBy(150)
            composeTestRule.waitForIdle()
        }
    }

    private fun createFakeAuthViewModel(): AuthViewModel {
        val fakeRepo = object : AuthRepository {
            override val isConfigured: Boolean = true
            override var currentUser: AuthAccountUser? = null
            override var currentSessionState: AccountSessionState = AccountSessionState.SignedOut

            override suspend fun requestOtp(
                email: String,
                mode: AuthOtpMode,
                termsAccepted: Boolean
            ): AuthResult<OtpRequestOutcome> = AuthResult.Success(
                OtpRequestOutcome(
                    maskedEmail = SupabaseAuthConfig.maskEmail(email),
                    cooldownSeconds = 60,
                    mode = mode
                )
            )

            override suspend fun verifyOtp(
                email: String,
                code: String,
                mode: AuthOtpMode
            ): AuthResult<AuthAccountUser> {
                val user = AuthAccountUser("user_test_1", email, emailVerified = true, "2026-12-21T00:00:00Z")
                currentUser = user
                currentSessionState = AccountSessionState.Authenticated(user)
                return AuthResult.Success(user)
            }

            override suspend fun restoreSession(): SessionRestoreResult = SessionRestoreResult.NoSession
            override suspend fun refreshSession(): AuthResult<AuthAccountUser> =
                AuthResult.Success(currentUser ?: AuthAccountUser("user_test_1", "aarav@example.com", true))
            override suspend fun signOut(): AuthResult<Unit> {
                currentUser = null
                currentSessionState = AccountSessionState.SignedOut
                return AuthResult.Success(Unit)
            }
            override fun clearTransientErrors() = Unit
        }
        return AuthViewModel(fakeRepo)
    }

    private fun completeEmailOtpRegistration(email: String) {
        composeTestRule.onNodeWithTag("welcome_register_button").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("register_email_input").performScrollTo().performTextInput(email)
        composeTestRule.onNodeWithTag("register_terms_checkbox").performScrollTo().performClick()
        composeTestRule.onNodeWithTag("register_send_code_button").performScrollTo().performClick()
        waitForTag("otp_box_0")
        "123456".forEachIndexed { idx, ch ->
            composeTestRule.onNodeWithTag("otp_box_$idx").performTextInput(ch.toString())
        }
        composeTestRule.onNodeWithTag("otp_verify_button").performScrollTo().performClick()
        waitForTag("reg_first_name_input")
    }
}
