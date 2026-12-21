package com.example.navigation

/**
 * Navigation route constants for KeyStack.
 */
object AppRoutes {
    const val SPLASH = "splash"
    const val WELCOME = "welcome"

    // Registration flow
    const val CREATE_PROFILE = "create_profile"
    const val SECURITY_SETUP = "security_setup"
    const val SECURITY_CONFIRMATION = "security_confirmation"
    const val RECOVERY_INTRO = "recovery_intro"
    const val RECOVERY_KEY_SETUP = "recovery_key_setup"
    const val RECOVERY_KEY_ROTATION = "recovery_key_rotation"
    const val REGISTRATION_SUCCESS = "registration_success"
    const val FIRST_DOCUMENT_INTRO = "first_document_intro"

    // Login & recovery flow
    const val REGISTER_EMAIL = "register_email"
    const val LOGIN_EMAIL = "login_email"
    const val OTP_VERIFICATION = "otp_verification"
    const val PROFILE_SELECTION = "profile_selection"
    const val PROFILE_UNLOCK = "profile_unlock"
    const val SECURITY_MIGRATION = "security_migration"
    const val RECOVERY = "recovery"

    // Main vault & Milestone 3 flows
    const val DASHBOARD = "dashboard"
    const val DOCUMENTS = "documents"
    const val ADD_DOCUMENT = "add_document"
    const val DOCUMENT_DETAILS_ARG = "docId"
    const val DOCUMENT_DETAILS = "document_details/{$DOCUMENT_DETAILS_ARG}"
    const val DOCUMENT_VIEWER = "document_viewer/{$DOCUMENT_DETAILS_ARG}"
    const val CREDENTIALS = "credentials"
    const val ADD_CREDENTIAL = "add_credential"
    const val CREDENTIAL_DETAILS_ARG = "credId"
    const val CREDENTIAL_DETAILS = "credential_details/{$CREDENTIAL_DETAILS_ARG}"
    const val EDIT_CREDENTIAL = "edit_credential/{$CREDENTIAL_DETAILS_ARG}"
    const val PROFILE = "profile"
    const val PROFILE_MANAGEMENT = "profile_management"
    const val ACCOUNT_SETTINGS = "account_settings"
    const val EMAIL_CHANGE = "email_change"
    const val EMAIL_CHANGE_OTP = "email_change_otp"
    const val BACKUP_RECOVERY = "backup_recovery"
    const val BACKUP_RESTORE_NEW_DEVICE = "backup_restore_new_device"

    fun documentDetailsRoute(docId: String): String = "document_details/$docId"
    fun documentViewerRoute(docId: String): String = "document_viewer/$docId"
    fun credentialDetailsRoute(credId: String): String = "credential_details/$credId"
    fun editCredentialRoute(credId: String): String = "edit_credential/$credId"
}
