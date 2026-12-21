package com.example.domain.auth

/**
 * Clean integration boundaries separating UI screens from future backend authentication,
 * profile directory retrieval, cryptographic unlock, and recovery services.
 *
 * Milestone 2 deliberately provides unconfigured stubs that report honest development-mode
 * statuses — never fake OTP delivery, fake verification, fake encryption, or invented profiles.
 */
enum class ProfileSecurityMethod {
    PIN,
    PASSWORD
}

data class VaultProfileItem(
    val id: String,
    val displayName: String,
    val initials: String,
    val lastAccessedLabel: String?,
    val securityMethod: ProfileSecurityMethod
)

sealed interface OtpDispatchResult {
    data object Dispatched : OtpDispatchResult
    data class NotConfigured(val message: String) : OtpDispatchResult
    data class Failure(val message: String) : OtpDispatchResult
}

sealed interface OtpVerifyResult {
    data object Verified : OtpVerifyResult
    data class NotConfigured(val message: String) : OtpVerifyResult
    data class InvalidCode(val message: String) : OtpVerifyResult
}

sealed interface ProfileLoadResult {
    data class Loaded(val profiles: List<VaultProfileItem>) : ProfileLoadResult
    data class NotConfigured(val message: String) : ProfileLoadResult
    data class Failure(val message: String) : ProfileLoadResult
}

sealed interface UnlockAttemptResult {
    data object Unlocked : UnlockAttemptResult
    data class NotConfigured(val message: String) : UnlockAttemptResult
    data class Rejected(val message: String) : UnlockAttemptResult
}

sealed interface RecoveryAttemptResult {
    data object Accepted : RecoveryAttemptResult
    data class NotConfigured(val message: String) : RecoveryAttemptResult
    data class Rejected(val message: String) : RecoveryAttemptResult
}

interface AuthBackendContract {
    suspend fun requestEmailOtp(email: String): OtpDispatchResult
    suspend fun verifyEmailOtp(email: String, code: String): OtpVerifyResult
}

interface ProfileDirectoryContract {
    suspend fun fetchProfiles(): ProfileLoadResult
}

interface VaultUnlockContract {
    suspend fun unlockProfile(
        profileId: String,
        method: ProfileSecurityMethod,
        secret: String
    ): UnlockAttemptResult

    suspend fun attemptRecovery(recoveryKeyInput: String): RecoveryAttemptResult
}

/**
 * Legacy Milestone 2 stub kept only for compatibility with profileDirectory/vaultUnlock contracts.
 * Email OTP account authentication is now implemented by [com.example.auth.SupabaseAuthRepository].
 */
class UnconfiguredAuthBackend : AuthBackendContract, ProfileDirectoryContract, VaultUnlockContract {
    override suspend fun requestEmailOtp(email: String): OtpDispatchResult =
        OtpDispatchResult.NotConfigured(
            "Email verification backend is not connected in this UI milestone. No OTP was sent."
        )

    override suspend fun verifyEmailOtp(email: String, code: String): OtpVerifyResult =
        OtpVerifyResult.NotConfigured(
            "Verification backend is not configured yet. OTP validation is disabled until the backend milestone."
        )

    override suspend fun fetchProfiles(): ProfileLoadResult =
        ProfileLoadResult.NotConfigured(
            "Backend profile retrieval is not connected yet. Real profiles will appear here after authentication is integrated."
        )

    override suspend fun unlockProfile(
        profileId: String,
        method: ProfileSecurityMethod,
        secret: String
    ): UnlockAttemptResult =
        UnlockAttemptResult.NotConfigured(
            "Cryptographic unlock is not connected yet. PIN and password verification will be enabled in the security milestone."
        )

    override suspend fun attemptRecovery(recoveryKeyInput: String): RecoveryAttemptResult =
        RecoveryAttemptResult.NotConfigured(
            "Recovery verification is not connected yet. Key-based vault restoration will be implemented in the security milestone."
        )
}
