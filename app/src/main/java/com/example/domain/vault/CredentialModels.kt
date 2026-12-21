package com.example.domain.vault

import java.util.UUID

/**
 * Safe account types for bank account credentials.
 */
enum class BankAccountType(val label: String) {
    SAVINGS("Savings"),
    CURRENT("Current"),
    SALARY("Salary"),
    JOINT("Joint"),
    OTHER("Other")
}

/**
 * Card networks supported for credit and debit card reference entries.
 */
enum class CardNetwork(val label: String) {
    VISA("Visa"),
    MASTERCARD("Mastercard"),
    RUPAY("RuPay"),
    AMEX("American Express"),
    DISCOVER("Discover"),
    OTHER("Other")
}

/**
 * Decrypted domain representation of a KeyStack credential.
 *
 * SECURITY:
 * - Never includes CVV, card PIN, ATM PIN, UPI PIN, or OTP fields.
 * - Held strictly in memory while active screens need it.
 * - Never passed through navigation arguments, saved-state bundles, or logs.
 */
data class VaultCredential(
    val id: String = UUID.randomUUID().toString(),
    val profileId: String = "",
    val category: CredentialCategory,
    // Bank Account fields
    val nickname: String = "",
    val bankName: String = "",
    val accountHolderName: String = "",
    val accountNumber: String = "",
    val ifscCode: String = "",
    val branchName: String = "",
    val accountType: BankAccountType = BankAccountType.SAVINGS,
    // Card fields (Credit & Debit — intentionally NO CVV or PIN)
    val cardholderName: String = "",
    val cardNumber: String = "",
    val cardNetwork: CardNetwork = CardNetwork.VISA,
    val expiryMonth: String = "",
    val expiryYear: String = "",
    // UPI fields (intentionally NO UPI PIN)
    val upiId: String = "",
    val providerName: String = "",
    // Other Credential fields
    val title: String = "",
    val username: String = "",
    val secretValue: String = "",
    val website: String = "",
    // Shared optional notes
    val notes: String = "",
    // Metadata
    val createdAtMillis: Long = System.currentTimeMillis(),
    val updatedAtMillis: Long = createdAtMillis,
    val encryptionVersion: Int = 1,
    val isCorrupted: Boolean = false,
    val corruptionMessage: String? = null
) {
    fun displayTitle(): String {
        if (isCorrupted) return "Unreadable Encrypted Credential"
        return when (category) {
            CredentialCategory.BANK_ACCOUNTS ->
                nickname.ifBlank { bankName.ifBlank { "Bank Account" } }
            CredentialCategory.CREDIT_CARDS ->
                nickname.ifBlank { bankName.ifBlank { "Credit Card" } }
            CredentialCategory.DEBIT_CARDS ->
                nickname.ifBlank { bankName.ifBlank { "Debit Card" } }
            CredentialCategory.UPI ->
                nickname.ifBlank { providerName.ifBlank { "UPI Account" } }
            CredentialCategory.OTHER ->
                title.ifBlank { website.ifBlank { "Credential" } }
        }
    }

    fun subtitle(): String {
        if (isCorrupted) return "Encryption check failed"
        return when (category) {
            CredentialCategory.BANK_ACCOUNTS ->
                listOf(bankName, accountType.label).filter { it.isNotBlank() }.joinToString(" · ")
            CredentialCategory.CREDIT_CARDS,
            CredentialCategory.DEBIT_CARDS ->
                listOf(bankName, cardNetwork.label).filter { it.isNotBlank() }.joinToString(" · ")
            CredentialCategory.UPI ->
                providerName.ifBlank { "UPI" }
            CredentialCategory.OTHER ->
                website.ifBlank { "Credential" }
        }
    }

    /**
     * Returns strictly masked sensitive info safe for list views.
     */
    fun maskedPrimaryValue(): String {
        if (isCorrupted) return "••••"
        return when (category) {
            CredentialCategory.BANK_ACCOUNTS -> CredentialMasking.maskAccountNumber(accountNumber)
            CredentialCategory.CREDIT_CARDS,
            CredentialCategory.DEBIT_CARDS -> CredentialMasking.maskCardNumber(cardNumber)
            CredentialCategory.UPI -> CredentialMasking.maskUpiId(upiId)
            CredentialCategory.OTHER -> if (secretValue.isNotBlank()) {
                CredentialMasking.maskSecret(secretValue)
            } else {
                CredentialMasking.maskIdentifier(username)
            }
        }
    }

    fun formattedExpiry(): String {
        val m = expiryMonth.trim().padStart(2, '0')
        val y = expiryYear.trim()
        return if (expiryMonth.isBlank() && expiryYear.isBlank()) "" else "$m / $y"
    }

    fun matchesSearch(query: String): Boolean {
        val q = query.trim().lowercase()
        if (q.isEmpty()) return true
        if (isCorrupted) return "unreadable".contains(q)
        return listOf(
            displayTitle(),
            category.label,
            bankName,
            accountHolderName,
            cardholderName,
            cardNetwork.label,
            providerName,
            website,
            branchName
        ).any { it.lowercase().contains(q) }
    }
}

/**
 * Editable form payload for creating or updating an encrypted credential.
 * Intentionally excludes CVV, ATM PIN, card PIN, UPI PIN, and OTP fields.
 */
data class CredentialDraft(
    val id: String? = null,
    val category: CredentialCategory = CredentialCategory.BANK_ACCOUNTS,
    val nickname: String = "",
    val bankName: String = "",
    val accountHolderName: String = "",
    val accountNumber: String = "",
    val ifscCode: String = "",
    val branchName: String = "",
    val accountType: BankAccountType = BankAccountType.SAVINGS,
    val cardholderName: String = "",
    val cardNumber: String = "",
    val cardNetwork: CardNetwork = CardNetwork.VISA,
    val expiryMonth: String = "",
    val expiryYear: String = "",
    val upiId: String = "",
    val providerName: String = "",
    val title: String = "",
    val username: String = "",
    val secretValue: String = "",
    val website: String = "",
    val notes: String = ""
)

data class CredentialValidationErrors(
    val primaryTitleError: String? = null,
    val bankNameError: String? = null,
    val accountNumberError: String? = null,
    val ifscError: String? = null,
    val cardNumberError: String? = null,
    val expiryError: String? = null,
    val upiIdError: String? = null,
    val secretValueError: String? = null
) {
    val hasErrors: Boolean
        get() = listOf(
            primaryTitleError,
            bankNameError,
            accountNumberError,
            ifscError,
            cardNumberError,
            expiryError,
            upiIdError,
            secretValueError
        ).any { it != null }
}

object CredentialMasking {

    fun maskAccountNumber(accountNumber: String): String {
        val clean = accountNumber.replace(Regex("\\s+"), "")
        if (clean.isEmpty()) return ""
        return if (clean.length <= 4) {
            "••••"
        } else {
            "•••• ${clean.takeLast(4)}"
        }
    }

    fun maskCardNumber(cardNumber: String): String {
        val digits = cardNumber.filter { it.isDigit() }
        if (digits.isEmpty()) return ""
        return if (digits.length <= 4) {
            "•••• •••• •••• ••••"
        } else {
            "•••• •••• •••• ${digits.takeLast(4)}"
        }
    }

    fun formatCardNumberGrouped(cardNumber: String): String {
        val digits = cardNumber.filter { it.isDigit() }
        return digits.chunked(4).joinToString(" ")
    }

    fun maskUpiId(upiId: String): String {
        val clean = upiId.trim()
        if (clean.isEmpty()) return ""
        val atIndex = clean.indexOf('@')
        if (atIndex <= 0) return "••••"
        val handle = clean.substring(atIndex)
        val local = clean.substring(0, atIndex)
        val prefix = if (local.length <= 2) "" else local.take(1)
        return "$prefix••••$handle"
    }

    fun maskSecret(secret: String): String {
        if (secret.isEmpty()) return ""
        return "••••••••"
    }

    fun maskIdentifier(identifier: String): String {
        val clean = identifier.trim()
        if (clean.isEmpty()) return ""
        return if (clean.length <= 4) "••••" else "•••• ${clean.takeLast(4)}"
    }
}

object CredentialValidator {

    private val IFSC_REGEX = Regex("^[A-Z]{4}0[A-Z0-9]{6}$")
    private val ACCOUNT_NUMBER_REGEX = Regex("^[A-Za-z0-9]{6,24}$")
    private val UPI_REGEX = Regex("^[A-Za-z0-9._-]{2,}@[A-Za-z0-9.-]{2,}$")

    fun validate(draft: CredentialDraft): CredentialValidationErrors {
        return when (draft.category) {
            CredentialCategory.BANK_ACCOUNTS -> {
                val nicknameErr = if (draft.nickname.trim().isEmpty()) "Account nickname is required." else null
                val bankErr = if (draft.bankName.trim().isEmpty()) "Bank name is required." else null
                val compactAcc = draft.accountNumber.replace(Regex("[\\s-]"), "")
                val accErr = when {
                    compactAcc.isEmpty() -> "Account number is required."
                    !ACCOUNT_NUMBER_REGEX.matches(compactAcc) -> "Enter a valid account number (6–24 characters)."
                    else -> null
                }
                val cleanIfsc = draft.ifscCode.trim().uppercase()
                val ifscErr = if (cleanIfsc.isNotEmpty() && !IFSC_REGEX.matches(cleanIfsc)) {
                    "Enter a valid 11-character IFSC code."
                } else {
                    null
                }
                CredentialValidationErrors(
                    primaryTitleError = nicknameErr,
                    bankNameError = bankErr,
                    accountNumberError = accErr,
                    ifscError = ifscErr
                )
            }

            CredentialCategory.CREDIT_CARDS,
            CredentialCategory.DEBIT_CARDS -> {
                val nicknameErr = if (draft.nickname.trim().isEmpty()) "Card nickname is required." else null
                val bankErr = if (draft.bankName.trim().isEmpty()) "Bank name is required." else null
                val digits = draft.cardNumber.filter { it.isDigit() }
                val cardErr = when {
                    digits.isEmpty() -> "Card number is required."
                    digits.length !in 13..19 -> "Enter a valid 13–19 digit card number."
                    else -> null
                }
                val expErr = validateExpiry(draft.expiryMonth, draft.expiryYear)
                CredentialValidationErrors(
                    primaryTitleError = nicknameErr,
                    bankNameError = bankErr,
                    cardNumberError = cardErr,
                    expiryError = expErr
                )
            }

            CredentialCategory.UPI -> {
                val cleanUpi = draft.upiId.trim()
                val upiErr = when {
                    cleanUpi.isEmpty() -> "UPI ID is required."
                    !UPI_REGEX.matches(cleanUpi) -> "Enter a valid UPI ID (e.g., name@bank)."
                    else -> null
                }
                val nicknameErr = if (draft.nickname.trim().isEmpty()) "Account nickname is required." else null
                CredentialValidationErrors(
                    primaryTitleError = nicknameErr,
                    upiIdError = upiErr
                )
            }

            CredentialCategory.OTHER -> {
                val titleErr = if (draft.title.trim().isEmpty()) "Credential title is required." else null
                val secretErr = if (draft.secretValue.isEmpty() && draft.username.trim().isEmpty()) {
                    "Enter a username/identifier or secret value."
                } else {
                    null
                }
                CredentialValidationErrors(
                    primaryTitleError = titleErr,
                    secretValueError = secretErr
                )
            }
        }
    }

    private fun validateExpiry(monthRaw: String, yearRaw: String): String? {
        val mStr = monthRaw.trim()
        val yStr = yearRaw.trim()
        if (mStr.isEmpty() && yStr.isEmpty()) return null
        val month = mStr.toIntOrNull()
        val year = yStr.toIntOrNull()
        if (month == null || month !in 1..12) return "Month must be 01–12."
        if (year == null || yStr.length != 4 || year !in 2020..2099) return "Enter a 4-digit year (e.g., 2029)."
        return null
    }
}
