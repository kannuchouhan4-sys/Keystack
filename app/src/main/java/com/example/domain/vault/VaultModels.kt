package com.example.domain.vault

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AccountBalance
import androidx.compose.material.icons.outlined.Badge
import androidx.compose.material.icons.outlined.CreditCard
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.Payments
import androidx.compose.material.icons.outlined.PersonOutline
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material.icons.outlined.School
import androidx.compose.ui.graphics.vector.ImageVector
import java.util.Locale
import java.util.UUID

enum class DocumentCategory(val label: String, val icon: ImageVector) {
    IDENTITY("Identity", Icons.Outlined.Badge),
    FINANCE("Finance", Icons.Outlined.AccountBalance),
    EDUCATION("Education", Icons.Outlined.School),
    PERSONAL("Personal", Icons.Outlined.PersonOutline),
    OTHER("Other", Icons.Outlined.FolderOpen)
}

enum class DocumentType(val label: String, val defaultCategory: DocumentCategory) {
    AADHAAR_CARD("Aadhaar Card", DocumentCategory.IDENTITY),
    PAN_CARD("PAN Card", DocumentCategory.IDENTITY),
    PASSPORT("Passport", DocumentCategory.IDENTITY),
    DRIVING_LICENCE("Driving Licence", DocumentCategory.IDENTITY),
    VOTER_ID("Voter ID", DocumentCategory.IDENTITY),
    BANK_STATEMENT("Bank Statement", DocumentCategory.FINANCE),
    EDUCATION_CERTIFICATE("Education Certificate", DocumentCategory.EDUCATION),
    OTHER("Other", DocumentCategory.OTHER)
}

enum class CredentialCategory(val label: String, val icon: ImageVector) {
    BANK_ACCOUNTS("Bank Accounts", Icons.Outlined.AccountBalance),
    CREDIT_CARDS("Credit Cards", Icons.Outlined.CreditCard),
    DEBIT_CARDS("Debit Cards", Icons.Outlined.Payments),
    UPI("UPI", Icons.Outlined.QrCode2),
    OTHER("Other", Icons.Outlined.Description)
}

enum class DocumentSortOption(val label: String) {
    RECENTLY_ADDED("Recently Added"),
    ALPHABETICAL("Alphabetical (A–Z)")
}

data class VaultProfileSummary(
    val profileId: String,
    val displayLabel: String,
    val createdAtMillis: Long,
    val lastActiveAtMillis: Long
)

data class DocumentAttachment(
    val displayName: String,
    val mimeType: String,
    val sizeBytes: Long?,
    val encryptedFileName: String
) {
    fun fileTypeBadge(): String = when {
        mimeType.equals("application/pdf", ignoreCase = true) -> "PDF"
        mimeType.contains("jpeg", ignoreCase = true) || mimeType.contains("jpg", ignoreCase = true) -> "JPEG"
        mimeType.contains("png", ignoreCase = true) -> "PNG"
        mimeType.contains("webp", ignoreCase = true) -> "WEBP"
        mimeType.startsWith("image/", ignoreCase = true) -> "IMAGE"
        else -> "FILE"
    }

    fun isPdf(): Boolean = mimeType.equals("application/pdf", ignoreCase = true)

    fun isImage(): Boolean = mimeType.startsWith("image/", ignoreCase = true)
}

data class VaultDocument(
    val id: String = UUID.randomUUID().toString(),
    val profileId: String = "",
    val name: String,
    val category: DocumentCategory,
    val type: DocumentType,
    val documentNumber: String = "",
    val issueDateMillis: Long? = null,
    val expiryDateMillis: Long? = null,
    val notes: String = "",
    val attachment: DocumentAttachment? = null,
    val createdAtMillis: Long = System.currentTimeMillis(),
    val updatedAtMillis: Long = createdAtMillis,
    val encryptionVersion: Int = 1,
    val isCorrupted: Boolean = false,
    val corruptionMessage: String? = null
) {
    /**
     * Masks sensitive document identifiers for list views, keeping only the last 4 characters visible.
     */
    fun maskedDocumentNumber(): String {
        val clean = documentNumber.trim()
        if (clean.isEmpty()) return ""
        return if (clean.length <= 4) {
            "••••"
        } else {
            "•••• ${clean.takeLast(4)}"
        }
    }
}

data class VaultActivityEntry(
    val id: String = UUID.randomUUID().toString(),
    val title: String,
    val subtitle: String,
    val timestampMillis: Long = System.currentTimeMillis(),
    val documentId: String? = null
)

object VaultStorageNotices {
    const val ENCRYPTED_LOCAL_BADGE = "Encrypted locally · AES-256-GCM"
    const val ENCRYPTED_LOCAL_INFO =
        "Documents, credentials, and sensitive metadata are encrypted locally using AES-256-GCM with a unique per-profile key unlocked by your PIN, password, recovery key, or biometrics. Optional encrypted Google Drive backups can be enabled in Backup & Recovery."
    const val DATA_LOSS_WARNING =
        "Important: Uninstalling KeyStack, clearing app data, or losing your unlock secret and recovery key can permanently make locally encrypted data unrecoverable unless you have a verified encrypted backup in Google Drive."
    const val FLAG_SECURE_NOTE =
        "Screen capture protection is active while viewing this sensitive item. This blocks screenshots and screen recording, though it cannot prevent photos taken with an external camera."
    const val AUTH_NOT_CONNECTED_NOTE =
        "Local vault storage is gated by your profile PIN, password, recovery key, or biometric key. Account sign-in is kept separate from local encryption."
    const val CREDENTIAL_SECURITY_NOTE =
        "Credentials are encrypted locally with your profile's AES-256-GCM key wrapped by Android Keystore. KeyStack never asks for CVV, card PIN, ATM PIN, UPI PIN, or OTPs."
    const val MAX_IMPORT_SIZE_BYTES: Long = 100L * 1024L * 1024L // 100 MiB safety guard
}

fun formatFileSize(bytes: Long?): String {
    if (bytes == null || bytes <= 0L) return "Unknown size"
    return when {
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> "${bytes / 1024L} KB"
        else -> String.format(Locale.getDefault(), "%.1f MB", bytes / (1024f * 1024f))
    }
}
