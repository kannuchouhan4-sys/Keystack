package com.example.ui.screens.credentials

import android.app.Activity
import android.view.WindowManager
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.domain.validation.FormValidators
import com.example.domain.vault.CredentialCategory
import com.example.domain.vault.CredentialMasking
import com.example.domain.vault.VaultCredential
import com.example.domain.vault.VaultStorageNotices
import com.example.security.SensitiveClipboardHelper
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultCard
import com.example.ui.components.VaultDivider
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultOutlinedButton
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultStorageNoticeCard
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme

/**
 * Credential Details screen protected with FLAG_SECURE.
 *
 * - Masks sensitive values by default.
 * - Uses non-saveable reveal toggles and automatically re-masks when leaving or backgrounding.
 * - Copies individual fields with sensitive clipboard metadata and 30-second auto-clear.
 * - Supports edit and delete with confirmation.
 */
@Composable
fun CredentialDetailsScreen(
    credential: VaultCredential?,
    onEditClick: (String) -> Unit,
    onDeleteConfirm: (String) -> Unit,
    onBackClick: () -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    // Non-saveable in-memory reveal state cleared on stop & dispose
    val revealedFields = remember { mutableStateMapOf<String, Boolean>() }
    var showDeleteDialog by remember { mutableStateOf(false) }
    var copiedNotice by remember { mutableStateOf<String?>(null) }

    // Apply FLAG_SECURE while sensitive credential details are displayed
    DisposableEffect(context) {
        val window = (context as? Activity)?.window
        val hadSecureFlag = window != null &&
            (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose {
            revealedFields.clear()
            if (window != null && !hadSecureFlag) {
                window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }

    // Re-mask all revealed values whenever app moves to background
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                revealedFields.clear()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    fun copyField(label: String, value: String, isSensitive: Boolean) {
        if (value.isBlank()) return
        if (isSensitive) {
            SensitiveClipboardHelper.copySensitiveText(context, value)
            copiedNotice = "$label copied · auto-clears in 30s"
        } else {
            SensitiveClipboardHelper.copySensitiveText(context, value)
            copiedNotice = "$label copied"
        }
    }

    VaultBackground {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
                .padding(horizontal = VaultSpacing.Lg),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            VaultTopBar(
                title = "Credential Details",
                onBackClick = onBackClick,
                trailing = {
                    if (credential != null && !credential.isCorrupted) {
                        IconButton(
                            onClick = { onEditClick(credential.id) },
                            modifier = Modifier.testTag("cred_detail_edit_button")
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Edit,
                                contentDescription = "Edit credential",
                                tint = MaterialTheme.colorScheme.primary
                            )
                        }
                    }
                },
                modifier = Modifier.widthIn(max = 640.dp)
            )

            if (credential == null) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Text(
                        text = "Credential not found in active profile.",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Md))
                    VaultOutlinedButton(
                        text = "Go Back",
                        onClick = onBackClick,
                        modifier = Modifier.widthIn(max = 220.dp)
                    )
                }
                return@Column
            }

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .widthIn(max = 640.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(vertical = VaultSpacing.Md)
            ) {
                AnimatedVisibility(visible = copiedNotice != null) {
                    Column {
                        Surface(
                            shape = VaultShapes.Card,
                            color = VaultTheme.colors.accentSoftContainer,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Security,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = copiedNotice.orEmpty(),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                            }
                        }
                        Spacer(modifier = Modifier.height(VaultSpacing.Md))
                    }
                }

                // Header summary card
                VaultGlassSurface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = VaultShapes.Card,
                    contentPadding = PaddingValues(VaultSpacing.Lg)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        VaultSquircleIcon(
                            icon = if (credential.isCorrupted) Icons.Outlined.WarningAmber else credential.category.icon,
                            size = 56.dp,
                            iconSize = 26.dp,
                            tint = if (credential.isCorrupted) VaultTheme.colors.error else MaterialTheme.colorScheme.primary,
                            containerColor = if (credential.isCorrupted) {
                                VaultTheme.colors.error.copy(alpha = 0.14f)
                            } else {
                                VaultTheme.colors.accentSoftContainer
                            }
                        )
                        Spacer(modifier = Modifier.width(14.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = credential.displayTitle(),
                                style = MaterialTheme.typography.headlineSmall,
                                color = if (credential.isCorrupted) VaultTheme.colors.error else MaterialTheme.colorScheme.onSurface
                            )
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = credential.subtitle(),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = VaultTheme.colors.accentSoftContainer
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Lock,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(12.dp)
                                    )
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text(
                                        text = "Screen capture blocked · AES-256-GCM",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                }
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                if (credential.isCorrupted) {
                    VaultStorageNoticeCard(
                        message = credential.corruptionMessage
                            ?: "Unable to verify AES-GCM authentication tag. The record may be corrupted or encrypted with a different key."
                    )
                } else {
                    VaultCard(
                        contentPadding = PaddingValues(vertical = 8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        val rows = buildFieldRows(credential)
                        rows.forEachIndexed { index, row ->
                            val isRevealed = revealedFields[row.key] == true
                            CredentialDetailFieldRow(
                                row = row,
                                isRevealed = isRevealed,
                                onToggleReveal = {
                                    revealedFields[row.key] = !isRevealed
                                },
                                onCopy = {
                                    copyField(row.label, row.rawValue, row.isSensitive)
                                }
                            )
                            if (index < rows.lastIndex) {
                                VaultDivider(modifier = Modifier.padding(horizontal = 16.dp))
                            }
                        }
                    }

                    if (credential.notes.isNotBlank()) {
                        Spacer(modifier = Modifier.height(VaultSpacing.Md))
                        VaultCard(
                            contentPadding = PaddingValues(16.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = "Notes",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = credential.notes,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    VaultCard(
                        contentPadding = PaddingValues(16.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "Added",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = FormValidators.formatDate(credential.createdAtMillis),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "Last Updated",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = FormValidators.formatDate(credential.updatedAtMillis),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                VaultStorageNoticeCard(message = VaultStorageNotices.FLAG_SECURE_NOTE)

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                if (!credential.isCorrupted) {
                    VaultButton(
                        text = "Edit Credential",
                        leadingIcon = Icons.Outlined.Edit,
                        showArrow = false,
                        onClick = { onEditClick(credential.id) },
                        height = 50.dp,
                        modifier = Modifier.testTag("cred_detail_edit_primary_button")
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                }

                VaultOutlinedButton(
                    text = "Delete Credential",
                    leadingIcon = Icons.Outlined.DeleteOutline,
                    onClick = { showDeleteDialog = true },
                    height = 50.dp,
                    modifier = Modifier.testTag("cred_detail_delete_button")
                )

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))
            }
        }
    }

    if (showDeleteDialog) {
        AlertDialog(
            onDismissRequest = { showDeleteDialog = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Delete credential?") },
            text = {
                Text("This permanently deletes \"${credential?.displayTitle().orEmpty()}\" from this profile's encrypted database.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showDeleteDialog = false
                        credential?.let { onDeleteConfirm(it.id) }
                    }
                ) {
                    Text("Delete", color = VaultTheme.colors.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }
}

private data class CredentialFieldRowData(
    val key: String,
    val label: String,
    val rawValue: String,
    val displayRevealed: String = rawValue,
    val maskedValue: String = rawValue,
    val isSensitive: Boolean = false,
    val allowCopy: Boolean = true
)

private fun buildFieldRows(credential: VaultCredential): List<CredentialFieldRowData> {
    val rows = mutableListOf<CredentialFieldRowData>()
    when (credential.category) {
        CredentialCategory.BANK_ACCOUNTS -> {
            if (credential.bankName.isNotBlank()) {
                rows += CredentialFieldRowData("bank", "Bank Name", credential.bankName)
            }
            if (credential.accountHolderName.isNotBlank()) {
                rows += CredentialFieldRowData("holder", "Account Holder", credential.accountHolderName)
            }
            if (credential.accountNumber.isNotBlank()) {
                rows += CredentialFieldRowData(
                    key = "account_number",
                    label = "Account Number",
                    rawValue = credential.accountNumber,
                    maskedValue = CredentialMasking.maskAccountNumber(credential.accountNumber),
                    isSensitive = true
                )
            }
            if (credential.ifscCode.isNotBlank()) {
                rows += CredentialFieldRowData("ifsc", "IFSC Code", credential.ifscCode)
            }
            if (credential.branchName.isNotBlank()) {
                rows += CredentialFieldRowData("branch", "Branch Name", credential.branchName)
            }
            rows += CredentialFieldRowData("type", "Account Type", credential.accountType.label, allowCopy = false)
        }

        CredentialCategory.CREDIT_CARDS,
        CredentialCategory.DEBIT_CARDS -> {
            if (credential.bankName.isNotBlank()) {
                rows += CredentialFieldRowData("bank", "Bank Name", credential.bankName)
            }
            if (credential.cardholderName.isNotBlank()) {
                rows += CredentialFieldRowData("holder", "Cardholder Name", credential.cardholderName)
            }
            if (credential.cardNumber.isNotBlank()) {
                rows += CredentialFieldRowData(
                    key = "card_number",
                    label = "Card Number",
                    rawValue = credential.cardNumber,
                    displayRevealed = CredentialMasking.formatCardNumberGrouped(credential.cardNumber),
                    maskedValue = CredentialMasking.maskCardNumber(credential.cardNumber),
                    isSensitive = true
                )
            }
            rows += CredentialFieldRowData("network", "Card Network", credential.cardNetwork.label, allowCopy = false)
            val expiry = credential.formattedExpiry()
            if (expiry.isNotBlank()) {
                rows += CredentialFieldRowData("expiry", "Expiry", expiry)
            }
        }

        CredentialCategory.UPI -> {
            if (credential.upiId.isNotBlank()) {
                rows += CredentialFieldRowData(
                    key = "upi_id",
                    label = "UPI ID",
                    rawValue = credential.upiId,
                    maskedValue = CredentialMasking.maskUpiId(credential.upiId),
                    isSensitive = true
                )
            }
            if (credential.providerName.isNotBlank()) {
                rows += CredentialFieldRowData("provider", "Provider", credential.providerName)
            }
        }

        CredentialCategory.OTHER -> {
            if (credential.username.isNotBlank()) {
                rows += CredentialFieldRowData(
                    key = "username",
                    label = "Username / Identifier",
                    rawValue = credential.username,
                    maskedValue = CredentialMasking.maskIdentifier(credential.username),
                    isSensitive = true
                )
            }
            if (credential.secretValue.isNotBlank()) {
                rows += CredentialFieldRowData(
                    key = "secret",
                    label = "Secret Value",
                    rawValue = credential.secretValue,
                    maskedValue = CredentialMasking.maskSecret(credential.secretValue),
                    isSensitive = true
                )
            }
            if (credential.website.isNotBlank()) {
                rows += CredentialFieldRowData("website", "Website / Service", credential.website)
            }
        }
    }
    return rows
}

@Composable
private fun CredentialDetailFieldRow(
    row: CredentialFieldRowData,
    isRevealed: Boolean,
    onToggleReveal: () -> Unit,
    onCopy: () -> Unit
) {
    val shownText = if (row.isSensitive && !isRevealed) row.maskedValue else row.displayRevealed

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 6.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = row.label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(3.dp))
            Text(
                text = shownText,
                style = MaterialTheme.typography.bodyLarge.copy(
                    fontFamily = if (row.isSensitive) FontFamily.Monospace else FontFamily.Default,
                    fontWeight = if (row.isSensitive) FontWeight.Medium else FontWeight.Normal
                ),
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.testTag("cred_field_value_${row.key}")
            )
        }

        if (row.isSensitive) {
            IconButton(
                onClick = onToggleReveal,
                modifier = Modifier.testTag("cred_field_toggle_${row.key}")
            ) {
                Icon(
                    imageVector = if (isRevealed) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                    contentDescription = if (isRevealed) "Hide ${row.label}" else "Reveal ${row.label}",
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(18.dp)
                )
            }
        }

        if (row.allowCopy) {
            IconButton(
                onClick = onCopy,
                modifier = Modifier.testTag("cred_field_copy_${row.key}")
            ) {
                Icon(
                    imageVector = Icons.Outlined.ContentCopy,
                    contentDescription = "Copy ${row.label}",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}
