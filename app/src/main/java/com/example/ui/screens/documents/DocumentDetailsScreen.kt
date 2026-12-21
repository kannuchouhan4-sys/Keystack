package com.example.ui.screens.documents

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
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AttachFile
import androidx.compose.material.icons.outlined.Category
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.automirrored.outlined.Notes
import androidx.compose.material.icons.outlined.Numbers
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.domain.validation.FormValidators
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentType
import com.example.domain.vault.VaultDocument
import com.example.domain.vault.VaultStorageNotices
import com.example.domain.vault.formatFileSize
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultDivider
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultIconButton
import com.example.ui.components.VaultOutlinedButton
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultStorageNoticeCard
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme

/**
 * Displays decrypted metadata for a single document inside the active profile,
 * with View Document (decrypts to cache with FLAG_SECURE), Edit Metadata (re-encrypts in Room),
 * masked-by-default document number reveal toggle, and Delete with confirmation.
 */
@Composable
fun DocumentDetailsScreen(
    document: VaultDocument?,
    onViewDocumentClick: (String) -> Unit,
    onSaveMetadata: (
        documentId: String,
        name: String,
        category: DocumentCategory,
        type: DocumentType,
        documentNumber: String,
        issueDateMillis: Long?,
        expiryDateMillis: Long?,
        notes: String,
        onFinished: (String?) -> Unit
    ) -> Unit,
    onDeleteConfirm: (String) -> Unit,
    onBackClick: () -> Unit
) {
    var revealNumber by rememberSaveable { mutableStateOf(false) }
    var showDeleteDialog by rememberSaveable { mutableStateOf(false) }
    var showEditSheet by rememberSaveable { mutableStateOf(false) }
    var editError by rememberSaveable { mutableStateOf<String?>(null) }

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
                title = "Document Details",
                onBackClick = onBackClick,
                trailing = {
                    if (document != null && !document.isCorrupted) {
                        VaultIconButton(
                            icon = Icons.Outlined.Edit,
                            contentDescription = "Edit metadata",
                            onClick = { showEditSheet = true },
                            modifier = Modifier.testTag("doc_detail_edit_button")
                        )
                    } else {
                        Spacer(modifier = Modifier.width(48.dp))
                    }
                },
                modifier = Modifier.widthIn(max = 640.dp)
            )

            if (document == null) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    VaultSquircleIcon(icon = Icons.Outlined.Description, size = 64.dp, iconSize = 28.dp)
                    Spacer(modifier = Modifier.height(VaultSpacing.Md))
                    Text(
                        text = "Document not found",
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                    TextButton(onClick = onBackClick) { Text("Go Back") }
                }
            } else {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .widthIn(max = 640.dp)
                        .verticalScroll(rememberScrollState())
                        .padding(vertical = VaultSpacing.Md)
                ) {
                    if (document.isCorrupted) {
                        VaultGlassSurface(
                            modifier = Modifier.fillMaxWidth(),
                            contentPadding = PaddingValues(VaultSpacing.Lg)
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                VaultSquircleIcon(
                                    icon = Icons.Outlined.WarningAmber,
                                    tint = VaultTheme.colors.error,
                                    containerColor = VaultTheme.colors.error.copy(alpha = 0.14f),
                                    size = 52.dp,
                                    iconSize = 26.dp
                                )
                                Spacer(modifier = Modifier.width(14.dp))
                                Column {
                                    Text(
                                        text = "Corrupted or Unreadable Record",
                                        style = MaterialTheme.typography.titleMedium,
                                        color = VaultTheme.colors.error
                                    )
                                    Text(
                                        text = document.corruptionMessage ?: "AES-GCM authentication failed for this entry.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    } else {
                        VaultGlassSurface(
                            modifier = Modifier.fillMaxWidth(),
                            contentPadding = PaddingValues(VaultSpacing.Lg)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                VaultSquircleIcon(
                                    icon = document.category.icon,
                                    size = 56.dp,
                                    iconSize = 26.dp
                                )
                                Spacer(modifier = Modifier.width(14.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = document.name,
                                        style = MaterialTheme.typography.headlineSmall,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Text(
                                        text = "${document.type.label} · ${document.category.label}",
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }

                            if (document.attachment != null) {
                                Spacer(modifier = Modifier.height(VaultSpacing.Lg))
                                VaultButton(
                                    text = "View Encrypted ${document.attachment.fileTypeBadge()}",
                                    leadingIcon = Icons.Outlined.Lock,
                                    onClick = { onViewDocumentClick(document.id) },
                                    showArrow = true,
                                    modifier = Modifier.testTag("doc_detail_view_button")
                                )
                            }

                            if (document.documentNumber.isNotBlank()) {
                                Spacer(modifier = Modifier.height(VaultSpacing.Lg))
                                VaultDivider()
                                Spacer(modifier = Modifier.height(VaultSpacing.Md))
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = "Document Number",
                                            style = MaterialTheme.typography.labelMedium,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        Text(
                                            text = if (revealNumber) document.documentNumber else document.maskedDocumentNumber(),
                                            style = MaterialTheme.typography.titleMedium,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                    }
                                    IconButton(
                                        onClick = { revealNumber = !revealNumber },
                                        modifier = Modifier.testTag("doc_detail_toggle_number_button")
                                    ) {
                                        Icon(
                                            imageVector = if (revealNumber) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                            contentDescription = if (revealNumber) "Hide document number" else "Show document number",
                                            tint = MaterialTheme.colorScheme.primary
                                        )
                                    }
                                }
                            }

                            Spacer(modifier = Modifier.height(VaultSpacing.Md))
                            VaultDivider()
                            Spacer(modifier = Modifier.height(VaultSpacing.Md))

                            DetailRow("Encryption", "AES-256-GCM (v${document.encryptionVersion})")
                            Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                            DetailRow("Added", FormValidators.formatDate(document.createdAtMillis))
                            Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                            DetailRow("Modified", FormValidators.formatDate(document.updatedAtMillis))
                            if (document.issueDateMillis != null) {
                                Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                                DetailRow("Issue Date", FormValidators.formatDate(document.issueDateMillis))
                            }
                            if (document.expiryDateMillis != null) {
                                Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                                DetailRow("Expiry Date", FormValidators.formatDate(document.expiryDateMillis))
                            }
                            if (document.notes.isNotBlank()) {
                                Spacer(modifier = Modifier.height(VaultSpacing.Md))
                                VaultDivider()
                                Spacer(modifier = Modifier.height(VaultSpacing.Md))
                                Text(
                                    text = "Notes",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = document.notes,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                            }
                        }

                        if (document.attachment != null) {
                            Spacer(modifier = Modifier.height(VaultSpacing.Md))
                            VaultGlassSurface(
                                modifier = Modifier.fillMaxWidth(),
                                contentPadding = PaddingValues(VaultSpacing.Lg)
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    VaultSquircleIcon(
                                        icon = Icons.Outlined.AttachFile,
                                        size = 44.dp,
                                        iconSize = 20.dp
                                    )
                                    Spacer(modifier = Modifier.width(12.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = document.attachment.displayName,
                                            style = MaterialTheme.typography.titleMedium,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                        Text(
                                            text = "${document.attachment.mimeType} · ${formatFileSize(document.attachment.sizeBytes)}",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        Text(
                                            text = "Original filename stored encrypted",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = VaultTheme.colors.textMuted
                                        )
                                    }
                                }
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))
                    VaultStorageNoticeCard(message = VaultStorageNotices.DATA_LOSS_WARNING)

                    Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                    VaultOutlinedButton(
                        text = "Delete Document",
                        leadingIcon = Icons.Outlined.DeleteOutline,
                        onClick = { showDeleteDialog = true },
                        modifier = Modifier.testTag("doc_detail_delete_button")
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))
                }
            }
        }
    }

    if (showDeleteDialog && document != null) {
        AlertDialog(
            onDismissRequest = { showDeleteDialog = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Delete document?") },
            text = {
                Text("This permanently deletes \"${document.name}\", its encrypted internal file, and its database record from this profile.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showDeleteDialog = false
                        onDeleteConfirm(document.id)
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

    if (showEditSheet && document != null) {
        EditMetadataBottomSheet(
            document = document,
            errorText = editError,
            onSave = { name, category, type, docNum, notes ->
                if (name.trim().isEmpty()) {
                    editError = "Document name is required."
                    return@EditMetadataBottomSheet
                }
                editError = null
                onSaveMetadata(
                    document.id,
                    name,
                    category,
                    type,
                    docNum,
                    document.issueDateMillis,
                    document.expiryDateMillis,
                    notes
                ) { err ->
                    if (err == null) {
                        showEditSheet = false
                    } else {
                        editError = err
                    }
                }
            },
            onDismiss = {
                editError = null
                showEditSheet = false
            }
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun EditMetadataBottomSheet(
    document: VaultDocument,
    errorText: String?,
    onSave: (String, DocumentCategory, DocumentType, String, String) -> Unit,
    onDismiss: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var name by remember(document.id) { mutableStateOf(document.name) }
    var category by remember(document.id) { mutableStateOf(document.category) }
    var type by remember(document.id) { mutableStateOf(document.type) }
    var docNumber by remember(document.id) { mutableStateOf(document.documentNumber) }
    var notes by remember(document.id) { mutableStateOf(document.notes) }
    var showCategorySheet by rememberSaveable { mutableStateOf(false) }
    var showTypeSheet by rememberSaveable { mutableStateOf(false) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
        contentColor = MaterialTheme.colorScheme.onSurface,
        shape = VaultShapes.LargeSurface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = VaultSpacing.Xl)
                .padding(bottom = VaultSpacing.Xxl)
        ) {
            Text(
                text = "Edit Document Metadata",
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = "Changes are re-encrypted with a fresh AES-256-GCM nonce.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Lg))

            VaultTextField(
                value = name,
                onValueChange = { name = it },
                label = "Document Name",
                placeholder = "Document name",
                leadingIcon = Icons.Outlined.Description,
                inputTestTag = "edit_doc_name_input"
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Md))

            SelectorFieldBox(
                label = "Category",
                value = category.label,
                leadingIcon = Icons.Outlined.Category,
                onClick = { showCategorySheet = true },
                testTag = "edit_doc_category_selector"
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Md))

            SelectorFieldBox(
                label = "Document Type",
                value = type.label,
                leadingIcon = Icons.Outlined.Description,
                onClick = { showTypeSheet = true },
                testTag = "edit_doc_type_selector"
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Md))

            VaultTextField(
                value = docNumber,
                onValueChange = { docNumber = it },
                label = "Document Number (optional)",
                placeholder = "Encrypted & masked in lists",
                leadingIcon = Icons.Outlined.Numbers,
                inputTestTag = "edit_doc_number_input"
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Md))

            VaultTextField(
                value = notes,
                onValueChange = { notes = it },
                label = "Notes (optional)",
                placeholder = "Add notes",
                leadingIcon = Icons.AutoMirrored.Outlined.Notes,
                singleLine = false,
                inputTestTag = "edit_doc_notes_input"
            )

            if (errorText != null) {
                Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                Surface(
                    shape = VaultShapes.Card,
                    color = VaultTheme.colors.error.copy(alpha = 0.14f),
                    border = BorderStroke(1.dp, VaultTheme.colors.error.copy(alpha = 0.4f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = errorText,
                        style = MaterialTheme.typography.bodySmall,
                        color = VaultTheme.colors.error,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.height(VaultSpacing.Lg))

            VaultButton(
                text = "Save Changes",
                onClick = { onSave(name, category, type, docNumber, notes) },
                modifier = Modifier.testTag("edit_doc_save_button")
            )
        }
    }

    if (showCategorySheet) {
        SelectionBottomSheet(
            title = "Select Category",
            options = DocumentCategory.entries.map { it to it.label },
            selected = category,
            onSelect = {
                category = it
                showCategorySheet = false
            },
            onDismiss = { showCategorySheet = false }
        )
    }

    if (showTypeSheet) {
        SelectionBottomSheet(
            title = "Select Document Type",
            options = DocumentType.entries.map { it to it.label },
            selected = type,
            onSelect = {
                type = it
                showTypeSheet = false
            },
            onDismiss = { showTypeSheet = false }
        )
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}
