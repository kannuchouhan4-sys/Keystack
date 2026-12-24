package com.example.ui.screens.documents

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AttachFile
import androidx.compose.material.icons.outlined.CalendarMonth
import androidx.compose.material.icons.outlined.Category
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.automirrored.outlined.Notes
import androidx.compose.material.icons.outlined.Numbers
import androidx.compose.material.icons.outlined.UploadFile
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material3.DatePicker
import androidx.compose.material3.DatePickerDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberDatePickerState
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.domain.validation.FormValidators
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentType
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.domain.vault.PickedDocumentDraft
import com.example.domain.vault.VaultStorageNotices
import com.example.domain.vault.formatFileSize
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultOutlinedButton
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultStorageNoticeCard
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.AddDocumentFormState

/**
 * Add Document screen wired directly to real AES-256-GCM encrypted local import + Room persistence.
 * Uses Android's zero-permission Storage Access Framework (`OpenDocument`).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AddDocumentScreen(
    form: AddDocumentFormState,
    onNameChange: (String) -> Unit,
    onCategorySelected: (DocumentCategory) -> Unit,
    onTypeSelected: (DocumentType) -> Unit,
    onDocumentNumberChange: (String) -> Unit,
    onIssueDateSelected: (Long?) -> Unit,
    onExpiryDateSelected: (Long?) -> Unit,
    onNotesChange: (String) -> Unit,
    onAttachmentPicked: (PickedDocumentDraft?) -> Unit,
    onAttachmentRemoved: () -> Unit,
    onSaveClick: () -> Unit,
    onBackClick: () -> Unit,
    onSystemPickerLaunched: () -> Unit = {},
    onSystemPickerReturned: () -> Unit = {},
    onDiscardDraft: () -> Unit = {}
) {
    val context = LocalContext.current
    var showCategorySheet by rememberSaveable { mutableStateOf(false) }
    var showTypeSheet by rememberSaveable { mutableStateOf(false) }
    var showIssueDatePicker by rememberSaveable { mutableStateOf(false) }
    var showExpiryDatePicker by rememberSaveable { mutableStateOf(false) }
    var pickerError by remember { mutableStateOf<String?>(null) }

    val documentPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        onSystemPickerReturned()
        if (uri != null) {
            val draft = EncryptedDocumentRepository.resolvePickedDocument(context.contentResolver, uri)
            when {
                draft == null -> {
                    pickerError = "Unable to read the selected file. Please try another PDF or image."
                }
                !EncryptedDocumentRepository.isSupportedMimeType(draft.mimeType) -> {
                    pickerError = "Unsupported file format (${draft.mimeType}). Select a PDF, JPEG, PNG, or other image."
                }
                draft.sizeBytes != null && draft.sizeBytes > VaultStorageNotices.MAX_IMPORT_SIZE_BYTES -> {
                    pickerError = "File exceeds the 100 MB import limit."
                }
                else -> {
                    pickerError = null
                    onAttachmentPicked(draft)
                }
            }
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
                title = "Add Document",
                onBackClick = { if (!form.isSaving) onBackClick() },
                modifier = Modifier.widthIn(max = 600.dp)
            )

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .widthIn(max = 600.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(vertical = VaultSpacing.Md)
            ) {
                VaultStorageNoticeCard(message = VaultStorageNotices.ENCRYPTED_LOCAL_INFO)

                if (form.hasSavedDraft && form.hasMeaningfulContent()) {
                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                    Surface(
                        shape = VaultShapes.Card,
                        color = VaultTheme.colors.accentSoftContainer,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.28f)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("add_doc_draft_banner")
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 14.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Encrypted draft saved on this device.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(
                                onClick = {
                                    pickerError = null
                                    onDiscardDraft()
                                },
                                enabled = !form.isSaving,
                                modifier = Modifier.testTag("add_doc_discard_draft_button")
                            ) {
                                Text(
                                    text = "Discard",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = VaultTheme.colors.error
                                )
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                VaultGlassSurface(
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(VaultSpacing.Lg)
                ) {
                    VaultTextField(
                        value = form.name,
                        onValueChange = onNameChange,
                        label = "Document Name *",
                        placeholder = "e.g., Passport, PAN Card",
                        leadingIcon = Icons.Outlined.Description,
                        enabled = !form.isSaving,
                        errorText = form.nameError,
                        keyboardOptions = KeyboardOptions(
                            capitalization = KeyboardCapitalization.Words,
                            imeAction = ImeAction.Next
                        ),
                        inputTestTag = "add_doc_name_input"
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    SelectorFieldBox(
                        label = "Document Type",
                        value = form.type.label,
                        leadingIcon = Icons.Outlined.Description,
                        enabled = !form.isSaving,
                        onClick = { showTypeSheet = true },
                        testTag = "add_doc_type_selector"
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    SelectorFieldBox(
                        label = "Category",
                        value = form.category.label,
                        leadingIcon = Icons.Outlined.Category,
                        enabled = !form.isSaving,
                        onClick = { showCategorySheet = true },
                        testTag = "add_doc_category_selector"
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    VaultTextField(
                        value = form.documentNumber,
                        onValueChange = onDocumentNumberChange,
                        label = "Document Number (optional)",
                        placeholder = "Encrypted & masked in lists",
                        leadingIcon = Icons.Outlined.Numbers,
                        enabled = !form.isSaving,
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                        inputTestTag = "add_doc_number_input"
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)
                    ) {
                        Box(modifier = Modifier.weight(1f)) {
                            SelectorFieldBox(
                                label = "Issue Date",
                                value = FormValidators.formatDate(form.issueDateMillis),
                                placeholder = "Optional",
                                leadingIcon = Icons.Outlined.CalendarMonth,
                                enabled = !form.isSaving,
                                onClick = { showIssueDatePicker = true },
                                testTag = "add_doc_issue_date_selector"
                            )
                        }
                        Box(modifier = Modifier.weight(1f)) {
                            SelectorFieldBox(
                                label = "Expiry Date",
                                value = FormValidators.formatDate(form.expiryDateMillis),
                                placeholder = "Optional",
                                leadingIcon = Icons.Outlined.CalendarMonth,
                                errorText = form.dateError,
                                enabled = !form.isSaving,
                                onClick = { showExpiryDatePicker = true },
                                testTag = "add_doc_expiry_date_selector"
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    VaultTextField(
                        value = form.notes,
                        onValueChange = onNotesChange,
                        label = "Notes (optional)",
                        placeholder = "Add encrypted context or reminders",
                        leadingIcon = Icons.AutoMirrored.Outlined.Notes,
                        enabled = !form.isSaving,
                        singleLine = false,
                        inputTestTag = "add_doc_notes_input"
                    )
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                // Required Attachment section
                VaultGlassSurface(
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(VaultSpacing.Lg)
                ) {
                    Text(
                        text = "Attachment (PDF or Image) *",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Xxs))
                    Text(
                        text = "Files are copied and encrypted with AES-256-GCM into private app storage. Original filenames are stored encrypted.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    val displayAttachmentName = form.stagedAttachment?.displayName ?: form.attachment?.displayName
                    val displayAttachmentMime = form.stagedAttachment?.mimeType ?: form.attachment?.mimeType
                    val displayAttachmentSize = form.stagedAttachment?.sizeBytes ?: form.attachment?.sizeBytes
                    val hasAttachment = displayAttachmentName != null && displayAttachmentMime != null

                    if (hasAttachment) {
                        Surface(
                            shape = VaultShapes.Card,
                            color = VaultTheme.colors.surfaceElevated,
                            border = BorderStroke(1.dp, VaultTheme.colors.border),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                VaultSquircleIcon(
                                    icon = Icons.Outlined.AttachFile,
                                    size = 40.dp,
                                    iconSize = 18.dp
                                )
                                Spacer(modifier = Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = displayAttachmentName,
                                        style = MaterialTheme.typography.titleSmall,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    val statusSuffix = when {
                                        form.isStagingAttachment -> " · Encrypting draft..."
                                        form.stagedAttachment != null -> " · Staged encrypted"
                                        else -> ""
                                    }
                                    Text(
                                        text = "$displayAttachmentMime · ${formatFileSize(displayAttachmentSize)}$statusSuffix",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                IconButton(
                                    onClick = onAttachmentRemoved,
                                    enabled = !form.isSaving
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Close,
                                        contentDescription = "Remove attachment",
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                            }
                        }
                        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                    }

                    VaultOutlinedButton(
                        text = if (!hasAttachment) "Select PDF or Image" else "Replace File",
                        leadingIcon = Icons.Outlined.UploadFile,
                        enabled = !form.isSaving && !form.isStagingAttachment,
                        onClick = {
                            onSystemPickerLaunched()
                            documentPickerLauncher.launch(arrayOf("application/pdf", "image/*"))
                        },
                        height = 50.dp,
                        modifier = Modifier.testTag("add_doc_upload_button")
                    )

                    val attachmentErrorMessage = pickerError ?: form.attachmentError
                    if (attachmentErrorMessage != null) {
                        Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                        Text(
                            text = attachmentErrorMessage,
                            style = MaterialTheme.typography.bodySmall,
                            color = VaultTheme.colors.error
                        )
                    }
                }

                if (form.saveError != null) {
                    Spacer(modifier = Modifier.height(VaultSpacing.Md))
                    Surface(
                        shape = VaultShapes.Card,
                        color = VaultTheme.colors.error.copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, VaultTheme.colors.error.copy(alpha = 0.4f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = form.saveError,
                            style = MaterialTheme.typography.bodySmall,
                            color = VaultTheme.colors.error,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                VaultButton(
                    text = when {
                        form.isSaving -> "Encrypting & Saving..."
                        form.isStagingAttachment -> "Staging Encrypted Draft..."
                        else -> "Encrypt & Save Document"
                    },
                    loading = form.isSaving || form.isStagingAttachment,
                    enabled = !form.isSaving && !form.isStagingAttachment,
                    onClick = onSaveClick,
                    showArrow = !form.isSaving && !form.isStagingAttachment,
                    modifier = Modifier.testTag("add_doc_save_button")
                )

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))
            }
        }
    }

    if (showTypeSheet) {
        SelectionBottomSheet(
            title = "Select Document Type",
            options = DocumentType.entries.map { it to it.label },
            selected = form.type,
            onSelect = {
                onTypeSelected(it)
                showTypeSheet = false
            },
            onDismiss = { showTypeSheet = false }
        )
    }

    if (showCategorySheet) {
        SelectionBottomSheet(
            title = "Select Category",
            options = DocumentCategory.entries.map { it to it.label },
            selected = form.category,
            onSelect = {
                onCategorySelected(it)
                showCategorySheet = false
            },
            onDismiss = { showCategorySheet = false }
        )
    }

    if (showIssueDatePicker) {
        val pickerState = rememberDatePickerState(initialSelectedDateMillis = form.issueDateMillis)
        DatePickerDialog(
            onDismissRequest = { showIssueDatePicker = false },
            confirmButton = {
                TextButton(
                    onClick = {
                        onIssueDateSelected(pickerState.selectedDateMillis)
                        showIssueDatePicker = false
                    }
                ) { Text("Select") }
            },
            dismissButton = {
                TextButton(onClick = { showIssueDatePicker = false }) { Text("Cancel") }
            }
        ) {
            DatePicker(state = pickerState)
        }
    }

    if (showExpiryDatePicker) {
        val pickerState = rememberDatePickerState(initialSelectedDateMillis = form.expiryDateMillis)
        DatePickerDialog(
            onDismissRequest = { showExpiryDatePicker = false },
            confirmButton = {
                TextButton(
                    onClick = {
                        onExpiryDateSelected(pickerState.selectedDateMillis)
                        showExpiryDatePicker = false
                    }
                ) { Text("Select") }
            },
            dismissButton = {
                TextButton(onClick = { showExpiryDatePicker = false }) { Text("Cancel") }
            }
        ) {
            DatePicker(state = pickerState)
        }
    }
}

@Composable
internal fun SelectorFieldBox(
    label: String,
    value: String,
    leadingIcon: androidx.compose.ui.graphics.vector.ImageVector,
    onClick: () -> Unit,
    testTag: String,
    enabled: Boolean = true,
    placeholder: String = "Select option",
    errorText: String? = null
) {
    Box(modifier = Modifier.fillMaxWidth()) {
        VaultTextField(
            value = value,
            onValueChange = {},
            label = label,
            placeholder = placeholder,
            leadingIcon = leadingIcon,
            readOnly = true,
            enabled = enabled,
            errorText = errorText,
            trailing = {
                Icon(
                    imageVector = Icons.Outlined.KeyboardArrowDown,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier
                        .padding(end = 12.dp)
                        .size(20.dp)
                )
            }
        )
        Box(
            modifier = Modifier
                .matchParentSize()
                .padding(top = 22.dp)
                .height(56.dp)
                .clickable(enabled = enabled, onClick = onClick)
                .testTag(testTag)
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun <T> SelectionBottomSheet(
    title: String,
    options: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    onDismiss: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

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
                text = title,
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(VaultSpacing.Md))

            options.forEach { (item, label) ->
                val isSelected = item == selected
                Surface(
                    onClick = { onSelect(item) },
                    shape = RoundedCornerShape(16.dp),
                    color = if (isSelected) VaultTheme.colors.accentSoftContainer else androidx.compose.ui.graphics.Color.Transparent,
                    border = if (isSelected) BorderStroke(1.dp, MaterialTheme.colorScheme.primary) else null,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 3.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = label,
                            style = MaterialTheme.typography.bodyLarge,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        if (isSelected) {
                            Icon(
                                imageVector = Icons.Rounded.Check,
                                contentDescription = "Selected",
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    }
                }
            }
        }
    }
}
