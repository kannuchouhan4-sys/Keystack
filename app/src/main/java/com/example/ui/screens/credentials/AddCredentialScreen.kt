package com.example.ui.screens.credentials

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AccountBalance
import androidx.compose.material.icons.outlined.Badge
import androidx.compose.material.icons.outlined.CreditCard
import androidx.compose.material.icons.outlined.DateRange
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.LocationOn
import androidx.compose.material.icons.automirrored.outlined.Notes
import androidx.compose.material.icons.outlined.PersonOutline
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material.icons.outlined.Tag
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.example.domain.vault.BankAccountType
import com.example.domain.vault.CardNetwork
import com.example.domain.vault.CredentialCategory
import com.example.domain.vault.CredentialDraft
import com.example.domain.vault.VaultStorageNotices
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultFilterChip
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultOutlinedButton
import com.example.ui.components.VaultStorageNoticeCard
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.screens.documents.SelectionBottomSheet
import com.example.ui.screens.documents.SelectorFieldBox
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.CredentialFormUiState

/**
 * Dynamic Add / Edit Credential form backed strictly by in-memory ViewModel state
 * (never rememberSaveable for sensitive values).
 *
 * Intentionally omits CVV, card PIN, ATM PIN, UPI PIN, and OTP inputs.
 */
@Composable
fun AddCredentialScreen(
    formState: CredentialFormUiState,
    onUpdateDraft: ((CredentialDraft) -> CredentialDraft) -> Unit,
    onSaveClick: () -> Unit,
    onCancelClick: () -> Unit,
    onClearFormOnLeave: () -> Unit
) {
    val draft = formState.draft
    val errors = formState.errors

    // Non-saveable reveal toggles for sensitive input fields
    var revealAccountNumber by remember { mutableStateOf(false) }
    var revealCardNumber by remember { mutableStateOf(false) }
    var revealSecretValue by remember { mutableStateOf(false) }

    var showAccountTypeSheet by remember { mutableStateOf(false) }
    var showCardNetworkSheet by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose {
            revealAccountNumber = false
            revealCardNumber = false
            revealSecretValue = false
            onClearFormOnLeave()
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
                title = if (formState.isEditing) "Edit Credential" else "Add Credential",
                onBackClick = onCancelClick,
                modifier = Modifier.widthIn(max = 600.dp)
            )

            if (formState.isLoading) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    CircularProgressIndicator(
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(32.dp)
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Md))
                    Text(
                        text = "Decrypting credential...",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                return@Column
            }

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .widthIn(max = 600.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(vertical = VaultSpacing.Md)
            ) {
                VaultStorageNoticeCard(message = VaultStorageNotices.CREDENTIAL_SECURITY_NOTE)

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                Text(
                    text = "Category",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 4.dp, bottom = VaultSpacing.Xs)
                )

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Xs)
                ) {
                    CredentialCategory.entries.forEach { category ->
                        VaultFilterChip(
                            label = category.label,
                            leadingIcon = category.icon,
                            selected = draft.category == category,
                            onClick = {
                                if (!formState.isEditing && !formState.isSaving) {
                                    revealAccountNumber = false
                                    revealCardNumber = false
                                    revealSecretValue = false
                                    onUpdateDraft { it.copy(category = category) }
                                }
                            }
                        )
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                VaultGlassSurface(
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(VaultSpacing.Lg)
                ) {
                    when (draft.category) {
                        CredentialCategory.BANK_ACCOUNTS -> BankAccountFields(
                            draft = draft,
                            errors = errors,
                            enabled = !formState.isSaving,
                            revealAccountNumber = revealAccountNumber,
                            onToggleRevealAccount = { revealAccountNumber = !revealAccountNumber },
                            onOpenAccountTypeSheet = { showAccountTypeSheet = true },
                            onUpdateDraft = onUpdateDraft
                        )

                        CredentialCategory.CREDIT_CARDS,
                        CredentialCategory.DEBIT_CARDS -> CardFields(
                            draft = draft,
                            errors = errors,
                            enabled = !formState.isSaving,
                            revealCardNumber = revealCardNumber,
                            onToggleRevealCard = { revealCardNumber = !revealCardNumber },
                            onOpenNetworkSheet = { showCardNetworkSheet = true },
                            onUpdateDraft = onUpdateDraft
                        )

                        CredentialCategory.UPI -> UpiFields(
                            draft = draft,
                            errors = errors,
                            enabled = !formState.isSaving,
                            onUpdateDraft = onUpdateDraft
                        )

                        CredentialCategory.OTHER -> OtherCredentialFields(
                            draft = draft,
                            errors = errors,
                            enabled = !formState.isSaving,
                            revealSecret = revealSecretValue,
                            onToggleRevealSecret = { revealSecretValue = !revealSecretValue },
                            onUpdateDraft = onUpdateDraft
                        )
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    VaultTextField(
                        value = draft.notes,
                        onValueChange = { value ->
                            onUpdateDraft { it.copy(notes = value.take(500)) }
                        },
                        label = "Notes (optional)",
                        placeholder = "Helpful reminders (never enter PINs or CVV)",
                        leadingIcon = Icons.AutoMirrored.Outlined.Notes,
                        singleLine = false,
                        enabled = !formState.isSaving,
                        inputTestTag = "add_cred_notes_input"
                    )
                }

                if (formState.saveError != null) {
                    Spacer(modifier = Modifier.height(VaultSpacing.Md))
                    Surface(
                        shape = VaultShapes.Card,
                        color = VaultTheme.colors.error.copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, VaultTheme.colors.error.copy(alpha = 0.4f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = formState.saveError,
                            style = MaterialTheme.typography.bodySmall,
                            color = VaultTheme.colors.error,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                VaultButton(
                    text = when {
                        formState.isSaving -> "Encrypting & Saving..."
                        formState.isEditing -> "Update & Re-encrypt"
                        else -> "Encrypt & Save Credential"
                    },
                    loading = formState.isSaving,
                    enabled = !formState.isSaving,
                    showArrow = !formState.isSaving,
                    onClick = onSaveClick,
                    modifier = Modifier.testTag("add_cred_save_button")
                )

                Spacer(modifier = Modifier.height(VaultSpacing.Sm))

                VaultOutlinedButton(
                    text = "Cancel",
                    enabled = !formState.isSaving,
                    onClick = onCancelClick,
                    height = 50.dp,
                    modifier = Modifier.testTag("add_cred_cancel_button")
                )

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))
            }
        }
    }

    if (showAccountTypeSheet) {
        SelectionBottomSheet(
            title = "Select Account Type",
            options = BankAccountType.entries.map { it to it.label },
            selected = draft.accountType,
            onSelect = { selected ->
                onUpdateDraft { it.copy(accountType = selected) }
                showAccountTypeSheet = false
            },
            onDismiss = { showAccountTypeSheet = false }
        )
    }

    if (showCardNetworkSheet) {
        SelectionBottomSheet(
            title = "Select Card Network",
            options = CardNetwork.entries.map { it to it.label },
            selected = draft.cardNetwork,
            onSelect = { selected ->
                onUpdateDraft { it.copy(cardNetwork = selected) }
                showCardNetworkSheet = false
            },
            onDismiss = { showCardNetworkSheet = false }
        )
    }
}

@Composable
private fun BankAccountFields(
    draft: CredentialDraft,
    errors: com.example.domain.vault.CredentialValidationErrors,
    enabled: Boolean,
    revealAccountNumber: Boolean,
    onToggleRevealAccount: () -> Unit,
    onOpenAccountTypeSheet: () -> Unit,
    onUpdateDraft: ((CredentialDraft) -> CredentialDraft) -> Unit
) {
    VaultTextField(
        value = draft.nickname,
        onValueChange = { v -> onUpdateDraft { it.copy(nickname = v.take(60)) } },
        label = "Account Nickname",
        placeholder = "e.g., Primary Salary Account",
        leadingIcon = Icons.Outlined.Badge,
        errorText = errors.primaryTitleError,
        enabled = enabled,
        inputTestTag = "add_cred_nickname_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.bankName,
        onValueChange = { v -> onUpdateDraft { it.copy(bankName = v.take(60)) } },
        label = "Bank Name",
        placeholder = "e.g., HDFC Bank",
        leadingIcon = Icons.Outlined.AccountBalance,
        errorText = errors.bankNameError,
        enabled = enabled,
        inputTestTag = "add_cred_bank_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.accountHolderName,
        onValueChange = { v -> onUpdateDraft { it.copy(accountHolderName = v.take(80)) } },
        label = "Account Holder Name (optional)",
        placeholder = "Name as on bank account",
        leadingIcon = Icons.Outlined.PersonOutline,
        enabled = enabled,
        inputTestTag = "add_cred_holder_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.accountNumber,
        onValueChange = { v -> onUpdateDraft { it.copy(accountNumber = v.take(28)) } },
        label = "Account Number",
        placeholder = "Enter account number",
        leadingIcon = Icons.Outlined.Tag,
        errorText = errors.accountNumberError,
        enabled = enabled,
        visualTransformation = if (revealAccountNumber) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        trailing = {
            IconButton(onClick = onToggleRevealAccount) {
                Icon(
                    imageVector = if (revealAccountNumber) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                    contentDescription = if (revealAccountNumber) "Hide account number" else "Show account number",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp)
                )
            }
        },
        inputTestTag = "add_cred_account_number_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.ifscCode,
        onValueChange = { v -> onUpdateDraft { it.copy(ifscCode = v.uppercase().take(11)) } },
        label = "IFSC Code (optional)",
        placeholder = "e.g., HDFC0001234",
        leadingIcon = Icons.Outlined.Tag,
        errorText = errors.ifscError,
        enabled = enabled,
        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters),
        inputTestTag = "add_cred_ifsc_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.branchName,
        onValueChange = { v -> onUpdateDraft { it.copy(branchName = v.take(80)) } },
        label = "Branch Name (optional)",
        placeholder = "e.g., Indiranagar Branch",
        leadingIcon = Icons.Outlined.LocationOn,
        enabled = enabled,
        inputTestTag = "add_cred_branch_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    SelectorFieldBox(
        label = "Account Type",
        value = draft.accountType.label,
        leadingIcon = Icons.Outlined.AccountBalance,
        onClick = onOpenAccountTypeSheet,
        enabled = enabled,
        testTag = "add_cred_account_type_selector"
    )
}

@Composable
private fun CardFields(
    draft: CredentialDraft,
    errors: com.example.domain.vault.CredentialValidationErrors,
    enabled: Boolean,
    revealCardNumber: Boolean,
    onToggleRevealCard: () -> Unit,
    onOpenNetworkSheet: () -> Unit,
    onUpdateDraft: ((CredentialDraft) -> CredentialDraft) -> Unit
) {
    VaultTextField(
        value = draft.nickname,
        onValueChange = { v -> onUpdateDraft { it.copy(nickname = v.take(60)) } },
        label = "Card Nickname",
        placeholder = if (draft.category == CredentialCategory.CREDIT_CARDS) {
            "e.g., Travel Rewards Card"
        } else {
            "e.g., Daily Debit Card"
        },
        leadingIcon = Icons.Outlined.CreditCard,
        errorText = errors.primaryTitleError,
        enabled = enabled,
        inputTestTag = "add_cred_nickname_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.cardholderName,
        onValueChange = { v -> onUpdateDraft { it.copy(cardholderName = v.take(80)) } },
        label = "Cardholder Name (optional)",
        placeholder = "Name printed on card",
        leadingIcon = Icons.Outlined.PersonOutline,
        enabled = enabled,
        inputTestTag = "add_cred_cardholder_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.bankName,
        onValueChange = { v -> onUpdateDraft { it.copy(bankName = v.take(60)) } },
        label = "Bank Name",
        placeholder = "e.g., ICICI Bank",
        leadingIcon = Icons.Outlined.AccountBalance,
        errorText = errors.bankNameError,
        enabled = enabled,
        inputTestTag = "add_cred_bank_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.cardNumber,
        onValueChange = { v -> onUpdateDraft { it.copy(cardNumber = v.filter { c -> c.isDigit() }.take(19)) } },
        label = "Card Number",
        placeholder = "Digits only — never enter CVV or PIN",
        leadingIcon = Icons.Outlined.Tag,
        errorText = errors.cardNumberError,
        enabled = enabled,
        visualTransformation = if (revealCardNumber) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        trailing = {
            IconButton(onClick = onToggleRevealCard) {
                Icon(
                    imageVector = if (revealCardNumber) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                    contentDescription = if (revealCardNumber) "Hide card number" else "Show card number",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp)
                )
            }
        },
        inputTestTag = "add_cred_card_number_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    SelectorFieldBox(
        label = "Card Network",
        value = draft.cardNetwork.label,
        leadingIcon = Icons.Outlined.CreditCard,
        onClick = onOpenNetworkSheet,
        enabled = enabled,
        testTag = "add_cred_network_selector"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)
    ) {
        VaultTextField(
            value = draft.expiryMonth,
            onValueChange = { v -> onUpdateDraft { it.copy(expiryMonth = v.filter { c -> c.isDigit() }.take(2)) } },
            label = "Expiry Month",
            placeholder = "MM",
            leadingIcon = Icons.Outlined.DateRange,
            enabled = enabled,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.weight(1f),
            inputTestTag = "add_cred_expiry_month_input"
        )
        VaultTextField(
            value = draft.expiryYear,
            onValueChange = { v -> onUpdateDraft { it.copy(expiryYear = v.filter { c -> c.isDigit() }.take(4)) } },
            label = "Expiry Year",
            placeholder = "YYYY",
            leadingIcon = Icons.Outlined.DateRange,
            enabled = enabled,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.weight(1f),
            inputTestTag = "add_cred_expiry_year_input"
        )
    }
    if (errors.expiryError != null) {
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = errors.expiryError,
            style = MaterialTheme.typography.bodySmall,
            color = VaultTheme.colors.error,
            modifier = Modifier.padding(start = 4.dp)
        )
    }
}

@Composable
private fun UpiFields(
    draft: CredentialDraft,
    errors: com.example.domain.vault.CredentialValidationErrors,
    enabled: Boolean,
    onUpdateDraft: ((CredentialDraft) -> CredentialDraft) -> Unit
) {
    VaultTextField(
        value = draft.upiId,
        onValueChange = { v -> onUpdateDraft { it.copy(upiId = v.take(80)) } },
        label = "UPI ID",
        placeholder = "e.g., name@okaxis",
        leadingIcon = Icons.Outlined.QrCode2,
        errorText = errors.upiIdError,
        enabled = enabled,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
        inputTestTag = "add_cred_upi_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.providerName,
        onValueChange = { v -> onUpdateDraft { it.copy(providerName = v.take(60)) } },
        label = "Provider Name (optional)",
        placeholder = "e.g., Google Pay, PhonePe, BHIM",
        leadingIcon = Icons.Outlined.AccountBalance,
        enabled = enabled,
        inputTestTag = "add_cred_provider_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.nickname,
        onValueChange = { v -> onUpdateDraft { it.copy(nickname = v.take(60)) } },
        label = "Account Nickname",
        placeholder = "e.g., Personal UPI",
        leadingIcon = Icons.Outlined.Badge,
        errorText = errors.primaryTitleError,
        enabled = enabled,
        inputTestTag = "add_cred_nickname_input"
    )
}

@Composable
private fun OtherCredentialFields(
    draft: CredentialDraft,
    errors: com.example.domain.vault.CredentialValidationErrors,
    enabled: Boolean,
    revealSecret: Boolean,
    onToggleRevealSecret: () -> Unit,
    onUpdateDraft: ((CredentialDraft) -> CredentialDraft) -> Unit
) {
    VaultTextField(
        value = draft.title,
        onValueChange = { v -> onUpdateDraft { it.copy(title = v.take(80)) } },
        label = "Credential Title",
        placeholder = "e.g., Work Portal Login",
        leadingIcon = Icons.Outlined.Badge,
        errorText = errors.primaryTitleError,
        enabled = enabled,
        inputTestTag = "add_cred_title_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.username,
        onValueChange = { v -> onUpdateDraft { it.copy(username = v.take(120)) } },
        label = "Username or Identifier",
        placeholder = "Email, handle, or ID",
        leadingIcon = Icons.Outlined.PersonOutline,
        enabled = enabled,
        inputTestTag = "add_cred_username_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.secretValue,
        onValueChange = { v -> onUpdateDraft { it.copy(secretValue = v.take(256)) } },
        label = "Secret Value",
        placeholder = "Enter password, token, or recovery note",
        leadingIcon = Icons.Outlined.Key,
        errorText = errors.secretValueError,
        enabled = enabled,
        visualTransformation = if (revealSecret) VisualTransformation.None else PasswordVisualTransformation(),
        trailing = {
            IconButton(onClick = onToggleRevealSecret) {
                Icon(
                    imageVector = if (revealSecret) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                    contentDescription = if (revealSecret) "Hide secret" else "Show secret",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp)
                )
            }
        },
        inputTestTag = "add_cred_secret_input"
    )
    Spacer(modifier = Modifier.height(VaultSpacing.Md))

    VaultTextField(
        value = draft.website,
        onValueChange = { v -> onUpdateDraft { it.copy(website = v.take(120)) } },
        label = "Website or Service (optional)",
        placeholder = "e.g., portal.example.com",
        leadingIcon = Icons.Outlined.Language,
        enabled = enabled,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
        inputTestTag = "add_cred_website_input"
    )
}
