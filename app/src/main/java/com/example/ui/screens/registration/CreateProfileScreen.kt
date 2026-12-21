package com.example.ui.screens.registration

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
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
import androidx.compose.foundation.layout.imePadding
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
import androidx.compose.material.icons.outlined.CalendarMonth
import androidx.compose.material.icons.outlined.CameraAlt
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Email
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.PersonOutline
import androidx.compose.material.icons.outlined.Phone
import androidx.compose.material.icons.outlined.PhotoLibrary
import androidx.compose.material.icons.outlined.Wc
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material3.DatePicker
import androidx.compose.material3.DatePickerDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.domain.validation.CountryCodeOption
import com.example.domain.validation.FormValidators
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultOutlinedButton
import com.example.ui.components.VaultProfileAvatar
import com.example.ui.components.VaultStepProgress
import com.example.ui.components.VaultTextField
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.RegistrationUiState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CreateProfileScreen(
    uiState: RegistrationUiState,
    onFirstNameChange: (String) -> Unit,
    onLastNameChange: (String) -> Unit,
    onGenderSelected: (String) -> Unit,
    onDateOfBirthSelected: (Long?) -> Unit,
    onCountrySelected: (CountryCodeOption) -> Unit,
    onMobileChange: (String) -> Unit,
    onEmailChange: (String) -> Unit,
    onPhotoPicked: (android.net.Uri?) -> Unit,
    onCameraCaptured: (android.graphics.Bitmap?) -> Unit,
    onRemovePhoto: () -> Unit,
    onContinueClick: () -> Unit,
    onBackClick: () -> Unit
) {
    var showPhotoSheet by rememberSaveable { mutableStateOf(false) }
    var showGenderSheet by rememberSaveable { mutableStateOf(false) }
    var showCountrySheet by rememberSaveable { mutableStateOf(false) }
    var showDatePicker by rememberSaveable { mutableStateOf(false) }

    // Zero-permission Android Photo Picker
    val photoPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickVisualMedia()
    ) { uri ->
        if (uri != null) onPhotoPicked(uri)
    }

    // Optional lightweight camera preview capture without broad storage permission
    val cameraLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.TakePicturePreview()
    ) { bitmap ->
        if (bitmap != null) onCameraCaptured(bitmap)
    }

    val hasPhoto = uiState.photoUri != null || uiState.cameraPreviewBitmap != null

    VaultBackground {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
                .imePadding()
                .padding(horizontal = VaultSpacing.Xl, vertical = VaultSpacing.Sm),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 520.dp)
            ) {
                VaultTopBar(
                    title = "Create Profile",
                    onBackClick = onBackClick
                )
                Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                VaultStepProgress(currentStep = 1, totalSteps = 4)
            }

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .widthIn(max = 520.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(vertical = VaultSpacing.Lg),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "Let's get to know you",
                        style = MaterialTheme.typography.headlineLarge,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                    Text(
                        text = "Create your personal identity to start building your secure vault.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                // Profile photo selector card
                VaultGlassSurface(
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(VaultSpacing.Lg)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Md)
                    ) {
                        VaultProfileAvatar(
                            photoUri = uiState.photoUri,
                            cameraBitmap = uiState.cameraPreviewBitmap,
                            size = 80.dp
                        )
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(VaultSpacing.Xs)
                        ) {
                            Text(
                                text = "Profile photograph",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = if (hasPhoto) "Ready to represent your profile." else "Optional — add a photo from gallery or camera.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                VaultOutlinedButton(
                                    text = if (hasPhoto) "Replace" else "Choose Photo",
                                    onClick = { showPhotoSheet = true },
                                    height = 42.dp,
                                    modifier = Modifier
                                        .weight(1f)
                                        .testTag("choose_photo_button")
                                )
                                if (hasPhoto) {
                                    Surface(
                                        onClick = onRemovePhoto,
                                        shape = VaultShapes.ButtonSmall,
                                        color = VaultTheme.colors.error.copy(alpha = 0.12f),
                                        border = BorderStroke(1.dp, VaultTheme.colors.error.copy(alpha = 0.3f)),
                                        modifier = Modifier
                                            .size(48.dp)
                                            .testTag("remove_photo_button")
                                    ) {
                                        Box(contentAlignment = Alignment.Center) {
                                            Icon(
                                                imageVector = Icons.Outlined.DeleteOutline,
                                                contentDescription = "Remove photo",
                                                tint = VaultTheme.colors.error,
                                                modifier = Modifier.size(18.dp)
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Lg))

                // Form fields container
                VaultGlassSurface(
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(VaultSpacing.Lg)
                ) {
                    VaultTextField(
                        value = uiState.firstName,
                        onValueChange = onFirstNameChange,
                        label = "First Name",
                        placeholder = "Enter your first name",
                        leadingIcon = Icons.Outlined.PersonOutline,
                        errorText = uiState.firstNameError,
                        keyboardOptions = KeyboardOptions(
                            capitalization = KeyboardCapitalization.Words,
                            imeAction = ImeAction.Next
                        ),
                        inputTestTag = "reg_first_name_input"
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    VaultTextField(
                        value = uiState.lastName,
                        onValueChange = onLastNameChange,
                        label = "Last Name",
                        placeholder = "Enter your last name",
                        leadingIcon = Icons.Outlined.PersonOutline,
                        errorText = uiState.lastNameError,
                        keyboardOptions = KeyboardOptions(
                            capitalization = KeyboardCapitalization.Words,
                            imeAction = ImeAction.Next
                        ),
                        inputTestTag = "reg_last_name_input"
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    // Gender selector field
                    Box(modifier = Modifier.fillMaxWidth()) {
                        VaultTextField(
                            value = uiState.gender,
                            onValueChange = {},
                            label = "Gender",
                            placeholder = "Select gender",
                            leadingIcon = Icons.Outlined.Wc,
                            readOnly = true,
                            errorText = uiState.genderError,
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
                                .clickable { showGenderSheet = true }
                                .testTag("reg_gender_selector")
                        )
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    // Date of birth picker field
                    Box(modifier = Modifier.fillMaxWidth()) {
                        VaultTextField(
                            value = FormValidators.formatDate(uiState.dateOfBirthMillis),
                            onValueChange = {},
                            label = "Date of Birth",
                            placeholder = "Select your date of birth",
                            leadingIcon = Icons.Outlined.CalendarMonth,
                            readOnly = true,
                            errorText = uiState.dobError,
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
                                .clickable { showDatePicker = true }
                                .testTag("reg_dob_selector")
                        )
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    // Mobile number with country code defaulting to India (+91)
                    VaultTextField(
                        value = uiState.mobileNumber,
                        onValueChange = onMobileChange,
                        label = "Mobile Number",
                        placeholder = if (uiState.selectedCountry.dialCode == "+91") "10-digit mobile number" else "Phone number",
                        leadingIcon = Icons.Outlined.Phone,
                        errorText = uiState.mobileError,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Phone,
                            imeAction = ImeAction.Next
                        ),
                        prefix = {
                            Surface(
                                onClick = { showCountrySheet = true },
                                shape = RoundedCornerShape(10.dp),
                                color = VaultTheme.colors.accentSoftContainer,
                                modifier = Modifier.testTag("reg_country_code_button")
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = "${uiState.selectedCountry.isoCode} ${uiState.selectedCountry.dialCode}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    Icon(
                                        imageVector = Icons.Outlined.KeyboardArrowDown,
                                        contentDescription = "Select country code",
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(16.dp)
                                    )
                                }
                            }
                        },
                        inputTestTag = "reg_mobile_input"
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    VaultTextField(
                        value = uiState.email,
                        onValueChange = onEmailChange,
                        label = "Email Address",
                        placeholder = "you@example.com",
                        leadingIcon = Icons.Outlined.Email,
                        errorText = uiState.emailError,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Email,
                            imeAction = ImeAction.Done
                        ),
                        inputTestTag = "reg_email_input"
                    )
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                VaultButton(
                    text = "Continue",
                    onClick = onContinueClick,
                    showArrow = true,
                    modifier = Modifier.testTag("reg_profile_continue_button")
                )

                Spacer(modifier = Modifier.height(VaultSpacing.Md))
            }
        }
    }

    if (showPhotoSheet) {
        ModalBottomSheet(
            onDismissRequest = { showPhotoSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = MaterialTheme.colorScheme.surface,
            shape = VaultShapes.LargeSurface
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = VaultSpacing.Xl)
                    .padding(bottom = VaultSpacing.Xxl),
                verticalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)
            ) {
                Text(
                    text = "Choose profile photo",
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(4.dp))
                SheetOptionRow(
                    icon = Icons.Outlined.PhotoLibrary,
                    title = "Choose from gallery",
                    subtitle = "Uses Android Photo Picker (no broad storage access)",
                    onClick = {
                        showPhotoSheet = false
                        photoPickerLauncher.launch(
                            PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                        )
                    }
                )
                SheetOptionRow(
                    icon = Icons.Outlined.CameraAlt,
                    title = "Take a photo",
                    subtitle = "Capture a quick profile preview with camera",
                    onClick = {
                        showPhotoSheet = false
                        cameraLauncher.launch(null)
                    }
                )
                if (hasPhoto) {
                    SheetOptionRow(
                        icon = Icons.Outlined.DeleteOutline,
                        title = "Remove current photo",
                        subtitle = "Revert to default profile icon",
                        destructive = true,
                        onClick = {
                            showPhotoSheet = false
                            onRemovePhoto()
                        }
                    )
                }
            }
        }
    }

    if (showGenderSheet) {
        ModalBottomSheet(
            onDismissRequest = { showGenderSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = MaterialTheme.colorScheme.surface,
            shape = VaultShapes.LargeSurface
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = VaultSpacing.Xl)
                    .padding(bottom = VaultSpacing.Xxl),
                verticalArrangement = Arrangement.spacedBy(VaultSpacing.Xs)
            ) {
                Text(
                    text = "Select gender",
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                FormValidators.genderOptions.forEach { option ->
                    SelectableSheetRow(
                        title = option,
                        selected = uiState.gender == option,
                        onClick = {
                            onGenderSelected(option)
                            showGenderSheet = false
                        }
                    )
                }
            }
        }
    }

    if (showCountrySheet) {
        ModalBottomSheet(
            onDismissRequest = { showCountrySheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = MaterialTheme.colorScheme.surface,
            shape = VaultShapes.LargeSurface
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = VaultSpacing.Xl)
                    .padding(bottom = VaultSpacing.Xxl),
                verticalArrangement = Arrangement.spacedBy(VaultSpacing.Xs)
            ) {
                Text(
                    text = "Country code",
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                FormValidators.countryCodes.forEach { country ->
                    SelectableSheetRow(
                        title = "${country.name} (${country.dialCode})",
                        selected = uiState.selectedCountry.isoCode == country.isoCode,
                        onClick = {
                            onCountrySelected(country)
                            showCountrySheet = false
                        }
                    )
                }
            }
        }
    }

    if (showDatePicker) {
        val pickerState = rememberDatePickerState(
            initialSelectedDateMillis = uiState.dateOfBirthMillis
        )
        DatePickerDialog(
            onDismissRequest = { showDatePicker = false },
            confirmButton = {
                TextButton(onClick = {
                    onDateOfBirthSelected(pickerState.selectedDateMillis)
                    showDatePicker = false
                }) {
                    Text("Confirm", color = MaterialTheme.colorScheme.primary)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDatePicker = false }) {
                    Text("Cancel", color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        ) {
            DatePicker(state = pickerState)
        }
    }
}

@Composable
private fun SheetOptionRow(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String,
    destructive: Boolean = false,
    onClick: () -> Unit
) {
    val tint = if (destructive) VaultTheme.colors.error else MaterialTheme.colorScheme.primary
    Surface(
        onClick = onClick,
        shape = VaultShapes.Card,
        color = VaultTheme.colors.surfaceElevated,
        border = BorderStroke(1.dp, VaultTheme.colors.border),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(22.dp))
            Spacer(modifier = Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    color = if (destructive) VaultTheme.colors.error else MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun SelectableSheetRow(
    title: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    val bg by animateColorAsState(
        targetValue = if (selected) VaultTheme.colors.accentSoftContainer else Color.Transparent,
        animationSpec = tween(if (VaultTheme.isReducedMotion) 0 else 160),
        label = "sheet_row_bg"
    )
    Surface(
        shape = VaultShapes.InputField,
        color = bg,
        border = BorderStroke(
            width = if (selected) 1.5.dp else 1.dp,
            color = if (selected) MaterialTheme.colorScheme.primary else VaultTheme.colors.borderSubtle
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clip(VaultShapes.InputField)
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurface
            )
            if (selected) {
                Icon(
                    imageVector = Icons.Rounded.Check,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
            }
        }
    }
}
