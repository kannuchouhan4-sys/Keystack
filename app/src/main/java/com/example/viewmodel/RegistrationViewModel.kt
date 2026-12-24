package com.example.viewmodel

import android.graphics.Bitmap
import android.net.Uri
import androidx.lifecycle.ViewModel
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.validation.CountryCodeOption
import com.example.domain.validation.FormValidators
import com.example.domain.validation.PasswordStrength
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * Holds registration form state across back navigation within the registration flow.
 *
 * Non-sensitive profile fields are retained for the registration summary screen.
 * Sensitive PIN/password inputs exist strictly in short-lived memory and are cleared
 * whenever the user finishes or abandons the flow. Nothing is persisted to DataStore.
 */
data class RegistrationUiState(
    val firstName: String = "",
    val lastName: String = "",
    val gender: String = "",
    val dateOfBirthMillis: Long? = null,
    val selectedCountry: CountryCodeOption = FormValidators.defaultCountry,
    val mobileNumber: String = "",
    val email: String = "",
    val photoUri: Uri? = null,
    val cameraPreviewBitmap: Bitmap? = null,
    val firstNameError: String? = null,
    val lastNameError: String? = null,
    val genderError: String? = null,
    val dobError: String? = null,
    val mobileError: String? = null,
    val emailError: String? = null,
    val securityMethod: ProfileSecurityMethod = ProfileSecurityMethod.PIN,
    val secretError: String? = null,
    val confirmError: String? = null,
    val secretConfirmed: Boolean = false
) {
    val fullName: String
        get() = listOf(firstName.trim(), lastName.trim())
            .filter { it.isNotEmpty() }
            .joinToString(" ")
            .ifEmpty { "KeyStack User" }
}

class RegistrationViewModel : ViewModel() {

    private val _uiState = MutableStateFlow(RegistrationUiState())
    val uiState: StateFlow<RegistrationUiState> = _uiState.asStateFlow()

    // Short-lived in-memory secret buffers (cleared on completion or abandonment, never logged/persisted)
    private val _secretInput = MutableStateFlow("")
    val secretInput: StateFlow<String> = _secretInput.asStateFlow()

    private val _confirmInput = MutableStateFlow("")
    val confirmInput: StateFlow<String> = _confirmInput.asStateFlow()

    val passwordStrength: PasswordStrength
        get() = FormValidators.evaluatePasswordStrength(_secretInput.value)

    fun onFirstNameChange(value: String) {
        _uiState.update { it.copy(firstName = value, firstNameError = null) }
    }

    fun onLastNameChange(value: String) {
        _uiState.update { it.copy(lastName = value, lastNameError = null) }
    }

    fun onGenderSelected(gender: String) {
        _uiState.update { it.copy(gender = gender, genderError = null) }
    }

    fun onDateOfBirthSelected(millis: Long?) {
        _uiState.update { it.copy(dateOfBirthMillis = millis, dobError = null) }
    }

    fun onCountrySelected(option: CountryCodeOption) {
        _uiState.update { it.copy(selectedCountry = option, mobileError = null) }
    }

    fun onMobileChange(value: String) {
        val cleaned = value.filter { it.isDigit() }.take(15)
        _uiState.update { it.copy(mobileNumber = cleaned, mobileError = null) }
    }

    fun onEmailChange(value: String) {
        _uiState.update { it.copy(email = value, emailError = null) }
    }

    fun onPhotoPicked(uri: Uri?) {
        _uiState.update { it.copy(photoUri = uri, cameraPreviewBitmap = null) }
    }

    fun onCameraPhotoCaptured(bitmap: Bitmap?) {
        if (bitmap != null) {
            _uiState.update { it.copy(cameraPreviewBitmap = bitmap, photoUri = null) }
        }
    }

    fun onRemovePhoto() {
        _uiState.update { it.copy(photoUri = null, cameraPreviewBitmap = null) }
    }

    fun validateProfileStep(): Boolean {
        val current = _uiState.value
        val firstErr = FormValidators.validateName(current.firstName, "First name")
        val lastErr = FormValidators.validateName(current.lastName, "Last name")
        val genderErr = FormValidators.validateGender(current.gender)
        val dobErr = FormValidators.validateDateOfBirth(current.dateOfBirthMillis)
        val mobileErr = FormValidators.validateMobile(current.selectedCountry.dialCode, current.mobileNumber)
        val emailErr = FormValidators.validateEmail(current.email)

        _uiState.update {
            it.copy(
                firstNameError = firstErr,
                lastNameError = lastErr,
                genderError = genderErr,
                dobError = dobErr,
                mobileError = mobileErr,
                emailError = emailErr
            )
        }
        return firstErr == null && lastErr == null && genderErr == null &&
            dobErr == null && mobileErr == null && emailErr == null
    }

    fun onSecurityMethodChange(method: ProfileSecurityMethod) {
        if (_uiState.value.securityMethod != method) {
            clearSecrets()
            _uiState.update {
                it.copy(
                    securityMethod = method,
                    secretError = null,
                    confirmError = null,
                    secretConfirmed = false
                )
            }
        }
    }

    fun onSecretInputChange(value: String) {
        val filtered = if (_uiState.value.securityMethod == ProfileSecurityMethod.PIN) {
            value.filter { it in '0'..'9' }.take(6)
        } else {
            value.take(64)
        }
        _secretInput.value = filtered
        _uiState.update { it.copy(secretError = null, secretConfirmed = false) }
    }

    fun onConfirmInputChange(value: String) {
        val filtered = if (_uiState.value.securityMethod == ProfileSecurityMethod.PIN) {
            value.filter { it in '0'..'9' }.take(6)
        } else {
            value.take(64)
        }
        _confirmInput.value = filtered
        val matched = filtered.isNotEmpty() && filtered == _secretInput.value
        _uiState.update {
            it.copy(
                confirmError = null,
                secretConfirmed = matched
            )
        }
    }

    fun validateSecuritySetup(): Boolean {
        val secret = _secretInput.value
        val err = if (_uiState.value.securityMethod == ProfileSecurityMethod.PIN) {
            FormValidators.validatePin(secret)
        } else {
            FormValidators.validatePassword(secret)
        }
        _uiState.update { it.copy(secretError = err, confirmError = null, secretConfirmed = false) }
        if (err == null) {
            _confirmInput.value = ""
        }
        return err == null
    }

    fun validateSecurityConfirmation(): Boolean {
        val confirm = _confirmInput.value
        val secret = _secretInput.value
        val formatErr = if (_uiState.value.securityMethod == ProfileSecurityMethod.PIN) {
            FormValidators.validatePin(confirm)
        } else {
            if (confirm.isEmpty()) "Please re-enter your password." else null
        }
        val err = formatErr ?: if (confirm != secret) {
            if (_uiState.value.securityMethod == ProfileSecurityMethod.PIN) {
                "PIN entries do not match. Try again."
            } else {
                "Passwords do not match. Try again."
            }
        } else null

        _uiState.update { it.copy(confirmError = err, secretConfirmed = err == null) }
        return err == null
    }

    fun clearConfirmBuffer() {
        _confirmInput.value = ""
        _uiState.update { it.copy(confirmError = null, secretConfirmed = false) }
    }

    fun clearSecrets() {
        _secretInput.value = ""
        _confirmInput.value = ""
        _uiState.update { it.copy(secretError = null, confirmError = null, secretConfirmed = false) }
    }

    fun resetFlow() {
        clearSecrets()
        _uiState.value = RegistrationUiState()
    }

    override fun onCleared() {
        clearSecrets()
        super.onCleared()
    }
}
