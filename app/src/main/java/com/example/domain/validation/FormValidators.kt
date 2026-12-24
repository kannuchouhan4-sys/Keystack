package com.example.domain.validation

import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

data class CountryCodeOption(
    val name: String,
    val isoCode: String,
    val dialCode: String
)

enum class PasswordStrength(val label: String, val score: Float) {
    EMPTY("", 0f),
    WEAK("Weak", 0.33f),
    FAIR("Fair", 0.66f),
    STRONG("Strong", 1f)
}

/**
 * Pure Kotlin validation helpers shared across Registration, Login, and Recovery forms.
 */
object FormValidators {

    val countryCodes: List<CountryCodeOption> = listOf(
        CountryCodeOption("India", "IN", "+91"),
        CountryCodeOption("United States", "US", "+1"),
        CountryCodeOption("United Kingdom", "GB", "+44"),
        CountryCodeOption("Canada", "CA", "+1"),
        CountryCodeOption("Australia", "AU", "+61"),
        CountryCodeOption("Singapore", "SG", "+65"),
        CountryCodeOption("United Arab Emirates", "AE", "+971"),
        CountryCodeOption("Germany", "DE", "+49")
    )

    val defaultCountry: CountryCodeOption = countryCodes.first()

    val genderOptions: List<String> = listOf(
        "Male",
        "Female",
        "Non-binary",
        "Prefer not to say"
    )

    private val emailRegex = Regex("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$")

    fun validateName(value: String, fieldLabel: String): String? {
        val trimmed = value.trim()
        return when {
            trimmed.isEmpty() -> "$fieldLabel is required."
            trimmed.length < 2 -> "$fieldLabel must be at least 2 characters."
            trimmed.any { it.isDigit() } -> "$fieldLabel should not contain numbers."
            else -> null
        }
    }

    fun validateGender(gender: String): String? =
        if (gender.isBlank()) "Please select a gender option." else null

    fun validateDateOfBirth(dateMillis: Long?): String? {
        if (dateMillis == null) return "Date of birth is required."
        val today = Calendar.getInstance().apply {
            set(Calendar.HOUR_OF_DAY, 23)
            set(Calendar.MINUTE, 59)
            set(Calendar.SECOND, 59)
            set(Calendar.MILLISECOND, 999)
        }.timeInMillis
        if (dateMillis > today) return "Date of birth cannot be in the future."
        val minCalendar = Calendar.getInstance().apply { add(Calendar.YEAR, -120) }
        if (dateMillis < minCalendar.timeInMillis) return "Please enter a valid date of birth."
        return null
    }

    fun formatDate(dateMillis: Long?): String {
        if (dateMillis == null) return ""
        val formatter = SimpleDateFormat("dd MMM yyyy", Locale.getDefault())
        return formatter.format(Date(dateMillis))
    }

    fun validateMobile(dialCode: String, number: String): String? {
        val digits = number.filter { it.isDigit() }
        return when {
            digits.isEmpty() -> "Mobile number is required."
            dialCode == "+91" && digits.length != 10 -> "Enter a valid 10-digit Indian mobile number."
            digits.length < 7 || digits.length > 15 -> "Enter a valid mobile number."
            else -> null
        }
    }

    fun validateEmail(email: String): String? {
        val trimmed = email.trim()
        return when {
            trimmed.isEmpty() -> "Email address is required."
            !emailRegex.matches(trimmed) -> "Enter a valid email address."
            else -> null
        }
    }

    fun validatePin(pin: String): String? = when {
        pin.length != 6 -> "PIN must be exactly 6 digits."
        !pin.all { it in '0'..'9' } -> "PIN must contain digits only."
        else -> null
    }

    fun evaluatePasswordStrength(password: String): PasswordStrength {
        if (password.isEmpty()) return PasswordStrength.EMPTY
        var points = 0
        if (password.length >= 8) points++
        if (password.length >= 12) points++
        if (password.any { it.isUpperCase() } && password.any { it.isLowerCase() }) points++
        if (password.any { it.isDigit() }) points++
        if (password.any { !it.isLetterOrDigit() }) points++
        return when {
            points <= 2 -> PasswordStrength.WEAK
            points == 3 -> PasswordStrength.FAIR
            else -> PasswordStrength.STRONG
        }
    }

    fun validatePassword(password: String): String? = when {
        password.isEmpty() -> "Password is required."
        password.length < 8 -> "Password must be at least 8 characters."
        !password.any { it.isLetter() } -> "Include at least one letter."
        !password.any { it.isDigit() } -> "Include at least one number."
        else -> null
    }

    fun validateOtp(otp: String): String? = when {
        otp.length != 6 -> "Enter all 6 digits of the verification code."
        !otp.all { it in '0'..'9' } -> "Verification code must contain digits only."
        else -> null
    }

    fun validateRecoveryInput(input: String): String? {
        val trimmed = input.trim()
        return if (trimmed.length < 8) {
            "Enter your recovery key phrase or backup code."
        } else {
            null
        }
    }
}
