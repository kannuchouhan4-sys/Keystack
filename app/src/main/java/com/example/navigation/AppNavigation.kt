package com.example.navigation

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.IntentFilter
import androidx.core.net.toUri
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.example.auth.AuthOtpMode
import com.example.domain.auth.ProfilePhotoStore
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.vault.CredentialCategory
import com.example.viewmodel.AuthNavEvent
import com.example.ui.components.VaultThemeSelector
import com.example.ui.screens.SplashScreen
import com.example.ui.screens.WelcomeScreen
import com.example.ui.screens.backup.BackupAndRecoveryScreen
import com.example.ui.screens.credentials.AddCredentialScreen
import com.example.ui.screens.credentials.CredentialDetailsScreen
import com.example.ui.screens.credentials.CredentialsScreen
import com.example.ui.screens.dashboard.DashboardScreen
import com.example.ui.screens.documents.AddDocumentScreen
import com.example.ui.screens.documents.DocumentDetailsScreen
import com.example.ui.screens.documents.DocumentListScreen
import com.example.ui.screens.documents.DocumentViewerScreen
import com.example.ui.screens.login.LoginEmailScreen
import com.example.ui.screens.login.OtpVerificationScreen
import com.example.ui.screens.login.ProfileSelectionScreen
import com.example.ui.screens.login.ProfileUnlockScreen
import com.example.ui.screens.login.RecoveryScreen
import com.example.ui.screens.login.SecurityMigrationScreen
import com.example.ui.screens.account.AccountSettingsScreen
import com.example.ui.screens.account.EmailChangeOtpScreen
import com.example.ui.screens.account.EmailChangeScreen
import com.example.ui.screens.profile.ProfileManagementScreen
import com.example.ui.screens.profile.ProfileScreen
import com.example.ui.screens.registration.CreateProfileScreen
import com.example.ui.screens.registration.FirstDocumentIntroScreen
import com.example.ui.screens.registration.RecoveryIntroScreen
import com.example.ui.screens.registration.RecoveryKeySetupScreen
import com.example.ui.screens.registration.RegistrationSuccessScreen
import com.example.ui.screens.registration.SecurityConfirmationScreen
import com.example.ui.screens.registration.SecuritySetupScreen
import com.example.ui.theme.AppThemeMode
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultTheme
import com.example.viewmodel.AuthViewModel
import com.example.viewmodel.BackupViewModel
import com.example.viewmodel.LoginViewModel
import com.example.viewmodel.RegistrationUiState
import com.example.viewmodel.RegistrationViewModel
import com.example.viewmodel.VaultNavEvent
import com.example.viewmodel.VaultViewModel

/**
 * Navigation host connecting splash, welcome, Supabase Email OTP account auth, registration,
 * Milestone 6 local authentication, recovery, biometrics, hard app-lock gating, lifecycle
 * auto-lock, and encrypted vault flows.
 */
@Composable
fun AppNavigation(
    themeMode: AppThemeMode,
    onSelectThemeMode: (AppThemeMode) -> Unit,
    openBackupRequested: Boolean = false,
    onConsumeOpenBackupRequest: () -> Unit = {},
    registrationViewModel: RegistrationViewModel = viewModel(),
    loginViewModel: LoginViewModel = viewModel(),
    authViewModel: AuthViewModel = viewModel(
        factory = AuthViewModel.factory(LocalContext.current.applicationContext)
    ),
    vaultViewModel: VaultViewModel = viewModel(
        factory = VaultViewModel.factory(LocalContext.current.applicationContext)
    )
) {
    val navController = rememberNavController()
    val reducedMotion = VaultTheme.isReducedMotion
    var showThemeSelector by rememberSaveable { mutableStateOf(false) }

    val regState by registrationViewModel.uiState.collectAsStateWithLifecycle()
    val regSecret by registrationViewModel.secretInput.collectAsStateWithLifecycle()
    val regConfirm by registrationViewModel.confirmInput.collectAsStateWithLifecycle()

    val authState by authViewModel.uiState.collectAsStateWithLifecycle()

    val vaultState by vaultViewModel.uiState.collectAsStateWithLifecycle()
    val documents by vaultViewModel.documents.collectAsStateWithLifecycle()
    val credentials by vaultViewModel.credentials.collectAsStateWithLifecycle()
    val recentActivity by vaultViewModel.recentActivity.collectAsStateWithLifecycle()
    val profileSummaries by vaultViewModel.profileSummaries.collectAsStateWithLifecycle()
    val activeProfileId by vaultViewModel.activeProfileId.collectAsStateWithLifecycle()
    val unlockedProfileId by vaultViewModel.unlockedProfileId.collectAsStateWithLifecycle()
    val pendingRecoveryKey by vaultViewModel.pendingRecoveryKey.collectAsStateWithLifecycle()

    val context = LocalContext.current
    val backupViewModel: BackupViewModel = viewModel(
        factory = BackupViewModel.factory(context = context.applicationContext)
    )
    val backupState by backupViewModel.uiState.collectAsStateWithLifecycle()
    var pendingOpenBackupAfterUnlock by rememberSaveable { mutableStateOf(false) }
    val lifecycleOwner = LocalLifecycleOwner.current
    val activeProfileSummary = if (activeProfileId.isNotBlank()) {
        profileSummaries.firstOrNull { it.profileId == activeProfileId }
    } else {
        profileSummaries.firstOrNull()
    }
    val effectiveUnlocked = unlockedProfileId != null && unlockedProfileId == activeProfileId
    val activeProfilesCount = profileSummaries.size.coerceAtLeast(1)

    // Safely restore encrypted Supabase account session without unlocking any local vault profile.
    LaunchedEffect(Unit) {
        authViewModel.restoreSession()
    }

    // Consume single-shot navigation events strictly while STARTED to prevent duplicate pushes.
    LaunchedEffect(lifecycleOwner, navController, vaultViewModel) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            vaultViewModel.navEvents.collect { event ->
                when (event) {
                    is VaultNavEvent.DocumentSaved -> {
                        if (navController.currentDestination?.route == AppRoutes.ADD_DOCUMENT) {
                            navController.navigate(AppRoutes.DOCUMENTS) {
                                popUpTo(AppRoutes.ADD_DOCUMENT) { inclusive = true }
                                launchSingleTop = true
                            }
                        }
                    }
                }
            }
        }
    }

    // Lifecycle observer enforcing real background auto-lock timeout
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_STOP -> vaultViewModel.onAppBackgrounded()
                Lifecycle.Event.ON_START -> vaultViewModel.onAppForegrounded()
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    // Screen-off listener locks immediately so DEKs never persist behind a locked display.
    DisposableEffect(context) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                    vaultViewModel.onScreenOff()
                }
            }
        }
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        runCatching {
            ContextCompat.registerReceiver(
                context.applicationContext,
                receiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
        }
        onDispose {
            runCatching { context.applicationContext.unregisterReceiver(receiver) }
        }
    }

    // Strictly build displayed profile info ONLY from decrypted encrypted profile metadata when unlocked.
    // Never fall back to registration form state (regState) on locked or post-login screens.
    val displayProfileState: RegistrationUiState = if (effectiveUnlocked) {
        vaultState.auth.decryptedProfileDetails?.let { d ->
            val externalUri = d.photoUriString
                ?.takeUnless(ProfilePhotoStore::isManagedPhotoMarker)
                ?.let { runCatching { it.toUri() }.getOrNull() }
            RegistrationUiState(
                firstName = d.firstName,
                lastName = d.lastName,
                email = d.email,
                mobileNumber = d.mobileNumber,
                dateOfBirthMillis = d.dateOfBirthMillis,
                gender = d.gender,
                photoUri = externalUri,
                cameraPreviewBitmap = vaultState.auth.activeProfilePhotoBitmap
            )
        } ?: RegistrationUiState()
    } else {
        RegistrationUiState()
    }

    // Unified route-aware motion choreography honoring system reduced motion (memoized to avoid churn).
    val resolveEnter: (String?, String?) -> EnterTransition = remember(reducedMotion) {
        { from, to -> VaultMotion.resolveEnterTransition(from, to, reducedMotion) }
    }
    val resolveExit: (String?, String?) -> ExitTransition = remember(reducedMotion) {
        { from, to -> VaultMotion.resolveExitTransition(from, to, reducedMotion) }
    }
    val resolvePopEnter: (String?, String?) -> EnterTransition = remember(reducedMotion) {
        { from, to -> VaultMotion.resolvePopEnterTransition(from, to, reducedMotion) }
    }
    val resolvePopExit: (String?, String?) -> ExitTransition = remember(reducedMotion) {
        { from, to -> VaultMotion.resolvePopExitTransition(from, to, reducedMotion) }
    }

    val navigateToDashboardRoot: () -> Unit = {
        navController.navigate(AppRoutes.DASHBOARD) {
            popUpTo(0) { inclusive = true }
            launchSingleTop = true
        }
    }

    val navigateAfterUnlock: () -> Unit = {
        if (pendingOpenBackupAfterUnlock) {
            pendingOpenBackupAfterUnlock = false
            navController.navigate(AppRoutes.DASHBOARD) {
                popUpTo(0) { inclusive = true }
                launchSingleTop = true
            }
            backupViewModel.dismissMessages()
            navController.navigate(AppRoutes.BACKUP_RECOVERY) { launchSingleTop = true }
        } else {
            navigateToDashboardRoot()
        }
    }

    val navigateToUnlockRoot: () -> Unit = {
        navController.navigate(AppRoutes.PROFILE_UNLOCK) {
            popUpTo(0) { inclusive = true }
            launchSingleTop = true
        }
    }

    val navigateToWelcomeRoot: () -> Unit = {
        navController.navigate(AppRoutes.WELCOME) {
            popUpTo(0) { inclusive = true }
            launchSingleTop = true
        }
    }

    LaunchedEffect(openBackupRequested, effectiveUnlocked) {
        if (openBackupRequested) {
            onConsumeOpenBackupRequest()
            if (effectiveUnlocked) {
                backupViewModel.dismissMessages()
                navController.navigate(AppRoutes.BACKUP_RECOVERY) { launchSingleTop = true }
            } else {
                pendingOpenBackupAfterUnlock = true
                navigateToUnlockRoot()
            }
        }
    }

    val latestProfiles by rememberUpdatedState(profileSummaries)
    val latestActiveProfile by rememberUpdatedState(activeProfileSummary)

    // Single-consumption auth navigation events scoped to STARTED lifecycle so stale async
    // OTP completions or recompositions can never replay or jump the user back to OTP.
    LaunchedEffect(authViewModel, lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            authViewModel.navEvents.collect { event ->
                val currentRoute = navController.currentDestination?.route
                when (event) {
                    is AuthNavEvent.NavigateToOtpVerification -> {
                        if (currentRoute == AppRoutes.REGISTER_EMAIL || currentRoute == AppRoutes.LOGIN_EMAIL) {
                            navController.navigate(AppRoutes.OTP_VERIFICATION) { launchSingleTop = true }
                        }
                    }
                    is AuthNavEvent.NavigateToEmailChangeOtp -> {
                        if (currentRoute == AppRoutes.EMAIL_CHANGE) {
                            navController.navigate(AppRoutes.EMAIL_CHANGE_OTP) { launchSingleTop = true }
                        }
                    }
                    is AuthNavEvent.OtpVerified -> {
                        if (currentRoute == AppRoutes.OTP_VERIFICATION) {
                            // CRITICAL: Account auth NEVER unlocks local vaults automatically.
                            val profilesNow = latestProfiles
                            if (event.mode == AuthOtpMode.REGISTER && profilesNow.isEmpty()) {
                                registrationViewModel.resetFlow()
                                registrationViewModel.onEmailChange(event.user.email)
                                navigateReplacingAuthEntry(navController, AppRoutes.CREATE_PROFILE)
                            } else {
                                navigateReplacingAuthEntry(navController, AppRoutes.PROFILE_SELECTION)
                            }
                        }
                    }
                    is AuthNavEvent.EmailChangeVerified -> {
                        if (currentRoute == AppRoutes.EMAIL_CHANGE_OTP) {
                            navController.popBackStack(AppRoutes.ACCOUNT_SETTINGS, inclusive = false)
                        }
                    }
                }
            }
        }
    }

    NavHost(
        navController = navController,
        startDestination = AppRoutes.SPLASH,
        enterTransition = { resolveEnter(initialState.destination.route, targetState.destination.route) },
        exitTransition = { resolveExit(initialState.destination.route, targetState.destination.route) },
        popEnterTransition = { resolvePopEnter(initialState.destination.route, targetState.destination.route) },
        popExitTransition = { resolvePopExit(initialState.destination.route, targetState.destination.route) }
    ) {
        composable(
            route = AppRoutes.SPLASH
        ) {
            SplashScreen(
                onFinished = {
                    val profilesNow = latestProfiles
                    val activeNow = latestActiveProfile
                    val target = when {
                        profilesNow.isEmpty() -> AppRoutes.WELCOME
                        activeNow != null && !activeNow.isSecurityConfigured -> {
                            vaultViewModel.startLegacyMigration(activeNow.profileId)
                            AppRoutes.SECURITY_MIGRATION
                        }
                        else -> AppRoutes.PROFILE_UNLOCK
                    }
                    navController.navigate(target) {
                        popUpTo(AppRoutes.SPLASH) { inclusive = true }
                        launchSingleTop = true
                    }
                }
            )
        }

        composable(
            route = AppRoutes.WELCOME
        ) {
            WelcomeScreen(
                themeMode = themeMode,
                onOpenThemeSelector = { showThemeSelector = true },
                onLoginClick = {
                    val dest = if (profileSummaries.isNotEmpty()) {
                        AppRoutes.PROFILE_SELECTION
                    } else {
                        authViewModel.startFlow(AuthOtpMode.LOGIN)
                        AppRoutes.LOGIN_EMAIL
                    }
                    navController.navigate(dest) { launchSingleTop = true }
                },
                onRegisterClick = {
                    authViewModel.startFlow(AuthOtpMode.REGISTER)
                    navController.navigate(AppRoutes.REGISTER_EMAIL) { launchSingleTop = true }
                },
                onRestoreFromDriveClick = {
                    backupViewModel.dismissMessages()
                    navController.navigate(AppRoutes.BACKUP_RESTORE_NEW_DEVICE) { launchSingleTop = true }
                }
            )
        }

        // ---- Registration Flow ----
        composable(
            route = AppRoutes.CREATE_PROFILE,
        ) {
            CreateProfileScreen(
                uiState = regState,
                onFirstNameChange = registrationViewModel::onFirstNameChange,
                onLastNameChange = registrationViewModel::onLastNameChange,
                onGenderSelected = registrationViewModel::onGenderSelected,
                onDateOfBirthSelected = registrationViewModel::onDateOfBirthSelected,
                onCountrySelected = registrationViewModel::onCountrySelected,
                onMobileChange = registrationViewModel::onMobileChange,
                onEmailChange = registrationViewModel::onEmailChange,
                onPhotoPicked = registrationViewModel::onPhotoPicked,
                onCameraCaptured = registrationViewModel::onCameraPhotoCaptured,
                onRemovePhoto = registrationViewModel::onRemovePhoto,
                onContinueClick = {
                    if (registrationViewModel.validateProfileStep()) {
                        navController.navigate(AppRoutes.SECURITY_SETUP) { launchSingleTop = true }
                    }
                },
                onBackClick = {
                    registrationViewModel.clearSecrets()
                    navController.popBackStack()
                }
            )
        }

        composable(
            route = AppRoutes.SECURITY_SETUP,
        ) {
            SecuritySetupScreen(
                uiState = regState,
                secretInput = regSecret,
                onSelectMethod = registrationViewModel::onSecurityMethodChange,
                onSecretChange = registrationViewModel::onSecretInputChange,
                onContinueClick = {
                    if (registrationViewModel.validateSecuritySetup()) {
                        navController.navigate(AppRoutes.SECURITY_CONFIRMATION) { launchSingleTop = true }
                    }
                },
                onBackClick = { navController.popBackStack() }
            )
        }

        composable(
            route = AppRoutes.SECURITY_CONFIRMATION,
        ) {
            SecurityConfirmationScreen(
                uiState = regState,
                confirmInput = regConfirm,
                isLoading = vaultState.auth.isLoading,
                externalError = vaultState.auth.errorMessage,
                onConfirmChange = registrationViewModel::onConfirmInputChange,
                onContinueClick = {
                    if (registrationViewModel.validateSecurityConfirmation()) {
                        val details = RegisteredProfileDetails(
                            firstName = regState.firstName,
                            lastName = regState.lastName,
                            email = regState.email,
                            countryCode = regState.selectedCountry.dialCode,
                            mobileNumber = regState.mobileNumber,
                            dateOfBirthMillis = regState.dateOfBirthMillis,
                            gender = regState.gender,
                            photoUriString = regState.photoUri?.toString(),
                            securityMethod = regState.securityMethod
                        )
                        vaultViewModel.registerSecuredProfile(
                            details = details,
                            secret = regSecret,
                            initialPhotoUri = regState.photoUri,
                            initialPhotoBitmap = regState.cameraPreviewBitmap,
                            contentResolver = context.contentResolver,
                            onSuccess = {
                                registrationViewModel.clearSecrets()
                                navController.navigate(AppRoutes.RECOVERY_KEY_SETUP) {
                                    popUpTo(AppRoutes.CREATE_PROFILE) { inclusive = true }
                                    launchSingleTop = true
                                }
                            },
                            onFailure = { /* error surfaced via vaultState.auth.errorMessage */ }
                        )
                    }
                },
                onBackClick = {
                    registrationViewModel.clearConfirmBuffer()
                    navController.popBackStack()
                }
            )
        }

        composable(
            route = AppRoutes.RECOVERY_INTRO,
        ) {
            RecoveryIntroScreen(
                onContinueClick = {
                    registrationViewModel.clearSecrets()
                    navController.navigate(AppRoutes.REGISTRATION_SUCCESS) {
                        popUpTo(AppRoutes.WELCOME) { inclusive = false }
                        launchSingleTop = true
                    }
                },
                onBackClick = { navController.popBackStack() }
            )
        }

        composable(
            route = AppRoutes.RECOVERY_KEY_SETUP,
        ) {
            val recoveryKey = pendingRecoveryKey
            if (recoveryKey.isNullOrBlank()) {
                LaunchedEffect(recoveryKey, effectiveUnlocked) {
                    if (navController.currentDestination?.route == AppRoutes.RECOVERY_KEY_SETUP) {
                        if (effectiveUnlocked) {
                            navController.navigate(AppRoutes.REGISTRATION_SUCCESS) {
                                popUpTo(AppRoutes.RECOVERY_KEY_SETUP) { inclusive = true }
                                launchSingleTop = true
                            }
                        } else {
                            navigateToUnlockRoot()
                        }
                    }
                }
            } else {
                RecoveryKeySetupScreen(
                    recoveryKey = recoveryKey,
                    isRotation = false,
                    onVerifiedContinue = {
                        vaultViewModel.markRecoveryVerified()
                        vaultViewModel.clearPendingRecoveryKey()
                        navController.navigate(AppRoutes.REGISTRATION_SUCCESS) {
                            popUpTo(AppRoutes.RECOVERY_KEY_SETUP) { inclusive = true }
                            launchSingleTop = true
                        }
                    },
                    onSkipConfirmed = {
                        vaultViewModel.clearPendingRecoveryKey()
                        navController.navigate(AppRoutes.REGISTRATION_SUCCESS) {
                            popUpTo(AppRoutes.RECOVERY_KEY_SETUP) { inclusive = true }
                            launchSingleTop = true
                        }
                    },
                    onClearPendingKey = vaultViewModel::clearPendingRecoveryKey
                )
            }
        }

        composable(
            route = AppRoutes.RECOVERY_KEY_ROTATION,
        ) {
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                val recoveryKey = pendingRecoveryKey
                if (recoveryKey.isNullOrBlank()) {
                    LaunchedEffect(Unit) { navController.popBackStack() }
                } else {
                    RecoveryKeySetupScreen(
                        recoveryKey = recoveryKey,
                        isRotation = true,
                        onVerifiedContinue = {
                            vaultViewModel.markRecoveryVerified()
                            vaultViewModel.clearPendingRecoveryKey()
                            navController.popBackStack()
                        },
                        onSkipConfirmed = {
                            vaultViewModel.clearPendingRecoveryKey()
                            navController.popBackStack()
                        },
                        onClearPendingKey = vaultViewModel::clearPendingRecoveryKey
                    )
                }
            }
        }

        composable(
            route = AppRoutes.REGISTRATION_SUCCESS,
        ) {
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                RegistrationSuccessScreen(
                    uiState = displayProfileState,
                    onContinueClick = {
                        navController.navigate(AppRoutes.FIRST_DOCUMENT_INTRO) { launchSingleTop = true }
                    }
                )
            }
        }

        composable(
            route = AppRoutes.FIRST_DOCUMENT_INTRO,
        ) {
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                FirstDocumentIntroScreen(
                    onAddFirstDocumentClick = {
                        navigateToDashboardRoot()
                        navController.navigate(AppRoutes.ADD_DOCUMENT) { launchSingleTop = true }
                    },
                    onDoLaterClick = navigateToDashboardRoot
                )
            }
        }

        // ---- Account Auth (Supabase Email OTP) & Recovery Flow ----
        composable(
            route = AppRoutes.REGISTER_EMAIL,
        ) {
            LoginEmailScreen(
                uiState = authState,
                themeMode = themeMode,
                onOpenThemeSelector = { showThemeSelector = true },
                onEmailChange = authViewModel::onEmailChange,
                onTermsAcceptedChange = authViewModel::onTermsAcceptedChange,
                onSendCodeClick = {
                    authViewModel.requestOtpCode()
                },
                onContinueToOtpClick = {
                    authViewModel.prepareManualOtpEntry()
                    navController.navigate(AppRoutes.OTP_VERIFICATION) { launchSingleTop = true }
                },
                onSwitchModeClick = {
                    authViewModel.startFlow(AuthOtpMode.LOGIN)
                    navController.navigate(AppRoutes.LOGIN_EMAIL) {
                        popUpTo(AppRoutes.REGISTER_EMAIL) { inclusive = true }
                        launchSingleTop = true
                    }
                },
                onBackClick = {
                    authViewModel.clearOtp()
                    navController.popBackStack()
                }
            )
        }

        composable(
            route = AppRoutes.LOGIN_EMAIL,
        ) {
            LoginEmailScreen(
                uiState = authState,
                themeMode = themeMode,
                onOpenThemeSelector = { showThemeSelector = true },
                onEmailChange = authViewModel::onEmailChange,
                onTermsAcceptedChange = authViewModel::onTermsAcceptedChange,
                onSendCodeClick = {
                    authViewModel.requestOtpCode()
                },
                onContinueToOtpClick = {
                    authViewModel.prepareManualOtpEntry()
                    navController.navigate(AppRoutes.OTP_VERIFICATION) { launchSingleTop = true }
                },
                onSwitchModeClick = {
                    authViewModel.startFlow(AuthOtpMode.REGISTER)
                    navController.navigate(AppRoutes.REGISTER_EMAIL) {
                        popUpTo(AppRoutes.LOGIN_EMAIL) { inclusive = true }
                        launchSingleTop = true
                    }
                },
                onBackClick = {
                    authViewModel.clearOtp()
                    navController.popBackStack()
                }
            )
        }

        composable(
            route = AppRoutes.OTP_VERIFICATION,
        ) {
            OtpVerificationScreen(
                uiState = authState,
                onOtpChange = authViewModel::onOtpChange,
                onVerifyClick = {
                    authViewModel.verifyOtpCode()
                },
                onResendClick = authViewModel::resendOtpCode,
                onChangeEmailClick = {
                    authViewModel.changeEmail()
                    navController.popBackStack()
                }
            )
        }

        composable(
            route = AppRoutes.PROFILE_SELECTION,
        ) {
            ProfileSelectionScreen(
                profiles = profileSummaries,
                activeProfileId = activeProfileSummary?.profileId.orEmpty(),
                accountSessionState = authState.sessionState,
                onAccountSignOutClick = {
                    authViewModel.signOut(
                        onSignedOut = {
                            loginViewModel.clearUnlockSecret()
                            vaultViewModel.resetFiltersAndViewerOnLogout()
                            navigateToWelcomeRoot()
                        }
                    )
                },
                onSelectProfile = { profileId ->
                    vaultViewModel.selectProfileForUnlock(profileId)
                },
                onContinueClick = { profileId ->
                    val chosen = profileSummaries.firstOrNull { it.profileId == profileId }
                    vaultViewModel.selectProfileForUnlock(
                        profileId = profileId,
                        onNeedsMigration = {
                            navController.navigate(AppRoutes.SECURITY_MIGRATION) { launchSingleTop = true }
                        }
                    )
                    if (chosen == null || chosen.isSecurityConfigured) {
                        navController.navigate(AppRoutes.PROFILE_UNLOCK) { launchSingleTop = true }
                    }
                },
                onCreateNewProfileClick = {
                    registrationViewModel.resetFlow()
                    navController.navigate(AppRoutes.CREATE_PROFILE) { launchSingleTop = true }
                },
                onRestoreFromDriveClick = {
                    backupViewModel.dismissMessages()
                    navController.navigate(AppRoutes.BACKUP_RESTORE_NEW_DEVICE) { launchSingleTop = true }
                },
                onBackClick = {
                    if (profileSummaries.isEmpty()) navigateToWelcomeRoot() else navController.popBackStack()
                }
            )
        }

        composable(
            route = AppRoutes.PROFILE_UNLOCK,
        ) {
            val targetProfile = activeProfileSummary
            ProfileUnlockScreen(
                profile = targetProfile,
                authState = vaultState.auth,
                totalProfilesCount = profileSummaries.size,
                onUnlockSubmit = { secret ->
                    val profileId = targetProfile?.profileId ?: return@ProfileUnlockScreen
                    vaultViewModel.unlockActiveProfileWithSecret(
                        profileId = profileId,
                        secret = secret,
                        onUnlocked = navigateAfterUnlock,
                        onNeedsMigration = {
                            navController.navigate(AppRoutes.SECURITY_MIGRATION) {
                                popUpTo(AppRoutes.PROFILE_UNLOCK) { inclusive = true }
                                launchSingleTop = true
                            }
                        }
                    )
                },
                onBiometricUnlockClick = {
                    val activity = context.findHostActivity() as? FragmentActivity ?: return@ProfileUnlockScreen
                    val profileId = targetProfile?.profileId ?: return@ProfileUnlockScreen
                    vaultViewModel.unlockWithBiometricPrompt(
                        activity = activity,
                        profileId = profileId,
                        onUnlocked = navigateAfterUnlock
                    )
                },
                onSwitchProfileClick = {
                    vaultViewModel.clearAuthMessages()
                    navController.navigate(AppRoutes.PROFILE_SELECTION) { launchSingleTop = true }
                },
                onForgotClick = {
                    vaultViewModel.clearAuthMessages()
                    navController.navigate(AppRoutes.RECOVERY) { launchSingleTop = true }
                },
                onBackClick = {
                    if (profileSummaries.size > 1) {
                        navController.navigate(AppRoutes.PROFILE_SELECTION) { launchSingleTop = true }
                    } else {
                        context.findHostActivity()?.finish()
                    }
                },
                onClearAuthError = vaultViewModel::clearAuthMessages
            )
        }

        composable(
            route = AppRoutes.SECURITY_MIGRATION,
        ) {
            val migrationId = vaultState.auth.pendingMigrationProfileId ?: activeProfileSummary?.profileId
            val target = profileSummaries.firstOrNull { it.profileId == migrationId }
            SecurityMigrationScreen(
                profileLabel = target?.displayLabel ?: "Existing Profile",
                authState = vaultState.auth,
                onSubmitMigration = { method, secret ->
                    val id = migrationId ?: return@SecurityMigrationScreen
                    vaultViewModel.completeLegacyMigration(
                        profileId = id,
                        method = method,
                        secret = secret,
                        onSuccess = {
                            navController.navigate(AppRoutes.RECOVERY_KEY_SETUP) {
                                popUpTo(AppRoutes.SECURITY_MIGRATION) { inclusive = true }
                                launchSingleTop = true
                            }
                        },
                        onFailure = {}
                    )
                },
                onBackClick = {
                    vaultViewModel.cancelLegacyMigration()
                    if (profileSummaries.size > 1) {
                        navController.navigate(AppRoutes.PROFILE_SELECTION) { launchSingleTop = true }
                    } else {
                        context.findHostActivity()?.finish()
                    }
                }
            )
        }

        composable(
            route = AppRoutes.RECOVERY,
        ) {
            val target = activeProfileSummary
            RecoveryScreen(
                profileLabel = target?.displayLabel ?: "Your Profile",
                authState = vaultState.auth,
                onVerifyRecoveryKey = { input ->
                    val profileId = target?.profileId ?: return@RecoveryScreen
                    vaultViewModel.verifyRecoveryKeyForProfile(profileId, input) {}
                },
                onCompleteReset = { newMethod, newSecret ->
                    vaultViewModel.completeRecoveryReset(
                        newMethod = newMethod,
                        newSecret = newSecret,
                        onSuccess = navigateAfterUnlock,
                        onError = {}
                    )
                },
                onCancelRecovery = {
                    vaultViewModel.clearRecoveryResetState()
                    navController.popBackStack()
                },
                onClearRecoveryState = vaultViewModel::clearRecoveryResetState
            )
        }

        // ---- Hard Auth-Gated Encrypted Vault Flows ----
        composable(
            route = AppRoutes.DASHBOARD,
        ) {
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                DashboardScreen(
                    profileState = displayProfileState,
                    documents = documents,
                    totalCredentials = credentials.size,
                    recentActivity = recentActivity,
                    activeProfilesCount = activeProfilesCount,
                    onViewAllDocumentsClick = {
                        vaultViewModel.onDocCategoryFilterChange(null)
                        vaultViewModel.onDocTypeFilterChange(null)
                        navController.navigate(AppRoutes.DOCUMENTS) { launchSingleTop = true }
                    },
                    onCategoryClick = { category ->
                        vaultViewModel.onDocCategoryFilterChange(category)
                        vaultViewModel.onDocTypeFilterChange(null)
                        navController.navigate(AppRoutes.DOCUMENTS) { launchSingleTop = true }
                    },
                    onAddDocumentClick = {
                        navController.navigate(AppRoutes.ADD_DOCUMENT) { launchSingleTop = true }
                    },
                    onAddCredentialClick = {
                        vaultViewModel.startNewCredential()
                        navController.navigate(AppRoutes.ADD_CREDENTIAL) { launchSingleTop = true }
                    },
                    onDocumentClick = { docId ->
                        navController.navigate(AppRoutes.documentDetailsRoute(docId)) { launchSingleTop = true }
                    },
                    onCredentialsTabClick = {
                        navController.navigate(AppRoutes.CREDENTIALS) {
                            popUpTo(AppRoutes.DASHBOARD) { inclusive = false }
                            launchSingleTop = true
                        }
                    },
                    onProfileTabClick = {
                        navController.navigate(AppRoutes.PROFILE) {
                            popUpTo(AppRoutes.DASHBOARD) { inclusive = false }
                            launchSingleTop = true
                        }
                    }
                )
            }
        }

        composable(
            route = AppRoutes.DOCUMENTS,
        ) {
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                DocumentListScreen(
                    documents = documents,
                    searchQuery = vaultState.docSearchQuery,
                    selectedCategory = vaultState.selectedDocCategory,
                    selectedType = vaultState.selectedDocType,
                    sortOption = vaultState.sortOption,
                    savedBanner = vaultState.lastSavedBanner,
                    onDismissSavedBanner = vaultViewModel::dismissSavedBanner,
                    onSearchChange = vaultViewModel::onDocSearchChange,
                    onCategoryFilterChange = vaultViewModel::onDocCategoryFilterChange,
                    onTypeFilterChange = vaultViewModel::onDocTypeFilterChange,
                    onSortOptionChange = vaultViewModel::onSortOptionChange,
                    onDocumentClick = { docId ->
                        navController.navigate(AppRoutes.documentDetailsRoute(docId)) { launchSingleTop = true }
                    },
                    onAddDocumentClick = {
                        navController.navigate(AppRoutes.ADD_DOCUMENT) { launchSingleTop = true }
                    },
                    onBackClick = { navController.popBackStack() }
                )
            }
        }

        composable(
            route = AppRoutes.ADD_DOCUMENT,
        ) {
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                AddDocumentScreen(
                    form = vaultState.form,
                    onNameChange = vaultViewModel::onFormNameChange,
                    onCategorySelected = vaultViewModel::onFormCategorySelected,
                    onTypeSelected = vaultViewModel::onFormTypeSelected,
                    onDocumentNumberChange = vaultViewModel::onFormDocumentNumberChange,
                    onIssueDateSelected = vaultViewModel::onFormIssueDateSelected,
                    onExpiryDateSelected = vaultViewModel::onFormExpiryDateSelected,
                    onNotesChange = vaultViewModel::onFormNotesChange,
                    onAttachmentPicked = { draft ->
                        vaultViewModel.onFormAttachmentPicked(draft, context.contentResolver)
                    },
                    onAttachmentRemoved = vaultViewModel::onFormAttachmentRemoved,
                    onSaveClick = {
                        vaultViewModel.saveDocument(contentResolver = context.contentResolver)
                    },
                    onBackClick = { navController.popBackStack() },
                    onSystemPickerLaunched = vaultViewModel::beginSystemPickerInteraction,
                    onSystemPickerReturned = vaultViewModel::endSystemPickerInteraction,
                    onDiscardDraft = vaultViewModel::discardDocumentDraft
                )
            }
        }

        composable(
            route = AppRoutes.DOCUMENT_DETAILS,
            arguments = listOf(navArgument(AppRoutes.DOCUMENT_DETAILS_ARG) { type = NavType.StringType }),
        ) { backStackEntry ->
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                val docId = backStackEntry.arguments?.getString(AppRoutes.DOCUMENT_DETAILS_ARG).orEmpty()
                val document = documents.firstOrNull { it.id == docId }
                DocumentDetailsScreen(
                    document = document,
                    onViewDocumentClick = { id ->
                        navController.navigate(AppRoutes.documentViewerRoute(id)) { launchSingleTop = true }
                    },
                    onSaveMetadata = { id, name, category, type, num, issue, expiry, notes, onFinished ->
                        vaultViewModel.updateDocumentMetadata(
                            documentId = id,
                            name = name,
                            category = category,
                            type = type,
                            documentNumber = num,
                            issueDateMillis = issue,
                            expiryDateMillis = expiry,
                            notes = notes
                        ) { result ->
                            onFinished(result.exceptionOrNull()?.message)
                        }
                    },
                    onDeleteConfirm = { id ->
                        vaultViewModel.deleteDocument(id) {
                            navController.popBackStack()
                        }
                    },
                    onBackClick = { navController.popBackStack() }
                )
            }
        }

        composable(
            route = AppRoutes.DOCUMENT_VIEWER,
            arguments = listOf(navArgument(AppRoutes.DOCUMENT_DETAILS_ARG) { type = NavType.StringType }),
        ) { backStackEntry ->
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                val docId = backStackEntry.arguments?.getString(AppRoutes.DOCUMENT_DETAILS_ARG).orEmpty()
                DocumentViewerScreen(
                    documentId = docId,
                    decryptDocument = vaultViewModel::decryptForViewing,
                    onBackClick = { navController.popBackStack() }
                )
            }
        }

        composable(
            route = AppRoutes.CREDENTIALS,
        ) {
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                CredentialsScreen(
                    credentials = credentials,
                    searchQuery = vaultState.credentialSearchQuery,
                    selectedCategory = vaultState.selectedCredentialCategory,
                    savedBanner = vaultState.lastCredentialBanner,
                    onDismissSavedBanner = vaultViewModel::dismissCredentialBanner,
                    onSearchChange = vaultViewModel::onCredentialSearchChange,
                    onCategoryFilterChange = vaultViewModel::onCredentialCategoryFilterChange,
                    onCredentialClick = { credId ->
                        navController.navigate(AppRoutes.credentialDetailsRoute(credId)) { launchSingleTop = true }
                    },
                    onAddCredentialClick = {
                        vaultViewModel.startNewCredential(
                            vaultState.selectedCredentialCategory ?: CredentialCategory.BANK_ACCOUNTS
                        )
                        navController.navigate(AppRoutes.ADD_CREDENTIAL) { launchSingleTop = true }
                    },
                    onAddDocumentClick = {
                        navController.navigate(AppRoutes.ADD_DOCUMENT) { launchSingleTop = true }
                    },
                    onProfileTabClick = {
                        navController.navigate(AppRoutes.PROFILE) {
                            popUpTo(AppRoutes.DASHBOARD) { inclusive = false }
                            launchSingleTop = true
                        }
                    },
                    onBackClick = { navController.popBackStack() }
                )
            }
        }

        composable(
            route = AppRoutes.ADD_CREDENTIAL,
        ) {
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                AddCredentialScreen(
                    formState = vaultState.credentialForm,
                    onUpdateDraft = vaultViewModel::updateCredentialDraft,
                    onSaveClick = {
                        vaultViewModel.saveCredential {
                            navController.navigate(AppRoutes.CREDENTIALS) {
                                popUpTo(AppRoutes.ADD_CREDENTIAL) { inclusive = true }
                                launchSingleTop = true
                            }
                        }
                    },
                    onCancelClick = {
                        vaultViewModel.clearCredentialForm()
                        navController.popBackStack()
                    },
                    onClearFormOnLeave = vaultViewModel::clearCredentialForm
                )
            }
        }

        composable(
            route = AppRoutes.EDIT_CREDENTIAL,
            arguments = listOf(navArgument(AppRoutes.CREDENTIAL_DETAILS_ARG) { type = NavType.StringType }),
        ) { backStackEntry ->
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                val credId = backStackEntry.arguments?.getString(AppRoutes.CREDENTIAL_DETAILS_ARG).orEmpty()
                LaunchedEffect(credId, activeProfileId) {
                    if (credId.isNotBlank()) {
                        vaultViewModel.loadCredentialForEdit(credId)
                    }
                }
                AddCredentialScreen(
                    formState = vaultState.credentialForm,
                    onUpdateDraft = vaultViewModel::updateCredentialDraft,
                    onSaveClick = {
                        vaultViewModel.saveCredential {
                            navController.popBackStack()
                        }
                    },
                    onCancelClick = {
                        vaultViewModel.clearCredentialForm()
                        navController.popBackStack()
                    },
                    onClearFormOnLeave = vaultViewModel::clearCredentialForm
                )
            }
        }

        composable(
            route = AppRoutes.CREDENTIAL_DETAILS,
            arguments = listOf(navArgument(AppRoutes.CREDENTIAL_DETAILS_ARG) { type = NavType.StringType }),
        ) { backStackEntry ->
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                val credId = backStackEntry.arguments?.getString(AppRoutes.CREDENTIAL_DETAILS_ARG).orEmpty()
                val credential = credentials.firstOrNull { it.id == credId }
                CredentialDetailsScreen(
                    credential = credential,
                    onEditClick = { id ->
                        navController.navigate(AppRoutes.editCredentialRoute(id)) { launchSingleTop = true }
                    },
                    onDeleteConfirm = { id ->
                        vaultViewModel.deleteCredential(id) {
                            navController.popBackStack()
                        }
                    },
                    onBackClick = { navController.popBackStack() }
                )
            }
        }

        composable(
            route = AppRoutes.PROFILE,
        ) {
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                ProfileScreen(
                    profileState = displayProfileState,
                    decryptedProfile = vaultState.auth.decryptedProfileDetails,
                    profiles = profileSummaries,
                    activeProfileId = activeProfileId,
                    themeMode = themeMode,
                    onChangeSecret = vaultViewModel::changeProfileSecret,
                    onEnableBiometricClick = { onResult ->
                        val activity = context.findHostActivity() as? FragmentActivity
                        if (activity == null) {
                            onResult(false, "Biometric prompt unavailable in this context.")
                        } else {
                            vaultViewModel.enrollBiometricForActiveProfile(activity, onResult)
                        }
                    },
                    onDisableBiometricClick = { onResult ->
                        vaultViewModel.disableBiometricForActiveProfile(onResult)
                    },
                    onRegenerateRecoveryKeyClick = { onError ->
                        vaultViewModel.rotateRecoveryKey(
                            onSuccess = {
                                navController.navigate(AppRoutes.RECOVERY_KEY_ROTATION) { launchSingleTop = true }
                            },
                            onError = onError
                        )
                    },
                    onSelectAutoLockTimeout = vaultViewModel::setAutoLockTimeout,
                    onLockNowClick = {
                        loginViewModel.clearUnlockSecret()
                        loginViewModel.clearOtp()
                        authViewModel.clearOtp()
                        registrationViewModel.clearSecrets()
                        vaultViewModel.resetFiltersAndViewerOnLogout()
                        navigateToUnlockRoot()
                    },
                    onBackupRecoveryClick = {
                        backupViewModel.dismissMessages()
                        navController.navigate(AppRoutes.BACKUP_RECOVERY) { launchSingleTop = true }
                    },
                    onProfileManagementClick = {
                        navController.navigate(AppRoutes.PROFILE_MANAGEMENT) { launchSingleTop = true }
                    },
                    accountSessionState = authState.sessionState,
                    onAccountSettingsClick = {
                        authViewModel.clearAccountBanner()
                        navController.navigate(AppRoutes.ACCOUNT_SETTINGS) { launchSingleTop = true }
                    },
                    onAccountSignInClick = {
                        authViewModel.startFlow(AuthOtpMode.LOGIN)
                        navController.navigate(AppRoutes.LOGIN_EMAIL) { launchSingleTop = true }
                    },
                    onAccountSignOutClick = {
                        // Account sign-out clears Supabase session tokens ONLY — never locks or deletes local vaults.
                        authViewModel.signOut()
                    },
                    onUpdatePhotoFromUri = { uri, callback ->
                        vaultViewModel.updateActiveProfilePhoto(
                            contentResolver = context.contentResolver,
                            photoUri = uri,
                            onResult = callback
                        )
                    },
                    onUpdatePhotoFromBitmap = { bitmap, callback ->
                        vaultViewModel.updateActiveProfilePhoto(
                            photoBitmap = bitmap,
                            onResult = callback
                        )
                    },
                    onRemovePhoto = { callback ->
                        vaultViewModel.removeActiveProfilePhoto(onResult = callback)
                    },
                    onOpenThemeSelector = { showThemeSelector = true },
                    onAddDocumentClick = {
                        navController.navigate(AppRoutes.ADD_DOCUMENT) { launchSingleTop = true }
                    },
                    onAddCredentialClick = {
                        vaultViewModel.startNewCredential()
                        navController.navigate(AppRoutes.ADD_CREDENTIAL) { launchSingleTop = true }
                    },
                    onCredentialsTabClick = {
                        navController.navigate(AppRoutes.CREDENTIALS) {
                            popUpTo(AppRoutes.DASHBOARD) { inclusive = false }
                            launchSingleTop = true
                        }
                    },
                    onBackClick = { navController.popBackStack() }
                )
            }
        }

        composable(
            route = AppRoutes.PROFILE_MANAGEMENT,
        ) {
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                ProfileManagementScreen(
                    profiles = profileSummaries,
                    activeProfileId = activeProfileId,
                    unlockedProfileId = unlockedProfileId,
                    decryptedActiveDetails = vaultState.auth.decryptedProfileDetails,
                    onBackClick = { navController.popBackStack() },
                    onCreateNewProfileClick = {
                        registrationViewModel.resetFlow()
                        navController.navigate(AppRoutes.CREATE_PROFILE) { launchSingleTop = true }
                    },
                    onRenameActiveProfile = vaultViewModel::renameActiveProfile,
                    onSwitchProfileClick = { targetId ->
                        loginViewModel.clearUnlockSecret()
                        loginViewModel.clearOtp()
                        authViewModel.clearOtp()
                        registrationViewModel.clearSecrets()
                        vaultViewModel.switchProfileForUnlock(targetId)
                        navigateToUnlockRoot()
                    },
                    onDeleteProfileWithReauth = { profileId, confirmText, expectedText, secret, onResult ->
                        val remainingCount = latestProfiles.count { it.profileId != profileId }
                        vaultViewModel.deleteProfileWithReauth(
                            profileId = profileId,
                            confirmationInput = confirmText,
                            expectedConfirmation = expectedText,
                            secret = secret
                        ) { result ->
                            onResult(result)
                            if (result is com.example.domain.vault.ProfileDeletionResult.Success &&
                                (profileId == activeProfileId || remainingCount == 0)
                            ) {
                                loginViewModel.clearUnlockSecret()
                                loginViewModel.clearOtp()
                                authViewModel.clearOtp()
                                registrationViewModel.clearSecrets()
                                if (remainingCount == 0) {
                                    navigateToWelcomeRoot()
                                } else {
                                    navigateToUnlockRoot()
                                }
                            }
                        }
                    }
                )
            }
        }

        composable(
            route = AppRoutes.ACCOUNT_SETTINGS,
        ) {
            AccountSettingsScreen(
                uiState = authState,
                onBackClick = { navController.popBackStack() },
                onRefreshClick = { authViewModel.refreshAccountInfo() },
                onChangeEmailClick = {
                    authViewModel.clearEmailChangeState()
                    navController.navigate(AppRoutes.EMAIL_CHANGE) { launchSingleTop = true }
                },
                onSignInClick = {
                    authViewModel.startFlow(AuthOtpMode.LOGIN)
                    navController.navigate(AppRoutes.LOGIN_EMAIL) { launchSingleTop = true }
                },
                onSignOutConfirm = {
                    // Strictly separate from local vault locking and deletion.
                    authViewModel.signOut()
                }
            )
        }

        composable(
            route = AppRoutes.EMAIL_CHANGE,
        ) {
            EmailChangeScreen(
                uiState = authState,
                onNewEmailChange = authViewModel::onPendingEmailChangeInput,
                onSendCodeClick = {
                    authViewModel.requestEmailChange()
                },
                onContinueToOtpClick = {
                    authViewModel.prepareManualEmailChangeOtpEntry()
                    navController.navigate(AppRoutes.EMAIL_CHANGE_OTP) { launchSingleTop = true }
                },
                onBackClick = {
                    authViewModel.clearEmailChangeState()
                    navController.popBackStack()
                }
            )
        }

        composable(
            route = AppRoutes.EMAIL_CHANGE_OTP,
        ) {
            EmailChangeOtpScreen(
                uiState = authState,
                onOtpChange = authViewModel::onEmailChangeOtpChange,
                onVerifyClick = {
                    authViewModel.verifyEmailChangeOtp()
                },
                onResendClick = authViewModel::resendEmailChangeOtp,
                onCancelClick = {
                    authViewModel.clearEmailChangeState()
                    navController.popBackStack(AppRoutes.ACCOUNT_SETTINGS, inclusive = false)
                }
            )
        }

        composable(
            route = AppRoutes.BACKUP_RECOVERY,
        ) {
            RequireUnlockedVault(isUnlocked = effectiveUnlocked, navController = navController) {
                LaunchedEffect(activeProfileId) {
                    backupViewModel.observeProfileState(activeProfileId)
                    if (backupState.connectionState is com.example.backup.DriveConnectionState.Connected) {
                        backupViewModel.refreshBackups(profileIdFilter = activeProfileId)
                    }
                }
                BackupAndRecoveryScreen(
                    uiState = backupState,
                    activeProfileId = activeProfileId,
                    existingProfileIds = profileSummaries.map { it.profileId }.toSet(),
                    isNewDeviceMode = false,
                    onConnectClick = { backupViewModel.connectDrive(profileIdFilter = activeProfileId) },
                    onConsumeConsentIntent = backupViewModel::consumeConsentIntent,
                    onAuthResolutionResult = { data ->
                        backupViewModel.handleAuthResolution(data, profileIdFilter = activeProfileId)
                    },
                    onDisconnectClick = { backupViewModel.disconnectDrive(activeProfileId) },
                    onRefreshBackupsClick = { backupViewModel.refreshBackups(profileIdFilter = activeProfileId) },
                    onBackupNowClick = { backupViewModel.runManualBackup(activeProfileId) },
                    onSelectSchedule = { schedule -> backupViewModel.setSchedule(activeProfileId, schedule) },
                    onDeleteBackupClick = { summary ->
                        backupViewModel.deleteBackup(summary, profileIdFilter = activeProfileId)
                    },
                    onRestoreSubmit = { summary, recoveryKey, method, newSecret, allowOverwrite, onErr ->
                        backupViewModel.restoreBackup(
                            summary = summary,
                            recoveryKey = recoveryKey,
                            newMethod = method,
                            newSecret = newSecret,
                            allowOverwriteExisting = allowOverwrite,
                            onRestored = { restoredProfileId ->
                                vaultViewModel.onProfileRestoredFromBackup(restoredProfileId)
                                navigateToDashboardRoot()
                            },
                            onError = onErr
                        )
                    },
                    onDismissMessages = backupViewModel::dismissMessages,
                    onBackClick = { navController.popBackStack() }
                )
            }
        }

        composable(
            route = AppRoutes.BACKUP_RESTORE_NEW_DEVICE,
        ) {
            BackupAndRecoveryScreen(
                uiState = backupState,
                activeProfileId = null,
                existingProfileIds = profileSummaries.map { it.profileId }.toSet(),
                isNewDeviceMode = true,
                onConnectClick = { backupViewModel.connectDrive(profileIdFilter = null) },
                onConsumeConsentIntent = backupViewModel::consumeConsentIntent,
                onAuthResolutionResult = { data ->
                    backupViewModel.handleAuthResolution(data, profileIdFilter = null)
                },
                onDisconnectClick = { backupViewModel.disconnectDrive(null) },
                onRefreshBackupsClick = { backupViewModel.refreshBackups(profileIdFilter = null) },
                onBackupNowClick = {},
                onSelectSchedule = {},
                onDeleteBackupClick = { summary ->
                    backupViewModel.deleteBackup(summary, profileIdFilter = null)
                },
                onRestoreSubmit = { summary, recoveryKey, method, newSecret, allowOverwrite, onErr ->
                    backupViewModel.restoreBackup(
                        summary = summary,
                        recoveryKey = recoveryKey,
                        newMethod = method,
                        newSecret = newSecret,
                        allowOverwriteExisting = allowOverwrite,
                        onRestored = { restoredProfileId ->
                            vaultViewModel.onProfileRestoredFromBackup(restoredProfileId)
                            navigateToDashboardRoot()
                        },
                        onError = onErr
                    )
                },
                onDismissMessages = backupViewModel::dismissMessages,
                onBackClick = { navController.popBackStack() }
            )
        }
    }

    if (showThemeSelector) {
        VaultThemeSelector(
            selectedMode = themeMode,
            onSelectMode = onSelectThemeMode,
            onDismiss = { showThemeSelector = false }
        )
    }
}

/**
 * Hard navigation gate wrapping every protected route. Never renders protected content when the
 * active profile DEK is locked in memory; immediately replaces the backstack with PROFILE_UNLOCK.
 */
@Composable
private fun RequireUnlockedVault(
    isUnlocked: Boolean,
    navController: NavHostController,
    content: @Composable () -> Unit
) {
    if (!isUnlocked) {
        LaunchedEffect(isUnlocked) {
            if (navController.currentDestination?.route != AppRoutes.PROFILE_UNLOCK) {
                navController.navigate(AppRoutes.PROFILE_UNLOCK) {
                    popUpTo(0) { inclusive = true }
                    launchSingleTop = true
                }
            }
        }
    } else {
        content()
    }
}

/**
 * Navigates from [AppRoutes.OTP_VERIFICATION] to [destination] while strictly removing every
 * email/OTP entry screen on the back stack so pressing Back or recreating never returns to OTP.
 * Preserves non-auth roots (e.g., [AppRoutes.WELCOME] or [AppRoutes.ACCOUNT_SETTINGS]).
 */
internal fun navigateReplacingAuthEntry(
    navController: NavHostController,
    destination: String
) {
    val authEntryRoot = listOf(AppRoutes.REGISTER_EMAIL, AppRoutes.LOGIN_EMAIL, AppRoutes.OTP_VERIFICATION)
        .firstOrNull { route -> runCatching { navController.getBackStackEntry(route) }.isSuccess }
    navController.navigate(destination) {
        if (authEntryRoot != null) {
            popUpTo(authEntryRoot) { inclusive = true }
        } else {
            popUpTo(AppRoutes.OTP_VERIFICATION) { inclusive = true }
        }
        launchSingleTop = true
    }
}

private tailrec fun Context.findHostActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findHostActivity()
    else -> null
}
