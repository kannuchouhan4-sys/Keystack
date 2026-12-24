package com.example.ui.screens.dashboard

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.domain.validation.FormValidators
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.VaultActivityEntry
import com.example.domain.vault.VaultDocument
import com.example.domain.vault.VaultStorageNotices
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultBottomBar
import com.example.ui.components.VaultBottomDestination
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultCard
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultLogo
import com.example.ui.components.VaultProfileAvatar
import com.example.ui.components.VaultQuickAddSheet
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.theme.VaultEntranceSection
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import com.example.ui.theme.vaultPressScale
import com.example.viewmodel.RegistrationUiState

/**
 * Primary KeyStack dashboard displaying realistic zero-state counts, document categories,
 * recent activity, and a three-item glass bottom bar (Credentials · + · Profile).
 */
@Composable
fun DashboardScreen(
    profileState: RegistrationUiState,
    documents: List<VaultDocument>,
    totalCredentials: Int,
    recentActivity: List<VaultActivityEntry>,
    activeProfilesCount: Int,
    onViewAllDocumentsClick: () -> Unit,
    onCategoryClick: (DocumentCategory) -> Unit,
    onAddDocumentClick: () -> Unit,
    onAddCredentialClick: () -> Unit,
    onDocumentClick: (String) -> Unit,
    onCredentialsTabClick: () -> Unit,
    onProfileTabClick: () -> Unit
) {
    var showQuickAddSheet by rememberSaveable { mutableStateOf(false) }
    val reducedMotion = VaultTheme.isReducedMotion
    var contentVisible by remember { mutableStateOf(reducedMotion) }
    LaunchedEffect(Unit) {
        if (!reducedMotion) {
            contentVisible = true
        }
    }

    val greeting = remember(profileState.firstName) {
        if (profileState.firstName.isNotBlank()) {
            "Hello, ${profileState.firstName.trim()}"
        } else {
            "Hello there"
        }
    }
    val initials = remember(profileState.firstName, profileState.lastName) {
        listOf(profileState.firstName.trim(), profileState.lastName.trim())
            .filter { it.isNotEmpty() }
            .joinToString("") { it.first().uppercase() }
            .ifEmpty { null }
    }

    VaultBackground {
        Box(modifier = Modifier.fillMaxSize()) {
            BoxWithConstraints(
                modifier = Modifier
                    .fillMaxSize()
                    .statusBarsPadding()
            ) {
                val isWide = maxWidth >= 720.dp

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = if (isWide) VaultSpacing.Xxl else VaultSpacing.Lg)
                        .padding(top = VaultSpacing.Md, bottom = 112.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .widthIn(max = 1040.dp)
                    ) {
                        VaultEntranceSection(visible = contentVisible, delayMillis = 0) {
                            DashboardHeader(
                                greeting = greeting,
                                initials = initials,
                                profileState = profileState,
                                onAvatarClick = onProfileTabClick
                            )
                        }

                        Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                        VaultEntranceSection(visible = contentVisible, delayMillis = 55) {
                            OverviewMetricsRow(
                                totalDocuments = documents.size,
                                totalCredentials = totalCredentials,
                                activeProfiles = activeProfilesCount
                            )
                        }

                        Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                        VaultEntranceSection(visible = contentVisible, delayMillis = 110) {
                            if (isWide) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Lg),
                                    verticalAlignment = Alignment.Top
                                ) {
                                    DocumentsSection(
                                        documents = documents,
                                        onViewAllClick = onViewAllDocumentsClick,
                                        onCategoryClick = onCategoryClick,
                                        onAddDocumentClick = onAddDocumentClick,
                                        onDocumentClick = onDocumentClick,
                                        modifier = Modifier.weight(1.4f)
                                    )
                                    RecentActivitySection(
                                        recentActivity = recentActivity,
                                        onActivityDocumentClick = onDocumentClick,
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                            } else {
                                Column {
                                    DocumentsSection(
                                        documents = documents,
                                        onViewAllClick = onViewAllDocumentsClick,
                                        onCategoryClick = onCategoryClick,
                                        onAddDocumentClick = onAddDocumentClick,
                                        onDocumentClick = onDocumentClick
                                    )
                                    Spacer(modifier = Modifier.height(VaultSpacing.Xl))
                                    RecentActivitySection(
                                        recentActivity = recentActivity,
                                        onActivityDocumentClick = onDocumentClick
                                    )
                                }
                            }
                        }
                    }
                }
            }

            VaultBottomBar(
                activeDestination = VaultBottomDestination.DASHBOARD,
                onCredentialsClick = onCredentialsTabClick,
                onQuickAddClick = { showQuickAddSheet = true },
                onProfileClick = onProfileTabClick,
                modifier = Modifier.align(Alignment.BottomCenter)
            )
        }
    }

    if (showQuickAddSheet) {
        VaultQuickAddSheet(
            onAddDocument = onAddDocumentClick,
            onAddCredential = onAddCredentialClick,
            onDismiss = { showQuickAddSheet = false }
        )
    }
}

@Composable
private fun DashboardHeader(
    greeting: String,
    initials: String?,
    profileState: RegistrationUiState,
    onAvatarClick: () -> Unit
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                VaultLogo(size = 36.dp)
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = "KeyStack",
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onBackground
                )
            }

            Surface(
                onClick = onAvatarClick,
                shape = RoundedCornerShape(16.dp),
                color = androidx.compose.ui.graphics.Color.Transparent,
                modifier = Modifier.testTag("dashboard_profile_avatar")
            ) {
                VaultProfileAvatar(
                    photoUri = profileState.photoUri,
                    cameraBitmap = profileState.cameraPreviewBitmap,
                    initials = initials,
                    size = 48.dp
                )
            }
        }

        Spacer(modifier = Modifier.height(VaultSpacing.Lg))

        Text(
            text = greeting,
            style = MaterialTheme.typography.headlineLarge,
            color = MaterialTheme.colorScheme.onBackground
        )

        Spacer(modifier = Modifier.height(VaultSpacing.Xs))

        Surface(
            shape = RoundedCornerShape(20.dp),
            color = VaultTheme.colors.accentSoftContainer,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.25f))
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = Icons.Outlined.Lock,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(14.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = VaultStorageNotices.ENCRYPTED_LOCAL_BADGE,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
        }
    }
}

@Composable
private fun OverviewMetricsRow(
    totalDocuments: Int,
    totalCredentials: Int,
    activeProfiles: Int
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)
    ) {
        OverviewMetricCard(
            label = "Total\nDocuments",
            value = totalDocuments.toString(),
            modifier = Modifier
                .weight(1f)
                .testTag("metric_total_documents")
        )
        OverviewMetricCard(
            label = "Total\nCredentials",
            value = totalCredentials.toString(),
            modifier = Modifier
                .weight(1f)
                .testTag("metric_total_credentials")
        )
        OverviewMetricCard(
            label = "Active\nProfiles",
            value = activeProfiles.toString(),
            modifier = Modifier
                .weight(1f)
                .testTag("metric_active_profiles")
        )
    }
}

@Composable
private fun OverviewMetricCard(
    label: String,
    value: String,
    modifier: Modifier = Modifier
) {
    val reducedMotion = VaultTheme.isReducedMotion
    VaultGlassSurface(
        modifier = modifier,
        shape = VaultShapes.Card,
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 16.dp)
    ) {
        AnimatedContent(
            targetState = value,
            transitionSpec = {
                if (reducedMotion) {
                    fadeIn(tween(0)) togetherWith fadeOut(tween(0))
                } else {
                    (fadeIn(tween(VaultMotion.Standard)) + slideInVertically(tween(VaultMotion.Standard)) { it / 2 }) togetherWith
                        (fadeOut(tween(VaultMotion.Micro)) + slideOutVertically(tween(VaultMotion.Micro)) { -it / 2 })
                }
            },
            label = "metric_value"
        ) { currentValue ->
            Text(
                text = currentValue,
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 2
        )
    }
}

@Composable
private fun DocumentsSection(
    documents: List<VaultDocument>,
    onViewAllClick: () -> Unit,
    onCategoryClick: (DocumentCategory) -> Unit,
    onAddDocumentClick: () -> Unit,
    onDocumentClick: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "My Documents",
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onBackground
            )
            TextButton(
                onClick = onViewAllClick,
                modifier = Modifier.testTag("dashboard_view_all_documents")
            ) {
                Text(
                    text = "View All",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }

        Spacer(modifier = Modifier.height(VaultSpacing.Xs))

        // Category shortcuts row
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)
        ) {
            DocumentCategory.entries.forEach { category ->
                CategoryShortcutPill(
                    category = category,
                    onClick = { onCategoryClick(category) }
                )
            }
        }

        Spacer(modifier = Modifier.height(VaultSpacing.Md))

        if (documents.isEmpty()) {
            VaultGlassSurface(
                modifier = Modifier.fillMaxWidth(),
                shape = VaultShapes.Card,
                contentPadding = PaddingValues(VaultSpacing.Xl)
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    VaultSquircleIcon(
                        icon = Icons.Outlined.Description,
                        size = 64.dp,
                        iconSize = 28.dp
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Md))
                    Text(
                        text = "Your vault is waiting.",
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Xxs))
                    Text(
                        text = "Add your first document to get started.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(VaultSpacing.Lg))
                    VaultButton(
                        text = "Add Document",
                        leadingIcon = Icons.Rounded.Add,
                        onClick = onAddDocumentClick,
                        height = 50.dp,
                        modifier = Modifier.testTag("dashboard_empty_add_doc_button")
                    )
                }
            }
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)) {
                documents.take(3).forEach { doc ->
                    DashboardDocumentRow(
                        document = doc,
                        onClick = { onDocumentClick(doc.id) }
                    )
                }
            }
        }
    }
}

@Composable
private fun CategoryShortcutPill(
    category: DocumentCategory,
    onClick: () -> Unit
) {
    val interactionSource = remember { MutableInteractionSource() }
    Surface(
        onClick = onClick,
        interactionSource = interactionSource,
        shape = VaultShapes.ButtonSmall,
        color = if (VaultTheme.colors.isDark) VaultTheme.colors.glassFill else MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, VaultTheme.colors.border),
        modifier = Modifier
            .vaultPressScale(interactionSource = interactionSource, pressedScale = 0.95f)
            .clip(VaultShapes.ButtonSmall)
            .testTag("dashboard_category_${category.name.lowercase()}")
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = category.icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = category.label,
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }
}

@Composable
private fun DashboardDocumentRow(
    document: VaultDocument,
    onClick: () -> Unit
) {
    val masked = document.maskedDocumentNumber()
    VaultCard(
        onClick = onClick,
        contentPadding = PaddingValues(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            VaultSquircleIcon(
                icon = document.category.icon,
                size = 44.dp,
                iconSize = 20.dp
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = document.name,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = listOf(document.type.label, masked).filter { it.isNotEmpty() }.joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp)
            )
        }
    }
}

@Composable
private fun RecentActivitySection(
    recentActivity: List<VaultActivityEntry>,
    onActivityDocumentClick: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Text(
            text = "Recent Activity",
            style = MaterialTheme.typography.headlineSmall,
            color = MaterialTheme.colorScheme.onBackground
        )
        Spacer(modifier = Modifier.height(VaultSpacing.Sm))

        if (recentActivity.isEmpty()) {
            VaultCard(
                contentPadding = PaddingValues(VaultSpacing.Lg),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    VaultSquircleIcon(
                        icon = Icons.Outlined.History,
                        size = 42.dp,
                        iconSize = 20.dp,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        containerColor = VaultTheme.colors.surfaceElevated,
                        borderColor = VaultTheme.colors.border
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Column {
                        Text(
                            text = "No activity yet",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "Actions you take inside your vault will appear here.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        } else {
            VaultCard(
                contentPadding = PaddingValues(vertical = 8.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                recentActivity.take(5).forEachIndexed { index, entry ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .then(
                                if (entry.documentId != null) {
                                    Modifier.clickable { onActivityDocumentClick(entry.documentId) }
                                } else {
                                    Modifier
                                }
                            )
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = entry.title,
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = entry.subtitle,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = FormValidators.formatDate(entry.timestampMillis),
                            style = MaterialTheme.typography.labelSmall,
                            color = VaultTheme.colors.textMuted
                        )
                    }
                    if (index < recentActivity.take(5).lastIndex) {
                        com.example.ui.components.VaultDivider(
                            modifier = Modifier.padding(horizontal = 16.dp)
                        )
                    }
                }
            }
        }
    }
}
