package com.example.ui.screens.credentials

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.CreditCard
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.domain.vault.CredentialCategory
import com.example.domain.vault.VaultCredential
import com.example.domain.vault.VaultStorageNotices
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultBottomBar
import com.example.ui.components.VaultBottomDestination
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultCard
import com.example.ui.components.VaultFilterChip
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultQuickAddSheet
import com.example.ui.components.VaultSearchBar
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultStorageNoticeCard
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme

/**
 * Profile-scoped encrypted credentials list sorted by most recently added.
 * Displays strictly masked sensitive values and handles corrupted records gracefully.
 */
@Composable
fun CredentialsScreen(
    credentials: List<VaultCredential>,
    searchQuery: String,
    selectedCategory: CredentialCategory?,
    savedBanner: String?,
    onDismissSavedBanner: () -> Unit,
    onSearchChange: (String) -> Unit,
    onCategoryFilterChange: (CredentialCategory?) -> Unit,
    onCredentialClick: (String) -> Unit,
    onAddCredentialClick: () -> Unit,
    onAddDocumentClick: () -> Unit,
    onProfileTabClick: () -> Unit,
    onBackClick: () -> Unit
) {
    var showQuickAddSheet by rememberSaveable { mutableStateOf(false) }

    val filteredCredentials = remember(credentials, searchQuery, selectedCategory) {
        credentials
            .filter { cred -> selectedCategory == null || cred.category == selectedCategory }
            .filter { cred -> cred.matchesSearch(searchQuery) }
            .sortedByDescending { it.createdAtMillis }
    }

    VaultBackground {
        Box(modifier = Modifier.fillMaxSize()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .statusBarsPadding()
                    .padding(horizontal = VaultSpacing.Lg),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                VaultTopBar(
                    title = "Credentials",
                    onBackClick = onBackClick,
                    trailing = {
                        IconButton(
                            onClick = onAddCredentialClick,
                            modifier = Modifier.testTag("credentials_topbar_add_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Add,
                                contentDescription = "Add credential",
                                tint = MaterialTheme.colorScheme.primary
                            )
                        }
                    },
                    modifier = Modifier.widthIn(max = 820.dp)
                )

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .widthIn(max = 820.dp)
                        .weight(1f)
                ) {
                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))

                    val reducedMotion = VaultTheme.isReducedMotion
                    AnimatedVisibility(
                        visible = savedBanner != null,
                        enter = VaultMotion.bannerEnter(reducedMotion),
                        exit = VaultMotion.bannerExit(reducedMotion)
                    ) {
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
                                        imageVector = Icons.Outlined.Lock,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(16.dp)
                                    )
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text(
                                        text = savedBanner.orEmpty(),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        modifier = Modifier.weight(1f)
                                    )
                                    IconButton(onClick = onDismissSavedBanner) {
                                        Icon(
                                            imageVector = Icons.Outlined.Close,
                                            contentDescription = "Dismiss message",
                                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.size(16.dp)
                                        )
                                    }
                                }
                            }
                            Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                        }
                    }

                    VaultSearchBar(
                        query = searchQuery,
                        onQueryChange = onSearchChange,
                        placeholder = "Search bank, card, UPI, or title",
                        modifier = Modifier.testTag("credentials_search_bar")
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Xs)
                    ) {
                        VaultFilterChip(
                            label = "All",
                            selected = selectedCategory == null,
                            onClick = { onCategoryFilterChange(null) }
                        )
                        CredentialCategory.entries.forEach { category ->
                            VaultFilterChip(
                                label = category.label,
                                leadingIcon = category.icon,
                                selected = selectedCategory == category,
                                onClick = { onCategoryFilterChange(category) }
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    if (filteredCredentials.isEmpty()) {
                        LazyColumn(
                            modifier = Modifier.fillMaxSize(),
                            contentPadding = PaddingValues(bottom = 112.dp),
                            verticalArrangement = Arrangement.spacedBy(VaultSpacing.Md)
                        ) {
                            item {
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
                                            icon = selectedCategory?.icon ?: Icons.Outlined.CreditCard,
                                            size = 64.dp,
                                            iconSize = 28.dp
                                        )
                                        Spacer(modifier = Modifier.height(VaultSpacing.Md))
                                        Text(
                                            text = if (credentials.isEmpty()) {
                                                "No credentials stored yet"
                                            } else {
                                                "No matching credentials"
                                            },
                                            style = MaterialTheme.typography.titleLarge,
                                            color = MaterialTheme.colorScheme.onSurface,
                                            textAlign = TextAlign.Center
                                        )
                                        Spacer(modifier = Modifier.height(VaultSpacing.Xxs))
                                        Text(
                                            text = if (credentials.isEmpty()) {
                                                "Store bank accounts, card references, UPI IDs, and private keys encrypted with your profile's AES-256-GCM key."
                                            } else {
                                                "Try clearing your search or selecting another category."
                                            },
                                            style = MaterialTheme.typography.bodyMedium,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            textAlign = TextAlign.Center
                                        )
                                        if (credentials.isEmpty()) {
                                            Spacer(modifier = Modifier.height(VaultSpacing.Lg))
                                            VaultButton(
                                                text = "Add Credential",
                                                leadingIcon = Icons.Rounded.Add,
                                                onClick = onAddCredentialClick,
                                                height = 50.dp,
                                                modifier = Modifier.testTag("credentials_add_button")
                                            )
                                        }
                                    }
                                }
                            }
                            item {
                                VaultStorageNoticeCard(message = VaultStorageNotices.CREDENTIAL_SECURITY_NOTE)
                            }
                        }
                    } else {
                        LazyColumn(
                            modifier = Modifier.fillMaxSize(),
                            contentPadding = PaddingValues(bottom = 112.dp),
                            verticalArrangement = Arrangement.spacedBy(VaultSpacing.Sm)
                        ) {
                            item {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 4.dp, vertical = 2.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    AnimatedContent(
                                        targetState = filteredCredentials.size,
                                        transitionSpec = {
                                            fadeIn(tween(if (reducedMotion) 0 else VaultMotion.Quick)) togetherWith
                                                fadeOut(tween(if (reducedMotion) 0 else VaultMotion.Micro))
                                        },
                                        label = "credentials_count"
                                    ) { count ->
                                        Text(
                                            text = "$count encrypted ${if (count == 1) "item" else "items"}",
                                            style = MaterialTheme.typography.labelMedium,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    Text(
                                        text = "Recently Added",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = VaultTheme.colors.textMuted
                                    )
                                }
                            }

                            items(
                                items = filteredCredentials,
                                key = { it.id }
                            ) { credential ->
                                CredentialListCard(
                                    credential = credential,
                                    onClick = { onCredentialClick(credential.id) },
                                    modifier = Modifier.animateItem()
                                )
                            }

                            item {
                                Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                                VaultStorageNoticeCard(message = VaultStorageNotices.CREDENTIAL_SECURITY_NOTE)
                            }
                        }
                    }
                }
            }

            VaultBottomBar(
                activeDestination = VaultBottomDestination.CREDENTIALS,
                onCredentialsClick = {},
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
private fun CredentialListCard(
    credential: VaultCredential,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val masked = credential.maskedPrimaryValue()

    VaultCard(
        onClick = onClick,
        contentPadding = PaddingValues(16.dp),
        modifier = modifier
            .fillMaxWidth()
            .testTag("credential_card_${credential.id}")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            VaultSquircleIcon(
                icon = if (credential.isCorrupted) Icons.Outlined.WarningAmber else credential.category.icon,
                size = 48.dp,
                iconSize = 22.dp,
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
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = if (credential.isCorrupted) VaultTheme.colors.error else MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )

                Spacer(modifier = Modifier.height(2.dp))

                Text(
                    text = credential.subtitle(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )

                if (masked.isNotEmpty() && !credential.isCorrupted) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = VaultTheme.colors.surfaceElevated,
                        border = BorderStroke(1.dp, VaultTheme.colors.border)
                    ) {
                        Text(
                            text = masked,
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.width(8.dp))

            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp)
            )
        }
    }
}
