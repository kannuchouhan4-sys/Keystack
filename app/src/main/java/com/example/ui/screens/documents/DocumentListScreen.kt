package com.example.ui.screens.documents

import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.FilterList
import androidx.compose.material.icons.automirrored.outlined.Sort
import androidx.compose.material.icons.outlined.WarningAmber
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
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.domain.validation.FormValidators
import com.example.domain.vault.DocumentCategory
import com.example.domain.vault.DocumentSortOption
import com.example.domain.vault.DocumentType
import com.example.domain.vault.VaultDocument
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultCard
import com.example.ui.components.VaultFilterChip
import com.example.ui.components.VaultGlassSurface
import com.example.ui.components.VaultIconButton
import com.example.ui.components.VaultSearchBar
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme

/**
 * Searchable, category/type-filterable, and sortable list of encrypted documents
 * scoped strictly to the active local profile.
 */
@Composable
fun DocumentListScreen(
    documents: List<VaultDocument>,
    searchQuery: String,
    selectedCategory: DocumentCategory?,
    selectedType: DocumentType?,
    sortOption: DocumentSortOption,
    savedBanner: String?,
    onDismissSavedBanner: () -> Unit,
    onSearchChange: (String) -> Unit,
    onCategoryFilterChange: (DocumentCategory?) -> Unit,
    onTypeFilterChange: (DocumentType?) -> Unit,
    onSortOptionChange: (DocumentSortOption) -> Unit,
    onDocumentClick: (String) -> Unit,
    onAddDocumentClick: () -> Unit,
    onBackClick: () -> Unit
) {
    var showTypeFilterSheet by rememberSaveable { mutableStateOf(false) }
    var showSortSheet by rememberSaveable { mutableStateOf(false) }

    val filteredDocuments = remember(documents, searchQuery, selectedCategory, selectedType, sortOption) {
        val q = searchQuery.trim().lowercase()
        val matched = documents.filter { doc ->
            val matchesCategory = selectedCategory == null || doc.category == selectedCategory
            val matchesType = selectedType == null || doc.type == selectedType
            val matchesQuery = q.isEmpty() ||
                doc.name.lowercase().contains(q) ||
                doc.type.label.lowercase().contains(q) ||
                doc.category.label.lowercase().contains(q)
            matchesCategory && matchesType && matchesQuery
        }
        when (sortOption) {
            DocumentSortOption.RECENTLY_ADDED -> matched.sortedByDescending { it.createdAtMillis }
            DocumentSortOption.ALPHABETICAL -> matched.sortedBy { it.name.lowercase() }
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
                title = "My Documents",
                onBackClick = onBackClick,
                trailing = {
                    VaultIconButton(
                        icon = Icons.Rounded.Add,
                        contentDescription = "Add Document",
                        onClick = onAddDocumentClick,
                        modifier = Modifier.testTag("doc_list_add_icon_button")
                    )
                },
                modifier = Modifier.widthIn(max = 820.dp)
            )

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 820.dp)
                    .weight(1f)
            ) {
                val reducedMotion = VaultTheme.isReducedMotion
                AnimatedVisibility(
                    visible = savedBanner != null,
                    enter = VaultMotion.bannerEnter(reducedMotion),
                    exit = VaultMotion.bannerExit(reducedMotion)
                ) {
                    Column {
                        Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                        Surface(
                            shape = VaultShapes.Card,
                            color = VaultTheme.colors.success.copy(alpha = 0.14f),
                            border = BorderStroke(1.dp, VaultTheme.colors.success.copy(alpha = 0.4f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = savedBanner.orEmpty(),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.weight(1f)
                                )
                                TextButton(onClick = onDismissSavedBanner) {
                                    Text("OK", style = MaterialTheme.typography.labelMedium)
                                }
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Sm))

                VaultSearchBar(
                    query = searchQuery,
                    onQueryChange = onSearchChange,
                    placeholder = "Search documents by name",
                    modifier = Modifier.testTag("doc_list_search_bar")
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
                    DocumentCategory.entries.forEach { category ->
                        VaultFilterChip(
                            label = category.label,
                            leadingIcon = category.icon,
                            selected = selectedCategory == category,
                            onClick = { onCategoryFilterChange(category) }
                        )
                    }
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Xs))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(VaultSpacing.Xs),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    VaultFilterChip(
                        label = selectedType?.label ?: "Type: All",
                        leadingIcon = Icons.Outlined.FilterList,
                        selected = selectedType != null,
                        onClick = { showTypeFilterSheet = true },
                        modifier = Modifier.testTag("doc_list_type_filter_button")
                    )
                    VaultFilterChip(
                        label = if (sortOption == DocumentSortOption.RECENTLY_ADDED) "Recent" else "A–Z",
                        leadingIcon = Icons.AutoMirrored.Outlined.Sort,
                        selected = sortOption == DocumentSortOption.ALPHABETICAL,
                        onClick = { showSortSheet = true },
                        modifier = Modifier.testTag("doc_list_sort_button")
                    )
                }

                Spacer(modifier = Modifier.height(VaultSpacing.Md))

                if (filteredDocuments.isEmpty()) {
                    VaultGlassSurface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = VaultSpacing.Lg),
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
                                text = if (documents.isEmpty()) "No encrypted documents yet" else "No matching documents",
                                style = MaterialTheme.typography.titleLarge,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Spacer(modifier = Modifier.height(VaultSpacing.Xxs))
                            Text(
                                text = if (documents.isEmpty()) {
                                    "Import PDFs or images to encrypt and store them securely inside this profile."
                                } else {
                                    "Try clearing your search or adjusting your category/type filters."
                                },
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            if (documents.isEmpty()) {
                                Spacer(modifier = Modifier.height(VaultSpacing.Lg))
                                VaultButton(
                                    text = "Add Document",
                                    leadingIcon = Icons.Rounded.Add,
                                    onClick = onAddDocumentClick,
                                    height = 50.dp,
                                    modifier = Modifier.testTag("doc_list_empty_add_button")
                                )
                            }
                        }
                    }
                } else {
                    LazyColumn(
                        contentPadding = PaddingValues(bottom = VaultSpacing.Xl),
                        verticalArrangement = Arrangement.spacedBy(VaultSpacing.Sm),
                        modifier = Modifier.weight(1f)
                    ) {
                        items(filteredDocuments, key = { it.id }) { doc ->
                            DocumentListItemCard(
                                document = doc,
                                onClick = { onDocumentClick(doc.id) },
                                modifier = Modifier.animateItem()
                            )
                        }
                    }
                }
            }
        }
    }

    if (showTypeFilterSheet) {
        val options: List<Pair<DocumentType?, String>> =
            listOf(null to "All Document Types") + DocumentType.entries.map { it to it.label }
        SelectionBottomSheet(
            title = "Filter by Document Type",
            options = options,
            selected = selectedType,
            onSelect = {
                onTypeFilterChange(it)
                showTypeFilterSheet = false
            },
            onDismiss = { showTypeFilterSheet = false }
        )
    }

    if (showSortSheet) {
        SelectionBottomSheet(
            title = "Sort Documents",
            options = DocumentSortOption.entries.map { it to it.label },
            selected = sortOption,
            onSelect = {
                onSortOptionChange(it)
                showSortSheet = false
            },
            onDismiss = { showSortSheet = false }
        )
    }
}

@Composable
private fun DocumentListItemCard(
    document: VaultDocument,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val masked = document.maskedDocumentNumber()
    val fileBadge = document.attachment?.fileTypeBadge() ?: "FILE"
    val dateLabel = document.expiryDateMillis?.let { "Expires ${FormValidators.formatDate(it)}" }
        ?: document.issueDateMillis?.let { "Issued ${FormValidators.formatDate(it)}" }
        ?: "Added ${FormValidators.formatDate(document.createdAtMillis)}"

    VaultCard(
        onClick = onClick,
        contentPadding = PaddingValues(16.dp),
        modifier = modifier
            .fillMaxWidth()
            .testTag("doc_item_${document.id}")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            VaultSquircleIcon(
                icon = if (document.isCorrupted) Icons.Outlined.WarningAmber else document.category.icon,
                tint = if (document.isCorrupted) VaultTheme.colors.error else MaterialTheme.colorScheme.primary,
                containerColor = if (document.isCorrupted) {
                    VaultTheme.colors.error.copy(alpha = 0.14f)
                } else {
                    VaultTheme.colors.accentSoftContainer
                },
                size = 46.dp,
                iconSize = 22.dp
            )
            Spacer(modifier = Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = document.name,
                    style = MaterialTheme.typography.titleMedium,
                    color = if (document.isCorrupted) VaultTheme.colors.error else MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = if (document.isCorrupted) {
                        document.corruptionMessage ?: "Encrypted record failed authentication."
                    } else {
                        listOf(document.category.label, document.type.label, masked)
                            .filter { it.isNotEmpty() }
                            .joinToString(" · ")
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(6.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (!document.isCorrupted) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = VaultTheme.colors.accentSoftContainer
                        ) {
                            Text(
                                text = fileBadge,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                    }
                    Text(
                        text = dateLabel,
                        style = MaterialTheme.typography.labelSmall,
                        color = VaultTheme.colors.textMuted
                    )
                }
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
