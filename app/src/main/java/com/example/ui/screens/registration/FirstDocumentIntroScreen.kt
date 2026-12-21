package com.example.ui.screens.registration

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultButton
import com.example.ui.components.VaultFirstDocIllustration
import com.example.ui.components.VaultGlassSurface
import com.example.ui.theme.VaultSpacing

/**
 * Welcoming introduction screen reached after registration completes.
 * Supports adaptive vertical layout on phones and split horizontal layout on tablets/landscape.
 */
@Composable
fun FirstDocumentIntroScreen(
    onAddFirstDocumentClick: () -> Unit,
    onDoLaterClick: () -> Unit
) {
    VaultBackground {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
        ) {
            val isWide = maxWidth >= 680.dp

            if (isWide) {
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = VaultSpacing.Xxl, vertical = VaultSpacing.Xl),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center
                ) {
                    VaultFirstDocIllustration(
                        modifier = Modifier
                            .weight(1f)
                            .widthIn(max = 380.dp)
                    )
                    Spacer(modifier = Modifier.width(VaultSpacing.Xxl))
                    IntroCopyAndActions(
                        onAddFirstDocumentClick = onAddFirstDocumentClick,
                        onDoLaterClick = onDoLaterClick,
                        centered = false,
                        modifier = Modifier
                            .weight(1f)
                            .widthIn(max = 440.dp)
                    )
                }
            } else {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = VaultSpacing.Xl, vertical = VaultSpacing.Xl),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.SpaceBetween
                ) {
                    Spacer(modifier = Modifier.height(VaultSpacing.Md))

                    VaultGlassSurface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .widthIn(max = 460.dp)
                    ) {
                        VaultFirstDocIllustration()
                    }

                    Spacer(modifier = Modifier.height(VaultSpacing.Xl))

                    IntroCopyAndActions(
                        onAddFirstDocumentClick = onAddFirstDocumentClick,
                        onDoLaterClick = onDoLaterClick,
                        centered = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .widthIn(max = 460.dp)
                    )

                    Spacer(modifier = Modifier.height(VaultSpacing.Sm))
                }
            }
        }
    }
}

@Composable
private fun IntroCopyAndActions(
    onAddFirstDocumentClick: () -> Unit,
    onDoLaterClick: () -> Unit,
    centered: Boolean,
    modifier: Modifier = Modifier
) {
    val alignment = if (centered) Alignment.CenterHorizontally else Alignment.Start
    val textAlign = if (centered) TextAlign.Center else TextAlign.Start

    Column(
        modifier = modifier,
        horizontalAlignment = alignment
    ) {
        Text(
            text = "Your personal vault starts here.",
            style = MaterialTheme.typography.headlineLarge,
            color = MaterialTheme.colorScheme.onBackground,
            textAlign = textAlign
        )
        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
        Text(
            text = "Keep your important documents organized in one secure place.",
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = textAlign
        )
        Spacer(modifier = Modifier.height(VaultSpacing.Xxl))
        VaultButton(
            text = "Add My First Document",
            leadingIcon = Icons.Outlined.Description,
            onClick = onAddFirstDocumentClick,
            showArrow = true,
            modifier = Modifier.testTag("first_doc_add_button")
        )
        Spacer(modifier = Modifier.height(VaultSpacing.Sm))
        TextButton(
            onClick = onDoLaterClick,
            modifier = Modifier
                .align(if (centered) Alignment.CenterHorizontally else Alignment.Start)
                .testTag("first_doc_later_button")
        ) {
            Text(
                text = "I'll Do This Later",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
