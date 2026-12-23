package com.example.ui.screens.documents

import android.app.Activity
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import android.view.WindowManager
import androidx.core.graphics.createBitmap
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.outlined.FitScreen
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Remove
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.example.domain.vault.DecryptedViewerFile
import com.example.domain.vault.VaultStorageNotices
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultIconButton
import com.example.ui.components.VaultLoadingIndicator
import com.example.ui.components.VaultSquircleIcon
import com.example.ui.components.VaultTopBar
import com.example.ui.theme.VaultMotion
import com.example.ui.theme.VaultShapes
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Sensitive document viewer supporting PDF (via built-in [PdfRenderer]) and image rendering.
 *
 * - Sets [WindowManager.LayoutParams.FLAG_SECURE] while active to reduce screenshots/recording.
 * - Decrypts strictly into app-private cache (`cacheDir/secure_viewer_cache/`).
 * - Immediately deletes the decrypted temp file and closes render handles on exit.
 */
@Composable
fun DocumentViewerScreen(
    documentId: String,
    decryptDocument: suspend (String) -> Result<DecryptedViewerFile>,
    onBackClick: () -> Unit
) {
    val context = LocalContext.current
    val activity = context as? Activity

    var isLoading by remember { mutableStateOf(true) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var decryptedFile by remember { mutableStateOf<DecryptedViewerFile?>(null) }
    var showSecurityInfo by remember { mutableStateOf(false) }

    // Apply FLAG_SECURE while this sensitive viewer screen is mounted without clearing a pre-existing flag
    DisposableEffect(activity) {
        val window = activity?.window
        val wasSecure = window != null &&
            (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose {
            if (!wasSecure) {
                window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }

    // Decrypt into app-private cache and guarantee cleanup on leave
    LaunchedEffect(documentId) {
        isLoading = true
        errorMessage = null
        val result = decryptDocument(documentId)
        result.fold(
            onSuccess = { viewerFile ->
                decryptedFile = viewerFile
                isLoading = false
            },
            onFailure = { error ->
                errorMessage = error.message ?: "Unable to decrypt or verify this document."
                isLoading = false
            }
        )
    }

    DisposableEffect(decryptedFile) {
        val current = decryptedFile?.file
        onDispose {
            runCatching { current?.delete() }
        }
    }

    VaultBackground {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
        ) {
            VaultTopBar(
                title = decryptedFile?.documentName ?: "Secure Viewer",
                onBackClick = onBackClick,
                trailing = {
                    VaultIconButton(
                        icon = Icons.Outlined.Info,
                        contentDescription = "Screen capture protection info",
                        onClick = { showSecurityInfo = true },
                        modifier = Modifier.testTag("viewer_flag_secure_info_button")
                    )
                },
                modifier = Modifier.padding(horizontal = VaultSpacing.Lg)
            )

            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .padding(horizontal = VaultSpacing.Md, vertical = VaultSpacing.Xs),
                contentAlignment = Alignment.Center
            ) {
                val reducedMotion = VaultTheme.isReducedMotion
                val viewerStage = when {
                    isLoading -> "loading"
                    errorMessage != null -> "error"
                    decryptedFile != null -> "ready"
                    else -> "empty"
                }
                AnimatedContent(
                    targetState = viewerStage,
                    transitionSpec = {
                        fadeIn(tween(if (reducedMotion) 0 else VaultMotion.Standard)) togetherWith
                            fadeOut(tween(if (reducedMotion) 0 else VaultMotion.Quick))
                    },
                    label = "viewer_stage"
                ) { stage ->
                    when (stage) {
                        "loading" -> {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                VaultLoadingIndicator(size = 36.dp)
                                Spacer(modifier = Modifier.height(VaultSpacing.Md))
                                Text(
                                    text = "Decrypting & verifying AES-256-GCM...",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }

                        "error" -> {
                        Column(
                            modifier = Modifier
                                .widthIn(max = 380.dp)
                                .padding(VaultSpacing.Xl),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            VaultSquircleIcon(
                                icon = Icons.Outlined.WarningAmber,
                                tint = VaultTheme.colors.error,
                                containerColor = VaultTheme.colors.error.copy(alpha = 0.14f),
                                size = 64.dp,
                                iconSize = 28.dp
                            )
                            Spacer(modifier = Modifier.height(VaultSpacing.Md))
                            Text(
                                text = "Cannot display document",
                                style = MaterialTheme.typography.titleLarge,
                                color = MaterialTheme.colorScheme.onBackground,
                                textAlign = TextAlign.Center
                            )
                            Spacer(modifier = Modifier.height(VaultSpacing.Xs))
                            Text(
                                text = errorMessage.orEmpty(),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center
                            )
                            Spacer(modifier = Modifier.height(VaultSpacing.Lg))
                            TextButton(onClick = onBackClick) {
                                Text("Go Back")
                            }
                        }
                    }

                        "ready" -> {
                            val file = decryptedFile ?: return@AnimatedContent
                        if (file.mimeType.equals("application/pdf", ignoreCase = true)) {
                            PdfDocumentViewerContent(file = file.file)
                        } else if (file.mimeType.startsWith("image/", ignoreCase = true)) {
                            ImageDocumentViewerContent(file = file.file)
                        } else {
                            Text(
                                text = "Preview is not available for ${file.mimeType}.",
                                style = MaterialTheme.typography.bodyLarge,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center
                            )
                        }
                        }
                        else -> Unit
                    }
                }
            }
        }
    }

    if (showSecurityInfo) {
        AlertDialog(
            onDismissRequest = { showSecurityInfo = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Screen Capture Protection") },
            text = { Text(VaultStorageNotices.FLAG_SECURE_NOTE) },
            confirmButton = {
                TextButton(onClick = { showSecurityInfo = false }) { Text("Got it") }
            }
        )
    }
}

@Composable
private fun ImageDocumentViewerContent(file: File) {
    var bitmap by remember(file) { mutableStateOf<Bitmap?>(null) }
    var decodeError by remember(file) { mutableStateOf<String?>(null) }
    var scale by remember { mutableFloatStateOf(1f) }
    var offset by remember { mutableStateOf(Offset.Zero) }

    LaunchedEffect(file) {
        val loaded = withContext(Dispatchers.IO) {
            decodeSampledBitmap(file, maxDimension = 2048)
        }
        if (loaded == null) {
            decodeError = "Image file is corrupted or uses an unsupported format."
        } else {
            bitmap = loaded
        }
    }

    DisposableEffect(bitmap) {
        val current = bitmap
        onDispose {
            if (current != null && !current.isRecycled) {
                current.recycle()
            }
        }
    }

    if (decodeError != null) {
        Text(
            text = decodeError.orEmpty(),
            color = VaultTheme.colors.error,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center
        )
        return
    }

    val currentBitmap = bitmap
    if (currentBitmap == null) {
        VaultLoadingIndicator(size = 32.dp)
        return
    }

    Column(modifier = Modifier.fillMaxSize()) {
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .clip(VaultShapes.Card)
                .background(if (VaultTheme.colors.isDark) Color(0xFF060A14) else Color(0xFFEAEEF6))
                .pointerInput(Unit) {
                    detectTapGestures(onDoubleTap = {
                        if (scale > 1.2f) {
                            scale = 1f
                            offset = Offset.Zero
                        } else {
                            scale = 2.4f
                        }
                    })
                }
                .pointerInput(Unit) {
                    detectTransformGestures { _, pan, zoom, _ ->
                        val nextScale = (scale * zoom).coerceIn(1f, 5f)
                        scale = nextScale
                        offset = if (nextScale > 1f) offset + pan else Offset.Zero
                    }
                },
            contentAlignment = Alignment.Center
        ) {
            Image(
                bitmap = currentBitmap.asImageBitmap(),
                contentDescription = "Decrypted document image",
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .fillMaxSize()
                    .graphicsLayer(
                        scaleX = scale,
                        scaleY = scale,
                        translationX = offset.x,
                        translationY = offset.y
                    )
            )
        }

        Spacer(modifier = Modifier.height(VaultSpacing.Sm))

        ZoomControlsBar(
            zoomPercent = (scale * 100).toInt(),
            onZoomOut = {
                scale = (scale - 0.5f).coerceAtLeast(1f)
                if (scale == 1f) offset = Offset.Zero
            },
            onReset = {
                scale = 1f
                offset = Offset.Zero
            },
            onZoomIn = { scale = (scale + 0.5f).coerceAtMost(5f) }
        )
    }
}

@Composable
private fun PdfDocumentViewerContent(file: File) {
    var renderer by remember(file) { mutableStateOf<PdfRenderer?>(null) }
    var pfd by remember(file) { mutableStateOf<ParcelFileDescriptor?>(null) }
    var pageCount by remember(file) { mutableIntStateOf(0) }
    var currentPageIndex by remember(file) { mutableIntStateOf(0) }
    var renderedBitmap by remember(file) { mutableStateOf<Bitmap?>(null) }
    var pdfError by remember(file) { mutableStateOf<String?>(null) }
    var scale by remember { mutableFloatStateOf(1f) }
    var offset by remember { mutableStateOf(Offset.Zero) }

    DisposableEffect(file) {
        try {
            val descriptor = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
            val pdfRenderer = PdfRenderer(descriptor)
            pfd = descriptor
            renderer = pdfRenderer
            pageCount = pdfRenderer.pageCount
        } catch (_: Exception) {
            pdfError = "Unable to render this PDF document. The file may be password-protected, damaged, or unsupported."
        }
        onDispose {
            runCatching { renderer?.close() }
            runCatching { pfd?.close() }
            renderer = null
            pfd = null
        }
    }

    LaunchedEffect(renderer, currentPageIndex) {
        val activeRenderer = renderer ?: return@LaunchedEffect
        if (currentPageIndex !in 0 until activeRenderer.pageCount) return@LaunchedEffect
        val newBitmap = withContext(Dispatchers.IO) {
            activeRenderer.openPage(currentPageIndex).use { page ->
                val targetWidth = (page.width * 2).coerceIn(800, 2200)
                val targetHeight = (targetWidth.toFloat() * page.height / page.width).toInt().coerceAtLeast(1)
                val bmp = createBitmap(targetWidth, targetHeight)
                bmp.eraseColor(android.graphics.Color.WHITE)
                page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                bmp
            }
        }
        renderedBitmap = newBitmap
        scale = 1f
        offset = Offset.Zero
    }

    if (pdfError != null) {
        Text(
            text = pdfError.orEmpty(),
            color = VaultTheme.colors.error,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center
        )
        return
    }

    Column(modifier = Modifier.fillMaxSize()) {
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .clip(VaultShapes.Card)
                .background(if (VaultTheme.colors.isDark) Color(0xFF060A14) else Color(0xFFEAEEF6))
                .pointerInput(Unit) {
                    detectTapGestures(onDoubleTap = {
                        if (scale > 1.2f) {
                            scale = 1f
                            offset = Offset.Zero
                        } else {
                            scale = 2.2f
                        }
                    })
                }
                .pointerInput(Unit) {
                    detectTransformGestures { _, pan, zoom, _ ->
                        val nextScale = (scale * zoom).coerceIn(1f, 4f)
                        scale = nextScale
                        offset = if (nextScale > 1f) offset + pan else Offset.Zero
                    }
                },
            contentAlignment = Alignment.Center
        ) {
            val bmp = renderedBitmap
            if (bmp == null) {
                VaultLoadingIndicator(size = 32.dp)
            } else {
                Image(
                    bitmap = bmp.asImageBitmap(),
                    contentDescription = "PDF page ${currentPageIndex + 1} of $pageCount",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(6.dp)
                        .graphicsLayer(
                            scaleX = scale,
                            scaleY = scale,
                            translationX = offset.x,
                            translationY = offset.y
                        )
                )
            }
        }

        Spacer(modifier = Modifier.height(VaultSpacing.Sm))

        if (pageCount > 1) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically
            ) {
                VaultIconButton(
                    icon = Icons.AutoMirrored.Rounded.ArrowBack,
                    contentDescription = "Previous page",
                    onClick = { if (currentPageIndex > 0) currentPageIndex-- },
                    tint = if (currentPageIndex > 0) MaterialTheme.colorScheme.onSurface else VaultTheme.colors.textMuted
                )
                Spacer(modifier = Modifier.width(VaultSpacing.Md))
                Text(
                    text = "Page ${currentPageIndex + 1} of $pageCount",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onBackground
                )
                Spacer(modifier = Modifier.width(VaultSpacing.Md))
                VaultIconButton(
                    icon = Icons.AutoMirrored.Rounded.ArrowForward,
                    contentDescription = "Next page",
                    onClick = { if (currentPageIndex < pageCount - 1) currentPageIndex++ },
                    tint = if (currentPageIndex < pageCount - 1) MaterialTheme.colorScheme.onSurface else VaultTheme.colors.textMuted
                )
            }
            Spacer(modifier = Modifier.height(VaultSpacing.Xs))
        }

        ZoomControlsBar(
            zoomPercent = (scale * 100).toInt(),
            onZoomOut = {
                scale = (scale - 0.5f).coerceAtLeast(1f)
                if (scale == 1f) offset = Offset.Zero
            },
            onReset = {
                scale = 1f
                offset = Offset.Zero
            },
            onZoomIn = { scale = (scale + 0.5f).coerceAtMost(4f) }
        )
    }
}

@Composable
private fun ZoomControlsBar(
    zoomPercent: Int,
    onZoomOut: () -> Unit,
    onReset: () -> Unit,
    onZoomIn: () -> Unit
) {
    Surface(
        shape = RoundedCornerShape(22.dp),
        color = if (VaultTheme.colors.isDark) VaultTheme.colors.glassFillElevated else MaterialTheme.colorScheme.surface,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = VaultSpacing.Md, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            VaultIconButton(
                icon = Icons.Rounded.Remove,
                contentDescription = "Zoom out",
                onClick = onZoomOut
            )
            TextButton(onClick = onReset) {
                Icon(
                    imageVector = Icons.Outlined.FitScreen,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(text = "Fit · $zoomPercent%")
            }
            VaultIconButton(
                icon = Icons.Rounded.Add,
                contentDescription = "Zoom in",
                onClick = onZoomIn
            )
        }
    }
}

private fun decodeSampledBitmap(file: File, maxDimension: Int): Bitmap? {
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeFile(file.absolutePath, bounds)
    if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null

    var sampleSize = 1
    while (bounds.outWidth / sampleSize > maxDimension || bounds.outHeight / sampleSize > maxDimension) {
        sampleSize *= 2
    }
    val decodeOptions = BitmapFactory.Options().apply { inSampleSize = sampleSize }
    return BitmapFactory.decodeFile(file.absolutePath, decodeOptions)
}
