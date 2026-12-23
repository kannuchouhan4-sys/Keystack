package com.example.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import com.example.ui.theme.PlusJakartaSansFont
import com.example.ui.theme.VaultTheme

/**
 * Brand logo component rendering the official KeyStack mark (ic_keystack_logo)
 * inside a crisp squircle frame with optional animated light-sweep shimmer.
 */
@Composable
fun VaultLogo(
    modifier: Modifier = Modifier,
    size: Dp = 44.dp,
    shimmerProgress: Float = -1f
) {
    val logoDescription = stringResource(R.string.cd_app_logo)
    val isDark = VaultTheme.colors.isDark
    val cornerRadius = (size.value * 0.24f).dp
    val shape = RoundedCornerShape(cornerRadius)
    val borderColor = if (isDark) {
        Color.White.copy(alpha = 0.14f)
    } else {
        MaterialTheme.colorScheme.onBackground.copy(alpha = 0.12f)
    }

    Box(
        modifier = modifier
            .size(size)
            .clip(shape)
            .border(width = 1.dp, color = borderColor, shape = shape),
        contentAlignment = Alignment.Center
    ) {
        Image(
            painter = painterResource(id = R.drawable.ic_keystack_logo),
            contentDescription = logoDescription,
            contentScale = ContentScale.Crop,
            modifier = Modifier.fillMaxSize()
        )

        if (shimmerProgress in 0f..1f) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val w = this.size.width
                val h = this.size.height
                val bandWidth = w * 0.48f
                val startX = -bandWidth + (w + bandWidth * 2f) * shimmerProgress
                drawRect(
                    brush = Brush.linearGradient(
                        colors = listOf(
                            Color.Transparent,
                            Color.White.copy(alpha = if (isDark) 0.28f else 0.36f),
                            Color.Transparent
                        ),
                        start = Offset(startX, 0f),
                        end = Offset(startX + bandWidth * 0.85f, h)
                    ),
                    topLeft = Offset.Zero,
                    size = this.size
                )
            }
        }
    }
}

/**
 * Compact header lockup combining the KeyStack mark and refined wordmark.
 */
@Composable
fun VaultBrandHeader(
    modifier: Modifier = Modifier,
    logoSize: Dp = 32.dp
) {
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        VaultLogo(size = logoSize)
        Text(
            text = stringResource(R.string.app_name),
            fontFamily = PlusJakartaSansFont,
            fontWeight = FontWeight.SemiBold,
            fontSize = 18.sp,
            letterSpacing = 0.2.sp,
            color = MaterialTheme.colorScheme.onBackground
        )
    }
}
