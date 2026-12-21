package com.example.ui.screens

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.EaseOutCubic
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.scale
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import com.example.ui.components.VaultBackground
import com.example.ui.components.VaultLogo
import com.example.ui.theme.PlusJakartaSansFont
import com.example.ui.theme.VaultSpacing
import com.example.ui.theme.VaultTheme
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Elegant animated splash screen (~1.8 seconds total):
 * 1. Background gently fades in
 * 2. Logo enters with subtle scale and fade
 * 3. Soft light sweep travels across the shield
 * 4. App name and subtitle fade in sequentially
 * 5. Navigates smoothly to the Welcome screen
 */
@Composable
fun SplashScreen(
    onFinished: () -> Unit
) {
    val reducedMotion = VaultTheme.isReducedMotion

    val bgAlpha = remember { Animatable(if (reducedMotion) 1f else 0f) }
    val logoAlpha = remember { Animatable(if (reducedMotion) 1f else 0f) }
    val logoScale = remember { Animatable(if (reducedMotion) 1f else 0.86f) }
    val shimmer = remember { Animatable(-1f) }
    val titleAlpha = remember { Animatable(if (reducedMotion) 1f else 0f) }
    val subtitleAlpha = remember { Animatable(if (reducedMotion) 1f else 0f) }

    LaunchedEffect(Unit) {
        if (reducedMotion) {
            delay(500)
            onFinished()
            return@LaunchedEffect
        }

        // 1. Background fade-in
        bgAlpha.animateTo(1f, animationSpec = tween(durationMillis = 360, easing = EaseOutCubic))

        // 2. Logo entrance with subtle scale + fade
        val logoJob = launch {
            logoAlpha.animateTo(1f, animationSpec = tween(durationMillis = 480, easing = EaseOutCubic))
        }
        val scaleJob = launch {
            logoScale.animateTo(1f, animationSpec = tween(durationMillis = 560, easing = EaseOutCubic))
        }
        logoJob.join()
        scaleJob.join()

        // 3. Soft shimmer sweep & sequential wordmark/subtitle reveal
        launch {
            shimmer.snapTo(0f)
            shimmer.animateTo(1f, animationSpec = tween(durationMillis = 720, easing = EaseOutCubic))
        }
        launch {
            delay(100)
            titleAlpha.animateTo(1f, animationSpec = tween(durationMillis = 420, easing = EaseOutCubic))
        }
        launch {
            delay(280)
            subtitleAlpha.animateTo(1f, animationSpec = tween(durationMillis = 420, easing = EaseOutCubic))
        }

        delay(1020)
        onFinished()
    }

    VaultBackground(
        modifier = Modifier.alpha(bgAlpha.value),
        accentGlowIntensity = 1.25f
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = VaultSpacing.Xl),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            VaultLogo(
                size = 92.dp,
                shimmerProgress = shimmer.value,
                modifier = Modifier
                    .scale(logoScale.value)
                    .alpha(logoAlpha.value)
            )

            Spacer(modifier = Modifier.height(VaultSpacing.Xl))

            Text(
                text = stringResource(R.string.app_name),
                fontFamily = PlusJakartaSansFont,
                fontWeight = FontWeight.SemiBold,
                fontSize = 36.sp,
                letterSpacing = (-0.8).sp,
                color = MaterialTheme.colorScheme.onBackground,
                textAlign = TextAlign.Center,
                modifier = Modifier.alpha(titleAlpha.value)
            )

            Spacer(modifier = Modifier.height(VaultSpacing.Xs))

            Text(
                text = stringResource(R.string.splash_subtitle),
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                modifier = Modifier.alpha(subtitleAlpha.value)
            )
        }
    }
}
