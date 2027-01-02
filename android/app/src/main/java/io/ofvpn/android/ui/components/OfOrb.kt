package io.ofvpn.android.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.ofvpn.android.ui.theme.LocalOfVpnColors

/**
 * Signature 50dp glowing OfOrb concentric status ring for the Hero capsule.
 */
@Composable
fun OfOrb(
    connected: Boolean,
    size: Dp = 50.dp,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    val transition = rememberInfiniteTransition(label = "orb")
    val angle by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = if (connected) 5500 else 11000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "orbAngle",
    )

    val ringColors = if (connected) {
        listOf(tokens.accent, tokens.ok, Color(0xFF73B8F8), tokens.ok, tokens.accent)
    } else {
        listOf(tokens.faint, tokens.muted, tokens.accent.copy(alpha = 0.55f), tokens.faint)
    }

    Canvas(modifier = modifier.size(size)) {
        val radius = this.size.minDimension / 2f
        val center = Offset(this.size.width / 2f, this.size.height / 2f)

        // Outer ambient halo
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(
                    (if (connected) tokens.ok else tokens.accent).copy(alpha = 0.28f),
                    Color.Transparent,
                ),
                center = center,
                radius = radius * 1.25f,
            ),
            radius = radius * 1.25f,
            center = center,
        )

        // Rotating sweep ring
        rotate(degrees = angle, pivot = center) {
            drawCircle(
                brush = Brush.sweepGradient(colors = ringColors, center = center),
                radius = radius,
                center = center,
            )
        }

        // Inner frosted core
        drawCircle(
            brush = Brush.radialGradient(
                colors = if (tokens.isDark) {
                    listOf(Color(0xFF263549), Color(0xFF141923), Color(0xFF0E1016))
                } else {
                    listOf(Color(0xFFFFFFFF), Color(0xFFEAF5FF), Color(0xFFD5EBFF))
                },
                center = Offset(center.x - radius * 0.18f, center.y - radius * 0.18f),
                radius = radius * 0.72f,
            ),
            radius = radius * 0.68f,
            center = center,
        )
    }
}
