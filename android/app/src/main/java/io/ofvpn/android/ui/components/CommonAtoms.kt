package io.ofvpn.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.ofvpn.android.core.MobileNodeSummary
import io.ofvpn.android.core.RoutingMode
import io.ofvpn.android.ui.i18n.LocalOfVpnStrings
import io.ofvpn.android.ui.theme.LocalOfVpnColors

@Composable
fun MsPill(latencyMs: Int?, modifier: Modifier = Modifier) {
    val tokens = LocalOfVpnColors.current
    val (bg, fg, label) = when {
        latencyMs == null -> Triple(tokens.line, tokens.muted, "—")
        latencyMs < 90 -> Triple(tokens.ok.copy(alpha = 0.14f), tokens.ok, "$latencyMs ms")
        latencyMs < 180 -> Triple(tokens.warn.copy(alpha = 0.15f), tokens.warn, "$latencyMs ms")
        else -> Triple(tokens.bad.copy(alpha = 0.15f), tokens.bad, "$latencyMs ms")
    }
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(999.dp))
            .background(bg)
            .padding(horizontal = 9.dp, vertical = 4.dp),
    ) {
        Text(text = label, fontSize = 11.sp, fontWeight = FontWeight.Bold, color = fg)
    }
}

@Composable
fun SegmentedModeBar(
    selected: RoutingMode,
    onSelect: (RoutingMode) -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    val strings = LocalOfVpnStrings.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(13.dp))
            .background(tokens.line)
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        RoutingMode.entries.forEach { mode ->
            val on = mode == selected
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(10.dp))
                    .background(if (on) tokens.elevated else Color.Transparent)
                    .clickable { onSelect(mode) }
                    .padding(vertical = 8.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = strings.routingModeLabel(mode),
                    fontSize = 12.sp,
                    fontWeight = if (on) FontWeight.Bold else FontWeight.Medium,
                    color = if (on) tokens.text else tokens.muted,
                )
            }
        }
    }
}

/**
 * Compact 84dp dot-matrix WorldMap highlighting the active exit coordinates from `ofvpn-core::geo`.
 */
@Composable
fun WorldMapCard(
    activeNode: MobileNodeSummary?,
    connected: Boolean,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    val strings = LocalOfVpnStrings.current
    val gradient = if (tokens.isDark) {
        listOf(Color(0xFF1B2330), Color(0xFF191B20))
    } else {
        listOf(Color(0xFFEAF2FB), Color(0xFFF8FAFD))
    }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(84.dp)
            .clip(RoundedCornerShape(18.dp))
            .background(Brush.verticalGradient(gradient))
            .border(1.dp, tokens.accent.copy(alpha = 0.18f), RoundedCornerShape(18.dp)),
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val step = 10.dp.toPx()
            val dotColor = tokens.accent.copy(alpha = if (tokens.isDark) 0.22f else 0.25f)
            var y = step
            while (y < size.height - step) {
                var x = step
                while (x < size.width - step) {
                    drawCircle(color = dotColor, radius = 1.5.dp.toPx(), center = Offset(x, y))
                    x += step
                }
                y += step
            }

            val lon = activeNode?.lon ?: 139.7
            val lat = activeNode?.lat ?: 35.7
            val px = ((lon + 180.0) / 360.0).toFloat().coerceIn(0.08f, 0.92f) * size.width
            val py = ((90.0 - lat) / 180.0).toFloat().coerceIn(0.18f, 0.72f) * size.height
            val pinColor = if (connected) tokens.ok else tokens.accent
            drawCircle(color = pinColor.copy(alpha = 0.24f), radius = 11.dp.toPx(), center = Offset(px, py))
            drawCircle(color = pinColor, radius = 4.5.dp.toPx(), center = Offset(px, py))
        }

        val city = activeNode?.city ?: strings.autoSelect
        val proto = activeNode?.protocol?.uppercase() ?: "TUN"
        Row(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 9.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "${strings.exitLabel(city)} · $proto",
                fontSize = 11.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = tokens.text,
            )
            Text(
                text = if (connected) strings.tunRunning else strings.tunStandby,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.Bold,
                color = if (connected) tokens.ok else tokens.accent,
            )
        }
    }
}

@Composable
fun SectionCard(
    title: String,
    trailing: (@Composable () -> Unit)? = null,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    val tokens = LocalOfVpnColors.current
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(tokens.surface)
            .border(1.dp, tokens.line, RoundedCornerShape(16.dp))
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = title,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.Bold,
                color = tokens.faint,
            )
            if (trailing != null) trailing()
        }
        content()
    }
}
