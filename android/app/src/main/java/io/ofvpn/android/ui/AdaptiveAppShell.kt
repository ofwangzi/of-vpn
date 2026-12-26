package io.ofvpn.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AltRoute
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.RadioButtonChecked
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Text
import androidx.compose.material3.windowsizeclass.WindowSizeClass
import androidx.compose.material3.windowsizeclass.WindowWidthSizeClass
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.ofvpn.android.ui.components.OfOrb
import io.ofvpn.android.ui.theme.LocalOfVpnColors

enum class OfVpnTab(val label: String, val icon: ImageVector) {
    Home("首页", Icons.Rounded.RadioButtonChecked),
    Nodes("节点", Icons.Rounded.Public),
    Rules("分流", Icons.Rounded.AltRoute),
    Settings("设置", Icons.Rounded.Settings),
}

/**
 * Multi-device adaptive root shell:
 * - Compact (<600dp, Phones): Single-column + floating Liquid Glass bottom pill nav
 * - Medium (600..839dp, Unfolded Foldables): Left NavigationRail + adaptive 2-col cards
 * - Expanded (>=840dp, Tablets / Desktop mode): Permanent glass Sidebar + Two-Pane Master-Detail
 */
@Composable
fun AdaptiveAppShell(
    windowSizeClass: WindowSizeClass,
    connected: Boolean,
    onToggleConnection: () -> Unit,
) {
    val tokens = LocalOfVpnColors.current
    var currentTab by remember { mutableStateOf(OfVpnTab.Home) }

    when (windowSizeClass.widthSizeClass) {
        WindowWidthSizeClass.Compact -> {
            // Phone layout: floating bottom glass capsule navigation
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(tokens.bg)
                    .windowInsetsPadding(WindowInsets.safeDrawing),
            ) {
                SinglePaneContent(
                    tab = currentTab,
                    connected = connected,
                    onToggleConnection = onToggleConnection,
                    modifier = Modifier.padding(bottom = 86.dp),
                )
                FloatingBottomPill(
                    currentTab = currentTab,
                    onSelect = { currentTab = it },
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                )
            }
        }

        WindowWidthSizeClass.Medium -> {
            // Foldable unfolded layout: compact left NavigationRail + spacious adaptive content
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .background(tokens.bg)
                    .windowInsetsPadding(WindowInsets.safeDrawing),
            ) {
                NavigationRail(containerColor = tokens.sidebar) {
                    Spacer(Modifier.height(12.dp))
                    OfVpnTab.entries.forEach { tab ->
                        NavigationRailItem(
                            selected = currentTab == tab,
                            onClick = { currentTab = tab },
                            icon = { Icon(tab.icon, contentDescription = tab.label) },
                            label = { Text(tab.label, fontSize = 11.sp) },
                        )
                    }
                }
                SinglePaneContent(
                    tab = currentTab,
                    connected = connected,
                    onToggleConnection = onToggleConnection,
                    modifier = Modifier.weight(1f),
                )
            }
        }

        else -> {
            // Tablet / Large screen layout: permanent sidebar + Two-Pane Master-Detail
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .background(tokens.bg)
                    .windowInsetsPadding(WindowInsets.safeDrawing),
            ) {
                TabletSidebar(
                    currentTab = currentTab,
                    onSelect = { currentTab = it },
                )
                Row(
                    modifier = Modifier
                        .weight(1f)
                        .padding(20.dp),
                    horizontalArrangement = Arrangement.spacedBy(20.dp),
                ) {
                    // Left primary pane: Hero + status
                    SinglePaneContent(
                        tab = currentTab,
                        connected = connected,
                        onToggleConnection = onToggleConnection,
                        modifier = Modifier.weight(1.05f),
                    )
                    // Right companion pane: Nodes / Split-tunnel quick controls
                    SecondaryDetailPane(
                        currentTab = currentTab,
                        connected = connected,
                        modifier = Modifier.weight(0.95f),
                    )
                }
            }
        }
    }
}

@Composable
private fun FloatingBottomPill(
    currentTab: OfVpnTab,
    onSelect: (OfVpnTab) -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(62.dp)
            .clip(RoundedCornerShape(31.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.glassStroke, RoundedCornerShape(31.dp))
            .padding(horizontal = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceEvenly,
    ) {
        OfVpnTab.entries.forEach { tab ->
            val selected = tab == currentTab
            Column(
                modifier = Modifier
                    .weight(1f)
                    .height(46.dp)
                    .clip(RoundedCornerShape(23.dp))
                    .background(if (selected) tokens.accent.copy(alpha = 0.14f) else androidx.compose.ui.graphics.Color.Transparent)
                    .clickable { onSelect(tab) },
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                Icon(
                    imageVector = tab.icon,
                    contentDescription = tab.label,
                    tint = if (selected) tokens.accent else tokens.muted,
                    modifier = Modifier.size(19.dp),
                )
                Text(
                    text = tab.label,
                    fontSize = 10.5.sp,
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                    color = if (selected) tokens.accent else tokens.muted,
                )
            }
        }
    }
}

@Composable
private fun TabletSidebar(
    currentTab: OfVpnTab,
    onSelect: (OfVpnTab) -> Unit,
) {
    val tokens = LocalOfVpnColors.current
    Column(
        modifier = Modifier
            .width(210.dp)
            .fillMaxHeight()
            .background(tokens.sidebar)
            .padding(horizontal = 14.dp, vertical = 20.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            text = "ofVPN",
            fontSize = 22.sp,
            fontWeight = FontWeight.ExtraBold,
            color = tokens.text,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
        )
        OfVpnTab.entries.forEach { tab ->
            val selected = tab == currentTab
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(if (selected) tokens.accent.copy(alpha = 0.14f) else androidx.compose.ui.graphics.Color.Transparent)
                    .clickable { onSelect(tab) }
                    .padding(horizontal = 12.dp, vertical = 11.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(
                    imageVector = tab.icon,
                    contentDescription = tab.label,
                    tint = if (selected) tokens.accent else tokens.muted,
                    modifier = Modifier.size(20.dp),
                )
                Text(
                    text = tab.label,
                    fontSize = 14.sp,
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                    color = if (selected) tokens.accent else tokens.text,
                )
            }
        }
    }
}

@Composable
private fun SinglePaneContent(
    tab: OfVpnTab,
    connected: Boolean,
    onToggleConnection: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text(
            text = if (tab == OfVpnTab.Home) "ofVPN" else tab.label,
            fontSize = 22.sp,
            fontWeight = FontWeight.Bold,
            color = tokens.text,
        )

        // Hero Liquid Glass Capsule (concentric 50dp OfOrb + status + power button)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(76.dp)
                .clip(RoundedCornerShape(38.dp))
                .background(tokens.surface)
                .border(1.dp, tokens.line, RoundedCornerShape(38.dp))
                .padding(horizontal = 13.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            OfOrb(connected = connected, size = 50.dp)
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = if (connected) "已连接" else "未连接",
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                    color = tokens.text,
                )
                Text(
                    text = if (connected) "日本 · 东京 01 · TUN 已接管" else "点击右侧按钮一键连接",
                    fontSize = 12.sp,
                    color = tokens.muted,
                )
            }
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(CircleShape)
                    .background(if (connected) tokens.ok else tokens.accent)
                    .clickable { onToggleConnection() },
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.PowerSettingsNew,
                    contentDescription = "切换连接",
                    tint = tokens.accentInk,
                    modifier = Modifier.size(22.dp),
                )
            }
        }
    }
}

@Composable
private fun SecondaryDetailPane(
    currentTab: OfVpnTab,
    connected: Boolean,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    Column(
        modifier = modifier
            .fillMaxHeight()
            .clip(RoundedCornerShape(20.dp))
            .background(tokens.surface)
            .border(1.dp, tokens.line, RoundedCornerShape(20.dp))
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            text = when (currentTab) {
                OfVpnTab.Home -> "实时路线与连接体检"
                OfVpnTab.Nodes -> "订阅源与测速详情"
                OfVpnTab.Rules -> "分应用代理列表"
                OfVpnTab.Settings -> "内核与日志状态"
            },
            fontSize = 16.sp,
            fontWeight = FontWeight.SemiBold,
            color = tokens.text,
        )
        Text(
            text = if (connected) "sing-box 1.14.10 (libbox) · ofvpn-core 配置同步就绪" else "等待连接启动 TUN 会话",
            fontSize = 13.sp,
            color = tokens.muted,
        )
    }
}
