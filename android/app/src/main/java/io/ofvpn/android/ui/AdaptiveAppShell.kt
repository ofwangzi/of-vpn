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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.AltRoute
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.ofvpn.android.core.OfVpnUiState
import io.ofvpn.android.core.RoutingMode
import io.ofvpn.android.core.ThemePreference
import io.ofvpn.android.ui.screens.HomeScreen
import io.ofvpn.android.ui.screens.NodesScreen
import io.ofvpn.android.ui.screens.RulesScreen
import io.ofvpn.android.ui.screens.SettingsScreen
import io.ofvpn.android.ui.theme.LocalOfVpnColors

enum class OfVpnTab(val label: String, val icon: ImageVector) {
    Home("首页", Icons.Rounded.RadioButtonChecked),
    Nodes("节点", Icons.Rounded.Public),
    Rules("分流", Icons.AutoMirrored.Rounded.AltRoute),
    Settings("设置", Icons.Rounded.Settings),
}

/**
 * Multi-device adaptive shell for Android:
 * - Compact (<600dp, Phones): Single-column + floating Liquid Glass bottom pill
 * - Medium (600..839dp, Unfolded Foldables): Left NavigationRail + crease-aware 2-column Home/Rules
 * - Expanded (>=840dp, Tablets / Desktop mode): Permanent sidebar + Two-Pane Master-Detail
 */
@Composable
fun AdaptiveAppShell(
    windowSizeClass: WindowSizeClass,
    state: OfVpnUiState,
    onToggleConnection: () -> Unit,
    onSelectMode: (RoutingMode) -> Unit,
    onSelectNode: (String) -> Unit,
    onRunSpeedTest: () -> Unit,
    onAddSubscription: (String, String) -> Unit,
    onToggleAppBypass: (String) -> Unit,
    onToggleAppFailClosed: (String) -> Unit,
    onSelectTheme: (ThemePreference) -> Unit,
    onToggleIpv6: (Boolean) -> Unit,
    onClearLogs: () -> Unit,
) {
    val tokens = LocalOfVpnColors.current
    var currentTab by remember { mutableStateOf(OfVpnTab.Home) }

    @Composable
    fun renderTab(tab: OfVpnTab, modifier: Modifier) {
        when (tab) {
            OfVpnTab.Home -> HomeScreen(
                state = state,
                onToggleConnection = onToggleConnection,
                onSelectMode = onSelectMode,
                onSelectNode = onSelectNode,
                modifier = modifier,
            )
            OfVpnTab.Nodes -> NodesScreen(
                state = state,
                onSelectNode = onSelectNode,
                onRunSpeedTest = onRunSpeedTest,
                onAddSubscription = onAddSubscription,
                modifier = modifier,
            )
            OfVpnTab.Rules -> RulesScreen(
                state = state,
                onSelectMode = onSelectMode,
                onToggleAppBypass = onToggleAppBypass,
                onToggleAppFailClosed = onToggleAppFailClosed,
                modifier = modifier,
            )
            OfVpnTab.Settings -> SettingsScreen(
                state = state,
                onSelectTheme = onSelectTheme,
                onToggleIpv6 = onToggleIpv6,
                onClearLogs = onClearLogs,
                modifier = modifier,
            )
        }
    }

    when (windowSizeClass.widthSizeClass) {
        WindowWidthSizeClass.Compact -> {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(tokens.bg)
                    .windowInsetsPadding(WindowInsets.safeDrawing),
            ) {
                renderTab(currentTab, Modifier.padding(bottom = 82.dp))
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
            // Foldable unfolded: left rail + hinge-aware dual pane on Home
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
                if (currentTab == OfVpnTab.Home) {
                    Row(
                        modifier = Modifier.weight(1f),
                        horizontalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        renderTab(OfVpnTab.Home, Modifier.weight(1f))
                        renderTab(OfVpnTab.Rules, Modifier.weight(1f))
                    }
                } else {
                    renderTab(currentTab, Modifier.weight(1f))
                }
            }
        }

        else -> {
            // Tablet / Large screen: permanent sidebar + Two-Pane Master-Detail
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .background(tokens.bg)
                    .windowInsetsPadding(WindowInsets.safeDrawing),
            ) {
                TabletSidebar(currentTab = currentTab, onSelect = { currentTab = it })
                Row(
                    modifier = Modifier
                        .weight(1f)
                        .padding(horizontal = 8.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    renderTab(currentTab, Modifier.weight(1.05f))
                    val companion = when (currentTab) {
                        OfVpnTab.Home -> OfVpnTab.Nodes
                        OfVpnTab.Nodes -> OfVpnTab.Rules
                        OfVpnTab.Rules -> OfVpnTab.Nodes
                        OfVpnTab.Settings -> OfVpnTab.Home
                    }
                    renderTab(companion, Modifier.weight(0.95f))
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
            .height(60.dp)
            .clip(RoundedCornerShape(30.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.glassStroke, RoundedCornerShape(30.dp))
            .padding(horizontal = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceEvenly,
    ) {
        OfVpnTab.entries.forEach { tab ->
            val selected = tab == currentTab
            Column(
                modifier = Modifier
                    .weight(1f)
                    .height(44.dp)
                    .clip(RoundedCornerShape(22.dp))
                    .background(if (selected) tokens.accent.copy(alpha = 0.14f) else Color.Transparent)
                    .clickable { onSelect(tab) },
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                Icon(
                    imageVector = tab.icon,
                    contentDescription = tab.label,
                    tint = if (selected) tokens.accent else tokens.muted,
                    modifier = Modifier.size(18.dp),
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
            .width(204.dp)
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
                    .background(if (selected) tokens.accent.copy(alpha = 0.14f) else Color.Transparent)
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
