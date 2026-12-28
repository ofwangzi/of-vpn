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
import androidx.compose.runtime.saveable.rememberSaveable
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
import io.ofvpn.android.core.SubscriptionSource
import io.ofvpn.android.core.ThemePreference
import io.ofvpn.android.ui.i18n.LanguagePreference
import io.ofvpn.android.ui.i18n.LocalOfVpnStrings
import io.ofvpn.android.ui.i18n.OfVpnStrings
import io.ofvpn.android.ui.screens.HomeScreen
import io.ofvpn.android.ui.screens.NodesScreen
import io.ofvpn.android.ui.screens.RulesScreen
import io.ofvpn.android.ui.screens.SettingsScreen
import io.ofvpn.android.ui.theme.LocalOfVpnColors

enum class OfVpnTab(val icon: ImageVector) {
    Home(Icons.Rounded.RadioButtonChecked),
    Nodes(Icons.Rounded.Public),
    Rules(Icons.AutoMirrored.Rounded.AltRoute),
    Settings(Icons.Rounded.Settings);

    fun label(strings: OfVpnStrings): String = when (this) {
        Home -> strings.navHome
        Nodes -> strings.navLines
        Rules -> strings.navRouting
        Settings -> strings.navSettings
    }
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
    onRefreshSubscription: (SubscriptionSource) -> Unit = {},
    onToggleAppBypass: (String) -> Unit,
    onToggleAppFailClosed: (String) -> Unit,
    onAddPerAppRule: (String, String) -> Unit = { _, _ -> },
    onRemovePerAppRule: (String) -> Unit = {},
    onSelectTheme: (ThemePreference) -> Unit,
    onSelectLanguage: (LanguagePreference) -> Unit,
    onToggleIpv6: (Boolean) -> Unit,
    onClearLogs: () -> Unit,
) {
    val tokens = LocalOfVpnColors.current
    val strings = LocalOfVpnStrings.current
    var currentTab by rememberSaveable { mutableStateOf(OfVpnTab.Home) }

    @Composable
    fun renderTab(tab: OfVpnTab, modifier: Modifier) {
        when (tab) {
            OfVpnTab.Home -> HomeScreen(
                state = state,
                onToggleConnection = onToggleConnection,
                onSelectMode = onSelectMode,
                onSelectNode = onSelectNode,
                onOpenAllLines = { currentTab = OfVpnTab.Nodes },
                modifier = modifier,
            )
            OfVpnTab.Nodes -> NodesScreen(
                state = state,
                onSelectNode = onSelectNode,
                onRunSpeedTest = onRunSpeedTest,
                onAddSubscription = onAddSubscription,
                onRefreshSubscription = onRefreshSubscription,
                modifier = modifier,
            )
            OfVpnTab.Rules -> RulesScreen(
                state = state,
                onSelectMode = onSelectMode,
                onToggleAppBypass = onToggleAppBypass,
                onToggleAppFailClosed = onToggleAppFailClosed,
                onAddPerAppRule = onAddPerAppRule,
                onRemovePerAppRule = onRemovePerAppRule,
                modifier = modifier,
            )
            OfVpnTab.Settings -> SettingsScreen(
                state = state,
                onSelectTheme = onSelectTheme,
                onSelectLanguage = onSelectLanguage,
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
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .background(tokens.bg)
                    .windowInsetsPadding(WindowInsets.safeDrawing),
            ) {
                NavigationRail(containerColor = tokens.sidebar) {
                    Spacer(Modifier.height(12.dp))
                    OfVpnTab.entries.forEach { tab ->
                        val label = tab.label(strings)
                        NavigationRailItem(
                            selected = currentTab == tab,
                            onClick = { currentTab = tab },
                            icon = { Icon(tab.icon, contentDescription = label) },
                            label = { Text(label, fontSize = 11.sp) },
                        )
                    }
                }
                if (currentTab == OfVpnTab.Home) {
                    Row(
                        modifier = Modifier
                            .weight(1f)
                            .padding(horizontal = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        HomeScreen(
                            state = state,
                            onToggleConnection = onToggleConnection,
                            onSelectMode = onSelectMode,
                            onSelectNode = onSelectNode,
                            onOpenAllLines = { currentTab = OfVpnTab.Nodes },
                            modifier = Modifier.weight(1f),
                        )
                        NodesScreen(
                            state = state,
                            onSelectNode = onSelectNode,
                            onRunSpeedTest = onRunSpeedTest,
                            onAddSubscription = onAddSubscription,
                onRefreshSubscription = onRefreshSubscription,
                            modifier = Modifier.weight(1f),
                        )
                    }
                } else {
                    renderTab(currentTab, Modifier.weight(1f))
                }
            }
        }

        else -> {
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .background(tokens.bg)
                    .windowInsetsPadding(WindowInsets.safeDrawing),
            ) {
                DesktopMirrorSidebar(
                    currentTab = currentTab,
                    connected = state.connected,
                    onSelect = { currentTab = it },
                )
                Row(
                    modifier = Modifier
                        .weight(1f)
                        .padding(horizontal = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    renderTab(currentTab, Modifier.weight(1.1f))
                    val companionTab = when (currentTab) {
                        OfVpnTab.Home -> OfVpnTab.Nodes
                        OfVpnTab.Nodes -> OfVpnTab.Rules
                        OfVpnTab.Rules -> OfVpnTab.Nodes
                        OfVpnTab.Settings -> OfVpnTab.Home
                    }
                    renderTab(companionTab, Modifier.weight(0.9f))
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
    val strings = LocalOfVpnStrings.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.glassStroke, RoundedCornerShape(24.dp))
            .padding(horizontal = 8.dp, vertical = 6.dp),
        horizontalArrangement = Arrangement.SpaceEvenly,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        OfVpnTab.entries.forEach { tab ->
            val selected = tab == currentTab
            val label = tab.label(strings)
            Column(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(18.dp))
                    .background(if (selected) tokens.accent.copy(alpha = 0.14f) else Color.Transparent)
                    .clickable { onSelect(tab) }
                    .padding(vertical = 6.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Icon(
                    imageVector = tab.icon,
                    contentDescription = label,
                    tint = if (selected) tokens.accent else tokens.muted,
                    modifier = Modifier.size(20.dp),
                )
                Text(
                    text = label,
                    fontSize = 11.sp,
                    fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                    color = if (selected) tokens.accent else tokens.muted,
                )
            }
        }
    }
}

@Composable
private fun DesktopMirrorSidebar(
    currentTab: OfVpnTab,
    connected: Boolean,
    onSelect: (OfVpnTab) -> Unit,
) {
    val tokens = LocalOfVpnColors.current
    val strings = LocalOfVpnStrings.current
    Column(
        modifier = Modifier
            .width(216.dp)
            .fillMaxHeight()
            .background(tokens.sidebar)
            .border(1.dp, tokens.line)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(text = "ofVPN", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = tokens.text)
        Text(
            text = if (connected) strings.connected else strings.disconnected,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            color = if (connected) tokens.ok else tokens.muted,
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = strings.navGroupConnect,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            color = tokens.faint,
            modifier = Modifier.padding(horizontal = 8.dp),
        )
        OfVpnTab.entries.forEach { tab ->
            val selected = tab == currentTab
            val label = tab.label(strings)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(if (selected) tokens.accent.copy(alpha = 0.14f) else Color.Transparent)
                    .clickable { onSelect(tab) }
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(
                    imageVector = tab.icon,
                    contentDescription = label,
                    tint = if (selected) tokens.accent else tokens.muted,
                    modifier = Modifier.size(18.dp),
                )
                Text(
                    text = label,
                    fontSize = 14.sp,
                    fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                    color = if (selected) tokens.accent else tokens.text,
                )
            }
        }
    }
}
