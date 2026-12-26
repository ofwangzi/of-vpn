package io.ofvpn.android.ui.screens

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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.ofvpn.android.core.OfVpnUiState
import io.ofvpn.android.core.RoutingMode
import io.ofvpn.android.core.ThemePreference
import io.ofvpn.android.ui.components.MsPill
import io.ofvpn.android.ui.components.OfOrb
import io.ofvpn.android.ui.components.SectionCard
import io.ofvpn.android.ui.components.SegmentedModeBar
import io.ofvpn.android.ui.components.WorldMapCard
import io.ofvpn.android.ui.theme.LocalOfVpnColors

@Composable
fun HeroCapsule(
    state: OfVpnUiState,
    onToggleConnection: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    val active = state.activeNode
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(74.dp)
            .clip(RoundedCornerShape(37.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.glassStroke, RoundedCornerShape(37.dp))
            .padding(horizontal = 13.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        OfOrb(connected = state.connected, size = 48.dp)
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = if (state.connected) "已连接 · ${state.routingMode.label}" else "未连接",
                fontSize = 15.5.sp,
                fontWeight = FontWeight.Bold,
                color = tokens.text,
            )
            Text(
                text = if (active != null) "${active.name} · ${active.protocol.uppercase()}" else "请先导入订阅",
                fontSize = 12.sp,
                color = tokens.muted,
            )
        }
        Box(
            modifier = Modifier
                .size(44.dp)
                .clip(CircleShape)
                .background(if (state.connected) tokens.ok else tokens.accent)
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

@Composable
fun HomeScreen(
    state: OfVpnUiState,
    onToggleConnection: () -> Unit,
    onSelectMode: (RoutingMode) -> Unit,
    onSelectNode: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text = "ofVPN", fontSize = 22.sp, fontWeight = FontWeight.ExtraBold, color = tokens.text)
            MsPill(latencyMs = state.activeNode?.latencyMs)
        }
        HeroCapsule(state = state, onToggleConnection = onToggleConnection)
        WorldMapCard(activeNode = state.activeNode, connected = state.connected)
        SegmentedModeBar(selected = state.routingMode, onSelect = onSelectMode)

        SectionCard(title = "快速节点") {
            state.nodes.take(4).forEachIndexed { idx, node ->
                val selected = node.name == state.selectedNodeName
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(if (selected) tokens.accent.copy(alpha = 0.10f) else androidx.compose.ui.graphics.Color.Transparent)
                        .clickable { onSelectNode(node.name) }
                        .padding(horizontal = 8.dp, vertical = 9.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text(
                            text = node.name,
                            fontSize = 13.5.sp,
                            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                            color = if (selected) tokens.accent else tokens.text,
                        )
                        Text(
                            text = "${node.protocol.uppercase()} · ${node.city ?: node.server}",
                            fontSize = 11.sp,
                            color = tokens.muted,
                        )
                    }
                    MsPill(latencyMs = node.latencyMs)
                }
                if (idx < state.nodes.take(4).lastIndex) {
                    HorizontalDivider(color = tokens.line)
                }
            }
        }
    }
}

@Composable
fun NodesScreen(
    state: OfVpnUiState,
    onSelectNode: (String) -> Unit,
    onRunSpeedTest: () -> Unit,
    onAddSubscription: (String, String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    var showAddDialog by remember { mutableStateOf(false) }
    var subName by remember { mutableStateOf("") }
    var subUrl by remember { mutableStateOf("") }

    if (showAddDialog) {
        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            title = { Text("导入订阅") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = subName, onValueChange = { subName = it }, label = { Text("名称") })
                    OutlinedTextField(value = subUrl, onValueChange = { subUrl = it }, label = { Text("订阅链接 (HTTPS / Base64 / Clash)") })
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    onAddSubscription(subName, subUrl)
                    subName = ""
                    subUrl = ""
                    showAddDialog = false
                }) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { showAddDialog = false }) { Text("取消") }
            },
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text = "节点与订阅", fontSize = 22.sp, fontWeight = FontWeight.ExtraBold, color = tokens.text)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(tokens.accent.copy(alpha = 0.14f))
                        .clickable { onRunSpeedTest() }
                        .padding(horizontal = 10.dp, vertical = 7.dp),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Icon(Icons.Rounded.Speed, contentDescription = "测速", tint = tokens.accent, modifier = Modifier.size(15.dp))
                        Text("测速", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = tokens.accent)
                    }
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(tokens.surface)
                        .border(1.dp, tokens.line, RoundedCornerShape(10.dp))
                        .clickable { showAddDialog = true }
                        .padding(horizontal = 10.dp, vertical = 7.dp),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Icon(Icons.Rounded.Add, contentDescription = "导入", tint = tokens.text, modifier = Modifier.size(15.dp))
                        Text("订阅", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = tokens.text)
                    }
                }
            }
        }

        SectionCard(title = "已配置订阅 (${state.subscriptions.size})") {
            state.subscriptions.forEach { sub ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(sub.name, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = tokens.text)
                        Text("${sub.nodeCount} 节点 · ${sub.updatedAtLabel}", fontSize = 11.sp, color = tokens.muted)
                    }
                }
            }
        }

        SectionCard(title = "全部节点 (${state.nodes.size})") {
            state.nodes.forEachIndexed { idx, node ->
                val selected = node.name == state.selectedNodeName
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(if (selected) tokens.accent.copy(alpha = 0.12f) else androidx.compose.ui.graphics.Color.Transparent)
                        .clickable { onSelectNode(node.name) }
                        .padding(horizontal = 8.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text(node.name, fontSize = 14.sp, fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium, color = if (selected) tokens.accent else tokens.text)
                        Text("${node.protocol.uppercase()} · ${node.server}:${node.port}", fontSize = 11.sp, color = tokens.muted)
                    }
                    MsPill(latencyMs = node.latencyMs)
                }
                if (idx < state.nodes.lastIndex) HorizontalDivider(color = tokens.line)
            }
        }
    }
}

@Composable
fun RulesScreen(
    state: OfVpnUiState,
    onSelectMode: (RoutingMode) -> Unit,
    onToggleAppBypass: (String) -> Unit,
    onToggleAppFailClosed: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(text = "分流与分应用代理", fontSize = 22.sp, fontWeight = FontWeight.ExtraBold, color = tokens.text)
        SegmentedModeBar(selected = state.routingMode, onSelect = onSelectMode)

        SectionCard(title = "按应用固定出口与失效阻断 (failClosed)") {
            state.perAppRules.forEachIndexed { idx, rule ->
                val isProxy = rule.outbound != "direct"
                Row(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(rule.appLabel, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = tokens.text)
                        Text(
                            text = if (isProxy) {
                                "出口：${rule.outbound}${if (rule.failClosed) " · 失效阻断" else ""}"
                            } else {
                                "直连 · 绕过 TUN"
                            },
                            fontSize = 11.5.sp,
                            color = if (rule.failClosed && isProxy) tokens.warn else tokens.muted,
                        )
                    }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (isProxy) {
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(if (rule.failClosed) tokens.warn.copy(alpha = 0.16f) else tokens.line)
                                    .clickable { onToggleAppFailClosed(rule.packageName) }
                                    .padding(horizontal = 8.dp, vertical = 5.dp),
                            ) {
                                Text(
                                    text = if (rule.failClosed) "阻断" else "回退",
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = if (rule.failClosed) tokens.warn else tokens.muted,
                                )
                            }
                        }
                        Switch(checked = isProxy, onCheckedChange = { onToggleAppBypass(rule.packageName) })
                    }
                }
                if (idx < state.perAppRules.lastIndex) HorizontalDivider(color = tokens.line)
            }
        }
    }
}

@Composable
fun SettingsScreen(
    state: OfVpnUiState,
    onSelectTheme: (ThemePreference) -> Unit,
    onToggleIpv6: (Boolean) -> Unit,
    onClearLogs: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(text = "设置与日志", fontSize = 22.sp, fontWeight = FontWeight.ExtraBold, color = tokens.text)

        SectionCard(title = "外观主题") {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ThemePreference.entries.forEach { pref ->
                    val on = pref == state.themePreference
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .background(if (on) tokens.accent.copy(alpha = 0.15f) else tokens.line)
                            .clickable { onSelectTheme(pref) }
                            .padding(vertical = 9.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(pref.label, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = if (on) tokens.accent else tokens.text)
                    }
                }
            }
        }

        SectionCard(title = "网络与内核") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    Text("启用 IPv6 TUN 路由", fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = tokens.text)
                    Text("sing-box 1.14.10 · MTU ${state.tunMtu}", fontSize = 11.5.sp, color = tokens.muted)
                }
                Switch(checked = state.ipv6Enabled, onCheckedChange = onToggleIpv6)
            }
        }

        SectionCard(
            title = "运行日志 (${state.logs.size})",
            trailing = {
                Text(
                    text = "清空",
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = tokens.accent,
                    modifier = Modifier.clickable { onClearLogs() },
                )
            },
        ) {
            if (state.logs.isEmpty()) {
                Text("暂无日志", fontSize = 12.sp, color = tokens.muted)
            } else {
                state.logs.takeLast(8).forEach { entry ->
                    Text(
                        text = "[${entry.time}] ${entry.level} ${entry.message}",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = tokens.muted,
                    )
                }
            }
        }
    }
}
