package io.ofvpn.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.ofvpn.android.core.MobileNodeSummary
import io.ofvpn.android.core.OfVpnMobileBridge
import io.ofvpn.android.core.OfVpnUiState
import io.ofvpn.android.core.RoutingMode
import io.ofvpn.android.core.SubscriptionSource
import io.ofvpn.android.core.ThemePreference
import io.ofvpn.android.ui.components.MsPill
import io.ofvpn.android.ui.components.OfOrb
import io.ofvpn.android.ui.components.SectionCard
import io.ofvpn.android.ui.components.SegmentedModeBar
import io.ofvpn.android.ui.components.WorldMapCard
import io.ofvpn.android.ui.i18n.LanguagePreference
import io.ofvpn.android.ui.i18n.LocalOfVpnStrings
import io.ofvpn.android.ui.theme.LocalOfVpnColors

@Composable
fun HomeScreen(
    state: OfVpnUiState,
    onToggleConnection: () -> Unit,
    onSelectMode: (RoutingMode) -> Unit,
    onSelectNode: (String) -> Unit,
    onOpenAllLines: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    val strings = LocalOfVpnStrings.current
    val active = state.activeNode

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Hero connection capsule (desktop Apple HIG mirror)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .background(tokens.surface)
                .border(1.dp, tokens.line, RoundedCornerShape(20.dp))
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            OfOrb(
                connected = state.connected,
                modifier = Modifier.size(60.dp),
            )
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = if (state.connected) strings.connected else strings.disconnected,
                    fontSize = 19.sp,
                    fontWeight = FontWeight.Bold,
                    color = tokens.text,
                )
                Text(
                    text = if (state.connected) {
                        "${active?.name ?: strings.autoSelect} · ${strings.routingModeLabel(state.routingMode)}"
                    } else {
                        active?.let { strings.heroIdleManual(it.name) } ?: strings.heroIdleAuto
                    },
                    fontSize = 12.sp,
                    color = tokens.muted,
                )
            }
            Button(
                onClick = onToggleConnection,
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (state.connected) tokens.bad else tokens.accent,
                    contentColor = tokens.accentInk,
                ),
            ) {
                Text(
                    text = if (state.connected) strings.disconnect else strings.connect,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp,
                )
            }
        }

        // Compact 84dp dot-matrix WorldMap (Simon-approved height)
        WorldMapCard(activeNode = active, connected = state.connected)

        // Desktop-aligned metric row (Latency / Exit / Upload / Download)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            MetricTile(
                label = strings.metricLatency,
                value = active?.latencyMs?.let { "$it ms" } ?: "—",
                accent = if (state.connected) tokens.ok else tokens.text,
                modifier = Modifier.weight(1f),
            )
            MetricTile(
                label = strings.metricUpload,
                value = if (state.connected) "18 KB/s" else "0 B/s",
                accent = tokens.text,
                modifier = Modifier.weight(1f),
            )
            MetricTile(
                label = strings.metricDownload,
                value = if (state.connected) "142 KB/s" else "0 B/s",
                accent = tokens.text,
                modifier = Modifier.weight(1f),
            )
        }

        // Routing mode segmented bar
        SegmentedModeBar(selected = state.routingMode, onSelect = onSelectMode)

        // Quick switch lines
        SectionCard(
            title = strings.quickSwitch,
            trailing = {
                Text(
                    text = strings.manageAllLines,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = tokens.accent,
                    modifier = Modifier.clickable { onOpenAllLines() },
                )
            },
        ) {
            state.nodes.take(3).forEach { node ->
                NodeRowItem(
                    node = node,
                    selected = node.name == state.selectedNodeName,
                    onClick = { onSelectNode(node.name) },
                )
            }
        }
    }
}

@Composable
private fun MetricTile(
    label: String,
    value: String,
    accent: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(tokens.surface)
            .border(1.dp, tokens.line, RoundedCornerShape(14.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(text = label, fontSize = 11.sp, color = tokens.faint, fontWeight = FontWeight.Medium)
        Text(text = value, fontSize = 14.sp, color = accent, fontWeight = FontWeight.Bold)
    }
}

@Composable
fun NodesScreen(
    state: OfVpnUiState,
    onSelectNode: (String) -> Unit,
    onRunSpeedTest: () -> Unit,
    onAddSubscription: (String, String) -> Unit,
    onRefreshSubscription: (SubscriptionSource) -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    val strings = LocalOfVpnStrings.current
    var showAddDialog by rememberSaveable { mutableStateOf(false) }
    var subName by rememberSaveable { mutableStateOf("") }
    var subUrl by rememberSaveable { mutableStateOf("") }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = strings.linesTitle,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
                color = tokens.text,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = onRunSpeedTest) {
                    Text(strings.testAll, color = tokens.accent, fontWeight = FontWeight.SemiBold)
                }
                Button(
                    onClick = { showAddDialog = true },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = tokens.accent,
                        contentColor = tokens.accentInk,
                    ),
                ) {
                    Text(strings.addSub, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                }
            }
        }

        if (state.importingSubscription) {
            Text(
                text = strings.subImporting,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
                color = tokens.accent,
            )
        }
        state.subscriptionError?.let { err ->
            Text(
                text = err,
                fontSize = 12.sp,
                color = tokens.bad,
            )
        }

        SectionCard(title = strings.tabSources) {
            state.subscriptions.forEach { sub ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(tokens.bg)
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(sub.name, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = tokens.text)
                        Text(
                            "${strings.lineCount(sub.nodeCount)} · ${sub.updatedAtLabel}",
                            fontSize = 11.5.sp,
                            color = tokens.muted,
                        )
                    }
                    TextButton(
                        enabled = !state.importingSubscription,
                        onClick = { onRefreshSubscription(sub) },
                    ) {
                        Text(strings.subRefresh, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = tokens.accent)
                    }
                }
            }
        }

        SectionCard(title = "${strings.tabLines} (${state.nodes.size})") {
            state.nodes.forEach { node ->
                NodeRowItem(
                    node = node,
                    selected = node.name == state.selectedNodeName,
                    onClick = { onSelectNode(node.name) },
                )
            }
        }
    }

    if (showAddDialog) {
        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            title = { Text(strings.addSub) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = subName,
                        onValueChange = { subName = it },
                        label = { Text(strings.subNameLabel) },
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = subUrl,
                        onValueChange = { subUrl = it },
                        label = { Text(strings.subUrlLabel) },
                        placeholder = { Text(strings.subUrlPlaceholder, fontSize = 12.sp) },
                        maxLines = 4,
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        onAddSubscription(subName, subUrl)
                        subName = ""
                        subUrl = ""
                        showAddDialog = false
                    },
                ) { Text(strings.save) }
            },
            dismissButton = {
                TextButton(onClick = { showAddDialog = false }) { Text(strings.cancel) }
            },
        )
    }
}

@Composable
fun RulesScreen(
    state: OfVpnUiState,
    onSelectMode: (RoutingMode) -> Unit,
    onToggleAppBypass: (String) -> Unit,
    onToggleAppFailClosed: (String) -> Unit,
    onAddPerAppRule: (String, String) -> Unit = { _, _ -> },
    onRemovePerAppRule: (String) -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    val strings = LocalOfVpnStrings.current
    var showAppPicker by rememberSaveable { mutableStateOf(false) }
    var appQuery by rememberSaveable { mutableStateOf("") }
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(strings.routingTitle, fontSize = 20.sp, fontWeight = FontWeight.Bold, color = tokens.text)
            Text(strings.routingSubtitle, fontSize = 12.sp, color = tokens.muted)
        }
        SegmentedModeBar(selected = state.routingMode, onSelect = onSelectMode)

        SectionCard(title = strings.defaultRulesTitle) {
            Text(
                text = strings.cnDirect,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = tokens.text,
            )
            Text(
                text = strings.cnDirectHint,
                fontSize = 12.sp,
                color = tokens.muted,
            )
        }

        SectionCard(title = strings.perAppTitle) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = strings.failClosedHint,
                    fontSize = 12.sp,
                    color = tokens.muted,
                    modifier = Modifier.weight(1f),
                )
                TextButton(onClick = { showAppPicker = true }) {
                    Text(strings.addApp, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = tokens.accent)
                }
            }
            state.perAppRules.forEach { rule ->
                val isDirect = rule.outbound == "direct"
                val outLabel = when (rule.outbound) {
                    "direct" -> strings.actionDirect
                    "proxy" -> strings.actionProxy
                    else -> strings.viaOut(rule.outbound)
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(tokens.bg)
                        .border(1.dp, tokens.line, RoundedCornerShape(12.dp))
                        .clickable { onToggleAppBypass(rule.packageName) }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(rule.appLabel, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = tokens.text)
                        Text(
                            text = "${rule.packageName} · $outLabel",
                            fontSize = 11.5.sp,
                            color = if (isDirect) tokens.ok else tokens.accent,
                        )
                    }
                    if (!isDirect) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = if (rule.failClosed) strings.tagStrict else strings.failClosedLabel,
                                fontSize = 11.sp,
                                fontWeight = if (rule.failClosed) FontWeight.Bold else FontWeight.Medium,
                                color = if (rule.failClosed) tokens.warn else tokens.faint,
                            )
                            Switch(
                                checked = rule.failClosed,
                                onCheckedChange = { onToggleAppFailClosed(rule.packageName) },
                            )
                        }
                    } else {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(999.dp))
                                .background(tokens.ok.copy(alpha = 0.14f))
                                .padding(horizontal = 10.dp, vertical = 4.dp),
                        ) {
                            Text(
                                text = strings.actionDirect,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                color = tokens.ok,
                            )
                        }
                    }
                }
            }
        }
    }

    if (showAppPicker) {
        val existingPkgs = remember(state.perAppRules) {
            state.perAppRules.map { it.packageName }.toSet()
        }
        val filteredApps = remember(state.installedApps, appQuery, existingPkgs) {
            val q = appQuery.trim().lowercase()
            state.installedApps.filter { app ->
                app.packageName !in existingPkgs && (
                    q.isEmpty() ||
                        app.appLabel.lowercase().contains(q) ||
                        app.packageName.lowercase().contains(q)
                    )
            }.take(40)
        }
        AlertDialog(
            onDismissRequest = {
                showAppPicker = false
                appQuery = ""
            },
            title = { Text(strings.addApp) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = appQuery,
                        onValueChange = { appQuery = it },
                        label = { Text(strings.searchAppsPlaceholder) },
                        singleLine = true,
                    )
                    if (filteredApps.isEmpty()) {
                        Text(strings.noAppsFound, fontSize = 12.sp, color = tokens.muted)
                    } else {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(260.dp)
                                .verticalScroll(rememberScrollState()),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            filteredApps.forEach { app ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(tokens.bg)
                                        .clickable {
                                            onAddPerAppRule(app.packageName, app.appLabel)
                                            showAppPicker = false
                                            appQuery = ""
                                        }
                                        .padding(horizontal = 10.dp, vertical = 8.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(app.appLabel, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = tokens.text)
                                        Text(app.packageName, fontSize = 11.sp, color = tokens.muted)
                                    }
                                    Text("+", fontSize = 15.sp, fontWeight = FontWeight.Bold, color = tokens.accent)
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    showAppPicker = false
                    appQuery = ""
                }) { Text(strings.cancel) }
            },
        )
    }
}

@Composable
fun SettingsScreen(
    state: OfVpnUiState,
    onSelectTheme: (ThemePreference) -> Unit,
    onSelectLanguage: (LanguagePreference) -> Unit,
    onToggleIpv6: (Boolean) -> Unit,
    onClearLogs: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalOfVpnColors.current
    val strings = LocalOfVpnStrings.current
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(strings.settingsTitle, fontSize = 20.sp, fontWeight = FontWeight.Bold, color = tokens.text)

        SectionCard(title = strings.appearanceSection) {
            Text(strings.themeLabel, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, color = tokens.text)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                ThemePreference.entries.forEach { pref ->
                    val on = state.themePreference == pref
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .background(if (on) tokens.accent else tokens.bg)
                            .border(1.dp, if (on) tokens.accent else tokens.line, RoundedCornerShape(10.dp))
                            .clickable { onSelectTheme(pref) }
                            .padding(vertical = 9.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = strings.themeLabel(pref),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                            color = if (on) tokens.accentInk else tokens.text,
                        )
                    }
                }
            }

            Spacer(Modifier.height(4.dp))
            Text(strings.languageLabel, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, color = tokens.text)
            Text(strings.languageHint, fontSize = 11.5.sp, color = tokens.muted)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                LanguagePreference.entries.forEach { pref ->
                    val on = state.languagePreference == pref
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .background(if (on) tokens.accent else tokens.bg)
                            .border(1.dp, if (on) tokens.accent else tokens.line, RoundedCornerShape(10.dp))
                            .clickable { onSelectLanguage(pref) }
                            .padding(vertical = 9.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = strings.languageLabel(pref),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                            color = if (on) tokens.accentInk else tokens.text,
                        )
                    }
                }
            }
        }

        SectionCard(title = strings.trafficTitle) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(strings.useIpv6, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = tokens.text)
                    Text(strings.ipv6OnHint, fontSize = 11.5.sp, color = tokens.muted)
                }
                Switch(checked = state.ipv6Enabled, onCheckedChange = onToggleIpv6)
            }
            Spacer(Modifier.height(2.dp))
            Text(
                text = "${strings.tunMtuLabel}: ${state.tunMtu} · ${strings.tunMtuHint}",
                fontSize = 12.sp,
                color = tokens.muted,
            )
            Text(
                text = "${strings.coreComponent}: sing-box ${OfVpnMobileBridge.PINNED_SING_BOX_VERSION} · " +
                    if (OfVpnMobileBridge.isNativeLoaded()) strings.nativeBridgeReady else strings.nativeBridgeFallback,
                fontSize = 12.sp,
                color = tokens.faint,
            )
        }

        SectionCard(
            title = "${strings.logsTitle} (${state.logs.size})",
            trailing = {
                Text(
                    text = strings.clear,
                    fontSize = 11.5.sp,
                    color = tokens.accent,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.clickable { onClearLogs() },
                )
            },
        ) {
            Text(strings.logsHint, fontSize = 11.5.sp, color = tokens.muted)
            if (state.logs.isEmpty()) {
                Text(strings.logsEmpty, fontSize = 12.sp, color = tokens.faint)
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

@Composable
private fun NodeRowItem(
    node: MobileNodeSummary,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val tokens = LocalOfVpnColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(13.dp))
            .background(if (selected) tokens.accent.copy(alpha = 0.10f) else tokens.bg)
            .border(
                width = 1.dp,
                color = if (selected) tokens.accent.copy(alpha = 0.45f) else tokens.line,
                shape = RoundedCornerShape(13.dp),
            )
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 11.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = node.name,
                fontSize = 13.5.sp,
                fontWeight = if (selected) FontWeight.Bold else FontWeight.SemiBold,
                color = tokens.text,
            )
            Text(
                text = "${node.protocol.uppercase()} · ${node.server}:${node.port}",
                fontSize = 11.5.sp,
                color = tokens.muted,
            )
        }
        MsPill(latencyMs = node.latencyMs)
    }
}
