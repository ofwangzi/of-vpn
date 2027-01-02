package io.ofvpn.android.ui

import io.ofvpn.android.core.ConfigCompileResult
import io.ofvpn.android.core.InstalledAppInfo
import io.ofvpn.android.core.MobileNodeSummary
import io.ofvpn.android.core.OfVpnMobileBridge
import io.ofvpn.android.core.OfVpnStore
import io.ofvpn.android.core.OfVpnUiState
import io.ofvpn.android.core.PerAppSplitRule
import io.ofvpn.android.core.PolicyGroup
import io.ofvpn.android.core.RoutingMode
import io.ofvpn.android.core.SubscriptionImportResult
import io.ofvpn.android.core.SubscriptionSource
import io.ofvpn.android.core.ThemePreference
import io.ofvpn.android.core.VpnLogEntry
import io.ofvpn.android.ui.i18n.LanguagePreference
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class OfVpnViewModel(
    private val store: OfVpnStore? = null,
) {
    private val _state = MutableStateFlow(hydrateInitialState(store))
    val state: StateFlow<OfVpnUiState> = _state.asStateFlow()

    private fun hydrateInitialState(store: OfVpnStore?): OfVpnUiState {
        val saved = store?.load() ?: return OfVpnUiState()
        return OfVpnUiState(
            routingMode = saved.routingMode,
            cnDirectEnabled = saved.cnDirectEnabled,
            selectedNodeName = saved.selectedNodeName,
            nodes = saved.nodes.ifEmpty { OfVpnUiState().nodes },
            rawNodesJson = saved.rawNodesJson,
            policyGroups = saved.policyGroups,
            subscriptions = saved.subscriptions.ifEmpty { OfVpnUiState().subscriptions },
            perAppRules = saved.perAppRules,
            themePreference = saved.themePreference,
            languagePreference = saved.languagePreference,
            tunMtu = saved.tunMtu.coerceIn(1280, 9000),
            ipv6Enabled = saved.ipv6Enabled,
        )
    }

    private fun updateAndPersist(transform: (OfVpnUiState) -> OfVpnUiState) {
        _state.update { current ->
            val next = transform(current)
            store?.save(next)
            next
        }
    }

    private fun nowTime(): String = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())

    fun syncRunningState(running: Boolean) {
        _state.update { current ->
            if (current.connected == running) current
            else current.copy(connected = running)
        }
    }

    fun appendLog(entry: VpnLogEntry) {
        _state.update { current ->
            current.copy(logs = (current.logs + entry).takeLast(160))
        }
    }

    fun appendLog(level: String, message: String) {
        appendLog(VpnLogEntry(nowTime(), level, message))
    }

    fun setConnected(connected: Boolean) {
        _state.update { current ->
            val msg = if (connected) {
                "Connected to ${current.activeNode?.name ?: "Auto"} (${current.routingMode.name})"
            } else {
                "Disconnected"
            }
            current.copy(
                connected = connected,
                logs = (current.logs + VpnLogEntry(nowTime(), "INFO", msg)).takeLast(160),
            )
        }
    }

    fun selectRoutingMode(mode: RoutingMode) {
        updateAndPersist { current ->
            current.copy(
                routingMode = mode,
                cnDirectEnabled = mode == RoutingMode.Rule,
                logs = (current.logs + VpnLogEntry(nowTime(), "INFO", "Routing mode -> ${mode.name}")).takeLast(160),
            )
        }
    }

    fun selectNode(name: String) {
        updateAndPersist { current ->
            if (current.nodes.none { it.name == name }) return@updateAndPersist current
            current.copy(
                selectedNodeName = name,
                logs = (current.logs + VpnLogEntry(nowTime(), "INFO", "Active line -> $name")).takeLast(160),
            )
        }
    }

    fun setTestingLatency(testing: Boolean) {
        _state.update { it.copy(testingLatency = testing) }
    }

    fun applyLatencyResults(latencies: Map<String, Int?>) {
        updateAndPersist { current ->
            current.copy(
                testingLatency = false,
                nodes = current.nodes.map { node ->
                    if (latencies.containsKey(node.name)) node.copy(latencyMs = latencies[node.name]) else node
                },
                logs = (current.logs + VpnLogEntry(nowTime(), "INFO", "Latency test completed (${latencies.size} lines)")).takeLast(160),
            )
        }
    }

    fun setInstalledApps(apps: List<InstalledAppInfo>) {
        _state.update { it.copy(installedApps = apps) }
    }

    fun upsertPerAppRule(
        packageName: String,
        appLabel: String,
        outbound: String = "direct",
        failClosed: Boolean = false,
    ) {
        val cleanPkg = packageName.trim()
        if (cleanPkg.isEmpty()) return
        val cleanLabel = appLabel.trim().ifEmpty { cleanPkg }
        updateAndPersist { current ->
            val exists = current.perAppRules.any { it.packageName == cleanPkg }
            val nextRules = if (exists) {
                current.perAppRules.map { r ->
                    if (r.packageName == cleanPkg) r.copy(appLabel = cleanLabel, outbound = outbound, failClosed = failClosed)
                    else r
                }
            } else {
                current.perAppRules + PerAppSplitRule(cleanPkg, cleanLabel, outbound, failClosed)
            }
            current.copy(
                perAppRules = nextRules,
                logs = (current.logs + VpnLogEntry(nowTime(), "INFO", "Per-app rule: $cleanLabel -> $outbound")).takeLast(160),
            )
        }
    }

    fun removePerAppRule(packageName: String) {
        updateAndPersist { current ->
            current.copy(
                perAppRules = current.perAppRules.filterNot { it.packageName == packageName },
                logs = (current.logs + VpnLogEntry(nowTime(), "INFO", "Removed per-app rule: $packageName")).takeLast(160),
            )
        }
    }

    fun toggleAppBypass(packageName: String) {
        updateAndPersist { current ->
            current.copy(
                perAppRules = current.perAppRules.map { rule ->
                    if (rule.packageName != packageName) {
                        rule
                    } else {
                        val nextOutbound = if (rule.outbound == "direct") "proxy" else "direct"
                        rule.copy(
                            outbound = nextOutbound,
                            failClosed = if (nextOutbound == "direct") false else rule.failClosed,
                        )
                    }
                },
            )
        }
    }

    fun toggleAppFailClosed(packageName: String) {
        updateAndPersist { current ->
            current.copy(
                perAppRules = current.perAppRules.map { rule ->
                    if (rule.packageName != packageName) rule
                    else rule.copy(failClosed = !rule.failClosed)
                },
            )
        }
    }

    fun setImportingSubscription(importing: Boolean, error: String? = null) {
        _state.update { it.copy(importingSubscription = importing, subscriptionError = error) }
    }

    fun applyImportedSubscription(
        name: String,
        url: String,
        result: SubscriptionImportResult,
        existingId: String? = null,
        defaultName: String = "Subscription",
        updatedLabel: String = "Just synced",
    ) {
        val sanitizedNodes = sanitizeImportedNodes(result.nodes)
        if (sanitizedNodes.isEmpty()) {
            val errMsg = "Subscription returned 0 valid lines; kept existing lines"
            _state.update { current ->
                current.copy(
                    importingSubscription = false,
                    subscriptionError = errMsg,
                    logs = (current.logs + VpnLogEntry(nowTime(), "WARN", errMsg)).takeLast(160),
                )
            }
            return
        }
        val trimmedUrl = url.trim()
        val label = name.trim().ifEmpty { defaultName }
        updateAndPersist { current ->
            val refreshing = existingId != null && current.subscriptions.any { it.id == existingId }
            val sourceId = if (refreshing) existingId!! else "sub-${System.currentTimeMillis()}"
            val nextSubs = if (refreshing) {
                current.subscriptions.map { sub ->
                    if (sub.id == sourceId) {
                        sub.copy(
                            name = label,
                            url = trimmedUrl,
                            nodeCount = sanitizedNodes.size,
                            updatedAtLabel = updatedLabel,
                        )
                    } else {
                        sub
                    }
                }
            } else {
                val filtered = current.subscriptions.filterNot { it.id == "default" && !current.hasRealSubscription }
                filtered + SubscriptionSource(
                    id = sourceId,
                    name = label,
                    url = trimmedUrl,
                    nodeCount = sanitizedNodes.size,
                    updatedAtLabel = updatedLabel,
                )
            }
            val nextSelected = if (sanitizedNodes.any { it.name == current.selectedNodeName }) {
                current.selectedNodeName
            } else {
                sanitizedNodes.first().name
            }
            // Android keeps a single active node list, so the latest import owns the policy groups.
            val nextGroups = if (refreshing) {
                mergeRefreshedPolicyGroups(current.policyGroups, result.policyGroups, sourceId)
            } else {
                result.policyGroups.map { it.copy(sourceSubscription = sourceId) }
            }
            current.copy(
                importingSubscription = false,
                subscriptionError = null,
                subscriptions = nextSubs,
                nodes = sanitizedNodes,
                rawNodesJson = result.rawNodesJson,
                policyGroups = nextGroups,
                selectedNodeName = nextSelected,
                logs = (current.logs + VpnLogEntry(
                    nowTime(),
                    "INFO",
                    "Synced subscription '$label': ${sanitizedNodes.size} lines, ${nextGroups.size} policy groups (${result.format})",
                )).takeLast(160),
            )
        }
    }

    /**
     * Mirrors desktop merge_groups (ofvpn-client subscription_groups): refresh groups in place,
     * keep the user's failClosed flag, and keep a strict fallback pin even when the upstream
     * refresh temporarily omits that node, so fail-closed keeps rejecting instead of falling back.
     */
    private fun mergeRefreshedPolicyGroups(
        previous: List<PolicyGroup>,
        incoming: List<PolicyGroup>,
        sourceId: String,
    ): List<PolicyGroup> {
        val owned = incoming.map { it.copy(sourceSubscription = sourceId) }
        val merged = previous.mapNotNull { old ->
            val new = owned.firstOrNull { it.id == old.id } ?: return@mapNotNull null
            val pin = old.manualMember?.takeIf { m ->
                new.type == "fallback" && (old.failClosed || new.members.contains(m))
            }
            new.copy(manualMember = pin, failClosed = old.failClosed)
        }
        val added = owned.filter { g -> merged.none { it.id == g.id } }
        return merged + added
    }

    fun removeSubscription(id: String) {
        updateAndPersist { current ->
            val remaining = current.subscriptions.filterNot { it.id == id }
            current.copy(
                subscriptions = remaining,
                policyGroups = current.policyGroups.filterNot { it.sourceSubscription == id },
                logs = (current.logs + VpnLogEntry(nowTime(), "INFO", "Removed subscription: $id")).takeLast(160),
            )
        }
    }

    private fun sanitizeImportedNodes(nodes: List<MobileNodeSummary>): List<MobileNodeSummary> {
        val counts = HashMap<String, Int>()
        return nodes.mapIndexedNotNull { idx, node ->
            val cleanServer = node.server.trim()
            if (cleanServer.isEmpty() || node.port !in 1..65535) return@mapIndexedNotNull null
            val baseName = node.name.trim().ifEmpty { "${node.protocol.uppercase()}-${idx + 1}" }
            val seen = counts.getOrDefault(baseName, 0) + 1
            counts[baseName] = seen
            val uniqueName = if (seen == 1) baseName else "$baseName ($seen)"
            node.copy(name = uniqueName, server = cleanServer)
        }
    }

    fun addSubscription(
        name: String,
        url: String,
        parsedNodes: List<MobileNodeSummary> = emptyList(),
        defaultName: String = "Subscription",
        updatedLabel: String = "Just added",
    ) {
        val trimmedUrl = url.trim()
        if (trimmedUrl.isEmpty()) return
        val label = name.trim().ifEmpty { defaultName }
        updateAndPersist { current ->
            val sub = SubscriptionSource(
                id = "sub-${current.subscriptions.size + 1}",
                name = label,
                url = trimmedUrl,
                nodeCount = if (parsedNodes.isNotEmpty()) parsedNodes.size else current.nodes.size,
                updatedAtLabel = updatedLabel,
            )
            current.copy(
                importingSubscription = false,
                subscriptionError = null,
                subscriptions = current.subscriptions + sub,
                nodes = if (parsedNodes.isNotEmpty()) parsedNodes else current.nodes,
                logs = (current.logs + VpnLogEntry(nowTime(), "INFO", "Added subscription: $label")).takeLast(160),
            )
        }
    }

    fun setThemePreference(pref: ThemePreference) {
        updateAndPersist { it.copy(themePreference = pref) }
    }

    fun setLanguagePreference(pref: LanguagePreference) {
        updateAndPersist { it.copy(languagePreference = pref) }
    }

    fun setIpv6Enabled(enabled: Boolean) {
        updateAndPersist { it.copy(ipv6Enabled = enabled) }
    }

    fun setTunMtu(mtu: Int) {
        updateAndPersist { it.copy(tunMtu = mtu.coerceIn(1280, 9000)) }
    }

    fun clearLogs() {
        _state.update { it.copy(logs = emptyList()) }
    }

    fun compileCurrentTunConfig(
        rulesDir: String = "/tmp",
        cacheFile: String? = null,
        nativeCompiler: (String) -> String = { req -> OfVpnMobileBridge.buildAndroidConfig(req) },
    ): ConfigCompileResult {
        val s = _state.value
        return OfVpnMobileBridge.compileTunConfigJson(
            rawNodesJson = s.rawNodesJson,
            rulesDir = rulesDir,
            cacheFile = cacheFile,
            routingMode = s.routingMode,
            selectedNode = s.activeNode?.name,
            excludePackages = s.excludePackages,
            perAppRules = s.perAppRules,
            policyGroups = s.policyGroups,
            mtu = s.tunMtu,
            ipv6 = s.ipv6Enabled,
            nativeCompiler = nativeCompiler,
        )
    }

    fun buildCurrentTunConfigJson(): String = compileCurrentTunConfig().configJson
}
