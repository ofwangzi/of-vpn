package io.ofvpn.android.ui

import io.ofvpn.android.core.MobileNodeSummary
import io.ofvpn.android.core.OfVpnMobileBridge
import io.ofvpn.android.core.OfVpnUiState
import io.ofvpn.android.core.RoutingMode
import io.ofvpn.android.core.SubscriptionSource
import io.ofvpn.android.core.ThemePreference
import io.ofvpn.android.core.VpnLogEntry
import io.ofvpn.android.ui.i18n.LanguagePreference
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

class OfVpnViewModel {
    private val _state = MutableStateFlow(OfVpnUiState())
    val state: StateFlow<OfVpnUiState> = _state.asStateFlow()

    fun setConnected(connected: Boolean) {
        _state.update { current ->
            val msg = if (connected) {
                "Connected to ${current.activeNode?.name ?: "Auto"} (${current.routingMode.name})"
            } else {
                "Disconnected"
            }
            current.copy(
                connected = connected,
                logs = (current.logs + VpnLogEntry("now", "INFO", msg)).takeLast(120),
            )
        }
    }

    fun selectRoutingMode(mode: RoutingMode) {
        _state.update { current ->
            current.copy(
                routingMode = mode,
                cnDirectEnabled = mode == RoutingMode.Rule,
                logs = (current.logs + VpnLogEntry("now", "INFO", "Routing mode -> ${mode.name}")).takeLast(120),
            )
        }
    }

    fun selectNode(name: String) {
        _state.update { current ->
            if (current.nodes.none { it.name == name }) return@update current
            current.copy(
                selectedNodeName = name,
                logs = (current.logs + VpnLogEntry("now", "INFO", "Active line -> $name")).takeLast(120),
            )
        }
    }

    fun applyLatencyResults(latencies: Map<String, Int?>) {
        _state.update { current ->
            current.copy(
                testingLatency = false,
                nodes = current.nodes.map { node ->
                    if (latencies.containsKey(node.name)) node.copy(latencyMs = latencies[node.name]) else node
                },
                logs = (current.logs + VpnLogEntry("now", "INFO", "Latency test completed (${latencies.size} lines)")).takeLast(120),
            )
        }
    }

    fun toggleAppBypass(packageName: String) {
        _state.update { current ->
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
        _state.update { current ->
            current.copy(
                perAppRules = current.perAppRules.map { rule ->
                    if (rule.packageName != packageName) rule
                    else rule.copy(failClosed = !rule.failClosed)
                },
            )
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
        _state.update { current ->
            val sub = SubscriptionSource(
                id = "sub-${current.subscriptions.size + 1}",
                name = label,
                url = trimmedUrl,
                nodeCount = if (parsedNodes.isNotEmpty()) parsedNodes.size else current.nodes.size,
                updatedAtLabel = updatedLabel,
            )
            current.copy(
                subscriptions = current.subscriptions + sub,
                nodes = if (parsedNodes.isNotEmpty()) parsedNodes else current.nodes,
                logs = (current.logs + VpnLogEntry("now", "INFO", "Added subscription: $label")).takeLast(120),
            )
        }
    }

    fun setThemePreference(pref: ThemePreference) {
        _state.update { it.copy(themePreference = pref) }
    }

    fun setLanguagePreference(pref: LanguagePreference) {
        _state.update { it.copy(languagePreference = pref) }
    }

    fun setIpv6Enabled(enabled: Boolean) {
        _state.update { it.copy(ipv6Enabled = enabled) }
    }

    fun setTunMtu(mtu: Int) {
        _state.update { it.copy(tunMtu = mtu.coerceIn(1280, 9000)) }
    }

    fun clearLogs() {
        _state.update { it.copy(logs = emptyList()) }
    }

    fun buildCurrentTunConfigJson(): String {
        val s = _state.value
        return OfVpnMobileBridge.buildFallbackTunConfigJson(
            excludePackages = s.excludePackages,
            perAppRules = s.perAppRules,
            routingMode = s.routingMode,
            mtu = s.tunMtu,
            ipv6 = s.ipv6Enabled,
        )
    }
}
