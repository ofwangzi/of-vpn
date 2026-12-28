package io.ofvpn.android.core

import io.ofvpn.android.ui.i18n.LanguagePreference
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

@Serializable
data class PersistedOfVpnState(
    val routingMode: RoutingMode = RoutingMode.Rule,
    val cnDirectEnabled: Boolean = true,
    val selectedNodeName: String = DefaultDemoData.nodes.first().name,
    val nodes: List<MobileNodeSummary> = DefaultDemoData.nodes,
    val rawNodesJson: String? = null,
    val policyGroups: List<PolicyGroup> = emptyList(),
    val subscriptions: List<SubscriptionSource> = DefaultDemoData.subscriptions,
    val perAppRules: List<PerAppSplitRule> = DefaultDemoData.perAppRules,
    val themePreference: ThemePreference = ThemePreference.System,
    val languagePreference: LanguagePreference = LanguagePreference.System,
    val tunMtu: Int = 9000,
    val ipv6Enabled: Boolean = false,
)

/**
 * Atomic JSON local store for Android user state (subscriptions, parsed nodes,
 * routing mode, per-app split rules, appearance/language preferences).
 */
class OfVpnStore(private val file: File) {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        prettyPrint = false
    }

    fun load(): PersistedOfVpnState? {
        if (!file.exists()) return null
        return runCatching {
            json.decodeFromString<PersistedOfVpnState>(file.readText())
        }.getOrNull()
    }

    fun save(state: OfVpnUiState) {
        runCatching {
            file.parentFile?.mkdirs()
            val payload = PersistedOfVpnState(
                routingMode = state.routingMode,
                cnDirectEnabled = state.cnDirectEnabled,
                selectedNodeName = state.selectedNodeName,
                nodes = state.nodes,
                rawNodesJson = state.rawNodesJson,
                policyGroups = state.policyGroups,
                subscriptions = state.subscriptions,
                perAppRules = state.perAppRules,
                themePreference = state.themePreference,
                languagePreference = state.languagePreference,
                tunMtu = state.tunMtu,
                ipv6Enabled = state.ipv6Enabled,
            )
            val tmp = File(file.parentFile, "${file.name}.tmp")
            tmp.writeText(json.encodeToString(payload))
            if (!tmp.renameTo(file)) {
                file.writeText(json.encodeToString(payload))
                tmp.delete()
            }
        }
    }
}
