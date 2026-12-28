package io.ofvpn.android.core

import io.ofvpn.android.ui.i18n.LanguagePreference
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
enum class RoutingMode {
    @SerialName("rule")
    Rule,

    @SerialName("global")
    Global,

    @SerialName("direct")
    Direct,
}

@Serializable
enum class ThemePreference {
    System,
    Light,
    Dark,
}

@Serializable
data class MobileNodeSummary(
    val name: String,
    val protocol: String,
    val server: String,
    val port: Int,
    val city: String? = null,
    val lat: Double? = null,
    val lon: Double? = null,
    val insecure: Boolean = false,
    val latencyMs: Int? = null,
)

/**
 * Clash proxy-groups imported by ofvpn-core (PolicyGroup, camelCase JSON).
 * type is "fallback" (ordered selector) or "auto" (urltest).
 */
@Serializable
data class PolicyGroup(
    val id: String,
    val name: String,
    val type: String = "fallback",
    val members: List<String> = emptyList(),
    val sourceSubscription: String? = null,
    val manualMember: String? = null,
    val failClosed: Boolean = false,
)

@Serializable
data class PerAppSplitRule(
    val packageName: String,
    val appLabel: String,
    val outbound: String, // "direct", "proxy", or pinned line name
    val failClosed: Boolean = false,
)

@Serializable
data class SubscriptionSource(
    val id: String,
    val name: String,
    val url: String,
    val nodeCount: Int,
    val updatedAtLabel: String,
)

data class VpnLogEntry(
    val time: String,
    val level: String,
    val message: String,
)

data class OfVpnUiState(
    val connected: Boolean = false,
    val routingMode: RoutingMode = RoutingMode.Rule,
    val cnDirectEnabled: Boolean = true,
    val selectedNodeName: String = "日本 · 东京 01",
    val nodes: List<MobileNodeSummary> = DefaultDemoData.nodes,
    val rawNodesJson: String? = null,
    val policyGroups: List<PolicyGroup> = emptyList(),
    val subscriptions: List<SubscriptionSource> = DefaultDemoData.subscriptions,
    val importingSubscription: Boolean = false,
    val subscriptionError: String? = null,
    val perAppRules: List<PerAppSplitRule> = DefaultDemoData.perAppRules,
    val installedApps: List<InstalledAppInfo> = emptyList(),
    val testingLatency: Boolean = false,
    val themePreference: ThemePreference = ThemePreference.System,
    val languagePreference: LanguagePreference = LanguagePreference.System,
    val tunMtu: Int = 9000,
    val ipv6Enabled: Boolean = false,
    val logs: List<VpnLogEntry> = DefaultDemoData.initialLogs,
) {
    val activeNode: MobileNodeSummary?
        get() = nodes.firstOrNull { it.name == selectedNodeName } ?: nodes.firstOrNull()

    val excludePackages: List<String>
        get() = perAppRules.filter { it.outbound == "direct" }.map { it.packageName }

    val hasRealSubscription: Boolean
        get() = !rawNodesJson.isNullOrBlank()
}

object DefaultDemoData {
    val nodes = listOf(
        MobileNodeSummary("日本 · 东京 01", "vless", "nrt01.ofvpn.example", 443, "东京", 35.7, 139.7, false, 42),
        MobileNodeSummary("香港 · HK-01", "trojan", "hkg01.ofvpn.example", 443, "香港", 22.3, 114.2, false, 29),
        MobileNodeSummary("新加坡 · SG-02", "hysteria2", "sin02.ofvpn.example", 443, "新加坡", 1.35, 103.8, false, 58),
        MobileNodeSummary("美国 · 洛杉矶 01", "vless", "lax01.ofvpn.example", 443, "洛杉矶", 34.0, -118.2, false, 138),
    )

    val subscriptions = listOf(
        SubscriptionSource("default", "主订阅 · ofVPN", "https://sub.ofvpn.example/v1?fmt=ofvpn", 4, "2026-12-26"),
    )

    val perAppRules = listOf(
        PerAppSplitRule("com.tencent.mm", "微信", "direct", failClosed = false),
        PerAppSplitRule("com.eg.android.AlipayGphone", "支付宝", "direct", failClosed = false),
        PerAppSplitRule("com.twitter.android", "X", "美国 · 洛杉矶 01", failClosed = true),
        PerAppSplitRule("org.telegram.messenger", "Telegram", "proxy", failClosed = true),
        PerAppSplitRule("com.google.android.youtube", "YouTube", "proxy", failClosed = false),
    )

    val initialLogs = listOf(
        VpnLogEntry("05:45:01", "INFO", "ofvpn-core mobile bridge ready (sing-box 1.14.10)"),
        VpnLogEntry("05:45:02", "INFO", "Loaded 4 lines · geosite-cn / geoip-cn rulesets armed"),
    )
}
