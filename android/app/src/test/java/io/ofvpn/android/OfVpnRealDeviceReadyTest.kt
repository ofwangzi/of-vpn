package io.ofvpn.android

import io.ofvpn.android.core.MobileNodeSummary
import io.ofvpn.android.core.OfVpnMobileBridge
import io.ofvpn.android.core.OfVpnStore
import io.ofvpn.android.core.PerAppSplitRule
import io.ofvpn.android.core.RoutingMode
import io.ofvpn.android.core.SubscriptionClient
import io.ofvpn.android.core.SubscriptionImportResult
import io.ofvpn.android.core.ThemePreference
import io.ofvpn.android.ui.OfVpnViewModel
import io.ofvpn.android.ui.i18n.LanguagePreference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import kotlin.io.path.createTempDirectory

class OfVpnRealDeviceReadyTest {
    @Test
    fun storeRoundTripPersistsSubscriptionsRulesAndPreferences() {
        val dir = createTempDirectory("ofvpn-store-test").toFile()
        try {
            val file = File(dir, "state.json")
            val store = OfVpnStore(file)
            val vm = OfVpnViewModel(store)

            vm.selectRoutingMode(RoutingMode.Global)
            vm.setThemePreference(ThemePreference.Dark)
            vm.setLanguagePreference(LanguagePreference.En)
            vm.setIpv6Enabled(true)
            vm.upsertPerAppRule("com.example.bank", "Bank App", outbound = "direct", failClosed = false)
            vm.applyImportedSubscription(
                name = "Prod Sub",
                url = "https://sub.example.com/v1",
                result = SubscriptionImportResult(
                    format = "links",
                    nodes = listOf(
                        MobileNodeSummary("Tokyo-01", "vless", "1.2.3.4", 443, "东京", 35.7, 139.7, false, null),
                    ),
                    rawNodesJson = """[{"name":"Tokyo-01"}]""",
                    warnings = emptyList(),
                ),
            )

            // Hydrate a fresh ViewModel from the same store file
            val restored = OfVpnViewModel(OfVpnStore(file)).state.value
            assertEquals(RoutingMode.Global, restored.routingMode)
            assertEquals(ThemePreference.Dark, restored.themePreference)
            assertEquals(LanguagePreference.En, restored.languagePreference)
            assertTrue(restored.ipv6Enabled)
            assertEquals("Tokyo-01", restored.selectedNodeName)
            assertEquals("""[{"name":"Tokyo-01"}]""", restored.rawNodesJson)
            assertTrue(restored.perAppRules.any { it.packageName == "com.example.bank" && it.outbound == "direct" })
            assertTrue(restored.subscriptions.any { it.name == "Prod Sub" && it.nodeCount == 1 })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun subscriptionClientParsesNativeBridgeEnvelope() {
        val sampleEnvelope = """
            {
              "ok": true,
              "data": {
                "format": "clash",
                "nodes": [{"name":"SG-01","server":"sg.example.com","port":443}],
                "summaries": [
                  {
                    "name": "SG-01",
                    "protocol": "hysteria2",
                    "server": "sg.example.com",
                    "port": 443,
                    "city": "新加坡",
                    "lat": 1.35,
                    "lon": 103.8,
                    "insecure": false
                  }
                ],
                "warnings": ["1 unsupported proxy skipped"]
              }
            }
        """.trimIndent()

        val client = SubscriptionClient { sampleEnvelope }
        val result = client.parseBridgeEnvelope(sampleEnvelope).getOrThrow()
        assertEquals("clash", result.format)
        assertEquals(1, result.nodes.size)
        assertEquals("SG-01", result.nodes.first().name)
        assertEquals("hysteria2", result.nodes.first().protocol)
        assertTrue(result.rawNodesJson.contains("sg.example.com"))
        assertEquals(1, result.warnings.size)
    }

    @Test
    fun compileTunConfigUsesNativeCompilerWhenRawNodesPresent() {
        var capturedRequest: String? = null
        val compiled = OfVpnMobileBridge.compileTunConfigJson(
            rawNodesJson = """[{"name":"JP-01"}]""",
            rulesDir = "/data/user/0/io.ofvpn.android/files/rules",
            cacheFile = "/data/user/0/io.ofvpn.android/cache/sing-box.db",
            routingMode = RoutingMode.Rule,
            selectedNode = "JP-01",
            excludePackages = listOf("com.tencent.mm"),
            perAppRules = listOf(PerAppSplitRule("com.twitter.android", "X", "JP-01", failClosed = true)),
            mtu = 9000,
            ipv6 = false,
            nativeCompiler = { req ->
                capturedRequest = req
                """{"ok":true,"data":{"coreVersion":"1.14.10","config":{"inbounds":[{"type":"tun"}],"outbounds":[{"tag":"JP-01"}]},"warnings":[]}}"""
            },
        )

        assertTrue(compiled.usedNativeCore)
        assertNotNull(capturedRequest)
        assertTrue(capturedRequest!!.contains("\"routingMode\":\"rule\""))
        assertTrue(capturedRequest!!.contains("\"failClosed\":true"))
        assertTrue(compiled.configJson.contains("\"tag\":\"JP-01\""))
    }

    @Test
    fun viewModelRemovesCustomPerAppRuleAndSyncsRunningState() {
        val vm = OfVpnViewModel()
        vm.upsertPerAppRule("com.custom.app", "Custom", outbound = "proxy", failClosed = true)
        assertTrue(vm.state.value.perAppRules.any { it.packageName == "com.custom.app" })

        vm.removePerAppRule("com.custom.app")
        assertFalse(vm.state.value.perAppRules.any { it.packageName == "com.custom.app" })

        vm.syncRunningState(true)
        assertTrue(vm.state.value.connected)
        vm.syncRunningState(false)
        assertFalse(vm.state.value.connected)
    }

    @Test
    fun corruptedStoreFileRecoversGracefully() {
        val dir = createTempDirectory("ofvpn-corrupt-store").toFile()
        try {
            val file = File(dir, "state.json")
            file.writeText("{not valid json!!!")
            val vm = OfVpnViewModel(OfVpnStore(file))
            assertTrue(vm.state.value.nodes.isNotEmpty())
            assertEquals(RoutingMode.Rule, vm.state.value.routingMode)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun emptyOrInvalidSubscriptionPreservesExistingNodesAndLogsWarning() {
        val vm = OfVpnViewModel()
        val beforeNodes = vm.state.value.nodes
        vm.applyImportedSubscription(
            name = "Broken Sub",
            url = "https://broken.example.com",
            result = SubscriptionImportResult(
                format = "links",
                nodes = listOf(
                    MobileNodeSummary("Bad Port", "vless", "1.2.3.4", 0),
                    MobileNodeSummary("Blank Host", "vless", "   ", 443),
                ),
                rawNodesJson = "[]",
                warnings = emptyList(),
            ),
        )
        assertEquals(beforeNodes, vm.state.value.nodes)
        assertNotNull(vm.state.value.subscriptionError)
        assertFalse(vm.state.value.importingSubscription)
    }

    @Test
    fun duplicateNodeNamesInSubscriptionAreDisambiguatedCleanly() {
        val vm = OfVpnViewModel()
        vm.applyImportedSubscription(
            name = "Dup Sub",
            url = "https://dup.example.com",
            result = SubscriptionImportResult(
                format = "links",
                nodes = listOf(
                    MobileNodeSummary("Tokyo", "vless", "1.1.1.1", 443),
                    MobileNodeSummary("Tokyo", "vless", "2.2.2.2", 443),
                    MobileNodeSummary("   ", "trojan", "3.3.3.3", 443),
                ),
                rawNodesJson = """[{"name":"Tokyo"}]""",
                warnings = emptyList(),
            ),
        )
        val names = vm.state.value.nodes.map { it.name }
        assertEquals(listOf("Tokyo", "Tokyo (2)", "TROJAN-3"), names)
    }

    @Test
    fun subscriptionRefreshRemovingPinnedNodeKeepsFailClosedRejectRule() {
        val vm = OfVpnViewModel()
        vm.upsertPerAppRule("com.twitter.android", "X", outbound = "US-Old", failClosed = true)
        vm.applyImportedSubscription(
            name = "New Sub",
            url = "https://new.example.com",
            result = SubscriptionImportResult(
                format = "links",
                nodes = listOf(MobileNodeSummary("JP-New", "vless", "4.4.4.4", 443)),
                rawNodesJson = """[{"name":"JP-New"}]""",
                warnings = emptyList(),
            ),
        )
        val xRule = vm.state.value.perAppRules.first { it.packageName == "com.twitter.android" }
        assertEquals("US-Old", xRule.outbound)
        assertTrue(xRule.failClosed)
        val fallbackJson = OfVpnMobileBridge.buildFallbackTunConfigJson(
            excludePackages = vm.state.value.excludePackages,
            perAppRules = vm.state.value.perAppRules,
            routingMode = RoutingMode.Rule,
            mtu = 9000,
            ipv6 = false,
        )
        assertTrue(fallbackJson.contains("\"action\":\"reject\""))
    }

    @Test
    fun mtuClampingAndSubscriptionRemovalStaySafe() {
        val vm = OfVpnViewModel()
        vm.setTunMtu(500)
        assertEquals(1280, vm.state.value.tunMtu)
        vm.setTunMtu(99999)
        assertEquals(9000, vm.state.value.tunMtu)

        val firstId = vm.state.value.subscriptions.first().id
        vm.removeSubscription(firstId)
        assertTrue(vm.state.value.subscriptions.isEmpty())
    }
}
