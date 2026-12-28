package io.ofvpn.android

import io.ofvpn.android.core.MobileNodeSummary
import io.ofvpn.android.core.OfVpnMobileBridge
import io.ofvpn.android.core.OfVpnStore
import io.ofvpn.android.core.PerAppSplitRule
import io.ofvpn.android.core.PolicyGroup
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

    private val clashGroupsEnvelope = """
        {
          "ok": true,
          "data": {
            "format": "clash",
            "nodes": [{"name":"hk-node-1","server":"198.51.100.21","port":443},{"name":"hk-node-2","server":"198.51.100.22","port":443}],
            "summaries": [
              {"name":"hk-node-1","protocol":"trojan","server":"198.51.100.21","port":443},
              {"name":"hk-node-2","protocol":"trojan","server":"198.51.100.22","port":443}
            ],
            "warnings": [],
            "policyGroups": [
              {"id":"clash-aaaa0001","name":"HK Fallback","type":"fallback","members":["hk-node-1","hk-node-2"],"manualMember":null,"failClosed":false},
              {"id":"clash-aaaa0002","name":"Auto Pick","type":"auto","members":["hk-node-1"],"failClosed":false}
            ]
          }
        }
    """.trimIndent()

    @Test
    fun clashProxyGroupsAreParsedFromBridgeEnvelope() {
        val result = SubscriptionClient { clashGroupsEnvelope }.parseBridgeEnvelope(clashGroupsEnvelope).getOrThrow()
        assertEquals("clash", result.format)
        assertEquals(2, result.policyGroups.size)
        val fallback = result.policyGroups[0]
        assertEquals("clash-aaaa0001", fallback.id)
        assertEquals("HK Fallback", fallback.name)
        assertEquals("fallback", fallback.type)
        assertEquals(listOf("hk-node-1", "hk-node-2"), fallback.members)
        assertEquals("auto", result.policyGroups[1].type)
        assertFalse(fallback.failClosed)
    }

    @Test
    fun importedClashPolicyGroupsReachNativeConfigRequestAndPersist() {
        val dir = createTempDirectory("ofvpn-groups-test").toFile()
        try {
            val file = File(dir, "state.json")
            val vm = OfVpnViewModel(OfVpnStore(file))
            val result = SubscriptionClient { clashGroupsEnvelope }.parseBridgeEnvelope(clashGroupsEnvelope).getOrThrow()
            vm.applyImportedSubscription(name = "Clash Sub", url = "https://clash.example.com/sub", result = result)
            assertEquals(2, vm.state.value.policyGroups.size)
            val sourceId = vm.state.value.subscriptions.first { it.name == "Clash Sub" }.id
            assertTrue(vm.state.value.policyGroups.all { it.sourceSubscription == sourceId })

            var captured: String? = null
            vm.compileCurrentTunConfig(nativeCompiler = { req ->
                captured = req
                """{"ok":true,"data":{"config":{"outbounds":[]},"warnings":[]}}"""
            })
            assertNotNull(captured)
            assertTrue(captured!!.contains("\"policyGroups\":["))
            assertTrue(captured!!.contains("\"id\":\"clash-aaaa0001\""))
            assertTrue(captured!!.contains("\"type\":\"fallback\""))

            val restored = OfVpnViewModel(OfVpnStore(file)).state.value
            assertEquals(vm.state.value.policyGroups, restored.policyGroups)

            vm.removeSubscription(sourceId)
            assertTrue(vm.state.value.policyGroups.isEmpty())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun clashGroupRefreshPreservesFailClosedAndStrictPinnedMember() {
        val vm = OfVpnViewModel()
        val client = SubscriptionClient { clashGroupsEnvelope }
        vm.applyImportedSubscription(
            name = "Clash Sub",
            url = "https://clash.example.com/sub",
            result = client.parseBridgeEnvelope(clashGroupsEnvelope).getOrThrow(),
        )
        val sourceId = vm.state.value.subscriptions.first { it.name == "Clash Sub" }.id
        // User marks the fallback group strict and pins hk-node-2 (as desktop allows).
        val pinned = vm.state.value.policyGroups.map {
            if (it.id == "clash-aaaa0001") it.copy(failClosed = true, manualMember = "hk-node-2") else it
        }
        val seeded = OfVpnViewModel()
        seeded.applyImportedSubscription(
            name = "Clash Sub",
            url = "https://clash.example.com/sub",
            result = client.parseBridgeEnvelope(clashGroupsEnvelope).getOrThrow().copy(policyGroups = pinned),
        )
        val seededId = seeded.state.value.subscriptions.first { it.name == "Clash Sub" }.id
        // Upstream refresh temporarily omits hk-node-2 and reports failClosed=false.
        val refreshedEnvelope = clashGroupsEnvelope
            .replace("\"members\":[\"hk-node-1\",\"hk-node-2\"]", "\"members\":[\"hk-node-1\"]")
        seeded.applyImportedSubscription(
            name = "Clash Sub",
            url = "https://clash.example.com/sub",
            result = client.parseBridgeEnvelope(refreshedEnvelope).getOrThrow(),
            existingId = seededId,
        )
        val group = seeded.state.value.policyGroups.first { it.id == "clash-aaaa0001" }
        assertEquals(listOf("hk-node-1"), group.members)
        assertTrue(group.failClosed)
        assertEquals("hk-node-2", group.manualMember)
        assertEquals(seededId, group.sourceSubscription)
        assertTrue(sourceId.isNotBlank())
    }

    @Test
    fun nonStrictPinDroppedByRefreshIsCleared() {
        val client = SubscriptionClient { clashGroupsEnvelope }
        val vm = OfVpnViewModel()
        val pinned = client.parseBridgeEnvelope(clashGroupsEnvelope).getOrThrow().let { r ->
            r.copy(policyGroups = r.policyGroups.map {
                if (it.id == "clash-aaaa0001") it.copy(manualMember = "hk-node-2", failClosed = false) else it
            })
        }
        vm.applyImportedSubscription(name = "Clash Sub", url = "https://clash.example.com/sub", result = pinned)
        val id = vm.state.value.subscriptions.first { it.name == "Clash Sub" }.id
        val refreshed = clashGroupsEnvelope.replace("\"members\":[\"hk-node-1\",\"hk-node-2\"]", "\"members\":[\"hk-node-1\"]")
        vm.applyImportedSubscription(
            name = "Clash Sub",
            url = "https://clash.example.com/sub",
            result = client.parseBridgeEnvelope(refreshed).getOrThrow(),
            existingId = id,
        )
        val group = vm.state.value.policyGroups.first { it.id == "clash-aaaa0001" }
        assertEquals(null, group.manualMember)
        assertFalse(group.failClosed)
    }
}
