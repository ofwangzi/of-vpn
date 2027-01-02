package io.ofvpn.android

import io.ofvpn.android.core.MobileNodeSummary
import io.ofvpn.android.core.OfVpnMobileBridge
import io.ofvpn.android.core.RoutingMode
import io.ofvpn.android.core.ThemePreference
import io.ofvpn.android.ui.OfVpnViewModel
import io.ofvpn.android.ui.i18n.EnStrings
import io.ofvpn.android.ui.i18n.LanguagePreference
import io.ofvpn.android.ui.i18n.ZhCnStrings
import io.ofvpn.android.ui.i18n.resolveStrings
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale

class OfVpnViewModelTest {
    @Test
    fun routingModeChangesToggleCnDirectFlag() {
        val vm = OfVpnViewModel()
        assertEquals(RoutingMode.Rule, vm.state.value.routingMode)
        assertTrue(vm.state.value.cnDirectEnabled)

        vm.selectRoutingMode(RoutingMode.Global)
        assertEquals(RoutingMode.Global, vm.state.value.routingMode)
        assertFalse(vm.state.value.cnDirectEnabled)

        vm.selectRoutingMode(RoutingMode.Direct)
        assertEquals(RoutingMode.Direct, vm.state.value.routingMode)
        assertFalse(vm.state.value.cnDirectEnabled)
    }

    @Test
    fun perAppBypassAndFailClosedUpdateExcludeList() {
        val vm = OfVpnViewModel()
        assertTrue(vm.state.value.excludePackages.contains("com.tencent.mm"))

        vm.toggleAppBypass("com.tencent.mm")
        assertFalse(vm.state.value.excludePackages.contains("com.tencent.mm"))

        val before = vm.state.value.perAppRules.first { it.packageName == "com.twitter.android" }.failClosed
        vm.toggleAppFailClosed("com.twitter.android")
        val after = vm.state.value.perAppRules.first { it.packageName == "com.twitter.android" }.failClosed
        assertEquals(!before, after)
    }

    @Test
    fun tunMtuIsClampedToSafeBounds() {
        val vm = OfVpnViewModel()
        vm.setTunMtu(500)
        assertEquals(1280, vm.state.value.tunMtu)
        vm.setTunMtu(99999)
        assertEquals(9000, vm.state.value.tunMtu)
    }

    @Test
    fun subscriptionNodeThemeAndLanguageSelectionWorkCleanly() {
        val vm = OfVpnViewModel()
        val imported = listOf(
            MobileNodeSummary("德国 · 法兰克福 01", "vless", "fra01.example", 443, "法兰克福", 50.1, 8.7, false, 110)
        )
        vm.addSubscription("测试源", "https://example.com/sub", imported)
        vm.selectNode("德国 · 法兰克福 01")
        assertEquals("德国 · 法兰克福 01", vm.state.value.activeNode?.name)

        vm.setThemePreference(ThemePreference.Dark)
        assertEquals(ThemePreference.Dark, vm.state.value.themePreference)

        vm.setLanguagePreference(LanguagePreference.En)
        assertEquals(LanguagePreference.En, vm.state.value.languagePreference)
    }

    @Test
    fun mobileNodeSummaryJsonRoundTripMatchesRustSchema() {
        val node = MobileNodeSummary("Tokyo-01", "vless", "203.0.113.10", 443, "东京", 35.7, 139.7, false, 42)
        val encoded = Json.encodeToString(node)
        val decoded = Json.decodeFromString<MobileNodeSummary>(encoded)
        assertEquals(node, decoded)
    }

    @Test
    fun bilingualStringsMatchDesktopVocabulary() {
        // Desktop zh-CN parity
        assertEquals("首页", ZhCnStrings.navHome)
        assertEquals("线路", ZhCnStrings.navLines)
        assertEquals("分流", ZhCnStrings.navRouting)
        assertEquals("设置", ZhCnStrings.navSettings)
        assertEquals("出口失效时阻断", ZhCnStrings.failClosedLabel)
        assertEquals("国内直连", ZhCnStrings.cnDirect)
        assertEquals("东京 · 出口", ZhCnStrings.exitLabel("东京"))

        // Desktop en parity
        assertEquals("Home", EnStrings.navHome)
        assertEquals("Lines", EnStrings.navLines)
        assertEquals("Routing", EnStrings.navRouting)
        assertEquals("Settings", EnStrings.navSettings)
        assertEquals("Block when unavailable", EnStrings.failClosedLabel)
        assertEquals("Bypass China Mainland", EnStrings.cnDirect)
        assertEquals("Tokyo · Exit", EnStrings.exitLabel("Tokyo"))

        // System locale resolution
        assertEquals("zh-CN", resolveStrings(LanguagePreference.System, Locale.SIMPLIFIED_CHINESE).localeTag)
        assertEquals("en", resolveStrings(LanguagePreference.System, Locale.US).localeTag)
        assertEquals("en", resolveStrings(LanguagePreference.En, Locale.SIMPLIFIED_CHINESE).localeTag)
        assertEquals("zh-CN", resolveStrings(LanguagePreference.ZhCn, Locale.US).localeTag)
    }

    @Test
    fun bridgeConfigGeneratorAndVersionEnvelopeAreValid() {
        val ver = Json.parseToJsonElement(OfVpnMobileBridge.mobileVersion()).jsonObject
        assertEquals("true", ver["ok"]?.jsonPrimitive?.content)
        assertEquals(
            OfVpnMobileBridge.PINNED_SING_BOX_VERSION,
            ver["data"]?.jsonObject?.get("singBoxVersion")?.jsonPrimitive?.content,
        )

        val vm = OfVpnViewModel()
        vm.setIpv6Enabled(true)
        vm.setTunMtu(1500)
        val cfg = Json.parseToJsonElement(vm.buildCurrentTunConfigJson()).jsonObject
        val tun = cfg["inbounds"]!!.jsonArray.first().jsonObject
        assertEquals("tun", tun["type"]!!.jsonPrimitive.content)
        assertEquals("1500", tun["mtu"]!!.jsonPrimitive.content)
        assertEquals(2, tun["address"]!!.jsonArray.size)
        assertTrue(tun["exclude_package"]!!.jsonArray.any { it.jsonPrimitive.content == "com.tencent.mm" })

        val rules = cfg["route"]!!.jsonObject["rules"]!!.jsonArray
        assertTrue(
            rules.any {
                it.jsonObject["action"]?.jsonPrimitive?.content == "reject" &&
                    it.jsonObject["package_name"]?.jsonArray?.any { p -> p.jsonPrimitive.content == "com.twitter.android" } == true
            }
        )
    }
}
