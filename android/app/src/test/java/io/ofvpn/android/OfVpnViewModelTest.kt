package io.ofvpn.android

import io.ofvpn.android.core.MobileNodeSummary
import io.ofvpn.android.core.RoutingMode
import io.ofvpn.android.core.ThemePreference
import io.ofvpn.android.ui.OfVpnViewModel
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OfVpnViewModelTest {
    @Test
    fun routingModeUpdatesCnDirectFlag() {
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

        // Switch WeChat from direct -> proxy
        vm.toggleAppBypass("com.tencent.mm")
        assertFalse(vm.state.value.excludePackages.contains("com.tencent.mm"))

        // Toggle failClosed on X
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
    fun subscriptionAndNodeSelectionWorkCleanly() {
        val vm = OfVpnViewModel()
        val imported = listOf(
            MobileNodeSummary("德国 · 法兰克福 01", "vless", "fra01.example", 443, "法兰克福", 50.1, 8.7, false, 110)
        )
        vm.addSubscription("测试源", "https://example.com/sub", imported)
        vm.selectNode("德国 · 法兰克福 01")
        assertEquals("德国 · 法兰克福 01", vm.state.value.activeNode?.name)
        vm.setThemePreference(ThemePreference.Dark)
        assertEquals(ThemePreference.Dark, vm.state.value.themePreference)
    }

    @Test
    fun mobileNodeSummaryJsonRoundTripMatchesRustSchema() {
        val node = MobileNodeSummary("Tokyo-01", "vless", "203.0.113.10", 443, "东京", 35.7, 139.7, false, 42)
        val encoded = Json.encodeToString(node)
        val decoded = Json.decodeFromString<MobileNodeSummary>(encoded)
        assertEquals(node, decoded)
    }
}
