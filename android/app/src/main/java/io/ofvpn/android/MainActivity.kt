package io.ofvpn.android

import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.windowsizeclass.ExperimentalMaterial3WindowSizeClassApi
import androidx.compose.material3.windowsizeclass.calculateWindowSizeClass
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.lifecycle.lifecycleScope
import io.ofvpn.android.core.ClashApiClient
import io.ofvpn.android.core.ThemePreference
import io.ofvpn.android.ui.AdaptiveAppShell
import io.ofvpn.android.ui.OfVpnViewModel
import io.ofvpn.android.ui.theme.OfVpnTheme
import io.ofvpn.android.vpn.OfVpnService
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val viewModel = OfVpnViewModel()
    private val clashApi = ClashApiClient()

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            val s = viewModel.state.value
            OfVpnService.start(this, s.excludePackages, s.tunMtu, s.ipv6Enabled)
            viewModel.setConnected(true)
        }
    }

    @OptIn(ExperimentalMaterial3WindowSizeClassApi::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val windowSizeClass = calculateWindowSizeClass(this)
            val uiState by viewModel.state.collectAsState()
            val darkTheme = when (uiState.themePreference) {
                ThemePreference.System -> isSystemInDarkTheme()
                ThemePreference.Light -> false
                ThemePreference.Dark -> true
            }
            OfVpnTheme(darkTheme = darkTheme) {
                AdaptiveAppShell(
                    windowSizeClass = windowSizeClass,
                    state = uiState,
                    onToggleConnection = { toggleVpn() },
                    onSelectMode = { viewModel.selectRoutingMode(it) },
                    onSelectNode = { name ->
                        viewModel.selectNode(name)
                        if (uiState.connected) {
                            lifecycleScope.launch { clashApi.selectProxy(nodeTag = name) }
                        }
                    },
                    onRunSpeedTest = {
                        lifecycleScope.launch {
                            val delays = uiState.nodes.associate { node ->
                                node.name to (clashApi.probeDelay(node.name) ?: node.latencyMs)
                            }
                            viewModel.applyLatencyResults(delays)
                        }
                    },
                    onAddSubscription = { name, url -> viewModel.addSubscription(name, url) },
                    onToggleAppBypass = { pkg -> viewModel.toggleAppBypass(pkg) },
                    onToggleAppFailClosed = { pkg -> viewModel.toggleAppFailClosed(pkg) },
                    onSelectTheme = { viewModel.setThemePreference(it) },
                    onToggleIpv6 = { viewModel.setIpv6Enabled(it) },
                    onClearLogs = { viewModel.clearLogs() },
                )
            }
        }
    }

    private fun toggleVpn() {
        val current = viewModel.state.value
        if (current.connected) {
            OfVpnService.stop(this)
            viewModel.setConnected(false)
            return
        }
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            vpnPermissionLauncher.launch(prepare)
        } else {
            OfVpnService.start(this, current.excludePackages, current.tunMtu, current.ipv6Enabled)
            viewModel.setConnected(true)
        }
    }
}
