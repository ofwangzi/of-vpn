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
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.lifecycle.lifecycleScope
import io.ofvpn.android.core.ClashApiClient
import io.ofvpn.android.core.InstalledAppScanner
import io.ofvpn.android.core.OfVpnMobileBridge
import io.ofvpn.android.core.OfVpnStore
import io.ofvpn.android.core.SubscriptionClient
import io.ofvpn.android.core.SubscriptionSource
import io.ofvpn.android.core.ThemePreference
import io.ofvpn.android.ui.AdaptiveAppShell
import io.ofvpn.android.ui.OfVpnViewModel
import io.ofvpn.android.ui.i18n.LocalOfVpnStrings
import io.ofvpn.android.ui.i18n.resolveStrings
import io.ofvpn.android.ui.theme.OfVpnTheme
import io.ofvpn.android.vpn.OfVpnService
import kotlinx.coroutines.launch
import java.io.File

class MainActivity : ComponentActivity() {
    private lateinit var viewModel: OfVpnViewModel
    private val clashApi = ClashApiClient(secret = OfVpnMobileBridge.sessionClashSecret)
    private val subscriptionClient = SubscriptionClient()

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startTunnelService()
        }
    }

    @OptIn(ExperimentalMaterial3WindowSizeClassApi::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        OfVpnMobileBridge.ensureLoaded()
        viewModel = OfVpnViewModelHolder.getOrCreate(applicationContext)

        lifecycleScope.launch {
            OfVpnService.runningState.collect { running ->
                viewModel.syncRunningState(running)
            }
        }
        lifecycleScope.launch {
            OfVpnService.logEvents.collect { entry ->
                viewModel.appendLog(entry)
            }
        }
        lifecycleScope.launch {
            val apps = InstalledAppScanner.scanApps(applicationContext)
            viewModel.setInstalledApps(apps)
        }

        enableEdgeToEdge()
        setContent {
            val windowSizeClass = calculateWindowSizeClass(this)
            val uiState by viewModel.state.collectAsState()
            val strings = remember(uiState.languagePreference) {
                resolveStrings(uiState.languagePreference)
            }
            val darkTheme = when (uiState.themePreference) {
                ThemePreference.System -> isSystemInDarkTheme()
                ThemePreference.Light -> false
                ThemePreference.Dark -> true
            }
            OfVpnTheme(darkTheme = darkTheme) {
                CompositionLocalProvider(LocalOfVpnStrings provides strings) {
                    AdaptiveAppShell(
                        windowSizeClass = windowSizeClass,
                        state = uiState,
                        onToggleConnection = { toggleVpn() },
                        onSelectMode = { mode ->
                            viewModel.selectRoutingMode(mode)
                            if (viewModel.state.value.connected) startTunnelService()
                        },
                        onSelectNode = { name ->
                            viewModel.selectNode(name)
                            if (uiState.connected) {
                                lifecycleScope.launch { clashApi.selectProxy(nodeTag = name) }
                            }
                        },
                        onRunSpeedTest = {
                            viewModel.setTestingLatency(true)
                            lifecycleScope.launch {
                                val delays = viewModel.state.value.nodes.associate { node ->
                                    node.name to (clashApi.probeDelay(node.name) ?: node.latencyMs)
                                }
                                viewModel.applyLatencyResults(delays)
                            }
                        },
                        onAddSubscription = { name, urlOrPayload ->
                            importSubscription(
                                name = name,
                                urlOrPayload = urlOrPayload,
                                existingId = null,
                                defaultName = strings.subDefaultName,
                                updatedLabel = strings.subJustSynced,
                            )
                        },
                        onRefreshSubscription = { sub ->
                            refreshSubscription(sub, strings.subDefaultName, strings.subJustSynced)
                        },
                        onToggleAppBypass = { pkg ->
                            viewModel.toggleAppBypass(pkg)
                            if (viewModel.state.value.connected) startTunnelService()
                        },
                        onToggleAppFailClosed = { pkg ->
                            viewModel.toggleAppFailClosed(pkg)
                            if (viewModel.state.value.connected) startTunnelService()
                        },
                        onAddPerAppRule = { pkg, label ->
                            viewModel.upsertPerAppRule(pkg, label, outbound = "direct", failClosed = false)
                            if (viewModel.state.value.connected) startTunnelService()
                        },
                        onRemovePerAppRule = { pkg ->
                            viewModel.removePerAppRule(pkg)
                            if (viewModel.state.value.connected) startTunnelService()
                        },
                        onSelectTheme = { viewModel.setThemePreference(it) },
                        onSelectLanguage = { viewModel.setLanguagePreference(it) },
                        onToggleIpv6 = { enabled ->
                            viewModel.setIpv6Enabled(enabled)
                            if (viewModel.state.value.connected) startTunnelService()
                        },
                        onClearLogs = { viewModel.clearLogs() },
                    )
                }
            }
        }
    }

    private fun refreshSubscription(sub: SubscriptionSource, defaultName: String, updatedLabel: String) {
        importSubscription(
            name = sub.name,
            urlOrPayload = sub.url,
            existingId = sub.id,
            defaultName = defaultName,
            updatedLabel = updatedLabel,
        )
    }

    private fun importSubscription(
        name: String,
        urlOrPayload: String,
        existingId: String?,
        defaultName: String,
        updatedLabel: String,
    ) {
        val trimmed = urlOrPayload.trim()
        if (trimmed.isEmpty()) return
        viewModel.setImportingSubscription(true, error = null)
        lifecycleScope.launch {
            subscriptionClient.fetchAndParse(trimmed)
                .onSuccess { result ->
                    viewModel.applyImportedSubscription(
                        name = name,
                        url = trimmed,
                        result = result,
                        existingId = existingId,
                        defaultName = defaultName,
                        updatedLabel = updatedLabel,
                    )
                    if (viewModel.state.value.connected) {
                        startTunnelService()
                    }
                }
                .onFailure { err ->
                    val message = err.message ?: "Subscription sync failed"
                    viewModel.setImportingSubscription(false, error = message)
                    viewModel.appendLog("ERROR", "Subscription sync failed: $message")
                }
        }
    }

    private fun startTunnelService() {
        val s = viewModel.state.value
        val strings = resolveStrings(s.languagePreference)
        val statusText = "${strings.connected} · ${strings.routingModeLabel(s.routingMode)}"
        val rulesDir = File(filesDir, "rules").apply { mkdirs() }.absolutePath
        val cacheFile = File(cacheDir, "sing-box-cache.db").absolutePath
        val compiled = viewModel.compileCurrentTunConfig(rulesDir = rulesDir, cacheFile = cacheFile)
        if (compiled.usedNativeCore) {
            viewModel.appendLog("INFO", "Compiled sing-box 1.14.10 config via ofvpn-mobile JNI")
        } else if (compiled.error != null) {
            viewModel.appendLog("WARN", "Native config fallback: ${compiled.error}")
        }
        OfVpnService.start(
            context = this,
            excludePackages = s.excludePackages,
            mtu = s.tunMtu,
            ipv6 = s.ipv6Enabled,
            configJson = compiled.configJson,
            statusText = statusText,
        )
        viewModel.setConnected(true)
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
            startTunnelService()
        }
    }
}

private object OfVpnViewModelHolder {
    @Volatile
    private var instance: OfVpnViewModel? = null

    fun getOrCreate(appContext: android.content.Context): OfVpnViewModel {
        return instance ?: synchronized(this) {
            instance ?: OfVpnViewModel(
                OfVpnStore(File(appContext.filesDir, "ofvpn-state.json"))
            ).also { instance = it }
        }
    }
}
