package io.ofvpn.android

import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.windowsizeclass.ExperimentalMaterial3WindowSizeClassApi
import androidx.compose.material3.windowsizeclass.calculateWindowSizeClass
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import io.ofvpn.android.ui.AdaptiveAppShell
import io.ofvpn.android.ui.theme.OfVpnTheme
import io.ofvpn.android.vpn.OfVpnService

class MainActivity : ComponentActivity() {
    private var connected by mutableStateOf(false)

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            OfVpnService.start(this)
            connected = true
        }
    }

    @OptIn(ExperimentalMaterial3WindowSizeClassApi::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val windowSizeClass = calculateWindowSizeClass(this)
            OfVpnTheme {
                AdaptiveAppShell(
                    windowSizeClass = windowSizeClass,
                    connected = connected,
                    onToggleConnection = { toggleVpn() },
                )
            }
        }
    }

    private fun toggleVpn() {
        if (connected) {
            OfVpnService.stop(this)
            connected = false
            return
        }
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            vpnPermissionLauncher.launch(prepare)
        } else {
            OfVpnService.start(this)
            connected = true
        }
    }
}
