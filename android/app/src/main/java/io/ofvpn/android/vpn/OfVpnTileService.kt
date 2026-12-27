package io.ofvpn.android.vpn

import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import io.ofvpn.android.ui.i18n.LanguagePreference
import io.ofvpn.android.ui.i18n.resolveStrings

/**
 * Android Quick Settings tile for one-tap connect/disconnect from the notification shade.
 */
class OfVpnTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        syncTileState(OfVpnService.isRunning.get())
    }

    override fun onClick() {
        val tile = qsTile ?: return
        val nextActive = tile.state != Tile.STATE_ACTIVE
        if (nextActive) {
            OfVpnService.start(this)
        } else {
            OfVpnService.stop(this)
        }
        syncTileState(nextActive)
    }

    private fun syncTileState(active: Boolean) {
        val tile = qsTile ?: return
        val strings = resolveStrings(LanguagePreference.System)
        tile.label = "ofVPN"
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (active) strings.connected else strings.disconnected
        }
        tile.updateTile()
    }
}
