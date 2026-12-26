package io.ofvpn.android.vpn

import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * Android Quick Settings tile for one-tap connect/disconnect from the notification shade.
 */
class OfVpnTileService : TileService() {
    override fun onClick() {
        val tile = qsTile ?: return
        val nextActive = tile.state != Tile.STATE_ACTIVE
        if (nextActive) {
            OfVpnService.start(this)
            tile.state = Tile.STATE_ACTIVE
        } else {
            OfVpnService.stop(this)
            tile.state = Tile.STATE_INACTIVE
        }
        tile.updateTile()
    }
}
