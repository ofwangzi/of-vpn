package io.ofvpn.android.core

/**
 * Native bridge to `crates/ofvpn-mobile` (`libofvpn_mobile.so`).
 * Provides 100% parity with desktop `ofvpn-core` for subscription parsing & sing-box config generation.
 */
object OfVpnMobileBridge {
    @Volatile
    private var loaded: Boolean = false

    fun ensureLoaded(): Boolean {
        if (loaded) return true
        return runCatching {
            System.loadLibrary("ofvpn_mobile")
            loaded = true
            true
        }.getOrDefault(false)
    }

    external fun parseSubscriptionJson(body: String): String
    external fun generateAndroidConfigJson(requestJson: String): String
}
