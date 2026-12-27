package io.ofvpn.android.core

import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.put

/**
 * Native JNI bridge to `crates/ofvpn-mobile` (`libofvpn_mobile.so`).
 * Provides 100% parity with desktop `ofvpn-core` for subscription parsing and
 * pinned `sing-box 1.14.10` Android TUN config generation.
 */
object OfVpnMobileBridge {
    const val PINNED_SING_BOX_VERSION = "1.14.10"

    @Volatile
    private var loaded: Boolean = false

    @Volatile
    private var loadAttempted: Boolean = false

    fun ensureLoaded(): Boolean {
        if (loaded) return true
        if (loadAttempted) return false
        loadAttempted = true
        return runCatching {
            System.loadLibrary("ofvpn_mobile")
            loaded = true
            true
        }.getOrDefault(false)
    }

    fun isNativeLoaded(): Boolean = loaded

    private external fun parseSubscriptionNative(body: String): String
    private external fun buildAndroidConfigNative(requestJson: String): String
    private external fun mobileVersionNative(): String

    fun parseSubscription(body: String): String {
        if (ensureLoaded()) {
            return parseSubscriptionNative(body)
        }
        return """{"ok":false,"error":"ofvpn_mobile native library unavailable on host JVM"}"""
    }

    fun buildAndroidConfig(requestJson: String): String {
        if (ensureLoaded()) {
            return buildAndroidConfigNative(requestJson)
        }
        return """{"ok":false,"error":"ofvpn_mobile native library unavailable on host JVM"}"""
    }

    fun mobileVersion(): String {
        if (ensureLoaded()) {
            return mobileVersionNative()
        }
        return """{"ok":true,"data":{"crateVersion":"0.5.1","coreVersion":"$PINNED_SING_BOX_VERSION","singBoxVersion":"$PINNED_SING_BOX_VERSION","fallback":true}}"""
    }

    /**
     * Builds a baseline Android `sing-box 1.14.10` TUN config JSON for `OfVpnService` when
     * no full subscription payload has been compiled through `ofvpn-mobile` yet.
     */
    fun buildFallbackTunConfigJson(
        excludePackages: List<String>,
        perAppRules: List<PerAppSplitRule>,
        routingMode: RoutingMode,
        mtu: Int,
        ipv6: Boolean,
    ): String {
        val safeMtu = mtu.coerceIn(1280, 9000)
        val addresses = buildJsonArray {
            add(JsonPrimitive("172.19.0.1/30"))
            if (ipv6) add(JsonPrimitive("fdfe:dcba:9876::1/126"))
        }
        val rules = buildJsonArray {
            add(buildJsonObject {
                put("protocol", "dns")
                put("action", "hijack-dns")
            })
            perAppRules.forEach { rule ->
                if (rule.outbound == "direct") {
                    add(buildJsonObject {
                        put("package_name", buildJsonArray { add(JsonPrimitive(rule.packageName)) })
                        put("outbound", "direct")
                    })
                } else if (rule.failClosed && rule.outbound != "proxy") {
                    add(buildJsonObject {
                        put("package_name", buildJsonArray { add(JsonPrimitive(rule.packageName)) })
                        put("action", "reject")
                    })
                }
            }
        }
        val finalOutbound = if (routingMode == RoutingMode.Direct) "direct" else "direct"
        val config = buildJsonObject {
            put("log", buildJsonObject {
                put("level", "info")
                put("timestamp", true)
            })
            put("dns", buildJsonObject {
                put("servers", buildJsonArray {
                    add(buildJsonObject {
                        put("tag", "local")
                        put("type", "local")
                    })
                })
                put("final", "local")
            })
            put("inbounds", buildJsonArray {
                add(buildJsonObject {
                    put("type", "tun")
                    put("tag", "tun-in")
                    put("mtu", safeMtu)
                    put("address", addresses)
                    put("auto_route", true)
                    put("strict_route", true)
                    put("stack", "gvisor")
                    if (excludePackages.isNotEmpty()) {
                        put("exclude_package", buildJsonArray {
                            excludePackages.distinct().forEach { pkg ->
                                add(JsonPrimitive(pkg))
                            }
                        })
                    }
                })
            })
            put("outbounds", buildJsonArray {
                add(buildJsonObject {
                    put("type", "direct")
                    put("tag", "direct")
                })
            })
            put("route", buildJsonObject {
                put("rules", rules)
                put("final", finalOutbound)
                put("auto_detect_interface", true)
            })
        }
        return config.toString()
    }
}
