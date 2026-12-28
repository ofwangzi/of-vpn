package io.ofvpn.android.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

data class ConfigCompileResult(
    val configJson: String,
    val usedNativeCore: Boolean,
    val warnings: List<String> = emptyList(),
    val error: String? = null,
)

/**
 * Native JNI bridge to `crates/ofvpn-mobile` (`libofvpn_mobile.so`).
 * Provides 100% parity with desktop `ofvpn-core` for subscription parsing and
 * pinned `sing-box 1.14.10` Android TUN config generation.
 */
object OfVpnMobileBridge {
    const val PINNED_SING_BOX_VERSION = "1.14.10"
    val sessionClashSecret: String = java.util.UUID.randomUUID().toString().replace("-", "")
    private val json = Json { ignoreUnknownKeys = true }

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
     * Builds the exact `AndroidConfigRequest` JSON expected by `crates/ofvpn-mobile`,
     * compiles it through `libofvpn_mobile.so` when a real subscription payload is present,
     * and gracefully falls back to a safe baseline TUN config for demo mode or JVM tests.
     */
    fun compileTunConfigJson(
        rawNodesJson: String?,
        rulesDir: String,
        cacheFile: String?,
        routingMode: RoutingMode,
        selectedNode: String?,
        excludePackages: List<String>,
        perAppRules: List<PerAppSplitRule>,
        policyGroups: List<PolicyGroup> = emptyList(),
        mtu: Int,
        ipv6: Boolean,
        nativeCompiler: (String) -> String = { req -> buildAndroidConfig(req) },
    ): ConfigCompileResult {
        val safeMtu = mtu.coerceIn(1280, 9000)
        if (!rawNodesJson.isNullOrBlank()) {
            val requestJson = buildAndroidConfigRequestJson(
                rawNodesJson = rawNodesJson,
                rulesDir = rulesDir,
                cacheFile = cacheFile,
                routingMode = routingMode,
                selectedNode = selectedNode,
                excludePackages = excludePackages,
                perAppRules = perAppRules,
                policyGroups = policyGroups,
                mtu = safeMtu,
                ipv6 = ipv6,
            )
            val parsed = runCatching {
                val envelope = json.parseToJsonElement(nativeCompiler(requestJson)).jsonObject
                val ok = envelope["ok"]?.jsonPrimitive?.booleanOrNull ?: false
                if (!ok) {
                    val err = envelope["error"]?.jsonPrimitive?.contentOrNull ?: "native config error"
                    return@runCatching ConfigCompileResult(
                        configJson = buildFallbackTunConfigJson(excludePackages, perAppRules, routingMode, safeMtu, ipv6),
                        usedNativeCore = false,
                        error = err,
                    )
                }
                val data = envelope["data"]?.jsonObject ?: error("missing data")
                val configObj = data["config"]?.jsonObject ?: error("missing config")
                val warnings = data["warnings"]?.jsonArray
                    ?.mapNotNull { it.jsonPrimitive.contentOrNull }
                    ?: emptyList()
                ConfigCompileResult(
                    configJson = configObj.toString(),
                    usedNativeCore = true,
                    warnings = warnings,
                )
            }.getOrElse { err ->
                ConfigCompileResult(
                    configJson = buildFallbackTunConfigJson(excludePackages, perAppRules, routingMode, safeMtu, ipv6),
                    usedNativeCore = false,
                    error = err.message ?: "native config parse failure",
                )
            }
            if (parsed.usedNativeCore || parsed.error != null) {
                return parsed
            }
        }

        return ConfigCompileResult(
            configJson = buildFallbackTunConfigJson(excludePackages, perAppRules, routingMode, safeMtu, ipv6),
            usedNativeCore = false,
        )
    }

    fun buildAndroidConfigRequestJson(
        rawNodesJson: String,
        rulesDir: String,
        cacheFile: String?,
        routingMode: RoutingMode,
        selectedNode: String?,
        excludePackages: List<String>,
        perAppRules: List<PerAppSplitRule>,
        policyGroups: List<PolicyGroup> = emptyList(),
        mtu: Int,
        ipv6: Boolean,
    ): String {
        val nodesElement = json.parseToJsonElement(rawNodesJson)
        val modeWire = when (routingMode) {
            RoutingMode.Rule -> "rule"
            RoutingMode.Global -> "global"
            RoutingMode.Direct -> "direct"
        }
        val request = buildJsonObject {
            put("nodes", nodesElement)
            put("rulesDir", rulesDir)
            if (!cacheFile.isNullOrBlank()) put("cacheFile", cacheFile)
            put("clashListen", "127.0.0.1:9090")
            put("clashSecret", sessionClashSecret)
            put("routingMode", modeWire)
            if (!selectedNode.isNullOrBlank()) put("selectedNode", selectedNode)
            put("excludePackages", buildJsonArray {
                excludePackages.distinct().forEach { add(JsonPrimitive(it)) }
            })
            put("includePackages", buildJsonArray {})
            put("perAppRules", buildJsonArray {
                perAppRules.forEach { rule ->
                    add(buildJsonObject {
                        put("packageName", rule.packageName)
                        put("outbound", rule.outbound)
                        put("failClosed", rule.failClosed)
                    })
                }
            })
            put("policyGroups", buildJsonArray {
                policyGroups.forEach { group ->
                    add(buildJsonObject {
                        put("id", group.id)
                        put("name", group.name)
                        put("type", group.type)
                        put("members", buildJsonArray { group.members.forEach { add(JsonPrimitive(it)) } })
                        group.sourceSubscription?.let { put("sourceSubscription", it) }
                        group.manualMember?.let { put("manualMember", it) }
                        put("failClosed", group.failClosed)
                    })
                }
            })
            put("ipv6", ipv6)
            put("fakeip", true)
            put("tunMtu", mtu.coerceIn(1280, 9000))
        }
        return request.toString()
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
