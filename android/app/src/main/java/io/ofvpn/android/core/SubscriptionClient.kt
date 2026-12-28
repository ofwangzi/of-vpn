package io.ofvpn.android.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.HttpURLConnection
import java.net.URL

data class SubscriptionImportResult(
    val format: String,
    val nodes: List<MobileNodeSummary>,
    val rawNodesJson: String,
    val warnings: List<String>,
    val policyGroups: List<PolicyGroup> = emptyList(),
)

/**
 * Fetches HTTP(S) subscription URLs or parses pasted share links / Clash YAML / Base64
 * via the Rust `ofvpn-mobile` JNI bridge (`ofvpn-core::subscription::parse_any`).
 */
class SubscriptionClient(
    private val parseNative: (String) -> String = { body -> OfVpnMobileBridge.parseSubscription(body) },
) {
    private val json = Json { ignoreUnknownKeys = true }

    suspend fun fetchAndParse(urlOrPayload: String): Result<SubscriptionImportResult> =
        withContext(Dispatchers.IO) {
            runCatching {
                val trimmed = urlOrPayload.trim()
                require(trimmed.isNotEmpty()) { "Subscription URL or content is empty" }
                val rawBody = if (trimmed.startsWith("http://", ignoreCase = true) ||
                    trimmed.startsWith("https://", ignoreCase = true)
                ) {
                    fetchHttp(trimmed)
                } else {
                    trimmed
                }
                parseBridgeEnvelope(parseNative(rawBody)).getOrThrow()
            }
        }

    fun parseBridgeEnvelope(envelopeJson: String): Result<SubscriptionImportResult> = runCatching {
        val root = json.parseToJsonElement(envelopeJson).jsonObject
        val ok = root["ok"]?.jsonPrimitive?.booleanOrNull ?: false
        if (!ok) {
            val err = root["error"]?.jsonPrimitive?.contentOrNull ?: "Subscription parse failed"
            error(err)
        }
        val data = root["data"]?.jsonObject ?: error("Missing data object in subscription response")
        val format = data["format"]?.jsonPrimitive?.contentOrNull ?: "links"
        val rawNodesArray = data["nodes"]?.jsonArray ?: error("Missing nodes array")
        val summariesArray = data["summaries"]?.jsonArray ?: error("Missing summaries array")
        val warnings = data["warnings"]?.jsonArray
            ?.mapNotNull { it.jsonPrimitive.contentOrNull }
            ?: emptyList()

        val nodes = summariesArray.mapNotNull { elem ->
            val obj = elem.jsonObject
            val name = obj["name"]?.jsonPrimitive?.contentOrNull ?: return@mapNotNull null
            val protocol = obj["protocol"]?.jsonPrimitive?.contentOrNull ?: "proxy"
            val server = obj["server"]?.jsonPrimitive?.contentOrNull ?: ""
            val port = obj["port"]?.jsonPrimitive?.intOrNull ?: 443
            MobileNodeSummary(
                name = name,
                protocol = protocol,
                server = server,
                port = port,
                city = obj["city"]?.jsonPrimitive?.contentOrNull,
                lat = obj["lat"]?.jsonPrimitive?.doubleOrNull,
                lon = obj["lon"]?.jsonPrimitive?.doubleOrNull,
                insecure = obj["insecure"]?.jsonPrimitive?.booleanOrNull ?: false,
                latencyMs = null,
            )
        }
        require(nodes.isNotEmpty()) { "No valid proxy lines found in subscription" }
        val policyGroups = data["policyGroups"]?.jsonArray
            ?.mapNotNull { elem ->
                val obj = runCatching { elem.jsonObject }.getOrNull() ?: return@mapNotNull null
                val id = obj["id"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
                PolicyGroup(
                    id = id,
                    name = obj["name"]?.jsonPrimitive?.contentOrNull ?: id,
                    type = obj["type"]?.jsonPrimitive?.contentOrNull ?: "fallback",
                    members = obj["members"]?.jsonArray
                        ?.mapNotNull { it.jsonPrimitive.contentOrNull }
                        ?: emptyList(),
                    sourceSubscription = obj["sourceSubscription"]?.jsonPrimitive?.contentOrNull,
                    manualMember = obj["manualMember"]?.jsonPrimitive?.contentOrNull,
                    failClosed = obj["failClosed"]?.jsonPrimitive?.booleanOrNull ?: false,
                )
            }
            ?: emptyList()
        SubscriptionImportResult(
            format = format,
            nodes = nodes,
            rawNodesJson = rawNodesArray.toString(),
            warnings = warnings,
            policyGroups = policyGroups,
        )
    }

    private fun fetchHttp(urlStr: String): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 15_000
            readTimeout = 15_000
            instanceFollowRedirects = true
            setRequestProperty(
                "User-Agent",
                "ofvpn/0.5.1 (Android; sing-box ${OfVpnMobileBridge.PINNED_SING_BOX_VERSION})",
            )
            setRequestProperty("Accept", "*/*")
        }
        try {
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val body = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            if (code !in 200..299) {
                error("HTTP $code while fetching subscription")
            }
            if (body.isBlank()) {
                error("Subscription endpoint returned an empty body")
            }
            return body
        } finally {
            conn.disconnect()
        }
    }
}
