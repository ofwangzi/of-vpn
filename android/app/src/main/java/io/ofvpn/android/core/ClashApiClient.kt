package io.ofvpn.android.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/**
 * Lightweight Clash API client talking to local libbox (`127.0.0.1:9090`) for
 * non-disruptive live node switching and URL-test latency probing.
 */
class ClashApiClient(
    private val baseUrl: String = "http://127.0.0.1:9090",
    private val secret: String = "",
) {
    private val json = Json { ignoreUnknownKeys = true }

    suspend fun probeDelay(
        nodeTag: String,
        testUrl: String = "https://www.gstatic.com/generate_204",
        timeoutMs: Int = 3500,
    ): Int? = withContext(Dispatchers.IO) {
        runCatching {
            val encodedTag = URLEncoder.encode(nodeTag, "UTF-8")
            val encodedUrl = URLEncoder.encode(testUrl, "UTF-8")
            val conn = (URL("$baseUrl/proxies/$encodedTag/delay?timeout=$timeoutMs&url=$encodedUrl")
                .openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs + 500
                if (secret.isNotBlank()) {
                    setRequestProperty("Authorization", "Bearer $secret")
                }
            }
            try {
                if (conn.responseCode in 200..299) {
                    val body = conn.inputStream.bufferedReader().readText()
                    json.parseToJsonElement(body).jsonObject["delay"]?.jsonPrimitive?.intOrNull
                } else {
                    null
                }
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }

    suspend fun selectProxy(groupTag: String = "proxy", nodeTag: String): Boolean =
        withContext(Dispatchers.IO) {
            runCatching {
                val encodedGroup = URLEncoder.encode(groupTag, "UTF-8")
                val conn = (URL("$baseUrl/proxies/$encodedGroup")
                    .openConnection() as HttpURLConnection).apply {
                    requestMethod = "PUT"
                    doOutput = true
                    connectTimeout = 2000
                    readTimeout = 2000
                    setRequestProperty("Content-Type", "application/json")
                    if (secret.isNotBlank()) {
                        setRequestProperty("Authorization", "Bearer $secret")
                    }
                }
                try {
                    val escaped = nodeTag.replace("\\", "\\\\").replace("\"", "\\\"")
                    conn.outputStream.use { it.write("""{"name":"$escaped"}""".toByteArray()) }
                    conn.responseCode in 200..299
                } finally {
                    conn.disconnect()
                }
            }.getOrDefault(false)
        }
}
