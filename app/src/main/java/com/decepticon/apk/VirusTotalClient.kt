// Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.
// Created with Claude. Design by ChatGPT.
package com.decepticon.apk

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

internal object VirusTotalClient {
    fun lookupSha256(sha256: String, apiKey: String): ReputationResult {
        require(sha256.matches(Regex("[a-fA-F0-9]{64}"))) { "Invalid SHA-256 hash." }
        require(apiKey.isNotBlank()) { "Enter a VirusTotal API key to run this optional lookup." }

        val connection = URL("https://www.virustotal.com/api/v3/files/$sha256")
            .openConnection() as HttpURLConnection
        try {
            connection.requestMethod = "GET"
            connection.connectTimeout = 10_000
            connection.readTimeout = 20_000
            connection.useCaches = false
            connection.instanceFollowRedirects = false
            connection.setRequestProperty("x-apikey", apiKey.trim())
            connection.setRequestProperty("Accept", "application/json")
            return when (connection.responseCode) {
                HttpURLConnection.HTTP_OK -> {
                    val json = connection.inputStream.bufferedReader().use { it.readText() }
                    val attributes = JSONObject(json).getJSONObject("data").getJSONObject("attributes")
                    val stats = attributes
                        .getJSONObject("last_analysis_stats")
                    var totalEngines = 0
                    val keys = stats.keys()
                    while (keys.hasNext()) totalEngines += stats.optInt(keys.next())
                    val detections = mutableListOf<Pair<String, String>>()
                    val results = attributes.optJSONObject("last_analysis_results")
                    if (results != null) {
                        val engines = results.keys()
                        while (engines.hasNext() && detections.size < 20) {
                            val engine = engines.next()
                            val result = results.optJSONObject(engine) ?: continue
                            val category = result.optString("category")
                            if (category == "malicious" || category == "suspicious") {
                                detections += engine.take(80) to result.optString("result", "Detection").take(160)
                            }
                        }
                    }
                    ReputationResult.Found(
                        malicious = stats.optInt("malicious"),
                        suspicious = stats.optInt("suspicious"),
                        harmless = stats.optInt("harmless"),
                        undetected = stats.optInt("undetected"),
                        totalEngines = totalEngines,
                        detections = detections
                    )
                }
                HttpURLConnection.HTTP_NOT_FOUND -> ReputationResult.NoRecord
                HttpURLConnection.HTTP_UNAUTHORIZED, HttpURLConnection.HTTP_FORBIDDEN ->
                    ReputationResult.ServiceError("VirusTotal rejected this API key or the key lacks lookup access.")
                HttpURLConnection.HTTP_TOO_MANY_REQUESTS ->
                    ReputationResult.ServiceError("VirusTotal rate limit reached. Try again later.")
                else -> ReputationResult.ServiceError("VirusTotal returned HTTP ${connection.responseCode}.")
            }
        } catch (error: java.io.IOException) {
            return ReputationResult.ServiceError(error.message ?: "Network lookup failed.")
        } catch (error: org.json.JSONException) {
            return ReputationResult.ServiceError("VirusTotal returned an unreadable response.")
        } finally {
            connection.disconnect()
        }
    }
}
