package com.nightjar.atak

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject

/**
 * Minimal OkHttp client that calls the Phase 0 validation endpoint.
 *
 * Same contract as clients/phase0-map/index.html.
 * Loopback only. Never used for approval or execution.
 */
class NightjarValidationClient(
    private val baseUrl: String = "http://127.0.0.1:8000"
) {
    private val client = OkHttpClient()
    private val json = "application/json; charset=utf-8".toMediaType()

    fun validate(missionJson: String): String {
        val body = missionJson.toRequestBody(json)
        val request = Request.Builder()
            .url("$baseUrl/v1/missions/validate")
            .post(body)
            .build()

        client.newCall(request).execute().use { response ->
            return response.body?.string() ?: "{}"
        }
    }
}
