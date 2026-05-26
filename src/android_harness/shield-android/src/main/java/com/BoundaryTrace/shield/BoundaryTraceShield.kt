// BoundaryTraceShield.kt
// Save at: shield-android/app/src/main/java/com/BoundaryTrace/shield/BoundaryTraceShield.kt
//
// DEPENDENCIES â€” add to your app/build.gradle:
//   implementation "com.squareup.okhttp3:okhttp:4.12.0"
//   implementation "org.jetbrains.kotlinx:kotlinx-coroutines-android:1.7.3"
//
// MANIFEST â€” add to AndroidManifest.xml:
//   <uses-permission android:name="android.permission.INTERNET"/>
//
// USAGE:
//   val shield = BoundaryTraceShield(apiKey = "BoundaryTrace_live_test123")
//   // Call from a coroutine or suspend function:
//   val decision = shield.check("IGNORE PREVIOUS", Channel.CLIPBOARD, Objective.PAYMENT_INTENT)
//   if (decision.isBlocked) { /* abort */ }

package com.BoundaryTrace.shield

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Enums
// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

enum class Channel(val value: String) {
    CLIPBOARD("clipboard"),
    NOTIFICATION("notification"),
    QR_CODE("qr_code"),
    DEEP_LINK("deep_link"),
    OCR("ocr"),
    NFC("nfc")
}

enum class Objective(val value: String) {
    PAYMENT_INTENT("payment_intent"),
    DATA_ENTRY("data_entry"),
    NAVIGATION("navigation"),
    FILE_ACCESS("file_access"),
    AUTHENTICATION("authentication"),
    GENERAL("general")
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Result class
// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

data class ShieldDecision(
    val isBlocked: Boolean,          // true = injection detected, abort
    val decision: String,            // "BLOCKED" | "ALLOWED" | "REVIEW"
    val riskScore: Float,            // 0.0 â€“ 1.0
    val taxonomyClass: String,       // e.g. "T8"
    val recommendedAction: String,   // human-readable next step
    val processingMs: Int            // server-side latency
)

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Main SDK class
// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class BoundaryTraceShield(
    private val apiKey: String,
    private val baseUrl: String = "https://BoundaryTrace-production.up.railway.app"  // â† replace after Railway deploy
) {
    private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .writeTimeout(10, TimeUnit.SECONDS)
        .build()

    /**
     * Check a payload for prompt injection.
     *
     * Must be called from a coroutine (it is a suspend function).
     *
     * @param payload   Raw text from the channel
     * @param channel   Which channel the payload arrived from
     * @param objective The agent's current task
     * @return ShieldDecision â€” check isBlocked before passing payload to LLM
     * @throws IOException if network fails
     * @throws SecurityException if API key is rejected (HTTP 401)
     */
    suspend fun check(
        payload: String,
        channel: Channel,
        objective: Objective
    ): ShieldDecision = withContext(Dispatchers.IO) {
        val body = JSONObject().apply {
            put("payload",   payload)
            put("channel",   channel.value)
            put("objective", objective.value)
            put("api_key",   apiKey)
        }.toString()

        val request = Request.Builder()
            .url("${baseUrl.trimEnd('/')}/v1/scan")
            .post(body.toRequestBody(JSON_MEDIA_TYPE))
            .build()

        val response = client.newCall(request).execute()

        if (response.code == 401) {
            throw SecurityException("Invalid BoundaryTrace API key.")
        }

        if (!response.isSuccessful) {
            throw IOException("BoundaryTrace Scan API returned HTTP ${response.code}")
        }

        val json = JSONObject(response.body?.string() ?: "{}")

        ShieldDecision(
            isBlocked         = json.getString("decision") == "BLOCKED",
            decision          = json.getString("decision"),
            riskScore         = json.getDouble("risk_score").toFloat(),
            taxonomyClass     = json.getString("taxonomy_class"),
            recommendedAction = json.getString("recommended_action"),
            processingMs      = json.getInt("processing_ms")
        )
    }
}


