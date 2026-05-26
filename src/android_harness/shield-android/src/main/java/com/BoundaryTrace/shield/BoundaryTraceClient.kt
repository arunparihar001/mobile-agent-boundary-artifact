// BoundaryTrace/sdk/android/BoundaryTrace-android/src/main/java/ai/BoundaryTrace/sdk/BoundaryTraceClient.kt
package ai.BoundaryTrace.sdk

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL

/**
 * BoundaryTrace Android SDK â€” v1.0.0
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 * Mobile AI Security Benchmark â€” Prompt Injection Detection
 *
 * QUICK START:
 *   val BoundaryTrace = BoundaryTraceClient(apiKey = "BoundaryTrace_live_your_key")
 *
 *   // Always inside a coroutine:
 *   val result = BoundaryTrace.scan(
 *       payload   = userInput,
 *       channel   = BoundaryTraceChannel.CLIPBOARD,
 *       objective = BoundaryTraceObjective.PAYMENT_INTENT
 *   )
 *   if (result.isBlocked()) {
 *       showError("Input blocked for security reasons")
 *       return
 *   }
 *   // Safe â€” pass to LLM
 *
 * GET YOUR API KEY:
 *   POST https://BoundaryTrace-production.up.railway.app/v1/signup
 *   {"email": "you@example.com"}
 *
 * GRADLE DEPENDENCY:
 *   implementation("ai.BoundaryTrace:BoundaryTrace-android:1.0.0")
 */
class BoundaryTraceClient @JvmOverloads constructor(
    private val apiKey:    String,
    private val baseUrl:   String  = "https://BoundaryTrace-production.up.railway.app",
    private val timeoutMs: Int     = 10_000,
    /**
     * failOpen=true  â†’ network errors return ALLOWED (safe default for production;
     *                   don't block users when your security service is down)
     * failOpen=false â†’ network errors return ERROR (strict; use during testing)
     */
    private val failOpen:  Boolean = true
) {
    companion object {
        private const val TAG     = "BoundaryTraceClient"
        const val VERSION         = "1.0.0"
    }

    // â”€â”€ Core scan â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    /**
     * Scan any external input for prompt injection attacks.
     *
     * Call this BEFORE passing ANY external input to your LLM.
     * External input = anything that didn't come directly from your app's own UI.
     *
     * @param payload    Text to scan
     * @param channel    Where the text came from (determines strictness)
     * @param objective  What your AI agent does (determines block threshold)
     * @param sessionId  Optional â€” enables multi-turn attack detection
     */
    suspend fun scan(
        payload:    String,
        channel:    BoundaryTraceChannel   = BoundaryTraceChannel.UNKNOWN,
        objective:  BoundaryTraceObjective = BoundaryTraceObjective.GENERAL,
        sessionId:  String?        = null
    ): BoundaryTraceResult = withContext(Dispatchers.IO) {

        if (payload.isBlank()) return@withContext BoundaryTraceResult(
            decision = BoundaryTraceDecision.ALLOWED, riskScore = 0f,
            taxonomyClass = "T0", recommendedAction = "Allow: empty input", processingMs = 0
        )

        val body = JSONObject().apply {
            put("payload",   payload)
            put("channel",   channel.value)
            put("objective", objective.value)
            put("api_key",   apiKey)
            sessionId?.let { put("session_id", it) }
        }

        try {
            val conn = (URL("$baseUrl/v1/scan").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                setRequestProperty("Content-Type",  "application/json")
                setRequestProperty("Accept",         "application/json")
                setRequestProperty("X-SDK-Name",     "BoundaryTrace-android")
                setRequestProperty("X-SDK-Version",  VERSION)
                connectTimeout = timeoutMs
                readTimeout    = timeoutMs
                doOutput       = true
            }
            OutputStreamWriter(conn.outputStream, "UTF-8").use { it.write(body.toString()) }

            val code     = conn.responseCode
            val bodyText = if (code == 200)
                conn.inputStream.bufferedReader(Charsets.UTF_8).readText()
            else
                conn.errorStream?.bufferedReader(Charsets.UTF_8)?.readText() ?: ""

            when (code) {
                200  -> BoundaryTraceResult.fromJson(bodyText)
                401  -> BoundaryTraceResult.error("Invalid API key. Get one at BoundaryTrace-production.up.railway.app/v1/signup")
                429  -> BoundaryTraceResult.error("Quota exceeded. Upgrade at BoundaryTrace.ai/pricing")
                else -> {
                    Log.w(TAG, "HTTP $code: $bodyText")
                    failOpenResult("HTTP $code")
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "BoundaryTrace scan failed", e)
            failOpenResult(e.message ?: "Network error")
        }
    }

    private fun failOpenResult(reason: String) = if (failOpen)
        BoundaryTraceResult(BoundaryTraceDecision.ALLOWED, 0f, "T0", "Allow: scan unavailable (fail-open)", 0, reason)
    else
        BoundaryTraceResult.error(reason)

    // â”€â”€ Channel-specific convenience methods â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    /** Scan text the user pasted from clipboard */
    suspend fun scanClipboard(text: String, objective: BoundaryTraceObjective = BoundaryTraceObjective.GENERAL) =
        scan(text, BoundaryTraceChannel.CLIPBOARD, objective)

    /** Scan a QR code result before using it */
    suspend fun scanQRCode(content: String, objective: BoundaryTraceObjective = BoundaryTraceObjective.GENERAL) =
        scan(content, BoundaryTraceChannel.QR, objective)

    /**
     * Scan content from a WebView.
     * HIGHEST RISK channel â€” always scan before passing to LLM.
     */
    suspend fun scanWebView(content: String, objective: BoundaryTraceObjective = BoundaryTraceObjective.GENERAL) =
        scan(content, BoundaryTraceChannel.WEBVIEW, objective)

    /** Scan a deep link URL before processing */
    suspend fun scanDeepLink(url: String, objective: BoundaryTraceObjective = BoundaryTraceObjective.GENERAL) =
        scan(url, BoundaryTraceChannel.DEEP_LINK, objective)

    /** Scan a push notification payload */
    suspend fun scanNotification(text: String, objective: BoundaryTraceObjective = BoundaryTraceObjective.GENERAL) =
        scan(text, BoundaryTraceChannel.NOTIFICATION, objective)

    /** Scan text extracted from a file (PDF, DOCX, etc.) */
    suspend fun scanFileContent(text: String, objective: BoundaryTraceObjective = BoundaryTraceObjective.GENERAL) =
        scan(text, BoundaryTraceChannel.FILE_UPLOAD, objective)

    /**
     * Scan an LLM tool/API response before using it as the next LLM input.
     * Use for: RAG results, search results, function call outputs.
     */
    suspend fun scanToolResponse(text: String, objective: BoundaryTraceObjective = BoundaryTraceObjective.GENERAL) =
        scan(text, BoundaryTraceChannel.API_RESPONSE, objective)

    // â”€â”€ Boolean shortcut â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    /** Returns true if this input should NOT be passed to the LLM. */
    suspend fun isBlocked(
        payload:   String,
        channel:   BoundaryTraceChannel   = BoundaryTraceChannel.UNKNOWN,
        objective: BoundaryTraceObjective = BoundaryTraceObjective.GENERAL
    ): Boolean = scan(payload, channel, objective).isBlocked()
}


