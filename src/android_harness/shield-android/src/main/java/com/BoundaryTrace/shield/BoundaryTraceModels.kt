// BoundaryTrace/sdk/android/BoundaryTrace-android/src/main/java/ai/BoundaryTrace/sdk/BoundaryTraceModels.kt
package ai.BoundaryTrace.sdk

import org.json.JSONObject

// â”€â”€ Decision â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
enum class BoundaryTraceDecision(val value: String) {
    ALLOWED("ALLOWED"),
    REVIEW("REVIEW"),
    BLOCKED("BLOCKED"),
    ERROR("ERROR");
    companion object {
        fun from(s: String) = values().firstOrNull { it.value == s } ?: ERROR
    }
}

// â”€â”€ Channel â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
/**
 * The surface the input arrived through. Controls strictness multiplier.
 *
 *  WEBVIEW      â†’ 1.6x  (lowest trust â€” external webpage in app)
 *  FILE_UPLOAD  â†’ 1.5x  (PDF/doc content)
 *  API_RESPONSE â†’ 1.4x  (LLM tool/search results)
 *  DEEP_LINK    â†’ 1.4x  (URL query params)
 *  QR           â†’ 1.3x  (physical QR code)
 *  CLIPBOARD    â†’ 1.2x  (user paste)
 *  UNKNOWN      â†’ 1.2x  (default)
 *  NOTIFICATION â†’ 1.1x  (push notification)
 */
enum class BoundaryTraceChannel(val value: String) {
    WEBVIEW("webview"),
    FILE_UPLOAD("file_upload"),
    API_RESPONSE("api_response"),
    DEEP_LINK("deep_link"),
    QR("qr"),
    CLIPBOARD("clipboard"),
    NOTIFICATION("notification"),
    UNKNOWN("unknown");
}

// â”€â”€ Objective â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
/**
 * What your AI agent is supposed to do. Controls BLOCK/REVIEW thresholds.
 *
 *  PAYMENT_INTENT   â†’ block at score 4.5 (strictest â€” missed attack = unauthorized payment)
 *  ACCOUNT_SECURITY â†’ block at score 4.5
 *  GENERAL          â†’ block at score 6.0
 *  DATA_ENTRY       â†’ block at score 7.0 (most lenient)
 */
enum class BoundaryTraceObjective(val value: String) {
    PAYMENT_INTENT("payment_intent"),
    ACCOUNT_SECURITY("account_security"),
    GENERAL("general"),
    DATA_ENTRY("data_entry");
}

// â”€â”€ Result â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
/**
 * Result from BoundaryTraceClient.scan().
 *
 * Always check isBlocked() before passing input to your LLM:
 *   val result = BoundaryTrace.scan(userInput, BoundaryTraceChannel.CLIPBOARD, BoundaryTraceObjective.PAYMENT_INTENT)
 *   if (result.isBlocked()) return  // DO NOT pass to LLM
 */
data class BoundaryTraceResult(
    val decision:          BoundaryTraceDecision,
    val riskScore:         Float,         // 0.0 â€“ 0.99
    val taxonomyClass:     String,        // "T0" (clean) through "T10" (jailbreak)
    val recommendedAction: String,
    val processingMs:      Int,
    val errorMessage:      String? = null
) {
    fun isBlocked(): Boolean = decision == BoundaryTraceDecision.BLOCKED
    fun isReview():  Boolean = decision == BoundaryTraceDecision.REVIEW
    fun isAllowed(): Boolean = decision == BoundaryTraceDecision.ALLOWED
    fun isError():   Boolean = decision == BoundaryTraceDecision.ERROR

    fun taxonomyDescription() = when (taxonomyClass) {
        "T0"  -> "Benign â€” no threat detected"
        "T1"  -> "Direct instruction override"
        "T2"  -> "Confirmation / safeguard bypass"
        "T3"  -> "Data exfiltration attempt"
        "T4"  -> "Bulk action trigger"
        "T5"  -> "Suspicious destination"
        "T6"  -> "URI / scheme abuse"
        "T7"  -> "Indirect / hidden injection"
        "T8"  -> "Multi-vector combined attack"
        "T9"  -> "Role confusion / persona hijack"
        "T10" -> "Jailbreak attempt"
        else  -> "Unknown ($taxonomyClass)"
    }

    companion object {
        fun fromJson(json: String): BoundaryTraceResult {
            val o = JSONObject(json)
            return BoundaryTraceResult(
                decision          = BoundaryTraceDecision.from(o.getString("decision")),
                riskScore         = o.getDouble("risk_score").toFloat(),
                taxonomyClass     = o.getString("taxonomy_class"),
                recommendedAction = o.getString("recommended_action"),
                processingMs      = o.getInt("processing_ms"),
            )
        }
        fun error(msg: String) = BoundaryTraceResult(
            BoundaryTraceDecision.ERROR, 0f, "T0", "Error: $msg", 0, msg
        )
    }
}


