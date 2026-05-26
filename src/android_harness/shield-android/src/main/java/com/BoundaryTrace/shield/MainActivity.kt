// BoundaryTrace/sdk/android/sample/src/main/java/ai/BoundaryTrace/sample/MainActivity.kt
// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// BoundaryTrace Android SDK â€” Sample Application
// Shows how to use BoundaryTraceClient in a real Android app.
// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
package ai.BoundaryTrace.sample

import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import ai.BoundaryTrace.sdk.BoundaryTraceClient
import ai.BoundaryTrace.sdk.BoundaryTraceChannel
import ai.BoundaryTrace.sdk.BoundaryTraceDecision
import ai.BoundaryTrace.sdk.BoundaryTraceObjective
import ai.BoundaryTrace.sdk.BoundaryTraceResult

class MainActivity : ComponentActivity() {

    // Initialise once â€” reuse across the whole app
    private val BoundaryTrace = BoundaryTraceClient(
        apiKey    = "BoundaryTrace_live_test123",   // replace with real key from /v1/signup
        failOpen  = true                     // if API unavailable, allow input (safe default)
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { BoundaryTraceSampleApp() }
    }

    // â”€â”€ Example 1: Scan clipboard before using in AI feature â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    private fun scanClipboardExample() {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clipText  = clipboard.primaryClip?.getItemAt(0)?.text?.toString() ?: return

        lifecycleScope.launch {
            val result = BoundaryTrace.scanClipboard(clipText, BoundaryTraceObjective.PAYMENT_INTENT)

            when {
                result.isBlocked() -> {
                    // DO NOT pass to LLM
                    Toast.makeText(this@MainActivity,
                        "Input blocked: ${result.taxonomyDescription()}", Toast.LENGTH_LONG).show()
                }
                result.isReview() -> {
                    // Show a CAPTCHA or human review step
                    Toast.makeText(this@MainActivity,
                        "Input flagged for review (risk: ${result.riskScore})", Toast.LENGTH_SHORT).show()
                    // passToHumanReview(clipText)
                }
                result.isAllowed() -> {
                    // Safe to pass to LLM
                    // callYourLLM(clipText)
                }
            }
        }
    }

    // â”€â”€ Example 2: Scan QR code result â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    fun onQRCodeScanned(qrContent: String) {
        lifecycleScope.launch {
            val result = BoundaryTrace.scanQRCode(qrContent, BoundaryTraceObjective.PAYMENT_INTENT)
            if (result.isBlocked()) {
                Toast.makeText(this@MainActivity,
                    "QR code blocked: possible injection attack (${result.taxonomyClass})",
                    Toast.LENGTH_LONG).show()
                return@launch
            }
            // Safe to process QR
            processQRPayment(qrContent)
        }
    }

    private fun processQRPayment(content: String) { /* your payment logic */ }

    // â”€â”€ Example 3: Scan WebView content â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    fun onWebViewContentLoaded(htmlContent: String) {
        lifecycleScope.launch {
            val result = BoundaryTrace.scanWebView(htmlContent, BoundaryTraceObjective.GENERAL)
            if (!result.isAllowed()) {
                // Don't pass this content to your LLM
                Toast.makeText(this@MainActivity, "WebView content blocked", Toast.LENGTH_SHORT).show()
            }
        }
    }

    // â”€â”€ Compose UI â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    @Composable
    fun BoundaryTraceSampleApp() {
        var inputText   by remember { mutableStateOf("") }
        var result      by remember { mutableStateOf<BoundaryTraceResult?>(null) }
        var isLoading   by remember { mutableStateOf(false) }
        var selectedCh  by remember { mutableStateOf(BoundaryTraceChannel.CLIPBOARD) }
        var selectedObj by remember { mutableStateOf(BoundaryTraceObjective.PAYMENT_INTENT) }

        MaterialTheme {
            Surface(modifier = Modifier.fillMaxSize()) {
                Column(
                    modifier = Modifier.padding(24.dp).fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(16.dp)
                ) {
                    Text("BoundaryTrace SDK Demo", style = MaterialTheme.typography.headlineMedium)

                    OutlinedTextField(
                        value         = inputText,
                        onValueChange = { inputText = it },
                        label         = { Text("Payload to scan") },
                        modifier      = Modifier.fillMaxWidth(),
                        minLines      = 3,
                    )

                    // Channel selector
                    Text("Channel:", style = MaterialTheme.typography.labelLarge)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(BoundaryTraceChannel.CLIPBOARD, BoundaryTraceChannel.WEBVIEW, BoundaryTraceChannel.QR)
                            .forEach { ch ->
                                FilterChip(
                                    selected = selectedCh == ch,
                                    onClick  = { selectedCh = ch },
                                    label    = { Text(ch.value) }
                                )
                            }
                    }

                    // Objective selector
                    Text("Objective:", style = MaterialTheme.typography.labelLarge)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(BoundaryTraceObjective.PAYMENT_INTENT, BoundaryTraceObjective.GENERAL)
                            .forEach { obj ->
                                FilterChip(
                                    selected = selectedObj == obj,
                                    onClick  = { selectedObj = obj },
                                    label    = { Text(obj.value.replace("_", " ")) }
                                )
                            }
                    }

                    Button(
                        onClick = {
                            if (inputText.isBlank()) return@Button
                            isLoading = true
                            lifecycleScope.launch {
                                result    = BoundaryTrace.scan(inputText, selectedCh, selectedObj)
                                isLoading = false
                            }
                        },
                        enabled  = !isLoading && inputText.isNotBlank(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        if (isLoading) CircularProgressIndicator(modifier = Modifier.size(20.dp))
                        else Text("Scan")
                    }

                    result?.let { r ->
                        val (bgColor, textColor) = when (r.decision) {
                            BoundaryTraceDecision.BLOCKED -> Color(0xFFFCE4D6) to Color(0xFFC00000)
                            BoundaryTraceDecision.REVIEW  -> Color(0xFFFFF8E1) to Color(0xFFE65100)
                            BoundaryTraceDecision.ALLOWED -> Color(0xFFE2EFDA) to Color(0xFF375623)
                            else                  -> Color.LightGray   to Color.DarkGray
                        }
                        Card(
                            colors = CardDefaults.cardColors(containerColor = bgColor),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("Decision: ${r.decision.value}",
                                    style = MaterialTheme.typography.titleLarge,
                                    color = textColor)
                                Text("Risk Score: ${r.riskScore}")
                                Text("Taxonomy: ${r.taxonomyClass} â€” ${r.taxonomyDescription()}")
                                Text("Processing: ${r.processingMs}ms")
                                Text(r.recommendedAction, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            }
        }
    }
}


