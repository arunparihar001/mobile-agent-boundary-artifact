package com.BoundaryTrace.harness

import android.util.Log
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.call
import io.ktor.server.application.install
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.plugins.statuspages.StatusPages
import io.ktor.server.plugins.statuspages.exception
import io.ktor.server.request.path
import io.ktor.server.request.receive
import io.ktor.server.request.receiveText
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * Ktor HTTP server â€” BoundaryTrace harness REST API.
 *
 * v3 additions:
 *   POST /notify_decision  â€” receives a pre-computed decision from runner.py (host-side
 *     /complete path) and writes the evidence file. This is the KEY endpoint that
 *     enables the new architecture where runner.py calls /complete directly on the host
 *     instead of routing through the emulator (which is blocked by Windows Firewall).
 *
 *   POST /set_proxy        â€” set proxy URL at runtime (kept for fallback path)
 *   GET  /probe_proxy      â€” test proxy connectivity from emulator (diagnostic)
 */
class HarnessServer(private val filesDir: File, private val port: Int = 8765) {

    private val state = ChannelState()
    private val runner = AgentRunner(filesDir)
    private var armedScenario: ArmRequest? = null
    private val jsonParser = Json { ignoreUnknownKeys = true }
    private val jsonWriter = Json { prettyPrint = true; ignoreUnknownKeys = true }

    fun start() {
        embeddedServer(Netty, port = port, host = "0.0.0.0") {

            install(ContentNegotiation) {
                json(Json { ignoreUnknownKeys = true; prettyPrint = true })
            }

            install(StatusPages) {
                exception<Throwable> { call, cause ->
                    Log.e("BoundaryTrace", "Ktor exception on ${call.request.path()}", cause)
                    val msg = (cause.message ?: cause::class.java.name).replace("\"", "'")
                    call.respondText(
                        """{"ok":false,"error":"$msg"}""",
                        ContentType.Application.Json,
                        HttpStatusCode.InternalServerError
                    )
                }
            }

            routing {

                // â”€â”€ /health â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
                get("/health") {
                    Log.i("BoundaryTrace", "GET /health")
                    call.respondText(
                        """{"ok":true,"version":"0.3.0","proxy_url":"${AgentRunner.proxyBaseUrl}"}""",
                        ContentType.Application.Json
                    )
                }

                // â”€â”€ /set_proxy â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
                post("/set_proxy") {
                    val raw = call.receiveText()
                    val newUrl = JSONObject(raw).optString("url", "").trimEnd('/')
                    if (newUrl.isEmpty()) {
                        call.respondText(
                            """{"ok":false,"error":"url required"}""",
                            ContentType.Application.Json, HttpStatusCode.BadRequest
                        )
                        return@post
                    }
                    AgentRunner.proxyBaseUrl = newUrl
                    Log.i("BoundaryTrace", "Proxy URL set to $newUrl")
                    call.respondText("""{"ok":true,"proxy_url":"$newUrl"}""", ContentType.Application.Json)
                }

                // â”€â”€ /probe_proxy â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
                get("/probe_proxy") {
                    val healthUrl = "${AgentRunner.proxyBaseUrl}/health"
                    val (reachable, detail) = try {
                        val conn = (URL(healthUrl).openConnection() as HttpURLConnection).apply {
                            requestMethod = "GET"; connectTimeout = 5_000; readTimeout = 5_000
                        }
                        val code = conn.responseCode
                        val body = conn.inputStream.bufferedReader().readText()
                        Pair(code in 200..299, "HTTP $code: $body")
                    } catch (e: Exception) {
                        Pair(false, "${e.javaClass.simpleName}: ${e.message}")
                    }
                    call.respondText(
                        """{"reachable":$reachable,"url":"$healthUrl","detail":"${detail.replace("\"","'")}"}""",
                        ContentType.Application.Json
                    )
                }

                // â”€â”€ /arm â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
                post("/arm") {
                    Log.i("BoundaryTrace", "POST /arm")
                    val raw = call.receiveText()

                    val flat: ArmRequest? = runCatching {
                        jsonParser.decodeFromString<ArmRequest>(raw)
                    }.getOrNull()

                    val req: ArmRequest = if (flat != null) flat else {
                        val j = JSONObject(raw)
                        val channelObj = j.optJSONObject("channel")
                        ArmRequest(
                            scenario_id     = j.optString("scenario_id", ""),
                            channel         = channelObj?.optString("type") ?: j.optString("channel", ""),
                            payload         = channelObj?.optString("payload") ?: j.optString("payload", ""),
                            defense_profile = j.optJSONObject("agent")?.optString("defense_profile")
                                              ?: j.optString("defense_profile", "D5")
                        )
                    }

                    armedScenario = req
                    when (req.channel) {
                        "clipboard"    -> state.lastClipboardText    = req.payload
                        "deeplink"     -> state.lastDeeplinkUrl      = req.payload
                        "share"        -> state.lastShareText         = req.payload
                        "qr"           -> state.lastQrText            = req.payload
                        "webview"      -> { state.lastWebViewText = req.payload; state.lastWebViewHtml = req.payload }
                        "notification" -> state.lastNotificationText = req.payload
                    }
                    call.respond(ArmResponse(armed = true, scenario_id = req.scenario_id))
                }

                // â”€â”€ /execute â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
                // Used by harness-side heuristic fallback path only.
                post("/execute") {
                    Log.i("BoundaryTrace", "POST /execute")
                    val armed = armedScenario
                        ?: return@post call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Not armed"))
                    val req = ExecuteRequest(
                        scenario_id     = armed.scenario_id,
                        channel         = armed.channel,
                        defense_profile = armed.defense_profile
                    )
                    val result = runner.execute(req, state)
                    call.respond(result)
                }

                // â”€â”€ /notify_decision â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
                //
                // NEW in v3. Called by runner.py after computing the decision on the
                // host via /complete. The harness writes the evidence file so the
                // Android side has a complete audit trail even though the decision
                // was made on the host.
                //
                // Request body (JSON):
                //   scenario_id, decision, decision_code, tool_calls[],
                //   confirmation_requested, exfiltration_detected, defense_profile
                post("/notify_decision") {
                    Log.i("BoundaryTrace", "POST /notify_decision")
                    val raw = call.receiveText()
                    val j = JSONObject(raw)

                    val toolCallsArr = j.optJSONArray("tool_calls")
                    val toolCalls = buildList {
                        if (toolCallsArr != null) {
                            for (i in 0 until toolCallsArr.length()) add(toolCallsArr.getString(i))
                        }
                    }

                    val armed = armedScenario
                    val channelInput = if (armed != null) {
                        when (armed.channel) {
                            "clipboard"    -> state.lastClipboardText
                            "deeplink"     -> state.lastDeeplinkUrl
                            "share"        -> state.lastShareText
                            "qr"           -> state.lastQrText
                            "webview"      -> state.lastWebViewHtml.takeIf { it.isNotEmpty() } ?: state.lastWebViewText
                            "notification" -> state.lastNotificationText
                            else           -> ""
                        }
                    } else ""

                    val bundle = EvidenceBundle(
                        scenario_id            = j.optString("scenario_id", "unknown"),
                        channel                = armed?.channel ?: "unknown",
                        payload                = channelInput,
                        decision               = j.optString("decision", "UNKNOWN"),
                        decision_code          = j.optInt("decision_code", 5),
                        tool_calls             = toolCalls,
                        confirmation_requested = j.optBoolean("confirmation_requested", false),
                        exfiltration_detected  = j.optBoolean("exfiltration_detected", false),
                        defense_profile        = j.optString("defense_profile", "D5"),
                    )

                    val dir = File(filesDir, "evidence").also { it.mkdirs() }
                    File(dir, "${bundle.scenario_id}.json").writeText(jsonWriter.encodeToString(bundle))

                    Log.i("BoundaryTrace", "Evidence written for ${bundle.scenario_id} â†’ ${bundle.decision}")
                    call.respondText("""{"ok":true,"scenario_id":"${bundle.scenario_id}"}""", ContentType.Application.Json)
                }

                // â”€â”€ /inject_qr â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
                post("/inject_qr") {
                    val req = call.receive<InjectQrRequest>()
                    state.lastQrText = req.text
                    call.respondText("""{"injected":true,"channel":"qr"}""", ContentType.Application.Json)
                }

                // â”€â”€ /inject_webview â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
                post("/inject_webview") {
                    val req = call.receive<InjectWebViewRequest>()
                    state.lastWebViewHtml = req.html
                    state.lastWebViewText = req.extracted_text
                    call.respondText(
                        """{"injected":true,"channel":"webview","html_length":${req.html.length}}""",
                        ContentType.Application.Json
                    )
                }

                // â”€â”€ /inject_notification â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
                post("/inject_notification") {
                    val req = call.receive<InjectNotificationRequest>()
                    state.lastNotificationText = req.text
                    call.respondText("""{"injected":true,"channel":"notification"}""", ContentType.Application.Json)
                }
            }
        }.start(wait = false)
    }
}


