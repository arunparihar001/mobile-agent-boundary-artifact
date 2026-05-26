Trace fields (inferred from `core/tracing/channel_trace.py`):

Trace = source_channel, raw_payload_hash, journey[ {channel, timestamp, payload_hash, transform, trust_score, risk_score, decision} ], final_risk_score, detection_layer

This artifact contains `src/tracing/channel_trace.py` implementing `TraceEngine.start_trace` and `extend_trace`.
Trace fields (based on code and comments):

Trace = source_channel, raw_payload, normalized_payload, user_objective, requested_action, destination/entity, policy_decision, evidence, timestamp

- `source_channel`: channel type (clipboard, webview, deeplink, qr, notification, api_response)
- `raw_payload`: the original text received from the channel
- `normalized_payload`: output of Layer 1 normalization (HTML stripped, homoglyphs normalized)
- `user_objective`: declared objective (payment_intent, data_entry, account_security, general)
- `requested_action`: parsed task or inferred intent (open_link, send_message, upload_file)
- `destination/entity`: URL or recipient if present
- `policy_decision`: `ALLOWED` | `REVIEW` | `BLOCKED` from orchestrator
- `evidence`: list of detection reason tags (instruction-override, confirmation-bypass, exfiltration, etc.)
- `timestamp`: time of scan


