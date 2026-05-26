Summary of evaluation setup (extracted from repository files):

- Scenario packs: BoundaryTrace/packs/v3 (metadata.yaml) and BoundaryTrace/packs/v4 (manifest.json).
- Channels evaluated: clipboard, deeplink, share, qr, webview, notification (per metadata).
- Defense profiles: D0â€“D5 referenced in scenarios and agent config; channel-aware enforcement applied in `channels/policy.py`.
- Metrics: ADR, FPR, Accuracy, Confirmation Burden are computed by analysing raw run outputs; `scripts/compute_metrics.py` produces a basic summary.


