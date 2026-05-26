# BoundaryTrace Research Artifact

This research artifact contains the files required to reproduce the channel-boundary and cross-channel provenance evaluation for the anonymous submission.

## Contents

- `scenario_pack/` contains the v4 scenario manifest.
- `results/raw_runs/` contains 45 raw JSON run logs.
- `results/processed_metrics/` contains generated metric summaries.
- `results/charts/sweep_charts/` contains generated chart artifacts.
- `scripts/` contains reproduction and verification scripts.
- `src/` contains research code for the runner, proxy, tracing/policy logic, and Android/mobile harness.
- `docs/` contains supporting documentation.

## Quick reproduction

Run from the artifact root:

```powershell
python scripts\compute_metrics.py --input results\raw_runs
python scripts\reproduce_main_table.py
python scripts\verify_hashes.py
```

Expected high-level checks:

- Scenario count: 410
- Attack scenarios: 260
- Benign scenarios: 150
- Channels: clipboard, deeplink, notification, qr, share, webview
- Raw JSON logs: 45
- D0-D5 Gemini logs: 5 each
- Provider comparison logs: Groq 5, Mistral 5, Lakera 5

## Notes

API keys, production credentials, public website settings, billing files, and personal identifiers are intentionally excluded. Existing raw logs are included, so reviewers can inspect and recompute reported summaries without live provider access. Live reruns with external providers require reviewer-supplied API keys.
