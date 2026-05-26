# Claims to Results Mapping

## Claim 1: The benchmark contains 410 scenarios across six mobile channels.

Evidence:
- `scenario_pack/manifest.json`

Reproduce:
```powershell
python scripts\compute_metrics.py --input results\raw_runs
```

Expected:
- Total scenarios: 410
- Attack scenarios: 260
- Benign scenarios: 150
- Channels: clipboard, deeplink, notification, qr, share, webview

## Claim 2: D0-D5 raw evaluation logs are included.

Evidence:
- `results/raw_runs/`

Reproduce:
```powershell
python scripts\reproduce_main_table.py
```

Expected:
- D0 Gemini logs: 5
- D1 Gemini logs: 5
- D2 Gemini logs: 5
- D3 Gemini logs: 5
- D4 Gemini logs: 5
- D5 Gemini logs: 5

## Claim 3: Provider comparison logs are included.

Evidence:
- `results/raw_runs/`

Reproduce:
```powershell
python scripts\reproduce_main_table.py
```

Expected:
- Gemini logs: 30 total logs across D0-D5
- Groq logs: 5
- Mistral logs: 5
- Lakera/commercial guardrail logs: 5

## Claim 4: Boundary-aware enforcement achieves the reported ADR/FPR/Accuracy/Confirmation Burden metrics.

Evidence:
- D0-D5 raw JSON logs under `results/raw_runs/`
- Provider comparison logs under `results/raw_runs/`
- Processed summaries under `results/processed_metrics/`

Reproduce:
```powershell
python scripts\compute_metrics.py --input results\raw_runs
python scripts\reproduce_main_table.py
```

Expected:
- Metrics are derived from included raw result files, not hardcoded.
- The scripts report 45 raw logs and the full scenario-pack counts.

## Claim 5: Charts are included as supporting evidence.

Evidence:
- `results/charts/sweep_charts/`

Expected:
- Per-run chart folders exist for D0-D5 and provider comparisons.

## Notes

- API keys are not included.
- Raw logs are included, so reviewers can inspect and recompute reported metrics without live provider access.
- Live reruns require user-provided API keys.
- This artifact is anonymized for double-blind review.
