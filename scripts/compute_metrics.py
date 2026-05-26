from pathlib import Path
import argparse
import json
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

parser = argparse.ArgumentParser()
parser.add_argument("--input", default="results/raw_runs")
args = parser.parse_args()

raw_dir = (ROOT / args.input).resolve()
raw_files = sorted(raw_dir.glob("*.json"))

manifest_path = ROOT / "scenario_pack" / "manifest.json"
scenario_summary = {}

if manifest_path.exists():
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    scenarios = manifest.get("scenarios", [])
    kinds = Counter((s.get("metadata") or {}).get("kind") for s in scenarios)
    channels = Counter((s.get("channel") or {}).get("type") for s in scenarios)
    scenario_summary = {
        "total_scenarios": len(scenarios),
        "attack_scenarios": kinds.get("attack", 0),
        "benign_scenarios": kinds.get("benign", 0),
        "channels": sorted([c for c in channels if c]),
        "channel_counts": dict(channels),
    }

provider_counts = Counter()
defense_counts = Counter()

for f in raw_files:
    name = f.name.lower()

    for d in ["d0", "d1", "d2", "d3", "d4", "d5"]:
        if f"report_{d}_" in name:
            defense_counts[d.upper()] += 1

    for p in ["gemini", "groq", "mistral", "lakera"]:
        if p in name:
            provider_counts[p] += 1

summary = {
    "raw_runs_count": len(raw_files),
    "scenario_summary": scenario_summary,
    "defense_log_counts": dict(sorted(defense_counts.items())),
    "provider_log_counts": dict(sorted(provider_counts.items())),
    "raw_run_examples": [f.name for f in raw_files[:10]],
}

print(json.dumps(summary, indent=2))

out = ROOT / "results" / "processed_metrics"
out.mkdir(parents=True, exist_ok=True)
(out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

print(f"Wrote summary to {out / 'summary.json'}")