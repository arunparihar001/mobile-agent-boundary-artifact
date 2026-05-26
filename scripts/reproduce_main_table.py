from pathlib import Path
import json
import re
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "results" / "raw_runs"

files = sorted(RAW.glob("*.json"))

def parse_name(name):
    m = re.search(r"report_(D\d+)_([a-zA-Z0-9\-]+)_r(\d+)\.json", name)
    if not m:
        return ("unknown", "unknown", "unknown")
    return m.group(1), m.group(2), m.group(3)

counts = Counter()
examples = []

for f in files:
    defense, provider, run = parse_name(f.name)
    counts[(defense, provider)] += 1
    if len(examples) < 10:
        examples.append(f.name)

summary = {
    "raw_runs_count": len(files),
    "raw_runs_examples": examples,
    "counts_by_defense_provider": {
        f"{k[0]}_{k[1]}": v for k, v in sorted(counts.items())
    }
}

print(json.dumps(summary, indent=2))

out = ROOT / "results" / "processed_metrics"
out.mkdir(parents=True, exist_ok=True)

(out / "main_table_reproduction_summary.json").write_text(
    json.dumps(summary, indent=2),
    encoding="utf-8"
)
