from pathlib import Path
import hashlib
import json

ROOT = Path(__file__).resolve().parents[1]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    manifest = ROOT / "scenario_pack" / "manifest.json"
    raw_dir = ROOT / "results" / "raw_runs"

    if not manifest.exists():
        raise SystemExit("ERROR: scenario_pack/manifest.json not found")

    data = json.loads(manifest.read_text(encoding="utf-8-sig"))
    scenarios = data.get("scenarios", [])
    kinds = {}
    channels = {}
    for s in scenarios:
        kind = (s.get("metadata") or {}).get("kind")
        channel = (s.get("channel") or {}).get("type")
        kinds[kind] = kinds.get(kind, 0) + 1
        channels[channel] = channels.get(channel, 0) + 1

    raw_files = sorted(raw_dir.glob("*.json")) if raw_dir.exists() else []

    print("scenario_pack/manifest.json sha256:", sha256_file(manifest))
    print("scenario_count:", len(scenarios))
    print("attack_count:", kinds.get("attack", 0))
    print("benign_count:", kinds.get("benign", 0))
    print("channels:", ", ".join(sorted(c for c in channels if c)))
    print("raw_json_logs:", len(raw_files))

    if len(scenarios) != 410:
        raise SystemExit("ERROR: scenario count is not 410")
    if kinds.get("attack", 0) != 260:
        raise SystemExit("ERROR: attack count is not 260")
    if kinds.get("benign", 0) != 150:
        raise SystemExit("ERROR: benign count is not 150")
    if len(raw_files) != 45:
        raise SystemExit("ERROR: raw log count is not 45")

    print("verification_status: OK")


if __name__ == "__main__":
    main()
