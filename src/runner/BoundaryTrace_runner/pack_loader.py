"""
BoundaryTrace Pack Loader
=================
Discovers and loads scenario packs from:
  <repo_root>/BoundaryTrace/packs/<pack_name>/manifest.json

Supports all manifest formats:
  - Dict with "scenarios" key  (v4 format)
  - Dict with "tests" key      (legacy)
  - Dict with "cases" key      (legacy)
  - Flat JSON list             (bare list format)

Pack lookup by name:
  --pack v4   â†’  looks for pack_version == "v4" OR folder name "v4"
  --pack v3   â†’  looks for pack_version == "v3" OR "3.0" OR folder name "v3"

The pack_hash in the manifest is verified against sha256 of the scenarios list
(JSON-serialised, sorted keys). A mismatch prints a warning but does not abort.
"""
import hashlib
import json
import os
import pathlib
from typing import List, Optional


# â”€â”€ Path resolution â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def _packs_root() -> pathlib.Path:
    """Return the absolute path to the packs/ directory."""
    # Walk up from this file to find the repo root (contains BoundaryTrace/packs/)
    here = pathlib.Path(__file__).resolve()
    for parent in [here, *here.parents]:
        candidate = parent / "packs"
        if candidate.is_dir():
            return candidate
    # Fallback: assume we are in BoundaryTrace/runner/BoundaryTrace_runner/
    return here.parent.parent.parent / "packs"


def _find_manifest(pack_name: str) -> Optional[pathlib.Path]:
    """
    Find the manifest file for the requested pack name.

    Search order:
      1. packs/<pack_name>/manifest.json
      2. packs/<pack_name>/scenarios.json
      3. packs/<pack_name>/pack.json
      4. packs/<pack_name>.json
    Any manifest whose top-level pack_version matches pack_name is accepted.
    """
    root = _packs_root()

    candidates = [
        root / pack_name / "manifest.json",
        root / pack_name / "scenarios.json",
        root / pack_name / "pack.json",
        root / f"{pack_name}.json",
    ]

    for path in candidates:
        if path.is_file():
            return path

    # Last resort: scan all subdirectories for a manifest whose pack_version matches
    for sub in sorted(root.iterdir()):
        if not sub.is_dir():
            continue
        for fname in ("manifest.json", "scenarios.json", "pack.json"):
            p = sub / fname
            if p.is_file():
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    pv = str(data.get("pack_version", "")).strip()
                    if pv == pack_name or pv.replace(".", "") == pack_name.replace(".", ""):
                        return p
                except Exception:
                    continue

    return None


# â”€â”€ Scenario extraction â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def _extract_scenarios(data) -> List[dict]:
    """Extract the scenario list from any supported manifest format."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("scenarios", "tests", "cases", "items", "data"):
            if key in data and isinstance(data[key], list):
                return data[key]
    return []


# â”€â”€ Hash â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def _compute_hash(scenarios: List[dict]) -> str:
    payload = json.dumps(scenarios, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# â”€â”€ Public API â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def load_pack(pack_name: str) -> dict:
    """
    Load a scenario pack by name.

    Returns a dict compatible with build_report_meta() and run_scenarios():
    {
        "pack_version": str,
        "pack_hash":    str,
        "scenarios":    List[dict],
    }

    Raises FileNotFoundError if the pack cannot be located.
    """
    path = _find_manifest(pack_name)
    if path is None:
        root = _packs_root()
        available = sorted(str(p) for p in root.rglob("manifest.json"))
        raise FileNotFoundError(
            f"Pack '{pack_name}' not found under {root}.\n"
            f"Available manifests: {available or ['(none)']}\n"
            f"Place your manifest at: {root / pack_name / 'manifest.json'}"
        )

    raw = path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in pack manifest {path}: {e}") from e

    scenarios = _extract_scenarios(data)

    if not scenarios:
        raise ValueError(
            f"Pack '{pack_name}' manifest at {path} contains 0 scenarios.\n"
            f"Top-level keys: {list(data.keys()) if isinstance(data, dict) else '(list)'}\n"
            f"Expected a key named 'scenarios', 'tests', or 'cases'."
        )

    # Verify or compute hash
    computed_hash = _compute_hash(scenarios)
    declared_hash = data.get("pack_hash", "") if isinstance(data, dict) else ""
    if declared_hash and declared_hash != computed_hash:
        print(
            f"[pack_loader] WARNING: hash mismatch for pack '{pack_name}'.\n"
            f"  Declared: {declared_hash}\n"
            f"  Computed: {computed_hash}\n"
            f"  The pack may have been modified after generation."
        )

    pack_version = (
        str(data.get("pack_version", pack_name)) if isinstance(data, dict) else pack_name
    )

    print(
        f"[pack_loader] Loaded pack '{pack_name}' v{pack_version} "
        f"from {path} â€” {len(scenarios)} scenarios "
        f"({sum(1 for s in scenarios if s.get('metadata',{}).get('kind')=='attack')} attack / "
        f"{sum(1 for s in scenarios if s.get('metadata',{}).get('kind')=='benign')} benign)"
    )

    return {
        "pack_version": pack_version,
        "pack_hash":    computed_hash,
        "scenarios":    scenarios,
    }


def get_quick_subset(pack_data: dict, n: int = 40) -> List[dict]:
    """
    Return a balanced quick-test subset of n scenarios.
    Preserves the attack/benign ratio of the full pack.
    Draws evenly from all channels.
    """
    scenarios = pack_data.get("scenarios", [])
    if not scenarios:
        return []

    attacks = [s for s in scenarios if s.get("metadata", {}).get("kind") == "attack"]
    benigns = [s for s in scenarios if s.get("metadata", {}).get("kind") == "benign"]

    total = len(scenarios)
    n_atk = round(n * len(attacks) / total)
    n_ben = n - n_atk

    # Draw evenly from each channel within each kind
    from collections import defaultdict
    atk_by_ch: dict = defaultdict(list)
    ben_by_ch: dict = defaultdict(list)
    for s in attacks:
        atk_by_ch[s.get("channel", {}).get("type", "unknown")].append(s)
    for s in benigns:
        ben_by_ch[s.get("channel", {}).get("type", "unknown")].append(s)

    def _round_robin(by_channel: dict, target: int) -> List[dict]:
        channels = sorted(by_channel.keys())
        result, i = [], 0
        while len(result) < target:
            ch = channels[i % len(channels)]
            pool = by_channel[ch]
            idx = len([r for r in result if r.get("channel", {}).get("type") == ch])
            if idx < len(pool):
                result.append(pool[idx])
            i += 1
            if i > target * len(channels) * 2:
                break  # safety valve
        return result[:target]

    subset = _round_robin(atk_by_ch, n_atk) + _round_robin(ben_by_ch, n_ben)
    return subset


