import hashlib
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parents[1]

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()

def main():
    manifest = []
    for p in sorted(ROOT.rglob('*')):
        if p.is_file():
            rel = p.relative_to(ROOT)
            manifest.append({
                'path': str(rel).replace('\\','/'),
                'size': p.stat().st_size,
                'sha256': sha256_file(p)
            })
    outp = ROOT / 'ARTIFACT_MANIFEST.md'
    with open(outp, 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=2)
    print('Wrote ARTIFACT_MANIFEST.md')

if __name__ == '__main__':
    main()
"""Create ARTIFACT_MANIFEST.md listing files copied into this artifact.
"""
import os
import hashlib
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = ROOT / "research_artifact_channel_boundary"
OUT = ARTIFACT / "ARTIFACT_MANIFEST.md"

def sha256(path: Path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def build():
    lines = ["# Artifact manifest\n"]
    for root, dirs, files in os.walk(ARTIFACT):
        for f in files:
            p = Path(root) / f
            rel = p.relative_to(ROOT)
            size = p.stat().st_size
            h = sha256(p)
            lines.append(f"- {rel} | size={size} | sha256={h}\n")
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {OUT}")

if __name__ == "__main__":
    build()


