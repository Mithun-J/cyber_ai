"""
Verify integrity, non-zero byte sizes, and SHA-256 digests of all raw datasets in raw_data/.
Never alters raw files.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw_data"


def sha256_fast(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_all() -> list[dict]:
    records = []
    for path in sorted(RAW.rglob("*")):
        if not path.is_file():
            continue
        size = path.stat().st_size
        rel = str(path.relative_to(RAW)).replace("\\", "/")
        entry = {
            "relative_path": rel,
            "size_bytes": size,
            "size_mb": round(size / (1024 * 1024), 3),
            "non_empty": size > 0,
            "sha256": sha256_fast(path),
        }
        if path.name == "Malicious URL Detection.csv":
            expected = "6949ebaf7d9f2b315e899982d99e51a1ffbb4cb9bb433cb324e60c143aa7ceef"
            entry["published_sha256_match"] = entry["sha256"] == expected
        records.append(entry)

    out = ROOT / "reports" / "docs" / "integrity_manifest.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)
    print(f"VERIFIED_FILES: {len(records)} | Non-empty all: {all(r['non_empty'] for r in records)}")
    return records


if __name__ == "__main__":
    verify_all()
