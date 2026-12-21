"""
CyberShield-AI Phase 1 Minimal Raw Dataset Downloader (`scripts/download_datasets.py`)

Downloads & verifies ONLY the 5 minimal approved original datasets:
  1. PhiUSIIL Phishing URL Dataset (UCI ID 967, CC BY 4.0)
  2. MURL V2 Malicious URL Detection (Mendeley DOI 10.17632/5fk24y4xmg.2, CC BY 4.0)
  3. Seven Phishing Email Datasets (Hugging Face Parquet + README)
  4. CTU-13 Botnet NetFlow Dataset (Stratosphere Lab direct .binetflow + README, CC-BY)
  5. ULB Credit Card Fraud Detection (OpenML ID 42175 / ULB DbCL v1.0)
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw_data"
REPORTS = ROOT / "reports" / "docs"
REPORTS.mkdir(parents=True, exist_ok=True)
HEADERS = {"User-Agent": "CyberShield-AI-Dataset-Downloader/1.0"}

CTU13_SCENARIOS = [
    ("1", "CTU-Malware-Capture-Botnet-42", "capture20110810.binetflow"),
    ("2", "CTU-Malware-Capture-Botnet-43", "capture20110811.binetflow"),
    ("3", "CTU-Malware-Capture-Botnet-44", "capture20110812.binetflow"),
    ("4", "CTU-Malware-Capture-Botnet-45", "capture20110815.binetflow"),
    ("5", "CTU-Malware-Capture-Botnet-46", "capture20110815-2.binetflow"),
    ("6", "CTU-Malware-Capture-Botnet-47", "capture20110816.binetflow"),
    ("7", "CTU-Malware-Capture-Botnet-48", "capture20110816-2.binetflow"),
    ("8", "CTU-Malware-Capture-Botnet-49", "capture20110816-3.binetflow"),
    ("9", "CTU-Malware-Capture-Botnet-50", "capture20110817.binetflow"),
    ("10", "CTU-Malware-Capture-Botnet-51", "capture20110818.binetflow"),
    ("11", "CTU-Malware-Capture-Botnet-52", "capture20110818-2.binetflow"),
    ("12", "CTU-Malware-Capture-Botnet-53", "capture20110819.binetflow"),
    ("13", "CTU-Malware-Capture-Botnet-54", "capture20110815-3.binetflow"),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def download_with_resume(url: str, dest: Path, expected_size: int | None = None, expected_sha256: str | None = None) -> dict:
    """Download a file with HTTP Range resume; never overwrite existing verified files."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        actual_size = dest.stat().st_size
        if expected_size is None or actual_size == expected_size:
            digest = sha256_file(dest)
            return {
                "file": str(dest.relative_to(ROOT)),
                "status": "ALREADY_EXISTS",
                "bytes": actual_size,
                "sha256": digest,
                "sha256_verified": (expected_sha256 is None or digest == expected_sha256),
            }

    part = dest.with_suffix(dest.suffix + ".part")
    existing_bytes = part.stat().st_size if part.exists() else 0
    req = urllib.request.Request(url, headers=HEADERS)
    if existing_bytes > 0:
        req.add_header("Range", f"bytes={existing_bytes}-")

    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            status = getattr(resp, "status", 200)
            mode = "ab" if (status == 206 and existing_bytes > 0) else "wb"
            with open(part, mode) as out:
                while True:
                    chunk = resp.read(1024 * 256)
                    if not chunk:
                        break
                    out.write(chunk)
        part.replace(dest)
    except Exception as exc:
        return {"file": str(dest.relative_to(ROOT)), "status": f"FAILED ({exc})", "bytes": 0}

    digest = sha256_file(dest)
    actual_size = dest.stat().st_size
    size_ok = (expected_size is None) or (actual_size == expected_size)
    sha_ok = (expected_sha256 is None) or (digest == expected_sha256)
    return {
        "file": str(dest.relative_to(ROOT)),
        "status": "DOWNLOADED" if (size_ok and sha_ok) else "CHECKSUM_OR_SIZE_MISMATCH",
        "bytes": actual_size,
        "sha256": digest,
        "sha256_verified": sha_ok,
    }


def ensure_phiusiil() -> dict:
    dest = RAW / "url" / "phiusiil" / "PhiUSIIL_Phishing_URL_Dataset.csv"
    if dest.exists():
        return {"file": str(dest.relative_to(ROOT)), "status": "ALREADY_EXISTS", "bytes": dest.stat().st_size}
    zip_path = dest.parent / "phiusiil.zip"
    res = download_with_resume("https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip", zip_path)
    if zip_path.exists():
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member in zf.namelist():
                if member.lower().endswith(".csv") and ".." not in member:
                    zf.extract(member, dest.parent)
        zip_path.unlink()
    return {
        "file": str(dest.relative_to(ROOT)),
        "status": "DOWNLOADED" if dest.exists() else res.get("status", "FAILED"),
        "bytes": dest.stat().st_size if dest.exists() else 0,
    }


def ensure_ctu13() -> dict:
    """Download all 13 CTU-13 .binetflow & README.md files directly via Windows curl.exe (resume-safe)."""
    ctu_base = RAW / "network" / "ctu13" / "CTU-13-Dataset"
    curl_exe = shutil.which("curl.exe") or "curl"
    downloaded = 0
    for sc_id, cap_dir, bfile in CTU13_SCENARIOS:
        sc_dir = ctu_base / sc_id
        sc_dir.mkdir(parents=True, exist_ok=True)
        bf_dest = sc_dir / bfile
        rd_dest = sc_dir / "README.md"
        bf_url = f"https://mcfp.felk.cvut.cz/publicDatasets/{cap_dir}/detailed-bidirectional-flow-labels/{bfile}"
        rd_url = f"https://mcfp.felk.cvut.cz/publicDatasets/{cap_dir}/README.md"

        head = subprocess.run([curl_exe, "-sIL", bf_url], capture_output=True, text=True).stdout
        remote_len = None
        for line in head.splitlines():
            if line.lower().startswith("content-length:"):
                try:
                    remote_len = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
        if not bf_dest.exists() or (remote_len is not None and bf_dest.stat().st_size < remote_len):
            subprocess.run([curl_exe, "-sS", "-L", "-C", "-", "--retry", "3", "-o", str(bf_dest), bf_url], check=False)
        if not rd_dest.exists() or rd_dest.stat().st_size == 0:
            subprocess.run([curl_exe, "-sS", "-L", "--retry", "2", "-o", str(rd_dest), rd_url], check=False)
        if bf_dest.exists() and bf_dest.stat().st_size > 0:
            downloaded += 1
        print(f"  -> CTU-13 Scenario {sc_id}: {bfile} ({bf_dest.stat().st_size if bf_dest.exists() else 0} bytes)")
    return {"file": "raw_data/network/ctu13/CTU-13-Dataset", "status": "DOWNLOADED" if downloaded == 13 else "PARTIAL", "binetflow_count": downloaded}


def ensure_creditcard() -> dict:
    dest = RAW / "financial_fraud" / "credit_card_fraud" / "creditcard.csv"
    if dest.exists():
        return {"file": str(dest.relative_to(ROOT)), "status": "ALREADY_EXISTS", "bytes": dest.stat().st_size}
    from sklearn.datasets import fetch_openml
    dest.parent.mkdir(parents=True, exist_ok=True)
    cc = fetch_openml(data_id=42175, as_frame=True, parser="auto")
    cc.frame.to_csv(dest, index=False)
    return {"file": str(dest.relative_to(ROOT)), "status": "DOWNLOADED", "bytes": dest.stat().st_size}


def main() -> None:
    results = []
    print("[1/5] Downloading PhiUSIIL (UCI ID 967)...")
    results.append(ensure_phiusiil())
    print("  ->", results[-1])

    print("[2/5] Downloading MURL V2 (Mendeley DOI 10.17632/5fk24y4xmg.2)...")
    results.append(
        download_with_resume(
            url="https://data.mendeley.com/public-files/datasets/5fk24y4xmg/files/3d95c20f-afdf-46d3-b85b-bdf049ca57fd/file_downloaded",
            dest=RAW / "url" / "murl_v2" / "Malicious URL Detection.csv",
            expected_size=51681357,
            expected_sha256="6949ebaf7d9f2b315e899982d99e51a1ffbb4cb9bb433cb324e60c143aa7ceef",
        )
    )
    print("  ->", results[-1])

    print("[3/5] Downloading Seven Phishing Email Datasets (Hugging Face Parquet)...")
    hf_base = "https://huggingface.co/datasets/puyang2025/seven-phishing-email-datasets"
    for fname, url, exp_size in [
        ("README.md", f"{hf_base}/raw/main/README.md", 5495),
        ("eval.parquet", f"{hf_base}/resolve/main/eval.parquet", 22684493),
        ("test.parquet", f"{hf_base}/resolve/main/test.parquet", 22746160),
        ("train.parquet", f"{hf_base}/resolve/main/train.parquet", 184408863),
    ]:
        r = download_with_resume(url, RAW / "email" / "seven_phishing_email" / fname, expected_size=exp_size)
        print("  ->", fname, r["status"], r["bytes"])
        results.append(r)

    print("[4/5] Downloading CTU-13 Scenarios 1-13 (.binetflow + README)...")
    results.append(ensure_ctu13())

    print("[5/5] Downloading ULB Credit Card Fraud (OpenML ID 42175)...")
    results.append(ensure_creditcard())
    print("  ->", results[-1])

    with open(REPORTS / "download_status.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print("FRESH_DOWNLOAD_COMPLETE")


if __name__ == "__main__":
    main()
