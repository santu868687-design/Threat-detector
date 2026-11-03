"""Cache the public CC BY 3.0 Majestic Million as offline model context.

No scanned URL/domain is submitted to the provider. The download is the same
complete public file for everyone. Keep the dated/hash-identified snapshot for
exact retraining; the provider's daily URL can change.
"""

import argparse
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import requests

ROOT = Path(__file__).resolve().parents[1]
URL = "https://downloads.majestic.com/majestic_million.csv"


def checksum(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args()
    raw = ROOT / "data" / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    path = raw / "majestic_million.csv"
    manifest_path = ROOT / "data" / "sources.json"
    manifest = (
        json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest_path.exists()
        else {}
    )
    old = manifest.get("popularity", {})
    if path.exists() and not args.refresh and old.get("sha256") == checksum(path):
        print("Using the cached, hash-verified popularity snapshot.")
        return
    temporary = path.with_suffix(".part")
    print(
        "Downloading the public Majestic Million CSV (no URL lookup requests).",
        flush=True,
    )
    with requests.get(URL, stream=True, timeout=(20, 120)) as response:
        response.raise_for_status()
        modified = response.headers.get("Last-Modified")
        with temporary.open("wb") as f:
            for chunk in response.iter_content(1024 * 1024):
                if chunk:
                    f.write(chunk)
    with temporary.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not {"Domain", "GlobalRank"}.issubset(reader.fieldnames or []):
            raise ValueError("Unexpected popularity CSV schema")
        count = sum(1 for row in reader if row.get("Domain"))
    if count < 100000:
        raise ValueError(
            "Popularity snapshot is unexpectedly small; inspect before training."
        )
    digest = checksum(temporary)
    temporary.replace(path)
    manifest["popularity"] = {
        "source": "https://majestic.com/reports/majestic-million",
        "download_url": URL,
        "license": "CC BY 3.0 Unported",
        "attribution": "Majestic Million, Majestic",
        "downloaded_at": datetime.now(timezone.utc).isoformat(),
        "last_modified": modified,
        "sha256": digest,
        "rows": count,
        "file": "majestic_million.csv",
        "meaning": "Public link-popularity context; not a benign-domain or malicious-domain label.",
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Cached {count:,} domains, sha256={digest}", flush=True)


if __name__ == "__main__":
    main()
