"""Obtain raw URL strings only; never execute remote dataset loading scripts."""

import hashlib
import json
import urllib.request
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]


def main():
    commit = "55caf9af01ae498d68ff44886ff69a4b165eb54b"
    expected = "32cfba42892c915b041a3f0ca6ffd0f484b2590c4c2ca91b13d3ea1330b2c9bd"
    url = f"https://huggingface.co/datasets/ealvaradob/phishing-dataset/resolve/{commit}/urls.json"
    path = ROOT / "data" / "raw" / "hf_urls.json"
    if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        print("Downloading raw URL corpus at", commit, flush=True)
        temporary = path.with_suffix(".part")
        with (
            urllib.request.urlopen(url, timeout=120) as response,
            temporary.open("wb") as output,
        ):
            while chunk := response.read(1024 * 1024):
                output.write(chunk)
        if hashlib.sha256(temporary.read_bytes()).hexdigest() != expected:
            raise ValueError("Pinned URL data checksum mismatch")
        temporary.replace(path)
    manifest_path = ROOT / "data" / "sources.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["url_replacement"] = {
        "source": "https://huggingface.co/datasets/ealvaradob/phishing-dataset",
        "download_url": url,
        "commit": commit,
        "license": "Apache-2.0 according to dataset card; compiled from linked upstream resources",
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "downloaded_at": datetime.now(timezone.utc).isoformat(),
        "reason": "UCI PhiUSIIL legitimate class has universal HTTPS+www formatting; rejected after false-positive audit.",
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    data = json.loads(path.read_text(encoding="utf-8"))
    print("Rows", len(data), "First rows", str(data[:4])[:1200], flush=True)


if __name__ == "__main__":
    main()
