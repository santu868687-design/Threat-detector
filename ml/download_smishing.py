"""Download only the CC BY 4.0 SMS CSV, not the repository's Python scripts."""

import hashlib
import io
import json
from pathlib import Path
import urllib.request
import zipfile
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
URL = "https://data.mendeley.com/public-files/datasets/f45bkkt8pr/files/edb361de-918d-469f-9106-e84823830665/file_downloaded"
EXPECTED = "9bbf3188fdad81495d8e82825648b9b63b53fc86841a3d26c02629990b233cc3"


def main():
    raw = ROOT / "data" / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    archive = raw / "smishing.zip"
    if (
        archive.exists()
        and hashlib.sha256(archive.read_bytes()).hexdigest() == EXPECTED
    ):
        data = archive.read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=60) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != EXPECTED:
        raise ValueError(
            "Smishing archive differs from pinned version; investigate before using."
        )
    archive.write_bytes(data)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        (raw / "smishing.csv").write_bytes(z.read("Dataset_5971.csv"))
    path = ROOT / "data" / "sources.json"
    manifest = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    manifest["smishing"] = {
        "source": "https://data.mendeley.com/datasets/f45bkkt8pr/1",
        "doi": "10.17632/f45bkkt8pr.1",
        "authors": "Sandhya Mishra and Devpriya Soni (2022)",
        "license": "CC BY 4.0",
        "download_url": URL,
        "sha256": EXPECTED,
        "downloaded_at": datetime.now(timezone.utc).isoformat(),
        "member": "Dataset_5971.csv",
    }
    path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print("Prepared pinned SMS smishing CSV; no remote Python executed.")


if __name__ == "__main__":
    main()
