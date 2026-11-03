"""Download licensed data archives from UCI; never visit URLs inside datasets."""

import hashlib
import json
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    "urls": (
        "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
        "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+website+dataset",
    ),
    "messages": (
        "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",
        "https://archive.ics.uci.edu/dataset/228/sms+spam+collection",
    ),
}


def main():
    directory = ROOT / "data" / "raw"
    directory.mkdir(parents=True, exist_ok=True)
    manifest_path = ROOT / "data" / "sources.json"
    manifest = (
        json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest_path.exists()
        else {}
    )
    for name, (url, attribution) in SOURCES.items():
        archive = directory / f"{name}.zip"
        if not archive.exists():
            print(f"Downloading {name} from UCI", flush=True)
            with urllib.request.urlopen(url, timeout=120) as response:
                archive.write_bytes(response.read())
        members = []
        with zipfile.ZipFile(archive) as z:
            for entry in z.infolist():
                # Flatten only data/documentation files; no executable archive contents.
                filename = Path(entry.filename).name
                if (
                    filename
                    and not entry.is_dir()
                    and (
                        filename.endswith(".csv")
                        or filename in ("SMSSpamCollection", "readme")
                    )
                ):
                    (directory / filename).write_bytes(z.read(entry))
                    members.append(filename)
        manifest[name] = {
            "download_url": url,
            "attribution": attribution,
            "license": "CC BY 4.0 (UCI dataset page)",
            "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
            "downloaded_at": datetime.now(timezone.utc).isoformat(),
            "members": members,
        }
        print(name, members, flush=True)
    (ROOT / "data" / "sources.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
