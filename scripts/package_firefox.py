"""Build the Firefox Android package from the shared extension source."""

import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "extension"


def main():
    manifest = json.loads((SOURCE / "manifest.json").read_text(encoding="utf-8-sig"))
    manifest.pop("minimum_chrome_version", None)
    manifest["background"] = {"scripts": ["background.js"]}
    manifest["browser_specific_settings"] = {
        "gecko": {
            "id": "phishguard@ai-phishguard.example",
            "strict_min_version": "142.0",
            "data_collection_permissions": {
                "required": ["authenticationInfo", "browsingActivity"]
            },
        },
        "gecko_android": {"strict_min_version": "142.0"},
    }
    target = ROOT / "artifacts"
    target.mkdir(exist_ok=True)
    unpacked = target / "firefox-unpacked"
    unpacked.mkdir(exist_ok=True)
    files = [
        "background.js",
        "popup.html",
        "popup.css",
        "popup.js",
        "blocked.html",
        "blocked.css",
        "blocked.js",
    ]
    package = target / "AI-PhishGuard-Firefox-unsigned.zip"
    with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_DEFLATED) as output:
        manifest_text = json.dumps(manifest, indent=2) + "\n"
        output.writestr("manifest.json", manifest_text)
        (unpacked / "manifest.json").write_text(manifest_text, encoding="utf-8")
        for filename in files:
            data = (SOURCE / filename).read_bytes()
            output.writestr(filename, data)
            (unpacked / filename).write_bytes(data)
    print(package)


if __name__ == "__main__":
    main()
