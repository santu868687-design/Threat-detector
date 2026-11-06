"""Create a reviewable local handoff ZIP, excluding personal/runtime data."""

import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    allowed = []
    for folder in (
        "app",
        "config",
        "docs",
        "extension",
        "ml",
        "scripts",
        "tests",
        ".vscode",
        "data/examples",
    ):
        allowed += [
            p
            for p in (ROOT / folder).rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
        ]
    allowed += [
        p
        for p in ROOT.iterdir()
        if p.is_file()
        and (
            p.suffix == ".md"
            or p.name.startswith("requirements")
            or p.name
            in (
                ".gitignore",
                ".gitattributes",
                "run.py",
                "render.yaml",
                "pytest.ini",
                "ruff.toml",
                "start.cmd",
            )
        )
    ]
    allowed.append(ROOT / "data" / "sources.json")
    kinds = ["url", "message"]
    if (ROOT / "models" / "url-threat-current.json").exists():
        kinds.append("url-threat")
    for kind in kinds:
        pointer_file = ROOT / "models" / f"{kind}-current.json"
        pointer = json.loads(pointer_file.read_text(encoding="utf-8"))
        for key in ("artifact", "report") if kind != "url-threat" else ("artifact",):
            if Path(pointer[key]).name != pointer[key]:
                raise ValueError("Invalid model path")
        artifact = ROOT / "models" / pointer["artifact"]
        if hashlib.sha256(artifact.read_bytes()).hexdigest() != pointer["sha256"]:
            raise ValueError("Model checksum mismatch")
        allowed += [pointer_file, artifact]
        if kind != "url-threat":
            allowed += [
                ROOT / "models" / pointer["report"],
                ROOT / "models" / f"{kind}-report.json",
            ]
    files = sorted(set(allowed))
    manifest = {
        str(p.relative_to(ROOT)).replace("\\", "/"): hashlib.sha256(
            p.read_bytes()
        ).hexdigest()
        for p in files
    }
    out = ROOT / "artifacts" / "AI-PhishGuard.zip"
    out.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for p in files:
            z.write(p, "AI-PhishGuard/" + str(p.relative_to(ROOT)).replace("\\", "/"))
        z.writestr("AI-PhishGuard/BUNDLE-MANIFEST.json", json.dumps(manifest, indent=2))
    print(
        f"Created {out} ({len(files)} files, {out.stat().st_size:,} bytes). No accounts, tokens, database, raw data, venv, or browser profile included."
    )


if __name__ == "__main__":
    main()
