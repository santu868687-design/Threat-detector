"""Record qualitative behavior without visiting targets or claiming blind accuracy."""

from datetime import datetime, timezone
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.detection import Detector  # noqa: E402 - direct script entry point

EXAMPLES = [
    ("Common service root", "https://google.com"),
    ("Common service root", "https://github.com"),
    ("Common service root", "https://www.microsoft.com"),
    ("Documentation example domain", "https://example.com"),
    ("Public documentation path", "https://en.wikipedia.org/wiki/Phishing"),
    (
        "Inert service-name impersonation pattern",
        "https://google.com.security-check.example/verify",
    ),
    ("Digit-substitution pattern; text only", "https://g00gle.com"),
    (
        "Documentation IP with sensitive path; text only",
        "http://192.0.2.1/login/verify-account",
    ),
]


def main():
    detector = Detector(ROOT)
    lines = [
        "# Qualitative URL audit",
        "",
        f"Generated {datetime.now(timezone.utc).isoformat()}.",
        "",
        "URLs were analyzed as text and were not visited. These examples were inspected",
        "during development and are not a representative or blind accuracy benchmark.",
        "",
        "| Scenario | Input | Risk | Status | Model version |",
        "|---|---|---:|---|---|",
    ]
    for scenario, url in EXAMPLES:
        r = detector.analyze("url", url)
        lines.append(
            f"| {scenario} | `{url}` | {r['score']:.2f} | {r['status']} | {r['model_version']} |"
        )
    lines += [
        "",
        "IANA maintains example.com for documentation ([IANA](https://www.iana.org/help/example-domains)).",
        "A high model score on that input is an unexpected false-positive signal for",
        "review, not evidence that IANA is running a phishing site. Popularity, identity",
        "and URL-shape cues do not establish current webpage safety.",
        "",
    ]
    (ROOT / "docs" / "QUALITATIVE_AUDIT.md").write_text(
        "\n".join(lines), encoding="utf-8"
    )
    print("Updated docs/QUALITATIVE_AUDIT.md")


if __name__ == "__main__":
    main()
