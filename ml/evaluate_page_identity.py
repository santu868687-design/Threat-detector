"""Static archive audit of the identity rule, not browser or combined-model accuracy.

Never executes archived scripts or visits captured URLs. CSS visibility and dynamic
DOM are unavailable: reported results are a static proxy with explicit limits.
"""

import argparse
import json
import re
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

from openpyxl import load_workbook

from app.page_identity import apply_page_identity, identity_policy


class Claims(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.text_tag = None
        self.password = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag in {"title", "h1", "h2"}:
            self.text_tag = tag
        if tag == "input" and attributes.get("type", "").lower() == "password":
            if not ({"hidden", "disabled", "readonly"} & attributes.keys()):
                style = attributes.get("style", "").replace(" ", "").lower()
                self.password |= (
                    "display:none" not in style and "visibility:hidden" not in style
                )

    def handle_endtag(self, tag):
        if self.text_tag == tag:
            self.text_tag = None

    def handle_data(self, data):
        if self.text_tag and sum(map(len, self.parts)) < 2432:
            self.parts.append(data[: 160 if self.text_tag != "title" else 512])

    def observations(self, policy):
        text = " ".join(self.parts).lower()
        brands = [
            brand["id"]
            for brand in policy["brands"]
            if any(
                re.search(r"(?<![a-z0-9])" + re.escape(alias) + r"(?![a-z0-9])", text)
                for alias in brand["aliases"]
            )
        ][:3]
        return {
            "brands": brands,
            "password_fields": self.password,
            "login_language": bool(
                re.search(
                    r"\b(?:sign[ -]?in|log[ -]?in|password|account verification|verify (?:your )?account)\b",
                    text,
                )
            ),
            "cross_site_password_post": False,
            "insecure_password": False,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("mapping", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    policy = identity_policy(Path(__file__).resolve().parents[1])
    workbook = load_workbook(args.mapping, read_only=True, data_only=True)
    rows = workbook.active.values
    assert next(rows) == ("serial_number", "url", "label")
    mapped = {int(serial): (url, int(label)) for serial, url, label in rows}
    workbook.close()
    counts = Counter()
    with ZipFile(args.archive) as archive:
        for entry in archive.infolist():
            name = PurePosixPath(entry.filename)
            serial = re.search(r"(?:^|\D)(\d+)$", name.stem)
            if name.suffix.lower() not in {".txt", ".html", ".htm"} or not serial:
                continue
            match = mapped.get(int(serial.group(1)))
            if not match or entry.file_size > 2 * 1024 * 1024:
                continue
            url, label = match
            reader = Claims()
            reader.feed(archive.read(entry).decode("utf-8-sig", errors="replace"))
            result = {"input": url, "score": 0, "status": "Safe", "flags": []}
            apply_page_identity(result, reader.observations(policy), policy)
            triggered = result["score"] == 75
            counts[
                ("tp" if label else "fp") if triggered else ("fn" if label else "tn")
            ] += 1
    tp, fp, fn, tn = (counts[key] for key in ("tp", "fp", "fn", "tn"))
    report = {
        "policy": policy["version"],
        "counts": dict(counts),
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "scope": "All available mapped CompPhish captures; rule-only static proxy, not a new held-out combined-system test.",
        "limitations": "No CSS, layout or JavaScript execution; visible password fields approximated from markup. Labels inherited from source. Correlated pages are not grouped. No thresholds fitted here.",
    }
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
