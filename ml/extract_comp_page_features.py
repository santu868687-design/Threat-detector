"""Extract counts from archived text captures without loading them into a browser."""

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.parse import urljoin, urlsplit
from zipfile import ZipFile

from openpyxl import load_workbook


CAP = 2048
MAX_MEMBER = 2 * 1024 * 1024
EMPTY = {"", "#", "null", "javascript:void(0)"}
GENERIC_TITLES = {"", "index", "home", "page"}
ATTRIBUTES = ("href", "src", "action")
FIELDS = (
    "url",
    "label",
    "form_count",
    "image_count",
    "link_count",
    "same_host_links",
    "external_host_links",
    "empty_links",
    "missing_title",
    "external_script",
    "credential_fields",
    "cross_site_submission",
)


class Metadata(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = 0
        self.images = 0
        self.base = None
        self.links = set()
        self.link_entries = 0
        self.scripts = []
        self.title = []
        self.title_seen = False
        self.title_open = False
        self.form_id = None
        self.form_entries = {}
        self.named_forms = {}
        self.credentials = set()

    def handle_starttag(self, tag, attrs):
        first = {}
        for key, value in attrs:
            first.setdefault(key, value or "")
        if self.link_entries < CAP:
            for key in ATTRIBUTES:
                if key in first:
                    self.links.add(first[key].strip())
                    self.link_entries += 1
                    break
        if tag == "base" and self.base is None and "href" in first:
            self.base = first["href"].strip()
        if tag == "script" and len(self.scripts) < CAP and "src" in first:
            self.scripts.append(first["src"].strip())
        if tag == "form" and self.form_id is None:
            self.forms += 1
            self.form_id = self.forms
            self.form_entries[self.form_id] = first.get("action", "").strip()
            if first.get("id"):
                self.named_forms.setdefault(first["id"], self.form_id)
        if tag == "img":
            self.images += 1
        if tag == "title" and not self.title_seen:
            self.title_seen = True
            self.title_open = True
        if tag == "input" and not any(
            key in first for key in ("hidden", "disabled", "readonly")
        ):
            kind = first.get("type", "").lower()
            auto = first.get("autocomplete", "").lower().split()
            if kind == "password" or "one-time-code" in auto:
                owner = first.get("form") or self.form_id
                self.credentials.add(owner)

    def handle_endtag(self, tag):
        if tag == "form":
            self.form_id = None
        if tag == "title":
            self.title_open = False

    def handle_data(self, data):
        if self.title_open:
            self.title.append(data)

    def counts(self, document_url):
        base = resolve(document_url, self.base) if self.base is not None else None
        base = base or document_url
        host = urlsplit(document_url).hostname
        same_host = external_host = empty = 0
        for value in self.links:
            if value.lower() in EMPTY:
                empty += 1
                continue
            resolved = resolve(base, value)
            if resolved:
                if urlsplit(resolved).hostname == host:
                    same_host += 1
                else:
                    external_host += 1
        cross_site = False
        for owner in self.credentials:
            form_id = self.named_forms.get(owner) if isinstance(owner, str) else owner
            action = self.form_entries.get(form_id)
            if action:
                target = resolve(base, action)
                if target and urlsplit(target).hostname != host:
                    cross_site = True
                    break
        return (
            min(self.forms, CAP),
            min(self.images, CAP),
            len(self.links),
            same_host,
            external_host,
            empty,
            int("".join(self.title).strip().lower() in GENERIC_TITLES),
            int(
                any(
                    target and urlsplit(target).hostname != host
                    for target in (
                        resolve(base, value) for value in self.scripts if value
                    )
                )
            ),
            int(bool(self.credentials)),
            int(cross_site),
        )


def resolve(base, value):
    try:
        resolved = urljoin(base, value)
        parts = urlsplit(resolved)
        if parts.scheme in ("http", "https") and parts.hostname:
            return resolved
    except ValueError:
        pass
    return None


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("mapping", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    workbook = load_workbook(args.mapping, read_only=True, data_only=True)
    rows = workbook.active.values
    assert next(rows) == ("serial_number", "url", "label")
    mapped = {int(serial): (url, int(label)) for serial, url, label in rows}
    workbook.close()
    counts = Counter()
    with (
        ZipFile(args.archive) as archive,
        args.output.open("w", encoding="utf-8", newline="") as stream,
    ):
        writer = csv.writer(stream)
        writer.writerow(FIELDS)
        members = {}
        for entry in archive.infolist():
            name = PurePosixPath(entry.filename)
            if name.suffix.lower() not in (".htm", ".html", ".txt"):
                continue
            token = re.search(r"(?:^|\D)(\d+)$", name.stem)
            if token:
                serial = int(token.group(1))
                if serial in members:
                    raise ValueError(f"Duplicate capture filename for serial {serial}")
                members[serial] = entry
        print(
            f"Mapped rows {len(mapped)}, recognizable archives entries {len(members)}",
            flush=True,
        )
        for serial, (url, label) in mapped.items():
            entry = members.get(serial)
            if not entry:
                counts[f"missing_{label}"] += 1
                continue
            if entry.file_size > MAX_MEMBER:
                counts[f"oversize_{label}"] += 1
                continue
            if not resolve(url, url):
                counts[f"invalid_url_{label}"] += 1
                continue
            try:
                with archive.open(entry) as member:
                    payload = member.read(MAX_MEMBER + 1)
                if len(payload) > MAX_MEMBER:
                    counts[f"oversize_{label}"] += 1
                    continue
                reader = Metadata()
                reader.feed(payload.decode("utf-8-sig", errors="replace"))
                reader.close()
                result = reader.counts(url)
            except ValueError, OverflowError, AssertionError:
                counts[f"parse_error_{label}"] += 1
                continue
            writer.writerow((url, label, *result))
            counts[f"processed_{label}"] += 1
    report = {
        "archive_sha256": sha256(args.archive),
        "mapping_sha256": sha256(args.mapping),
        "source": "https://data.mendeley.com/datasets/fmbs4kp9wz/4",
        "max_bytes_per_member": MAX_MEMBER,
        "max_entries_per_count": CAP,
        "counts": dict(counts),
    }
    args.output.with_suffix(".json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
