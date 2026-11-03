"""Frozen public popularity context; never a safety allowlist or network lookup."""

import csv
import hashlib
import json
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def load_snapshot():
    root = Path(__file__).resolve().parents[1]
    metadata = json.loads((root / "data/sources.json").read_text(encoding="utf-8"))[
        "popularity"
    ]
    path = root / "data/raw" / metadata["file"]
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    if digest.hexdigest() != metadata["sha256"]:
        raise ValueError("Popularity snapshot checksum mismatch")
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rankings = {
            row["Domain"].lower().rstrip("."): int(row["GlobalRank"])
            for row in csv.DictReader(stream)
        }
    return rankings, metadata.copy()
