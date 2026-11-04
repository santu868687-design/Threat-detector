"""Read the operator-reviewed exact URL list."""

import json
from datetime import datetime, UTC
from pathlib import Path
from urllib.parse import urlsplit

from .message_context import match_url

MAX_ENTRIES = 100


def reviewed_threats(root: Path, backend_host: str):
    path = root / "config" / "reviewed_threats.json"
    now = datetime.now(UTC)
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))
    except OSError, ValueError:
        return []
    if not isinstance(entries, list):
        return []
    threats = {}
    for entry in entries[:MAX_ENTRIES]:
        try:
            url = match_url(entry["url"])
            parsed = urlsplit(url)
            expires = datetime.fromisoformat(entry["expires_at"])
            reason = entry["reason"].strip()
            if (
                expires.tzinfo is None
                or not now < expires
                or not reason
                or len(url) > 500
                or not url.isascii()
                or parsed.hostname in (backend_host, "localhost", "127.0.0.1", "::1")
                or parsed.username is not None
            ):
                continue
        except ValueError, TypeError, KeyError, AttributeError:
            continue
        threats[url] = {
            "url": url,
            "expires_at": expires.isoformat(),
            "reason": reason[:160],
        }
    return list(threats.values())
