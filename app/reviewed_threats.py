"""Read the operator-reviewed exact URL list."""

import hashlib
import json
from datetime import datetime, UTC
from pathlib import Path
from urllib.parse import urlsplit

from .message_context import match_url
from .url_reputation import feed_revision

MAX_ENTRIES = 100


def exact_url(value, backend_host):
    url = match_url(value)
    if (
        len(url) > 500
        or not url.isascii()
        or urlsplit(url).hostname in (backend_host, "localhost", "127.0.0.1", "::1")
    ):
        raise ValueError("Enter an external HTTP(S) URL of up to 500 ASCII characters.")
    return url


def protection_policy(root, db, backend_host):
    entries = reviewed_threats(root, backend_host)
    now = datetime.now(UTC).isoformat(timespec="seconds")
    rows = db.execute(
        "SELECT url,reason,expires_at FROM confirmed_urls WHERE expires_at>? ORDER BY url",
        (now,),
    )
    entries = {entry["url"]: entry for entry in entries}
    entries.update((row["url"], dict(row)) for row in rows)
    mode = db.execute(
        "SELECT block_mode FROM protection_settings WHERE id=1"
    ).fetchone()
    return {
        "block_mode": mode["block_mode"],
        "reviewed_threats": list(entries.values()),
        "reputation_feeds": feed_revision(db, now),
    }


def protection_profile(base, policy):
    revision = hashlib.sha256(
        json.dumps([base["revision"], policy], sort_keys=True).encode()
    ).hexdigest()[:20]
    return {**base, **policy, "revision": revision}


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
            url = exact_url(entry["url"], backend_host)
            expires = datetime.fromisoformat(entry["expires_at"])
            reason = entry["reason"].strip()
            if expires.tzinfo is None or not now < expires or not reason:
                continue
        except ValueError, TypeError, KeyError, AttributeError:
            continue
        threats[url] = {
            "url": url,
            "expires_at": expires.isoformat(),
            "reason": reason[:160],
        }
    return list(threats.values())
