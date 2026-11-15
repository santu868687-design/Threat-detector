"""Locally imported, expiring evidence for exact navigable URLs."""

import hashlib
import re
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import click

from .db import get_db
from .message_context import match_url

MAX_ENTRIES = 100_000
SOURCES = {
    "openphish": "Dangerous",
    "urlhaus": "Dangerous",
    "reviewed-legitimate": "Safe",
}
SOURCE_LIFETIMES = {
    "openphish": timedelta(hours=24),
    "urlhaus": timedelta(hours=24),
    "reviewed-legitimate": timedelta(days=7),
}


def reputation_key(value):
    if not 1 <= len(value) <= 4096:
        raise ValueError("Invalid URL length.")
    url = match_url(value)
    parsed = urlsplit(url)
    if parsed.hostname == "localhost" or not url.isascii():
        raise ValueError("Expected a public ASCII URL.")
    # Exclude spellings browsers may normalize to a different path.
    if any(segment in {".", ".."} for segment in parsed.path.split("/")) or re.search(
        r"%2e", parsed.path, re.I
    ):
        raise ValueError("Ambiguous URL path.")
    return hashlib.sha256(url.encode("ascii")).hexdigest()


def feed_revision(db, now):
    return [
        dict(row)
        for row in db.execute(
            "SELECT source,revision,expires_at FROM url_reputation_feeds "
            "WHERE expires_at>? ORDER BY source",
            (now,),
        )
    ]


def match_reputation(db, value, feeds):
    if not feeds:
        return None
    try:
        key = reputation_key(value)
    except ValueError:
        return None
    active = {feed["source"]: feed["revision"] for feed in feeds}
    rows = db.execute(
        "SELECT e.source,f.revision FROM url_reputation_entries e "
        "JOIN url_reputation_feeds f ON e.source=f.source WHERE e.url_hash=? "
        "ORDER BY CASE WHEN e.source='reviewed-legitimate' THEN 1 ELSE 0 END, e.source",
        (key,),
    )
    for row in rows:
        if active.get(row["source"]) == row["revision"]:
            return row["source"], SOURCES[row["source"]]
    return None


def replace_feed(db, source, values, observed, now):
    if observed.tzinfo is None or observed > now + timedelta(minutes=5):
        raise ValueError("Supply the snapshot observation time in UTC.")
    expires = observed.astimezone(UTC) + SOURCE_LIFETIMES[source]
    if expires <= now:
        raise ValueError("This snapshot has already expired.")
    keys = set()
    for line in values:
        value = line.strip()
        if value and not value.startswith("#"):
            if not value.startswith(("https://", "http://")):
                raise ValueError(
                    "Use a text file with one complete HTTP(S) URL per line."
                )
            keys.add(reputation_key(value))
            if len(keys) > MAX_ENTRIES:
                raise ValueError(f"A snapshot can contain at most {MAX_ENTRIES} URLs.")
    if not keys:
        raise ValueError("An empty snapshot cannot replace an existing feed.")
    expires_at = expires.isoformat(timespec="seconds")
    keys = sorted(keys)
    revision = hashlib.sha256("\n".join(keys).encode("ascii")).hexdigest()
    with db:
        updated = db.execute(
            "INSERT INTO url_reputation_feeds (source,revision,expires_at) VALUES (?,?,?) "
            "ON CONFLICT (source) DO UPDATE SET revision=excluded.revision,expires_at=excluded.expires_at "
            "WHERE url_reputation_feeds.expires_at<=excluded.expires_at",
            (source, revision, expires_at),
        )
        if not updated.rowcount:
            raise ValueError("A newer snapshot is already installed.")
        db.execute("DELETE FROM url_reputation_entries WHERE source=?", (source,))
        # A bounded batch avoids per-entry round trips on hosted PostgreSQL.
        for start in range(0, len(keys), 400):
            batch = keys[start : start + 400]
            db.execute(
                "INSERT INTO url_reputation_entries (source,url_hash) VALUES "
                + ",".join("(?,?)" for _ in batch),
                tuple(value for key in batch for value in (source, key)),
            )
    return len(keys), expires_at


def register_reputation_cli(app):
    @app.cli.command("import-url-reputation")
    @click.argument("source", type=click.Choice(tuple(SOURCES)))
    @click.argument(
        "snapshot", type=click.Path(exists=True, dir_okay=False, path_type=None)
    )
    @click.option(
        "--observed-at",
        required=True,
        help="Snapshot observation time in ISO 8601 UTC.",
    )
    def import_url_reputation(source, snapshot, observed_at):
        """Replace a reputation source from a local URL text file."""
        try:
            with open(snapshot, encoding="utf-8-sig") as stream:
                count, expiry = replace_feed(
                    get_db(),
                    source,
                    stream,
                    datetime.fromisoformat(observed_at),
                    datetime.now(UTC),
                )
        except (OSError, ValueError) as error:
            raise click.ClickException(str(error)) from error
        click.echo(f"Installed {count} exact URL hashes. Expires {expiry}.")
