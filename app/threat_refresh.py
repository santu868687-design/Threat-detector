"""Refresh a fixed public research feed during active use of the application."""

import threading
import time
from datetime import UTC, datetime, timedelta
from urllib.request import Request, urlopen

from .db import get_db
from .url_reputation import replace_feed, reputation_key

OPENPHISH_URL = (
    "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
)
MAX_BYTES = 5 * 1024 * 1024


def download_openphish():
    request = Request(
        OPENPHISH_URL, headers={"User-Agent": "AI-PhishGuard-Academic/1.8"}
    )
    with urlopen(request, timeout=8) as response:
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Threat feed exceeds the download limit.")
    candidates = raw.decode("utf-8-sig").splitlines()
    valid = []
    invalid = 0
    for line in candidates:
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        try:
            reputation_key(value)
            if not value.startswith(("http://", "https://")):
                raise ValueError("Expected full URL.")
            valid.append(value)
        except ValueError:
            invalid += 1
    if not valid or invalid > max(3, len(valid) // 10):
        raise ValueError("Threat feed is empty or has too many invalid records.")
    return valid


class ThreatRefresher:
    def __init__(self, app):
        self.app = app
        self.lock = threading.Lock()
        self.running = False
        self.next_attempt = 0
        self.last_success = None
        self.error = None
        self.count = 0

    def status(self):
        with self.lock:
            return {
                "enabled": self.app.config["AUTO_REPUTATION_ENABLED"],
                "refreshing": self.running,
                "last_success": self.last_success,
                "error": self.error,
                "records": self.count,
            }

    def maybe_refresh(self):
        with self.lock:
            if (
                not self.app.config["AUTO_REPUTATION_ENABLED"]
                or self.running
                or time.monotonic() < self.next_attempt
            ):
                return False
            previous = (
                get_db()
                .execute(
                    "SELECT expires_at FROM url_reputation_feeds WHERE source='openphish'"
                )
                .fetchone()
            )
            if previous:
                observed = datetime.fromisoformat(previous["expires_at"]) - timedelta(
                    hours=24
                )
                wait = (
                    observed + timedelta(hours=12) - datetime.now(UTC)
                ).total_seconds()
                if wait > 0:
                    self.last_success = observed.isoformat(timespec="seconds")
                    self.count = (
                        get_db()
                        .execute(
                            "SELECT COUNT(*) AS n FROM url_reputation_entries WHERE source='openphish'"
                        )
                        .fetchone()["n"]
                    )
                    self.next_attempt = time.monotonic() + wait
                    return False
            self.running = True
            self.next_attempt = time.monotonic() + 300
        threading.Thread(
            target=self._refresh, name="phishguard-threat-refresh", daemon=True
        ).start()
        return True

    def _refresh(self):
        try:
            values = download_openphish()
            now = datetime.now(UTC)
            with self.app.app_context():
                count, _ = replace_feed(get_db(), "openphish", values, now, now)
            with self.lock:
                self.count = count
                self.last_success = now.isoformat(timespec="seconds")
                self.error = None
                self.next_attempt = time.monotonic() + 12 * 3600
        except Exception:
            # Keep provider exceptions, including response bodies, out of public
            # diagnostics. A failed download never removes a valid snapshot.
            self.app.logger.warning(
                "Automatic OpenPhish refresh failed; retaining the current snapshot."
            )
            with self.lock:
                self.error = "The threat feed could not be refreshed. Existing unexpired records remain active."
        finally:
            with self.lock:
                self.running = False
