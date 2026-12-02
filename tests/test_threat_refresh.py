from datetime import UTC, datetime
from io import BytesIO

import pytest

from app.db import get_db
from app.threat_refresh import ThreatRefresher
from app.url_reputation import feed_revision, match_reputation, replace_feed


def test_successful_refresh_matches_exact_url_only(app, monkeypatch):
    target = "https://trusted.example/malicious-file"
    monkeypatch.setattr("app.threat_refresh.download_openphish", lambda: [target])
    refresher = ThreatRefresher(app)
    refresher._refresh()
    assert refresher.status()["records"] == 1
    with app.app_context():
        db = get_db()
        feeds = feed_revision(db, datetime.now(UTC).isoformat())
        assert match_reputation(db, target, feeds) == ("openphish", "Dangerous")
        assert match_reputation(db, "https://trusted.example/", feeds) is None


def test_failed_refresh_preserves_existing_snapshot(app, monkeypatch):
    with app.app_context():
        now = datetime.now(UTC)
        replace_feed(get_db(), "openphish", ["https://bad.example/path"], now, now)

    def unavailable():
        raise OSError("unavailable")

    monkeypatch.setattr("app.threat_refresh.download_openphish", unavailable)
    refresher = ThreatRefresher(app)
    refresher._refresh()
    assert refresher.status()["error"]
    with app.app_context():
        assert (
            get_db()
            .execute("SELECT COUNT(*) AS n FROM url_reputation_entries")
            .fetchone()["n"]
            == 1
        )


def test_recent_persisted_snapshot_prevents_restart_download(app):
    app.config["AUTO_REPUTATION_ENABLED"] = True
    with app.app_context():
        now = datetime.now(UTC)
        replace_feed(get_db(), "openphish", ["https://bad.example/path"], now, now)
        refresher = ThreatRefresher(app)
        assert refresher.maybe_refresh() is False
        assert refresher.status()["records"] == 1
        assert refresher.status()["last_success"]


def test_disabled_refresh_does_not_start(app):
    assert app.extensions["threat_refresher"].maybe_refresh() is False


@pytest.mark.parametrize(
    "payload", [b"", b"<html>gateway unavailable</html>", b"not-a-url\n" * 10]
)
def test_download_rejects_invalid_provider_response(monkeypatch, payload):
    from app.threat_refresh import download_openphish

    monkeypatch.setattr(
        "app.threat_refresh.urlopen", lambda *args, **kwargs: BytesIO(payload)
    )
    with pytest.raises(ValueError):
        download_openphish()
