from datetime import UTC, datetime, timedelta
from io import BytesIO

import pytest

from app.db import get_db
from app.url_reputation import replace_feed


def test_exact_reputation_precedence_expiry_and_profile(app, alice):
    client, csrf = alice
    headers = {"X-CSRF-Token": csrf}
    target = "https://example.org/Releases/file.exe?build=1"
    now = datetime.now(UTC)
    initial = client.get("/api/protection-profile").json["revision"]

    def scan(url):
        response = client.post("/api/scan", json={"input": url}, headers=headers)
        assert response.status_code == 201
        return response.json

    with app.app_context():
        db = get_db()
        replace_feed(db, "reviewed-legitimate", [target], now, now)
        replace_feed(db, "urlhaus", [target], now, now)
        with pytest.raises(ValueError):
            replace_feed(db, "urlhaus", ["invalid"], now, now)
        with pytest.raises(ValueError):
            replace_feed(db, "urlhaus", [target], now - timedelta(minutes=10), now)

    profile = client.get("/api/protection-profile").json
    assert profile["revision"] != initial
    assert target not in str(profile)
    match = scan("https://EXAMPLE.ORG:443/Releases/file.exe?build=1#fragment")
    assert match["confirmed_threat"] is True
    assert match["model_version"] == "urlhaus"
    assert match["revision"] == profile["revision"]
    for other in (
        target.replace("build=1", "build=2"),
        target.lower(),
        "https://example.org",
    ):
        assert scan(other)["model_version"] == "test"

    with app.app_context():
        db = get_db()
        with db:
            db.execute(
                "UPDATE url_reputation_feeds SET expires_at='2000' WHERE source='urlhaus'"
            )
    assert client.get("/api/protection-profile").json["revision"] != profile["revision"]
    assert scan(target)["model_version"] == "reviewed-legitimate"
    assert scan(target)["confirmed_threat"] is False


def test_reputation_cli_imports_utf8_snapshot(app, tmp_path):
    path = tmp_path / "feed.txt"
    path.write_text(
        "# Test snapshot\nhttps://example.org/report\n", encoding="utf-8-sig"
    )
    now = datetime.now(UTC).isoformat()
    result = app.test_cli_runner().invoke(
        args=["import-url-reputation", "openphish", str(path), "--observed-at", now]
    )
    assert result.exit_code == 0, result.output
    assert "Installed 1 exact URL hashes" in result.output


def test_reputation_admin_upload_and_removal(app, alice):
    key = "fixture-key-only-for-admin-testing-123"
    app.config["REVIEW_KEY"] = key
    client, csrf = alice
    source = "openphish"
    data = {"csrf_token": csrf, "source": source}
    assert client.post("/admin/remove-reputation", data=data).status_code == 403
    assert (
        client.post("/admin/unlock", data={"csrf_token": csrf, "key": key}).status_code
        == 303
    )
    response = client.post(
        "/admin/import-reputation",
        data={
            **data,
            "observed_at": datetime.now(UTC).isoformat(),
            "snapshot": (BytesIO(b"https://example.org/confirmed\n"), "snapshot.txt"),
        },
    )
    assert response.status_code == 303
    assert b"Imported 1 exact URLs" in client.get("/admin").data
    assert (
        client.get("/api/protection-profile").json["reputation_feeds"][0]["source"]
        == source
    )
    assert client.post("/admin/remove-reputation", data=data).status_code == 303
    assert client.get("/api/protection-profile").json["reputation_feeds"] == []
