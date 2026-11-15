from datetime import UTC, datetime

from app.db import get_db
from app.url_reputation import replace_feed


def test_only_paired_extensions_can_supply_page_signals(app, alice):
    client, csrf = alice
    headers = {"X-CSRF-Token": csrf}
    url = "https://example.org/checkout"
    cross_site = {"credential_fields": True, "cross_site_submission": True}
    assert (
        client.post(
            "/api/scan",
            headers=headers,
            json={"input": url, "page_signals": cross_site},
        ).status_code
        == 403
    )
    extension_id = "a" * 32
    token = client.post(
        "/api/extension-tokens", headers=headers, json={"extension_id": extension_id}
    ).json["token"]
    paired = {
        "Authorization": f"Bearer {token}",
        "X-Extension-ID": extension_id,
        "Origin": f"chrome-extension://{extension_id}",
    }
    extension = app.test_client()
    invalid = (
        {"credential_fields": False, "cross_site_submission": True},
        {**cross_site, "form_action": "https://example.org/"},
        {**cross_site, "credential_fields": 1},
    )
    for signals in invalid:
        assert (
            extension.post(
                "/api/scan",
                headers=paired,
                json={"input": url, "page_signals": signals},
            ).status_code
            == 400
        )
    for metrics in ([0] * 7, [0, 0, 0, 1, 0, 0, 0, 0], [0] * 7 + [2]):
        assert (
            extension.post(
                "/api/scan",
                headers=paired,
                json={
                    "input": url,
                    "page_signals": cross_site,
                    "page_metrics": metrics,
                },
            ).status_code
            == 400
        )

    detector = app.extensions["detector"]
    original = detector.analyze

    def borderline(kind, value):
        return {**original(kind, value), "score": 24.0}

    detector.analyze = borderline
    for signals, status in (
        ({"credential_fields": False, "cross_site_submission": False}, "Safe"),
        ({"credential_fields": True, "cross_site_submission": False}, "Safe"),
        (cross_site, "Safe"),
    ):
        response = extension.post(
            "/api/scan", headers=paired, json={"input": url, "page_signals": signals}
        )
        assert response.status_code == 201
        result = response.json
        assert result["status"] == status
        assert result["page_signals"] == signals
        assert result["score"] == 24
        assert (
            any("different site" in flag for flag in result["flags"])
            == signals["cross_site_submission"]
        )

    dangerous = "https://example.org/confirmed"
    with app.app_context():
        now = datetime.now(UTC)
        replace_feed(get_db(), "urlhaus", [dangerous], now, now)
    result = extension.post(
        "/api/scan",
        headers=paired,
        json={
            "input": dangerous,
            "page_signals": {
                "credential_fields": False,
                "cross_site_submission": False,
            },
        },
    ).json
    assert result["status"] == "Dangerous"
    assert result["reputation_source"] == "urlhaus"
