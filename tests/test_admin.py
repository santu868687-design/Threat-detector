from app.db import get_db


KEY = "test-operator-key-that-is-long-enough"


def admin_post(client, csrf, action, **fields):
    return client.post("/admin/" + action, data={"csrf_token": csrf, **fields})


def test_admin_requires_operator_key_and_csrf(app, alice, bob):
    app.config["REVIEW_KEY"] = KEY
    a, csrf = alice
    b, other_csrf = bob
    assert b"Accounts and data" not in app.test_client().get("/admin").data
    assert b"Accounts and data" not in a.get("/admin").data
    assert admin_post(a, "invalid", "unlock", key=KEY).status_code == 403
    assert admin_post(a, csrf, "unlock", key="wrong").status_code == 403
    assert admin_post(a, csrf, "unlock", key=KEY).status_code == 303
    assert b"Accounts and data" in a.get("/admin").data
    assert admin_post(b, other_csrf, "policy", mode="dangerous").status_code == 403
    assert admin_post(a, csrf, "lock").status_code == 303
    assert b"Accounts and data" not in a.get("/admin").data


def test_admin_form_preserves_same_origin_and_rejects_cross_site(app, alice):
    app.config["REVIEW_KEY"] = KEY
    client, csrf = alice
    assert client.get("/admin").headers["Referrer-Policy"] == "same-origin"
    assert client.get("/api/session").headers["Referrer-Policy"] == "no-referrer"
    fields = {"csrf_token": csrf, "key": KEY}
    for origin in ("null", "https://unrelated.example"):
        response = client.post("/admin/unlock", data=fields, headers={"Origin": origin})
        assert response.status_code == 403
        assert (
            response.json["error"] == "Cross-origin browser requests are not permitted."
        )
    assert (
        client.post(
            "/admin/unlock", data=fields, headers={"Origin": "http://localhost"}
        ).status_code
        == 303
    )


def test_admin_exact_rule_precedes_model_and_expires(app, alice):
    app.config["REVIEW_KEY"] = KEY
    client, csrf = alice
    headers = {"X-CSRF-Token": csrf}
    root = "https://github.com/"
    url = root + "example/project/releases/download/v1/program.exe"
    before = client.get("/api/protection-profile").json
    assert before["block_mode"] == "confirmed"
    assert admin_post(client, csrf, "unlock", key=KEY).status_code == 303
    assert (
        admin_post(
            client, csrf, "add-rules", urls=url, reason="Verified fixture", hours="1"
        ).status_code
        == 303
    )
    profile = client.get("/api/protection-profile").json
    assert profile["revision"] != before["revision"]
    assert [rule["url"] for rule in profile["reviewed_threats"]] == [url]
    exact = client.post("/api/scan", headers=headers, json={"input": url}).json
    assert exact["status"] == "Dangerous"
    assert exact["confirmed_threat"] is True
    assert exact["revision"] == profile["revision"]
    for other in (root, url + "?other=1"):
        result = client.post("/api/scan", headers=headers, json={"input": other}).json
        assert result["status"] == "Safe"
        assert "confirmed_threat" not in result
    with app.app_context():
        db = get_db()
        with db:
            db.execute(
                "UPDATE confirmed_urls SET expires_at='2000-01-01T00:00:00+00:00'"
            )
    assert client.get("/api/protection-profile").json["reviewed_threats"] == []
    result = client.post("/api/scan", headers=headers, json={"input": url}).json
    assert result["status"] == "Safe"
    assert admin_post(client, csrf, "policy", mode="dangerous").status_code == 303
    assert client.get("/api/protection-profile").json["block_mode"] == "dangerous"
