import io
import pytest

EXT_ID = "a" * 32


def post(client, csrf, path, payload):
    return client.post(path, json=payload, headers={"X-CSRF-Token": csrf})


def test_auth_required_and_csrf(app, alice):
    anonymous = app.test_client()
    assert anonymous.get("/api/history").status_code == 401
    client, csrf = alice
    assert client.post("/api/scan", json={"input": "example.com"}).status_code == 403
    assert post(client, csrf, "/api/scan", {"input": "example.com"}).status_code == 201


def test_private_history_analytics_export_and_delete(alice, bob):
    a, ac = alice
    b, bc = bob
    scan = post(a, ac, "/api/scan", {"kind": "url", "input": "alice-only.example"}).json
    assert a.get("/api/history").json["total"] == 1
    assert b.get("/api/history").json["total"] == 0
    assert b.get("/api/analytics").json["totals"]["url"] == 0
    assert b"alice-only.example" not in b.get("/api/history/export").data
    assert (
        b.delete(
            "/api/history/" + str(scan["id"]), headers={"X-CSRF-Token": bc}
        ).status_code
        == 404
    )
    assert (
        a.delete(
            "/api/history/" + str(scan["id"]), headers={"X-CSRF-Token": ac}
        ).status_code
        == 200
    )
    assert a.get("/api/history").json["total"] == 0


def test_history_clear_only_owner(alice, bob):
    a, ac = alice
    b, bc = bob
    for c, t in (alice, bob):
        post(c, t, "/api/scan", {"input": "example.com"})
    assert a.delete("/api/history", headers={"X-CSRF-Token": ac}).status_code == 200
    assert a.get("/api/history").json["total"] == 0
    assert b.get("/api/history").json["total"] == 1


def test_pair_scan_revoke_and_account_isolation(app, alice, bob):
    a, ac = alice
    b, bc = bob
    token = post(a, ac, "/api/extension-tokens", {"extension_id": EXT_ID}).json
    ext = app.test_client()
    headers = {
        "Authorization": "Bearer " + token["token"],
        "X-Extension-ID": EXT_ID,
        "Origin": "chrome-extension://" + EXT_ID,
    }
    preflight = ext.options("/api/scan", headers={"Origin": headers["Origin"]})
    assert preflight.status_code == 204
    assert preflight.headers["Access-Control-Allow-Origin"] == headers["Origin"]
    result = ext.post(
        "/api/scan",
        json={"input": "example.com", "request_id": "navigation-1"},
        headers=headers,
    )
    assert result.status_code == 201
    assert result.json["source"] == "extension"
    again = ext.post(
        "/api/scan",
        json={"input": "example.com", "request_id": "navigation-1"},
        headers=headers,
    )
    assert again.json["id"] == result.json["id"]
    assert a.get("/api/history").json["total"] == 1
    assert b.get("/api/history").json["total"] == 0
    assert (
        ext.post(
            "/api/scan", json={"kind": "message", "input": "Hello"}, headers=headers
        ).status_code
        == 403
    )
    assert ext.delete("/api/history", headers=headers).status_code == 403
    assert (
        ext.get(
            "/api/history", headers={**headers, "X-Extension-ID": "b" * 32}
        ).status_code
        == 401
    )
    assert (
        b.delete(
            "/api/extension-tokens",
            json={"id": token["id"]},
            headers={"X-CSRF-Token": bc},
        ).status_code
        == 200
    )
    assert ext.get("/api/protection-profile", headers=headers).status_code == 200
    a.delete(
        "/api/extension-tokens", json={"id": token["id"]}, headers={"X-CSRF-Token": ac}
    )
    assert ext.get("/api/protection-profile", headers=headers).status_code == 401


@pytest.mark.parametrize(
    "payload", [{}, [], {"kind": "unknown", "input": "example.com"}, {"input": 7}]
)
def test_bad_scan_payload(alice, payload):
    c, t = alice
    assert post(c, t, "/api/scan", payload).status_code == 400
    assert c.get("/api/history").json["total"] == 0


def test_bulk_partial_errors_and_counts(alice):
    c, t = alice
    result = post(
        c, t, "/api/bulk", {"urls": "example.com\nhttps://test.example/path\nnot a url"}
    ).json
    assert result["successful"] == 2
    assert result["total"] == 3
    assert result["results"][2]["row"] == 3
    assert "error" in result["results"][2]
    assert c.get("/api/analytics").json["totals"]["url"] == 2
    assert (
        post(c, t, "/api/bulk", {"urls": "\n".join(["example.com"] * 101)}).status_code
        == 400
    )


def test_csv_upload_column_and_utf8_validation(alice):
    c, t = alice
    result = c.post(
        "/api/bulk",
        data={
            "file": (
                io.BytesIO(b"name,url\nfirst,example.com\nsecond,https://test.example"),
                "links.csv",
            )
        },
        headers={"X-CSRF-Token": t},
    )
    assert result.status_code == 200
    assert result.json["successful"] == 2
    for data, name in (
        (b"\xff\xfe", "bad.txt"),
        (b"example.com", "bad.exe"),
        (b"one,two\na,b", "bad.csv"),
    ):
        assert (
            c.post(
                "/api/bulk",
                data={"file": (io.BytesIO(data), name)},
                headers={"X-CSRF-Token": t},
            ).status_code
            == 400
        )


def test_filters_pagination_and_message_counts(alice):
    c, t = alice
    for i in range(22):
        post(c, t, "/api/scan", {"input": f"https://example.com/{i}"})
    post(c, t, "/api/scan", {"kind": "message", "input": "Hello"})
    assert len(c.get("/api/history?page=1").json["scans"]) == 20
    assert len(c.get("/api/history?page=2").json["scans"]) == 3
    assert c.get("/api/history?kind=message").json["total"] == 1
    assert c.get("/api/analytics").json["totals"] == {"url": 22, "message": 1}
    assert c.get("/api/history?status=invalid").status_code == 400
    assert c.get("/api/history?page=no").status_code == 400


def test_csv_formula_injection_neutralized(alice):
    c, t = alice
    post(
        c,
        t,
        "/api/scan",
        {"kind": "message", "input": '=HYPERLINK("https://example.com")'},
    )
    data = c.get("/api/history/export").data.decode()
    assert "'=HYPERLINK" in data


def test_cross_origin_and_host_rejected(alice):
    c, t = alice
    assert (
        c.get("/api/history", headers={"Origin": "https://evil.example"}).status_code
        == 403
    )
    assert (
        c.get("/api/session", headers={"Host": "evil.example:5000"}).status_code == 400
    )


def test_logout_invalidates_session(alice):
    c, t = alice
    assert post(c, t, "/api/auth/logout", {}).status_code == 200
    assert c.get("/api/history").status_code == 401


def test_login_case_insensitive_and_wrong_password(alice):
    c, t = alice
    post(c, t, "/api/auth/logout", {})
    t = c.get("/api/session").json["csrf_token"]
    assert (
        post(
            c, t, "/api/auth/login", {"username": "ALICE", "password": "wrong-password"}
        ).status_code
        == 401
    )
    assert (
        post(
            c,
            t,
            "/api/auth/login",
            {"username": "ALICE", "password": "Local-test-password-2026"},
        ).status_code
        == 200
    )


def test_profile_identifies_only_current_account(alice, bob):
    a, _ = alice
    b, _ = bob
    assert a.get("/api/protection-profile").json["account"]["username"] == "alice"
    assert b.get("/api/protection-profile").json["account"]["username"] == "bob"


def test_firefox_pairing_binds_token_to_install_origin(alice):
    client, csrf = alice
    pairing_id = "d8059033-6d1a-4fce-b025-cb3088e0a1d2"
    origin = "moz-extension://" + pairing_id
    response = client.post(
        "/api/extension-tokens",
        json={"extension_id": pairing_id},
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 201
    preflight = client.options("/api/scan", headers={"Origin": origin})
    assert preflight.status_code == 204
    assert preflight.headers["Access-Control-Allow-Origin"] == origin
    headers = {
        "Authorization": "Bearer " + response.json["token"],
        "X-Extension-ID": pairing_id,
        "Origin": origin,
    }
    assert client.get("/api/protection-profile", headers=headers).status_code == 200
    headers["Origin"] = "moz-extension://15cbba6e-838f-4f10-a37d-f2fedbe37525"
    assert client.get("/api/protection-profile", headers=headers).status_code == 401
