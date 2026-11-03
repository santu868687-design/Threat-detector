import pytest
from app import create_app


class StubDetector:
    """Deterministic API contract fixture; model accuracy is evaluated separately."""

    def profile(self):
        return {
            "revision": "test-v1",
            "models": {"url": {"version": "test"}, "message": {"version": "test"}},
        }

    def analyze(self, kind, value):
        from app.detection import validate_url

        if (
            kind not in ("url", "message")
            or not isinstance(value, str)
            or not value.strip()
        ):
            raise ValueError("Invalid scan input")
        if kind == "url":
            value = validate_url(value)
        return {
            "kind": kind,
            "input": value,
            "score": 12.5,
            "status": "Safe",
            "flags": ["Test observation"],
            "model_version": "test",
            "policy_version": "test",
            "revision": "test-v1",
            "model_signals": [],
            "thresholds": {"suspicious": 30, "dangerous": 50},
            "summary": "Test result",
            "score_meaning": "Test fixture",
            "limitations": "Not a real model prediction",
        }


@pytest.fixture
def app(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "DATABASE": str(tmp_path / "test.sqlite3"),
            "SECRET_KEY": "test-only-secret",
        }
    )
    app.extensions["detector"] = StubDetector()
    return app


def signed_client(app, username):
    client = app.test_client()
    csrf = client.get("/api/session").json["csrf_token"]
    response = client.post(
        "/api/auth/register",
        json={"username": username, "password": "Local-test-password-2026"},
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 200
    return client, response.json["csrf_token"]


@pytest.fixture
def alice(app):
    return signed_client(app, "alice")


@pytest.fixture
def bob(app):
    return signed_client(app, "bob")
