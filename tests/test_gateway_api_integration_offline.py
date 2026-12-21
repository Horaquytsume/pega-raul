"""Offline integration coverage for the real web gateway and API ASGI apps."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(ROOT))

import api  # noqa: E402
import database  # noqa: E402
import web_gateway  # noqa: E402

API_KEY = "offline-integration-test-key-over-32-characters"
ORIGIN = "https://gateway.example.test"


@pytest.fixture
def real_gateway(tmp_path, monkeypatch):
    """Wire the production API ASGI app into the gateway with only test state."""
    monkeypatch.setenv("API_KEY", API_KEY)
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("WEB_PASSWORD_HASH", "synthetic-test-hash")
    monkeypatch.setattr(web_gateway, "validate_password_hash", lambda value: value)
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", str(tmp_path / "synthetic.sqlite3"))
    api.limiter._storage.reset()

    app = web_gateway.create_app(testing=True, api_app=api.app)
    with TestClient(app, raise_server_exceptions=False) as client:
        # These are two independently authenticated, synthetic server sessions.
        token_a = app.state.sessions.issue()
        token_b = app.state.sessions.issue()
        yield app, client, token_a, token_b
    api.limiter._storage.reset()


def test_real_gateway_session_limit_isolated(real_gateway):
    _, client, token_a, token_b = real_gateway
    headers = {"Origin": ORIGIN}

    def analyze(token):
        return client.post(
            "/web/api/analisar-url",
            json={"url": "https://example.com/", "resolver_dns": False},
            headers=headers,
            cookies={web_gateway.COOKIE_NAME: token},
        )

    # Real API endpoint; resolver_dns=False and ASGITransport keep this offline.
    for _ in range(10):
        response = analyze(token_a)
        assert response.status_code == 200, response.text
    exhausted = analyze(token_a)
    assert exhausted.status_code == 429
    assert exhausted.json() == {"detail": "Rate limit exceeded"}

    # The exhausted session's bucket must not block this second authenticated user.
    other_session = analyze(token_b)
    assert other_session.status_code == 200, other_session.text



def test_gateway_level_cap_is_shared_across_sessions(real_gateway):
    app, client, token_a, token_b = real_gateway
    app.state.api_global_throttle.limit = 1
    first = client.get("/web/api/health", cookies={web_gateway.COOKIE_NAME: token_a})
    second = client.get("/web/api/health", cookies={web_gateway.COOKIE_NAME: token_b})
    assert first.status_code == 200
    assert second.status_code == 429
    assert second.headers["retry-after"].isdigit()


def test_real_backend_api_requires_key_at_its_route_boundary(real_gateway):
    _, _, _, _ = real_gateway
    with TestClient(api.app, raise_server_exceptions=False) as direct:
        missing = direct.get("/api/ranking")
        assert missing.status_code == 401
        assert missing.json() == {"detail": "Unauthorized"}
        authorized = direct.get("/api/ranking", headers={"X-API-Key": API_KEY})
        assert authorized.status_code == 200, authorized.text
