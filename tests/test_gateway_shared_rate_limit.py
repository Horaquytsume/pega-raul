"""Tests that gateway rate keys are server-derived and globally capped."""
from __future__ import annotations

import sys
from collections import defaultdict, deque
from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import web_gateway  # noqa: E402

API_KEY = "test-only-api-key-that-is-over-32-characters"
ORIGIN = "https://gateway.example.test"


@pytest.fixture
def gateway(monkeypatch):
    monkeypatch.setenv("API_KEY", API_KEY)
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("WEB_PASSWORD_HASH", "test-hash")
    monkeypatch.setattr(web_gateway, "validate_password_hash", lambda value: value)
    peers: dict[str, deque[int]] = defaultdict(deque)
    api = FastAPI()

    @api.post("/api/analisar-url")
    async def analyze(request: Request):
        peer = request.client.host
        # Model the API's per-peer 10/minute analysis guard at the ASGI boundary.
        recent = peers[peer]
        recent.append(1)
        if len(recent) > 10:
            return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
        return {"peer": peer, "forwarded": request.headers.get("x-forwarded-for")}

    @api.get("/api/health")
    async def health():
        return {"ok": True}

    app = web_gateway.create_app(testing=True, api_app=api)
    with TestClient(app, raise_server_exceptions=False) as client:
        token_a = app.state.sessions.issue()
        token_b = app.state.sessions.issue()
        yield app, client, token_a, token_b, peers


def test_analysis_buckets_are_distinct_per_session_and_ignore_forged_ip(gateway):
    app, client, token_a, token_b, _ = gateway
    common = {
        "Origin": ORIGIN,
        "X-Forwarded-For": "198.51.100.77",
    }

    def analyze(token):
        return client.post(
            "/web/api/analisar-url",
            json={"url": "https://example.test/"},
            headers=common,
            cookies={web_gateway.COOKIE_NAME: token},
        )

    first_a = analyze(token_a)
    second_a = analyze(token_a)
    first_b = analyze(token_b)
    assert [first_a.status_code, second_a.status_code, first_b.status_code] == [200, 200, 200]
    peer_a = first_a.json()["peer"]
    assert second_a.json()["peer"] == peer_a
    assert first_b.json()["peer"] != peer_a
    assert peer_a.startswith("gateway-session-")
    assert "198.51.100.77" not in peer_a
    assert first_a.json()["forwarded"] is None


def test_per_session_analysis_cap_and_process_global_api_cap(gateway):
    app, client, token_a, token_b, peers = gateway
    headers = {"Origin": ORIGIN}

    def analyze(token):
        return client.post(
            "/web/api/analisar-url",
            json={"url": "https://example.test/"},
            headers=headers,
            cookies={web_gateway.COOKIE_NAME: token},
        )

    assert all(analyze(token_a).status_code == 200 for _ in range(10))
    assert analyze(token_a).status_code == 429
    assert analyze(token_b).status_code == 200


def test_global_api_cap_is_shared_across_sessions(gateway):
    app, client, token_a, token_b, _ = gateway
    app.state.api_global_throttle.limit = 1
    first = client.get("/web/api/health", cookies={web_gateway.COOKIE_NAME: token_a})
    blocked = client.get("/web/api/health", cookies={web_gateway.COOKIE_NAME: token_b})
    assert first.status_code == 200
    assert blocked.status_code == 429
    assert blocked.headers["retry-after"].isdigit()
