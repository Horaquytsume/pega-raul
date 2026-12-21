"""Additional fail-closed tests for HTTP framing and consent validation."""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
os.environ.setdefault("API_KEY", "test-only-api-key-that-is-over-32-characters")
os.environ.setdefault("ALLOWED_ORIGINS", "https://frontend.example,http://localhost:5500")

import api  # noqa: E402
import database  # noqa: E402
from security import SecurityMiddleware  # noqa: E402

KEY = "test-only-api-key-that-is-over-32-characters"


@pytest.mark.parametrize(
    "framing_headers",
    [
        [(b"content-length", b"0"), (b"content-length", b"100")],
        [(b"content-length", b"0"), (b"transfer-encoding", b"chunked")],
        [(b"content-length", b"-1")],
        [(b"content-length", b"+1")],
        [(b"transfer-encoding", b"gzip")],
        [(b"transfer-encoding", b"chunked"), (b"transfer-encoding", b"chunked")],
    ],
)
def test_ambiguous_or_invalid_http_framing_is_rejected_before_application(framing_headers):
    called = False

    async def inner(scope, receive, send):
        nonlocal called
        called = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = SecurityMiddleware(inner)
    scope = {
        "type": "http", "method": "POST", "path": "/api/denuncias",
        "headers": [(b"x-api-key", KEY.encode("ascii")), *framing_headers],
        "client": ("127.0.0.1", 12345), "server": ("testserver", 80),
        "scheme": "http", "query_string": b"", "http_version": "1.1",
    }
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(middleware(scope, receive, send))
    assert not called
    assert sent[0]["status"] == 400
    assert b"Invalid request" in sent[1]["body"]


def test_consent_must_be_a_json_boolean_and_rejection_does_not_write(tmp_path, monkeypatch):
    monkeypatch.setenv("API_KEY", KEY)
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", str(tmp_path / "security-test.db"))
    persisted = []
    monkeypatch.setattr(api, "registrar_denuncia", lambda payload: persisted.append(payload) or {"ok": True})
    with TestClient(api.app) as client:
        for value in ("true", 1, "yes"):
            response = client.post(
                "/api/denuncias", headers={"X-API-Key": KEY},
                json={"descricao": "Teste de consentimento", "consentimento_lgpd": value},
            )
            assert response.status_code == 422
            assert response.json() == {"detail": "Invalid request"}
        assert persisted == []
        accepted = client.post(
            "/api/denuncias", headers={"X-API-Key": KEY},
            json={"descricao": "Teste de consentimento", "consentimento_lgpd": True},
        )
        assert accepted.status_code == 200
        assert len(persisted) == 1


def test_extremely_long_content_length_is_rejected_without_integer_conversion():
    called = False

    async def inner(scope, receive, send):
        nonlocal called
        called = True

    middleware = SecurityMiddleware(inner)
    scope = {
        "type": "http", "method": "POST", "path": "/api/denuncias",
        "headers": [(b"x-api-key", KEY.encode("ascii")), (b"content-length", b"9" * 5000)],
        "client": ("127.0.0.1", 12345), "server": ("testserver", 80),
        "scheme": "http", "query_string": b"", "http_version": "1.1",
    }
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(middleware(scope, receive, send))
    assert not called
    assert sent[0]["status"] == 413
