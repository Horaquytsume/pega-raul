"""Regression tests for the same-origin web authentication gateway."""
from __future__ import annotations

import asyncio
import os
import sys
import time

import httpx
from pathlib import Path

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "backend"))

API_KEY = "test-only-api-key-that-is-over-32-characters"
PASSWORD = "a-long-test-password-with-32-characters"
ORIGIN = "https://gateway.example.test"
os.environ.setdefault("API_KEY", API_KEY)
os.environ.setdefault("APP_ORIGIN", ORIGIN)
os.environ.setdefault("WEB_PASSWORD_HASH", "")

import web_gateway  # noqa: E402
import database  # noqa: E402


@pytest.fixture(scope="session")
def password_hash():
    return PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4).hash(PASSWORD)


@pytest.fixture
def client(tmp_path, monkeypatch, password_hash):
    monkeypatch.setenv("API_KEY", API_KEY)
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("WEB_PASSWORD_HASH", password_hash)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "gateway.db"))
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", str(tmp_path / "gateway.db"))
    app = web_gateway.create_app(testing=True, session_ttl_seconds=60)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def same_origin():
    return {"Origin": ORIGIN}


def login(client, password=PASSWORD):
    return client.post("/auth/login", json={"password": password}, headers=same_origin())


def test_unauthorized_session_and_proxy_do_not_expose_secrets(client):
    assert client.get("/auth/session").json() == {"authenticated": False}
    denied = client.get("/web/api/ranking")
    assert denied.status_code == 401
    assert API_KEY not in denied.text
    assert client.get("/web/api/ranking", headers={"X-API-Key": API_KEY}).status_code == 401
    assert client.get("/auth/session").headers["cache-control"] == "no-store"


def test_login_sets_opaque_http_only_strict_session_cookie(client):
    response = login(client)
    assert response.status_code == 204
    cookie = response.headers["set-cookie"]
    assert "pega_session=" in cookie
    assert "httponly" in cookie.lower()
    assert "samesite=strict" in cookie.lower()
    # Secure is deliberately disabled only through create_app(testing=True).
    assert "secure" not in cookie.lower()
    assert API_KEY not in cookie and PASSWORD not in cookie
    assert client.get("/auth/session").json() == {"authenticated": True}


def test_production_cookie_is_secure_by_default(password_hash, monkeypatch):
    monkeypatch.setenv("API_KEY", API_KEY)
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("WEB_PASSWORD_HASH", password_hash)
    app = web_gateway.create_app()
    with TestClient(app, raise_server_exceptions=False) as secure_client:
        response = login(secure_client)
        assert response.status_code == 204
        assert "secure" in response.headers["set-cookie"].lower()


def test_unsafe_requests_require_exact_configured_origin(client):
    no_origin = client.post("/auth/login", json={"password": PASSWORD})
    foreign = client.post("/auth/login", json={"password": PASSWORD}, headers={"Origin": "https://evil.example"})
    assert no_origin.status_code == 403
    assert foreign.status_code == 403
    assert PASSWORD not in no_origin.text + foreign.text
    assert login(client).status_code == 204


def test_bad_login_is_generic_and_does_not_log_or_echo_credentials(client, caplog):
    response = login(client, "private-fake-password-value")
    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication failed"}
    assert "private-fake-password-value" not in response.text
    assert API_KEY not in response.text
    assert "private-fake-password-value" not in caplog.text
    assert API_KEY not in caplog.text


def test_client_and_global_login_throttling(client, monkeypatch):
    # Avoid five costly Argon2 checks; startup has already validated the hash.
    from argon2 import exceptions
    monkeypatch.setattr(web_gateway.PasswordHasher, "verify", lambda *args, **kwargs: (_ for _ in ()).throw(exceptions.VerifyMismatchError()))
    client.app.state.login_throttle.limit = 2
    first = login(client, "bad-password")
    second = login(client, "bad-password")
    third = login(client, "bad-password")
    assert [first.status_code, second.status_code, third.status_code] == [401, 401, 429]
    assert third.json() == {"detail": "Authentication failed"}
    assert third.headers["retry-after"] == "900"


def test_global_login_limit_applies_across_socket_peers(client, monkeypatch):
    from argon2 import exceptions
    monkeypatch.setattr(web_gateway.PasswordHasher, "verify", lambda *args, **kwargs: (_ for _ in ()).throw(exceptions.VerifyMismatchError()))
    throttle = client.app.state.login_throttle
    throttle.limit = 10
    throttle.global_limit = 1
    assert login(client, "bad-password").status_code == 401
    async def post_from_another_peer():
        transport = httpx.ASGITransport(app=client.app, client=("203.0.113.9", 2345))
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as other:
            return await other.post("/auth/login", json={"password": "bad-password"}, headers={**same_origin(), "X-Forwarded-For": "198.51.100.77"})
    response = asyncio.run(post_from_another_peer())
    assert response.status_code == 429
    assert response.json() == {"detail": "Authentication failed"}


def test_logout_revokes_session_and_clears_cookie(client):
    assert login(client).status_code == 204
    assert client.get("/auth/session").json() == {"authenticated": True}
    response = client.post("/auth/logout", headers=same_origin())
    assert response.status_code == 204
    assert "max-age=0" in response.headers["set-cookie"].lower()
    assert client.get("/auth/session").json() == {"authenticated": False}
    assert client.get("/web/api/ranking").status_code == 401


def test_session_expires_even_if_cookie_remains(password_hash, monkeypatch):
    monkeypatch.setenv("API_KEY", API_KEY)
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("WEB_PASSWORD_HASH", password_hash)
    app = web_gateway.create_app(testing=True, session_ttl_seconds=1)
    with TestClient(app, raise_server_exceptions=False) as expiring:
        assert login(expiring).status_code == 204
        assert expiring.get("/auth/session").json() == {"authenticated": True}
        time.sleep(1.05)
        assert expiring.get("/auth/session").json() == {"authenticated": False}
        assert expiring.get("/web/api/ranking").status_code == 401


def test_allowlisted_proxy_reaches_real_api_with_server_side_key(client):
    assert login(client).status_code == 204
    assert client.get("/web/api/health").status_code == 200
    assert client.get("/api/ranking").status_code == 404
    response = client.get("/web/api/ranking?limit=5")
    assert response.status_code == 200, response.text
    assert response.json().keys() == {"total", "itens"}
    assert API_KEY not in response.text
    assert API_KEY not in " ".join(response.headers.values())


def test_proxy_rejects_unknown_routes_hosts_and_unapproved_query_parameters(client):
    assert login(client).status_code == 204
    assert client.get("/web/api/not-a-route").status_code == 404
    assert client.get("/web/api/https://127.0.0.1/secret").status_code in {404, 405}
    assert client.get("/web/api/ranking?host=127.0.0.1").status_code == 400
    assert client.post("/web/api/analisar-url?next=https://evil.example", json={"url": "https://example.com"}, headers=same_origin()).status_code == 400


def test_startup_rejects_missing_or_weak_secrets(password_hash, monkeypatch):
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("API_KEY", API_KEY)
    monkeypatch.delenv("WEB_PASSWORD_HASH", raising=False)
    with pytest.raises(RuntimeError, match="WEB_PASSWORD_HASH"):
        with TestClient(web_gateway.create_app()):
            pass
    monkeypatch.setenv("WEB_PASSWORD_HASH", password_hash)
    for invalid_origin in ("http://gateway.example.test", "https://gateway.example.test/", "https://*.example.test", "https://GATEWAY.example.test", "https://gateway.example.test:443"):
        monkeypatch.setenv("APP_ORIGIN", invalid_origin)
        with pytest.raises(RuntimeError, match="APP_ORIGIN"):
            with TestClient(web_gateway.create_app()):
                pass
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("WEB_PASSWORD_HASH", "not-a-hash")
    with pytest.raises(RuntimeError, match="WEB_PASSWORD_HASH"):
        with TestClient(web_gateway.create_app()):
            pass


def test_password_verification_does_not_block_event_loop(client, monkeypatch):
    import threading
    started = threading.Event()
    release = threading.Event()
    def slow_verify(*args):
        started.set()
        if not release.wait(3):
            raise RuntimeError("test timed out")
        return True
    monkeypatch.setattr(web_gateway.PasswordHasher, "verify", slow_verify)
    async def exercise():
        transport = httpx.ASGITransport(app=client.app, client=("198.51.100.10", 1234))
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
            first = asyncio.create_task(c.post("/auth/login", json={"password": PASSWORD}, headers=same_origin()))
            try:
                for _ in range(100):
                    if started.is_set():
                        break
                    await asyncio.sleep(0.01)
                assert started.is_set()
                status = await asyncio.wait_for(c.get("/auth/session"), 1)
                assert status.status_code == 200
                second = await asyncio.wait_for(c.post("/auth/login", json={"password": PASSWORD}, headers=same_origin()), 1)
                assert second.status_code == 429
            finally:
                release.set()
            assert (await first).status_code == 204
    asyncio.run(exercise())


def test_api_lifespan_initializes_fresh_database(tmp_path, password_hash, monkeypatch):
    import sqlite3
    db = tmp_path / "fresh.db"
    monkeypatch.setenv("API_KEY", API_KEY)
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("WEB_PASSWORD_HASH", password_hash)
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", str(db))
    assert not db.exists()
    with TestClient(web_gateway.create_app(testing=True)) as c:
        assert login(c).status_code == 204
        assert c.get("/web/api/ranking").status_code == 200
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0] > 0


def test_https_production_cookie_full_flow(password_hash, monkeypatch, tmp_path):
    monkeypatch.setenv("API_KEY", API_KEY)
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("WEB_PASSWORD_HASH", password_hash)
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", str(tmp_path / "https.db"))
    with TestClient(web_gateway.create_app(), base_url=ORIGIN) as c:
        assert login(c).status_code == 204
        assert c.get("/auth/session").json() == {"authenticated": True}
        assert c.get("/web/api/health").status_code == 200
        assert c.get("/web/api/ranking").status_code == 200
        assert c.post("/auth/logout", headers=same_origin()).status_code == 204
        assert c.get("/web/api/ranking").status_code == 401
