"""Synthetic local tunnel security coverage."""
import pytest
from fastapi.testclient import TestClient
from test_web_auth import API_KEY, PASSWORD, password_hash, database, web_gateway


def test_http_origin_is_restricted_to_explicit_loopback_mode():
    from gateway_support import _validated_origin

    assert _validated_origin("https://gateway.example.test") == "https://gateway.example.test"
    assert _validated_origin("http://localhost:8080", allow_http_loopback=True) == "http://localhost:8080"
    for origin, allow_http in (
        ("http://localhost:8080", False),
        ("http://outside.example:8080", True),
        ("http://0.0.0.0:8080", True),
        ("http://localhost:80", True),
        ("https://gateway.example.test", True),
        ("https://gateway.example.test/path", False),
    ):
        with pytest.raises(RuntimeError):
            _validated_origin(origin, allow_http_loopback=allow_http)


def test_local_tunnel_mode_sets_nonsecure_cookie_only_with_all_explicit_flags(tmp_path, monkeypatch, password_hash):
    local_origin = "http://localhost:8080"
    monkeypatch.setenv("API_KEY", API_KEY)
    monkeypatch.setenv("APP_ORIGIN", local_origin)
    monkeypatch.setenv("WEB_PASSWORD_HASH", password_hash)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "synthetic-gateway.sqlite3"))
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", str(tmp_path / "synthetic-gateway.sqlite3"))
    for name in ("PEGA_RAILWAY_EXPERIMENTAL", "PEGA_SYNTHETIC_DATA_ONLY", "PEGA_LOCAL_TUNNEL_TEST"):
        monkeypatch.setenv(name, "enable-explicitly")

    app = web_gateway.create_app(local_tunnel_test=True)
    with TestClient(app, raise_server_exceptions=False) as local_client:
        host = {"Host": "localhost:8080"}
        assert local_client.get("/web/api/ranking", headers=host).status_code == 401
        rejected_origin = local_client.post(
            "/auth/login", json={"password": PASSWORD},
            headers={**host, "Origin": "http://attacker.example"},
        )
        assert rejected_origin.status_code == 403
        response = local_client.post(
            "/auth/login", json={"password": PASSWORD}, headers={**host, "Origin": local_origin}
        )
        assert response.status_code == 204
        cookie = response.headers["set-cookie"].lower()
        assert "httponly" in cookie
        assert "samesite=strict" in cookie
        assert "secure" not in cookie
        assert API_KEY not in cookie and PASSWORD not in cookie
        assert local_client.get("/auth/session", headers=host).json() == {"authenticated": True}
        proxy = local_client.get("/web/api/ranking?limit=2", headers=host)
        assert proxy.status_code == 200, proxy.text
        assert proxy.json() == {"total": 0, "itens": []}
        assert API_KEY not in proxy.text
        assert local_client.get("/auth/session", headers={"Host": "public.example"}).status_code == 421


