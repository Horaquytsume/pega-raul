"""Focused security regression tests for backend/api.py."""
from __future__ import annotations

import io
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
os.environ.setdefault("API_KEY", "test-only-api-key-that-is-over-32-characters")
os.environ.setdefault("ALLOWED_ORIGINS", "https://frontend.example,http://localhost:5500")

import api  # noqa: E402
import database  # noqa: E402
from security import MAX_IMAGE_BYTES, parse_cors_origins, validate_api_key_config  # noqa: E402

KEY = "test-only-api-key-that-is-over-32-characters"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("API_KEY", KEY)
    monkeypatch.setenv("UPLOAD_TMP_DIR", str(tmp_path))
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", str(tmp_path / "test.db"))
    api.limiter._storage.reset()
    with TestClient(api.app, raise_server_exceptions=False) as test_client:
        yield test_client
    api.limiter._storage.reset()


def auth():
    return {"X-API-Key": KEY}


def test_health_is_public_but_application_endpoints_require_key(client):
    assert client.get("/health").status_code == 200
    assert client.get("/api/health").status_code == 200
    response = client.get("/api/ranking")
    assert response.status_code == 401
    assert response.json() == {"detail": "Unauthorized"}
    assert response.headers["x-content-type-options"] == "nosniff"
    assert client.get("/api/ranking", headers=auth()).status_code == 200


def test_startup_fails_closed_without_api_key(monkeypatch):
    monkeypatch.delenv("API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="API_KEY"):
        validate_api_key_config()
    with pytest.raises(RuntimeError, match="API_KEY"):
        with TestClient(api.app):
            pass
    monkeypatch.setenv("API_KEY", KEY)


def test_general_limit_is_60_per_actual_socket_ip_including_auth_failures(client):
    for _ in range(60):
        assert client.get("/api/ranking", headers=auth()).status_code == 200
    response = client.get("/api/ranking", headers=auth())
    assert response.status_code == 429
    assert response.json()["detail"] == "Rate limit exceeded"
    assert response.headers["cache-control"] == "no-store"


def test_analysis_limit_and_xff_spoofing(client):
    payload = {"url": "https://example.com"}
    for idx in range(10):
        response = client.post(
            "/api/analisar-url", json=payload,
            headers={"X-Forwarded-For": f"203.0.113.{idx + 1}"},
        )
        assert response.status_code == 401
    response = client.post(
        "/api/analisar-url", json=payload,
        headers={"X-Forwarded-For": "198.51.100.250"},
    )
    assert response.status_code == 429


def test_rate_limit_key_is_socket_peer_not_forwarded_header():
    from starlette.requests import Request
    request = Request({
        "type": "http", "method": "GET", "path": "/api/ranking",
        "headers": [(b"x-forwarded-for", b"203.0.113.99")],
        "client": ("198.51.100.44", 5000), "server": ("testserver", 80),
        "scheme": "http", "query_string": b"",
    })
    assert api._socket_ip(request) == "198.51.100.44"


def test_private_reserved_local_and_credential_urls_rejected(client):
    bad_urls = [
        "http://127.0.0.1/", "http://10.1.2.3/", "http://192.0.2.9/",
        "http://[::1]/", "http://[fc00::1]/", "http://localhost/",
        "http://0177.0.0.1/", "http://0x7f.0.0.1/",
        "http://service.local/", "http://localhost.localdomain/", "https://alice:secret@example.com/",
        "ftp://example.com/file", "example.com",
    ]
    for url in bad_urls:
        api.limiter._storage.reset()
        response = client.post("/api/analisar-url", json={"url": url}, headers=auth())
        assert response.status_code == 422, (url, response.text)
        assert "secret" not in response.text


def test_url_length_is_bounded_before_pydantic_url_parsing(client):
    too_long = "https://example.com/" + ("a" * 2048)
    analysis = client.post("/api/analisar-url", json={"url": too_long}, headers=auth())
    assert analysis.status_code == 422
    assert "a" * 80 not in analysis.text

    complaint = client.post(
        "/api/denuncias", headers=auth(),
        json={"descricao": "Relato sintético", "url_suspeita": too_long, "consentimento_lgpd": True},
    )
    assert complaint.status_code == 422
    assert "a" * 80 not in complaint.text


def test_dns_resolver_rejects_private_resolution(client, monkeypatch):
    monkeypatch.setattr(api, "require_public_dns", lambda *args: (_ for _ in ()).throw(ValueError("private")))
    response = client.post("/api/analisar-url", json={"url": "https://example.com", "resolver_dns": True}, headers=auth())
    assert response.status_code == 400
    assert "private" not in response.text


def test_safe_dns_validation_is_the_only_lookup(client, monkeypatch):
    seen = []
    monkeypatch.setattr(api, "require_public_dns", lambda host, port: seen.append((host, port)))
    monkeypatch.setattr(api, "analisar_url", lambda url, salvar_db, resolver_dns: {"resolver_dns": resolver_dns})
    response = client.post("/api/analisar-url", json={"url": "https://example.com", "resolver_dns": True}, headers=auth())
    assert response.status_code == 200
    assert response.json() == {"resolver_dns": False}
    assert len(seen) == 1


def test_denuncia_url_is_json_serialized(client, monkeypatch):
    captured = {}
    monkeypatch.setattr(api, "registrar_denuncia", lambda payload: captured.update(payload) or {"ok": True})
    response = client.post(
        "/api/denuncias", headers=auth(),
        json={"descricao": "Teste de URL pública", "url_suspeita": "https://example.com", "consentimento_lgpd": True},
    )
    assert response.status_code == 200
    assert captured["url_suspeita"] == "https://example.com/"


def _png(width=2, height=2):
    buf = io.BytesIO()
    Image.new("RGB", (width, height), color="white").save(buf, format="PNG")
    return buf.getvalue()


def test_upload_requires_matching_mime_and_real_image_content(client):
    wrong_mime = client.post("/api/analisar-print", headers=auth(), files={"arquivo": ("x.png", _png(), "application/octet-stream")})
    assert wrong_mime.status_code == 400
    wrong_content = client.post("/api/analisar-print", headers=auth(), files={"arquivo": ("x.png", b"not an image", "image/png")})
    assert wrong_content.status_code == 400


def test_upload_byte_limit_and_dimension_bounds(client):
    large = client.post("/api/analisar-print", headers=auth(), files={"arquivo": ("x.png", b"x" * (MAX_IMAGE_BYTES + 1), "image/png")})
    assert large.status_code == 413
    huge_dimensions = client.post("/api/analisar-print", headers=auth(), files={"arquivo": ("x.png", _png(12001, 1), "image/png")})
    assert huge_dimensions.status_code == 400


def test_filename_sanitized_and_temp_file_removed(client, monkeypatch, tmp_path):
    monkeypatch.setattr(api, "processar_print", lambda path, salvar_db: {"arquivo": "unsafe", "score": 0})
    response = client.post("/api/analisar-print", headers=auth(), files={"arquivo": ("../../evil<>.png", _png(), "image/png")})
    assert response.status_code == 200, response.text
    assert response.json()["arquivo"] == "evil__.png"
    assert list(tmp_path.iterdir()) == [tmp_path / "test.db"]


def test_failed_ocr_removes_temporary_upload_and_does_not_echo_paths(client, monkeypatch, tmp_path):
    private_error = "synthetic-private-ocr-path-do-not-return"

    def fail_ocr(path, salvar_db):
        raise RuntimeError(private_error)

    monkeypatch.setattr(api, "processar_print", fail_ocr)
    response = client.post(
        "/api/analisar-print",
        headers=auth(),
        files={"arquivo": ("sintetico.png", _png(), "image/png")},
    )

    assert response.status_code == 503
    assert response.json() == {"detail": "OCR service unavailable"}
    assert private_error not in response.text
    assert str(tmp_path) not in response.text
    assert list(tmp_path.iterdir()) == [tmp_path / "test.db"]


def test_ocr_limit_is_ten_per_minute(client, monkeypatch):
    monkeypatch.setattr(api, "processar_print", lambda path, salvar_db: {"score": 0})
    for _ in range(10):
        response = client.post("/api/analisar-print", headers=auth(), files={"arquivo": ("x.png", _png(), "image/png")})
        assert response.status_code == 200
    response = client.post("/api/analisar-print", headers=auth(), files={"arquivo": ("x.png", _png(), "image/png")})
    assert response.status_code == 429


def test_cors_is_allowlisted_and_security_docs_are_disabled(client):
    allowed = client.options("/api/ranking", headers={
        "Origin": "https://frontend.example",
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "X-API-Key",
    })
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == "https://frontend.example"
    denied = client.options("/api/ranking", headers={
        "Origin": "https://attacker.example",
        "Access-Control-Request-Method": "GET",
    })
    assert "access-control-allow-origin" not in denied.headers
    assert "*" not in parse_cors_origins()
    for route in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(route, headers=auth()).status_code == 404


def test_allowed_origins_default_to_none_and_wildcard_is_rejected(monkeypatch):
    monkeypatch.delenv("ALLOWED_ORIGINS", raising=False)
    assert parse_cors_origins() == []
    for origins in ("*", "https://*.example.com"):
        with pytest.raises(RuntimeError, match="ALLOWED_ORIGINS"):
            parse_cors_origins(origins)


def test_route_dependency_covers_every_non_health_route():
    protected = []
    for route in api.app.routes:
        path = getattr(route, "path", "")
        if path in {"/health", "/api/health"}:
            assert not route.dependencies
        elif path.startswith("/api/"):
            protected.append(path)
            assert any(dependency.call is api.require_api_key for dependency in route.dependant.dependencies), path
    assert protected


def test_lgpd_consent_must_be_explicit_and_true(client, monkeypatch):
    monkeypatch.setattr(api, "registrar_denuncia", lambda payload: {"ok": True})
    base = {"descricao": "Teste de consentimento"}
    missing = client.post("/api/denuncias", headers=auth(), json=base)
    assert missing.status_code == 422
    denied = client.post("/api/denuncias", headers=auth(), json={**base, "consentimento_lgpd": False})
    assert denied.status_code == 422
    accepted = client.post("/api/denuncias", headers=auth(), json={**base, "consentimento_lgpd": True})
    assert accepted.status_code == 200


def test_referrer_policy_is_strict_origin_when_cross_origin(client):
    assert client.get("/api/health").headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert client.get("/api/ranking").headers["referrer-policy"] == "strict-origin-when-cross-origin"


def test_generic_error_and_logs_do_not_include_exception_text(client, monkeypatch, caplog):
    monkeypatch.setattr(api, "analisar_url", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("SECRET_EXCEPTION_TEXT")))
    response = client.post("/api/analisar-url", json={"url": "https://example.com"}, headers=auth())
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error"}
    assert "SECRET_EXCEPTION_TEXT" not in response.text
    assert "SECRET_EXCEPTION_TEXT" not in caplog.text
