"""Security primitives for the Pega Raul HTTP API."""
from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import os
import re
import socket
from typing import Any

from limits import parse as parse_rate_limit
from urllib.parse import urlsplit

from starlette.types import ASGIApp, Message, Receive, Scope, Send

API_KEY_ENV = "API_KEY"
MAX_IMAGE_BYTES = 8 * 1024 * 1024
MAX_REQUEST_BYTES = MAX_IMAGE_BYTES + 256 * 1024  # multipart framing and fields
MAX_IMAGE_WIDTH = 12_000
MAX_IMAGE_HEIGHT = 12_000
MAX_IMAGE_PIXELS = 40_000_000
# OCR can allocate several full-size image buffers; keep it single-flight per API process.
MAX_CONCURRENT_OCR = 1
DEFAULT_CORS_ORIGINS: tuple[str, ...] = ()
_BLOCKED_SUFFIXES = (".localhost", ".localdomain", ".local", ".internal", ".lan", ".home", ".test", ".invalid", ".example", ".onion")


class RequestBodyTooLarge(Exception):
    pass


def configured_api_key() -> str | None:
    value = os.getenv(API_KEY_ENV, "").strip()
    return value or None


def validate_api_key_config() -> str:
    key = configured_api_key()
    if key is None:
        raise RuntimeError("API_KEY must be configured before startup")
    if len(key) < 32 or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in key):
        raise RuntimeError("API_KEY must contain at least 32 printable ASCII characters")
    return key


def parse_cors_origins(raw: str | None = None) -> list[str]:
    value = os.getenv("ALLOWED_ORIGINS") if raw is None else raw
    origins = [part.strip().rstrip("/") for part in value.split(",") if part.strip()] if value is not None else list(DEFAULT_CORS_ORIGINS)
    if any("*" in item for item in origins):
        raise RuntimeError("ALLOWED_ORIGINS must contain explicit origins and cannot contain '*'")
    for origin in origins:
        parsed = urlsplit(origin)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.path or parsed.query or parsed.fragment or parsed.username or parsed.password:
            raise RuntimeError("ALLOWED_ORIGINS contains an invalid origin")
    return origins

def public_hostname(hostname: str) -> bool:
    host = hostname.rstrip(".").lower()
    if not host or host == "localhost" or any(host == suffix[1:] or host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES):
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # Reject malformed names and single-label/private-network names. IDNA
        # conversion makes unicode and ASCII spellings follow the same checks.
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return False
        if len(ascii_host) > 253 or "." not in ascii_host:
            return False
        labels = ascii_host.split(".")
        # Reject legacy numeric IPv4 spellings (octal/hex/short forms).
        if all(re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", label) for label in labels):
            return False
        return all(label and len(label) <= 63 and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) for label in labels)
    return address.is_global and not address.is_private and not address.is_reserved and not address.is_loopback and not address.is_link_local and not address.is_multicast and not address.is_unspecified


def validate_public_http_url(value: Any) -> Any:
    """Pydantic field validator: allow only credential-free public HTTP(S) URLs."""
    if value is None:
        return value
    # pydantic AnyHttpUrl has already parsed and normalized this URL.
    raw = str(value)
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must use HTTP or HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL credentials are not allowed")
    if not public_hostname(parsed.hostname):
        raise ValueError("URL host must be public")
    return value


def require_public_dns(hostname: str, port: int | None = None) -> None:
    """Resolve a hostname only for analysis and reject any non-public answer."""
    if not public_hostname(hostname):
        raise ValueError("URL host must be public")
    try:
        records = socket.getaddrinfo(hostname, port or 443, type=socket.SOCK_STREAM)
    except (OSError, socket.gaierror) as exc:
        raise ValueError("URL host could not be safely resolved") from exc
    addresses: set[str] = set()
    for record in records:
        try:
            address = ipaddress.ip_address(record[4][0].split("%", 1)[0])
        except (ValueError, IndexError, TypeError):
            raise ValueError("URL host returned an invalid address")
        if not (address.is_global and not address.is_private and not address.is_reserved and not address.is_loopback and not address.is_link_local and not address.is_multicast and not address.is_unspecified):
            raise ValueError("URL host resolved to a non-public address")
        addresses.add(address.compressed)
    if not addresses:
        raise ValueError("URL host returned no addresses")


def sanitize_filename(filename: str | None, extension: str) -> str:
    """Return a short display-only basename; never reuse it as a filesystem path."""
    basename = (filename or "upload").replace("\\", "/").rsplit("/", 1)[-1]
    basename = re.sub(r"[^A-Za-z0-9._-]", "_", basename).strip("._-")[:80]
    stem = basename.rsplit(".", 1)[0] if "." in basename else basename
    stem = stem or "upload"
    return f"{stem}{extension}"[:96]


class SecurityMiddleware:
    """Fail-closed API-key gate, bounded body reader, concurrency cap, response headers."""

    def __init__(self, app: ASGIApp, max_active: int = 100, rate_limiter=None, route_limits: dict[str, str] | None = None) -> None:
        self.app = app
        self.max_active = max_active
        self._semaphore = asyncio.Semaphore(max_active)
        self._rate_limiter = rate_limiter
        self._route_limits = {path: parse_rate_limit(value) for path, value in (route_limits or {}).items()}

    @staticmethod
    async def _respond(send: Send, status: int, detail: str) -> None:
        body = json.dumps({"detail": detail}, separators=(",", ":")).encode("utf-8")
        headers = [
            (b"content-type", b"application/json; charset=utf-8"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"cache-control", b"no-store"),
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"strict-origin-when-cross-origin"),
            (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
            (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
        ]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        acquired = False
        try:
            if self._semaphore.locked():
                await self._respond(send, 503, "Service temporarily unavailable")
                return
            await self._semaphore.acquire()
            acquired = True

            raw_headers = scope.get("headers", [])
            content_lengths = [value for name, value in raw_headers if name.lower() == b"content-length"]
            transfer_encodings = [value for name, value in raw_headers if name.lower() == b"transfer-encoding"]
            # Duplicate/conflicting framing headers can be interpreted differently by
            # a proxy and the ASGI server. Reject ambiguous requests before app code.
            if len(content_lengths) > 1 or len(transfer_encodings) > 1 or (content_lengths and transfer_encodings):
                await self._respond(send, 400, "Invalid request")
                return
            if transfer_encodings and transfer_encodings[0].strip().lower() != b"chunked":
                await self._respond(send, 400, "Invalid request")
                return
            if content_lengths:
                raw_length = content_lengths[0]
                if not raw_length or not raw_length.isdigit():
                    await self._respond(send, 400, "Invalid request")
                    return
                normalized_length = raw_length.lstrip(b"0") or b"0"
                # Bound integer conversion itself; very long decimal headers must not
                # trigger Python's integer-string limit or consume excess CPU.
                if len(normalized_length) > len(str(MAX_REQUEST_BYTES)):
                    await self._respond(send, 413, "Request body too large")
                    return
                declared_size = int(normalized_length)
            else:
                declared_size = 0
            if declared_size > MAX_REQUEST_BYTES:
                await self._respond(send, 413, "Request body too large")
                return

            path, method = scope.get("path", ""), scope.get("method", "GET").upper()
            is_health = path in {"/health", "/api/health"} and method == "GET"
            if method == "POST" and path in self._route_limits:
                peer = (scope.get("client") or ("unknown", 0))[0]
                try:
                    allowed = self._rate_limiter.limiter.hit(self._route_limits[path], "route", path, peer)
                except Exception:
                    # Fail closed if the limiter backend is unhealthy; never log backend detail.
                    await self._respond(send, 503, "Service temporarily unavailable")
                    return
                if not allowed:
                    await self._respond(send, 429, "Rate limit exceeded")
                    return
            if not is_health and method != "OPTIONS":
                supplied_values = [value for name, value in scope.get("headers", []) if name.lower() == b"x-api-key"]
                try:
                    expected = validate_api_key_config()
                except RuntimeError:
                    await self._respond(send, 503, "Service unavailable")
                    return
                expected_bytes = expected.encode("ascii")
                if len(supplied_values) != 1 or not hmac.compare_digest(supplied_values[0], expected_bytes):
                    await self._respond(send, 401, "Unauthorized")
                    return

            received = 0
            async def limited_receive() -> Message:
                nonlocal received
                message = await receive()
                if message["type"] == "http.request":
                    received += len(message.get("body", b""))
                    if received > MAX_REQUEST_BYTES:
                        raise RequestBodyTooLarge
                return message

            response_started = False
            async def secured_send(message: Message) -> None:
                nonlocal response_started
                if message["type"] == "http.response.start":
                    response_started = True
                    existing = list(message.get("headers", []))
                    names = {name.lower() for name, _ in existing}
                    additions = [
                        (b"x-content-type-options", b"nosniff"),
                        (b"x-frame-options", b"DENY"),
                        (b"referrer-policy", b"strict-origin-when-cross-origin"),
                        (b"cache-control", b"no-store"),
                        (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
                        (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                    ]
                    message["headers"] = existing + [(name, value) for name, value in additions if name not in names]
                await send(message)

            try:
                await self.app(scope, limited_receive, secured_send)
            except RequestBodyTooLarge:
                if not response_started:
                    await self._respond(send, 413, "Request body too large")
                # The oversized body is never forwarded to application code.
        finally:
            if acquired:
                self._semaphore.release()
