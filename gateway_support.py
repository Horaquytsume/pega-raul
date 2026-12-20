"""Same-origin, single-operator authentication gateway for Pega Raul.

Run one worker only: session state and login throttles are process-local. The
browser receives an opaque session cookie, never the backend API key.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sys
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from argon2 import PasswordHasher, exceptions as argon2_exceptions, extract_parameters
from argon2.low_level import Type
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
import httpx
import anyio

# backend/api.py and its sibling imports intentionally remain unchanged.
ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

logger = logging.getLogger("pega_raul.web_gateway")
COOKIE_NAME = "pega_session"
SESSION_TTL_SECONDS = 8 * 60 * 60
MAX_PROXY_BODY = 8 * 1024 * 1024 + 256 * 1024
MAX_LOGIN_BODY = 4096
AUTH_FAILURE_BODY = {"detail": "Authentication failed"}


def _validated_origin(value: str | None) -> str:
    """Require a literal HTTPS origin, with no path, credentials, or wildcard."""
    if not value or value != value.strip():
        raise RuntimeError("APP_ORIGIN must be configured as an exact HTTPS origin")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
        or parsed.password is not None or parsed.path or parsed.query or parsed.fragment
        or "*" in value or parsed.netloc.endswith(":")
    ):
        raise RuntimeError("APP_ORIGIN must be configured as an exact HTTPS origin")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise RuntimeError("APP_ORIGIN must be configured as an exact HTTPS origin") from exc
    # Reject alternate spellings so exact Origin comparison remains predictable.
    if value.endswith("/") or any(ch in value for ch in "\r\n"):
        raise RuntimeError("APP_ORIGIN must be configured as an exact HTTPS origin")
    host = parsed.hostname
    # Accept only canonical browser-serialized DNS origins. Avoid ambiguous
    # uppercase names and the default port, which browsers remove from Origin.
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host) or ".." in host:
        raise RuntimeError("APP_ORIGIN must be a canonical HTTPS DNS origin")
    canonical = "https://" + host + ((":" + str(parsed.port)) if parsed.port and parsed.port != 443 else "")
    if value != canonical:
        raise RuntimeError("APP_ORIGIN must be a canonical HTTPS DNS origin")
    return value


def validate_password_hash(value: str | None) -> str:
    """Fail closed unless WEB_PASSWORD_HASH is a sufficiently strong Argon2id PHC."""
    if not value or value != value.strip():
        raise RuntimeError("WEB_PASSWORD_HASH must contain a strong Argon2id hash")
    try:
        params = extract_parameters(value)
    except (ValueError, TypeError) as exc:
        raise RuntimeError("WEB_PASSWORD_HASH must contain a strong Argon2id hash") from exc
    if (
        params.type is not Type.ID
        or params.memory_cost < 65536 or params.memory_cost > 262144
        or params.time_cost < 3 or params.time_cost > 10
        or params.parallelism < 2 or params.parallelism > 8
        or params.salt_len < 16 or params.hash_len < 32
    ):
        raise RuntimeError("WEB_PASSWORD_HASH must use strong Argon2id parameters")
    # Parsing alone may accept malformed PHC encodings; verify with a fixed
    # dummy password at startup without logging details or the hash.
    try:
        PasswordHasher().verify(value, "gateway-startup-validation-only")
    except argon2_exceptions.VerifyMismatchError:
        pass
    except (argon2_exceptions.VerificationError, ValueError, TypeError) as exc:
        raise RuntimeError("WEB_PASSWORD_HASH must contain a valid Argon2id hash") from exc
    return value


def validate_api_key(value: str | None) -> str:
    key = (value or "").strip()
    if len(key) < 32 or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in key):
        raise RuntimeError("API_KEY must contain at least 32 printable ASCII characters")
    return key


class SessionStore:
    """Bounded in-memory opaque session store; only token digests are retained."""
    def __init__(self, ttl: int = SESSION_TTL_SECONDS, clock: Callable[[], float] = time.monotonic):
        self.ttl = ttl
        self.clock = clock
        self._sessions: dict[str, float] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()

    def _purge(self, now: float) -> None:
        expired = [digest for digest, deadline in self._sessions.items() if deadline <= now]
        for digest in expired:
            self._sessions.pop(digest, None)

    def issue(self) -> str:
        token = secrets.token_urlsafe(32)
        digest = self._digest(token)
        now = self.clock()
        with self._lock:
            self._purge(now)
            if len(self._sessions) >= 10:
                oldest = min(self._sessions, key=self._sessions.get)
                self._sessions.pop(oldest, None)
            self._sessions[digest] = now + self.ttl
        return token

    def valid(self, token: str | None) -> bool:
        if not token or len(token) > 128 or not re.fullmatch(r"[A-Za-z0-9_-]+", token):
            return False
        digest = self._digest(token)
        now = self.clock()
        with self._lock:
            self._purge(now)
            deadline = self._sessions.get(digest)
            return deadline is not None and deadline > now

    def revoke(self, token: str | None) -> None:
        if not token or len(token) > 128:
            return
        with self._lock:
            self._sessions.pop(self._digest(token), None)


def _peer_ip(request: Request) -> str:
    # Deliberately ignore X-Forwarded-For and all other client-controlled IP headers.
    return request.client.host if request.client else "unknown"


class LoginThrottle:
    """Sliding-window client and process-wide login limits, with bounded state."""
    def __init__(self, limit: int = 5, window: int = 900, global_limit: int = 100,
                 clock: Callable[[], float] = time.monotonic):
        self.limit = limit
        self.window = window
        self.global_limit = global_limit
        self.clock = clock
        self._clients: dict[str, deque[float]] = {}
        self._all: deque[float] = deque()
        self._lock = threading.Lock()

    def allow(self, peer: str) -> bool:
        now = self.clock()
        with self._lock:
            while self._all and self._all[0] <= now - self.window:
                self._all.popleft()
            for key in list(self._clients):
                events = self._clients[key]
                while events and events[0] <= now - self.window:
                    events.popleft()
                if not events:
                    self._clients.pop(key, None)
            if len(self._clients) >= 4096 and peer not in self._clients:
                # Bounded map; evict the least recently represented bucket.
                self._clients.pop(next(iter(self._clients)), None)
            events = self._clients.setdefault(peer, deque())
            if len(events) >= self.limit or len(self._all) >= self.global_limit:
                return False
            events.append(now)
            self._all.append(now)
            return True


def _cookie_token(request: Request) -> str | None:
    values = request.headers.getlist("cookie")
    if len(values) != 1:
        return None
    pairs = [part.strip() for part in values[0].split(";") if part.strip().startswith(COOKIE_NAME + "=")]
    if len(pairs) != 1:
        return None
    return pairs[0].split("=", 1)[1]


def _security_headers(response: Response) -> Response:
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
    )
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    return response


