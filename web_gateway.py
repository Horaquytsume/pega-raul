"""Same-origin authentication gateway for Pega Raul."""
import hashlib
import hmac
import secrets
import threading
import time
from collections import deque
from urllib.parse import urlsplit

from gateway_support import *  # noqa: F401,F403
from gateway_support import _validated_origin, _cookie_token, _peer_ip, _security_headers


class _GlobalProxyThrottle:
    """Process-wide sliding-window cap for requests forwarded to the API."""

    def __init__(self, limit: int = 60, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._events: deque[float] = deque()
        self._lock = threading.Lock()

    def allow(self, now: float | None = None) -> tuple[bool, int]:
        current = time.monotonic() if now is None else now
        with self._lock:
            cutoff = current - self.window_seconds
            while self._events and self._events[0] <= cutoff:
                self._events.popleft()
            if len(self._events) >= self.limit:
                retry_after = max(1, int(self._events[0] + self.window_seconds - current + 0.999))
                return False, retry_after
            self._events.append(current)
            return True, 0


def _api_rate_identity(request: Request, session_token: str) -> str:
    """Opaque per-session key; never infer client identity from browser headers."""
    digest = hmac.new(
        request.app.state.rate_identity_secret,
        session_token.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return "gateway-session-" + digest

def create_app(*, testing: bool = False, local_tunnel_test: bool = False, api_app=None,
               session_ttl_seconds: int = SESSION_TTL_SECONDS) -> FastAPI:
    """Create secure production app; HTTP loopback requires the explicit synthetic test mode."""
    app = FastAPI(title="Pega Raul Web Gateway", docs_url=None, redoc_url=None,
                  openapi_url=None, debug=False)
    app.state.sessions = SessionStore(ttl=session_ttl_seconds)
    app.state.login_throttle = LoginThrottle()
    # API route limits need distinct authenticated callers even when the external
    # network peer is a shared reverse proxy. Keep the app-wide cap global.
    app.state.rate_identity_secret = secrets.token_bytes(32)
    app.state.api_global_throttle = _GlobalProxyThrottle()
    app.state.testing = bool(testing)
    app.state.local_tunnel_test = bool(local_tunnel_test)
    app.state.cookie_secure = not testing and not local_tunnel_test
    app.state.api_app = api_app

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        application.state.password_slots = anyio.Semaphore(1)
        if application.state.local_tunnel_test:
            required_flags = (
                os.getenv("PEGA_RAILWAY_EXPERIMENTAL"),
                os.getenv("PEGA_SYNTHETIC_DATA_ONLY"),
                os.getenv("PEGA_LOCAL_TUNNEL_TEST"),
            )
            if any(value != "enable-explicitly" for value in required_flags):
                raise RuntimeError("Local HTTP tunnel mode requires all explicit synthetic-test flags")
        application.state.app_origin = _validated_origin(
            os.getenv("APP_ORIGIN"), allow_http_loopback=application.state.local_tunnel_test
        )
        application.state.local_tunnel_authority = urlsplit(application.state.app_origin).netloc.lower()
        application.state.password_hash = validate_password_hash(os.getenv("WEB_PASSWORD_HASH"))
        application.state.api_key = validate_api_key(os.getenv("API_KEY"))
        if application.state.api_app is None:
            import api
            application.state.api_app = api.app
        # ASGITransport does not start a nested ASGI application's lifespan.
        # Initialize and shut down the real API explicitly before accepting traffic.
        async with application.state.api_app.router.lifespan_context(application.state.api_app):
            yield

    app.router.lifespan_context = lifespan

    @app.middleware("http")
    async def add_headers_and_check_origin(request: Request, call_next):
        if request.app.state.local_tunnel_test:
            hosts = request.headers.getlist("host")
            expected_host = getattr(request.app.state, "local_tunnel_authority", None)
            if not expected_host or len(hosts) != 1 or hosts[0].lower() != expected_host:
                return _security_headers(JSONResponse({"detail": "Request rejected"}, status_code=421))
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            origins = request.headers.getlist("origin")
            expected = getattr(request.app.state, "app_origin", None)
            if not expected or len(origins) != 1 or origins[0] != expected:
                return _security_headers(JSONResponse({"detail": "Request rejected"}, status_code=403))
        response = await call_next(request)
        return _security_headers(response)

    def authenticated(request: Request) -> bool:
        return request.app.state.sessions.valid(_cookie_token(request))

    @app.get("/auth/session")
    async def session_status(request: Request):
        return JSONResponse({"authenticated": authenticated(request)})

    @app.post("/auth/login")
    async def login(request: Request):
        if not request.app.state.login_throttle.allow(_peer_ip(request)):
            return JSONResponse(AUTH_FAILURE_BODY, status_code=429, headers={"Retry-After": "900"})
        try:
            length = request.headers.get("content-length")
            if length is not None and (not length.isdigit() or int(length) > MAX_LOGIN_BODY):
                return JSONResponse(AUTH_FAILURE_BODY, status_code=401)
            body = await _read_bounded(request, MAX_LOGIN_BODY)
            payload = json.loads(body)
            password = payload.get("password") if type(payload) is dict else None
            if type(password) is not str or not 1 <= len(password) <= 1024:
                raise ValueError("invalid credentials")
            try:
                request.app.state.password_slots.acquire_nowait()
            except anyio.WouldBlock:
                return JSONResponse(AUTH_FAILURE_BODY, status_code=429, headers={"Retry-After": "5"})
            try:
                await anyio.to_thread.run_sync(PasswordHasher().verify, request.app.state.password_hash, password)
            finally:
                request.app.state.password_slots.release()
        except (_BodyTooLarge, ValueError, json.JSONDecodeError, UnicodeDecodeError,
                argon2_exceptions.VerifyMismatchError, argon2_exceptions.VerificationError,
                argon2_exceptions.InvalidHashError):
            return JSONResponse(AUTH_FAILURE_BODY, status_code=401)
        token = request.app.state.sessions.issue()
        response = Response(status_code=204)
        response.set_cookie(
            COOKIE_NAME, token, max_age=session_ttl_seconds, path="/", secure=request.app.state.cookie_secure,
            httponly=True, samesite="strict",
        )
        return response

    @app.post("/auth/logout")
    async def logout(request: Request):
        request.app.state.sessions.revoke(_cookie_token(request))
        response = Response(status_code=204)
        response.delete_cookie(COOKIE_NAME, path="/", secure=request.app.state.cookie_secure,
                               httponly=True, samesite="strict")
        return response

    @app.api_route("/web/api/{route:path}", methods=["GET", "POST"])
    async def proxy(request: Request, route: str):
        session_token = _cookie_token(request)
        if not request.app.state.sessions.valid(session_token):
            return JSONResponse({"detail": "Authentication required"}, status_code=401)
        method = request.method
        target_path = _allowed_backend_path(method, route)
        if target_path is None:
            return JSONResponse({"detail": "Not found"}, status_code=404)
        query = _allowed_query(request, route, method)
        if query is None:
            return JSONResponse({"detail": "Invalid request"}, status_code=400)
        content_type = request.headers.get("content-type", "")
        if method == "POST":
            expected_type = "multipart/form-data" if route == "analisar-print" else "application/json"
            media_type = content_type.split(";", 1)[0].strip().lower()
            if media_type != expected_type:
                return JSONResponse({"detail": "Invalid request"}, status_code=415)
        # SlowAPI's 60/minute application limit used to be shared by all gateway
        # callers because in-process requests all appeared as 127.0.0.1. Preserve
        # that ceiling globally before reading request bodies, and use an opaque
        # server-derived key for the API's narrower per-client analysis limits.
        allowed, retry_after = request.app.state.api_global_throttle.allow()
        if not allowed:
            return JSONResponse(
                {"detail": "Rate limit exceeded"}, status_code=429,
                headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
            )
        try:
            body = await _read_bounded(request, MAX_PROXY_BODY if route == "analisar-print" else 256 * 1024) if method == "POST" else b""
        except _BodyTooLarge:
            return JSONResponse({"detail": "Request too large"}, status_code=413)
        headers = {"X-API-Key": request.app.state.api_key}
        if content_type:
            headers["Content-Type"] = content_type
        api_client = _api_rate_identity(request, session_token)
        transport = httpx.ASGITransport(app=request.app.state.api_app, client=(api_client, 0))
        try:
            async with httpx.AsyncClient(transport=transport, base_url="http://pega-raul-internal", follow_redirects=False,
                                         timeout=30.0) as client:
                upstream = await client.request(method, target_path, params=query, content=body, headers=headers)
        except Exception:
            # No exception text, request body, URL or secret is logged or returned.
            logger.error("In-process API request failed")
            return JSONResponse({"detail": "Service unavailable"}, status_code=503)
        if len(upstream.content) > 2 * 1024 * 1024:
            return JSONResponse({"detail": "Service response unavailable"}, status_code=502)
        # Forward only response content type and safe retry metadata; API key and
        # internal server headers can never be exposed to the browser.
        response_headers = {}
        if upstream.headers.get("content-type"):
            response_headers["Content-Type"] = upstream.headers["content-type"]
        if upstream.headers.get("retry-after", "").isdigit():
            response_headers["Retry-After"] = upstream.headers["retry-after"]
        return Response(content=upstream.content, status_code=upstream.status_code, headers=response_headers)

    # The exact allowlist is intentionally narrow: never pass a browser-selected host/path.
    app.state.static_root = ROOT / "frontend"
    if app.state.static_root.is_dir():
        app.mount("/", StaticFiles(directory=str(app.state.static_root), html=True), name="frontend")
    return app


class _BodyTooLarge(Exception):
    pass


async def _read_bounded(request: Request, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise _BodyTooLarge
        chunks.append(chunk)
    return b"".join(chunks)


def _allowed_backend_path(method: str, route: str) -> str | None:
    if method == "GET":
        if route == "health":
            return "/api/health"
        if route == "ranking":
            return "/api/ranking"
        if route == "denuncias":
            return "/api/denuncias"
        match = re.fullmatch(r"boletim/([A-Za-z0-9_-]{1,128})", route)
        if match:
            return f"/api/boletim/{match.group(1)}"
    elif method == "POST" and route in {"analisar-url", "analisar-print", "denuncias"}:
        return f"/api/{route}"
    return None


def _allowed_query(request: Request, route: str, method: str) -> dict[str, str] | None:
    entries = request.query_params.multi_items()
    if method == "GET" and route in {"ranking", "denuncias"}:
        if any(key != "limit" for key, _ in entries) or sum(key == "limit" for key, _ in entries) > 1:
            return None
        if not entries:
            return {}
        value = entries[0][1]
        if not re.fullmatch(r"[0-9]{1,3}", value):
            return None
        return {"limit": value}
    return {} if not entries else None


_LOCAL_TUNNEL_TEST_ENABLED = all(
    os.getenv(name) == "enable-explicitly"
    for name in ("PEGA_RAILWAY_EXPERIMENTAL", "PEGA_SYNTHETIC_DATA_ONLY", "PEGA_LOCAL_TUNNEL_TEST")
)
app = create_app(local_tunnel_test=_LOCAL_TUNNEL_TEST_ENABLED)
