"""Pega Raul API: URL analysis, OCR, reporting and ranking."""
import asyncio
import json
import hmac
import logging
import os
import tempfile
import threading
import warnings
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from PIL import Image, UnidentifiedImageError
from pydantic import AnyHttpUrl, BaseModel, Field, StrictBool, field_validator
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from analisador_url import analisar_url
from central_denuncias import gerar_boletim_unificado, registrar_denuncia
from database import get_connection, init_db
from processador_ocr import processar_print
from security import (
    MAX_CONCURRENT_OCR,
    MAX_IMAGE_BYTES,
    MAX_IMAGE_HEIGHT,
    MAX_IMAGE_PIXELS,
    MAX_IMAGE_WIDTH,
    SecurityMiddleware,
    parse_cors_origins,
    require_public_dns,
    sanitize_filename,
    validate_public_http_url,
    validate_api_key_config,
)

logger = logging.getLogger("pega_raul.api")
_IMAGE_FORMATS = {
    "image/png": (".png", "PNG", lambda data: data.startswith(b"\x89PNG\r\n\x1a\n")),
    "image/jpeg": (".jpg", "JPEG", lambda data: data.startswith(b"\xff\xd8\xff")),
    "image/webp": (".webp", "WEBP", lambda data: len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"),
    "image/bmp": (".bmp", "BMP", lambda data: data.startswith(b"BM")),
}
# Independent of general request concurrency: at most one heavy OCR job per worker.
_OCR_SEMAPHORE = threading.BoundedSemaphore(MAX_CONCURRENT_OCR)


@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_api_key_config()  # Do not start a service that has no real API secret.
    init_db()
    yield


app = FastAPI(
    title="Pega Raul API",
    description="Ecossistema de inteligência antifraude: URLs, OCR de prints, denúncias e alertas.",
    version="1.0.0",
    debug=False,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)

# Socket peer IP only: forwarded headers are deliberately ignored.
def _socket_ip(request: Request) -> str:
    return get_remote_address(request)


def require_api_key(request: Request) -> None:
    """Verify the API key again at the FastAPI route boundary."""
    supplied = [value for name, value in request.scope.get("headers", []) if name.lower() == b"x-api-key"]
    try:
        expected = validate_api_key_config().encode("ascii")
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Service unavailable")
    if len(supplied) != 1 or not hmac.compare_digest(supplied[0], expected):
        raise HTTPException(status_code=401, detail="Unauthorized")


limiter = Limiter(
    key_func=_socket_ip,
    application_limits=["60/minute"],
    headers_enabled=True,
    storage_uri="memory://",
    swallow_errors=False,
)
app.state.limiter = limiter
def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    return JSONResponse(
        status_code=429,
        content={"detail": "Rate limit exceeded"},
        headers={
            "Cache-Control": "no-store",
            "Retry-After": str(getattr(exc, "retry_after", 60)),
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        },
    )


app.add_exception_handler(RateLimitExceeded, rate_limit_handler)
# Middleware order: CORS -> SlowAPI (counts before auth) -> security gate.
app.add_middleware(
    SecurityMiddleware,
    max_active=min(max(int(os.getenv("MAX_ACTIVE_REQUESTS", "16")), 1), 64),
    rate_limiter=limiter,
    route_limits={"/api/analisar-url": "10/minute", "/api/analisar-print": "10/minute"},
)
app.add_middleware(SlowAPIMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=parse_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key"],
    expose_headers=["Retry-After", "X-RateLimit-Limit", "X-RateLimit-Remaining"],
    max_age=600,
)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError):
    # Never echo submitted values (which can contain private report data) back in details.
    return JSONResponse(status_code=422, content={"detail": "Invalid request"})


@app.exception_handler(Exception)
async def generic_error_handler(request: Request, exc: Exception):
    # Do not log exception text, request bodies, keys, or URLs containing sensitive data.
    logger.error("Unhandled API exception")
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


class AnaliseUrlRequest(BaseModel):
    url: AnyHttpUrl = Field(..., description="URL suspeita pública HTTP/S")
    resolver_dns: bool = False

    @field_validator("url", mode="before")
    @classmethod
    def bound_url_length(cls, value):
        # Pydantic's max_length field constraint is incompatible with AnyHttpUrl
        # in the pinned version; enforce the raw input bound before URL parsing.
        if isinstance(value, str) and len(value) > 2048:
            raise ValueError("URL is too long")
        return value

    _validate_url = field_validator("url")(validate_public_http_url)


class DenunciaRequest(BaseModel):
    canal_golpe: str = Field(default="WhatsApp", min_length=1, max_length=80)
    data_ocorrencia: Optional[str] = Field(default=None, max_length=40)
    valor_prejuizo: float = Field(default=0.0, ge=0.0, le=1_000_000_000)
    chave_pix: Optional[str] = Field(default="", max_length=256)
    cnpj: Optional[str] = Field(default="", max_length=32)
    telefone: Optional[str] = Field(default="", max_length=40)
    url_suspeita: Optional[AnyHttpUrl] = Field(default=None)
    descricao: str = Field(..., min_length=5, max_length=10_000)
    consentimento_lgpd: StrictBool

    @field_validator("consentimento_lgpd")
    @classmethod
    def require_explicit_consent(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("LGPD consent is required")
        return value

    @field_validator("url_suspeita", mode="before")
    @classmethod
    def blank_url_to_none(cls, value):
        if value == "":
            return None
        if isinstance(value, str) and len(value) > 2048:
            raise ValueError("URL is too long")
        return value

    _validate_url = field_validator("url_suspeita")(validate_public_http_url)


@app.get("/health")
@app.get("/api/health")
def health():
    return {"status": "ok", "sistema": "Pega Raul", "versao": "1.0.0"}


@app.post("/api/analisar-url", dependencies=[Depends(require_api_key)])
def endpoint_analisar_url(request: Request, payload: AnaliseUrlRequest):
    if payload.resolver_dns:
        try:
            parsed = payload.url
            require_public_dns(parsed.host, parsed.port)
        except (ValueError, OSError):
            raise HTTPException(status_code=400, detail="URL host could not be safely resolved")
    # This analyzer scores the URL; it never fetches the submitted URL. DNS
    # validation above is the only lookup, preventing a second/rebindable lookup.
    return analisar_url(str(payload.url), salvar_db=True, resolver_dns=False)


async def _read_bounded_upload(arquivo: UploadFile) -> tuple[bytes, str, str]:
    mime = (arquivo.content_type or "").split(";", 1)[0].strip().lower()
    if mime not in _IMAGE_FORMATS:
        raise HTTPException(status_code=400, detail="Unsupported image MIME type")
    ext, expected_format, signature_check = _IMAGE_FORMATS[mime]
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await arquivo.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_IMAGE_BYTES:
            raise HTTPException(status_code=413, detail="Image upload too large")
        chunks.append(chunk)
    content = b"".join(chunks)
    if not content or not signature_check(content):
        raise HTTPException(status_code=400, detail="Image content does not match MIME type")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(__import__("io").BytesIO(content)) as image:
                if image.format != expected_format:
                    raise HTTPException(status_code=400, detail="Image content does not match MIME type")
                width, height = image.size
                if width < 1 or height < 1 or width > MAX_IMAGE_WIDTH or height > MAX_IMAGE_HEIGHT or width * height > MAX_IMAGE_PIXELS:
                    raise HTTPException(status_code=400, detail="Image dimensions exceed limits")
                image.verify()
    except HTTPException:
        raise
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError, Image.DecompressionBombWarning):
        raise HTTPException(status_code=400, detail="Invalid image content")
    return content, ext, expected_format


@app.post("/api/analisar-print", dependencies=[Depends(require_api_key)])
async def endpoint_analisar_print(request: Request, arquivo: UploadFile = File(...)):
    # The upload and OCR path can allocate multiple full-size image buffers. Fail fast
    # rather than queueing jobs; this cap is separate from general HTTP concurrency.
    if not _OCR_SEMAPHORE.acquire(blocking=False):
        raise HTTPException(status_code=503, detail="OCR capacity temporarily unavailable")
    try:
        content, ext, _ = await _read_bounded_upload(arquivo)
        safe_name = sanitize_filename(arquivo.filename, ext)
        temp_root = os.getenv("UPLOAD_TMP_DIR") or None
        try:
            with tempfile.TemporaryDirectory(prefix="pega-raul-", dir=temp_root) as tmpdir:
                tmp_path = Path(tmpdir) / "image.dat"
                tmp_path.write_bytes(content)
                try:
                    resultado = processar_print(str(tmp_path), salvar_db=True)
                except RuntimeError:
                    raise HTTPException(status_code=503, detail="OCR service unavailable")
                except (ValueError, OSError):
                    raise HTTPException(status_code=400, detail="Invalid image content")
                resultado["arquivo"] = safe_name
                return resultado
        except HTTPException:
            raise
        except Exception:
            # The generic exception handler emits no exception text or filesystem paths.
            raise
    finally:
        _OCR_SEMAPHORE.release()


@app.get("/api/ranking", dependencies=[Depends(require_api_key)])
def endpoint_ranking(limit: int = 20):
    init_db()
    conn = get_connection()
    try:
        rows = conn.execute(
            """SELECT id, origem, alvo, score, nivel_risco, indicadores, resumo, criado_em
               FROM analises ORDER BY score DESC, id DESC LIMIT ?""",
            (min(max(limit, 1), 100),),
        ).fetchall()
    finally:
        conn.close()
    itens = []
    for row in rows:
        item = dict(row)
        item["indicadores"] = json.loads(item["indicadores"] or "[]")
        itens.append(item)
    return {"total": len(itens), "itens": itens}


@app.post("/api/denuncias", dependencies=[Depends(require_api_key)])
def endpoint_denunciar(payload: DenunciaRequest):
    return registrar_denuncia(payload.model_dump(mode="json"))


@app.get("/api/denuncias", dependencies=[Depends(require_api_key)])
def endpoint_listar_denuncias(limit: int = 20):
    init_db()
    conn = get_connection()
    try:
        rows = conn.execute(
            """SELECT protocolo, canal_golpe, data_ocorrencia, valor_prejuizo,
                      grupo_correlacao, score_risco, criado_em
               FROM denuncias ORDER BY id DESC LIMIT ?""",
            (min(max(limit, 1), 100),),
        ).fetchall()
    finally:
        conn.close()
    return {"total": len(rows), "denuncias": [dict(row) for row in rows]}


@app.get("/api/boletim/{grupo_correlacao}", dependencies=[Depends(require_api_key)])
def endpoint_boletim(grupo_correlacao: str):
    boletim = gerar_boletim_unificado(grupo_correlacao)
    if "erro" in boletim:
        raise HTTPException(status_code=404, detail="Report not found")
    return boletim
