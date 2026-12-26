"""
Pega Raul — api.py
Backend FastAPI unificado: análise de URLs, upload de prints (OCR),
central de denúncias, boletim unificado, ranking colaborativo e checagem para extensão.
"""

import json
import os
import tempfile
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from analisador_url import analisar_url
from central_denuncias import gerar_boletim_unificado, registrar_denuncia
from database import get_connection, init_db
from processador_ocr import processar_print

app = FastAPI(
    title="Pega Raul API",
    description="Ecossistema de inteligência antifraude: URLs, OCR de prints, denúncias e alertas.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup_event():
    init_db()


class AnaliseUrlRequest(BaseModel):
    url: str = Field(..., min_length=4, description="URL ou domínio suspeito")
    resolver_dns: bool = False


class DenunciaRequest(BaseModel):
    canal_golpe: str = Field(default="WhatsApp")
    data_ocorrencia: Optional[str] = None
    valor_prejuizo: float = Field(default=0.0, ge=0.0)
    chave_pix: Optional[str] = ""
    cnpj: Optional[str] = ""
    telefone: Optional[str] = ""
    url_suspeita: Optional[str] = ""
    descricao: str = Field(..., min_length=5)
    consentimento_lgpd: bool = True


@app.get("/api/health")
def health():
    return {"status": "ok", "sistema": "Pega Raul", "versao": "1.0.0"}


@app.post("/api/analisar-url")
def endpoint_analisar_url(payload: AnaliseUrlRequest):
    return analisar_url(payload.url, salvar_db=True, resolver_dns=payload.resolver_dns)


@app.post("/api/analisar-print")
async def endpoint_analisar_print(arquivo: UploadFile = File(...)):
    ext = Path(arquivo.filename or "print.png").suffix.lower() or ".png"
    if ext not in {".png", ".jpg", ".jpeg", ".webp", ".bmp"}:
        raise HTTPException(status_code=400, detail="Formato de imagem não suportado. Use PNG, JPG ou WEBP.")

    conteudo = await arquivo.read()
    with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp:
        tmp.write(conteudo)
        tmp_path = tmp.name

    try:
        resultado = processar_print(tmp_path, salvar_db=True)
        resultado["arquivo"] = arquivo.filename
        return resultado
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


@app.get("/api/ranking")
def endpoint_ranking(limit: int = 20):
    init_db()
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT id, origem, alvo, score, nivel_risco, indicadores, resumo, criado_em
        FROM analises
        ORDER BY score DESC, id DESC
        LIMIT ?
        """,
        (min(max(limit, 1), 100),),
    ).fetchall()
    conn.close()

    itens = []
    for r in rows:
        item = dict(r)
        item["indicadores"] = json.loads(item["indicadores"] or "[]")
        itens.append(item)
    return {"total": len(itens), "itens": itens}


@app.post("/api/denuncias")
def endpoint_denunciar(payload: DenunciaRequest):
    return registrar_denuncia(payload.model_dump())


@app.get("/api/denuncias")
def endpoint_listar_denuncias(limit: int = 20):
    init_db()
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT protocolo, canal_golpe, data_ocorrencia, valor_prejuizo,
               grupo_correlacao, score_risco, criado_em
        FROM denuncias
        ORDER BY id DESC
        LIMIT ?
        """,
        (min(max(limit, 1), 100),),
    ).fetchall()
    conn.close()
    return {"total": len(rows), "denuncias": [dict(r) for r in rows]}


@app.get("/api/boletim/{grupo_correlacao}")
def endpoint_boletim(grupo_correlacao: str):
    boletim = gerar_boletim_unificado(grupo_correlacao)
    if "erro" in boletim:
        raise HTTPException(status_code=404, detail=boletim["erro"])
    return boletim

# Serve o frontend na mesma porta (quando a pasta frontend/ estiver presente)
_FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
if _FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(_FRONTEND_DIR), html=True), name="frontend")
