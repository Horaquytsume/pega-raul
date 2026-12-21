"""
Pega Raul — central_denuncias.py
Central de Denúncias, Cadeia de Custódia (SHA-256), Conformidade LGPD,
Correlação de Indicadores (IoCs) e Boletim de Ocorrência Unificado.
"""

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Dict, List

from database import get_connection, init_db


def gerar_protocolo() -> str:
    agora = datetime.now(timezone.utc).strftime("%Y%m%d")
    sufixo = uuid.uuid4().hex[:6].upper()
    return f"PR-{agora}-{sufixo}"


def gerar_hash_evidencia(conteudo: str) -> str:
    return hashlib.sha256((conteudo or "").encode("utf-8")).hexdigest()


def calcular_grupo_correlacao(chave_pix: str, cnpj: str, telefone: str, url_suspeita: str) -> str:
    for campo, valor in (
        ("PIX", chave_pix),
        ("CNPJ", cnpj),
        ("TEL", telefone),
        ("URL", url_suspeita),
    ):
        limpo = (valor or "").strip().lower()
        if limpo:
            digest = hashlib.sha1(f"{campo}:{limpo}".encode("utf-8")).hexdigest()[:10].upper()
            return f"GRP-{campo}-{digest}"
    return f"GRP-AVULSO-{uuid.uuid4().hex[:8].upper()}"


def registrar_denuncia(dados: Dict) -> Dict:
    # Fail closed for direct callers too; do not treat missing consent as true.
    if dados.get("consentimento_lgpd") is not True:
        raise ValueError("Consentimento LGPD explícito é obrigatório")

    init_db()
    protocolo = gerar_protocolo()
    chave_pix = (dados.get("chave_pix") or "").strip()
    cnpj = (dados.get("cnpj") or "").strip()
    telefone = (dados.get("telefone") or "").strip()
    url_suspeita = (dados.get("url_suspeita") or "").strip()
    descricao = (dados.get("descricao") or "").strip()
    canal_golpe = (dados.get("canal_golpe") or "WhatsApp").strip()
    data_ocorrencia = (dados.get("data_ocorrencia") or datetime.now(timezone.utc).strftime("%Y-%m-%d")).strip()
    valor_prejuizo = float(dados.get("valor_prejuizo") or 0.0)
    consentimento = 1  # Explicitly validated above.

    hash_evidencia = dados.get("hash_evidencia") or gerar_hash_evidencia(
        f"{protocolo}|{chave_pix}|{cnpj}|{telefone}|{url_suspeita}|{descricao}"
    )
    grupo = calcular_grupo_correlacao(chave_pix, cnpj, telefone, url_suspeita)

    conn = get_connection()
    cur = conn.cursor()

    # Verifica recorrência no mesmo grupo para elevar score de risco
    ocorrencias_previas = cur.execute(
        "SELECT COUNT(*) FROM denuncias WHERE grupo_correlacao = ?",
        (grupo,),
    ).fetchone()[0]

    score = min(55 + (ocorrencias_previas * 15) + (15 if valor_prejuizo > 0 else 0), 100)

    cur.execute(
        """
        INSERT INTO denuncias (
            protocolo, canal_golpe, data_ocorrencia, valor_prejuizo,
            chave_pix, cnpj, telefone, url_suspeita, descricao,
            hash_evidencia, consentimento_lgpd, grupo_correlacao, score_risco
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            protocolo,
            canal_golpe,
            data_ocorrencia,
            valor_prejuizo,
            chave_pix,
            cnpj,
            telefone,
            url_suspeita,
            descricao,
            hash_evidencia,
            consentimento,
            grupo,
            score,
        ),
    )

    # Denúncias são relatos não verificados: não as promova a análises/ranking
    # sem uma etapa independente de validação. O score permanece apenas como
    # sinal interno do relato para manter o contrato da API.

    conn.commit()
    conn.close()

    return {
        "protocolo": protocolo,
        "grupo_correlacao": grupo,
        "hash_evidencia": hash_evidencia,
        "score_risco": score,
        "total_relatos_no_grupo": ocorrencias_previas + 1,
    }


def gerar_boletim_unificado(grupo_correlacao: str) -> Dict:
    init_db()
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT protocolo, canal_golpe, data_ocorrencia, valor_prejuizo,
               chave_pix, cnpj, telefone, url_suspeita, descricao,
               hash_evidencia, score_risco, criado_em
        FROM denuncias
        WHERE grupo_correlacao = ? AND consentimento_lgpd = 1
        ORDER BY criado_em ASC
        """,
        (grupo_correlacao,),
    ).fetchall()
    conn.close()

    if not rows:
        return {"erro": "Grupo de correlação não encontrado", "grupo_correlacao": grupo_correlacao}

    relatos = [dict(r) for r in rows]
    prejuizo_total = round(sum(float(r["valor_prejuizo"] or 0.0) for r in relatos), 2)
    iocs = {
        "chaves_pix": sorted(set(r["chave_pix"] for r in relatos if r["chave_pix"])),
        "cnpjs": sorted(set(r["cnpj"] for r in relatos if r["cnpj"])),
        "telefones": sorted(set(r["telefone"] for r in relatos if r["telefone"])),
        "urls": sorted(set(r["url_suspeita"] for r in relatos if r["url_suspeita"])),
    }

    linha_tempo: List[Dict] = [
        {
            "protocolo": r["protocolo"],
            "data_ocorrencia": r["data_ocorrencia"],
            "canal": r["canal_golpe"],
            "valor_prejuizo": r["valor_prejuizo"],
            "hash_evidencia": r["hash_evidencia"],
        }
        for r in relatos
    ]

    return {
        "titulo": f"Boletim de Ocorrência Unificado — {grupo_correlacao}",
        "grupo_correlacao": grupo_correlacao,
        "quantidade_vitimas": len(relatos),
        "prejuizo_total_brl": prejuizo_total,
        "indicadores_iocs": iocs,
        "linha_do_tempo": linha_tempo,
        "conformidade_lgpd": "Dados pessoais identificáveis das vítimas foram omitidos nesta camada pública.",
    }
