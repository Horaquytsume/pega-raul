"""
Pega Raul — Analisador de URLs e Domínios Suspeitos
Avalia phishing, encurtadores, domínios recém-mascarados, palavras-chave de fraude e IPs de proxy/VPN.
"""

import json
import os
import re
import socket
from typing import Dict, List
from urllib.parse import urlparse

from database import get_connection, init_db

ENCURTADORES = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly",
    "is.gd", "rb.gy", "shorturl.at", "ow.ly", "linktr.ee",
}

TLDS_SUSPEITOS = {
    ".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf",
    ".buzz", ".work", ".loan", ".zip", ".mov", ".icu", ".shop",
}

PALAVRAS_GOLPE = [
    "pix", "resgate", "premio", "bloqueado", "desbloqueio", "atualizacao",
    "validar", "confirmar", "fatura", "boleto", "receita", "gov-br",
    "banco", "itau", "bradesco", "nubank", "caixa", "santander",
    "bb-", "mercado-pago", "correios", "taxa", "urgente", "login",
    "senha", "cartao", "suporte", "atendimento", "promo", "gratis",
]


def carregar_ips_proxy() -> set:
    raw = os.getenv("PROXY_IPS", "")
    ips = set()
    if raw:
        if os.path.isfile(raw):
            with open(raw, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        ips.add(line)
        else:
            for item in raw.split(","):
                item = item.strip()
                if item:
                    ips.add(item)
    return ips


def normalizar_url(url: str) -> str:
    url = url.strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url
    return url


def classificar_risco(score: int) -> str:
    if score >= 80:
        return "CRITICO"
    if score >= 50:
        return "ALTO"
    if score >= 25:
        return "MEDIO"
    return "BAIXO"


def analisar_url(url: str, salvar_db: bool = True, resolver_dns: bool = False) -> Dict:
    url_norm = normalizar_url(url)
    parsed = urlparse(url_norm)
    host = (parsed.hostname or "").lower()
    caminho = (parsed.path or "").lower() + "?" + (parsed.query or "").lower()

    score = 0
    indicadores: List[str] = []

    if parsed.scheme != "https":
        score += 15
        indicadores.append("Conexão sem HTTPS")

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        score += 35
        indicadores.append("URL aponta diretamente para endereço IP")

    if host in ENCURTADORES:
        score += 25
        indicadores.append(f"Uso de encurtador de link ({host})")

    for tld in TLDS_SUSPEITOS:
        if host.endswith(tld):
            score += 20
            indicadores.append(f"Extensão de domínio frequentemente abusada ({tld})")
            break

    if host.count("-") >= 3:
        score += 15
        indicadores.append("Domínio com excesso de hífens")

    if host.count(".") >= 4:
        score += 15
        indicadores.append("Excesso de subdomínios (técnica de mascaramento)")

    if "@" in url_norm:
        score += 30
        indicadores.append("Caractere '@' na URL (tentativa de ofuscação de domínio)")

    if len(url_norm) > 100:
        score += 10
        indicadores.append("URL excessivamente longa")

    palavras_encontradas = [p for p in PALAVRAS_GOLPE if p in host or p in caminho]
    if palavras_encontradas:
        pontos = min(len(palavras_encontradas) * 12, 40)
        score += pontos
        indicadores.append(f"Termos típicos de phishing: {', '.join(palavras_encontradas[:6])}")

    if resolver_dns and host:
        try:
            ip = socket.gethostbyname(host)
            proxy_ips = carregar_ips_proxy()
            if ip in proxy_ips:
                score += 30
                indicadores.append(f"IP associado a proxy/VPN suspeito ({ip})")
        except OSError:
            score += 10
            indicadores.append("Domínio não resolveu DNS no momento da checagem")

    score = min(score, 100)
    nivel = classificar_risco(score)
    resumo = (
        f"Score {score}/100 ({nivel}). "
        + ("; ".join(indicadores) if indicadores else "Nenhum indicador crítico detectado.")
    )

    resultado = {
        "origem": "url",
        "alvo": url_norm,
        "host": host,
        "score": score,
        "nivel_risco": nivel,
        "indicadores": indicadores,
        "resumo": resumo,
    }

    if salvar_db:
        init_db()
        conn = get_connection()
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO analises (origem, alvo, score, nivel_risco, indicadores, resumo)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            ("url", url_norm, score, nivel, json.dumps(indicadores, ensure_ascii=False), resumo),
        )
        resultado["id"] = cur.lastrowid
        conn.commit()
        conn.close()

    return resultado


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Uso: python3 analisador_url.py <url>")
        sys.exit(1)
    res = analisar_url(sys.argv[1], salvar_db=True)
    print(json.dumps(res, indent=2, ensure_ascii=False))
