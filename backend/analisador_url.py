"""
Pega Raul — Analisador offline de URLs e possíveis sinais de phishing.
Avalia características do texto da URL; não confirma fraude nem legitimidade e não resolve DNS.
"""

import json
import os
import re
from typing import Dict, List
from urllib.parse import urlparse
import ipaddress
import unicodedata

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
    """Normalize only the outer whitespace and add the legacy HTTP default.

    This function deliberately does not fetch, resolve, unquote, or otherwise
    rewrite URL components: those transformations can hide what the user sent.
    """
    value = str(url or "").strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", value, re.IGNORECASE):
        # Keep historical behavior for bare hostnames, but don't turn an
        # explicitly supplied non-HTTP scheme into a misleading HTTP URL.
        if not re.match(r"^[a-z][a-z0-9+.-]*:", value, re.IGNORECASE):
            value = "http://" + value
    return value


def _has_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _keyword_matches(text: str) -> List[str]:
    """Match whole keyword/phrase tokens, not incidental substrings."""
    normalized = unicodedata.normalize("NFKC", text).lower()
    normalized = re.sub(r"[^a-z0-9]+", " ", normalized)
    words = set(normalized.split())
    matches = []
    for phrase in PALAVRAS_GOLPE:
        phrase_words = phrase.replace("-", " ").split()
        if phrase_words and all(word in words for word in phrase_words):
            matches.append(phrase)
    return matches


def _valid_dns_name(host: str) -> bool:
    """Basic syntax check only; intentionally performs no DNS lookup."""
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return False
    if not ascii_host or len(ascii_host) > 253:
        return False
    # One terminal dot is normalized before this helper is called. A remaining
    # trailing dot signals repeated root separators and is malformed.
    if ascii_host.endswith("."):
        return False
    labels = ascii_host.split(".")
    return all(
        0 < len(label) <= 63
        and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is not None
        for label in labels
    )


def classificar_risco(score: int) -> str:
    if score >= 80:
        return "CRITICO"
    if score >= 50:
        return "ALTO"
    if score >= 25:
        return "MEDIO"
    return "BAIXO"


def analisar_url(url: str, salvar_db: bool = True, resolver_dns: bool = False) -> Dict:
    """Score URL text only. Never requests URLs or performs DNS lookups.

    ``resolver_dns`` remains accepted for caller compatibility, but is
    intentionally ignored: this analyzer is offline and hostname evidence is
    syntax-only. Any separate, explicitly requested safe-DNS validation belongs
    in the API boundary, not in this scoring function.
    """
    url_norm = normalizar_url(url)
    try:
        parsed = urlparse(url_norm)
    except (TypeError, ValueError):
        parsed = urlparse("")

    raw_host = parsed.hostname or ""
    # DNS permits one terminal root dot; don't hide repeated separators.
    host = raw_host.lower()
    if host.endswith("."):
        host = host[:-1]
    authority = parsed.netloc
    # Keep the original URL components visible to simple lexical checks; do
    # not percent-decode, because that can change the apparent destination.
    path_and_query = (parsed.path or "") + "?" + (parsed.query or "")
    score = 0
    indicadores: List[str] = []

    if parsed.scheme.lower() == "https":
        indicadores.append("HTTPS não confirma que o site seja legítimo")
    elif parsed.scheme.lower() == "http":
        score += 15
        indicadores.append("Conexão sem HTTPS")
    else:
        score += 25
        indicadores.append("Esquema de URL diferente de HTTP/HTTPS")

    if not host:
        score += 30
        indicadores.append("URL sem nome de host identificável")

    if "\\" in authority:
        score += 20
        indicadores.append("Barra invertida na autoridade pode confundir a interpretação da URL")

    if "@" in authority or parsed.username is not None or parsed.password is not None:
        score += 30
        indicadores.append("Credenciais ou '@' na autoridade podem ocultar o host real")

    is_ip = _has_ip_host(host) if host else False
    looks_like_ipv4 = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))
    if is_ip:
        score += 35
        indicadores.append("URL aponta diretamente para endereço IP")
    elif host and (looks_like_ipv4 or not _valid_dns_name(host)):
        score += 20
        indicadores.append("Formato incomum ou inválido no nome do host")

    # Internationalized names are common and not evidence of abuse by
    # themselves; report the observation without increasing the risk score.
    if host and any(ord(char) > 127 for char in host):
        indicadores.append("Host contém caracteres internacionais; confira o domínio com atenção")
    elif host and any(label.startswith("xn--") for label in host.split(".")):
        indicadores.append("Host usa rótulo punycode; confira o domínio exibido")

    if host and any(host == shortener or host.endswith("." + shortener) for shortener in ENCURTADORES):
        score += 25
        shortener = next(s for s in ENCURTADORES if host == s or host.endswith("." + s))
        indicadores.append(f"Uso de encurtador de link ({shortener})")

    ascii_host = host
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        pass
    for tld in TLDS_SUSPEITOS:
        if ascii_host.endswith(tld) and len(ascii_host) > len(tld):
            score += 20
            indicadores.append(f"Extensão de domínio frequentemente abusada ({tld})")
            break

    if host.count("-") >= 3:
        score += 15
        indicadores.append("Domínio com excesso de hífens")

    if host.count(".") >= 4:
        score += 15
        indicadores.append("Excesso de subdomínios; pode ser usado para mascaramento")

    if len(url_norm) > 100:
        score += 10
        indicadores.append("URL excessivamente longa")

    palavras_encontradas = _keyword_matches(host + " " + path_and_query)
    if palavras_encontradas:
        pontos = min(len(palavras_encontradas) * 12, 40)
        score += pontos
        indicadores.append(f"Termos que também aparecem em golpes: {', '.join(palavras_encontradas[:6])}")

    # Parsing the port can raise on malformed input. A non-standard port is
    # only a weak clue, not a standalone verdict.
    try:
        port = parsed.port
    except ValueError:
        port = None
        score += 10
        indicadores.append("Porta da URL malformada")
    if port is not None and port not in (80, 443):
        score += 5
        indicadores.append("URL usa uma porta não padrão")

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
