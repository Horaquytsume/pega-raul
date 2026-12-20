"""
Pega Raul — agente_mineracao.py
Robô autônomo de varredura de feeds/listas de URLs suspeitas para retroalimentar o banco de dados.

SSRF note: MINER_FEEDS is operator-controlled, not supplied by user URL analysis. Feed URLs
are checked for public DNS answers and requests do not follow redirects. A DNS preflight followed
by a separate HTTP resolution cannot prevent DNS rebinding; a transport that pins validated IPs
and enforces egress policy is still required for a distributed-safe guarantee. Do not treat this
preflight as a complete SSRF boundary.
"""

import argparse
import ipaddress
import os
import socket
import time
from typing import List
from urllib.parse import urlsplit

import requests

from analisador_url import analisar_url
from database import get_connection, init_db
from log_sanitizer import redact_log_text

FEEDS_PADRAO = ["https://openphish.com/feed.txt"]


def feed_url_publico(feed_url: str) -> bool:
    """Reject malformed, credentialed, local, or non-public feed destinations."""
    try:
        parsed = urlsplit(feed_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        port = parsed.port  # Also rejects malformed/out-of-range ports.
        if port is not None and not 1 <= port <= 65535:
            return False
        host = parsed.hostname.rstrip(".")
        try:
            addresses = {ipaddress.ip_address(host)}
        except ValueError:
            infos = socket.getaddrinfo(host, port or (443 if parsed.scheme.lower() == "https" else 80), type=socket.SOCK_STREAM)
            addresses = {ipaddress.ip_address(info[4][0]) for info in infos}
        return bool(addresses) and all(address.is_global for address in addresses)
    except (OSError, ValueError, UnicodeError):
        return False


def coletar_urls_feed(feed_url: str, limite: int = 20) -> List[str]:
    if not feed_url_publico(feed_url):
        print("[MINERAÇÃO] Feed rejeitado pela validação de destino.")
        return []
    try:
        # Redirects are explicitly disabled: a public feed must not redirect into a private network.
        resp = requests.get(feed_url, timeout=15, allow_redirects=False)
        if resp.status_code == 200:
            linhas = [l.strip() for l in resp.text.splitlines() if l.strip().startswith("http")]
            return linhas[:limite]
    except requests.RequestException:
        # Exception text may contain credentials, query strings, or infrastructure details.
        print("[MINERAÇÃO] Falha ao consultar feed; detalhes omitidos.")
    return []


def url_ja_registrada(url: str) -> bool:
    conn = get_connection()
    row = conn.execute("SELECT 1 FROM analises WHERE alvo = ? LIMIT 1", (url,)).fetchone()
    conn.close()
    return row is not None


def executar_rodada(limite_por_feed: int = 15) -> int:
    init_db()
    feeds_env = os.getenv("MINER_FEEDS", "").strip()
    feeds = [f.strip() for f in feeds_env.split(",") if f.strip()] if feeds_env else FEEDS_PADRAO

    novos = 0
    for feed in feeds:
        urls = coletar_urls_feed(feed, limite=limite_por_feed)
        for u in urls:
            if not url_ja_registrada(u):
                # The harvested URL is analyzed offline; it is never fetched here.
                analisar_url(u, salvar_db=True, resolver_dns=False)
                novos += 1
    return novos


def main():
    parser = argparse.ArgumentParser(description="Pega Raul — Agente Autônomo de Mineração")
    parser.add_argument("--interval", type=int, default=int(os.getenv("MINER_INTERVAL", "300")), help="Intervalo em segundos")
    parser.add_argument("--limit", type=int, default=15, help="Máximo de URLs novas por feed a cada ciclo")
    parser.add_argument("--once", action="store_true", help="Executa uma rodada e encerra")
    args = parser.parse_args()

    print(redact_log_text(f"[PEGA RAUL] Agente de mineração ativo (interval={args.interval}s)"))
    while True:
        try:
            qtd = executar_rodada(limite_por_feed=args.limit)
            print(redact_log_text(f"[MINERAÇÃO] {qtd} nova(s) URL(s) analisada(s) e salva(s)."))
        except Exception:
            # Avoid an uncaught traceback, which may include private record/server details.
            print("[MINERAÇÃO] Falha na rodada; detalhes omitidos.")
        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
