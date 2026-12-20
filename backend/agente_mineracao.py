"""Pega Raul feed miner; destinations and harvested links are bounded and validated."""
from __future__ import annotations

import argparse
import os
import socket  # Compatibility export; fetching itself uses the pinned transport.
import time
from typing import List

import requests  # Kept as a compatibility import for legacy callers/tests; never used for fetching.

from analisador_url import analisar_url
from database import get_connection, init_db
from feed_seguro import MAX_FEEDS, MAX_INTERVAL_SECONDS, MAX_LIMIT, MIN_INTERVAL_SECONDS, _parse_url, fetch_feed, resolve_public_addresses

FEEDS_PADRAO = ["https://openphish.com/feed.txt"]


def feed_url_publico(feed_url: str) -> bool:
    """Return true only for credential-free HTTP(S) URLs resolving entirely to public IPs."""
    parts = _parse_url(feed_url)
    if parts is None:
        return False
    _scheme, host, port, _target, _authority = parts
    return bool(resolve_public_addresses(host, port))


def coletar_urls_feed(feed_url: str, limite: int = 20) -> List[str]:
    try:
        urls = fetch_feed(feed_url, limit=limite)
        return urls
    except Exception:
        # Never disclose URL, query, candidate, resolver or exception details.
        print("[MINERAÇÃO] Falha ao consultar feed; detalhes omitidos.")
        return []


def url_ja_registrada(url: str) -> bool:
    conn = get_connection()
    try:
        row = conn.execute("SELECT 1 FROM analises WHERE alvo = ? LIMIT 1", (url,)).fetchone()
        return row is not None
    finally:
        conn.close()


def executar_rodada(limite_por_feed: int = 15) -> int:
    if not isinstance(limite_por_feed, int) or isinstance(limite_por_feed, bool) or not 1 <= limite_por_feed <= MAX_LIMIT:
        return 0
    feeds_env = os.getenv("MINER_FEEDS", "").strip()
    feeds = [f.strip() for f in feeds_env.split(",") if f.strip()] if feeds_env else FEEDS_PADRAO
    # Reject the whole oversized configuration rather than silently fetching an arbitrary prefix.
    if not feeds or len(feeds) > MAX_FEEDS:
        return 0
    novos = 0
    for feed in feeds:
        urls = coletar_urls_feed(feed, limite=limite_por_feed)
        for url in urls:
            # Defense in depth if the fetcher is replaced or returns malformed data.
            if not _parse_url(url):
                continue
            if not url_ja_registrada(url):
                # Harvested URLs are analyzed offline; they are never fetched here.
                analisar_url(url, salvar_db=True, resolver_dns=False)
                novos += 1
    return novos


def _bounded_arg(minimum: int, maximum: int):
    def parse(value: str) -> int:
        try:
            number = int(value)
        except (TypeError, ValueError):
            raise argparse.ArgumentTypeError("valor fora do limite")
        if not minimum <= number <= maximum:
            raise argparse.ArgumentTypeError("valor fora do limite")
        return number
    return parse


def main():
    parser = argparse.ArgumentParser(description="Pega Raul — Agente Autônomo de Mineração")
    interval_default = os.getenv("MINER_INTERVAL", "300")
    parser.add_argument("--interval", type=_bounded_arg(MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS), default=interval_default, help="Intervalo em segundos")
    parser.add_argument("--limit", type=_bounded_arg(1, MAX_LIMIT), default=15, help="Máximo de URLs novas por feed a cada ciclo")
    parser.add_argument("--once", action="store_true", help="Executa uma rodada e encerra")
    args = parser.parse_args()
    # argparse applies type to defaults only when default is a string.
    if isinstance(args.interval, str):
        try:
            args.interval = _bounded_arg(MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS)(args.interval)
        except argparse.ArgumentTypeError:
            parser.error("valor fora do limite para --interval")

    print(f"[PEGA RAUL] Agente de mineração ativo (interval={args.interval}s)")
    while True:
        try:
            qtd = executar_rodada(limite_por_feed=args.limit)
            print(f"[MINERAÇÃO] {qtd} nova(s) URL(s) analisada(s) e salva(s).")
        except Exception:
            print("[MINERAÇÃO] Falha na rodada; detalhes omitidos.")
        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
