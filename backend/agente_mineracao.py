"""
Pega Raul — agente_mineracao.py
Robô autônomo de varredura de feeds/listas de URLs suspeitas para retroalimentar o banco de dados.
"""

import argparse
import os
import time
from typing import List

import requests

from analisador_url import analisar_url
from database import get_connection, init_db

FEEDS_PADRAO = [
    # Feeds públicos de phishing/URLs suspeitas (ex.: OpenPhish feed público)
    "https://openphish.com/feed.txt",
]


def coletar_urls_feed(feed_url: str, limite: int = 20) -> List[str]:
    try:
        resp = requests.get(feed_url, timeout=15)
        if resp.status_code == 200:
            linhas = [l.strip() for l in resp.text.splitlines() if l.strip().startswith("http")]
            return linhas[:limite]
    except requests.RequestException as exc:
        print(f"[MINERAÇÃO] Falha ao consultar {feed_url}: {exc}")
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
                analisar_url(u, salvar_db=True, resolver_dns=False)
                novos += 1
    return novos


def main():
    parser = argparse.ArgumentParser(description="Pega Raul — Agente Autônomo de Mineração")
    parser.add_argument("--interval", type=int, default=int(os.getenv("MINER_INTERVAL", "300")), help="Intervalo em segundos")
    parser.add_argument("--limit", type=int, default=15, help="Máximo de URLs novas por feed a cada ciclo")
    parser.add_argument("--once", action="store_true", help="Executa uma rodada e encerra")
    args = parser.parse_args()

    print(f"[PEGA RAUL] Agente de mineração ativo (interval={args.interval}s)")
    while True:
        qtd = executar_rodada(limite_por_feed=args.limit)
        print(f"[MINERAÇÃO] {qtd} nova(s) URL(s) analisada(s) e salva(s).")
        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
