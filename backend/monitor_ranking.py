"""
Pega Raul — monitor_ranking.py
Exibe no terminal o ranking atualizado de alvos mais críticos registrados no SQLite.
"""

import argparse
import os
import time

from database import get_connection, init_db


def mostrar_ranking(limit: int = 10) -> None:
    init_db()
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT id, origem, alvo, score, nivel_risco, criado_em
        FROM analises
        ORDER BY score DESC, id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    conn.close()

    os.system("cls" if os.name == "nt" else "clear")
    print("=" * 78)
    print(f" PEGA RAUL — RANKING DE AMEAÇAS (TOP {limit})")
    print("=" * 78)
    if not rows:
        print(" Nenhum registro encontrado ainda.")
    else:
        print(f"{'ID':<5} {'ORIGEM':<10} {'SCORE':<7} {'NIVEL':<9} {'ALVO'}")
        print("-" * 78)
        for r in rows:
            alvo_curto = (r["alvo"][:42] + "...") if len(r["alvo"]) > 45 else r["alvo"]
            print(f"{r['id']:<5} {r['origem']:<10} {r['score']:<7} {r['nivel_risco']:<9} {alvo_curto}")
    print("=" * 78)


def main():
    parser = argparse.ArgumentParser(description="Monitor de Ranking — Pega Raul")
    parser.add_argument("--interval", type=int, default=10, help="Intervalo de atualização em segundos")
    parser.add_argument("--limit", type=int, default=10, help="Quantidade de itens exibidos")
    parser.add_argument("--once", action="store_true", help="Exibe uma única vez e encerra")
    args = parser.parse_args()

    while True:
        mostrar_ranking(limit=args.limit)
        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
