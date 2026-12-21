"""
Pega Raul — agente_alertas.py
Agente de Notificações Proativas: monitora analisador_links.db (score >= 80)
e dispara webhooks para Discord, Telegram e Slack sem duplicidade.
"""

import argparse
import json
import os
import time
from typing import Dict, List

import requests

from database import get_connection, init_db


def enviar_com_retry(url: str, payload: Dict, tentativas: int = 3) -> bool:
    for tentativa in range(1, tentativas + 1):
        try:
            resp = requests.post(url, json=payload, timeout=10)
            if 200 <= resp.status_code < 300:
                return True
        except requests.RequestException:
            pass
        time.sleep(2 ** tentativa)
    return False


def montar_mensagem(registro: Dict) -> str:
    indicadores = json.loads(registro["indicadores"] or "[]")
    lista_ind = "\n".join(f"• {i}" for i in indicadores) if indicadores else "• Sem detalhes adicionais"
    return (
        f"🚨 **ALERTA CRÍTICO — PEGA RAUL** 🚨\n"
        f"**ID:** #{registro['id']} | **Origem:** {registro['origem'].upper()}\n"
        f"**Alvo:** {registro['alvo']}\n"
        f"**Score de Risco:** {registro['score']}/100 ({registro['nivel_risco']})\n"
        f"**Indicadores:**\n{lista_ind}\n"
        f"**Registrado em:** {registro['criado_em']}"
    )


def despachar_alertas(registro: Dict, dry_run: bool = False) -> List[str]:
    canais_enviados = []
    msg = montar_mensagem(registro)

    discord_url = os.getenv("DISCORD_WEBHOOK_URL", "").strip()
    slack_url = os.getenv("SLACK_WEBHOOK_URL", "").strip()
    tg_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat = os.getenv("TELEGRAM_CHAT_ID", "").strip()

    if dry_run:
        # Do not print alert content: indicators/targets can contain personal data or URL secrets.
        print("[DRY-RUN] Alerta simulado; conteúdo omitido por segurança.")
        return ["dry_run"]

    if discord_url:
        if enviar_com_retry(discord_url, {"content": msg}):
            canais_enviados.append("discord")

    if slack_url:
        if enviar_com_retry(slack_url, {"text": msg.replace("**", "*")}):
            canais_enviados.append("slack")

    if tg_token and tg_chat:
        tg_url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
        payload = {"chat_id": tg_chat, "text": msg.replace("**", "*"), "parse_mode": "Markdown"}
        if enviar_com_retry(tg_url, payload):
            canais_enviados.append("telegram")

    return canais_enviados


def verificar_e_alertar(min_score: int = 80, dry_run: bool = False) -> int:
    init_db()
    conn = get_connection()
    cur = conn.cursor()

    rows = cur.execute(
        """
        SELECT a.*
        FROM analises a
        WHERE a.score >= ?
          AND NOT EXISTS (
              SELECT 1 FROM alertas_enviados e WHERE e.analise_id = a.id
          )
        ORDER BY a.id ASC
        """,
        (min_score,),
    ).fetchall()

    enviados_total = 0
    for row in rows:
        reg = dict(row)
        canais = despachar_alertas(reg, dry_run=dry_run)
        if not dry_run:
            if not canais:
                # Nenhum webhook configurado; registra como log_local para evitar loop infinito
                canais = ["log_local"]
                print("[ALERTA LOCAL] Registro processado sem webhook configurado.")
            for canal in canais:
                cur.execute(
                    "INSERT OR IGNORE INTO alertas_enviados (analise_id, canal, status) VALUES (?, ?, ?)",
                    (reg["id"], canal, "enviado"),
                )
            conn.commit()
        enviados_total += 1

    conn.close()
    return enviados_total


def main():
    parser = argparse.ArgumentParser(description="Pega Raul — Agente de Alertas Proativos")
    parser.add_argument("--interval", type=int, default=int(os.getenv("ALERT_INTERVAL", "15")), help="Intervalo em segundos")
    parser.add_argument("--min-score", type=int, default=80, help="Score mínimo para disparar alerta")
    parser.add_argument("--once", action="store_true", help="Executa uma única verificação e encerra")
    parser.add_argument("--dry-run", action="store_true", help="Simula o envio sem disparar webhooks")
    args = parser.parse_args()

    print(f"[PEGA RAUL] Agente de alertas iniciado (min_score={args.min_score}, interval={args.interval}s)")
    while True:
        try:
            qtd = verificar_e_alertar(min_score=args.min_score, dry_run=args.dry_run)
            if qtd:
                print(f"[PEGA RAUL] {qtd} alerta(s) processado(s).")
        except Exception:
            # Avoid an uncaught traceback, which may include private record/server details.
            print("[PEGA RAUL] Falha ao processar alertas; detalhes omitidos.")
        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
