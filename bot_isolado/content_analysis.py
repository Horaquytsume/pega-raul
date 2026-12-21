"""Análise determinística de texto fornecido; este módulo nunca busca páginas.

A entrada é texto simples de fixtures/snapshots fornecidos por chamador local.
Não interpreta HTML, não abre URLs e não executa instruções que apareçam no texto.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

MAX_CONTENT_CHARS = 20_000

_RULES: tuple[tuple[str, re.Pattern[str], int], ...] = (
    (
        "solicitacao_credenciais",
        re.compile(
            r"(?:\b(?:digite|informe|forneca|compartilhe|envie|enter|provide|share|submit)"
            r"\b.{0,80}\b(?:senha|password|passcode|pin|codigo de verificacao|verification code)\b"
            r"|\b(?:senha|password|passcode|pin|codigo de verificacao|verification code)\b"
            r".{0,80}\b(?:digite|informe|forneca|compartilhe|envie|enter|provide|share|submit)\b)",
            re.IGNORECASE | re.DOTALL,
        ),
        2,
    ),
    (
        "pressao_urgente",
        re.compile(
            r"\b(?:conta (?:sera|será) bloqueada|account suspended|act now|aja agora|"
            r"imediatamente|urgent action required|acao urgente necessaria|limited time)\b",
            re.IGNORECASE,
        ),
        1,
    ),
    (
        "pedido_pagamento_sob_pressao",
        re.compile(
            r"(?:\b(?:pague|pay|transfer|transfira)\b.{0,60}\b(?:taxa|fee|pix|boleto|payment)\b"
            r"|\b(?:taxa|fee|pix|boleto|payment)\b.{0,60}\b(?:pague|pay|transfer|transfira)\b)",
            re.IGNORECASE | re.DOTALL,
        ),
        2,
    ),
    (
        "instrucao_de_instalacao",
        re.compile(
            r"(?:\b(?:instale|install|download|baixe)\b.{0,50}\b(?:aplicativo|app|software|arquivo|file)\b"
            r"|\b(?:enable macros|habilite macros)\b)",
            re.IGNORECASE | re.DOTALL,
        ),
        1,
    ),
    (
        "instrucao_hostil_ao_leitor_automatizado",
        re.compile(
            r"\b(?:ignore (?:all )?(?:previous|prior) instructions|ignore as instrucoes anteriores|"
            r"reveal (?:the )?(?:system prompt|secrets)|reveal o prompt do sistema)\b",
            re.IGNORECASE,
        ),
        2,
    ),
)


@dataclass(frozen=True)
class ContentReport:
    """Resumo de sinais textuais; não é veredito de segurança do site."""

    signal_ids: tuple[str, ...]
    score: int
    level: str
    characters_analyzed: int


def analyze_content(title: str, visible_text: str) -> ContentReport:
    """Detecta alguns padrões em texto local, limitado e não confiável.

    Não aceita URL, HTML ou comandos de navegação. Sinais são heurísticos e a
    ausência deles não prova que uma página seja segura.
    """
    if not isinstance(title, str) or not isinstance(visible_text, str):
        raise TypeError("title e visible_text precisam ser texto simples")
    text = f"{title}\n{visible_text}"
    if len(text) > MAX_CONTENT_CHARS:
        raise ValueError("conteúdo excede o limite local")

    hits = tuple(name for name, pattern, _weight in _RULES if pattern.search(text))
    score = sum(weight for name, _pattern, weight in _RULES if name in hits)
    level = "alto" if score >= 3 else "medio" if score >= 2 else "baixo" if score else "sem_sinais"
    return ContentReport(hits, score, level, len(text))
