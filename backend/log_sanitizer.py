"""Conservative redaction helpers for agent logs; never use logs as an audit record."""

import re
from typing import Any

_URL = re.compile(r"(?i)\b(?:https?://|ftp://)[^\s<>\"']+")
_EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_CPF_CNPJ = re.compile(r"(?<!\d)(?:\d{3}\.?\d{3}\.?\d{3}-?\d{2}|\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2})(?!\d)")
_PIX_CONTEXT = re.compile(r"(?i)(\bpix\b\s*[:=]\s*)[^\s,;]+")
_TOKEN = re.compile(r"(?i)\b(?:bearer\s+)[A-Za-z0-9._~+/-]+=*|\b\d{6,}:[A-Za-z0-9_-]{20,}\b")


def redact_log_text(value: Any) -> str:
    """Redact common identifiers and whole URLs; unknown exception objects are omitted."""
    if isinstance(value, BaseException):
        return "[detalhes do erro omitidos]"
    try:
        text = str(value)
        text = _URL.sub("[URL omitida]", text)
        text = _EMAIL.sub("[email omitido]", text)
        text = _CPF_CNPJ.sub("[documento omitido]", text)
        text = _PIX_CONTEXT.sub(r"\1[chave omitida]", text)
        text = _TOKEN.sub("[token omitido]", text)
        return text
    except Exception:
        return "[conteúdo omitido]"
