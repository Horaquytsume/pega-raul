"""Regression tests for OCR privacy wording and resource limits."""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
os.environ.setdefault("API_KEY", "test-only-api-key-that-is-over-32-characters")
os.environ.setdefault("ALLOWED_ORIGINS", "https://frontend.example")

import api  # noqa: E402
from security import MAX_CONCURRENT_OCR  # noqa: E402


def test_frontend_privacy_copy_limits_claim_to_new_ocr_analyses():
    html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    paragraph = next(line for line in html.splitlines() if "Nas novas análises de OCR" in line)

    assert "não armazena o texto bruto" in paragraph
    assert "nem os identificadores extraídos" in paragraph
    assert "pontuação e contagens agregadas" in paragraph
    assert "histórico" not in paragraph.lower()
    assert "historico" not in paragraph.lower()


def test_ocr_capacity_is_single_flight_and_rejects_when_busy():
    assert MAX_CONCURRENT_OCR == 1
    assert api._OCR_SEMAPHORE.acquire(blocking=False)

    async def call_while_busy():
        with pytest.raises(api.HTTPException) as error:
            await api.endpoint_analisar_print(request=None, arquivo=None)
        assert error.value.status_code == 503
        assert error.value.detail == "OCR capacity temporarily unavailable"

    try:
        asyncio.run(call_while_busy())
    finally:
        api._OCR_SEMAPHORE.release()
