"""Offline regression tests for minimizing stored OCR personal data."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import database  # noqa: E402
import processador_ocr as ocr  # noqa: E402


def _synthetic_ocr_text():
    return (
        "URGENTE: Pix bloqueado. Acesse "
        "https://banco.example/confirmar?access_token=OCR_SECRET_TOKEN "
        "contato pessoa.privada@example.test CPF 529.982.247-25 "
        "telefone (11) 98765-4321 senha: OCR_SECRET_PASSWORD"
    )


def test_critical_ocr_is_useful_but_persists_only_aggregates(tmp_path, monkeypatch):
    db_path = tmp_path / "ocr-test.sqlite3"
    image_path = tmp_path / "synthetic-private-screenshot.png"
    image_path.write_bytes(b"temporary synthetic image fixture")

    database.init_db(str(db_path))
    conn = database.get_connection(str(db_path))
    conn.execute(
        """INSERT INTO analises_ocr
        (arquivo, hash_sha256, texto_extraido, chaves_pix, telefones, cnpjs, urls, score)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        ("historico-legado.png", "legacy-hash", "registro antigo", "[]", "[]", "[]", "[]", 7),
    )
    conn.commit()
    conn.close()

    monkeypatch.setattr(ocr, "init_db", lambda: database.init_db(str(db_path)))
    monkeypatch.setattr(ocr, "get_connection", lambda: database.get_connection(str(db_path)))
    monkeypatch.setattr(ocr, "extrair_texto_imagem", lambda _path: _synthetic_ocr_text())

    result = ocr.processar_print(str(image_path), salvar_db=True)

    # The current analysis still returns useful results to the uploader.
    assert result["score"] >= 80
    assert "OCR_SECRET_TOKEN" in result["texto_extraido"]
    assert "OCR_SECRET_PASSWORD" in result["texto_extraido"]
    assert "pessoa.privada@example.test" in result["chaves_pix"]
    assert "529.982.247-25" in result["chaves_pix"]
    assert result["telefones"]
    assert result["urls"]

    conn = database.get_connection(str(db_path))
    saved_ocr = conn.execute("SELECT * FROM analises_ocr ORDER BY id").fetchall()
    saved_alerts = conn.execute("SELECT alvo, resumo, indicadores FROM analises").fetchall()
    assert len(saved_ocr) == 2
    assert saved_ocr[0]["arquivo"] == "historico-legado.png"
    assert saved_ocr[0]["texto_extraido"] == "registro antigo"
    assert saved_ocr[1]["arquivo"] == "print"
    assert saved_ocr[1]["hash_sha256"] == ""
    assert saved_ocr[1]["score"] == result["score"]
    assert "chaves_pix=2" in saved_ocr[1]["texto_extraido"]
    assert len(saved_alerts) == 1
    assert saved_alerts[0]["alvo"] == "print:ocr"

    stored = "\n".join(
        str(value)
        for row in saved_ocr
        for value in row
    ) + "\n" + "\n".join(str(value) for row in saved_alerts for value in row)
    for secret in (
        "OCR_SECRET_TOKEN",
        "OCR_SECRET_PASSWORD",
        "pessoa.privada@example.test",
        "529.982.247-25",
        "98765-4321",
        "https://banco.example/confirmar",
        image_path.name,
        result["hash_sha256"],
    ):
        assert secret not in stored
    conn.close()


def test_no_database_write_when_saving_is_disabled(tmp_path, monkeypatch):
    image_path = tmp_path / "temporary.png"
    image_path.write_bytes(b"temporary synthetic image fixture")
    monkeypatch.setattr(ocr, "extrair_texto_imagem", lambda _path: "pix urgente")
    monkeypatch.setattr(ocr, "init_db", lambda: pytest.fail("init_db must not be called"))

    result = ocr.processar_print(str(image_path), salvar_db=False)

    assert result["score"] > 0
    assert result["texto_extraido"] == "pix urgente"
