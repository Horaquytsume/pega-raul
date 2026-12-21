"""Offline regressions for unverified reports affecting the public ranking."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import central_denuncias  # noqa: E402
import database  # noqa: E402


@pytest.fixture
def denuncia_db(tmp_path, monkeypatch):
    """Use an isolated SQLite database; never touch the configured real DB."""
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", str(tmp_path / "denuncias-test.sqlite"))
    database.init_db()
    return database.get_connection


def test_repeated_unverified_reports_are_retained_but_never_promoted_to_ranking(denuncia_db):
    results = [
        central_denuncias.registrar_denuncia(
            {
                "descricao": f"Relato de teste número {number}",
                "chave_pix": "conta-suspeita-teste",
                "valor_prejuizo": 0,
                "consentimento_lgpd": True,
            }
        )
        for number in range(1, 4)
    ]

    # Preserve the existing response shape and report scoring for compatibility.
    assert all(
        set(result) == {
            "protocolo", "grupo_correlacao", "hash_evidencia",
            "score_risco", "total_relatos_no_grupo",
        }
        for result in results
    )
    assert [result["score_risco"] for result in results] == [55, 70, 85]
    assert [result["total_relatos_no_grupo"] for result in results] == [1, 2, 3]
    assert len({result["grupo_correlacao"] for result in results}) == 1

    conn = denuncia_db()
    try:
        assert conn.execute("SELECT COUNT(*) FROM denuncias").fetchone()[0] == 3
        assert conn.execute("SELECT COUNT(*) FROM analises").fetchone()[0] == 0
        persisted_scores = [
            row[0]
            for row in conn.execute(
                "SELECT score_risco FROM denuncias ORDER BY id"
            ).fetchall()
        ]
        assert persisted_scores == [55, 70, 85]
    finally:
        conn.close()


def test_report_remains_available_in_unified_bulletin_without_becoming_analysis(denuncia_db):
    result = central_denuncias.registrar_denuncia(
        {
            "descricao": "Relato válido para teste",
            "url_suspeita": "https://example.test/suspeita",
            "consentimento_lgpd": True,
        }
    )

    bulletin = central_denuncias.gerar_boletim_unificado(result["grupo_correlacao"])
    assert bulletin["quantidade_vitimas"] == 1
    assert bulletin["linha_do_tempo"][0]["protocolo"] == result["protocolo"]

    conn = denuncia_db()
    try:
        assert conn.execute("SELECT COUNT(*) FROM analises").fetchone()[0] == 0
    finally:
        conn.close()


@pytest.mark.parametrize("payload", [
    {"descricao": "Relato sem consentimento"},
    {"descricao": "Relato sem consentimento", "consentimento_lgpd": False},
])
def test_registration_requires_explicit_consent_without_writing(denuncia_db, payload):
    with pytest.raises(ValueError, match="Consentimento LGPD explícito"):
        central_denuncias.registrar_denuncia(payload)

    conn = denuncia_db()
    try:
        assert conn.execute("SELECT COUNT(*) FROM denuncias").fetchone()[0] == 0
    finally:
        conn.close()


def test_bulletin_excludes_legacy_rows_without_consent(denuncia_db):
    accepted = central_denuncias.registrar_denuncia({
        "descricao": "Relato consentido para teste",
        "chave_pix": "chave-consentida-teste",
        "consentimento_lgpd": True,
    })
    conn = denuncia_db()
    try:
        conn.execute(
            """
            INSERT INTO denuncias (
                protocolo, canal_golpe, data_ocorrencia, valor_prejuizo,
                chave_pix, cnpj, telefone, url_suspeita, descricao,
                hash_evidencia, consentimento_lgpd, grupo_correlacao, score_risco
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "PR-NO-CONSENT-TEST", "WhatsApp", "2026-01-01", 0,
                "chave-privada-sem-consentimento", "", "", "",
                "Relato legado sem consentimento", "", 0,
                accepted["grupo_correlacao"], 55,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    bulletin = central_denuncias.gerar_boletim_unificado(accepted["grupo_correlacao"])
    assert bulletin["quantidade_vitimas"] == 1
    assert "chave-privada-sem-consentimento" not in bulletin["indicadores_iocs"]["chaves_pix"]
