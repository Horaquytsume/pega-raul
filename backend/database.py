"""
Pega Raul — Camada de Persistência (SQLite)
Gerencia tabelas de análises de URL, OCR de prints, alertas enviados e central de denúncias.
"""

import os
import sqlite3
from pathlib import Path

DEFAULT_DB_PATH = os.getenv("DB_PATH", "analisador_links.db")


def get_connection(db_path: str = None) -> sqlite3.Connection:
    path = db_path or DEFAULT_DB_PATH
    parent = Path(path).parent
    if str(parent) not in ("", "."):
        parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str = None) -> None:
    conn = get_connection(db_path)
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS analises (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            origem TEXT NOT NULL DEFAULT 'url',
            alvo TEXT NOT NULL,
            score INTEGER NOT NULL DEFAULT 0,
            nivel_risco TEXT NOT NULL DEFAULT 'BAIXO',
            indicadores TEXT NOT NULL DEFAULT '[]',
            resumo TEXT DEFAULT '',
            criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS analises_ocr (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            arquivo TEXT NOT NULL,
            hash_sha256 TEXT NOT NULL,
            texto_extraido TEXT DEFAULT '',
            chaves_pix TEXT DEFAULT '[]',
            telefones TEXT DEFAULT '[]',
            cnpjs TEXT DEFAULT '[]',
            urls TEXT DEFAULT '[]',
            score INTEGER NOT NULL DEFAULT 0,
            criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS alertas_enviados (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analise_id INTEGER NOT NULL,
            canal TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'enviado',
            enviado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(analise_id, canal),
            FOREIGN KEY (analise_id) REFERENCES analises(id)
        );

        CREATE TABLE IF NOT EXISTS denuncias (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            protocolo TEXT NOT NULL UNIQUE,
            canal_golpe TEXT NOT NULL,
            data_ocorrencia TEXT,
            valor_prejuizo REAL DEFAULT 0.0,
            chave_pix TEXT DEFAULT '',
            cnpj TEXT DEFAULT '',
            telefone TEXT DEFAULT '',
            url_suspeita TEXT DEFAULT '',
            descricao TEXT NOT NULL,
            hash_evidencia TEXT DEFAULT '',
            consentimento_lgpd INTEGER NOT NULL DEFAULT 1,
            grupo_correlacao TEXT DEFAULT '',
            score_risco INTEGER NOT NULL DEFAULT 50,
            criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE INDEX IF NOT EXISTS idx_analises_score ON analises(score DESC);
        CREATE INDEX IF NOT EXISTS idx_denuncias_grupo ON denuncias(grupo_correlacao);
        CREATE INDEX IF NOT EXISTS idx_denuncias_pix ON denuncias(chave_pix);
        """
    )
    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print(f"[OK] Banco inicializado em: {DEFAULT_DB_PATH}")
