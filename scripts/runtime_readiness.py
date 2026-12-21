"""Fail-closed, non-network preflight for a private SQLite-backed runtime.

This check only writes a uniquely named synthetic SQLite probe inside the
configured volume, closes/reopens it, and removes it. An existing application
database is opened read-only. It does not start the API/worker or access feeds.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Callable, Mapping

DEFAULT_VOLUME_ROOT = Path("/data")
DB_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(?:db|sqlite|sqlite3)\Z")
REQUIRED_TABLES = {"analises", "analises_ocr", "alertas_enviados", "denuncias"}


def _check_existing_database(path: Path) -> tuple[bool, str]:
    if not path.exists():
        # The API's startup init_db creates the schema. Do not initialize it here.
        return True, "Banco ainda não criado; a inicialização da API criará o schema."
    try:
        uri = path.as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True, timeout=2) as conn:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()
            if not integrity or integrity[0] != "ok":
                return False, "Banco existente reprovou PRAGMA integrity_check."
            tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
            missing = sorted(REQUIRED_TABLES - tables)
            if missing:
                return False, "Banco existente sem tabelas esperadas: " + ", ".join(missing) + "."
        return True, "Banco existente íntegro e com as tabelas esperadas (somente leitura)."
    except (OSError, sqlite3.Error, ValueError):
        return False, "Não foi possível verificar o banco existente em modo somente leitura."


def _probe_volume(root: Path) -> tuple[bool, str]:
    probe_path: Path | None = None
    probe_ok = False
    detail = "Falha no teste sintético de escrita/leitura SQLite no volume."
    try:
        with tempfile.NamedTemporaryFile(prefix=".pega-raul-probe-", suffix=".sqlite", dir=root,
                                         delete=False) as probe:
            probe_path = Path(probe.name)
        with sqlite3.connect(str(probe_path), timeout=2) as conn:
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("CREATE TABLE probe (value TEXT NOT NULL)")
            conn.execute("INSERT INTO probe(value) VALUES (?)", ("synthetic-roundtrip-ok",))
            conn.commit()
        # Re-open after close: detects a basic write/commit/read failure, not power-loss durability.
        with sqlite3.connect(probe_path.as_uri() + "?mode=ro", uri=True, timeout=2) as conn:
            value = conn.execute("SELECT value FROM probe").fetchone()
            integrity = conn.execute("PRAGMA integrity_check").fetchone()
        probe_ok = value == ("synthetic-roundtrip-ok",) and bool(integrity) and integrity[0] == "ok"
        detail = ("Volume aceitou gravação sintética, commit, reabertura e leitura." if probe_ok else
                  "Teste sintético SQLite não confirmou gravação, reabertura e integridade.")
    except (OSError, sqlite3.Error, ValueError):
        pass
    cleanup_ok = True
    if probe_path is not None:
        for candidate in (probe_path, Path(str(probe_path) + "-journal"),
                          Path(str(probe_path) + "-wal"), Path(str(probe_path) + "-shm")):
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                cleanup_ok = False
    if not cleanup_ok:
        return False, "Não foi possível remover o arquivo sintético do volume."
    return probe_ok, detail


def check_runtime_readiness(
    env: Mapping[str, str] | None = None,
    *,
    volume_root: Path = DEFAULT_VOLUME_ROOT,
    mount_checker: Callable[[str], bool] = os.path.ismount,
) -> dict:
    """Check an explicitly mounted volume and configured DB path without network access."""
    env = os.environ if env is None else env
    root = Path(volume_root)
    checks: list[dict[str, object]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    root_ok = root.is_absolute() and root.exists() and root.is_dir() and not root.is_symlink()
    if root_ok:
        try:
            root_ok = root.resolve(strict=True) == root and bool(mount_checker(str(root)))
        except (OSError, RuntimeError):
            root_ok = False
    record("persistent_volume_mount", root_ok,
           "Volume existe, é diretório real e está montado." if root_ok else
           "Volume ausente, redirecionado ou não reconhecido como ponto de montagem.")

    raw_db = env.get("DB_PATH", "")
    db_path: Path | None = None
    db_ok = False
    db_detail = "DB_PATH ausente ou inválido; esperado arquivo .db/.sqlite diretamente no volume."
    if raw_db and os.path.isabs(raw_db):
        candidate = Path(raw_db)
        if (candidate.parent == root and DB_NAME_RE.fullmatch(candidate.name)
                and not candidate.is_symlink()):
            try:
                db_ok = os.path.realpath(raw_db) == raw_db and (
                    not candidate.exists() or candidate.is_file()
                )
            except OSError:
                db_ok = False
            if db_ok:
                db_path = candidate
                db_detail = "DB_PATH é arquivo direto no volume, sem link simbólico."
    record("database_path", db_ok, db_detail)

    if root_ok:
        probe_ok, probe_detail = _probe_volume(root)
        record("sqlite_volume_roundtrip", probe_ok, probe_detail)
    else:
        record("sqlite_volume_roundtrip", False, "Ignorado porque o volume não passou na validação.")

    if db_ok and db_path is not None:
        db_integrity_ok, db_integrity_detail = _check_existing_database(db_path)
        record("existing_database", db_integrity_ok, db_integrity_detail)
    else:
        record("existing_database", False, "Ignorado porque DB_PATH não passou na validação.")

    return {"ready": all(check["ok"] for check in checks), "checks": checks}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db-path", default=os.environ.get("DB_PATH", ""),
                        help="caminho absoluto do banco configurado (ou DB_PATH)")
    parser.add_argument("--volume-root", default=str(DEFAULT_VOLUME_ROOT),
                        help="raiz do volume persistente (padrão: /data)")
    parser.add_argument("--json", action="store_true", help="emitir resultado em JSON")
    args = parser.parse_args()
    env = dict(os.environ)
    env["DB_PATH"] = args.db_path
    result = check_runtime_readiness(env, volume_root=Path(args.volume_root))
    if args.json:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    else:
        for check in result["checks"]:
            state = "OK" if check["ok"] else "FALHA"
            print(f"[{state}] {check['name']}: {check['detail']}")
        print("PRONTO" if result["ready"] else "NÃO PRONTO")
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
