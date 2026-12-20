"""Offline SQLite backup and restore utilities.

Backups are NOT encrypted: protect the containing directory and its access.
This tool never overwrites a database. Replacing an existing database requires
stopping every process that can access it and following a separately reviewed,
manual replacement procedure. Path checks are conservative, but cannot prevent
races against a hostile local process; do not treat this as an attacker-proof
filesystem boundary.

PRAGMA integrity_check verifies structural integrity only; it does not establish
the expected schema, the identity of the database, or whether it is up to date.
"""
from __future__ import annotations

import argparse
import os
import secrets
import sqlite3
import stat
import tempfile
from pathlib import Path


class BackupError(Exception):
    """Expected, path-redacted operational failure."""


_ERR_SOURCE = "Origem SQLite ausente, inválida ou inacessível."
_ERR_LINK = "Links simbólicos não são aceitos."
_ERR_DESTINATION = "Destino já existe ou há arquivos SQLite laterais."
_ERR_DIRECTORY = "Diretório de destino inválido ou inacessível."
_ERR_COPY = "Falha ao copiar ou validar o banco SQLite."
_ERR_PUBLISH = "Não foi possível publicar o arquivo sem sobrescrever."
_ERR_PUBLISH_DURABILITY = (
    "Falha ao sincronizar o diretório; o destino pode existir e precisa ser conferido."
)


def _absolute(path: os.PathLike[str] | str) -> Path:
    try:
        return Path(os.path.abspath(os.fspath(path)))
    except (TypeError, ValueError, OSError):
        raise BackupError(_ERR_SOURCE) from None


def _reject_symlink_components(path: Path) -> None:
    """Reject symlinked ancestors as well as a symlink at the named path."""
    for component in (path, *path.parents):
        try:
            mode = component.lstat().st_mode
        except FileNotFoundError:
            continue
        except OSError:
            raise BackupError(_ERR_DIRECTORY) from None
        if stat.S_ISLNK(mode):
            raise BackupError(_ERR_LINK)


def _require_regular_file(path: Path) -> None:
    _reject_symlink_components(path)
    try:
        source_stat = path.lstat()
    except OSError:
        raise BackupError(_ERR_SOURCE) from None
    if not stat.S_ISREG(source_stat.st_mode) or source_stat.st_size == 0:
        raise BackupError(_ERR_SOURCE)
    _check_source_sidecars(path)


def _sidecar(path: Path, suffix: str) -> Path:
    return path.with_name(path.name + suffix)


def _check_source_sidecars(path: Path) -> None:
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = _sidecar(path, suffix)
        try:
            mode = sidecar.lstat().st_mode
        except FileNotFoundError:
            continue
        except OSError:
            raise BackupError(_ERR_SOURCE) from None
        if stat.S_ISLNK(mode):
            raise BackupError(_ERR_LINK)
        if not stat.S_ISREG(mode):
            raise BackupError(_ERR_SOURCE)


def _require_absent_destination(path: Path) -> None:
    _reject_symlink_components(path.parent)
    try:
        mode = path.parent.lstat().st_mode
    except OSError:
        raise BackupError(_ERR_DIRECTORY) from None
    if not stat.S_ISDIR(mode):
        raise BackupError(_ERR_DIRECTORY)

    _reject_symlink_components(path)
    try:
        path.lstat()
    except FileNotFoundError:
        pass
    except OSError:
        raise BackupError(_ERR_DESTINATION) from None
    else:
        raise BackupError(_ERR_DESTINATION)

    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = _sidecar(path, suffix)
        _reject_symlink_components(sidecar)
        try:
            sidecar.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            raise BackupError(_ERR_DESTINATION) from None
        raise BackupError(_ERR_DESTINATION)


def _sqlite_readonly(path: Path) -> sqlite3.Connection:
    # mode=ro is essential: a typo or a racing removal must never create a DB.
    try:
        return sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5.0)
    except (sqlite3.Error, OSError, ValueError):
        raise BackupError(_ERR_SOURCE) from None


def _check_integrity(connection: sqlite3.Connection) -> None:
    try:
        result = connection.execute("PRAGMA integrity_check").fetchall()
    except sqlite3.Error:
        raise BackupError(_ERR_COPY) from None
    if result != [("ok",)]:
        raise BackupError(_ERR_COPY)


def _copy_database(source: Path, temporary: Path) -> None:
    src = _sqlite_readonly(source)
    dst: sqlite3.Connection | None = None
    try:
        dst = sqlite3.connect(temporary, timeout=5.0)
        src.backup(dst)
        _check_integrity(dst)
    except BackupError:
        raise
    except (sqlite3.Error, OSError, ValueError):
        raise BackupError(_ERR_COPY) from None
    finally:
        if dst is not None:
            try:
                dst.close()
            except sqlite3.Error:
                pass
        try:
            src.close()
        except sqlite3.Error:
            pass


def _temporary_file(parent: Path) -> Path:
    fd: int | None = None
    name: str | None = None
    try:
        fd, name = tempfile.mkstemp(prefix=".sqlite-offline-", suffix=".tmp", dir=parent)
        os.fchmod(fd, 0o600)
        os.close(fd)
        fd = None
        return Path(name)
    except OSError:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if name is not None:
            try:
                os.unlink(name)
            except OSError:
                pass
        raise BackupError(_ERR_DIRECTORY) from None


def _cleanup_temporary(path: Path) -> None:
    for candidate in (path, _sidecar(path, "-wal"), _sidecar(path, "-shm"),
                      _sidecar(path, "-journal")):
        try:
            candidate.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            # Best effort only; never expose the path or underlying DB details.
            pass


def _fsync_directory(directory: Path) -> None:
    fd: int | None = None
    try:
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        os.fsync(fd)
    except (OSError, NotImplementedError):
        raise BackupError(_ERR_PUBLISH_DURABILITY) from None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _publish_without_overwrite(temporary: Path, destination: Path) -> None:
    try:
        os.chmod(temporary, 0o600, follow_symlinks=False)
        with temporary.open("rb") as stream:
            os.fsync(stream.fileno())
        # Hard-link creation is atomic and fails if any destination entry exists.
        # Both files are in the same directory/filesystem.
        os.link(temporary, destination, follow_symlinks=False)
    except (OSError, NotImplementedError):
        raise BackupError(_ERR_PUBLISH) from None

    # Once linked, a sync failure must not remove the published destination.
    _fsync_directory(destination.parent)


def _run(source: os.PathLike[str] | str, destination: os.PathLike[str] | str) -> None:
    src_path = _absolute(source)
    dst_path = _absolute(destination)
    if src_path == dst_path:
        raise BackupError(_ERR_DESTINATION)
    _require_regular_file(src_path)
    _require_absent_destination(dst_path)

    temporary: Path | None = None
    failure: BackupError | None = None
    try:
        temporary = _temporary_file(dst_path.parent)
        _copy_database(src_path, temporary)
        _publish_without_overwrite(temporary, dst_path)
    except BackupError as exc:
        failure = exc
    except Exception:
        # SQLite and filesystem exceptions may include sensitive paths or SQL.
        failure = BackupError(_ERR_COPY)
    finally:
        if temporary is not None:
            _cleanup_temporary(temporary)
            try:
                _fsync_directory(dst_path.parent)
            except BackupError as exc:
                # Keep the first failure, while still making cleanup durable.
                if failure is None:
                    failure = exc

    if failure is not None:
        raise failure from None


def backup(source: os.PathLike[str] | str, destination: os.PathLike[str] | str) -> None:
    """Create a consistent, unencrypted SQLite snapshot without overwriting."""
    _run(source, destination)


def restore(backup_path: os.PathLike[str] | str,
            destination: os.PathLike[str] | str) -> None:
    """Restore into a new file only; existing DBs and sidecars are never replaced."""
    _run(backup_path, destination)


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse's default error includes the offending token, which may be a path.
        raise BackupError("Argumentos inválidos.")


def _parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        description="Backup/restauração SQLite offline; arquivos não são cifrados.")
    commands = parser.add_subparsers(dest="command", required=True)
    backup_parser = commands.add_parser("backup", help="Criar snapshot não cifrado.")
    backup_parser.add_argument("source", help="Arquivo SQLite de origem existente.")
    backup_parser.add_argument("destination", help="Novo arquivo de backup.")
    restore_parser = commands.add_parser(
        "restore", help="Restaurar para arquivo novo, sem sobrescrever.")
    restore_parser.add_argument("backup", help="Arquivo de backup SQLite existente.")
    restore_parser.add_argument("destination", help="Destino SQLite inexistente.")
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
        if args.command == "backup":
            backup(args.source, args.destination)
        else:
            restore(args.backup, args.destination)
    except BackupError as exc:
        print(f"Falha: {exc}")
        return 1
    except Exception:
        # Fail closed and keep exception text/tracebacks (including paths) private.
        print(f"Falha: {_ERR_COPY}")
        return 1
    print("Operação SQLite concluída.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
