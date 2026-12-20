"""Offline synthetic tests for the SQLite backup/restore utility."""
from __future__ import annotations

import os
import sqlite3
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import backup_sqlite as bs


def make_db(path: Path, *, wal: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    if wal:
        assert conn.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() == "wal"
    conn.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
    conn.execute("INSERT INTO sample(value) VALUES (?)", ("synthetic-private-fixture",))
    conn.commit()
    return conn


def rows(path: Path) -> list[tuple[int, str]]:
    with sqlite3.connect(path) as conn:
        return conn.execute("SELECT id, value FROM sample ORDER BY id").fetchall()


def leftovers(parent: Path) -> list[Path]:
    return list(parent.glob(".sqlite-offline-*.tmp*"))


def test_backup_wal_snapshot_includes_committed_data_with_source_open(tmp_path: Path):
    source = tmp_path / "source.db"
    destination = tmp_path / "snapshot.db"
    source_connection = make_db(source, wal=True)
    try:
        source_connection.execute("INSERT INTO sample(value) VALUES (?)", ("wal-visible",))
        source_connection.commit()
        assert source.with_name(source.name + "-wal").exists()
        bs.backup(source, destination)
        assert rows(destination) == [(1, "synthetic-private-fixture"), (2, "wal-visible")]
        assert source_connection.execute("SELECT COUNT(*) FROM sample").fetchone()[0] == 2
    finally:
        source_connection.close()
    assert leftovers(tmp_path) == []


def test_backup_is_valid_and_created_with_restrictive_permissions(tmp_path: Path):
    source, destination = tmp_path / "src.db", tmp_path / "backup.db"
    make_db(source).close()
    bs.backup(source, destination)
    with sqlite3.connect(destination) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600


def test_backup_repeated_to_existing_destination_never_overwrites(tmp_path: Path):
    source, destination = tmp_path / "src.db", tmp_path / "backup.db"
    make_db(source).close()
    bs.backup(source, destination)
    existing_contents = destination.read_bytes()
    with pytest.raises(bs.BackupError):
        bs.backup(source, destination)
    assert destination.read_bytes() == existing_contents
    assert rows(destination) == rows(source)


def test_restore_publishes_valid_database_only_to_new_path(tmp_path: Path):
    source, snapshot, restored = (tmp_path / name for name in ("src.db", "backup.db", "restored.db"))
    make_db(source).close()
    bs.backup(source, snapshot)
    bs.restore(snapshot, restored)
    assert rows(restored) == rows(source)
    with sqlite3.connect(restored) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    with pytest.raises(bs.BackupError):
        bs.restore(snapshot, restored)
    assert rows(restored) == rows(source)
    assert rows(source) == [(1, "synthetic-private-fixture")]


def test_missing_source_fails_without_creating_database(tmp_path: Path):
    source, destination = tmp_path / "absent.db", tmp_path / "snapshot.db"
    with pytest.raises(bs.BackupError):
        bs.backup(source, destination)
    assert not source.exists()
    assert not destination.exists()


@pytest.mark.parametrize("operation", [bs.backup, bs.restore], ids=["backup", "restore"])
def test_zero_byte_source_is_rejected_without_creating_destination(
    tmp_path: Path, operation
):
    source, destination = tmp_path / "empty.db", tmp_path / "snapshot.db"
    source.write_bytes(b"")

    with pytest.raises(bs.BackupError):
        operation(source, destination)

    assert source.stat().st_size == 0
    assert not destination.exists()
    assert leftovers(tmp_path) == []


def test_source_and_destination_symlinks_are_rejected(tmp_path: Path):
    real = tmp_path / "real.db"
    make_db(real).close()
    source_link = tmp_path / "source-link.db"
    destination_link = tmp_path / "destination-link.db"
    source_link.symlink_to(real)
    destination_link.symlink_to(tmp_path / "target-does-not-exist.db")
    with pytest.raises(bs.BackupError):
        bs.backup(source_link, tmp_path / "from-link.db")
    with pytest.raises(bs.BackupError):
        bs.backup(real, destination_link)
    assert not (tmp_path / "from-link.db").exists()


def test_restore_rejects_destination_sidecars_and_same_path(tmp_path: Path):
    source, snapshot = tmp_path / "src.db", tmp_path / "backup.db"
    make_db(source).close()
    bs.backup(source, snapshot)
    with pytest.raises(bs.BackupError):
        bs.restore(snapshot, snapshot)
    target = tmp_path / "target.db"
    Path(str(target) + "-wal").write_bytes(b"stale synthetic sidecar")
    with pytest.raises(bs.BackupError):
        bs.restore(snapshot, target)
    assert not target.exists()
    assert Path(str(target) + "-wal").exists()


def test_source_sidecar_symlink_is_rejected(tmp_path: Path):
    source = tmp_path / "source.db"
    make_db(source).close()
    sidecar_link = Path(str(source) + "-wal")
    sidecar_link.symlink_to(source)
    with pytest.raises(bs.BackupError):
        bs.backup(source, tmp_path / "snapshot.db")
    assert not (tmp_path / "snapshot.db").exists()


@pytest.mark.parametrize("failure_hook", ["copy", "integrity"])
def test_failure_cleans_temporary_artifacts_and_does_not_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_hook: str
):
    source, destination = tmp_path / "src.db", tmp_path / "snapshot.db"
    make_db(source).close()
    if failure_hook == "copy":
        def fail_copy(*args):
            raise bs.BackupError("synthetic failure")
        monkeypatch.setattr(bs, "_copy_database", fail_copy)
    else:
        def fail_integrity(*args):
            raise bs.BackupError("synthetic invalid integrity")
        monkeypatch.setattr(bs, "_check_integrity", fail_integrity)
    with pytest.raises(bs.BackupError):
        bs.backup(source, destination)
    assert not destination.exists()
    assert leftovers(tmp_path) == []


def test_invalid_sqlite_fails_without_leaking_exception_details(tmp_path: Path, capsys):
    source, destination = tmp_path / "not-a-db.db", tmp_path / "snapshot.db"
    source.write_bytes(b"synthetic not sqlite")
    result = bs.main(["backup", str(source), str(destination)])
    output = capsys.readouterr().out
    assert result == 1
    assert str(source) not in output
    assert "Traceback" not in output
    assert not destination.exists()
    assert leftovers(tmp_path) == []


def test_destination_symlink_race_or_collision_fails_closed(tmp_path: Path, monkeypatch):
    source, destination = tmp_path / "src.db", tmp_path / "snapshot.db"
    make_db(source).close()
    original_link = bs.os.link

    def collide(src, dst, **kwargs):
        Path(dst).write_bytes(b"racing destination")
        return original_link(src, dst, **kwargs)

    monkeypatch.setattr(bs.os, "link", collide)
    with pytest.raises(bs.BackupError):
        bs.backup(source, destination)
    assert destination.read_bytes() == b"racing destination"
    assert leftovers(tmp_path) == []


def test_restore_rejects_symlinked_backup_and_destination(tmp_path: Path):
    source, snapshot = tmp_path / "src.db", tmp_path / "backup.db"
    make_db(source).close()
    bs.backup(source, snapshot)
    backup_link = tmp_path / "backup-link.db"
    destination_link = tmp_path / "destination-link.db"
    backup_link.symlink_to(snapshot)
    destination_link.symlink_to(tmp_path / "new-target.db")
    with pytest.raises(bs.BackupError):
        bs.restore(backup_link, tmp_path / "restored.db")
    with pytest.raises(bs.BackupError):
        bs.restore(snapshot, destination_link)
    assert not (tmp_path / "restored.db").exists()


def test_restore_rejects_database_already_open_at_destination(tmp_path: Path):
    source, snapshot, destination = (tmp_path / name for name in ("src.db", "backup.db", "in-use.db"))
    make_db(source).close()
    bs.backup(source, snapshot)
    open_connection = sqlite3.connect(destination)
    try:
        with pytest.raises(bs.BackupError):
            bs.restore(snapshot, destination)
    finally:
        open_connection.close()
    assert rows(source) == [(1, "synthetic-private-fixture")]


def test_cli_does_not_echo_paths_or_exception_text(tmp_path: Path, capsys):
    source, destination = tmp_path / "private-name.db", tmp_path / "secret-destination.db"
    result = bs.main(["backup", str(source), str(destination)])
    output = capsys.readouterr().out
    assert result == 1
    assert str(source) not in output
    assert str(destination) not in output
    assert "Traceback" not in output


def test_cli_argument_errors_do_not_echo_untrusted_path(tmp_path: Path, capsys):
    private_token = str(tmp_path / "private-argument.db")
    result = bs.main(["backup", "--unrecognized", private_token])
    output = capsys.readouterr().out
    assert result == 1
    assert private_token not in output
    assert "Traceback" not in output



def test_backup_fsyncs_directory_after_link_and_temporary_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    source, destination = tmp_path / "src.db", tmp_path / "snapshot.db"
    make_db(source).close()
    original_fsync = bs.os.fsync
    directory_sync_states: list[tuple[bool, int]] = []

    def record_fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            directory_sync_states.append((destination.exists(), len(leftovers(tmp_path))))
        original_fsync(fd)

    monkeypatch.setattr(bs.os, "fsync", record_fsync)
    bs.backup(source, destination)

    assert directory_sync_states == [(True, 1), (True, 0)]
    assert rows(destination) == rows(source)
    assert leftovers(tmp_path) == []


def test_directory_fsync_failure_after_link_keeps_destination_and_cleans_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    source, destination = tmp_path / "src.db", tmp_path / "snapshot.db"
    make_db(source).close()
    original_fsync = bs.os.fsync
    directory_syncs = 0

    def fail_first_directory_sync(fd: int) -> None:
        nonlocal directory_syncs
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            directory_syncs += 1
            if directory_syncs == 1:
                raise OSError("synthetic private path")
        original_fsync(fd)

    monkeypatch.setattr(bs.os, "fsync", fail_first_directory_sync)
    with pytest.raises(bs.BackupError) as exc_info:
        bs.backup(source, destination)

    assert str(exc_info.value) == bs._ERR_PUBLISH_DURABILITY
    assert "synthetic private path" not in str(exc_info.value)
    assert "destino pode existir" in str(exc_info.value)
    assert directory_syncs == 2
    assert destination.exists()
    assert rows(destination) == rows(source)
    assert leftovers(tmp_path) == []


def test_cleanup_directory_fsync_failure_is_reported_without_removing_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    source, destination = tmp_path / "src.db", tmp_path / "snapshot.db"
    make_db(source).close()
    original_fsync = bs.os.fsync
    directory_syncs = 0

    def fail_cleanup_directory_sync(fd: int) -> None:
        nonlocal directory_syncs
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            directory_syncs += 1
            if directory_syncs == 2:
                raise OSError("synthetic private path")
        original_fsync(fd)

    monkeypatch.setattr(bs.os, "fsync", fail_cleanup_directory_sync)
    with pytest.raises(bs.BackupError) as exc_info:
        bs.backup(source, destination)

    assert str(exc_info.value) == bs._ERR_PUBLISH_DURABILITY
    assert directory_syncs == 2
    assert destination.exists()
    assert rows(destination) == rows(source)
    assert leftovers(tmp_path) == []
