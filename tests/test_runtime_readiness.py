import sqlite3
import tempfile
import unittest
from pathlib import Path

from scripts.runtime_readiness import REQUIRED_TABLES, check_runtime_readiness


class RuntimeReadinessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db_path = self.root / "private-test.sqlite"
        self.env = {"DB_PATH": str(self.db_path)}
        self.mounted = lambda _path: True  # Synthetic mount for isolated tests only.

    def check(self, env=None, mount_checker=None):
        return check_runtime_readiness(
            self.env if env is None else env,
            volume_root=self.root,
            mount_checker=self.mounted if mount_checker is None else mount_checker,
        )

    def test_empty_mounted_volume_passes_and_probe_is_removed(self):
        result = self.check()
        self.assertTrue(result["ready"], result)
        self.assertFalse(self.db_path.exists())  # Preflight must not initialize app data.
        self.assertEqual(list(self.root.iterdir()), [])  # No synthetic residue.

    def test_missing_mount_fails_closed_without_writing(self):
        result = self.check(mount_checker=lambda _path: False)
        self.assertFalse(result["ready"])
        self.assertFalse(next(c for c in result["checks"] if c["name"] == "sqlite_volume_roundtrip")["ok"])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_database_path_outside_volume_is_rejected(self):
        result = self.check(env={"DB_PATH": str(self.root.parent / "outside.sqlite")})
        self.assertFalse(result["ready"])
        self.assertFalse(next(c for c in result["checks"] if c["name"] == "database_path")["ok"])
        self.assertFalse(self.db_path.exists())

    def test_existing_schema_checked_read_only(self):
        with sqlite3.connect(self.db_path) as conn:
            for table in sorted(REQUIRED_TABLES):
                conn.execute(f'CREATE TABLE "{table}" (id INTEGER PRIMARY KEY)')
        before = self.db_path.read_bytes()
        result = self.check()
        self.assertTrue(result["ready"], result)
        self.assertEqual(self.db_path.read_bytes(), before)

    def test_corrupt_existing_database_fails_without_replacing_it(self):
        self.db_path.write_bytes(b"synthetic-not-sqlite")
        before = self.db_path.read_bytes()
        result = self.check()
        self.assertFalse(result["ready"])
        self.assertEqual(self.db_path.read_bytes(), before)

    def test_existing_database_missing_expected_tables_fails(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("CREATE TABLE unrelated (value TEXT)")
        result = self.check()
        self.assertFalse(result["ready"])
        self.assertTrue(self.db_path.exists())


if __name__ == "__main__":
    unittest.main()
