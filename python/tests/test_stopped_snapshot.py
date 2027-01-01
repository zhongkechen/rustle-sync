# SPDX-License-Identifier: MPL-2.0

"""Exercise the real immutable SQLite opener independently of runtime support."""

from contextlib import closing
import importlib.util
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

# Import the exact production source without requiring the daemon's POSIX
# extension/dependencies to run this isolated Windows foundation test.
source = Path(__file__).resolve().parents[1] / "rustle_sync" / "snapshot.py"
spec = importlib.util.spec_from_file_location("snapshot", source)
snapshot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snapshot)


class StoppedSnapshotTests(unittest.TestCase):
    @staticmethod
    def temporary_directory():
        # Windows runner TEMP can include a short-name alias. The opener
        # deliberately refuses such spellings; use the checkout drive for
        # positive fixtures so we don't confuse a fixture alias with a DB error.
        return TemporaryDirectory(dir=Path.cwd() if os.name == "nt" else None)

    def test_real_main_and_companion_are_read_only_and_movable(self):
        with self.temporary_directory() as directory:
            root = Path(directory) / "space # % 雪"
            root.mkdir()
            main = root / "share # %.db"
            companion = main.with_suffix(".files.db")
            for database, value in ((main, 1), (companion, 2)):
                # Non-URI creation independently establishes the exact file.
                with closing(sqlite3.connect(database)) as db:
                    db.execute("CREATE TABLE sample(n INTEGER)")
                    db.execute("INSERT INTO sample VALUES (?)", (value,))
                    db.commit()
            before = {p.name: p.read_bytes() for p in root.iterdir()}
            for database, value in ((main, 1), (companion, 2)):
                with closing(snapshot._read_database(database)) as db:
                    self.assertEqual(db.execute("SELECT n FROM sample").fetchone(), (value,))
                    with self.assertRaises(sqlite3.OperationalError):
                        db.execute("DELETE FROM sample")
            self.assertEqual({p.name: p.read_bytes() for p in root.iterdir()}, before)
            root.rename(root.with_name("moved"))
            self.assertFalse(root.exists())

    def test_pending_and_non_file_sidecars_rejected_without_mutation(self):
        with self.temporary_directory() as directory:
            path = Path(directory) / "database.db"
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE sample(n INTEGER)")
            original = path.read_bytes()
            for suffix in ("-wal", "-journal"):
                sidecar = path.with_name(path.name + suffix)
                sidecar.write_bytes(b"pending")
                with self.assertRaisesRegex(ValueError, "pending SQLite"):
                    snapshot._read_database(path)
                self.assertEqual(sidecar.read_bytes(), b"pending")
                self.assertEqual(path.read_bytes(), original)
                sidecar.unlink()
                sidecar.mkdir()
                with self.assertRaisesRegex(ValueError, "pending SQLite"):
                    snapshot._read_database(path)
                sidecar.rmdir()

    # Native Windows CI discovers this method; Unix CI has no skipped tests.
    if os.name == "nt":
        def test_native_windows_preflight_aliases_maps_and_companion(self):
            with self.temporary_directory() as directory:
                base = Path(directory)
                source, mapped = base / "source # % 雪", base / "mapped"
                source.mkdir()
                mapped.mkdir()
                main = source / "share # %.db"
                companion = main.with_suffix(".files.db")
                for path in (main, companion):
                    with closing(sqlite3.connect(path)) as db:
                        db.execute("CREATE TABLE sample(n)")
                        db.execute("INSERT INTO sample VALUES (7)")
                        db.commit()
                original = (main.read_bytes(), companion.read_bytes())
                output = base / "output"
                valid = r"C:\old share=" + str(mapped)
                plan = lambda out, databases, maps=(): snapshot.windows_preflight(out, (source,), databases, maps)
                plan(output, (main, companion), (valid,))
                for path in (main, companion):
                    with closing(snapshot._read_database(path)) as db:
                        self.assertEqual(db.execute("SELECT n FROM sample").fetchone(), (7,))
                case_alias = base / "SOURCE # % 雪" / "new"
                with self.assertRaisesRegex(ValueError, "overlap"):
                    plan(case_alias, (main, companion))
                with self.assertRaises(ValueError):
                    plan(source / "new", (main,))
                with self.assertRaisesRegex(ValueError, "[Dd]uplicate"):
                    plan(output, (main,), (valid, "c:/OLD SHARE=" + str(source)))
                with self.assertRaises((ValueError, OSError)):
                    plan(output, (main,), (r"C:\new old=" + str(output),))
                alias = source / "hardlink.db"
                os.link(main, alias)
                with self.assertRaisesRegex(ValueError, "alias"):
                    plan(output, (main, alias))
                alias.unlink()
                pending = companion.with_name(companion.name + "-wal")
                pending.write_bytes(b"pending")
                with self.assertRaises(ValueError):
                    plan(output, (main, companion))
                self.assertEqual(pending.read_bytes(), b"pending")
                self.assertEqual((main.read_bytes(), companion.read_bytes()), original)
                self.assertFalse(output.exists())
                self.assertFalse(case_alias.exists())
                existing = base / "existing"
                existing.mkdir()
                (existing / "keep").write_bytes(b"keep destination")
                with self.assertRaises(ValueError):
                    plan(existing, (main, companion))
                self.assertEqual((existing / "keep").read_bytes(), b"keep destination")
                source.rename(base / "moved")

    def test_windows_unsupported_spelling(self):
        for path in (r"C:relative.db", r"\rooted.db", r"\\server\share\db",
                     r"\\?\C:\db", r"C:\a\..\b", r"C:\a\.\b",
                     r"C:\A~1\b", r"C:\a\NUL.db", r"C:\a\b.db:stream", r"C:\a\b."):
            with self.subTest(path=path), self.assertRaises(ValueError):
                snapshot._validate_windows_spelling(path)
        snapshot._validate_windows_spelling(r"C:\data # %\雪.db")

    def test_symlink_sidecars_rejected_without_following_or_mutating(self):
        with self.temporary_directory() as directory:
            path = Path(directory) / "database.db"
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE sample(n INTEGER)")
            original = path.read_bytes()
            target = path.with_name("empty")
            # A zero-byte target would be accepted as an ordinary sidecar;
            # the link itself (including a dangling link) must be rejected
            # on POSIX as well as the native Windows reparse-point path.
            for suffix in ("-wal", "-journal"):
                sidecar = path.with_name(path.name + suffix)
                for dangling in (False, True):
                    with self.subTest(suffix=suffix, dangling=dangling):
                        if dangling:
                            target.unlink()
                        else:
                            target.touch()
                        sidecar.symlink_to(target)
                        self.assertTrue(sidecar.is_symlink())
                        self.assertEqual(target.exists(), not dangling)
                        with self.assertRaisesRegex(ValueError, "pending SQLite"):
                            snapshot._read_database(path)
                        self.assertEqual(path.read_bytes(), original)
                        self.assertTrue(sidecar.is_symlink())
                        self.assertEqual(target.exists(), not dangling)
                        if not dangling:
                            self.assertEqual(target.read_bytes(), b"")
                        sidecar.unlink()


if __name__ == "__main__":
    unittest.main()
