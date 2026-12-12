# SPDX-License-Identifier: MPL-2.0

"""Persistent daemon configuration and signed file index."""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
import json
import os
from pathlib import Path
import sqlite3
from threading import RLock

from .codec import decode, encode


@dataclass(frozen=True)
class FolderConfig:
    id: str
    key: str
    name: str
    path: str | None
    hosts: tuple[str, ...] = ()
    usehosts: bool = True
    deletetotrash: bool = True
    override: bool = False
    paused: bool = False
    searchlan: bool = False
    searchdht: bool = False
    usetracker: bool = False
    relay: bool = False
    selective: bool = False
    selected: tuple[str, ...] = ()
    excluded: tuple[str, ...] = ()
    transferpriority: int = 0
    service: bool = False
    legacy_placeholders: bool = False
    placeholders: bool = False


@dataclass(frozen=True)
class FileRecord:
    entry: dict
    stamp: tuple[int, ...] | None = None
    info: dict | None = None


@dataclass(frozen=True)
class ArchivedFile:
    id: str
    path: tuple[bytes, ...]
    stored: tuple[bytes, ...]
    hash: bytes
    archived_at: int
    mode: int
    reason: str
    stamp: tuple[int, ...]


class Store:
    def __init__(self, directory):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = RLock()
        lock_fd = os.open(self.directory / "daemon.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        self._lock_file = os.fdopen(lock_fd, "r+b")
        try:
            fcntl.flock(self._lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._lock_file.close()
            raise RuntimeError("The storage directory is already in use") from None
        path = self.directory / "rustle-sync.sqlite3"
        try:
            if os.path.lexists(self.directory / "state.json"):
                raise RuntimeError(
                    "Found legacy Rust state in this directory; refusing to open it as Python state"
                )
            fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            os.close(fd)
            path.chmod(0o600)
            self._db = sqlite3.connect(path, check_same_thread=False)
            self._db.execute("PRAGMA foreign_keys = ON")
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS folders (id TEXT PRIMARY KEY, config TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS advanced_shares (
                    folder TEXT PRIMARY KEY REFERENCES folders(id) ON DELETE CASCADE,
                    data BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS files (
                    folder TEXT REFERENCES folders(id) ON DELETE CASCADE,
                    path BLOB NOT NULL, entry BLOB NOT NULL, stamp BLOB, info BLOB,
                    PRIMARY KEY (folder, path)
                );
                CREATE TABLE IF NOT EXISTS partial_files (
                    folder TEXT REFERENCES folders(id) ON DELETE CASCADE,
                    path BLOB NOT NULL, entry BLOB NOT NULL, info BLOB NOT NULL, baseline BLOB,
                    PRIMARY KEY (folder, path)
                );
                CREATE TABLE IF NOT EXISTS archives (
                    folder TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
                    root BLOB NOT NULL, id TEXT NOT NULL, path BLOB NOT NULL, stored BLOB NOT NULL,
                    hash BLOB NOT NULL, archived_at INTEGER NOT NULL, mode INTEGER NOT NULL,
                    reason TEXT NOT NULL, stamp BLOB NOT NULL,
                    PRIMARY KEY (folder, root, id), UNIQUE (folder, root, stored)
                );
                CREATE INDEX IF NOT EXISTS archive_age ON archives(folder, root, archived_at);
                CREATE TABLE IF NOT EXISTS transfer_jobs (
                    id TEXT PRIMARY KEY,
                    data TEXT NOT NULL
                );
            """)
            # Earlier state databases have no persisted predecessor fingerprint.
            if not any(column[1] == "baseline" for column in self._db.execute("PRAGMA table_info(partial_files)")):
                self._db.execute("ALTER TABLE partial_files ADD COLUMN baseline BLOB")
        except Exception:
            if hasattr(self, "_db"):
                self._db.close()
            self._lock_file.close()
            raise

    @contextmanager
    def transaction(self):
        with self._lock, self._db:
            yield self._db

    def setting(self, name, default=None):
        with self.transaction() as db:
            row = db.execute("SELECT value FROM settings WHERE name = ?", (name,)).fetchone()
        return json.loads(row[0]) if row else default

    def set_setting(self, name, value):
        with self.transaction() as db:
            db.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (name, json.dumps(value)))

    def folders(self):
        with self.transaction() as db:
            rows = db.execute("SELECT config FROM folders ORDER BY id").fetchall()
        for (raw,) in rows:
            values = json.loads(raw)
            for name in ("hosts", "selected", "excluded"):
                values[name] = tuple(values.get(name, ()))
            yield FolderConfig(**values)

    def put_folder(self, config, *, reset_index=False):
        with self.transaction() as db:
            db.execute(
                "INSERT INTO folders VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET config = excluded.config",
                (config.id, json.dumps(asdict(config))),
            )
            if reset_index:
                db.execute("DELETE FROM files WHERE folder = ?", (config.id,))
                db.execute("DELETE FROM partial_files WHERE folder = ?", (config.id,))

    def advanced_share(self, folder_id):
        with self.transaction() as db:
            row = db.execute("SELECT data FROM advanced_shares WHERE folder = ?", (folder_id,)).fetchone()
        return decode(row[0]) if row else None

    def put_advanced_share(self, config, value):
        with self.transaction() as db:
            db.execute("INSERT INTO folders VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET config = excluded.config",
                       (config.id, json.dumps(asdict(config))))
            db.execute("INSERT INTO advanced_shares VALUES (?, ?) ON CONFLICT(folder) DO UPDATE SET data = excluded.data",
                       (config.id, encode(value)))

    def remove_folder(self, folder_id):
        with self.transaction() as db:
            db.execute("DELETE FROM folders WHERE id = ?", (folder_id,))

    def files(self, folder):
        with self.transaction() as db:
            rows = db.execute("SELECT entry, stamp, info FROM files WHERE folder = ?", (folder,)).fetchall()
        files = {}
        for raw, stamp, info in rows:
            entry = decode(raw)
            files[tuple(entry[b"main"][b"path"])] = FileRecord(
                entry, tuple(decode(stamp)) if stamp else None, decode(info) if info else None,
            )
        return files

    def put_files(self, folder, changes, *, finished=()):
        with self.transaction() as db:
            db.executemany("""
                INSERT INTO files VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(folder, path) DO UPDATE SET entry = excluded.entry,
                    stamp = excluded.stamp, info = excluded.info
            """, (
                (folder, b"/".join(path), encode(record.entry), encode(list(record.stamp)) if record.stamp else None,
                 encode(record.info) if record.info is not None else None)
                for path, record in changes.items()
            ))
            db.executemany("DELETE FROM partial_files WHERE folder = ? AND path = ?",
                           ((folder, b"/".join(path)) for path in finished))

    def partial_files(self, folder):
        with self.transaction() as db:
            rows = db.execute("SELECT entry, info, baseline FROM partial_files WHERE folder = ?", (folder,)).fetchall()
        for entry, info, baseline in rows:
            yield decode(entry), decode(info), tuple(decode(baseline)) if baseline is not None else None

    def put_partial_file(self, folder, entry, info, *, baseline=None):
        with self.transaction() as db:
            db.execute("""
                INSERT INTO partial_files (folder, path, entry, info, baseline) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(folder, path) DO UPDATE SET entry = excluded.entry, info = excluded.info, baseline = excluded.baseline
            """, (folder, b"/".join(entry[b"main"][b"path"]), encode(entry), encode(info), encode(list(baseline)) if baseline is not None else None))

    def archives(self, folder, root, *, path=None, identifier=None, before=None):
        clauses = ["folder = ?", "root = ?"]
        params = [folder, os.fsencode(root)]
        if path is not None:
            clauses.append("path = ?")
            params.append(b"/".join(path))
        if identifier is not None:
            field = "hash" if isinstance(identifier, bytes) else "id"
            clauses.append(f"{field} = ?")
            params.append(identifier)
        if before is not None:
            clauses.append("archived_at <= ?")
            params.append(before)
        with self.transaction() as db:
            rows = db.execute("SELECT id, path, stored, hash, archived_at, mode, reason, stamp FROM archives WHERE "
                              + " AND ".join(clauses) + " ORDER BY archived_at DESC, id DESC", params).fetchall()
        return [ArchivedFile(id, tuple(path.split(b"/")), tuple(stored.split(b"/")), digest,
                             timestamp, mode, reason, tuple(decode(stamp)))
                for id, path, stored, digest, timestamp, mode, reason, stamp in rows]

    def put_archive(self, folder, root, item):
        with self.transaction() as db:
            db.execute("INSERT INTO archives VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (folder, os.fsencode(root), item.id, b"/".join(item.path), b"/".join(item.stored), item.hash,
                        item.archived_at, item.mode, item.reason, encode(list(item.stamp))))

    def remove_archive(self, folder, root, id):
        with self.transaction() as db:
            db.execute("DELETE FROM archives WHERE folder = ? AND root = ? AND id = ?", (folder, os.fsencode(root), id))

    def jobs(self):
        with self.transaction() as db:
            rows = db.execute("SELECT data FROM transfer_jobs ORDER BY id").fetchall()
        for (raw,) in rows:
            yield json.loads(raw)

    def put_job(self, job_id, data):
        with self.transaction() as db:
            db.execute(
                "INSERT INTO transfer_jobs VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET data = excluded.data",
                (job_id, json.dumps(data)),
            )

    def remove_job(self, job_id):
        with self.transaction() as db:
            db.execute("DELETE FROM transfer_jobs WHERE id = ?", (job_id,))

    def close(self):
        with self._lock:
            self._db.close()
            self._lock_file.close()
