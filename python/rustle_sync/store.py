# SPDX-License-Identifier: MPL-2.0

"""Persistent daemon configuration and signed file index."""

from binascii import unhexlify
from contextlib import contextmanager
from dataclasses import dataclass
from importlib.resources import files
import fcntl
import json
import os
from pathlib import Path
import sqlite3
from threading import RLock

from .codec import decode, encode
from .identity import generate_peer_id
from .root_identity import ROOT_UNAVAILABLE, RootIdentity, rebase_fingerprint
from .state_contract import (
    APPLICATION_ID, SCHEMA_VERSION, FOLDER_FIELDS, FOLDER_REQUIRED, folder_format,
    read_folder_selection, read_record, valid_folder_id, write_folder_selection, write_record,
)

_FOLDER_ARRAYS = ("hosts", "selected", "excluded")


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
    native_group: str | None = None
    native_id: int | None = None
    native_pending: bool = False

    def __post_init__(self):
        if (self.native_group is None) != (self.native_id is None):
            raise ValueError("Incomplete linked group mapping")
        if self.native_group is not None and (
                not isinstance(self.native_group, str) or len(self.native_group) != 40
                or any(c not in "0123456789abcdef" for c in self.native_group)
                or type(self.native_id) is not int or not -(1 << 63) <= self.native_id < (1 << 63)):
            raise ValueError("Invalid linked group mapping")
        if type(self.native_pending) is not bool or (self.native_pending and self.native_id is None):
            raise ValueError("Invalid linked publication state")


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


def _stage_schema():
    schema = files(__package__).joinpath("state_schema.sql").read_text(encoding="utf-8")
    return schema.split("-- BEGIN partial stage tables", 1)[1].split("-- END partial stage tables", 1)[0]


class StageProgress:
    def stage_progress(self, folder, path, signature):
        with self.transaction() as db:
            return dict(db.execute("""
                SELECT piece, length FROM partial_stage_progress WHERE folder=? AND path=? AND signature=?
            """, (folder, path, signature)))

    def put_stage_progress(self, folder, path, signature, piece, length):
        with self.transaction() as db:
            db.execute("""
                INSERT INTO partial_stage_progress (folder, path, signature, piece, length) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(folder, path, piece) DO UPDATE SET signature=excluded.signature, length=excluded.length
            """, (folder, path, signature, piece, length))

    def remove_stage_progress(self, folder, path, signature, piece=None):
        with self.transaction() as db:
            if piece is None:
                db.execute("DELETE FROM partial_stage_progress WHERE folder=? AND path=? AND signature=?",
                           (folder, path, signature))
            else:
                db.execute("DELETE FROM partial_stage_progress WHERE folder=? AND path=? AND signature=? AND piece=?",
                           (folder, path, signature, piece))


class StandaloneStageProgress(StageProgress):
    def __init__(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        self.db = sqlite3.connect(path)
        try:
            self.db.executescript(_stage_schema())
        except BaseException:
            self.db.close()
            raise

    @contextmanager
    def transaction(self):
        with self.db:
            yield self.db

    def close(self):
        self.db.close()


def _check_advanced_tags(record):
    if not isinstance(record, dict):
        raise ValueError("Invalid stored advanced share record")
    if record.get(b"protocol") != b"advanced" or type(record.get(b"version")) is not int or record[b"version"] != 1:
        raise ValueError("Unsupported stored advanced share protocol or version")


def _decode_advanced_record(raw):
    record = decode(raw)
    _check_advanced_tags(record)
    return record


def _encode_advanced_record(record):
    if not isinstance(record, dict):
        raise ValueError("Invalid stored advanced share record")
    if b"protocol" in record or b"version" in record:
        _check_advanced_tags(record)
    return encode({**record, b"protocol": b"advanced", b"version": 1})


def validate_advanced_rows(db):
    """Reject records this implementation cannot preserve, before mutation."""
    from .advanced import validate_disk_identity

    shares = set()
    for (raw,) in db.execute("SELECT data FROM advanced_shares"):
        record = _decode_advanced_record(raw)
        try:
            share = validate_disk_identity(record)
            if share in shares:
                raise ValueError("Duplicate advanced registration")
            shares.add(share)
        except (KeyError, TypeError, AttributeError, IndexError) as exc:
            raise ValueError("Incomplete advanced share record") from exc


def _merge_job_items(previous, current, identity):
    """Preserve extensions only for the same source, snapshot or delivery."""
    prior = {item[identity]: item for item in previous}
    if len(prior) != len(previous):
        raise ValueError("Ambiguous persisted job path")
    for item in current:
        old = prior.pop(item[identity], {})
        merged = {**old, **item}
        if identity == "src_path":
            merged["files"] = list(_merge_job_items(old.get("files", ()), item["files"], "path"))
        elif identity == "path" and "ino" not in item:
            merged.pop("ino", None)
        yield merged


class Store(StageProgress):
    def __init__(self, directory, *, initial_peer=None, protection="auto"):
        if protection not in ("auto", "plain", "encrypted"):
            raise ValueError("Invalid storage protection mode")
        if protection == "encrypted":
            raise RuntimeError("Encrypted daemon storage is not yet available")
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
            # Do not read or initialize plaintext SQLite when a protection header
            # is present, even if the header is invalid or a dangling symlink.
            try:
                (self.directory / "volume.key").lstat()
            except FileNotFoundError:
                pass
            else:
                if protection == "plain":
                    raise RuntimeError("Plain mode refuses a protected volume")
                raise RuntimeError("Protected volume requires an encrypted storage backend")
            if os.path.lexists(self.directory / "state.json"):
                raise RuntimeError(
                    "Found legacy Rust state in this directory; refusing to open it as Python state"
                )
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                created = True
            except FileExistsError:
                fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
                created = False
            os.close(fd)
            self._db = sqlite3.connect(path, check_same_thread=False)
            self._db.execute("PRAGMA foreign_keys = ON")
            if created:
                self._db.executescript(files(__package__).joinpath("state_schema.sql").read_text(encoding="utf-8"))
                self.set_setting("peer_id", (initial_peer if initial_peer is not None else generate_peer_id()).hex())
            app_id = self._db.execute("PRAGMA application_id").fetchone()[0]
            version = self._db.execute("PRAGMA user_version").fetchone()[0]
            if (app_id, version) != (APPLICATION_ID, SCHEMA_VERSION):
                raise ValueError(f"Unsupported shared state format (application_id={app_id}, version={version})")
            validate_advanced_rows(self._db)
            needs_stage = not self._db.execute(
                "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='partial_stage_progress'"
            ).fetchone()
            if needs_stage:
                # Keep the v1 preflight ahead of any durable format change.
                from .jobs import TransferJobRecord, validate_job_registrations

                self.peer_id()
                jobs = (TransferJobRecord.from_disk(raw, self.directory) for raw in self.jobs())
                validate_job_registrations({job.id: job for job in jobs},
                                           {folder.id: folder for folder in self.folders()})
            # Commit to the WAL without weakening crash durability, only
            # after validating the prior store. Keep the daemon's connection.
            mode = self._db.execute("PRAGMA journal_mode = WAL").fetchone()[0]
            if mode.lower() != "wal":
                raise RuntimeError("Shared storage does not support WAL")
            self._db.execute("PRAGMA synchronous = FULL")
            if needs_stage:
                self._db.executescript(_stage_schema())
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

    def peer_id(self):
        with self.transaction() as db:
            row = db.execute("SELECT value FROM settings WHERE name = 'peer_id'").fetchone()
            if row is None:
                raise ValueError("Missing peer ID in existing shared volume")
        text = json.loads(row[0])
        if not isinstance(text, str) or len(text) != 40:
            raise ValueError("Invalid persisted peer ID")
        try:
            return unhexlify(text)
        except ValueError:
            raise ValueError("Invalid persisted peer ID") from None

    def folders(self):
        with self.transaction() as db:
            rows = db.execute("SELECT id, config FROM folders ORDER BY id").fetchall()
        for folder_id, raw in rows:
            row = json.loads(raw)
            values = read_record(row, FOLDER_FIELDS, FOLDER_REQUIRED, arrays=_FOLDER_ARRAYS)
            for field in ("selected", "excluded"):
                values[field] = read_folder_selection(row, field)
            if not valid_folder_id(folder_id) or values["id"] != folder_id:
                raise ValueError("Persisted folder ID does not match its row")
            yield FolderConfig(**values)

    def upgrade_folder_selections(self):
        # The caller validates registered indexes before this conversion.
        # Migrate text/surrogateescape rows in a single transaction, and
        # preserve every unrelated field. Already formatted rows are untouched.
        with self.transaction() as db:
            for fid, raw in db.execute("SELECT id, config FROM folders").fetchall():
                row = json.loads(raw)
                if "format" in row:
                    continue
                for field in ("selected", "excluded"):
                    row[field] = write_folder_selection(read_folder_selection(row, field))
                row["format"] = folder_format(row["key"])
                db.execute("UPDATE folders SET config=? WHERE id=?", (json.dumps(row), fid))

    @staticmethod
    def _put_folder(db, config):
        if not valid_folder_id(config.id):
            raise ValueError("Invalid persisted folder ID")
        saved = db.execute("SELECT config FROM folders WHERE id = ?", (config.id,)).fetchone()
        row = json.loads(saved[0]) if saved else {}
        if (config.path is not None and row.get("path") != config.path) or row.get("key") != config.key:
            row.pop("root_identity", None)
            row.pop("root_volume_uuid", None)
            row.pop("root_id_hash", None)
            row.pop("root_subvolume", None)
        row.update(write_record(config, FOLDER_FIELDS, arrays=_FOLDER_ARRAYS))
        row["format"] = folder_format(config.key)
        for field in ("selected", "excluded"):
            row[field] = write_folder_selection(getattr(config, field))
        db.execute(
            "INSERT INTO folders VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET config = excluded.config",
            (config.id, json.dumps(row)),
        )

    def put_folder(self, config, *, reset_index=False, reset_observations=False):
        with self.transaction() as db:
            self._put_folder(db, config)
            if reset_index:
                db.execute("DELETE FROM files WHERE folder = ?", (config.id,))
            elif reset_observations:
                # A new root invalidates local observations, not signed history.
                db.execute("UPDATE files SET stamp = NULL WHERE folder = ?", (config.id,))
            if reset_index or reset_observations:
                db.execute("DELETE FROM partial_files WHERE folder = ?", (config.id,))
                db.execute("DELETE FROM partial_stage_progress WHERE folder = ?", (config.id,))

    def root_identity(self, folder_id, *, path=None):
        with self.transaction() as db:
            row = db.execute("SELECT config FROM folders WHERE id=?", (folder_id,)).fetchone()
        try:
            if row:
                config = json.loads(row[0])
                if path is None or config.get("path") == path:
                    return RootIdentity.from_config(config)
            return None
        except (ValueError, TypeError) as error:
            raise OSError(ROOT_UNAVAILABLE) from error

    def bind_root_identity(self, folder_id, identity):
        with self.transaction() as db:
            row = db.execute("SELECT config FROM folders WHERE id=?", (folder_id,)).fetchone()
            if row is not None:
                data = json.loads(row[0])
                previous = RootIdentity.from_config(data)
                if previous is not None and not previous.accepts(identity):
                    raise OSError(ROOT_UNAVAILABLE)
                renumbering = previous.renumbering(identity) if previous is not None else None
                if renumbering:
                    for table, field, partial in (
                        ("files", "stamp", False), ("partial_files", "baseline", True)
                    ):
                        self._rebase_fingerprints(db, folder_id, table, field, partial, *renumbering)
                data["root_identity"] = list(identity.pair)
                if identity.volume_uuid is None:
                    data.pop("root_volume_uuid", None)
                else:
                    data["root_volume_uuid"] = identity.volume_uuid
                for field, value in (("root_id_hash", identity.marker), ("root_subvolume", identity.subvolume)):
                    if value is None:
                        data.pop(field, None)
                    else:
                        data[field] = value
                db.execute("UPDATE folders SET config=? WHERE id=?", (json.dumps(data), folder_id))

    @staticmethod
    def _rebase_fingerprints(db, folder, table, field, partial, old, new):
        # Strictly advancing cursor and bounded batches under one transaction.
        # Signed entries, partial contents and progress are not rewritten.
        after = None
        while True:
            rows = db.execute(
                f"SELECT path, {field} FROM {table} WHERE folder=? AND {field} IS NOT NULL "
                "AND (? IS NULL OR path>?) ORDER BY path LIMIT 256",
                (folder, after, after),
            ).fetchall()
            if not rows:
                break
            for path, raw in rows:
                fields = decode(raw)
                if not isinstance(fields, list):
                    raise ValueError("Invalid local fingerprint")
                before = tuple(fields)
                rebased = rebase_fingerprint(before, old, new, partial=partial)
                if rebased != before:
                    db.execute(f"UPDATE {table} SET {field}=? WHERE folder=? AND path=?",
                               (encode(list(rebased)), folder, path))
                after = path

    def advanced_share(self, folder_id):
        with self.transaction() as db:
            row = db.execute("SELECT data FROM advanced_shares WHERE folder = ?", (folder_id,)).fetchone()
        return _decode_advanced_record(row[0]) if row else None

    def put_advanced_share(self, config, value):
        with self.transaction() as db:
            self._put_folder(db, config)
            db.execute("INSERT INTO advanced_shares VALUES (?, ?) ON CONFLICT(folder) DO UPDATE SET data = excluded.data",
                       (config.id, _encode_advanced_record(value)))

    def update_advanced_data(self, folder_id, value):
        # Invites and ACL updates do not own folder preferences or their defaults.
        with self.transaction() as db:
            if db.execute("UPDATE advanced_shares SET data=? WHERE folder=?",
                          (_encode_advanced_record(value), folder_id)).rowcount != 1:
                raise ValueError("Missing advanced share registration")

    def remove_folder(self, folder_id):
        with self.transaction() as db:
            db.execute("DELETE FROM partial_stage_progress WHERE folder = ?", (folder_id,))
            db.execute("DELETE FROM folders WHERE id = ?", (folder_id,))

    def files(self, folder):
        with self.transaction() as db:
            rows = db.execute("SELECT path, entry, stamp, info FROM files WHERE folder = ?", (folder,)).fetchall()
        files = {}
        for stored_path, raw, stamp, info in rows:
            entry = decode(raw)
            path = tuple(entry[b"main"][b"path"])
            if b"/".join(path) != stored_path:
                raise ValueError("Persisted file index path mismatch")
            files[path] = FileRecord(
                entry, tuple(decode(stamp)) if stamp else None, decode(info) if info else None,
            )
        return files

    def put_files(self, folder, changes, *, finished=(), config=None):
        with self.transaction() as db:
            if config is not None:
                if config.id != folder:
                    raise ValueError("Folder update does not match file records")
                self._put_folder(db, config)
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
            rows = db.execute("SELECT id, data FROM transfer_jobs ORDER BY id").fetchall()
        for job_id, raw in rows:
            data = json.loads(raw)
            if not isinstance(data, dict) or data.get("id") != job_id:
                raise ValueError("Persisted transfer job ID does not match its row")
            yield data

    def put_job(self, job_id, data, *, folder=None, detach_folder=False):
        if (data.get("id") != job_id or not valid_folder_id(job_id) or len(job_id) > 120):
            raise ValueError("Invalid transfer job ID")
        if folder is not None and (detach_folder or not folder.service or folder.id != "__job_" + job_id
                                   or folder.path != data["staging_path"]
                                   or folder.key != data["key"]):
            raise ValueError("Transfer job registration does not match its record")
        with self.transaction() as db:
            if folder is not None:
                self._put_folder(db, folder)
            if detach_folder:
                db.execute("DELETE FROM folders WHERE id = ?", ("__job_" + job_id,))
            previous = db.execute("SELECT data FROM transfer_jobs WHERE id = ?", (job_id,)).fetchone()
            row = json.loads(previous[0]) if previous else {}
            from .jobs import TransferJobRecord
            updated = {**row, **data}
            TransferJobRecord.from_disk(updated, self.directory)
            for field, identity in (("sources", "src_path"), ("delivered_files", "dest_path")):
                if field in data:
                    updated[field] = list(_merge_job_items(row.get(field, ()), data[field], identity))
            if row == updated:
                return
            db.execute(
                "INSERT INTO transfer_jobs VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET data = excluded.data",
                (job_id, json.dumps(updated)),
            )

    def remove_job(self, job_id):
        with self.transaction() as db:
            db.execute("DELETE FROM transfer_jobs WHERE id = ?", (job_id,))
            db.execute("DELETE FROM folders WHERE id = ?", ("__job_" + job_id,))

    def close(self):
        with self._lock:
            self._db.close()
            self._lock_file.close()
