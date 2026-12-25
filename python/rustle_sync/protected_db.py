# SPDX-License-Identifier: MPL-2.0
"""SQLCipher backend for ADR 0001. Not yet available in the daemon."""

import json
import os
import shutil
import stat
import tempfile
from contextlib import closing, contextmanager
from dataclasses import dataclass
from string import hexdigits
from pathlib import Path
from importlib.resources import files

from .codec import decode, encode
from .filesystem import safe_name
from .identity import generate_peer_id
from .jobs import TransferJobRecord, is_job_folder_id, validate_job_registrations
from .protected_object import MAX_REFERENCE_PARTS, Purpose, decode_reference_record, verify_referenced
from .protected_selection import read_selection
from .protocol import StandardKey
from .state_contract import valid_folder_id
from .store import APPLICATION_ID, SCHEMA_VERSION, FolderConfig, validate_advanced_rows
from .tree import is_sync_path
from .volume_key import VolumeKey


def create(path: Path, key: VolumeKey):
    """Initialize a new database under the caller's exclusive volume lock."""
    # Verify provider availability before modifying the directory.
    provider = _provider()
    path = Path(path).absolute()
    schema = files(__package__).joinpath("state_schema.sql").read_text(encoding="utf-8")
    body, suffix, tail = schema.rpartition("\nCOMMIT;")
    if not suffix or tail.strip():
        raise RuntimeError("Invalid shared schema transaction")
    protected = files(__package__).joinpath("protected_schema.sql").read_text(encoding="utf-8")
    # Keep SQLite and any sidecars private until the complete database is durable.
    with tempfile.TemporaryDirectory(prefix=".protected-db-", dir=path.parent) as staging:
        stage = Path(staging) / "database"
        fd = os.open(stage, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        with closing(_connect(stage, key, provider)) as db:
            if db.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                raise RuntimeError("Could not initialize protected rollback journal")
            db.executescript(body + "\n" + protected)
            db.execute("INSERT INTO settings VALUES ('peer_id', ?)", (json.dumps(generate_peer_id().hex()),))
            _validate(db)
            db.commit()
        with stage.open("rb") as handle:
            os.fsync(handle.fileno())
        # No replacement even if the destination is a broken symlink.
        os.link(stage, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return open_existing(path, key)


@contextmanager
def _inspection_path(path):
    # Caller holds daemon.lock. Never let SQLite checkpoint or roll back the
    # original before we know that the recovered state is supported.
    logs = []
    for suffix in ("", "-wal", "-journal", "-shm"):
        file = path.with_name(path.name + suffix)
        try:
            mode = file.lstat().st_mode
        except FileNotFoundError:
            if not suffix:
                raise
            continue
        if not stat.S_ISREG(mode):
            raise ValueError("Protected state must use regular files")
        if suffix != "-shm":
            logs.append((suffix, file))
    if len(logs) == 1:
        yield path, True
        return
    # Copy only encrypted files. SQLite rebuilds the transient WAL index.
    with tempfile.TemporaryDirectory(prefix=".protected-check-") as directory:
        for suffix, source in logs:
            shutil.copyfile(source, Path(directory) / ("state" + suffix))
        yield Path(directory) / "state", False


def open_existing(path: Path, key: VolumeKey):
    """Open existing state under the caller's exclusive volume lock."""
    provider = _provider()
    path = Path(path).absolute()
    with _inspection_path(path) as (inspection, immutable):
        with closing(_connect(inspection, key, provider, immutable=immutable)) as db:
            _validate(db)
            _preflight(db, path.resolve().parent)
    db = _connect(path, key, provider)
    try:
        _validate(db)
        return db
    except BaseException:
        db.close()
        raise


def verify_volume_references(path, key, volume_objects, archive_objects, *,
                             max_mappings, max_parts, max_bytes):
    """Authenticate all committed object references from a read-only recovered view.

    The caller holds the volume lock and supplies trusted store roots: archive
    roots are matched by exact persisted bytes against the supplied mapping,
    never interpreted as paths. Budgets apply across all mappings (including
    repeated extents). No ownership, collection or live-daemon authority.
    """
    if any(type(value) is not int or value < 0
           for value in (max_mappings, max_parts, max_bytes)):
        raise ValueError("Invalid protected volume verification budget")
    provider = _provider()
    path = Path(path).absolute()
    with _inspection_path(path) as (inspection, immutable):
        with closing(_connect(inspection, key, provider, immutable=immutable)) as db:
            _validate(db)
            _preflight(db, path.resolve().parent)
            for purpose, root, data in db.execute(
                    "SELECT purpose, root, CASE WHEN length(data)<=? THEN data END "
                    "FROM object_refs ORDER BY folder, purpose, root, path",
                    (90 * MAX_REFERENCE_PARTS + 11,)):
                if max_mappings == 0 or data is None:
                    raise ValueError("Protected volume mapping budget exceeded")
                max_mappings -= 1
                parts = decode_reference_record(data, max_parts)
                size = sum(length for _, _, length in parts)
                if size > max_bytes:
                    raise ValueError("Protected volume byte budget exceeded")
                max_parts -= len(parts)
                max_bytes -= size
                if purpose == Purpose.ARCHIVE:
                    if root not in archive_objects:
                        raise ValueError("Missing trusted archive object store")
                    objects = archive_objects[root]
                else:
                    objects = volume_objects
                verify_referenced(objects, key, Purpose(purpose), data,
                                  max_parts=len(parts), max_bytes=size)


@dataclass(frozen=True)
class ArchiveRecord:
    id: str
    path: bytes
    stored: bytes
    hash: bytes
    archived_at: int
    mode: int
    reason: str
    stamp: bytes


def commit_archive(path, key, archive_objects, folder, root, owner, reference, *,
                   max_parts, max_bytes):
    """Publish a new archive owner with its authenticated object mapping.

    Hold the exclusive volume lock and supply trusted archive roots and
    generations created by seal_durable. Open the protected database under
    the same volume key as the objects; there is no caller-supplied connection.
    Metadata (including the archive digest) is supplied by the caller after
    observing and hashing the archived file. The component
    authenticates reference bytes, not the caller's archive digest/signature.
    A failed transaction retains all prior owners and immutable generations.
    """
    if (not isinstance(root, bytes) or not root.startswith(b"/") or b"\0" in root
            or root not in archive_objects or not valid_folder_id(folder)
            or not isinstance(owner, ArchiveRecord) or not isinstance(owner.id, str) or not owner.id
            or not isinstance(owner.path, bytes) or not is_sync_path(owner.path.split(b"/"))
            or not isinstance(owner.stored, bytes)
            or not 1 <= len(owner.stored.split(b"/")) <= 32
            or not all(map(safe_name, owner.stored.split(b"/")))
            or not isinstance(owner.hash, bytes) or not owner.hash
            or type(owner.archived_at) is not int or not 0 <= owner.archived_at < (1 << 63)
            or type(owner.mode) is not int or not 0 <= owner.mode <= 0o777
            or not isinstance(owner.reason, str) or not isinstance(owner.stamp, bytes)):
        raise ValueError("Invalid protected archive owner")
    stamp = decode(owner.stamp)
    if (not isinstance(stamp, list) or len(stamp) != 5 or encode(stamp) != owner.stamp
            or any(type(value) is not int or not -(1 << 63) <= value < (1 << 63)
                   for value in stamp) or any(value < 0 for value in stamp[:3])):
        raise ValueError("Invalid protected archive stamp")
    if any(type(value) is not int or value < 0 for value in (max_parts, max_bytes)):
        raise ValueError("Invalid protected archive verification budget")
    if sum(length for _, _, length in decode_reference_record(reference, max_parts)) != stamp[2]:
        raise ValueError("Protected archive extent differs from its owner stamp")
    verify_referenced(archive_objects[root], key, Purpose.ARCHIVE, reference,
                      max_parts=max_parts, max_bytes=max_bytes)
    with closing(open_existing(path, key)) as db:
        if (db.in_transaction or db.execute("PRAGMA foreign_keys").fetchone() != (1,)
                or db.execute("PRAGMA synchronous").fetchone()[0] < 2):
            raise ValueError("Protected archive publication requires a durable transaction")
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO archives VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (folder, root, owner.id, owner.path, owner.stored, owner.hash,
                        owner.archived_at, owner.mode, owner.reason, owner.stamp))
            db.execute("INSERT INTO object_refs VALUES (?, 2, ?, ?, ?)",
                       (folder, root, owner.stored, reference))


def _provider():
    try:
        from sqlcipher3 import dbapi2
    except ImportError:
        raise RuntimeError("SQLCipher provider is required") from None
    return dbapi2


def _connect(path: Path, key: VolumeKey, provider, *, immutable=False):
    # The caller is responsible for a locked service-private directory.
    path = Path(path).absolute()
    if path.is_symlink() or not path.is_file():
        raise ValueError("Protected database must be a regular file")
    mode = "?mode=ro&immutable=1" if immutable else "?mode=rw"
    db = provider.connect(path.as_uri() + mode, uri=True, check_same_thread=False)
    try:
        row = db.execute("PRAGMA cipher_version").fetchone()
        if row is None or not row[0].startswith("4."):
            raise RuntimeError("Unsupported SQLCipher provider")
        raw = key.database_key().hex()
        # Only generated hex is interpolated. Never trace or report this SQL.
        try:
            db.execute(f"""PRAGMA key = "x'{raw}'" """)
        except provider.Error:
            raise RuntimeError("Could not set database key") from None
        db.execute("PRAGMA cipher_compatibility = 4")
        db.execute("PRAGMA cipher_use_hmac = ON")
        db.execute("PRAGMA temp_store = MEMORY")
        db.execute("PRAGMA foreign_keys = ON")
        return db
    except BaseException:
        db.close()
        raise


def _validate(db):
    app = db.execute("PRAGMA application_id").fetchone()[0]
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if (app, version) != (APPLICATION_ID, SCHEMA_VERSION):
        raise ValueError("Unsupported protected shared state")
    db.execute(files(__package__).joinpath("protected_preflight.sql").read_text(encoding="utf-8"))
    features = db.execute("SELECT value FROM settings WHERE name='required_features'").fetchone()
    # The original draft predates the manifest. No post-v1 features are supported yet.
    if features is not None and json.loads(features[0]) != []:
        raise ValueError("Unsupported required volume features")
    row = db.execute("SELECT value FROM settings WHERE name='peer_id'").fetchone()
    if row is None:
        raise ValueError("Missing peer ID in existing protected volume")
    peer_id = json.loads(row[0])
    if not isinstance(peer_id, str) or len(peer_id) != 40 or any(c not in hexdigits for c in peer_id):
        raise ValueError("Invalid persisted peer ID")


def _preflight(db, storage):
    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise ValueError("Dangling protected volume registration")
    validate_advanced_rows(db)
    if db.execute(
            "SELECT 1 FROM archives a LEFT JOIN object_refs o ON o.folder=a.folder AND o.purpose=2 "
            "AND o.root=a.root AND o.path=a.stored WHERE o.folder IS NULL LIMIT 1").fetchone():
        raise ValueError("Missing protected archive reference")
    max_parts = MAX_REFERENCE_PARTS
    for purpose, root, path, data in db.execute(
            "SELECT purpose, root, path, CASE WHEN length(data)<=? THEN data END FROM object_refs",
            (90 * max_parts + 11,)):
        if (data is None or purpose not in (1, 2, 3, 4) or not path
                or (not root.startswith(b"/") if purpose == 2 else root != b"")):
            raise ValueError("Invalid protected object mapping")
        decode_reference_record(data, max_parts)
    jobs = {}
    for job_id, data in db.execute("SELECT id, data FROM transfer_jobs"):
        job = TransferJobRecord.from_disk(json.loads(data), storage)
        if job.id != job_id:
            raise ValueError("Persisted transfer job ID does not match its row")
        jobs[job_id] = job
    configs = {}
    shares = set()
    for fid, raw, advanced in db.execute(
            "SELECT f.id, f.config, a.folder IS NOT NULL FROM folders f "
            "LEFT JOIN advanced_shares a ON a.folder=f.id"):
        config = json.loads(raw)
        if (not valid_folder_id(fid) or not isinstance(config, dict) or config.get("id") != fid
                or not isinstance(config.get("name"), str) or "path" not in config
                or (config["path"] is not None and (not isinstance(config["path"], str)
                                                    or not Path(config["path"]).is_absolute()))):
            raise ValueError("Invalid protected folder registration")
        for field in ("selected", "excluded"):
            read_selection(config, field)
        key = config.get("key")
        if not isinstance(key, str) or (not key) != bool(advanced):
            raise ValueError("Invalid advanced registration")
        service = config.get("service", False)
        is_master = fid == "__master__"
        if (type(service) is not bool or service != (is_master or is_job_folder_id(fid))
                or (service and advanced) or is_master != key.startswith("M")):
            raise ValueError("Invalid protected service registration")
        if is_master:
            root = Path(config["path"] or "")
            if root.parent != storage or not root.name.startswith(".SyncUser"):
                raise ValueError("Invalid device-link directory")
        if key:
            parsed = StandardKey(key)
            if parsed.key.decode("ascii") != key or parsed.share in shares:
                raise ValueError("Invalid or duplicate protected folder key")
            shares.add(parsed.share)
        if config.get("format") != ("advanced" if advanced else key[0]):
            raise ValueError("Unsupported protected folder format")
        configs[fid] = FolderConfig(fid, key, config["name"], config["path"], service=service)
    validate_job_registrations(jobs, configs)
    _validate_indexes(db)


def _validate_indexes(db):
    # Structural checks also apply to disconnected roots. Signature verification
    # against the share's authorization state remains mandatory before use.
    for path, raw, info, stamp, folder in db.execute(
            "SELECT path, entry, info, stamp, folder FROM files UNION ALL "
            "SELECT path, entry, info, baseline, folder FROM partial_files"):
        entry = decode(raw)
        main = entry.get(b"main") if isinstance(entry, dict) else None
        parts = main.get(b"path") if isinstance(main, dict) else None
        if (folder is None or not isinstance(parts, list) or not 1 <= len(parts) <= 32
                or not all(map(safe_name, parts)) or b"/".join(parts) != path
                or not isinstance(entry.get(b"sig"), bytes) or len(entry[b"sig"]) != 64
                or not isinstance(main.get(b"owner"), bytes) or len(main[b"owner"]) != 20
                or main.get(b"type") not in (1, 2, 3, 5) or main.get(b"state") not in (1, 2)
                or type(main.get(b"time")) is not int or not -(1 << 63) <= main[b"time"] < (1 << 63)
                or (info is not None and not isinstance(decode(info), dict))
                or (stamp is not None and not isinstance(decode(stamp), list))):
            raise ValueError("Invalid protected file index")
