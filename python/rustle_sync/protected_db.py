# SPDX-License-Identifier: MPL-2.0
"""SQLCipher backend for ADR 0001. Not yet available in the daemon."""

import json
import os
import tempfile
from contextlib import closing
from secrets import token_hex
from string import hexdigits
from pathlib import Path
from importlib.resources import files

from .jobs import TransferJobRecord, validate_job_registrations
from .protected_object import decode_reference_record
from .protocol import StandardKey
from .state_contract import valid_folder_id
from .store import APPLICATION_ID, SCHEMA_VERSION, FolderConfig, validate_advanced_rows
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
            db.execute("INSERT INTO settings VALUES ('peer_id', ?)", (json.dumps(token_hex(20)),))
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


def open_existing(path: Path, key: VolumeKey):
    """Open existing state, without creating a missing database."""
    db = _connect(path, key, _provider())
    try:
        _validate(db)
        _preflight(db, Path(path).resolve().parent)
        return db
    except BaseException:
        db.close()
        raise


def _provider():
    try:
        from sqlcipher3 import dbapi2
    except ImportError:
        raise RuntimeError("SQLCipher provider is required") from None
    return dbapi2


def _connect(path: Path, key: VolumeKey, provider):
    # The caller is responsible for a locked service-private directory.
    path = Path(path).absolute()
    if path.is_symlink() or not path.is_file():
        raise ValueError("Protected database must be a regular file")
    db = provider.connect(path.as_uri() + "?mode=rw", uri=True, check_same_thread=False)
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
    # Each part uses four decoder nodes plus the outer list.
    max_parts = 65535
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
    for fid, raw, advanced in db.execute(
            "SELECT f.id, f.config, a.folder IS NOT NULL FROM folders f "
            "LEFT JOIN advanced_shares a ON a.folder=f.id"):
        config = json.loads(raw)
        if (not valid_folder_id(fid) or not isinstance(config, dict) or config.get("id") != fid
                or not isinstance(config.get("name"), str) or "path" not in config
                or (config["path"] is not None and (not isinstance(config["path"], str)
                                                    or not Path(config["path"]).is_absolute()))):
            raise ValueError("Invalid protected folder registration")
        key = config.get("key")
        if not isinstance(key, str) or (not key) != bool(advanced):
            raise ValueError("Invalid advanced registration")
        if key and StandardKey(key).key.decode("ascii") != key:
            raise ValueError("Invalid protected folder key")
        if config.get("format") != ("advanced" if advanced else key[0]):
            raise ValueError("Unsupported protected folder format")
        configs[fid] = FolderConfig(fid, key, config["name"], config["path"], service=config.get("service"))
    validate_job_registrations(jobs, configs)
