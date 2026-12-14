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

from .store import APPLICATION_ID, SCHEMA_VERSION, validate_advanced_rows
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
        validate_advanced_rows(db)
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
    db.execute("SELECT folder, purpose, root, path, data FROM object_refs LIMIT 0")
    row = db.execute("SELECT value FROM settings WHERE name='peer_id'").fetchone()
    if row is None:
        raise ValueError("Missing peer ID in existing protected volume")
    peer_id = json.loads(row[0])
    if not isinstance(peer_id, str) or len(peer_id) != 40 or any(c not in hexdigits for c in peer_id):
        raise ValueError("Invalid persisted peer ID")
