# SPDX-License-Identifier: MPL-2.0
"""SQLCipher backend for ADR 0001. Not yet available in the daemon."""

import json
import os
from secrets import token_hex
from string import hexdigits
from pathlib import Path
from importlib.resources import files

from .store import APPLICATION_ID, SCHEMA_VERSION
from .volume_key import VolumeKey


def create(path: Path, key: VolumeKey):
    """Initialize a new database under the caller's exclusive volume lock."""
    # Verify provider availability before modifying the directory.
    provider = _provider()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    db = _connect(path, key, provider)
    try:
        db.executescript(files(__package__).joinpath("state_schema.sql").read_text(encoding="utf-8"))
        with db:
            db.execute("INSERT INTO settings VALUES ('peer_id', ?)", (json.dumps(token_hex(20)),))
        _validate(db)
        return db
    except BaseException:
        db.close()
        raise


def open_existing(path: Path, key: VolumeKey):
    """Open existing state, without creating a missing database."""
    db = _connect(path, key, _provider())
    try:
        _validate(db)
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
    row = db.execute("SELECT value FROM settings WHERE name='peer_id'").fetchone()
    if row is None:
        raise ValueError("Missing peer ID in existing protected volume")
    peer_id = json.loads(row[0])
    if not isinstance(peer_id, str) or len(peer_id) != 40 or any(c not in hexdigits for c in peer_id):
        raise ValueError("Invalid persisted peer ID")
