# SPDX-License-Identifier: MPL-2.0

"""Read-only SQLite access to a quiescent stopped snapshot, without daemon imports."""

import ntpath
import os
from pathlib import Path
import re
import sqlite3
import stat


def _validate_windows_spelling(raw):
    drive, tail = ntpath.splitdrive(raw)
    if not re.fullmatch(r"[A-Za-z]:", drive) or not tail.startswith(("\\", "/")):
        raise ValueError("Snapshot must be an absolute local-drive path")
    for component in re.split(r"[\\/]", tail[1:]):
        stem = component.split(".", 1)[0].upper()
        if (not component or component.endswith((" ", "."))
                or stem in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
                or re.fullmatch(r"(?:COM|LPT)[1-9¹²³]", stem)
                or any(ord(c) < 32 or 127 <= ord(c) <= 159 or c in '<>:"|?*~' for c in component)):
            raise ValueError("Unsupported Windows snapshot path component")


def _reject_reparse(path):
    if path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Snapshot path contains a reparse point")


def _read_database(path):
    """Only open stopped snapshots; this is not a lock against concurrent writers."""
    if os.name == "nt":
        _validate_windows_spelling(os.fspath(path))
    path = Path(path)
    if os.name == "nt":
        for component in (path, *path.parents):
            _reject_reparse(component)
    if not path.is_file():
        raise ValueError(f"Database does not exist: {path}")
    for suffix in ("-wal", "-journal"):
        sidecar = path.with_name(path.name + suffix)
        try:
            metadata = sidecar.lstat()
        except FileNotFoundError:
            continue
        if (os.name == "nt" and metadata.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or not stat.S_ISREG(metadata.st_mode) or metadata.st_size):
            raise ValueError("Database has pending SQLite state; stop the client cleanly and use a fresh snapshot")

    db = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
    except BaseException:
        db.close()
        raise
    return db
