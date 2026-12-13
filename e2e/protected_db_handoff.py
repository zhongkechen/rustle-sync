# SPDX-License-Identifier: MPL-2.0
"""SQLCipher database handoff helper; invoked by rust/tests/protected_db.rs."""

import sys
from pathlib import Path
from contextlib import closing

from rustle_sync import protected_db
from rustle_sync.volume_key import VolumeKey

MARKER = "adr1-secret-synthetic-database-fixture"


def transfer(mode, dbfile, keyfile):
    # Keys here are public, deterministic test fixtures, never user credentials.
    key = VolumeKey.unlock(Path(keyfile).read_bytes(), bytes(range(32)))
    if mode == "missing":
        path = Path(dbfile)
        before = path.read_bytes()
        try:
            with closing(protected_db.open_existing(path, key)):
                raise AssertionError("database without peer identity opened")
        except ValueError as exc:
            assert "Missing peer ID" in str(exc)
        assert path.read_bytes() == before
        return
    method = protected_db.create if mode == "create" else protected_db.open_existing
    with closing(method(Path(dbfile), key)) as db:
        assert db.execute("PRAGMA temp_store").fetchone() == (2,)
        with db:
            if mode == "update":
                assert db.execute("SELECT value FROM settings WHERE name='rust'").fetchone() == (MARKER,)
            db.execute("INSERT OR REPLACE INTO settings VALUES('python', ?)", (MARKER,))


if __name__ == "__main__":
    transfer(*sys.argv[1:])
