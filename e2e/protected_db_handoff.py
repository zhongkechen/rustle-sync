# SPDX-License-Identifier: MPL-2.0
"""SQLCipher database handoff helper; invoked by rust/tests/protected_db.rs."""

import json
import os
import sys
from pathlib import Path
from contextlib import closing
from unittest.mock import patch

from rustle_sync import protected_db
from rustle_sync.protected_object import decode_reference_record, encode_reference_record
from rustle_sync.protected_selection import encode_selection_path, read_selection
from rustle_sync.volume_key import VolumeKey

MARKER = "adr1-secret-synthetic-database-fixture"


def transfer(mode, dbfile, keyfile):
    # Keys here are public, deterministic test fixtures, never user credentials.
    key = VolumeKey.unlock(Path(keyfile).read_bytes(), bytes(range(32)))
    if mode in ("crash-wal", "crash-journal"):
        db = protected_db.create(Path(dbfile), key)
        if mode == "crash-wal":
            assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
            db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("UPDATE settings SET value=? WHERE name='required_features'", ('["future-v2"]',))
        db.commit()
        if mode == "crash-journal":
            # The unsupported feature is committed. The next transaction spills dirty pages.
            db.execute("PRAGMA cache_size=2")
            db.execute("UPDATE settings SET value='[]' WHERE name='required_features'")
            db.execute("INSERT INTO settings VALUES ('spill', zeroblob(262144))")
        os._exit(73)
    if mode == "inventory-wal-crash":
        db = protected_db.open_existing(Path(dbfile), key)
        assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        db.execute("PRAGMA wal_autocheckpoint=0")
        # Entering WAL changes the main database's encrypted header. Capture
        # its bytes after that transition and before committing the extra row.
        path = Path(dbfile)
        (path.parent / "wal-baseline").write_bytes(path.read_bytes())
        db.execute("INSERT INTO object_refs VALUES ('rust-folder', 1, X'', X'7A7A', ?)",
                   (encode_reference_record([(bytes([4]) * 32, bytes([5]) * 32, 1)], 1),))
        db.commit()
        os._exit(73)
    if mode in ("inventory-verify", "inventory-reject", "inventory-wal-reject"):
        path = Path(dbfile)
        before = path.read_bytes()
        stores = {b"/archive": path.parent / "archive-objects"}

        def verify(mappings=2, parts=3, size=9, archives=stores):
            protected_db.verify_volume_references(
                path, key, path.parent / "volume-objects", archives,
                max_mappings=mappings, max_parts=parts, max_bytes=size)

        if mode == "inventory-verify":
            verify()
            for options in (dict(mappings=1), dict(parts=2), dict(size=8), dict(archives={})):
                try:
                    verify(**options)
                except ValueError:
                    pass
                else:
                    raise AssertionError("accepted incomplete inventory or exhausted budget")
        elif mode == "inventory-wal-reject":
            try:
                verify(mappings=3, parts=4, size=10)
            except FileNotFoundError:
                pass
            else:
                raise AssertionError("missed missing object committed only to WAL")
        else:
            try:
                verify()
            except ValueError as exc:
                assert "authentication" in str(exc)
            else:
                raise AssertionError("accepted corrupted protected inventory")
        assert path.read_bytes() == before
        return
    if mode == "archive-publication":
        from dataclasses import replace
        from io import BytesIO
        from rustle_sync.codec import encode
        from rustle_sync.protected_object import Purpose, seal_durable
        from sqlcipher3 import dbapi2

        path = Path(dbfile)
        objects = path.parent / "archive-objects"
        stores = {b"/archive": objects}
        protected_db.verify_volume_references(path, key, objects, stores,
                                             max_mappings=1, max_parts=1, max_bytes=4)
        object_id = bytes([20]) * 32
        generation = seal_durable(BytesIO(b"py123"), objects, key, Purpose.ARCHIVE, object_id, 5)
        generation_path = objects / object_id.hex() / generation.hex()
        ciphertext = generation_path.read_bytes()
        reference = encode_reference_record([(object_id, generation, 5)], 1)
        owner = protected_db.ArchiveRecord(
            "python", b"source", b"python-stored", bytes([2]) * 20,
            1, 0o600, "fixture", encode([1, 2, 5, 0, 0]))
        def commit(record=owner, limit=5):
            protected_db.commit_archive(path, key, stores, "rust-folder", b"/archive", record,
                                        reference, max_parts=1, max_bytes=limit)

        def counts():
            with closing(protected_db.open_existing(path, key)) as db:
                return db.execute("SELECT (SELECT count(*) FROM archives), "
                                  "(SELECT count(*) FROM object_refs)").fetchone()

        for record, limit in ((owner, 4), (replace(owner, stamp=encode([1, 2, 4, 0, 0])), 5)):
            try:
                commit(record, limit)
            except ValueError:
                pass
            else:
                raise AssertionError("published invalid archive extent")
        damaged = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        generation_path.write_bytes(damaged)
        try:
            commit()
        except ValueError:
            pass
        else:
            raise AssertionError("published unauthenticated archive")
        other_key = VolumeKey.generate()
        other_id = bytes([22]) * 32
        other_generation = seal_durable(BytesIO(b"py123"), objects, other_key,
                                        Purpose.ARCHIVE, other_id, 5)
        other_reference = encode_reference_record([(other_id, other_generation, 5)], 1)
        try:
            protected_db.commit_archive(path, other_key, stores, "rust-folder", b"/archive",
                                        owner, other_reference, max_parts=1, max_bytes=5)
        except dbapi2.DatabaseError:
            pass
        else:
            raise AssertionError("published a generation under an unrelated database key")
        assert counts() == (1, 1)
        generation_path.write_bytes(ciphertext)
        with closing(protected_db.open_existing(path, key)) as db:
            db.execute("CREATE TRIGGER reject_ref BEFORE INSERT ON object_refs "
                       "BEGIN SELECT RAISE(ABORT,'fixture rollback'); END;")
            db.commit()
        try:
            commit()
        except dbapi2.IntegrityError:
            pass
        else:
            raise AssertionError("failed reference insertion did not abort")
        assert counts() == (1, 1)
        with closing(protected_db.open_existing(path, key)) as db:
            db.execute("DROP TRIGGER reject_ref")
            db.commit()
        commit()
        try:
            commit()
        except dbapi2.IntegrityError:
            pass
        else:
            raise AssertionError("replaced existing archive owner")
        assert counts() == (2, 2)
        assert generation_path.read_bytes() == ciphertext
        return
    if mode == "preflight":
        from rustle_sync.advanced import DirectAuthority, Identity
        from rustle_sync.codec import encode
        from rustle_sync.protocol import StandardKey
        path = Path(dbfile)
        identity = Identity.generate(b"owner")
        _, enrollment = DirectAuthority.create(identity, bytes(20))
        record = {b"protocol": b"advanced", b"version": 1, b"identity": identity.private_data(),
                  b"owner": 1, b"root": enrollment.root, b"access": enrollment.access, b"acl": enrollment.acl}
        job = dict(id="j", master=True, job_type=4, state=1, key=StandardKey.generate().key.decode(),
                   name="test", dest_path="", staging_path=str(path.resolve().parent / ".TransferJobs/j/staging"),
                   created_at=1)
        with closing(protected_db.create(path, key)) as db:
            db.execute("INSERT INTO folders VALUES ('owner', ?)", (json.dumps(
                dict(id="owner", key="", name="test", path=None, format="advanced")),))
            db.execute("INSERT INTO advanced_shares VALUES ('owner', ?)", (encode(record),))
            db.execute("INSERT INTO transfer_jobs VALUES ('j', ?)", (json.dumps(job),))
            db.commit()
        with closing(protected_db.open_existing(path, key)) as db:
            assert db.execute("SELECT value FROM settings WHERE name='required_features'").fetchone() == ("[]",)
        return
    if mode == "denied-with-invite":
        from rustle_sync.codec import decode, encode
        with closing(protected_db.open_existing(Path(dbfile), key)) as db:
            record = decode(db.execute("SELECT data FROM advanced_shares").fetchone()[0])
            for field in (b"access", b"root", b"acl"):
                del record[field]
            record.update({b"owner": 0, b"denied": 1, b"invite": bytes(20), b"share": bytes(32)})
            db.execute("UPDATE advanced_shares SET data=?", (encode(record),))
            db.commit()
        return
    if mode == "legacy-baseline":
        with closing(protected_db.open_existing(Path(dbfile), key)) as db:
            assert db.execute("SELECT value FROM settings WHERE name='required_features'").fetchone() is None
        return
    if mode == "reject-feature":
        try:
            with closing(protected_db.open_existing(Path(dbfile), key)):
                raise AssertionError("unexpectedly accepted a future volume")
        except ValueError as exc:
            assert "Unsupported required" in str(exc)
        return
    if mode == "reject-preflight":
        from sqlcipher3 import dbapi2
        path = Path(dbfile)
        before = path.read_bytes()
        try:
            with closing(protected_db.open_existing(path, key)):
                raise AssertionError("invalid protected database opened")
        except (ValueError, dbapi2.DatabaseError):
            pass
        assert path.read_bytes() == before
        return
    if mode == "bootstrap-crash":
        def crash_before_identity():
            os._exit(73)

        with patch.object(protected_db, "generate_peer_id", side_effect=crash_before_identity):
            with closing(protected_db.create(Path(dbfile), key)):
                raise AssertionError("crash hook was not reached")
    if mode == "bootstrap-failure":
        path = Path(dbfile)
        with patch.object(protected_db, "generate_peer_id", return_value=b"invalid"):
            try:
                with closing(protected_db.create(path, key)):
                    raise AssertionError("invalid device identity was accepted")
            except ValueError as exc:
                assert "Invalid persisted peer ID" in str(exc)
        assert not path.exists()
        assert not list(path.parent.glob(".protected-db-*"))
        with closing(protected_db.create(path, key)) as db:
            assert db.execute("SELECT count(*) FROM settings WHERE name='peer_id'").fetchone() == (1,)
        return
    if mode in ("unsupported-advanced", "unsupported-schema"):
        path = Path(dbfile)
        before = path.read_bytes()
        expected = (
            "Unsupported protected shared state" if mode == "unsupported-schema"
            else "Unsupported stored advanced share protocol or version"
        )
        try:
            with closing(protected_db.open_existing(path, key)):
                raise AssertionError("unsupported protected database opened")
        except ValueError as exc:
            assert expected in str(exc)
        assert path.read_bytes() == before
        return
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
            if mode == "update":
                record, = db.execute(
                    "SELECT data FROM object_refs WHERE folder='rust-folder' "
                    "AND purpose=2 AND root=? AND path=?", (b"/archive", b"rust-stored"),
                ).fetchone()
                assert decode_reference_record(record, 2) == [(b"r" * 32, b"R" * 32, 4)]
                config, = db.execute("SELECT config FROM folders WHERE id='rust-folder'").fetchone()
                config = json.loads(config)
                assert read_selection(config, "selected") == [b"a/b", b"a/\xff"]
                assert read_selection(config, "excluded") == [b"a/\xef\xbf\xbd"]
                config["excluded"].append(encode_selection_path(b"a/\xfe"))
                db.execute("UPDATE folders SET config=? WHERE id='rust-folder'", (json.dumps(config),))
            elif mode == "create":
                config = {
                    "id": "python-folder", "key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                    "name": "test", "path": None, "format": "B",
                    "selected": [encode_selection_path(path) for path in (b"a/b", b"a/\xff")],
                    "excluded": [encode_selection_path(b"a/\xef\xbf\xbd")],
                }
                db.execute("INSERT INTO folders VALUES ('python-folder', ?)", (json.dumps(config),))
                db.execute(
                    "INSERT INTO archives VALUES ('python-folder', ?, 'p', ?, ?, ?, 0, 0, 'fixture', ?)",
                    (b"/archive", b"old", b"python-stored", b"h", b"le"),
                )
                db.execute(
                    "INSERT INTO object_refs VALUES ('python-folder', 2, ?, ?, ?)",
                    (b"/archive", b"python-stored", encode_reference_record([(b"p" * 32, b"P" * 32, 6)], 2)),
                )


if __name__ == "__main__":
    transfer(*sys.argv[1:])
