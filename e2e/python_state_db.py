# SPDX-License-Identifier: MPL-2.0

"""Verify Rust's storage adapter against a database created by the Python package."""

from contextlib import closing
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from rustle_sync.advanced import Identity
from rustle_sync.codec import decode, encode
from rustle_sync.store import FileRecord, FolderConfig, Store


def main():
    root = Path(__file__).resolve().parents[1]
    with TemporaryDirectory(prefix="rustle-python-state-") as folder:
        path = Path(folder)
        identity = Identity.generate(b"shared state fixture")
        (path / "identity-python").write_bytes(encode(identity.private_data()))
        (path / "identity-user").write_text(identity.user.hex(), encoding="ascii")
        with closing(Store(folder)) as db:
            db.set_setting("peer_id", "31" * 20)
            db.set_setting("future_field", {"one": 2})
            db.put_folder(FolderConfig("87", "storage-fixture", "before", "/test"))
            record = {b"main": {b"path": [b"\xff"], b"state": 2}}
            db.put_files("87", {(b"\xff",): FileRecord(record)})
            db.put_partial_file("87", record, {b"length": 42})
        subprocess.run(
            ["cargo", "test", "--locked", "--manifest-path", str(root / "rust/Cargo.toml"),
             "daemon::python_store::tests::python_process_fixture", "--", "--exact"],
            env={**os.environ, "RUSTLE_SYNC_PYTHON_STATE_FIXTURE": folder},
            check=True,
        )
        subprocess.run(
            ["cargo", "test", "--locked", "--manifest-path", str(root / "rust/Cargo.toml"),
             "advanced::python_identity_tests::python_key_fixture", "--", "--exact", "--ignored"],
            env={**os.environ, "RUSTLE_SYNC_PYTHON_STATE_FIXTURE": folder},
            check=True,
        )
        restored = Identity.from_private_data(decode((path / "identity-rust").read_bytes()))
        assert restored.user == identity.user
        assert restored.public_keys() == identity.public_keys()
        with closing(Store(folder)) as db:
            assert db.setting("peer_id") == "31" * 20
            assert db.setting("paused") is True
            assert db.setting("future_field") == {"one": 2}
            [share] = db.folders()
            assert share.id == "87" and share.name == "updated by Rust"
            assert share.key == "storage-fixture"
            assert db.files("87")[(b"\xff",)].entry == record
            assert not list(db.partial_files("87"))
    print("Python → Rust SQLite adapter → Python: passed")


if __name__ == "__main__":
    main()
