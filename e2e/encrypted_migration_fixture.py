# SPDX-License-Identifier: MPL-2.0

"""Generate synthetic stopped D/E/F shares in a fixture subprocess.

The black-box runner never imports either daemon implementation. The installed
Python package supplies signing/encryption primitives only; this fixture writes
the legacy database fields directly, not a Rustle Sync state volume.
"""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from rustle_sync.codec import encode, sha
from rustle_sync.encrypted import (
    encrypt_file_data, encrypt_manifest_main, encrypt_piece_metadata, encrypted_meta_hash,
)
from rustle_sync.protocol import StandardKey


def index_blob(fields):
    raw = bytearray(b"1SFE\0")
    for tag, width, value in fields:
        if isinstance(value, bytes):
            raw.extend(bytes((1, tag)) + len(value).to_bytes(4, "little") + value)
        else:
            raw.extend(bytes((width.bit_length() + 1, tag)) + value.to_bytes(width, "little"))
    return bytes(raw)


def fixture(original, share, kind):
    original.mkdir()
    markers = share / ".sync"
    markers.mkdir()
    writer = StandardKey(b"DAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTC")
    secret = {"D": writer.key, "E": writer.read_key.encode(), "F": writer.encrypt_key.encode()}[kind]
    source_id = 11
    (markers / "ID").write_bytes(writer.share + source_id.to_bytes(8, "little"))
    state = encode({b"folders": [{
        b"fc": {b"db_name": b"share.db"}, b"folder_id": source_id,
        b"key": {b"secret": secret, b"pub_key": writer.public},
        b"path": b"/old-share", b"ui_name": b"Encrypted selective fixture",
        # F cannot select plaintext files: the deliberately inconsistent source
        # flag must be explicitly reported rather than silently discarded.
        b"selective_sync": 1,
    }]})
    (original / "sync.dat").write_bytes(b"d10:.fileguard40:" + sha(state).hex().encode() + state[1:])
    answer = {}
    payload = b"A" * 32768 + b"B" * 32768 + b"last"
    length = 32768
    with closing(sqlite3.connect(original / "share.db")) as db, db:
        db.execute("CREATE TABLE meta (hash BLOB PRIMARY KEY, data BLOB)")
        db.execute("CREATE TABLE files (path TEXT PRIMARY KEY, data BLOB)")
        for name, status in ((b"hydrated.bin", "hydrated"), (b"empty.txt", "empty"),
                             (b"pending.bin", "pending"), (b"queued.bin", "queued"),
                             (b"remote.bin", "placeholder"),
                             (b"missing.bin", "remote")):
            data = b"" if status == "empty" else payload
            plain = {b"path": [name], b"type": 1, b"state": 1, b"time": 100, b"mtime": 95,
                     b"otime": 1, b"owner": bytes(range(20)), b"perm": 0o644, b"size": len(data)}
            info = None
            if data:
                info = encrypt_piece_metadata(lambda offset, amount: data[offset:offset + amount],
                                              len(data), length, writer.enc_key)
                digest = encrypted_meta_hash(info)
                plain.update({b"hash": digest, b"npieces": 3})
                db.execute("INSERT OR IGNORE INTO meta VALUES (?, ?)", (digest, encode({b"info": info})))
            wire = encrypt_manifest_main(plain, writer.enc_key)
            signature = writer.sign_manifest(wire)
            disk_name = wire[b"path"][0] if kind == "F" else name
            fields = [
                (2, 1, 1), (3, 8, 100), (4, 1, 1), (6, 8, len(data)),
                (0x0A, 4, 0o644), (0x0B, 0, plain[b"owner"]),
                (0x0C, 0, wire[b"epart"]), (0x0D, 0, signature),
                (0x1D if kind == "F" else 0x1E, 0, sha(encode(wire))),
                (0x1F, 8, 1), (0x20, 0, index_blob([(1, 0, disk_name)])),
            ]
            if kind != "F":
                fields.append((5, 8, 95))
            if data:
                fields.extend([(7, 0, digest), (8, 8, 3)])
            local = share / disk_name.decode()
            if status in ("hydrated", "empty"):
                local.write_bytes(encrypt_file_data(data, info, writer.enc_key)
                                  if data and kind == "F" else data)
            elif status == "pending":
                # One verified staged range in the legacy marker, two missing.
                fields.extend([(0x0E, 8, 1), (0x0F, 0, b"\x01\0\0\0"), (0x26, 4, 0x100)])
                staged = encrypt_file_data(data, info, writer.enc_key) if kind == "F" else data
                local.with_name(local.name + ".rsls").write_bytes(staged[:length])
            elif status == "placeholder":
                # A marker without any selected piece must stay remote-only.
                fields.extend([(0x0E, 8, 0), (0x0F, 0, b"\0" * 4), (0x26, 4, 0x100)])
                local.with_name(local.name + ".rsls").write_bytes(b"synthetic placeholder")
            elif status == "queued":
                # The stopped index reports progress, but the local stage is
                # missing. Keep selection intent without claiming any bytes.
                fields.extend([(0x0E, 8, 1), (0x0F, 0, b"\x01\0\0\0")])
            db.execute("INSERT INTO files VALUES (?, ?)", (disk_name.decode(), index_blob(fields)))
            answer[status] = {"path": local.name, "wire": wire[b"path"][0].decode(),
                              "sig": signature.hex(), "size": len(data)}
    return answer


if __name__ == "__main__":
    request = json.load(sys.stdin)
    print(json.dumps(fixture(Path(request["original"]), Path(request["share"]), request["kind"])))
