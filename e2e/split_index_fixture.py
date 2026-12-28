# SPDX-License-Identifier: MPL-2.0

"""Generate a stopped, signed split index in a private fixture subprocess.

The fixture uses Python signing/encryption primitives but neither restore
implementation. The black-box runner invokes only the selected target CLI
and checks independently specified plaintext, links and refusal behavior.
"""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from rustle_sync.codec import encode
from rustle_sync.encrypted import (
    encrypt_file_data, encrypt_manifest_main, encrypt_piece_metadata, encrypted_meta_hash,
)
from rustle_sync.protocol import StandardKey


def index_field(tag, value, width=1):
    if isinstance(value, bytes):
        return bytes((1, tag)) + len(value).to_bytes(4, "little") + value
    return bytes((2 + (width.bit_length() - 1), tag)) + value.to_bytes(width, "little")


def fixture(root, link=b"../empty"):
    root.mkdir(mode=0o700)
    replica = root / "ciphertext"
    replica.mkdir()
    key = StandardKey.generate(encrypted=True)
    wrong = StandardKey.generate(encrypted=True)
    for name, text in (("key-d", key.key.decode()), ("key-e", key.read_key),
                       ("key-f", key.encrypt_key), ("key-wrong", wrong.read_key),
                       ("signing-public", key.public.hex()), ("wrong-public", wrong.public.hex())):
        with (root / name).open("x") as file:
            file.write(text)
        (root / name).chmod(0o600)
    database = root / "share.db"
    (replica / ".sync").mkdir()
    (replica / ".sync/ID").write_bytes(key.share + bytes(8))
    binary = bytes(range(256)) * 300
    items = (
        ((b"empty",), 1, b"", 1),
        ((b"nested",), 2, b"", 1),
        ((b"nested", "机密.bin".encode()), 1, binary, 1),
        ((b"nested", b"link"), 3, link, 1),
        ((b"deleted",), 1, b"", 2),
    )
    with closing(sqlite3.connect(database)) as data, closing(sqlite3.connect(database.with_suffix(".files.db"))) as index:
        data.execute("CREATE TABLE meta(hash BLOB PRIMARY KEY, data BLOB)")
        index.execute("CREATE TABLE files(path TEXT PRIMARY KEY, data BLOB)")
        for path, kind, payload, state in items:
            m = {b"path": path, b"type": kind, b"state": state, b"time": 456, b"otime": 1,
                 b"owner": bytes(20), b"size": len(payload), b"link": payload, b"mtime": 123}
            info = None
            if kind == 1 and payload:
                info = encrypt_piece_metadata(lambda offset, count: payload[offset:offset + count],
                                              len(payload), 32768, key.enc_key)
                m.update({b"hash": encrypted_meta_hash(info), b"npieces": len(info[b"pieces"]) // 20})
                data.execute("INSERT INTO meta VALUES (?, ?)", (m[b"hash"], encode({b"info": info})))
            wire = encrypt_manifest_main(m, key.enc_key)
            parts = wire[b"path"]
            target = replica.joinpath(*(part.decode() for part in parts))
            if state == 1:
                if kind == 2:
                    target.mkdir()
                elif info:
                    target.write_bytes(encrypt_file_data(payload, info, key.enc_key))
                    encrypted_file = target.relative_to(root)
                else:
                    target.touch()
            nested = b"1SFE\0" + b"".join(index_field(1, part) for part in parts)
            disk_kind = 4 if kind == 3 or kind == 1 and not payload else kind
            fields = [(2, state, 1), (3, m[b"time"], 8), (4, disk_kind, 1),
                      (0x0B, wire[b"owner"], 1), (0x0C, wire[b"epart"], 1),
                      (0x0D, key.sign_manifest(wire), 1),
                      (0x1F, wire[b"otime"], 8), (0x20, nested, 1)]
            if b"perm" in wire:
                fields += [(0x0A, wire[b"perm"], 4)]
            if info:
                fields += [(6, len(payload), 8), (7, m[b"hash"], 1), (8, m[b"npieces"], 8)]
            index.execute("INSERT INTO files VALUES (?, ?)", (b"/".join(parts).decode(),
                          b"1SFE\0" + b"".join(index_field(*item) for item in fields)))
        data.commit()
        index.commit()
    return {"encrypted_file": str(encrypted_file)}


if __name__ == "__main__":
    request = json.load(sys.stdin)
    print(json.dumps(fixture(Path(request["root"]), request.get("link", "../empty").encode())))
