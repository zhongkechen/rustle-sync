# SPDX-License-Identifier: MPL-2.0

"""Read the documented v1 format without importing either implementation."""

from contextlib import closing
from hashlib import sha1
from io import BytesIO
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory


def _openssl_bin():
    if sys.platform == "darwin":
        candidates = []
        if openssl_dir := os.environ.get("OPENSSL_DIR"):
            candidates.append(Path(openssl_dir) / "bin" / "openssl")
        candidates.extend([
            Path("/opt/homebrew/opt/openssl@3/bin/openssl"),
            Path("/usr/local/opt/openssl@3/bin/openssl"),
        ])
        for candidate in candidates:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return "openssl"


def encode(value):
    if type(value) is int:
        return b"i" + str(value).encode("ascii") + b"e"
    if type(value) is bytes:
        return str(len(value)).encode("ascii") + b":" + value
    if type(value) is list:
        return b"l" + b"".join(map(encode, value)) + b"e"
    if type(value) is dict:
        return b"d" + b"".join(encode(k) + encode(value[k]) for k in sorted(value)) + b"e"
    raise ValueError("Unsupported bencode value")


def decode(payload):
    stream = BytesIO(payload)

    def through(end, token=b""):
        while (byte := stream.read(1)) != end:
            if not byte:
                raise ValueError("Truncated bencode token")
            token += byte
        return token

    def one(first):
        if first == b"i":
            raw = through(b"e")
            if re.fullmatch(rb"(?:0|-?[1-9][0-9]*)", raw) is None:
                raise ValueError("Noncanonical bencode integer")
            return int(raw)
        if first in (b"l", b"d"):
            parts = []
            while (item := stream.read(1)) != b"e":
                parts.append(one(item))
            if first == b"l":
                return parts
            keys = parts[::2]
            if len(parts) % 2 or any(type(k) is not bytes for k in keys) or keys != sorted(set(keys)):
                raise ValueError("Noncanonical bencode dictionary")
            return dict(zip(keys, parts[1::2]))
        if first and first in b"0123456789":
            raw = through(b":", first)
            if re.fullmatch(rb"(?:0|[1-9][0-9]*)", raw) is None:
                raise ValueError("Noncanonical bencode byte length")
            size = int(raw)
            value = stream.read(size)
            if len(value) != size:
                raise ValueError("Truncated bencode bytes")
            return value
        raise ValueError("Invalid bencode token")

    value = one(stream.read(1))
    if stream.read(1):
        raise ValueError("Trailing bencode bytes")
    return value


def data(node, query, parameters=()):
    path = node.state / "rustle-sync.sqlite3"
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (1,)
        return db.execute(query, parameters).fetchall()


def verify_schema(actual):
    script = Path(__file__).resolve().parents[1] / "resources/sql/storage-v1.sql"

    def layout(db):
        objects = db.execute("""SELECT type, name, tbl_name, sql FROM sqlite_schema
                                ORDER BY type, name""").fetchall()
        return [(kind, name, table, re.sub(r"\s+", " ", sql.strip()) if sql else None)
                for kind, name, table, sql in objects]

    with closing(sqlite3.connect(":memory:")) as expected:
        expected.executescript(script.read_text(encoding="utf-8"))
        assert layout(actual) == layout(expected), "SQLite layout differs from the published v1 schema"


def openssl(args, payload):
    result = subprocess.run([_openssl_bin(), *args], input=payload, capture_output=True, timeout=10)
    assert result.returncode == 0, f"OpenSSL failed to verify the documented {args[0]} format"
    return result.stdout


def verify_private_keys(identity):
    for field in (b"access", b"authority", b"file"):
        value = identity[field]
        assert value.startswith(b"-----BEGIN PRIVATE KEY-----\n")
        openssl(["pkey", "-check", "-noout"], value)


def verify_signed_acl(document, root_der):
    entries = document[b"entries"]
    assert entries
    with TemporaryDirectory(prefix="disk-acl-") as directory:
        key = Path(directory) / "public.pem"
        signature = Path(directory) / "signature"
        key.write_bytes(openssl(["x509", "-inform", "DER", "-pubkey", "-noout"], root_der))
        digests = []
        for entry in entries:
            main, signed = entry[b"main"], entry[b"signature"]
            digest = sha1(encode({b"main": main, b"signature": signed})).digest()
            assert entry[b"hash"] == digest
            assert len(signed[b"issuer"]) == 40 and main[b"state"] in (1, 2)
            signature.write_bytes(signed[b"value"])
            openssl(["dgst", "-sha256", "-verify", str(key), "-signature", str(signature),
                     "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:20"], encode(main))
            digests.append(digest)
        assert document[b"hash"] == sha1(b"".join(digests)).digest()
