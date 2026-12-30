# SPDX-License-Identifier: MPL-2.0

"""Read the documented v1 format without importing either implementation."""

from base64 import b32decode
from contextlib import closing
from hashlib import sha1
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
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


def data(node, query, parameters=(), *, timeout=5):
    path = node.state / "rustle-sync.sqlite3"
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=timeout)) as db:
        return _checked_rows(db, query, parameters)


def _checked_rows(db, query, parameters):
    assert db.execute("PRAGMA user_version").fetchone() == (1,)
    return db.execute(query, parameters).fetchall()


def stopped_data(node, query, parameters=()):
    """Inspect a stopped Rustle volume without recovering the original in place."""
    path = node.state / "rustle-sync.sqlite3"
    journals = [sidecar for suffix in ("-journal", "-wal")
                if (sidecar := path.with_name(path.name + suffix)).is_file()]
    if not journals:
        return data(node, query, parameters)
    # An interrupted daemon can leave a hot rollback journal or committed
    # WAL frames absent from the main file. Recover only a private copy,
    # including journal data but not the reconstructible WAL shared memory.
    with TemporaryDirectory() as directory:
        snapshot = Path(directory) / path.name
        shutil.copyfile(path, snapshot)
        for journal in journals:
            shutil.copyfile(journal, snapshot.with_name(journal.name))
        with closing(sqlite3.connect(snapshot)) as db:
            db.execute("PRAGMA query_only=ON")
            return _checked_rows(db, query, parameters)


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


def verify_ab_history(node, folder, read_key, expected, *, selective=True, write_key=None):
    """Validate a stopped A/B volume against v1 and the scenario inputs."""
    db_path = node.state / "rustle-sync.sqlite3"
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA application_id").fetchone() == (0x52534C53,)
        assert db.execute("PRAGMA user_version").fetchone() == (1,)
        verify_schema(db)
        cached_public = db.execute("SELECT value FROM settings WHERE name=?", (f"public:{folder}",)).fetchone()
        rows = db.execute("SELECT path, entry, stamp, info FROM files WHERE folder=? ORDER BY path",
                          (folder,)).fetchall()

    # The B key binds the public key via the legacy A/B authorization digest.
    # SHA-1 here verifies the documented compatibility signature, not a new protocol.
    if write_key is None:
        assert cached_public is not None
        public = bytes.fromhex(json.loads(cached_public[0]))
    else:
        # Owners derive the public key from their A key and need not cache it.
        # The RFC 8410 PKCS#8 seed is passed to OpenSSL over stdin only.
        assert write_key.startswith("A")
        body = b32decode(write_key[1:])
        assert len(body) == 20
        private_der = bytes.fromhex("302e020100300506032b657004220420") + body + bytes(12)
        public_der = openssl(["pkey", "-inform", "DER", "-pubout", "-outform", "DER"], private_der)
        prefix = bytes.fromhex("302a300506032b6570032100")
        assert public_der.startswith(prefix) and len(public_der) == len(prefix) + 32
        public = public_der[len(prefix):]
        if cached_public is not None:
            assert bytes.fromhex(json.loads(cached_public[0])) == public
    assert len(public) == 32 and read_key.startswith("B")
    assert sha1(public).digest() == b32decode(read_key[1:])
    assert {path for path, *_ in rows} == set(expected)

    with TemporaryDirectory(prefix="disk-history-") as directory:
        key, digest, signature = (Path(directory) / name for name in ("key.der", "digest", "signature"))
        # RFC 8410 Ed25519 SubjectPublicKeyInfo header.
        key.write_bytes(bytes.fromhex("302a300506032b6570032100") + public)
        for path, raw, stamp, info in rows:
            entry = decode(raw)
            main = entry[b"main"]
            state, size = expected[path]
            assert main[b"path"] == path.split(b"/") and main[b"type"] == 1
            assert main[b"state"] == state and main[b"size"] == size
            assert type(main[b"time"]) is int and main[b"time"] > 0
            assert type(main[b"otime"]) is int and main[b"otime"] > 0
            assert isinstance(entry[b"sig"], bytes) and len(entry[b"sig"]) == 64
            if selective:
                assert stamp is None, "selective entries have no local file fingerprint"
            else:
                assert (stamp is not None) == (state == 1), "Incorrect local file fingerprint"
            if info is not None:
                assert isinstance(decode(info), dict), "piece metadata is not canonical"
            digest.write_bytes(sha1(encode(main)).digest())
            signature.write_bytes(entry[b"sig"])
            openssl(["pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                     "-inkey", str(key), "-rawin", "-in", str(digest),
                     "-sigfile", str(signature)], b"")
    return [(path, raw) for path, raw, _, _ in rows]
