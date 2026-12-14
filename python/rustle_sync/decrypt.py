# SPDX-License-Identifier: MPL-2.0

"""Read a stopped ciphertext replica and export its live files without networking."""

from contextlib import closing
from hashlib import sha1
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .codec import decode, sha
from .encrypted import crypt_piece_slice, decrypt_epart, decrypt_epieces, decrypt_manifest_main, decrypt_path, encrypted_meta_hash
from .filesystem import link_destination, open_source, safe_path, safe_share_symlink, safe_symlink_target
from .protocol import MAX_RECORD, StandardKey
from .tree import is_sync_path


def _read_database(path):
    # An immutable connection neither writes SQLite sidecars nor reads a live WAL.
    # Do not silently export stale state from a database that needs recovery.
    if not path.is_file():
        raise ValueError(f"Database does not exist: {path}")
    for suffix in ("-wal", "-journal"):
        sidecar = path.with_name(path.name + suffix)
        if sidecar.exists() and sidecar.stat().st_size:
            raise ValueError("Database has pending SQLite state; stop the client cleanly and use a fresh snapshot")
    db = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
    except BaseException:
        db.close()
        raise
    return db


def _has_table(db, name):
    return db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _rustle_entries(db, key, replica):
    folders = []
    for folder_id, raw in db.execute("SELECT id, config FROM folders"):
        config = json.loads(raw)
        folder_key = StandardKey(config["key"])
        if config.get("path") and folder_key.is_ciphertext_only and folder_key.share == key.share:
            folders.append((folder_id, Path(config["path"]).resolve() == replica))
    exact = [folder for folder, matches in folders if matches]
    choices = exact or [folder for folder, _ in folders]
    if len(choices) != 1:
        raise ValueError("Database must identify one matching ciphertext-only F replica")
    folder_id = choices[0]
    public = key.public
    if public is None:
        row = db.execute("SELECT value FROM settings WHERE name=?", (f"public:{folder_id}",)).fetchone()
        if row is not None:
            public = bytes.fromhex(json.loads(row[0]))
    verifier = Ed25519PublicKey.from_public_bytes(public) if key.verify_public(public) else None
    for raw, info in db.execute("SELECT entry, info FROM files WHERE folder=?", (folder_id,)):
        entry = decode(raw)
        main = entry[b"main"]
        if main[b"state"] == 2:
            continue
        if main[b"state"] != 1 or verifier is None:
            raise ValueError("Cannot verify the replica manifest with this key and database")
        key.verify_manifest(verifier, entry[b"sig"], main)
        logical = decrypt_manifest_main(main, key.enc_key)
        yield tuple(main[b"path"]), logical, decode(info) if info is not None else None


def _index_fields(blob):
    """Parse fields from a version-zero binary file index record."""
    if not isinstance(blob, bytes) or not blob.startswith(b"1SFE\0") or not 5 < len(blob) <= MAX_RECORD:
        raise ValueError("Unsupported encrypted replica index record")
    i = 5
    while i < len(blob):
        if len(blob) - i < 2:
            raise ValueError("Truncated encrypted replica index record")
        encoding, tag = blob[i:i + 2]
        i += 2
        if encoding == 1:
            if len(blob) - i < 4:
                raise ValueError("Truncated encrypted replica index field")
            size = int.from_bytes(blob[i:i + 4], "little")
            i += 4
        elif 2 <= encoding <= 5:
            size = 1 << (encoding - 2)
        else:
            raise ValueError("Unknown encrypted replica index field encoding")
        if size > len(blob) - i:
            raise ValueError("Truncated encrypted replica index field")
        raw = blob[i:i + size]
        yield tag, raw if encoding == 1 else int.from_bytes(raw, "little")
        i += size


def _reference_entries(db, db_path, key, replica):
    with open_source(replica, (b".sync", b"ID")) as identity:
        mark = identity.read(29)
    if len(mark) != 28 or mark[:20] != key.share:
        raise ValueError("The decrypt key does not match the encrypted replica")
    if db_path.suffix != ".db" or db_path.name.endswith(".files.db"):
        raise ValueError("Use the share's main .db file, not its .files.db index")
    with closing(_read_database(db_path.with_suffix(".files.db"))) as index:
        for sql_path, raw in index.execute("SELECT CAST(path AS BLOB), data FROM files"):
            row = dict(_index_fields(raw))
            if row.get(2) == 2:
                continue
            if row.get(2) != 1:
                raise ValueError("Unknown encrypted replica index state")
            wire = tuple(part for tag, part in _index_fields(row[0x20]) if tag == 1)
            wire = safe_path(wire)
            if b"/".join(wire) != sql_path:
                raise ValueError("Encrypted index path does not match the database path")
            path = decrypt_path(wire, key.enc_key)
            inner = decrypt_epart(row[0x0C], row[0x03], key.enc_key)
            kind = inner[b"type"]
            # Older index rows represent both masked symlinks and empty files as type 4.
            if (row[4], kind) not in {(1, 1), (2, 2), (4, 1), (4, 3), (4, 4), (5, 5)}:
                raise ValueError("Encrypted representation disagrees with the index entry")
            if kind == 4:
                kind = 1
            size = row.get(6, 0)
            logical = {b"path": path, b"type": kind, b"size": size,
                       b"mtime": inner.get(b"mtime"), b"link": inner.get(b"link")}
            info = None
            if kind == 1 and size:
                digest = row[7]
                meta = db.execute("SELECT data FROM meta WHERE hash=?", (digest,)).fetchone()
                if meta is None or sha(meta[0]) != digest:
                    raise ValueError("Missing or damaged encrypted piece metadata")
                logical[b"hash"] = digest
                logical[b"npieces"] = row[8]
                info = decode(meta[0])[b"info"]
            yield wire, logical, info


def _plaintext(src, logical, info, enc_key):
    size = logical.get(b"size", 0)
    if type(size) is not int or size < 0 or os.fstat(src.fileno()).st_size != size:
        raise ValueError("Ciphertext length does not match the manifest")
    if size:
        if not isinstance(info, dict) or encrypted_meta_hash(info) != logical[b"hash"]:
            raise ValueError("Missing or damaged encrypted piece metadata")
        length = info[b"piece length"]
        cth = info[b"pieces"]
        if (info[b"length"] != size or type(length) is not int or not 0 < length <= MAX_RECORD
                or length % 16 or not isinstance(cth, bytes)
                or len(cth) != 20 * ((size + length - 1) // length)
                or logical[b"npieces"] != len(cth) // 20):
            raise ValueError("Invalid encrypted piece lengths")
        pth = decrypt_epieces(info, enc_key)
        for i, offset in enumerate(range(0, size, length)):
            pt_digest = pth[i * 20:(i + 1) * 20]
            ct_digest = cth[i * 20:(i + 1) * 20]
            cipher, plain = sha1(), sha1()
            remaining = min(length, size - offset)
            inner = 0
            while remaining:
                chunk = src.read(min(remaining, 256 * 1024))
                if not chunk:
                    raise ValueError("Encrypted file ended during recovery")
                cipher.update(chunk)
                result = crypt_piece_slice(chunk, enc_key, pt_digest, offset, inner)
                plain.update(result)
                yield result
                inner += len(chunk)
                remaining -= len(chunk)
            if cipher.digest() != ct_digest or plain.digest() != pt_digest:
                raise ValueError("Encrypted file failed piece verification")
    if src.read(1):
        raise ValueError("Encrypted file grew during recovery")


def _export(entries, key, replica, stage):
    count = 0
    skipped_attrs = 0
    directories = []
    links = []
    seen = set()
    for wire, logical, info in entries:
        safe_path(wire)
        path = safe_path(logical[b"path"])
        if not is_sync_path(path) or path in seen:
            raise ValueError("Unsafe or duplicate decrypted path")
        seen.add(path)
        target = stage.joinpath(*(os.fsdecode(part) for part in path))
        kind = logical[b"type"]
        if kind == 5:
            skipped_attrs += 1
            continue
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if kind == 2:
            target.mkdir(exist_ok=True, mode=0o700)
            directories.append((target, logical.get(b"mtime")))
        elif kind == 3:
            link = logical.get(b"link")
            if not safe_symlink_target(link):
                raise ValueError("Unsafe decrypted symbolic link")
            if link_destination(path, link) is None:
                raise ValueError("Decrypted symbolic link would point outside the restored directory")
            links.append((path, target, link))
        elif kind == 1:
            with open_source(replica, wire) as src, target.open("xb") as dst:
                os.fchmod(dst.fileno(), 0o600)
                for chunk in _plaintext(src, logical, info, key.enc_key):
                    dst.write(chunk)
            _mtime(target, logical.get(b"mtime"))
            count += 1
        else:
            raise ValueError("Unsupported decrypted entry")
    for _, target, link in links:
        target.symlink_to(os.fsdecode(link))
    for path, _, link in links:
        if not safe_share_symlink(stage, path, link):
            raise ValueError("Decrypted symbolic link would point outside the restored directory")
    for directory, mtime in sorted(directories, key=lambda item: -len(item[0].parts)):
        _mtime(directory, mtime)
    return count, len(directories), len(links), skipped_attrs


def _mtime(path, mtime):
    if isinstance(mtime, int) and mtime >= 0:
        os.utime(path, (mtime, mtime), follow_symlinks=False)


def decrypt_replica(secret, database, encrypted_folder, output):
    """Restore a local stopped replica into a new or empty directory."""
    try:
        key = StandardKey(secret)
    except (UnicodeError, ValueError):
        raise ValueError("Expected a valid D or E share key") from None
    if key.kind not in ("D", "E"):
        raise ValueError("Offline decryption requires a D or E share key; an F key cannot decrypt")
    database = Path(database).resolve()
    if database.is_dir():
        database = (database / "rustle-sync.sqlite3").resolve()
    replica = Path(encrypted_folder).resolve(strict=True)
    output = Path(output)
    if output.is_symlink():
        raise ValueError("Output must not be a symbolic link")
    output = output.resolve()
    if not replica.is_dir() or output.is_relative_to(replica) or replica.is_relative_to(output) or database.is_relative_to(output):
        raise ValueError("Choose an output directory separate from the encrypted replica and database")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Output directory must be new or empty")
    with closing(_read_database(database)) as db:
        if _has_table(db, "folders") and _has_table(db, "files"):
            entries = _rustle_entries(db, key, replica)
        elif _has_table(db, "meta"):
            entries = _reference_entries(db, database, key, replica)
        else:
            raise ValueError("Unrecognized encrypted replica database")
        with TemporaryDirectory(prefix=".rustle-restore-", dir=output.parent) as scratch:
            stage = Path(scratch) / "data"
            stage.mkdir(mode=0o700)
            with closing(entries):
                report = _export(entries, key, replica, stage)
            if output.is_symlink() or (output.exists() and (not output.is_dir() or any(output.iterdir()))):
                raise ValueError("Output directory changed during recovery")
            stage.rename(output)
    return report
