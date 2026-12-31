# SPDX-License-Identifier: MPL-2.0

"""Verified snapshot downloads with automatic v3/v2 selection, dirs, symlinks, xattrs, and deletes."""

from contextlib import nullcontext
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from .bandwidth import record_content
from .codec import decode, encode, frame, rolling_checksum, sha
from .encrypted import decrypt_file_data, decrypt_manifest_main, encrypt_file_data
from .filesystem import (
    apply_metadata, destination, ensure_directory, manifest_mode, remove_entry, safe_name,
    safe_share_symlink, write_file, write_symlink,
)
from .manifest import node_children, snapshot_entries, verify_entry
from .pieces import validate_metadata
from .protocol import StandardKey, open_share
from .resume import download_v2, download_v2_bytes
from .streams import remove_xattr, write_xattr


V3_MAX_SIZE = 1048576


def download_file(
    tunnel, public_key, expected_hash, entry, *, return_info=False, encrypted=None, enc_key=None,
    plain_encrypted=False, login_path=None,
    hash_fn=sha, digest_size=20, sign_raw=False,
):
    main = entry[b"main"]
    verify_entry(entry, public_key, expected_hash, hash_fn=hash_fn, sign_raw=sign_raw)
    is_encrypted = (b"epart" in main) if encrypted is None else bool(encrypted)
    channel = tunnel.open()
    path = main[b"path"]
    request_path = login_path if (plain_encrypted and login_path is not None) else path
    login = {
        b"f": b"/".join(request_path), b"i": hash_fn(tunnel.share + b"\0".join(path) + main[b"hash"]),
        b"p": tunnel.peer, b"s": tunnel.share, b"sig": entry[b"sig"],
    }
    tunnel.mux(3, channel, b"\x13BitTorrent proto v3" + frame(login))
    reply = tunnel.record(channel)
    data, info = reply[b"data"], decode(reply[b"meta"])[b"info"]
    record_content(tunnel, len(data), uploading=False)
    validate_metadata(main, info, encrypted=is_encrypted, hash_fn=hash_fn, digest_size=digest_size)
    piece_size = info[b"piece length"]
    if len(data) != info[b"length"]:
        raise ValueError("File size or piece length mismatch")
    if plain_encrypted:
        if not is_encrypted or enc_key is None:
            raise ValueError("Plaintext encrypted v3 transfer requires an encrypted share key")
        try:
            hashed_data = encrypt_file_data(data, info, enc_key)
        except OSError as error:
            raise ValueError("File piece hashes did not verify against the encrypted metadata") from error
    else:
        hashed_data = data
    parts = [hashed_data[i:i + piece_size] for i in range(0, len(hashed_data), piece_size)]
    pieces = b"".join(map(hash_fn, parts))
    if pieces != info[b"pieces"] or len(pieces) != digest_size * main[b"npieces"]:
        raise ValueError("File piece hashes did not verify against the signed manifest")
    if is_encrypted and enc_key is not None and not plain_encrypted:
        data = decrypt_file_data(data, info, enc_key)
    elif not is_encrypted and b"rp" in info:
        checksums = b"".join(map(rolling_checksum, parts))
        if checksums != info[b"rp"]:
            raise ValueError("Rolling piece checksums differ")
    tunnel.mux(4, channel)
    return (data, info) if return_info else data


def pull(wire, address, port, key, output, *, peer_id=None, delete=False, cache=None):
    material = StandardKey(key)
    tunnel, channel, verifier, tree_hash = open_share(wire, address, port, key, peer_id=peer_id)
    root = node_children(
        tunnel, channel, (), tree_hash, hash_fn=material.hash_fn, digest_size=material.digest_size,
    )
    if not any(map(safe_name, root)):
        print("No root-level entries", flush=True)
        tunnel.mux(4, channel)
        return 0
    print("Directory root hash verified", flush=True)
    count = 0
    skipped = 0
    deleted = 0
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    # Resolve only the locally chosen root (e.g. macOS /var), before peer paths.
    output = output.resolve(strict=True)
    dir_mtimes = []
    live_xattrs = []
    deleted_xattrs = []
    deleted_files = []
    deleted_symlinks = []
    deleted_dirs = []

    plain_manifest = (
        material.encrypted
        and getattr(tunnel, "full_encryption_auth", False)
        and material.enc_key is not None
    )
    for wire_path, entry, digest in snapshot_entries(
        tunnel, channel, root,
        include_dirs=True, include_deleted=delete, include_symlinks=True, include_xattrs=True,
        hash_fn=material.hash_fn, digest_size=material.digest_size,
    ):
        verify_entry(
            entry, verifier, digest, hash_fn=material.hash_fn, sign_raw=material.sign_raw,
            enc_key=material.enc_key if plain_manifest else None,
        )
        main = entry[b"main"]
        if material.enc_key is not None:
            if plain_manifest:
                if b"epart" in main:
                    raise ValueError("Plaintext D/E session offer must not contain epart")
                from .encrypted import encrypt_manifest_main
                logical = main
                path = tuple(logical[b"path"])
                wire_main = encrypt_manifest_main(main, material.enc_key)
                entry = {**entry, b"main": wire_main}
                wire_path = tuple(wire_main[b"path"])
                digest = material.hash_fn(encode(wire_main))
            else:
                logical = decrypt_manifest_main(main, material.enc_key)
                path = tuple(logical[b"path"])
        else:
            logical = main
            path = wire_path
        state = logical[b"state"]
        entry_type = logical[b"type"]
        if state == 2:
            if entry_type == 1:
                deleted_files.append(path)
            elif entry_type == 2:
                deleted_dirs.append(path)
            elif entry_type == 3:
                deleted_symlinks.append(path)
            elif entry_type == 5:
                deleted_xattrs.append(path)
            continue

        if entry_type == 2:
            created = ensure_directory(output, path, perm=manifest_mode(logical))
            dir_mtimes.append((path, created, logical.get(b"mtime")))
            continue

        if entry_type == 3:
            target = logical[b"link"]
            if not safe_share_symlink(output, path, target):
                print(f"Skipped unsafe symbolic link target for {path!r}", flush=True)
                skipped += 1
                continue
            out, changed = write_symlink(output, path, target)
            print(
                f"{'linked' if changed else 'unchanged'} {str(out.relative_to(output))!r} -> {os.fsdecode(target)!r}",
                flush=True,
            )
            continue

        if entry_type == 5:
            live_xattrs.append((path, entry, digest))
            continue

        size = logical[b"size"]
        if size < 0:
            print(f"Skipped unsupported file size for {path!r}", flush=True)
            skipped += 1
            continue
        if size == 0:
            if b"hash" in logical or logical.get(b"npieces", 0) != 0:
                raise ValueError("Invalid zero-length file manifest")
            data = b""
        elif entry.get(b"have", 0) < logical[b"npieces"]:
            print(f"Skipped file without all pieces on this peer: {path!r}", flush=True)
            skipped += 1
            continue
        elif (material.encrypted and not (material.is_master and plain_manifest)) or size > V3_MAX_SIZE:
            cache_ctx = nullcontext(Path(cache)) if cache is not None else TemporaryDirectory()
            with cache_ctx as cache_dir:
                if download_v2(
                    tunnel, entry, output, Path(cache_dir),
                    verbose=True, compare=True, preserve_metadata=True, retry_closed=True,
                    enc_key=material.enc_key, disk_path=path, logical_main=logical,
                    hash_fn=material.hash_fn, digest_size=material.digest_size,
                ) is None:
                    raise ValueError("Peer did not provide all pieces for the signed file")
            count += 1
            continue
        else:
            data = download_file(
                tunnel, verifier, digest, entry,
                encrypted=material.encrypted, enc_key=material.enc_key,
                plain_encrypted=plain_manifest, login_path=path if plain_manifest else None,
                hash_fn=material.hash_fn, digest_size=material.digest_size, sign_raw=material.sign_raw,
            )
        out, changed = write_file(
            output, path, data, perm=manifest_mode(logical), mtime=logical.get(b"mtime"),
        )
        print(
            f"{'wrote' if changed else 'unchanged'} {str(out.relative_to(output))!r} "
            f"{len(data)} bytes sha256={hashlib.sha256(data).hexdigest()}",
            flush=True,
        )
        count += 1

    for path, entry, digest in live_xattrs:
        main = entry[b"main"]
        size = main.get(b"size", 0)
        if size <= 0 or entry.get(b"have", 0) < main.get(b"npieces", 0):
            skipped += 1
            continue
        parent_target = destination(output, path[:-1])
        if parent_target.is_symlink() or not parent_target.is_file():
            skipped += 1
            continue
        data, _ = download_v2_bytes(
            tunnel, verifier, digest, entry, retry_closed=True,
            encrypted=material.encrypted, enc_key=material.enc_key,
            hash_fn=material.hash_fn, digest_size=material.digest_size, sign_raw=material.sign_raw,
        )
        if not write_xattr(parent_target, path[-1], data):
            print(f"Skipped unsupported extended attribute for {path!r}", flush=True)
            skipped += 1

    if delete:
        for path in deleted_xattrs:
            parent_target = destination(output, path[:-1])
            if not parent_target.is_symlink() and parent_target.is_file():
                if remove_xattr(parent_target, path[-1]):
                    deleted += 1
        for path in deleted_files:
            if remove_entry(output, path, is_dir=False):
                print(f"deleted {b'/'.join(path).decode('utf-8', 'surrogateescape')!r}", flush=True)
                deleted += 1
        for path in deleted_symlinks:
            if remove_entry(output, path, is_symlink=True):
                print(f"deleted symlink {b'/'.join(path).decode('utf-8', 'surrogateescape')!r}", flush=True)
                deleted += 1
        for path in sorted(deleted_dirs, key=len, reverse=True):
            if remove_entry(output, path, is_dir=True):
                print(f"deleted dir {b'/'.join(path).decode('utf-8', 'surrogateescape')!r}", flush=True)
                deleted += 1

    for _, target, mtime in sorted(dir_mtimes, key=lambda item: len(item[0]), reverse=True):
        if target.is_dir() and not target.is_symlink():
            apply_metadata(target, mtime=mtime, is_dir=True)

    tunnel.mux(4, channel)
    print(f"Verified {count} file(s), skipped {skipped}, deleted {deleted}", flush=True)
    return count
