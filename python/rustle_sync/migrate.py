# SPDX-License-Identifier: MPL-2.0

"""Offline import of compatible share state into a new Rustle Sync store."""

from collections import Counter
from contextlib import ExitStack, closing, contextmanager
from dataclasses import replace
import errno
import json
import os
from pathlib import Path
import re
import stat
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .codec import decode, encode, sha
from .daemon import CONFIG_COMMENT, host_list
from .decrypt import _has_table, _index_fields, _index_main, _read_database
from .encrypted import crypt_piece, decrypt_epieces, decrypt_manifest_main, encrypt_manifest_main, encrypted_meta_hash
from .filesystem import destination, open_source, safe_path, safe_symlink_target
from .index import disk_stamp
from .jobs import MAX_SHARE_FILE_TTL
from .peer import entry_path
from .pieces import PieceCache, staged_path, validate_metadata
from .protocol import MAX_RECORD, StandardKey
from .store import FileRecord, FolderConfig, Store
from .tree import is_sync_path


def _state(root, name, optional=False):
    lead = b"d10:.fileguard40:"
    for candidate in (name + ".new", name):
        try:
            with open_source(root, (os.fsencode(candidate),)) as src:
                raw = src.read(64 * 1024 * 1024 + 1)
        except FileNotFoundError:
            continue
        if len(raw) > 64 * 1024 * 1024 or not raw.startswith(lead):
            continue
        digest = raw[len(lead):len(lead) + 40]
        rest = raw[len(lead) + 40:]
        if sha(b"d" + rest).hex().encode() != digest.lower():
            continue
        try:
            value = decode(raw)
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    if optional and not any((root / (name + suffix)).exists() for suffix in ("", ".new")):
        return {}
    raise ValueError(f"No valid stopped state file: {name}")


def _flag(value, default=False):
    return bool(value) if isinstance(value, (int, bool)) else default


def _discovery_preference(startup, prefs, config_key, state_key, folder_id):
    if config_key in startup:
        value = startup[config_key]
        if not isinstance(value, bool):
            raise ValueError(f"Folder {folder_id}: invalid discovery preference {config_key}")
        return value
    if state_key in prefs:
        value = prefs[state_key]
        if not isinstance(value, int) or value not in (0, 1):
            raise ValueError(f"Folder {folder_id}: invalid discovery preference {state_key.decode()}")
        return bool(value)
    return False


def _layout(state, share, folder):
    settings = folder.get(b"fc", {})
    identifier = folder[b"folder_id"]
    with open_source(share, (b".sync", b"ID")) as src:
        mark = src.read(41)
    key = StandardKey(folder[b"key"][b"secret"])
    width = key.digest_size
    if (len(mark) not in (width, width + 8) or mark[:width] != key.share
            or len(mark) == width + 8 and int.from_bytes(mark[width:], "little", signed=True) != identifier):
        raise ValueError("Share directory does not match its source configuration")
    db_root = share / ".sync" if settings.get(b"db_locate_in_prefs_folder") else state
    raw = settings.get(b"db_name")
    if not raw:
        legacy = settings.get(b"db_path")
        if not legacy:
            raise ValueError("Share configuration has no database name")
        raw = os.fsencode(Path(os.fsdecode(legacy)).name)
    if len(safe_path(raw)) != 1 or not raw.endswith(b".db") or raw.endswith(b".files.db"):
        raise ValueError("Invalid share database name")
    db_path = db_root / os.fsdecode(raw)
    if db_path.parent.is_symlink() or db_path.is_symlink() or db_path.with_suffix(".files.db").is_symlink():
        raise ValueError("Refusing a symbolic-link database path")
    return db_path


def _verified_entry(raw, sql_path, key, verifier):
    row = dict(_index_fields(raw))
    path = tuple(part for tag, part in _index_fields(row[0x20]) if tag == 1)
    if not is_sync_path(path) or b"/".join(path) != sql_path or row[4] not in (1, 2, 3, 4, 5):
        raise ValueError("Incompatible index path or type")
    logical = _index_main(row, path, ciphertext_only=key.is_ciphertext_only)
    main = encrypt_manifest_main(logical, key.enc_key) if key.enc_key is not None else logical
    digest = row.get(0x1E) if key.enc_key is not None else row.get(0x1D)
    if digest is not None and key.hash_fn(encode(main)) != digest:
        raise ValueError("Index entry does not reproduce its signed digest")
    entry = {b"main": main, b"sig": row[0x0D]}
    entry_path(entry, digest_size=key.digest_size)
    key.verify_manifest(verifier, entry[b"sig"], main)
    if key.enc_key is not None:
        logical = decrypt_manifest_main(main, key.enc_key)
    if not is_sync_path(logical[b"path"]):
        raise ValueError("Incompatible local path")
    return row, entry, logical


def _metadata(db, digest, key, main=None):
    if not isinstance(digest, bytes) or len(digest) != key.digest_size:
        raise ValueError("Invalid metadata digest")
    row = db.execute("SELECT data FROM meta WHERE hash=?", (digest,)).fetchone()
    if row is None or not isinstance(row[0], bytes) or not 0 < len(row[0]) <= MAX_RECORD:
        raise ValueError("Missing or oversized piece metadata")
    info = decode(row[0])[b"info"]
    hashes = info[b"pieces"]
    length, size = info[b"piece length"], info[b"length"]
    if (not isinstance(hashes, bytes) or type(size) is not int or size <= 0
            or type(length) is not int or not 0 < length <= MAX_RECORD
            or len(hashes) != key.digest_size * ((size + length - 1) // length)
            or (encrypted_meta_hash(info) if key.encrypted else key.hash_fn(hashes)) != digest
            or key.encrypted and length % 16):
        raise ValueError("Invalid piece metadata")
    if main is not None:
        validate_metadata(main, info, encrypted=key.encrypted, hash_fn=key.hash_fn, digest_size=key.digest_size)
    return info


def _file_matches(root, parts, key, info):
    with open_source(root, parts) as src:
        size = info[b"length"]
        if os.fstat(src.fileno()).st_size != size:
            return False
        hashes = decrypt_epieces(info, key.enc_key) if key.enc_key is not None else info[b"pieces"]
        width = key.digest_size
        length = info[b"piece length"]
        for i, start in enumerate(range(0, size, length)):
            count = min(length, size - start)
            piece = src.read(count)
            if len(piece) != count or key.hash_fn(piece) != hashes[i * width:(i + 1) * width]:
                return False
        return not src.read(1)


def _marked_pieces(bitmap, limit):
    for offset, flags in enumerate(memoryview(bitmap)[:(limit + 7) // 8]):
        while flags:
            bit = (flags & -flags).bit_length() - 1
            i = offset * 8 + bit
            if i < limit:
                yield i
            flags &= flags - 1


def _staged_piece_candidates(fd, length, stop):
    """Walk candidate pieces, skipping ranges known to be wholly sparse."""
    seek_data = getattr(os, "SEEK_DATA", None)
    start = 0
    while start < stop:
        if seek_data is not None:
            try:
                offset = os.lseek(fd, start, seek_data)
            except OSError as exc:
                if exc.errno == errno.ENXIO:
                    return
                if exc.errno not in (errno.EINVAL, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP):
                    raise
                seek_data = None
            else:
                if offset >= stop:
                    return
                start = offset // length * length
        yield start // length
        start += length


def _import_cache(store, config, root, row, entry, path, info, key, report, baseline):
    cache = PieceCache(root, entry, info, encrypted=key.encrypted, hash_fn=key.hash_fn,
                       digest_size=key.digest_size, baseline=baseline, disk_path=path, enc_key=key.enc_key)
    stage = staged_path(path)
    bitmap = row.get(0x0F)
    if bitmap is not None and not isinstance(bitmap, bytes):
        raise ValueError("Invalid source piece bitmap")
    if row.get(0x26, 0) & 0x100:
        candidates = [stage, path[:-1] + (path[-1] + b".rsls",)]
    else:
        candidates = [stage]
    verified = 0
    with _first_source(root, candidates) as (source_path, src):
        if src is not None:
            fd = src.fileno()
            status = os.fstat(fd)
            if status.st_nlink != 1:
                raise ValueError("Refusing a linked staging file")
            cap = status.st_size
            hashes = decrypt_epieces(info, key.enc_key) if key.enc_key is not None else None

            def save_piece(i):
                size = cache.piece_size(i)
                blob = os.pread(fd, size, i * cache.length)
                if hashes is not None and not cache.matches(i, blob):
                    digest = hashes[i * 20:(i + 1) * 20]
                    if len(blob) == size and sha(blob) == digest:
                        blob = crypt_piece(blob, key.enc_key, digest, i * cache.length)
                if not cache.matches(i, blob):
                    return False
                store.put_stage_progress(config.id, b"/".join(entry[b"main"][b"path"]), entry[b"sig"], i, size)
                return True

            limit = min(cache.count, (cap + cache.length - 1) // cache.length)
            indices = range(limit) if bitmap is None else _marked_pieces(bitmap, limit)
            for i in indices:
                if save_piece(i):
                    verified += 1
                    report["verified_pieces"] += 1
                else:
                    report["rejected_pieces"] += 1
            if source_path == stage and bitmap is not None:
                # Original Sync can stage data before persisting the corresponding bit.
                # Speculative recovery only probes complete ranges in the signed file.
                stop = cache.size if cap >= cache.size else cap // cache.length * cache.length
                for i in _staged_piece_candidates(fd, cache.length, stop):
                    byte, bit = divmod(i, 8)
                    if byte < len(bitmap) and bitmap[byte] & (1 << bit):
                        continue
                    if save_piece(i):
                        verified += 1
                        report["verified_pieces"] += 1
                        report["recovered_unmarked_pieces"] += 1
    # Only an actual reusable range or a verified local predecessor needs
    # the transfer cache. Signed metadata for a remote-only file belongs
    # in the live index with no local observation.
    if verified or baseline is not None:
        store.put_partial_file(config.id, entry, info, baseline=baseline)
        report["partial_files"] += 1
    return verified


@contextmanager
def _first_source(root, candidates):
    for path in candidates:
        with ExitStack() as stack:
            try:
                handle = stack.enter_context(open_source(root, path))
            except FileNotFoundError:
                continue
            yield path, handle
            return
    yield None, None


def _import_index(store, config, root, db_path, key, verifier, report):
    with closing(_read_database(db_path)) as db, ExitStack() as stack:
        companion = db_path.with_suffix(".files.db")
        index = stack.enter_context(closing(_read_database(companion))) if companion.is_file() else db
        if not _has_table(index, "files") or not _has_table(db, "meta"):
            raise ValueError("Share databases are missing the file index or piece metadata")
        changes = {}
        selected = set(config.selected)
        for sql_path, raw in index.execute("SELECT CAST(path AS BLOB), data FROM files"):
            try:
                row, entry, main = _verified_entry(raw, sql_path, key, verifier)
            except (ValueError, KeyError, TypeError, OverflowError, InvalidSignature):
                report["unverified_index_rows"] += 1
                continue
            path = tuple(main[b"path"])
            if any(part.endswith(b".rsls") for part in path):
                report["unsupported_index_rows"] += 1
                continue
            wire_path = tuple(entry[b"main"][b"path"])
            if main[b"state"] == 2:
                changes[wire_path] = FileRecord(entry)
                report["tombstones"] += 1
                continue
            kind = main[b"type"]
            if kind == 5:
                report["unsupported_index_rows"] += 1
                continue
            with_meta = kind == 1 and main.get(b"size", 0) > 0
            try:
                target = destination(root, path)
                stamp = disk_stamp(target)
                info = _metadata(db, main[b"hash"], key, entry[b"main"]) if with_meta else None
                if with_meta:
                    try:
                        complete = _file_matches(root, path, key, info)
                    except FileNotFoundError:
                        complete = False
                    if complete and stamp == disk_stamp(target):
                        changes[wire_path] = FileRecord(entry, stamp, info)
                        report["indexed_files"] += 1
                        if config.selective:
                            selected.add(os.fsdecode(b"/".join(path)))
                        continue
                    baseline = None
                    if stamp is not None:
                        if not row.get(0x13):
                            raise ValueError("Unverified existing destination")
                        prior = _metadata(db, row[0x13], key)
                        if not _file_matches(root, path, key, prior) or stamp != disk_stamp(target):
                            raise ValueError("Existing destination differs from the indexed predecessor")
                        baseline = stamp
                    reported_pieces = row.get(0x0E, 0)
                    if not isinstance(reported_pieces, int):
                        raise ValueError("Invalid source piece count")
                    verified = _import_cache(store, config, root, row, entry, path, info, key, report, baseline)
                    if not verified and baseline is None:
                        changes[wire_path] = FileRecord(entry, None, info)
                        report["indexed_unhydrated_files"] += 1
                    if config.selective and (reported_pieces or verified):
                        selected.add(os.fsdecode(b"/".join(path)))
                        if not verified:
                            report["selective_pending_without_verified_pieces"] += 1
                else:
                    if kind == 2:
                        valid = stamp is not None and stat.S_ISDIR(target.lstat().st_mode)
                    elif kind == 1:
                        valid = stamp is not None and stat.S_ISREG(target.lstat().st_mode) and target.stat().st_size == 0
                    else:
                        valid = stamp is not None and target.is_symlink() and os.fsencode(os.readlink(target)) == main[b"link"]
                    changes[wire_path] = FileRecord(entry, stamp if valid else None)
                    report["indexed_entries"] += 1
                    if config.selective and valid and kind == 1:
                        selected.add(os.fsdecode(b"/".join(path)))
            except (ValueError, OSError, KeyError, TypeError, OverflowError):
                report["unavailable_or_changed_rows"] += 1
        store.put_files(config.id, changes)
        if config.selective:
            store.put_folder(replace(config, selected=tuple(sorted(selected))))


def _pairs(values):
    result = {}
    for value in values:
        old, separator, new = value.partition("=")
        if not separator or not Path(old).is_absolute() or not Path(new).is_absolute() or old in result:
            raise ValueError("Each --map must be a unique ABSOLUTE_OLD=ABSOLUTE_NEW pair")
        result[old] = new
    return result


def migrate_state(source, output, *, maps=(), configuration=None, dry_run=False):
    """Import supported local state. A new store is paused on first start."""
    source = Path(source).resolve(strict=True)
    output = Path(output)
    if output.is_symlink():
        raise ValueError("Output must not be a symbolic link")
    output = output.resolve()
    if (output.is_relative_to(source) or source.is_relative_to(output)
            or output.exists() and (not output.is_dir() or any(output.iterdir()))):
        raise ValueError("Output must be a new or empty directory separate from the original state")
    state = _state(source, "sync.dat")
    settings = _state(source, "settings.dat", optional=True)
    boot = {}
    if configuration is not None:
        boot = json.loads(CONFIG_COMMENT.sub(lambda match: match[1] or " ", Path(configuration).read_text()))
        if not isinstance(boot, dict):
            raise ValueError("Expected a startup JSON configuration object")
    boot_shares = {item["dir"]: item for item in boot.get("shared_folders", [])}
    folders = state.get(b"folders")
    if not isinstance(folders, list) or not all(isinstance(folder, dict) for folder in folders):
        raise ValueError("Source state has no valid folder list")
    mapping = _pairs(maps)
    plans = []
    report = Counter()
    share_ids, roots, ids = set(), set(), set()
    for folder in folders:
        material = folder.get(b"key", {})
        raw = material.get(b"secret")
        if not raw or raw[:1] not in (b"A", b"B", b"D", b"E", b"F", b"G", b"H") or folder.get(b"folder_type", 0) != 0:
            report["unsupported_folders"] += 1
            continue
        key = StandardKey(raw)
        old = os.fsdecode(folder.get(b"path", b""))
        if not old or not Path(old).is_absolute():
            report["disconnected_folders"] += 1
            continue
        root = Path(mapping.get(old, old)).resolve(strict=True)
        if (not root.is_dir() or output.is_relative_to(root) or root.is_relative_to(output)
                or root in roots or key.share in share_ids):
            raise ValueError("Choose separate, unique, non-overlapping share and output paths")
        if any(root.is_relative_to(other) or other.is_relative_to(root) for other in roots):
            raise ValueError("Nested or duplicate share roots require a separate migration")
        fid = str(folder[b"folder_id"])
        if not re.fullmatch(r"-?[0-9]{1,20}", fid) or fid in ids:
            raise ValueError("Invalid or duplicate source folder identifier")
        startup = boot_shares.get(old, {})
        startup_key = StandardKey(startup["secret"]) if startup.get("secret") else None
        if startup_key is not None and startup_key.share != key.share:
            raise ValueError("Startup config and stopped state disagree on a share")
        prefs = folder.get(b"sett", {})
        source_selective = _flag(folder.get(b"selective_sync"))
        selective = source_selective and not key.is_ciphertext_only
        if source_selective and key.is_ciphertext_only:
            report["ciphertext_selective_folders_unsupported"] += 1
        config = FolderConfig(fid, key.key.decode(), os.fsdecode(folder.get(b"ui_name") or os.fsencode(root.name)),
                              str(root), host_list(startup.get("known_hosts", ())),
                              usehosts=_flag(folder.get(b"use_known_hosts"), True),
                              deletetotrash=_flag(folder.get(b"fc", {}).get(b"delete_to_trash"), True),
                              override=key.is_ciphertext_only or _flag(prefs.get(b"overwrite_changes")),
                              paused=_flag(folder.get(b"paused")) or _flag(folder.get(b"stopped")),
                              searchlan=_flag(startup.get("search_lan")), selective=selective,
                              usetracker=_discovery_preference(startup, prefs, "use_tracker",
                                                              b"folder_defaults.use_tracker", fid),
                              relay=_discovery_preference(startup, prefs, "use_relay_server",
                                                          b"folder_defaults.use_relay", fid),
                              legacy_placeholders=True)
        if selective:
            report["selective_folders_need_review"] += 1
        public = key.public or (startup_key.public if startup_key else None) or material.get(b"pub_key")
        verifier = Ed25519PublicKey.from_public_bytes(public) if key.verify_public(public) else None
        if verifier is None:
            report["folders_without_verification_key"] += 1
        db_path = _layout(source, root, folder)
        plans.append((config, root, db_path, key, public, verifier))
        roots.add(root)
        ids.add(fid)
        share_ids.add(key.share)
    if not plans:
        raise ValueError("No supported connected shares were found")
    if mapping.keys() - {os.fsdecode(folder.get(b"path", b"")) for folder in folders}:
        raise ValueError("A --map source path is not present in the stopped state")
    with TemporaryDirectory(prefix=".rustle-import-", dir=output.parent) as temp:
        pending = Path(temp) / "state"
        peer = settings.get(b"peer_id")
        store = Store(pending, initial_peer=peer if isinstance(peer, bytes) and len(peer) == 20 else None)
        try:
            store.set_setting("paused", True)
            device = state.get(b"device") or boot.get("device_name")
            if isinstance(device, (str, bytes)):
                store.set_setting("device_name", os.fsdecode(device))
            ttl = settings.get(b"sync_trash_ttl", boot.get("sync_trash_ttl"))
            if type(ttl) is int and 0 <= ttl <= 36500:
                store.set_setting("sync_trash_ttl", ttl)
            rates = {field: boot[option] for field, option in (("dlrate", "download_limit"), ("ulrate", "upload_limit"))
                     if type(boot.get(option)) is int and 0 <= boot[option] < 2**31}
            if rates:
                store.set_setting("transfer_rates", rates)
            for name in ("folders_storage_path", "files_default_path"):
                value = boot.get(name)
                if isinstance(value, str) and value and "\0" not in value:
                    store.set_setting(name, value)
            share_ttl = boot.get("share_file_ttl")
            if type(share_ttl) is int and 0 <= share_ttl <= MAX_SHARE_FILE_TTL:
                store.set_setting("share_file_ttl", share_ttl)
            for config, root, db_path, key, public, verifier in plans:
                store.put_folder(config)
                report["folders"] += 1
                if verifier is not None:
                    store.set_setting(f"public:{config.id}", public.hex())
                    _import_index(store, config, root, db_path, key, verifier, report)
        finally:
            store.close()
        if not dry_run:
            if output.is_symlink() or (output.exists() and (not output.is_dir() or any(output.iterdir()))):
                raise ValueError("Output changed during migration")
            pending.rename(output)
    return dict(report)
