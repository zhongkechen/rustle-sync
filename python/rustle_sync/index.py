# SPDX-License-Identifier: MPL-2.0

"""Observe a folder, sign local changes and safely apply remote versions."""

from contextlib import contextmanager
import errno
import hashlib
import logging
import os
import sys
from pathlib import Path
import secrets
import stat
from threading import Lock, RLock
import time

from .advanced import AdvancedKey
from .archive import ARCHIVE, Archive
from .codec import encode, sha
from .encrypted import (
    EncryptedFileSource, ciphertext_stream_path, decrypt_manifest_main, decrypt_path, encrypt_file_data,
    encrypt_manifest_main, encrypt_path, encrypt_piece_metadata, encrypted_meta_hash,
)
from .filedata import FileSource, file_fingerprint, piece_length, piece_metadata
from .filesystem import (
    apply_metadata, destination, directory_mtime, install_chunks, manifest_mode, open_directory, open_source,
    NO_CLOBBER_UNSUPPORTED, NoClobberUnsupported, safe_share_symlink, safe_symlink_target,
    validate_metadata, write_symlink,
)
from .ignore import IgnoreRules
from .pieces import PieceCache, SourceMetadataMismatch
from .placeholders import SUFFIX, create_marker, marker_path, read_marker, remove_marker
from .posix_acl import publication_acl, resolve_acl
from .protocol import IO_TIMEOUT, OPERATION_TIMEOUT, StandardKey
from .root_identity import (
    ROOT_UNAVAILABLE, ensure_root_marker, is_numeric_folder_id, rebase_fingerprint, root_identity,
)
from .store import FileRecord
from .streams import (
    MAX_XATTR, StreamRules, confirms_xattr_absence, list_xattrs, read_xattr, remove_xattr, write_xattr,
)
from .tree import Tree, is_sync_path, newer
from .volume import CASE_SENSITIVE, actual_name, conflict_message, detect_volume


log = logging.getLogger(__name__)


MAX_IDLE_SECONDS = 12
# Require sustained unchanged reconciliations before lengthening outbound polls.
OUTBOUND_IDLE_WARMUP_SECONDS = 6
PEER_RECENT_SECONDS = 5
DIRECT_ROUTE_RECENT_SECONDS = 15


def idle_poll_seconds(streak):
    return min(MAX_IDLE_SECONDS, 3 * (2 ** min(streak, 2)))


def disk_stamp(path):
    try:
        status = path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return None
    if stat.S_ISREG(status.st_mode):
        return file_fingerprint(status)
    if stat.S_ISDIR(status.st_mode):
        return (status.st_dev, status.st_ino, status.st_mode)
    if stat.S_ISLNK(status.st_mode):
        try:
            target = os.readlink(os.fsencode(path))
        except OSError:
            return ()
        return (status.st_dev, status.st_ino, target) if safe_symlink_target(target) else ()
    return ()


def observe(root, rules, watch=None, *, ignore_symlinks=False, stream_rules=None, legacy_placeholders=False, markers=None, volume=CASE_SENSITIVE):
    if not root.is_dir() or root.is_symlink():
        raise OSError("Shared directory is unavailable")

    def walk(base, prefix):
        if watch is not None and prefix:
            watch(base)
        with os.scandir(base) as entries:
            for entry in entries:
                part = os.fsencode(entry.name)
                path = (*prefix, part)
                if (not is_sync_path(path) or any(volume.reserved_alias(part) for part in path)
                        or volume.windows_names and volume.unrepresentable_path(path)):
                    continue
                marker = read_marker(root, path)
                if marker is not None:
                    # The previous .rustlelink suffix remains unmanaged.
                    if markers is not None and part.endswith(SUFFIX):
                        markers[path] = marker[0]
                    continue
                if rules.excludes_entry(path) or legacy_placeholders and part.endswith(SUFFIX):
                    continue
                try:
                    status = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if stat.S_ISDIR(status.st_mode):
                    yield path, "dir", status, (status.st_dev, status.st_ino, status.st_mode), None
                    try:
                        yield from walk(Path(entry.path), path)
                    except (FileNotFoundError, NotADirectoryError):
                        continue
                elif stat.S_ISREG(status.st_mode):
                    yield path, "file", status, file_fingerprint(status), None
                    if stream_rules:
                        for attr_name, attr_val in list_xattrs(Path(entry.path), stream_rules).items():
                            attr_path = (*path, attr_name)
                            if is_sync_path(attr_path):
                                attr_stamp = (b"xattr", status.st_dev, status.st_ino, sha(attr_val))
                                yield attr_path, "xattr", status, attr_stamp, attr_val
                elif stat.S_ISLNK(status.st_mode) and not ignore_symlinks:
                    try:
                        target = os.readlink(os.fsencode(entry.path))
                    except OSError:
                        continue
                    if safe_share_symlink(root, path, target):
                        yield path, "symlink", status, (status.st_dev, status.st_ino, target), target

    return {path: (kind, status, stamp, payload) for path, kind, status, stamp, payload in walk(root, ())}


class Folder:
    def __init__(
        self, config, store, peer_id, *,
        ignore_symlinks=False, sync_extended_attributes=True, key=None, posix_fs_acl_mode=0,
        volume=None,
    ):
        self.config = config
        self.store = store
        self.peer_id = peer_id
        self.marker_tag = hashlib.sha256(peer_id + b":" + config.id.encode()).hexdigest().encode()
        self.ignore_symlinks = bool(ignore_symlinks)
        self.sync_extended_attributes = bool(sync_extended_attributes)
        self.key = StandardKey(config.key) if key is None else key
        self.posix_fs_acl_mode = 0 if config.service or self.key.is_ciphertext_only else posix_fs_acl_mode
        # Older Rust builds used the protocol share ID instead of the local ID.
        legacy_tag = hashlib.sha256(peer_id + b":" + self.key.share.hex().encode()).hexdigest().encode()
        self.marker_tags = (self.marker_tag, legacy_tag)
        stored = store.setting(f"public:{config.id}")
        self.public = self.key.public or (bytes.fromhex(stored) if stored else None)
        self.records = store.files(config.id)
        self.archive = Archive(store, config.id, hash_fn=self.key.hash_fn)
        self.partials = {}
        for entry, info, baseline in (store.partial_files(config.id) if config.path else ()):
            path = tuple(entry[b"main"][b"path"])
            try:
                cache = self._piece_cache(config, entry, info, baseline=baseline)
                self.partials[path] = cache
            except (OSError, ValueError, KeyError, TypeError) as error:
                log.warning("Could not restore cached pieces for %s: %s", os.fsdecode(b"/".join(path)), error)
        self.present = None
        # Prepare local observations before writing an atomic device rebase.
        # Constructor has not exposed the folder to other threads yet.
        if config.path and not config.paused:
            try:
                expected = store.root_identity(config.id, path=config.path)
                identity = root_identity(Path(config.path))
                rebase = expected is not None and expected.renumbering(identity)
            except OSError:
                rebase = False
            if rebase:
                try:
                    self._rebase_root_device(config, expected, identity)
                except OSError:
                    # The mount may disappear during startup. Keep old
                    # observations and let the scan guard report it.
                    pass
        self._published_recovery_records = None
        if self.key.is_ciphertext_only:
            self.ignore = IgnoreRules()
            self.streams = StreamRules()
        else:
            try:
                self.ignore = IgnoreRules.read(Path(config.path)) if config.path else IgnoreRules()
            except (OSError, ValueError):
                self.ignore = None  # The first scan will retry and report the error.
            try:
                self.streams = (
                    StreamRules.read(Path(config.path))
                    if config.path and self.sync_extended_attributes else StreamRules()
                )
            except (OSError, ValueError):
                self.streams = StreamRules()
        self.lock = RLock()
        self.receive_lock = Lock()
        self.error = ""
        self._volume_override = volume
        self._volume = volume
        self.name_conflicts = {}
        self.install_errors = set()
        self.locked_files = {}
        self.last_sync = 0
        self.peers = {}
        self.peer_names = {}
        self.retired_peers = {}
        self._peer_availability = {}
        self._peer_bitlists = {}
        self._metadata_import_roots = set()
        self._peer_reconciled = {}
        self._active_peer_sessions = {}
        self.sync_revision = 0
        self._idle_contacts = {}

    def notify_sync(self):
        with self.lock:
            self.sync_revision += 1

    def idle_contact_waiting(self, endpoint, now):
        with self.lock:
            idle = self._idle_contacts.get(endpoint)
            return idle is not None and idle[0] == self.sync_revision and now < idle[2]

    def finish_contact(self, endpoint, idle, revision, now):
        with self.lock:
            previous = self._idle_contacts.pop(endpoint, None)
            if idle and revision == self.sync_revision:
                same = previous is not None and previous[0] == revision
                first = previous[3] if same else now
                if now - first < OUTBOUND_IDLE_WARMUP_SECONDS:
                    # A single unchanged snapshot can occur in the middle of
                    # a peer's publication burst. Keep the normal cadence.
                    count, due = 0, now
                else:
                    count = min(2, previous[1] + 1) if same else 1
                    due = now + idle_poll_seconds(count)
                if len(self._idle_contacts) >= 4096:
                    del self._idle_contacts[next(iter(self._idle_contacts))]
                self._idle_contacts[endpoint] = (revision, count, due, first)

    def peer_reconciled(self, peer_id):
        with self.lock:
            self._peer_reconciled.pop(peer_id, None)
            if len(self._peer_reconciled) >= 4096:
                del self._peer_reconciled[next(iter(self._peer_reconciled))]
            self._peer_reconciled[peer_id] = time.monotonic()

    def peer_session_started(self, peer):
        with self.lock:
            self._active_peer_sessions[peer] = self._active_peer_sessions.get(peer, 0) + 1

    def peer_session_finished(self, peer):
        with self.lock:
            count = self._active_peer_sessions.get(peer, 0)
            if count <= 1:
                self._active_peer_sessions.pop(peer, None)
            else:
                self._active_peer_sessions[peer] = count - 1

    def alternate_healthy_peer(self, peer):
        # Match Rust: not the UI's online indicator. Require an actual
        # successful reconcile, allow three missed idle polls and bound
        # the additional grace for an authenticated in-flight operation.
        with self.lock:
            now = time.monotonic()
            return any(
                other != peer and now - last < 3 * MAX_IDLE_SECONDS + (
                    OPERATION_TIMEOUT if self._active_peer_sessions.get(other) else IO_TIMEOUT
                )
                for other, last in self._peer_reconciled.items()
            )

    def redundant_peer_error(self, error, candidate=None):
        if not getattr(error, "peer_transient_io", False):
            return False
        # Before a handshake completes, only the expected/previous
        # identity is available. Never treat it as successful evidence.
        peer = getattr(error, "reconcile_peer_id", candidate)
        return self.alternate_healthy_peer(peer)

    def metadata_only_reader(self):
        with self.lock:
            return (isinstance(self.key, StandardKey) and self.key.kind == "B"
                    and self.config.selective and not self.config.selected)

    def try_metadata_import(self, root):
        with self.lock:
            if root in self._metadata_import_roots:
                return False
            self._metadata_import_roots.add(root)
            return True

    def finish_metadata_import(self, root):
        with self.lock:
            self._metadata_import_roots.remove(root)

    def peer_bitlist(self, peer, root):
        with self.lock:
            cached = self._peer_bitlists.get(peer)
            if cached is not None and cached[0] == root:
                return cached[1:]
            self._peer_bitlists.pop(peer, None)
            return None

    def remember_peer_bitlist(self, peer, root, digest, bits):
        # Only digest-checked, fully decoded summaries enter this cache.
        # Bound to 64 * 128 KiB per folder; never retain a remote tree.
        with self.lock:
            self._peer_bitlists.pop(peer, None)
            if len(bits) > 128 * 1024:
                return
            if len(self._peer_bitlists) == 64:
                del self._peer_bitlists[next(iter(self._peer_bitlists))]
            self._peer_bitlists[peer] = (root, digest, bits)

    def availability_checkpoint(self, peer, root):
        with self.lock:
            checkpoint = self._peer_availability.get(peer)
            if checkpoint is not None and checkpoint[0] == root:
                return checkpoint[1:]
            self._peer_availability.pop(peer, None)
            return None, None, False

    def remember_availability(self, peer, root, remote, settled, advertised):
        with self.lock:
            self._peer_availability.pop(peer, None)
            if len(self._peer_availability) == 64:
                del self._peer_availability[next(iter(self._peer_availability))]
            self._peer_availability[peer] = (root, remote, settled, advertised)

    def selective_idle(self, tree):
        """A same-root checkpoint cannot hide a newly selected or missing file."""
        with self.lock:
            config = self.config
            if not config.selective:
                return False
            if not config.selected:
                return True

            def candidates():
                if self.key.enc_key is not None:
                    # Preserve logical matching for encrypted remote paths.
                    yield from tree.entries.items()
                    return
                prefixes = sorted(tuple(os.fsencode(name).split(b"/")) for name in config.selected)
                covered = None
                for prefix in prefixes:
                    if covered is not None and prefix[:len(covered)] == covered:
                        continue
                    covered = prefix
                    yield from tree.entries_under(prefix)

            for path, entry in candidates():
                main = entry[b"main"]
                if main[b"state"] != 1 or not self.wanted(config, self.disk_path(path)):
                    continue
                if main[b"type"] in (1, 5) and entry.get(b"have", 0) < main.get(b"npieces", 0):
                    return False
                record = self.records.get(path)
                if (record is None or record.stamp is None or self.present is None
                        or self.present.get(path) != record.stamp):
                    return False
            return True

    def remember_peer_name(self, peer_id, raw):
        if not isinstance(raw, bytes) or len(raw) > 256 or peer_id == self.peer_id.hex():
            return
        try:
            name = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            return
        if not name or any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in name):
            return
        with self.lock:
            self.peer_names.pop(peer_id, None)
            self.peer_names[peer_id] = name
            if len(self.peer_names) > 4096:
                del self.peer_names[next(iter(self.peer_names))]

    def set_peer_endpoint(self, endpoint, state):
        """Keep the earlier device visible if another device takes this endpoint."""
        previous = self.peers.get(endpoint)
        if previous and previous.get("id") and previous["id"] != state.get("id"):
            old_id = previous["id"]
            retired = self.retired_peers.get(old_id)
            if retired is None or retired["lastseen"] <= previous["lastseen"]:
                self.retired_peers.pop(old_id, None)
                self.retired_peers[old_id] = {"address": endpoint, **previous, "online": False}
                if len(self.retired_peers) > 4096:
                    del self.retired_peers[next(iter(self.retired_peers))]
        self.peers[endpoint] = state

    def peer_statuses(self, *, paused=False):
        with self.lock:
            local = self.peer_id.hex()
            devices = {peer_id: status.copy() for peer_id, status in self.retired_peers.items()
                       if peer_id != local}
            last_seen = {pid: status["lastseen"] for pid, status in devices.items()}
            now = int(time.time())
            for endpoint, record in self.peers.items():
                peer_id = record.get("id")
                if not peer_id or peer_id == local:
                    continue
                status = {"address": endpoint, **record}
                # Incoming peers can use short-lived poll sessions. Keep the same
                # five-second continuity window as the Rust roster.
                if endpoint.startswith("incoming:") and now - status["lastseen"] < PEER_RECENT_SECONDS:
                    status["online"] = True
                prior = devices.get(peer_id)
                # Prefer the endpoint that's still active, then its freshest observation.
                if prior is None or (status["online"], status["lastseen"]) > (prior["online"], prior["lastseen"]):
                    devices[peer_id] = status
                last_seen[peer_id] = max(last_seen.get(peer_id, 0), status["lastseen"])
            return [{**p, "id": pid, "name": self.peer_names.get(pid),
                     "online": p["online"] and not paused and not self.config.paused and bool(self.config.path),
                     "lastseen": last_seen[pid]}
                    for pid, p in sorted(devices.items())]

    def configure(self, config):
        with self.lock:
            reset = config.path is not None and config.path != self.config.path
            self.store.put_folder(config, reset_observations=reset)
            previous = self.config
            self.config = config
            if previous != config:
                self.notify_sync()
            if previous.path and previous.placeholders and (
                previous.path != config.path or not config.selective or not config.placeholders
            ):
                root = Path(previous.path)
                for path in self.records:
                    self._remove_placeholder(root, path)
            if previous.path != config.path:
                self.locked_files.clear()
                self.install_errors.clear()
                self._volume = self._volume_override
                self.name_conflicts.clear()
            if reset:
                for cached in self.partials.values():
                    cached.discard()
                self.partials = {}
                self.records = {
                    path: FileRecord(record.entry, None, record.info)
                    for path, record in self.records.items()
                }
                self.present = None
                self.ignore = None
                self.streams = StreamRules()

    def volume(self):
        if self._volume_override is not None:
            return self._volume_override
        if self._volume is None and self.config.path:
            self._volume = detect_volume(self.config.path)
        return self._volume or CASE_SENSITIVE

    def _windows_names_enabled(self):
        return (sys.platform == "win32"
                or self._volume_override is not None and self._volume_override.windows_names)

    def disk_path(self, wire_path):
        if self.key.enc_key is not None:
            return decrypt_path(wire_path, self.key.enc_key)
        return wire_path

    def wire_path(self, disk_path):
        if self.key.enc_key is not None:
            return encrypt_path(disk_path, self.key.enc_key)
        return disk_path

    def logical_main(self, wire_main):
        if self.key.enc_key is not None:
            return decrypt_manifest_main(wire_main, self.key.enc_key)
        return wire_main

    def disk_paths(self):
        return {self.disk_path(path) for path in self.records.keys() | self.partials.keys()}

    def _live_disk_paths(self, records):
        live = []
        for record in records.values():
            logical = self.logical_main(record.entry[b"main"])
            if logical[b"state"] == 1:
                live.append(tuple(logical[b"path"]))
        return live

    def _preserve_wire_path(self, disk_path, live_paths, volume):
        mapped = []
        for depth, part in enumerate(disk_path):
            prefix = tuple(mapped)
            if any(len(path) > depth and path[:depth] == prefix and path[depth] == part for path in live_paths):
                mapped.append(part)
                continue
            preserved = next((
                path[depth] for path in live_paths
                if len(path) > depth and path[:depth] == prefix and volume.normalization_only(path[depth], part)
            ), None)
            mapped.append(part if preserved is None else preserved)
        return tuple(mapped)

    def _actual_disk_path(self, root, disk_path, volume):
        current = root
        actual = []
        for part in disk_path:
            name = actual_name(current, part, volume)
            if name is None:
                return None
            actual.append(name)
            current = current / os.fsdecode(name)
        return tuple(actual)

    def _equivalent_live(self, disk_path, live_paths, volume):
        for candidate in live_paths:
            if (len(candidate) == len(disk_path) and candidate != disk_path
                    and all(volume.equivalent(left, right) for left, right in zip(candidate, disk_path))
                    and any(not volume.normalization_only(left, right) for left, right in zip(candidate, disk_path))):
                return candidate
        return None

    def _classify_equivalent(self, root, disk_path, live_paths, volume, *, live=True, remote_live=None):
        actual = self._actual_disk_path(root, disk_path, volume)
        if actual is None or actual == disk_path:
            return None, None, actual
        existing = self._equivalent_live(disk_path, live_paths, volume) or actual
        remote_existing_live = remote_live is None or any(
            path != disk_path and (
                path == existing or (
                    len(path) == len(existing)
                    and all(volume.equivalent(left, right) for left, right in zip(path, existing))
                )
            )
            for path in remote_live
        )
        local_existing_live = existing in live_paths
        if live and local_existing_live and remote_live is None and existing != disk_path:
            return "defer", existing, actual
        if live and local_existing_live and remote_existing_live and existing != disk_path:
            return "conflict", existing, actual
        if live and not all(volume.normalization_only(left, right) for left, right in zip(actual, disk_path)):
            return "rename", existing, actual
        return None, existing, actual

    def remember_public(self, public):
        if self.key.verify_public(public):
            with self.lock:
                if self.public is None:
                    self.store.set_setting(f"public:{self.config.id}", public.hex())
                    self.public = public
                    self.notify_sync()

    def sign(self, main):
        if isinstance(self.key, AdvancedKey):
            main = {**main, b"user": self.key.user}
        entry = {b"main": main, b"sig": self.key.sign_manifest(main)}
        if main[b"state"] == 1 and main.get(b"npieces"):
            entry[b"have"] = main[b"npieces"]
        return entry

    def local_version(self, path, status, previous, *, deletion=False, kind=None, payload=None):
        old = self.logical_main(previous.entry[b"main"]) if previous else {}
        now = int(time.time())
        version = max(now, old.get(b"time", 0) + 1) if old else max(1, int(status.st_mtime))
        if isinstance(self.key, AdvancedKey):
            version = max(version, self.key.write_since or 0)
        counter = old.get(b"otime", 0) + 1 if old.get(b"owner") == self.peer_id else 1
        if deletion:
            return {**old, b"state": 2, b"time": version, b"otime": counter, b"owner": self.peer_id}
        if kind == "symlink":
            return {
                b"path": list(path), b"type": 3, b"state": 1, b"link": payload,
                b"time": version, b"otime": counter, b"owner": self.peer_id, b"write_times": 1,
            }
        if kind == "xattr":
            return {
                b"path": list(path), b"type": 5, b"state": 1, b"size": len(payload),
                b"time": version, b"otime": counter, b"owner": self.peer_id,
            }
        directory = kind == "dir" if kind is not None else stat.S_ISDIR(status.st_mode)
        previous_write = old.get(b"write_times")
        if (
            old
            and old.get(b"state") == 1
            and old.get(b"owner") == self.peer_id
            and type(previous_write) is int
            and 1 <= previous_write <= 3
        ):
            write_times = (previous_write % 3) + 1
        else:
            write_times = 1
        main = {b"path": list(path), b"type": 2 if directory else 1, b"state": 1,
                b"perm": stat.S_IMODE(status.st_mode) & 0o777, b"mtime": int(status.st_mtime),
                b"time": version, b"otime": counter, b"owner": self.peer_id, b"write_times": write_times}
        if not directory:
            main[b"size"] = status.st_size
        if (acl := publication_acl(status, self.posix_fs_acl_mode)) is not None:
            main[b"acl"] = [acl]
        return main

    def _directory_owner_changed(self, previous, status):
        # Directory timestamps also change on child writes. Only our own
        # signed IDs are known to refer to local accounts.
        if not self.posix_fs_acl_mode:
            return False
        logical = self.logical_main(previous.entry[b"main"])
        if logical.get(b"owner") != self.peer_id:
            return False
        try:
            prior = resolve_acl(logical, 1)
        except ValueError:
            return False
        return prior is not None and prior != (status.st_uid, status.st_gid)

    def _rebase_root_device(self, config, expected, identity):
        """Caller holds the folder lock. Prepare memory before committing disk."""
        mapping = expected.renumbering(identity)
        if not mapping:
            return
        if root_identity(Path(config.path)) != identity:
            raise OSError(ROOT_UNAVAILABLE)
        records = {
            path: FileRecord(record.entry, rebase_fingerprint(record.stamp, *mapping), record.info)
            for path, record in self.records.items()
        }
        baselines = [
            (cache, rebase_fingerprint(cache.baseline, *mapping, partial=True))
            for cache in self.partials.values()
        ]
        self.store.bind_root_identity(config.id, identity)
        self.records = records
        for cache, baseline in baselines:
            cache.baseline = baseline
        self.present = None

    def scan(self, watch=None):
        with self.lock:
            config, records, partials = self.config, self.records, self.partials
        if config.path is None or config.paused:
            return
        root = Path(config.path)
        identity = expected = None
        if self.key.signer is not None or not config.service:
            identity = root_identity(root)
            expected = self.store.root_identity(config.id)
            if expected is not None and not expected.accepts(identity):
                raise OSError(ROOT_UNAVAILABLE)
            if expected is not None and expected.renumbering(identity):
                with self.lock:
                    if self.config != config or self.records is not records or self.partials is not partials:
                        return
                    self._rebase_root_device(config, expected, identity)
                    records, partials = self.records, self.partials
                    expected = identity
        if watch is not None:
            watch(root)
            if not self.key.is_ciphertext_only:
                watch(root / ".sync", metadata=True)
        if self.key.is_ciphertext_only:
            rules = IgnoreRules()
            stream_rules = StreamRules()
        else:
            try:
                rules = IgnoreRules.read(root)
            except (OSError, ValueError):
                with self.lock:
                    if self.config == config:
                        self.ignore = None
                raise
            stream_rules = StreamRules.read(root) if self.sync_extended_attributes else StreamRules()
        with self.lock:
            if self.config != config:
                return
            if self.ignore is None or self.ignore.rules != rules.rules or self.streams.rules != stream_rules.rules:
                self.notify_sync()
            self.ignore = rules
            self.streams = stream_rules
        markers = {}
        volume = self.volume()
        present_disk = observe(
            root, rules, watch,
            ignore_symlinks=True if self.key.is_ciphertext_only else self.ignore_symlinks,
            stream_rules=stream_rules, legacy_placeholders=config.legacy_placeholders, markers=markers,
            volume=volume,
        )
        live_paths = self._live_disk_paths(records)
        observed_disk = present_disk
        present_disk = {}
        actual_paths = {}
        for path, value in observed_disk.items():
            mapped = self._preserve_wire_path(path, live_paths, volume)
            present_disk[mapped] = value
            actual_paths[mapped] = path
        changes = {}
        enc_key = self.key.enc_key
        hash_fn = self.key.hash_fn
        digest_size = self.key.digest_size
        if identity is not None:
            if root_identity(root) != identity:
                raise OSError(ROOT_UNAVAILABLE)
            if expected is None and any(record.stamp for record in records.values()):
                # Before binding a legacy volume, require a path whose saved
                # device and inode still match on the root filesystem.
                if not any(
                    kind != "xattr" and status.st_dev == identity.pair[0]
                    and (record := records.get(self.wire_path(path))) is not None
                    and record.stamp and record.stamp[:2] == (status.st_dev, status.st_ino)
                    for path, (kind, status, _, _) in present_disk.items()
                ):
                    raise OSError(ROOT_UNAVAILABLE)
        if self.key.signer is not None:
            for disk_p, (kind, status, stamp, payload) in present_disk.items():
                wire_p = self.wire_path(disk_p)
                previous = records.get(wire_p)
                if previous and previous.stamp == stamp and self.entry_is_authorized(previous.entry):
                    if kind != "dir" or not self._directory_owner_changed(previous, status):
                        continue
                cached = partials.get(wire_p)
                # An imported, verified predecessor is not a new local edit.
                if cached is not None and cached.baseline == stamp:
                    continue
                main = self.local_version(disk_p, status, partials.get(wire_p, previous), kind=kind, payload=payload)
                info = None
                if kind == "file" and main.get(b"size", 0):
                    try:
                        with open_source(root, actual_paths.get(disk_p, disk_p)) as file:
                            src = FileSource(file, stamp)
                            if enc_key is not None:
                                info = encrypt_piece_metadata(src.read_at, src.size, piece_length(src.size), enc_key)
                                content_hash = encrypted_meta_hash(info)
                            else:
                                info = src.metadata(hash_fn=hash_fn)
                                content_hash = hash_fn(info[b"pieces"])
                    except PermissionError:
                        # The entry was observed, but its contents cannot be read.
                        # Keep its existing signed record and scan other files.
                        continue
                    main.update({b"hash": content_hash, b"npieces": len(info[b"pieces"]) // digest_size})
                elif kind == "xattr" and payload:
                    plen = piece_length(len(payload))
                    if enc_key is not None:
                        info = encrypt_piece_metadata(lambda o, s, p=payload: p[o:o + s], len(payload), plen, enc_key)
                        content_hash = encrypted_meta_hash(info)
                    else:
                        info = piece_metadata(lambda o, s, p=payload: p[o:o + s], len(payload), plen, hash_fn=hash_fn)
                        content_hash = hash_fn(info[b"pieces"])
                    main.update({b"hash": content_hash, b"npieces": len(info[b"pieces"]) // digest_size})
                    if previous and self.entry_is_authorized(previous.entry):
                        old = self.logical_main(previous.entry[b"main"])
                        if (old.get(b"type"), old.get(b"state"), old.get(b"size"), old.get(b"hash")) == (
                            5, 1, len(payload), content_hash
                        ):
                            # Normalize legacy fingerprints without signing an unchanged value again.
                            changes[wire_p] = FileRecord(previous.entry, stamp, previous.info)
                            continue
                wire_main = encrypt_manifest_main(main, enc_key) if enc_key is not None else main
                changes[wire_p] = FileRecord(self.sign(wire_main), stamp, info)
            for wire_p, previous in records.items():
                old_main = self.logical_main(previous.entry[b"main"])
                disk_p = tuple(old_main[b"path"])
                old_type = old_main[b"type"]
                if disk_p in present_disk or previous.stamp is None or old_main[b"state"] != 1:
                    continue
                if old_type == 3 and self.ignore_symlinks:
                    continue
                if volume.windows_names and volume.unrepresentable_path(
                    disk_p[:-1] if old_type == 5 else disk_p
                ):
                    continue  # An unsupported name is not evidence of deletion.
                if old_type == 5:
                    if (previous.stamp[:1] != (b"xattr",) or not self.sync_extended_attributes
                            or not stream_rules.includes(disk_p[-1]) or not self.visible_entry(disk_p, 5)):
                        continue
                    parent_target = destination(root, disk_p[:-1])
                    try:
                        parent_status = parent_target.lstat()
                    except (FileNotFoundError, NotADirectoryError):
                        pass
                    else:
                        if stat.S_ISREG(parent_status.st_mode) and not confirms_xattr_absence(
                            root, disk_p[:-1], disk_p[-1]
                        ):
                            continue
                    main = self.local_version(disk_p, None, partials.get(wire_p, previous), deletion=True)
                    wire_main = encrypt_manifest_main(main, enc_key) if enc_key is not None else main
                    changes[wire_p] = FileRecord(self.sign(wire_main))
                    continue
                if not self.visible(disk_p):
                    continue
                if self.wire_path(disk_p) in self.name_conflicts or disk_p in self.name_conflicts:
                    continue
                parent_replaced = any(
                    parent in present_disk and present_disk[parent][0] in ("file", "symlink")
                    for parent in (disk_p[:depth] for depth in range(1, len(disk_p)))
                )
                actual = self._actual_disk_path(root, disk_p, volume)
                if not parent_replaced and actual is not None:
                    if actual == disk_p or all(
                        volume.normalization_only(left, right) for left, right in zip(actual, disk_p)
                    ):
                        continue
                    if (self._equivalent_live(disk_p, live_paths, volume) is not None
                            and any(
                                present != disk_p and len(present) == len(disk_p)
                                and all(volume.equivalent(left, right) for left, right in zip(present, disk_p))
                                for present in present_disk
                            )):
                        continue
                elif not parent_replaced and disk_stamp(destination(root, disk_p)) is not None and actual is None:
                    continue
                main = self.local_version(disk_p, None, partials.get(wire_p, previous), deletion=True)
                wire_main = encrypt_manifest_main(main, enc_key) if enc_key is not None else main
                changes[wire_p] = FileRecord(self.sign(wire_main))
        with self.lock:
            if self.config == config and self.records is records and self.partials is partials:
                if identity is not None:
                    if root_identity(root) != identity:
                        raise OSError(ROOT_UNAVAILABLE)
                    if expected != identity or (identity.marker is None and not config.service
                                                and is_numeric_folder_id(config.id)):
                        identity = ensure_root_marker(root, identity, self.key.share, config.id)
                        self.store.bind_root_identity(config.id, identity)
                present = {self.wire_path(dp): stamp for dp, (_, _, stamp, _) in present_disk.items()}
                if self.key.is_ciphertext_only:
                    # The reserved sidecar directory is not part of the share's
                    # ordinary scan. Only observe signed type-5 records here.
                    for wire, record in records.items():
                        main = record.entry[b"main"]
                        if main[b"type"] == 5 and main[b"state"] == 1:
                            observed = self._ciphertext_stream_stamp(root, wire)
                            if observed is not None:
                                present[wire] = observed
                if self.present != present:
                    self.notify_sync()
                self.present = present
                self.commit(changes)
                if self.key.is_ciphertext_only:
                    # Reconstruct the warning from signed index entries after
                    # restart, even if the original writer is offline.
                    for path, record in self.records.items():
                        if record.entry[b"main"][b"state"] == 1:
                            message = volume.encrypted_name_error(path)
                            if message:
                                self.name_conflicts[path] = message
                if volume.windows_names:
                    for record in self.records.values():
                        logical = self.logical_main(record.entry[b"main"])
                        if logical[b"state"] == 1 and logical[b"type"] != 5:
                            disk_path = tuple(logical[b"path"])
                            message = volume.unrepresentable_message(disk_path)
                            if message:
                                self.name_conflicts[disk_path] = message
                if self.name_conflicts:
                    self.error = next(iter(self.name_conflicts.values()))
                if self._placeholders_enabled() or markers:
                    desired = {}
                    if self._placeholders_enabled():
                        for wire_path, record in self.records.items():
                            path = self._placeholder_for(root, wire_path, record)
                            if path is not None:
                                desired[path] = None
                    for path, tag in markers.items():
                        if tag in self.marker_tags and path not in desired:
                            remove_marker(root, path, tag)
                    for path in desired:
                        if path not in markers:
                            create_marker(root, path, self.marker_tag)

        if self.key.is_ciphertext_only:
            self.publish_recovery()

    def publish_recovery(self):
        from .portable_recovery import publish, wire_source
        with self.lock:
            config, records, public = self.config, self.records, self.public
            if not config.path:
                return
            root = Path(config.path)
            try:
                identity = root_identity(root)
                expected = self.store.root_identity(config.id)
                if expected is not None and not expected.accepts(identity):
                    raise OSError(ROOT_UNAVAILABLE)
                if expected is not None and expected.renumbering(identity):
                    self._rebase_root_device(config, expected, identity)
                    records = self.records
                    expected = identity
                if expected is None:
                    # A populated legacy replica must prove it is still on
                    # the observed filesystem before binding its root.
                    live = [(path, record) for path, record in records.items()
                            if record.entry[b"main"][b"state"] == 1 and record.stamp]
                    witness = not records
                    for path, record in live:
                        main = record.entry[b"main"]
                        source_path = wire_source(path, main)
                        try:
                            if main[b"type"] == 2:
                                with open_directory(root, source_path) as directory:
                                    status = os.fstat(directory)
                            else:
                                with open_source(root, source_path) as source:
                                    status = os.fstat(source.fileno())
                        except (OSError, ValueError):
                            continue
                        if status.st_dev == identity.pair[0] and (status.st_dev, status.st_ino) == record.stamp[:2]:
                            witness = True
                            break
                    if not witness or root_identity(root) != identity:
                        raise OSError(ROOT_UNAVAILABLE)
                if expected != identity or (identity.marker is None and not config.service
                                                and is_numeric_folder_id(config.id)):
                    if root_identity(root) != identity:
                        raise OSError(ROOT_UNAVAILABLE)
                    identity = ensure_root_marker(root, identity, self.key.share, config.id)
                    self.store.bind_root_identity(config.id, identity)
                if (not public or not records or self.partials
                        or (self._published_recovery_records is not None
                            and self._published_recovery_records[0] == root
                            and self._published_recovery_records[1] is records)
                        or any(record.entry[b"main"][b"state"] == 1 and record.stamp is None
                               for record in records.values())):
                    return
                publish(root, self.key, public,
                        [(path, record.entry, record.info) for path, record in records.items()],
                        expected_identity=identity)
            except (OSError, ValueError, KeyError, TypeError) as error:
                log.warning("Could not publish portable F recovery generation: %s", error)
                return
            self._published_recovery_records = root, records

    def _placeholders_enabled(self):
        return (self.config.path is not None and self.config.selective and self.config.placeholders
                and not self.key.is_ciphertext_only and not self.config.service)

    def _remove_placeholder(self, root, wire_path):
        disk_p = self.disk_path(wire_path)
        if self.volume().unrepresentable_path(disk_p):
            return
        remove_marker(root, marker_path(disk_p), *self.marker_tags)

    def _placeholder_for(self, root, wire_path, record):
        main = self.logical_main(record.entry[b"main"])
        if record.stamp is not None or main[b"state"] != 1 or main[b"type"] != 1:
            return None
        disk_path = tuple(main[b"path"])
        if self.volume().unrepresentable_path(disk_path):
            return None
        path = marker_path(disk_path)
        if not self.visible(disk_path) or not is_sync_path(path):
            return None
        real = self.records.get(self.wire_path(path))
        if real is not None and real.entry[b"main"][b"state"] == 1:
            return None
        try:
            if disk_stamp(destination(root, disk_path)) is None:
                return path
        except (OSError, ValueError):
            pass
        return None

    def commit(self, changes, *, config=None):
        if changes:
            finished = []
            for path, record in changes.items():
                cached = self.partials.get(path)
                if cached is not None and (not self.entry_is_authorized(cached.entry) or
                                           newer(record.entry, cached.entry, hash_fn=self.key.hash_fn) or
                                           record.stamp is not None and record.entry[b"sig"] == cached.entry[b"sig"]):
                    finished.append(path)
            self.store.put_files(self.config.id, changes, finished=finished, config=config)
            if config is not None:
                self.config = config
            self.records = {**self.records, **changes}
            self.notify_sync()
            for path in finished:
                self.partials.pop(path).discard()
            if self._placeholders_enabled():
                root = Path(self.config.path)
                for wire_path, record in changes.items():
                    path = self._placeholder_for(root, wire_path, record)
                    if path is not None:
                        create_marker(root, path, self.marker_tag)
                    else:
                        self._remove_placeholder(root, wire_path)

    def remove_selected_file(self, path, config):
        # This is an explicit signed deletion, never a selective eviction.
        # A complete observed file is required; do not infer a deletion from
        # a placeholder, an unfinished download or an inaccessible mount.
        root = Path(self.config.path)
        expected = self.store.root_identity(self.config.id)
        identity = root_identity(root)
        wire = self.wire_path(path)
        previous = self.records.get(wire)
        if (expected is None or not expected.accepts(identity)
                or not self.visible(path) or IgnoreRules.read(root).excludes(path)
                or previous is None or previous.stamp is None
                or wire in self.partials):
            raise ValueError("Removal requires a complete observed file")
        logical = self.logical_main(previous.entry[b"main"])
        if logical[b"state"] != 1 or logical[b"type"] != 1:
            raise ValueError("Removal requires a complete observed regular file")
        with open_directory(root, path[:-1]) as parent:
            def matches():
                status = os.stat(path[-1], dir_fd=parent, follow_symlinks=False)
                return stat.S_ISREG(status.st_mode) and file_fingerprint(status) == previous.stamp

            if not matches():
                raise ValueError("Selected file changed before removal")
            main = self.local_version(path, None, previous, deletion=True)
            if self.key.enc_key is not None:
                main = encrypt_manifest_main(main, self.key.enc_key)
            record = FileRecord(self.sign(main))
            if self.config.deletetotrash:
                self.archive_file(root, path, previous.stamp, "delete")
            if root_identity(root) != identity or not matches():
                raise ValueError("Selected file changed before removal")
            # Match Rust's same-directory hidden eviction backup. Keep the
            # original bytes until the signed record and selection are durable.
            backup = f".rustle-sync-{secrets.token_hex(12)}.evicted"
            os.rename(path[-1], backup, src_dir_fd=parent, dst_dir_fd=parent)
            try:
                staged = os.stat(backup, dir_fd=parent, follow_symlinks=False)
                # Renaming may update ctime; every other file fingerprint
                # field must still match the observed version.
                if (not stat.S_ISREG(staged.st_mode)
                        or file_fingerprint(staged)[:-1] != previous.stamp[:-1]
                        or root_identity(root) != identity):
                    raise ValueError("Selected file changed during removal")
                os.fsync(parent)
                self.commit({wire: record}, config=config)
            except Exception:
                if self.records.get(wire) is not record:
                    # Never replace a file recreated concurrently. If restore
                    # fails, leave the hidden backup intact for recovery.
                    try:
                        os.link(backup, path[-1], src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                        os.unlink(backup, dir_fd=parent)
                        os.fsync(parent)
                    except OSError:
                        log.warning("Unable to restore staged removal; backup retained")
                    raise
                # The database commit succeeded; a post-commit marker cleanup
                # failure is not a rejected deletion.
                log.warning("Post-commit removal cleanup failed")
            try:
                if file_fingerprint(os.stat(backup, dir_fd=parent, follow_symlinks=False)) != file_fingerprint(staged):
                    log.warning("Staged file changed during removal; backup retained")
                else:
                    os.unlink(backup, dir_fd=parent)
                    os.fsync(parent)
            except OSError:
                log.warning("Unable to clean up committed removal backup")

    def visible(self, path):
        if self.config.legacy_placeholders and any(part.endswith(SUFFIX) for part in path):
            return False
        if self.key.is_ciphertext_only:
            return is_sync_path(path) and not any(self.volume().reserved_alias(part) for part in path)
        rules = self.ignore
        volume = self.volume()
        return (rules is not None and is_sync_path(path) and not rules.excludes(path)
                and not any(volume.reserved_alias(part) for part in path))

    def visible_entry(self, path, entry_type=1):
        if entry_type == 5:
            return len(path) >= 2 and is_sync_path(path) and self.visible(path[:-1])
        return self.visible(path)

    def entry_is_authorized(self, entry):
        return not isinstance(self.key, AdvancedKey) or (
            not self.key.revoked and self.key.manifest_key(entry[b"sig"], entry[b"main"]) is not None
        )

    def verify_bound_root(self):
        """Do not advertise or apply remote state while a bound root is unavailable.
        A device renumber must first be committed by the normal scan/rebase.
        """
        config = self.config
        if not config.path or config.service:
            return None
        expected = self.store.root_identity(config.id)
        if expected is None:
            return None
        current = root_identity(Path(config.path))
        if self.config != config or current.pair != expected.pair or not expected.accepts(current):
            raise OSError(ROOT_UNAVAILABLE)
        return current

    def tree(self, *, allow_upload=True):
        with self.lock:
            self.verify_bound_root()
            entries = {}
            unselected = set()
            config = self.config
            selected, excluded = set(config.selected), set(config.excluded)
            for wire_p, record in self.records.items():
                if not self.entry_is_authorized(record.entry):
                    continue
                entry = dict(record.entry)
                main = entry[b"main"]
                logical = self.logical_main(main)
                disk_p = tuple(logical[b"path"])
                entry_type = logical[b"type"]
                if not self.visible_entry(disk_p, entry_type):
                    continue
                if entry_type == 3 and not self.key.is_ciphertext_only and self.ignore_symlinks:
                    continue
                if entry_type == 5 and not self.key.is_ciphertext_only and (
                    not self.sync_extended_attributes or not self.streams.includes(disk_p[-1])
                ):
                    continue
                if main[b"state"] == 1 and main[b"type"] in (1, 5):
                    if main.get(b"npieces"):
                        available = allow_upload and record.stamp is not None and record.info is not None and (
                            self.present is not None and self.present.get(wire_p) == record.stamp
                        )
                        entry[b"have"] = main[b"npieces"] if available else 0
                    if not self.wanted(config, disk_p, selected=selected, excluded=excluded):
                        unselected.add(wire_p)
                entries[wire_p] = entry
            partials = {}
            for wire_p, cached in self.partials.items():
                disk_p = self.disk_path(wire_p)
                if not self.visible(disk_p) or not self.entry_is_authorized(cached.entry):
                    continue
                wanted = self.wanted(config, disk_p, selected=selected, excluded=excluded)
                pieces = cached.available() if allow_upload and wanted else frozenset()
                entries[wire_p] = {**cached.entry, b"have": len(pieces)}
                if wanted:
                    unselected.discard(wire_p)
                else:
                    unselected.add(wire_p)
                if pieces:
                    partials[wire_p] = pieces
        return Tree(entries, partials, unselected=unselected,
                    hash_fn=self.key.hash_fn, digest_size=self.key.digest_size)

    def _piece_cache(self, config, entry, info, *, baseline=None, on_verified=None):
        if not config.path:
            raise OSError("Disconnected share has no piece cache")
        return PieceCache(
            Path(config.path), entry, info,
            encrypted=self.key.encrypted, hash_fn=self.key.hash_fn,
            digest_size=self.key.digest_size, baseline=baseline, on_verified=on_verified,
            store=self.store, folder=config.id, disk_path=self.disk_path(tuple(entry[b"main"][b"path"])),
            enc_key=self.key.enc_key, legacy_placeholder=config.legacy_placeholders,
        )

    def open_piece_cache(self, config, entry, info):
        wire_p = tuple(entry[b"main"][b"path"])
        disk_p = self.disk_path(wire_p)
        with self.lock:
            if (self.config != config or not self.visible(disk_p) or not self.wanted(config, disk_p)
                    or not self.remote_wins(entry)):
                raise OSError("Folder or file changed while opening the piece cache")
            previous = self.partials.get(wire_p)
            same_version = previous is not None and previous.entry[b"sig"] == entry[b"sig"]
            if same_version:
                try:
                    previous.check_source(info)
                except SourceMetadataMismatch:
                    if not previous.retire_unverified():
                        raise
                else:
                    publish = previous.on_verified
                    if publish is not None and previous.available():
                        publish(previous)
                    return previous
            baseline = previous.baseline if previous is not None else None

            def persist_verified(cache):
                with self.lock:
                    if self.partials.get(wire_p) is cache and cache.on_verified is not None:
                        self.store.put_partial_file(config.id, cache.entry, cache.info, baseline=cache.baseline)
                        cache.on_verified = None
                        self.notify_sync()

            if previous is not None and not same_version:
                # Both generations have the same raw filename: retire the old
                # owner before opening or publishing the new cache.
                previous.discard()
            cached = self._piece_cache(config, entry, info, baseline=baseline, on_verified=persist_verified)
            self.partials = {**self.partials, wire_p: cached}
            if cached.available():
                persist_verified(cached)
            return cached

    def finish_cached(self):
        with self.lock:
            pending = tuple(self.partials.values())
        for cached in pending:
            if not self.entry_is_authorized(cached.entry) or len(cached.available()) != cached.count:
                continue
            logical = self.logical_main(cached.entry[b"main"])
            disk_p = tuple(logical[b"path"])

            def install(root, check_install, c=cached, dp=disk_p, lm=logical):
                c.install(
                    root, before_replace=check_install, preserve_metadata=True,
                    enc_key=self.key.enc_key, disk_path=dp, logical_main=lm,
                    owner=resolve_acl(lm, self.posix_fs_acl_mode),
                )
                return c.info

            if self.apply({**cached.entry, b"have": cached.count}, install):
                with self.lock:
                    self.last_sync = int(time.time())

    @contextmanager
    def source(self, path, signature):
        with self.lock:
            config = self.config
            self.verify_bound_root()
            record = self.records.get(path)
            logical = self.logical_main(record.entry[b"main"]) if record is not None else None
            disk_p = tuple(logical[b"path"]) if logical is not None else self.disk_path(path)
            entry_type = logical[b"type"] if logical is not None else 1
            if config.path is None or config.paused or not self.visible_entry(disk_p, entry_type):
                raise ValueError("Requested signed file is unavailable")
            if self._windows_names_enabled():
                volume = self.volume()
                path_for_io = (disk_p[:-1] if entry_type == 5 and not self.key.is_ciphertext_only
                               else (ciphertext_stream_path(path) if entry_type == 5 else disk_p))
                if volume.unrepresentable_path(path_for_io):
                    raise ValueError("Requested signed file is unavailable")
            cached = self.partials.get(path)
            if cached is not None and cached.entry[b"sig"] == signature and self.wanted(config, disk_p):
                pieces = cached.available()
            else:
                pieces = frozenset()
            streams = self.streams
        if pieces:
            yield cached, cached.info, pieces if len(pieces) < cached.count else None
            return
        if record is None or record.entry[b"sig"] != signature or record.stamp is None or record.info is None:
            raise ValueError("Requested signed file is unavailable")
        if entry_type == 5 and not self.key.is_ciphertext_only:
            if not self.sync_extended_attributes or not streams.includes(disk_p[-1]):
                raise ValueError("Extended attribute is not enabled for upload")
            parent_target = destination(Path(config.path), disk_p[:-1])
            if parent_target.is_symlink() or not parent_target.is_file():
                raise ValueError("Extended attribute parent file is unavailable")
            data = read_xattr(parent_target, disk_p[-1])
            if data is None or sha(data) != record.stamp[3]:
                raise OSError("Extended attribute changed before transfer")
            if self.key.enc_key is not None:
                data = encrypt_file_data(data, record.info, self.key.enc_key)
            yield data, record.info, None
            return
        source_path = ciphertext_stream_path(path) if entry_type == 5 else disk_p
        with open_source(Path(config.path), source_path) as file:
            src = FileSource(file, record.stamp)
            if self.key.enc_key is not None:
                src = EncryptedFileSource(src, self.key.enc_key, record.info)
            yield src, record.info, None

    @staticmethod
    def wanted(config, path, *, selected=None, excluded=None):
        if not config.selective:
            return True
        selected = config.selected if selected is None else selected
        excluded = config.excluded if excluded is None else excluded
        # Longer component-aligned matches are more specific. Keep an
        # exact tie excluded, matching the Rust daemon. Snapshot callers
        # supply sets to avoid scanning every selected name per entry.
        parts = [os.fsdecode(part) for part in path]
        for length in range(len(parts), 0, -1):
            prefix = "/".join(parts[:length])
            if prefix in excluded:
                return False
            if prefix in selected:
                return True
        return False

    def remote_wins(self, entry):
        path = tuple(entry[b"main"][b"path"])
        disk_p = self.disk_path(path)
        with self.lock:
            if not self.entry_is_authorized(entry):
                return False
            logical = self.logical_main(entry[b"main"])
            if logical[b"state"] == 1 and (path in self.name_conflicts or disk_p in self.name_conflicts):
                # An impossible destination name cannot be materialized, but
                # a genuinely newer signed record must still replace it.
                permanent = ((logical[b"type"] != 5 and self._windows_names_enabled()
                              and self.volume().unrepresentable_path(disk_p))
                             or (self.key.is_ciphertext_only and self.volume().encrypted_name_error(disk_p)))
                previous = self.records.get(path)
                if not permanent or previous is None or previous.entry[b"sig"] == entry[b"sig"]:
                    return False
            cached = self.partials.get(path)
            if (cached is not None and self.entry_is_authorized(cached.entry)
                    and cached.entry[b"sig"] != entry[b"sig"]
                    and not newer(entry, cached.entry, hash_fn=self.key.hash_fn)):
                return False
            record = self.records.get(path)
            if record is None or not self.entry_is_authorized(record.entry):
                return True
            if record.entry[b"sig"] == entry[b"sig"]:
                if (logical[b"type"] != 5 and self._windows_names_enabled()
                        and self.volume().unrepresentable_path(disk_p)):
                    return logical[b"state"] == 1  # Restore the conflict without local path I/O.
                return entry[b"main"][b"state"] == 1 and (
                    self.present is not None and self.present.get(path) != record.stamp
                    or record.stamp is None and self.wanted(self.config, disk_p)
                )
            return newer(entry, record.entry, hash_fn=self.key.hash_fn)

    def can_download(self, entry, *, snapshot=False, remote_live=None):
        """Return eligible config and root, optionally pinning the file's local fingerprint."""
        main = entry[b"main"]
        wire_p = tuple(main[b"path"])
        logical = self.logical_main(main)
        disk_p = tuple(logical[b"path"])
        if logical[b"state"] != 1 or logical[b"type"] != 1 or logical.get(b"size", 0) <= 0:
            return None
        with self.lock:
            config = self.config
            if (config.path is None or config.paused or not self.visible(disk_p)
                    or not self.remote_wins(entry)):
                return None
            volume = self.volume()
            limit_error = self.key.is_ciphertext_only and volume.encrypted_name_error(disk_p)
            name_error = limit_error or volume.unrepresentable_message(disk_p)
            if not (volume.windows_names and name_error) and not self.wanted(config, disk_p):
                return None
            if name_error:
                self.name_conflicts[disk_p] = name_error
                self.error = self.name_conflicts[disk_p]
                self.commit({wire_p: FileRecord(entry)})
                return None
            live_paths = self._live_disk_paths(self.records)
            kind, existing, actual = self._classify_equivalent(
                Path(config.path), disk_p, live_paths, volume, live=True, remote_live=remote_live,
            )
            if kind == "defer":
                return None
            if kind == "conflict":
                self.name_conflicts[disk_p] = conflict_message(disk_p, existing)
                self.error = self.name_conflicts[disk_p]
                self.commit({wire_p: FileRecord(entry)})
                return None
            actual_wire = self.wire_path(actual) if kind == "rename" and actual is not None else wire_p
            previous = self.records.get(actual_wire) or self.records.get(wire_p)
            root = Path(config.path)
            target = destination(root, disk_p)
            if logical[b"state"] == 1:
                remove_marker(root, disk_p, *self.marker_tags)
            expected = disk_stamp(target)
            expected_present = (self.present or {}).get(actual_wire)
            if self.key.signer is not None and expected != expected_present:
                if not (kind == "rename" and expected is None):
                    return None
            is_reg_or_link = target.is_symlink() or target.is_file()
            imported = self.partials.get(wire_p)
            baseline = imported.baseline if imported is not None else None
            if baseline is not None and expected != baseline:
                return None
            if expected == () or self.key.signer is None and not config.override and expected is not None and (
                previous is None and is_reg_or_link and baseline is None
                or previous is not None and previous.stamp != expected
            ):
                return None
            if not target.is_symlink() and target.is_dir() and any(target.iterdir()):
                return None
            return (config, root, expected) if snapshot else (config, root)

    def restore_indexed_parent_mtime(self, path):
        """Restore the signed timestamp after applying a child on a read-only share."""
        parent = path[:-1]
        if not parent or self.key.signer is not None:
            return
        with self.lock:
            config = self.config
            record = self.records.get(self.wire_path(parent))
            if config.path is None or record is None or record.stamp is None:
                return
            logical = self.logical_main(record.entry[b"main"])
            mtime = directory_mtime(logical)
            if logical[b"type"] != 2 or logical[b"state"] != 1 or mtime is None or mtime < 0:
                return
            with open_directory(Path(config.path), parent) as fd:
                actual = os.fstat(fd)
                if (record.stamp[:2] == (actual.st_dev, actual.st_ino)
                        and actual.st_mtime_ns != mtime * 10**9):
                    os.utime(fd, ns=(actual.st_atime_ns, mtime * 10**9))

    def archive_file(self, root, path, expected, reason):
        previous = self.records.get(self.wire_path(path))
        info = previous.info if previous is not None and previous.stamp == expected else None
        return self.archive.add(root, path, expected, reason, info)

    def restore_archive(self, root, item, expected):
        @contextmanager
        def check_install(out):
            if not self.visible(item.path) or disk_stamp(out) != expected:
                raise OSError("Destination changed during archive restore")
            if expected is not None:
                self.archive_file(root, item.path, expected, "restore")
                if disk_stamp(out) != expected:
                    raise OSError("Destination changed while archiving its current version")
            yield

        with open_source(root, (*ARCHIVE, *item.stored)) as file:
            source = FileSource(file, item.stamp)
            chunk_size = 256 * 1024
            chunks = (source.read_at(offset, min(chunk_size, source.size - offset))
                      for offset in range(0, source.size, chunk_size))
            install_chunks(root, item.path, chunks, before_replace=check_install, mode=item.mode)

    def _plan_xattr(self, entry, wire_p, disk_p):
        if self.key.is_ciphertext_only:
            return None
        parent_disk, attr_name = disk_p[:-1], disk_p[-1]
        logical = self.logical_main(entry[b"main"])
        if logical[b"state"] == 1 and logical.get(b"size", 0) > MAX_XATTR:
            return None
        with self.lock:
            config = self.config
            if (config.path is None or config.paused or not self.sync_extended_attributes
                    or self.volume().unrepresentable_path(parent_disk)
                    or not self.streams.includes(attr_name) or not self.visible_entry(disk_p, 5)
                    or not self.remote_wins(entry)):
                return None
            root = Path(config.path)
            parent_target = destination(root, parent_disk)
            try:
                parent_status = parent_target.lstat()
            except OSError:
                return None
            if not stat.S_ISREG(parent_status.st_mode):
                return None
            parent_before = file_fingerprint(parent_status)
            previous = self.records.get(wire_p)
            restoring = previous is not None and previous.entry[b"sig"] == entry[b"sig"]
            if restoring and (previous.stamp is not None or not self.wanted(config, parent_disk)
                              or not confirms_xattr_absence(root, parent_disk, attr_name)):
                return None
            return config, root, parent_target, parent_status, parent_before, previous, restoring

    @staticmethod
    def _ciphertext_stream_stamp(root, wire):
        try:
            with open_source(root, ciphertext_stream_path(wire)) as file:
                return file_fingerprint(os.fstat(file.fileno()))
        except (OSError, ValueError):
            # Missing, inaccessible or non-regular sidecars are unavailable,
            # not a reason to lose the remainder of a replica's scan.
            return None

    def _ciphertext_stream_snapshot(self, entry):
        main = entry[b"main"]
        wire = tuple(main[b"path"])
        with self.lock:
            config = self.config
            if (not config.path or config.paused or not self.visible_entry(wire, 5)
                    or not self.remote_wins(entry)
                    or (main[b"state"] == 1 and not 0 < main.get(b"size", 0) <= MAX_XATTR)):
                return None
            root = Path(config.path)
            return config, self._ciphertext_stream_stamp(root, wire), self.records.get(wire)

    def _apply_ciphertext_stream(self, entry, fetch):
        main = entry[b"main"]
        wire = tuple(main[b"path"])
        snapshot = self._ciphertext_stream_snapshot(entry)
        if snapshot is None:
            return False
        config, _, _ = snapshot
        root = Path(config.path)
        storage_path = ciphertext_stream_path(wire)
        with self.lock:
            if self._ciphertext_stream_snapshot(entry) != snapshot:
                return False
            if main[b"state"] == 2:
                try:
                    with open_directory(root, storage_path[:-1]) as fd:
                        status = os.stat(storage_path[-1], dir_fd=fd, follow_symlinks=False)
                        if not stat.S_ISREG(status.st_mode):
                            raise ValueError("Ciphertext stream is not a regular file")
                        os.unlink(storage_path[-1], dir_fd=fd)
                        os.fsync(fd)
                except FileNotFoundError:
                    pass
                record = FileRecord(entry)
            else:
                payload = fetch(root, None)
                if payload is None or self._ciphertext_stream_snapshot(entry) != snapshot:
                    return False
                value, info = payload
                if len(value) != main[b"size"]:
                    raise ValueError("Invalid ciphertext stream length")
                install_chunks(root, storage_path, (value,), mode=0o600)
                with open_directory(root, storage_path[:-1]) as fd:
                    os.fsync(fd)
                stamp = self._ciphertext_stream_stamp(root, wire)
                record = FileRecord(entry, stamp, info)
            self.commit({wire: record})
            if self.present is None:
                self.present = {}
            if record.stamp is None:
                self.present.pop(wire, None)
            else:
                self.present[wire] = record.stamp
        return True

    def xattr_download_snapshot(self, entry):
        if self.key.is_ciphertext_only:
            return self._ciphertext_stream_snapshot(entry)
        main = entry[b"main"]
        logical = self.logical_main(main)
        plan = self._plan_xattr(entry, tuple(main[b"path"]), tuple(logical[b"path"]))
        if plan is None:
            return None
        config, _, _, _, stamp, record, _ = plan
        return config, stamp, record

    def _apply_xattr(self, entry, fetch):
        main = entry[b"main"]
        wire_p = tuple(main[b"path"])
        logical = self.logical_main(main)
        disk_p = tuple(logical[b"path"])
        attr_name = disk_p[-1]
        parent_wire = wire_p[:-1]
        plan = self._plan_xattr(entry, wire_p, disk_p)
        if plan is None:
            return False
        config, root, parent_target, parent_status, parent_before, previous, restoring = plan

        info = None
        stamp = None
        if logical[b"state"] == 2:
            remove_xattr(parent_target, attr_name)
        elif entry.get(b"have", 0) > 0 and logical.get(b"size", 0) > 0:
            result = fetch(root, None)
            if result is None:
                return False
            data, info = result
            with self.lock:
                if (self.config != config or self.records.get(wire_p) is not previous
                        or disk_stamp(parent_target) != parent_before
                        or not write_xattr(parent_target, attr_name, data, create_only=restoring)):
                    return False
            stamp = (b"xattr", parent_status.st_dev, parent_status.st_ino, sha(data))
        else:
            return False

        with self.lock:
            if self.config != config:
                return False
            changes = {wire_p: FileRecord(entry, stamp, info)}
            parent_record = self.records.get(parent_wire)
            parent_after = disk_stamp(parent_target)
            if (
                parent_record is not None
                and parent_record.stamp == parent_before
                and parent_after is not None
                and len(parent_after) == 5
                and parent_after[:4] == parent_before[:4]
                and parent_after != parent_before
            ):
                changes[parent_wire] = FileRecord(parent_record.entry, parent_after, parent_record.info)
            self.commit(changes)
            if self.present is None:
                self.present = {}
            if parent_wire in changes:
                self.present[parent_wire] = parent_after
            if stamp is None:
                self.present.pop(wire_p, None)
            else:
                self.present[wire_p] = stamp
        return True

    def observe_lock(self, path, *, error=None, completed=False):
        # Only explicit OS busy errors are lock observations; ordinary
        # permission failures and advisory locks are not inferred to be busy.
        with self.lock:
            if error is not None and error.errno in (errno.EBUSY, errno.ETXTBSY):
                if len(self.locked_files) >= 1000 and path not in self.locked_files:
                    self.locked_files.pop(min(self.locked_files))
                self.locked_files[path] = error.errno
            elif completed:
                self.locked_files.pop(path, None)

    def install_error_message(self):
        with self.lock:
            return NO_CLOBBER_UNSUPPORTED if self.install_errors else ""

    def apply(self, entry, fetch, *, remote_live=None):
        try:
            self.verify_bound_root()
            applied = self._apply(entry, fetch, remote_live=remote_live)
        except OSError as error:
            if isinstance(error, NoClobberUnsupported):
                disk = self.disk_path(tuple(entry[b"main"][b"path"]))
                with self.lock:
                    if len(self.install_errors) >= 1000 and disk not in self.install_errors:
                        self.install_errors.pop()
                    self.install_errors.add(disk)
            if error.errno in (errno.EBUSY, errno.ETXTBSY):
                disk = self.disk_path(tuple(entry[b"main"][b"path"]))
                self.observe_lock(disk, error=error)
            raise
        if applied:
            with self.lock:
                if self.locked_files or self.install_errors:
                    disk = self.disk_path(tuple(entry[b"main"][b"path"]))
                    self.observe_lock(disk, completed=True)
                    self.install_errors.discard(disk)
        return applied

    def _apply(self, entry, fetch, *, remote_live=None):
        """Apply one verified remote entry, guarding against edits during transfer."""
        main = entry[b"main"]
        wire_p = tuple(main[b"path"])
        logical = self.logical_main(main)
        disk_p = tuple(logical[b"path"])
        entry_type = logical[b"type"]
        validate_metadata(logical.get(b"perm"), logical.get(b"mtime"))
        if entry_type == 5:
            if self.key.is_ciphertext_only:
                return self._apply_ciphertext_stream(entry, fetch)
            return self._apply_xattr(entry, fetch)
        if entry_type not in (1, 2, 3):
            return False
        if entry_type == 3 and self.ignore_symlinks:
            return False
        with self.lock:
            config = self.config
            if config.path is None or config.paused or not self.visible(disk_p) or not self.remote_wins(entry):
                return False
            previous = self.records.get(wire_p)
            root = Path(config.path)
            volume = self.volume()
            limit_error = self.key.is_ciphertext_only and volume.encrypted_name_error(disk_p)
            name_error = limit_error or volume.unrepresentable_message(disk_p)
            if name_error:
                if logical[b"state"] == 1:
                    self.name_conflicts[disk_p] = name_error
                    self.error = self.name_conflicts[disk_p]
                    self.commit({wire_p: FileRecord(entry)})
                    return True
                self.name_conflicts.pop(disk_p, None)
                self.error = next(iter(self.name_conflicts.values()), "")
                self.commit({wire_p: FileRecord(entry)})
                return True
            if entry_type == 3 and logical[b"state"] == 1 and not safe_share_symlink(
                root, disk_p, logical.get(b"link")
            ):
                return False
            live_paths = self._live_disk_paths(self.records)
            kind, existing, actual = self._classify_equivalent(
                root, disk_p, live_paths, volume, live=logical[b"state"] == 1, remote_live=remote_live,
            )
            if kind == "defer":
                return False
            if kind == "conflict":
                self.name_conflicts[disk_p] = conflict_message(disk_p, existing)
                self.error = self.name_conflicts[disk_p]
                self.commit({wire_p: FileRecord(entry)})
                return True
            actual_wire = self.wire_path(actual) if kind == "rename" and actual is not None else wire_p
            observed_previous = self.records.get(actual_wire) or previous
            target = destination(root, disk_p)
            if logical[b"state"] == 1:
                remove_marker(root, disk_p, *self.marker_tags)
            expected = disk_stamp(target)
            expected_present = (self.present or {}).get(actual_wire)
            if self.key.signer is not None and expected != expected_present:
                if not (kind == "rename" and expected is None):
                    return False
            is_reg_or_link = target.is_symlink() or target.is_file()
            imported = self.partials.get(wire_p)
            baseline = imported.baseline if imported is not None else None
            if baseline is not None and expected != baseline:
                return False
            if expected == () or self.key.signer is None and not config.override and expected is not None and (
                observed_previous is None and is_reg_or_link and baseline is None
                or observed_previous is not None and observed_previous.stamp != expected
            ):
                return False
            if logical[b"state"] == 1 and entry_type == 1 and not self.wanted(config, disk_p):
                self.commit({wire_p: FileRecord(entry)})
                return True
            if (logical[b"state"] == 2 or entry_type in (1, 3)) and not target.is_symlink() and target.is_dir() and any(target.iterdir()):
                return False

        @contextmanager
        def check_install(out):
            with self.lock:
                self.verify_bound_root()
                if (self.config != config or not self.visible(disk_p) or not self.remote_wins(entry)
                        or disk_stamp(out) != expected):
                    raise OSError("Folder or file changed during transfer")
                out_is_link = out.is_symlink()
                out_is_dir = not out_is_link and out.is_dir()
                out_is_reg = not out_is_link and out.is_file()
                if expected is not None and out_is_reg and config.deletetotrash:
                    self.archive_file(root, disk_p, expected, "delete" if logical[b"state"] == 2 else "replace")
                    if disk_stamp(out) != expected:
                        raise OSError("File changed while archiving its current version")
                change_type = logical[b"state"] == 1 and expected is not None and (
                    (entry_type in (1, 3) and out_is_dir)
                    or (entry_type == 2 and (out_is_reg or out_is_link))
                )
                if not change_type:
                    if kind == "rename" and actual is not None and entry_type != 2:
                        destination(root, actual).rename(destination(root, disk_p))
                    yield
                    return
                backup = out.with_name(f".rustle-sync-{secrets.token_hex(12)}.previous")
                out.rename(backup)
                try:
                    yield
                except BaseException:
                    backup.rename(out)
                    raise
                if not backup.is_symlink() and backup.is_dir():
                    backup.rmdir()
                else:
                    backup.unlink()

        info = None
        if logical[b"state"] == 2:
            actual = self._actual_disk_path(root, disk_p, self.volume())
            same_spelling = actual is not None and (
                actual == disk_p or all(
                    self.volume().normalization_only(left, right) for left, right in zip(actual, disk_p)
                )
            )
            if same_spelling:
                with check_install(target):
                    if not target.is_symlink() and target.is_dir():
                        target.rmdir()
                    else:
                        target.unlink(missing_ok=True)
        elif entry_type == 2:
            owner = resolve_acl(logical, self.posix_fs_acl_mode)
            with check_install(target):
                directory = destination(root, disk_p, create=True)
                try:
                    directory.mkdir(mode=0o700 if owner is not None else 0o777)
                    created = True
                except FileExistsError:
                    if expected is None or disk_stamp(directory) != expected:
                        raise OSError("Destination directory changed") from None
                    created = False
                try:
                    apply_metadata(directory, perm=manifest_mode(logical), mtime=directory_mtime(logical),
                                   is_dir=True, owner=owner, expected_identity=None if created else expected[:2])
                    if kind == "rename" and actual is not None:
                        destination(root, actual).rename(destination(root, disk_p))
                except BaseException:
                    if created:
                        directory.rmdir()
                    raise
        elif entry_type == 3:
            write_symlink(root, disk_p, logical[b"link"], before_replace=check_install)
        elif logical[b"size"] == 0:
            install_chunks(root, disk_p, (), before_replace=check_install,
                           perm=manifest_mode(logical, 0o644), mtime=logical.get(b"mtime"),
                           owner=resolve_acl(logical, self.posix_fs_acl_mode))
        elif entry.get(b"have", 0) > 0:
            info = fetch(root, check_install)
            if info is None:
                return False
        else:
            return False

        with self.lock:
            if self.config != config:
                return False
            stamp = None
            if logical[b"state"] == 1:
                stamp = disk_stamp(target)
            self.commit({wire_p: FileRecord(entry, stamp, info)})
            if self.present is None:
                self.present = {}
            if stamp is None:
                self.present.pop(wire_p, None)
            else:
                if kind == "rename" and actual is not None and actual_wire != wire_p:
                    self.present.pop(actual_wire, None)
                self.present[wire_p] = stamp
        diagnostic = getattr(self.store, "diagnostic_event", None)
        if diagnostic is not None and not config.service and entry_type == 1 and not self.key.is_ciphertext_only:
            path = b"/".join(disk_p).decode("utf-8", "replace")
            action = "File removed by sync" if logical[b"state"] == 2 else "File received"
            diagnostic("file", f"{action}: {path}", folder=config.id)
        return True
