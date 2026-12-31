# SPDX-License-Identifier: MPL-2.0

import errno
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unicodedata
import unittest
from unittest.mock import patch

from rustle_sync.index import Folder
from rustle_sync.protocol import StandardKey
from rustle_sync.store import FolderConfig, Store
from rustle_sync.volume import (
    CASE_INSENSITIVE, CASE_SENSITIVE, INSENSITIVE_NORMALIZING, UTF8_ONLY, VolumeBehavior, detect_volume,
    windows_component_error,
)


def nfc(name):
    return unicodedata.normalize("NFC", name).encode()


def nfd(name):
    return unicodedata.normalize("NFD", name).encode()


class VolumeNameTests(unittest.TestCase):
    def make_folder(self, work, *, volume=None):
        root = work / "share"
        root.mkdir()
        store = Store(work / "state")
        self.addCleanup(store.close)
        key = StandardKey(StandardKey.generate(version=2).key)
        config = FolderConfig("1", key.key.decode(), "share", str(root))
        store.put_folder(config)
        folder = Folder(config, store, b"P" * 20, key=key, volume=volume)
        return root, folder, store, config, key

    def live_paths(self, folder):
        return {
            path for path, record in folder.records.items()
            if folder.logical_main(record.entry[b"main"])[b"state"] == 1
        }

    def reopen(self, config, store, key, volume=None):
        return Folder(config, store, b"P" * 20, key=key, volume=volume)

    def test_unsupported_install_remains_visible_across_unrelated_success(self):
        from rustle_sync import filesystem
        from rustle_sync.http_api import folder_view

        with TemporaryDirectory() as temp:
            root, folder, *_ = self.make_folder(Path(temp), volume=CASE_SENSITIVE)
            blocked, _ = self.signed(folder, b"blocked", b"")
            other, _ = self.signed(folder, b"other", b"")
            with patch.object(filesystem, "_EXCLUSIVE_RENAME", side_effect=OSError(errno.ENOTSUP, "no rename")), \
                    patch("os.link", side_effect=OSError(errno.EPERM, "no link")):
                with self.assertRaises(filesystem.NoClobberUnsupported):
                    folder.apply(blocked, lambda *args: None)
            self.assertFalse((root / "blocked").exists())
            self.assertEqual(list(root.glob(".rustle-sync-*.tmp")), [])
            folder.error = ""  # A successful peer poll must not hide a blocked file.
            self.assertTrue(folder.apply(other, lambda *args: None))
            self.assertEqual(folder_view(folder)["error"], filesystem.NO_CLOBBER_UNSUPPORTED)
            self.assertTrue(folder.apply(blocked, lambda *args: None))
            self.assertEqual(folder_view(folder)["error"], 0)

    def test_detect_volume_matches_real_filesystem(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            detected = detect_volume(root)
            probe = root / "Aa"
            probe.write_bytes(b"x")
            listed = {os.fsencode(entry.name) for entry in os.scandir(root)}
            insensitive = (root / "aa").exists() and b"aa" not in listed
            self.assertEqual(detected.case_insensitive, insensitive)
            nfc_name, nfd_name = nfc("café"), nfd("café")
            if nfc_name != nfd_name:
                (root / os.fsdecode(nfc_name)).write_bytes(b"u")
                listed = {os.fsencode(entry.name) for entry in os.scandir(root)}
                normalizing = (root / os.fsdecode(nfd_name)).exists() and nfd_name not in listed
                self.assertEqual(detected.unicode_normalizing, normalizing)
            non_utf8 = os.path.join(os.fsencode(root), b"probe-\xff")
            try:
                fd = os.open(non_utf8, os.O_CREAT | os.O_WRONLY, 0o600)
                os.close(fd)
                os.unlink(non_utf8)
                expected_utf8_only = False
            except OSError as error:
                import errno
                expected_utf8_only = error.errno == getattr(errno, "EILSEQ", None)
            self.assertEqual(detected.utf8_only, expected_utf8_only)
            limit = os.pathconf(root, "PC_NAME_MAX")
            self.assertEqual(detected.name_max, limit if limit > 0 else None)

    def test_windows_name_vectors(self):
        fixture = Path(__file__).resolve().parents[2] / "resources/test-vectors/windows-names.json"
        vectors = json.loads(fixture.read_text(encoding="utf-8"))
        volume = VolumeBehavior(windows_names=True)
        for case in vectors["components"]:
            name = bytes.fromhex(case["hex"])
            with self.subTest(label=case["label"]):
                self.assertEqual(windows_component_error(name), case["reason"])
                self.assertEqual(volume.unrepresentable_path((b"nested", name)), case["reason"] is not None)
                self.assertFalse(CASE_SENSITIVE.unrepresentable_path((name,)))
                if case["reason"]:
                    self.assertIn("component 2", volume.unrepresentable_message((b"nested", name)))
        for case in vectors["aliases"]:
            with self.subTest(alias=case):
                behavior = VolumeBehavior(windows_names=True, case_insensitive=case["insensitive"])
                self.assertEqual(behavior.reserved_alias(bytes.fromhex(case["hex"])), case["reserved"])
        self.assertIsNotNone(windows_component_error(b"abc", limit=2))

    def test_windows_name_policy_preserves_signed_history_and_local_file(self):
        # Apply Windows name policy on a real disposable directory. This
        # exercises index safety, not Win32/NTFS directory semantics.
        with TemporaryDirectory() as temp:
            work = Path(temp)
            volume = VolumeBehavior(windows_names=True)
            root, folder, store, config, key = self.make_folder(work, volume=volume)
            (root / "document").write_bytes(b"local")
            folder.scan()
            bad_name = b"document."
            bad, _ = self.signed(folder, bad_name, b"remote")
            self.assertIsNone(folder.can_download(bad))
            self.assertIn("trailing space or dot", folder.error)
            self.assertEqual(folder.records[(bad_name,)].entry[b"sig"], bad[b"sig"])
            self.assertFalse(folder.remote_wins(bad))
            self.assertEqual((root / "document").read_bytes(), b"local")
            self.assertNotIn(bad_name, {os.fsencode(p.name) for p in root.iterdir()})

            # A later signed version of this impossible name must retain its
            # exact bytes and current signature without making a disk write.
            newer_main = {**bad[b"main"], b"time": 201, b"otime": 2}
            newer = {b"main": newer_main, b"sig": key.sign_manifest(newer_main)}
            self.assertIsNone(folder.can_download(newer))
            self.assertEqual(folder.records[(bad_name,)].entry[b"sig"], newer[b"sig"])
            sibling, _ = self.signed(folder, b"sibling.txt", b"")
            self.assertTrue(folder.apply(sibling, lambda *args: None))
            self.assertTrue((root / "sibling.txt").is_file())

            folder.scan()
            restarted = self.reopen(config, store, key, volume=volume)
            restarted.scan()
            self.assertIn("trailing space or dot", restarted.error)
            retained = restarted.records[(bad_name,)].entry
            self.assertEqual(retained[b"main"][b"path"], [bad_name])
            self.assertEqual(retained[b"sig"], newer[b"sig"])
            self.assertEqual(retained[b"main"][b"state"], 1)
            self.assertIsNone(restarted.can_download(newer))
            deleted_main = {**newer_main, b"state": 2, b"size": 0, b"time": 202, b"otime": 3}
            deleted = {b"main": deleted_main, b"sig": key.sign_manifest(deleted_main)}
            self.assertTrue(restarted.apply(deleted, lambda *args: None))
            self.assertEqual(restarted.records[(bad_name,)].entry[b"sig"], deleted[b"sig"])
            self.assertNotIn((bad_name,), restarted.name_conflicts)
            self.assertEqual((root / "document").read_bytes(), b"local")
            self.assertTrue((root / "sibling.txt").is_file())

    def test_f_replica_component_boundary(self):
        from rustle_sync.encrypted import encrypt_path
        key = StandardKey.generate(encrypted=True)
        volume = VolumeBehavior(name_max=255)
        for path, length in [
            ((b"a" * 143,), 244),
            ((b"a" * 144,), 269),
            ((b"nested", b"b" * 143), 231),
            ((b"nested", "界".encode() * 48), 256),
        ]:
            wire = encrypt_path(path, key.enc_key)
            self.assertEqual(len(wire[-1]), length)
            self.assertEqual(bool(volume.encrypted_name_error(wire)), length > 255)
            self.assertIsNone(VolumeBehavior(name_max=None).encrypted_name_error(wire))

    def test_case_sensitive_volume_keeps_distinct_names(self):
        with TemporaryDirectory() as temp:
            work = Path(temp)
            root, folder, *_ = self.make_folder(work, volume=CASE_SENSITIVE)
            detected = detect_volume(root)
            if detected.case_insensitive:
                (root / "Readme.md").write_bytes(b"one")
                folder.scan()
                self.assertEqual(self.live_paths(folder), {(b"Readme.md",)})
                return
            (root / "README.md").write_bytes(b"upper")
            (root / "Readme.md").write_bytes(b"mixed")
            folder.scan()
            self.assertEqual(self.live_paths(folder), {(b"README.md",), (b"Readme.md",)})
            self.assertEqual((root / "README.md").read_bytes(), b"upper")
            self.assertEqual((root / "Readme.md").read_bytes(), b"mixed")

    def test_case_only_rename_rescans_and_restarts(self):
        with TemporaryDirectory() as temp:
            work = Path(temp)
            volume = CASE_INSENSITIVE if detect_volume(work).case_insensitive else CASE_INSENSITIVE
            root, folder, store, config, key = self.make_folder(work, volume=volume)
            (root / "foo.txt").write_bytes(b"original contents")
            folder.scan()
            (root / "foo.txt").rename(root / "Foo.txt")
            folder.scan()
            live = self.live_paths(folder)
            self.assertEqual(live, {(b"Foo.txt",)})
            self.assertEqual(folder.logical_main(folder.records[(b"foo.txt",)].entry[b"main"])[b"state"], 2)
            self.assertEqual((root / "Foo.txt").read_bytes(), b"original contents")
            folder.scan()
            self.assertEqual(self.live_paths(folder), {(b"Foo.txt",)})
            restarted = self.reopen(config, store, key, volume=volume)
            restarted.scan()
            self.assertEqual(self.live_paths(restarted), {(b"Foo.txt",)})
            (root / "Foo.txt").rename(root / "foo.txt")
            restarted.scan()
            self.assertEqual(self.live_paths(restarted), {(b"foo.txt",)})
            self.assertEqual((root / "foo.txt").read_bytes(), b"original contents")

    def test_equivalent_collision_preserves_data_and_stops_retries(self):
        with TemporaryDirectory() as temp:
            work = Path(temp)
            root, folder, *_ = self.make_folder(work, volume=CASE_INSENSITIVE)
            (root / "README.md").write_bytes(b"destination")
            folder.scan()
            incoming, _ = self.signed(folder, b"Readme.md", b"source-bytes")
            remote_live = frozenset({(b"README.md",), (b"Readme.md",)})
            applied = folder.apply(incoming, lambda *args: None, remote_live=remote_live)
            self.assertTrue(applied)
            self.assertEqual((root / "README.md").read_bytes(), b"destination")
            self.assertIn("equivalent names", folder.error)
            self.assertFalse(folder.remote_wins(incoming))
            folder.scan()
            self.assertEqual((root / "README.md").read_bytes(), b"destination")
            self.assertEqual(folder.logical_main(folder.records[(b"README.md",)].entry[b"main"])[b"state"], 1)

    def test_nfc_nfd_collision_preserves_both_payloads(self):
        with TemporaryDirectory() as temp:
            work = Path(temp)
            root, folder, *_ = self.make_folder(work, volume=INSENSITIVE_NORMALIZING)
            local, remote = nfc("café.txt"), nfd("café.txt")
            (root / os.fsdecode(local)).write_bytes(b"nfc-bytes")
            folder.scan()
            incoming, _ = self.signed(folder, remote, b"nfd-bytes")
            remote_live = frozenset({(local,), (remote,)})
            self.assertTrue(folder.apply(incoming, lambda *args: None, remote_live=remote_live))
            remaining = (root / os.fsdecode(local)).read_bytes()
            self.assertEqual(remaining, b"nfc-bytes")
            self.assertIn("equivalent names", folder.error)
            folder.scan()
            self.assertEqual((root / os.fsdecode(local)).read_bytes(), b"nfc-bytes")

    def test_directory_and_reserved_alias_protect_metadata(self):
        with TemporaryDirectory() as temp:
            work = Path(temp)
            root, folder, *_ = self.make_folder(work, volume=CASE_INSENSITIVE)
            (root / ".sync").mkdir()
            marker = root / ".sync" / "ID"
            expected_marker = folder.key.share + int(folder.config.id).to_bytes(8, "little", signed=True)
            marker.write_bytes(expected_marker)
            (root / "Docs").mkdir()
            (root / "Docs" / "a.txt").write_bytes(b"dir")
            folder.scan()
            (root / "Docs").rename(root / "docs")
            folder.scan()
            self.assertEqual(self.live_paths(folder), {(b"docs",), (b"docs", b"a.txt")})
            incoming = self.signed_dir(folder, (b".SYNC",))
            self.assertFalse(folder.apply(incoming, lambda *args: None, remote_live=frozenset({(b".SYNC",)})))
            self.assertEqual(marker.read_bytes(), expected_marker)
            self.assertTrue((root / ".sync").is_dir())

    def test_unrepresentable_non_utf8_path_is_isolated_on_utf8_only_volume(self):
        with TemporaryDirectory() as temp:
            work = Path(temp)
            root, folder, store, config, key = self.make_folder(work, volume=UTF8_ONLY)
            bad_name = b"non-utf8-\xff.txt"
            non_empty_bad, _ = self.signed(folder, bad_name, b"remote-bytes")
            self.assertIsNone(folder.can_download(non_empty_bad))
            self.assertIn("non-UTF-8", folder.error)
            self.assertIn((bad_name,), folder.name_conflicts)
            self.assertFalse(folder.remote_wins(non_empty_bad))
            self.assertFalse(os.path.exists(os.path.join(os.fsencode(root), bad_name)))

            # Unrelated UTF-8 sibling files continue syncing cleanly.
            sibling, _ = self.signed(folder, b"sibling.txt", b"")
            self.assertTrue(folder.apply(sibling, lambda *args: None))
            self.assertTrue((root / "sibling.txt").is_file())

            # Rescanning and restarting never publish a false deletion.
            folder.scan()
            self.assertEqual(folder.records[(bad_name,)].entry[b"main"][b"state"], 1)
            restarted = self.reopen(config, store, key, volume=UTF8_ONLY)
            restarted.scan()
            self.assertEqual(restarted.records[(bad_name,)].entry[b"main"][b"state"], 1)
            self.assertIsNone(restarted.can_download(non_empty_bad))
            self.assertIn("non-UTF-8", restarted.error)

            # Remote deletion clears the conflict without touching disk.
            deleted_main = {
                b"path": [bad_name], b"state": 2, b"type": 1, b"size": 0,
                b"perm": 0o644, b"mtime": 1_700_000_001, b"owner": folder.peer_id,
                b"time": 201, b"otime": 2,
            }
            deleted = {b"main": deleted_main, b"sig": key.sign_manifest(deleted_main)}
            self.assertTrue(restarted.remote_wins(deleted))
            self.assertTrue(restarted.apply(deleted, lambda *args: None))
            self.assertEqual(restarted.records[(bad_name,)].entry[b"main"][b"state"], 2)
            self.assertNotIn((bad_name,), restarted.name_conflicts)
            self.assertFalse(restarted.error)

    def test_remote_case_only_rename_of_non_empty_file_converges(self):
        from rustle_sync.filesystem import install_chunks
        from rustle_sync.publish import metadata
        with TemporaryDirectory() as temp:
            work = Path(temp)
            root, folder, *_ = self.make_folder(work, volume=CASE_INSENSITIVE)
            (root / "foo.txt").write_bytes(b"rename-payload")
            folder.scan()
            incoming, data = self.signed(folder, b"Foo.txt", b"rename-payload")
            info = metadata(data)
            remote_live = frozenset({(b"Foo.txt",)})
            self.assertIsNone(folder.can_download(incoming))
            self.assertFalse(folder.error)
            folder.scan()
            snapshot = folder.can_download(incoming, snapshot=True, remote_live=remote_live)
            self.assertIsNotNone(snapshot)
            self.assertFalse(folder.error)

            def fetch(dest_root, check_install):
                install_chunks(dest_root, (b"Foo.txt",), (data,), before_replace=check_install)
                return info

            other = frozenset({(b"foo.txt",), (b"Foo.txt",)})
            self.assertEqual(folder._classify_equivalent(
                root, (b"Foo.txt",), folder._live_disk_paths(folder.records), CASE_INSENSITIVE,
                remote_live=other)[0], "conflict")
            folder.scan()
            self.assertTrue(folder.apply(incoming, fetch, remote_live=remote_live))
            self.assertFalse(folder.error)
            self.assertEqual((root / "Foo.txt").read_bytes(), b"rename-payload")
            listed = {os.fsencode(entry.name) for entry in os.scandir(root)}
            self.assertEqual(listed & {b"foo.txt", b"Foo.txt"}, {b"Foo.txt"})

    def signed(self, folder, name, data):
        from rustle_sync.codec import encode, sha
        from rustle_sync.publish import metadata
        parts = [name] if isinstance(name, bytes) else list(name)
        main = {
            b"path": parts, b"state": 1, b"type": 1, b"size": len(data),
            b"perm": 0o644, b"mtime": 1_700_000_000, b"owner": folder.peer_id,
            b"time": 200, b"otime": 1,
        }
        entry = {b"main": main}
        if data:
            info = metadata(data)
            main[b"hash"] = sha(info[b"pieces"])
            main[b"npieces"] = len(info[b"pieces"]) // 20
            entry[b"have"] = main[b"npieces"]
        entry[b"sig"] = folder.key.sign_manifest(main)
        return entry, data

    def signed_dir(self, folder, path):
        main = {
            b"path": list(path), b"state": 1, b"type": 2, b"perm": 0o755,
            b"mtime": 1_700_000_000, b"owner": folder.peer_id, b"time": 200, b"otime": 1,
        }
        return {b"main": main, b"sig": folder.key.sign_manifest(main)}
