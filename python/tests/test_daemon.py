# SPDX-License-Identifier: MPL-2.0

import base64
from contextlib import closing, ExitStack, redirect_stderr
from datetime import datetime
from hashlib import sha256, shake_256
from io import StringIO
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from rustle_sync.codec import encode, sha
from rustle_sync.daemon import Node
from rustle_sync.http_api import ManagementServer
from rustle_sync.protocol import StandardKey
from rustle_sync.publish import metadata
from rustle_sync.resume import PieceStream
from rustle_sync.store import Store
from rustle_sync.streams import _listxattr, _setxattr
from rustle_sync.watch import (
    FSEVENT_FLAG_HISTORY_DONE,
    FSEVENT_FLAG_MOUNT,
    FSEVENT_FLAG_MUST_SCAN_SUBDIRS,
    FSEVENT_FLAG_ROOT_CHANGED,
    _match_fsevents,
)


class DiscoveredRosterTests(unittest.TestCase):
    def test_unconnected_candidates_remain_offline_deduplicate_and_expire(self):
        from types import SimpleNamespace

        local, recorded, tracker, lan = (bytes([i]) * 20 for i in range(1, 5))
        a, b, c, d = ("127.0.0.1:6001", "127.0.0.1:6002", "127.0.0.1:6003", "[::1]:6004")
        history = [{"id": recorded.hex(), "online": True, "address": f"utp:{a}"}]
        folder = SimpleNamespace(
            config=SimpleNamespace(id="folder", path="/fixture", paused=False, searchlan=True,
                                   usetracker=True, searchdht=True),
            peer_statuses=lambda **kw: history,
        )
        root = self.enterContext(TemporaryDirectory())
        store = self.enterContext(closing(Store(Path(root))))
        node = self.enterContext(closing(Node(store, {
            "listening_address": "127.0.0.1", "enable_dht": False, "enable_utp": False,
        })))
        node.peer_id = local
        node.discoveries = {"folder": {c: 99.0, "127.0.0.1:6005": 30.0}}
        node.discovery_peer_ids = {"folder": {c: lan}}
        node.tracker_peers = {"folder": {
            recorded: {"seen": 99.0, "hosts": (a,), "utp_hosts": ()},
            tracker: {"seen": 98.0, "hosts": (b,), "utp_hosts": (b,)},
            lan: {"seen": 96.0, "hosts": (c,), "utp_hosts": ()},
            local: {"seen": 99.0, "hosts": (a,), "utp_hosts": ()},
        }}
        node.dht_peers = {"folder": {a: 97.0, b: 99.0, d: 99.0, "127.0.0.1:6006": -700.0}}
        with patch("rustle_sync.daemon.time.monotonic", return_value=100.0), \
                patch("rustle_sync.daemon.time.time", return_value=1000.0):
            rows = Node.folder_peer_statuses(node, folder)
        self.assertEqual(rows[0], history[0])
        folder.config.paused = True
        self.assertEqual(Node.folder_peer_statuses(node, folder), history)
        self.assertEqual({p["id"] for p in rows[1:]}, {tracker.hex(), lan.hex(), f"addr:{d}"})
        for row in rows[1:]:
            self.assertTrue(row["discovered"])
            self.assertFalse(row["online"])
            self.assertIsNone(row["name"])
            self.assertIsNone(row["transport"])
        self.assertEqual(next(p["lastseen"] for p in rows if p["id"] == tracker.hex()), 998)


AUTH = "Basic " + base64.b64encode(b"admin:fixture-password").decode()


def request(base, path, method="GET", body=None, *, auth=AUTH, cookie=None):
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = auth
    if cookie:
        headers["Cookie"] = cookie
    query = Request(base + path, method=method, headers=headers,
                    data=json.dumps(body).encode() if body is not None else None)
    with urlopen(query, timeout=5) as reply:
        return reply.read(), reply.headers


def legacy_session(base):
    page, headers = request(base, "/gui/token.html")
    token = re.search(rb"<div id='token' .*>([\w-]+)</div>", page)[1].decode()
    cookie = headers["Set-Cookie"].partition(";")[0]

    def legacy(action, **fields):
        path = "/gui/?" + urlencode({"action": action, "token": token, **fields})
        return json.loads(request(base, path, cookie=cookie)[0])

    return legacy


class DaemonTests(unittest.TestCase):
    def test_serve_rejects_missing_tls_psk_before_opening_storage(self):
        from rustle_sync.__main__ import main

        for protection in ("auto", "plain", "encrypted"):
            with self.subTest(protection=protection):
                storage = self.root / f"unsupported-psk-{protection}"
                stderr = StringIO()
                with (patch("rustle_sync.daemon.ssl.HAS_PSK", False),
                      patch("rustle_sync.daemon.Store", side_effect=AssertionError("opened storage")),
                      patch("sys.argv", ["rustle-sync", "serve", "--storage", str(storage),
                                         "--storage-protection", protection]),
                      redirect_stderr(stderr), self.assertRaises(SystemExit) as stopped):
                    main()
                self.assertEqual(stopped.exception.code, 1)
                self.assertIn("Python 3.13+", stderr.getvalue())
                self.assertIn("OpenSSL", stderr.getvalue())
                self.assertIn("ssl.HAS_PSK", stderr.getvalue())
                self.assertFalse(storage.exists())

    def test_node_rejects_missing_tls_psk_before_reading_peer_identity(self):
        store = Mock(spec=Store)
        with (patch("rustle_sync.daemon.ssl.HAS_PSK", False),
              self.assertRaisesRegex(ValueError, "Python 3.13.*OpenSSL")):
            Node(store, {})
        self.assertEqual(store.mock_calls, [])

    def test_outbound_peer_limit_default_and_serve_cli_override(self):
        from rustle_sync.__main__ import _build_parser
        from rustle_sync.daemon import serve_main

        self.assertEqual(self.start_node("default")[0].max_parallel_peers, 10)
        self.assertEqual(self.start_node("configured", max_parallel_peers=1)[0].max_parallel_peers, 1)
        config = self.root / "peer-limit.json"
        config.write_text(json.dumps({"max_parallel_peers": 17}))
        parser, _ = _build_parser()

        def observed(store, startup):
            node = Node(store, startup)
            self.addCleanup(node.close)
            self.assertEqual(node.max_parallel_peers, 16)
            raise RuntimeError("startup probe")

        args = parser.parse_args([
            "serve", "--storage", str(self.root / "cli"), "--config", str(config),
            "--max-parallel-peers", "16",
        ])
        with (patch("rustle_sync.daemon.Node", side_effect=observed),
              self.assertRaisesRegex(RuntimeError, "startup probe")):
            serve_main(args)
        for value in (0, 17):
            args.max_parallel_peers = value
            with self.subTest(value=value), self.assertRaisesRegex(
                    ValueError, "max_parallel_peers must be an integer from 1 to 16"):
                serve_main(args)

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(TemporaryDirectory())).resolve()

    def start_node(self, name, **config):
        resources = self.stack.enter_context(ExitStack())
        store = Store(self.root / name)
        resources.callback(store.close)
        try:
            node = Node(store, {"listening_address": "127.0.0.1", "lan_discovery": False,
                                "folder_rescan_interval": 0.2, "directory_root": str(self.root), **config})
        except PermissionError:
            self.skipTest("Loopback listeners are disabled in this environment")
        resources.callback(node.close)
        node.start()
        return node, resources

    def start_api(self, node, resources):
        server = resources.enter_context(ManagementServer(("127.0.0.1", 0), node,
                                                         {"login": "admin", "password": "fixture-password"}))
        thread = Thread(target=server.serve_forever)
        thread.start()

        def stop():
            server.shutdown()
            thread.join()

        resources.callback(stop)
        return f"http://127.0.0.1:{server.server_port}"

    def eventually(self, predicate, *, seconds=18):
        deadline = time.monotonic() + seconds
        while not predicate():
            self.assertLess(time.monotonic(), deadline, "Timed out waiting for background synchronization")
            time.sleep(0.05)

    def test_read_only_selective_folder_downloads_only_selected_data(self):
        a, _ = self.start_node("owner")
        b, _ = self.start_node("reader")
        source, output = self.root / "source", self.root / "output"
        source.mkdir()
        output.mkdir()
        key = StandardKey.generate(version=2)
        a.add_folder(str(source), key, searchlan=False)
        folder = b.add_folder(str(output), StandardKey(key.read_key), searchlan=False, selective=True,
                              hosts=[f"127.0.0.1:{a.peer_port}"])
        (source / "selected").write_bytes(b"original bytes")
        (source / "other").write_bytes(b"other bytes")
        self.eventually(lambda: (b"selected",) in folder.tree().entries)
        self.assertFalse((output / "selected").exists())
        b.select_file(folder.config.id, "selected", True)
        self.eventually(lambda: (output / "selected").is_file())
        self.assertEqual((output / "selected").read_bytes(), b"original bytes")
        self.assertFalse((output / "other").exists())
        (output / "selected").write_bytes(b"local changes")
        b.update_folder(folder.config.id, override=True)
        self.eventually(lambda: (output / "selected").read_bytes() == b"original bytes")
        self.assertEqual((source / "selected").read_bytes(), b"original bytes")

    def test_filesystem_notifications_detect_nested_changes_and_rule_updates(self):
        node, resources = self.start_node("state", folder_rescan_interval=3600)
        if node.watcher is None:
            self.skipTest("filesystem watcher is unavailable")
        root = self.root / "share"
        root.mkdir()
        folder = node.add_folder(str(root), StandardKey.generate(version=2), searchlan=False)
        api = self.start_api(node, resources)
        files_path = f"/api/v2/folders/{folder.config.id}/files"

        def indexed():
            return {entry["path"]: entry for entry in json.loads(request(api, files_path)[0])["data"]["files"]}

        self.eventually(lambda: folder.present is not None)
        moved = self.root / "moved"
        (moved / "nested").mkdir(parents=True)
        (moved / "nested" / "file").write_bytes(b"initial")
        moved.rename(root / "moved")
        relative = "moved/nested/file"
        self.eventually(lambda: relative in indexed())
        (root / relative).write_bytes(b"changed size")
        self.eventually(lambda: indexed().get(relative, {}).get("size") == len(b"changed size"))
        replacement = root / "moved" / "nested" / "renamed"
        (root / relative).rename(replacement)
        renamed = "moved/nested/renamed"
        self.eventually(lambda: renamed in indexed() and relative not in indexed())

        self.assertTrue((root / ".sync" / "ID").is_file())
        rules = root / ".sync" / "IgnoreList"
        rules.write_bytes(b"/moved/**/renamed\n")
        self.eventually(lambda: renamed not in indexed())
        self.assertEqual(replacement.read_bytes(), b"changed size")
        replacement.unlink()
        (root / "scan-marker").touch()
        self.eventually(lambda: "scan-marker" in indexed())
        self.assertEqual(folder.records[(b"moved", b"nested", b"renamed")].entry[b"main"][b"state"], 1)
        replacement.write_bytes(b"restored locally")
        rules.write_bytes(b"# include everything again\n")
        self.eventually(lambda: indexed().get(renamed, {}).get("size") == len(b"restored locally"))
        replacement.unlink()
        self.eventually(lambda: renamed not in indexed())
        self.assertEqual(folder.records[(b"moved", b"nested", b"renamed")].entry[b"main"][b"state"], 2)

    def test_periodic_scans_continue_without_notifications(self):
        node, _ = self.start_node("state", folder_rescan_interval=0.5,
                                  enable_file_system_notifications=False)
        self.assertIsNone(node.watcher)
        root = self.root / "share"
        root.mkdir()
        folder = node.add_folder(str(root), StandardKey.generate(version=2), searchlan=False)
        self.eventually(lambda: folder.present is not None)
        (root / "later").write_bytes(b"periodic scan")
        self.eventually(lambda: (b"later",) in folder.tree().entries)
        self.assertEqual((root / "later").read_bytes(), b"periodic scan")

    def test_fsevents_matcher_filters_visible_and_rule_files(self):
        roots = {"f1": b"/private/tmp/share"}
        self.assertEqual(_match_fsevents([(b"/private/tmp/share/hello.txt", 0)], roots), {"f1"})
        self.assertEqual(_match_fsevents([(b"/private/tmp/share/nested/file.txt", 0)], roots), {"f1"})
        self.assertEqual(_match_fsevents([(b"/private/tmp/share/.sync/IgnoreList", 0)], roots), {"f1"})
        self.assertEqual(_match_fsevents([(b"/private/tmp/share/.sync/StreamsList", 0)], roots), {"f1"})
        self.assertEqual(_match_fsevents([(b"/private/tmp/share/.sync/Archive/old.txt", 0)], roots), set())
        self.assertEqual(_match_fsevents([(b"/private/tmp/share/.rustle-sync-tmp", 0)], roots), set())
        self.assertEqual(_match_fsevents([(b"/private/tmp/other/hello.txt", 0)], roots), set())
        self.assertEqual(
            _match_fsevents([(b"/private/tmp/share/hello.txt", FSEVENT_FLAG_HISTORY_DONE)], roots),
            set(),
        )
        self.assertEqual(
            _match_fsevents([(b"/private/tmp/share", FSEVENT_FLAG_ROOT_CHANGED)], roots),
            {"f1"},
        )
        self.assertEqual(
            _match_fsevents([(b"/private/tmp", FSEVENT_FLAG_ROOT_CHANGED)], roots),
            {"f1"},
        )
        self.assertEqual(
            _match_fsevents([(b"/private/tmp/other", FSEVENT_FLAG_ROOT_CHANGED)], roots),
            set(),
        )
        self.assertEqual(
            _match_fsevents([(b"", FSEVENT_FLAG_MOUNT)], roots),
            {"f1"},
        )
        self.assertEqual(
            _match_fsevents([(b"", FSEVENT_FLAG_MUST_SCAN_SUBDIRS)], roots),
            {"f1"},
        )

    def test_ignore_rules_protect_local_files_from_peer_updates_and_deletes(self):
        a, _ = self.start_node("owner", enable_file_system_notifications=False)
        b, _ = self.start_node("reader", enable_file_system_notifications=False)
        self.assertIsNone(b.watcher)
        source, output = self.root / "source", self.root / "output"
        source.mkdir()
        output.mkdir()
        key = StandardKey.generate(version=2)
        a.add_folder(str(source), key, searchlan=False)
        folder = b.add_folder(str(output), StandardKey(key.read_key), searchlan=False,
                              hosts=[f"127.0.0.1:{a.peer_port}"], override=True)
        # Publish complete fixture versions atomically. Writing directly into
        # a scanned directory can expose a legitimate transient zero-byte
        # version before write_bytes() writes the intended payload.
        def publish(path, content):
            staging = self.root / "ignore-test-staging"
            staging.write_bytes(content)
            os.replace(staging, path)

        remote_tree = source / "a-tree"
        remote_tree.mkdir()
        publish(remote_tree / "shared.txt", b"shared subtree")
        publish(source / "protected.txt", b"initial contents")
        protected = output / "protected.txt"
        self.eventually(lambda: protected.is_file() and protected.read_bytes() == b"initial contents"
                        and (b"protected.txt",) in folder.tree().entries)
        shared = output / "a-tree" / "shared.txt"
        self.eventually(lambda: shared.is_file() and shared.read_bytes() == b"shared subtree")
        (output / ".sync").mkdir(exist_ok=True)
        publish(output / ".sync" / "IgnoreList", b"protected.txt\n*.drop\n")
        self.eventually(lambda: (b"protected.txt",) not in folder.tree().entries)
        retained = output / "a-tree" / "local.drop"
        publish(retained, b"keep in the deleted remote directory")

        publish(source / "protected.txt", b"different remote version")
        publish(source / "incoming.drop", b"should never be downloaded")
        publish(source / "kept", b"ordinary update")
        kept = output / "kept"
        self.eventually(lambda: kept.is_file() and kept.read_bytes() == b"ordinary update")
        self.assertEqual(protected.read_bytes(), b"initial contents")
        self.assertFalse((output / "incoming.drop").exists())

        (source / "protected.txt").unlink()
        (remote_tree / "shared.txt").unlink()
        remote_tree.rmdir()
        (source / "kept").unlink()
        self.eventually(lambda: not (output / "kept").exists())
        self.assertFalse((output / "a-tree" / "shared.txt").exists())
        self.assertEqual(retained.read_bytes(), b"keep in the deleted remote directory")
        self.assertEqual(protected.read_bytes(), b"initial contents")

    def test_rate_settings_and_weekly_rules_survive_restart(self):
        clock = [datetime(2026, 12, 7, 8)]
        self.stack.enter_context(patch("rustle_sync.daemon.localtime", side_effect=lambda: clock[0].timetuple()))
        node, resources = self.start_node("settings", download_limit=350, upload_limit=0)
        api = self.start_api(node, resources)
        legacy = legacy_session(api)
        settings = legacy("settings")["value"]
        self.assertEqual((settings["dlrate"], settings["ulrate"]), (350, -1))
        legacy("setsettings", dlrate=720, ulrate=520)
        request(api, "/api/v2/client/settings", "PATCH", {"ulrate": 480})
        with self.assertRaises(HTTPError) as error:
            request(api, "/api/v2/client/settings", "PATCH", {"dlrate": 100, "ulrate": 1.5})
        self.assertEqual(error.exception.code, 400)
        self.assertEqual((node.download.limit, node.upload.limit), (720, 480))

        rule = {"day": 0, "start": 8, "end": 9, "down_limit": 120, "up_limit": -1}
        overnight = {"day": 6, "start": 23, "end": 24, "down_limit": -1, "up_limit": 300}
        expected = {"status": 200, "enabled": True, "value": {"rules": [rule, overnight]}}
        self.assertEqual(legacy("setscheduler", enabled="true", rules=json.dumps([rule, overnight])), expected)
        self.assertEqual((node.download.limit, node.upload.limit), (120, -1))
        with self.assertRaises(HTTPError) as error:
            legacy("setscheduler", enabled="true", rules=json.dumps([rule, {**rule, "end": 10}]))
        self.assertEqual(error.exception.code, 400)
        self.assertEqual(legacy("getscheduler"), expected)
        clock[0] = datetime(2026, 12, 13, 23)
        self.eventually(lambda: (node.download.limit, node.upload.limit) == (-1, 300))
        clock[0] = datetime(2026, 12, 14, 0)
        self.eventually(lambda: (node.download.limit, node.upload.limit) == (720, 480))
        resources.close()

        restarted, resources = self.start_node("settings", download_limit=5)
        legacy = legacy_session(self.start_api(restarted, resources))
        self.assertEqual(legacy("getscheduler"), expected)
        settings = legacy("settings")["value"]
        self.assertEqual((settings["dlrate"], settings["ulrate"]), (720, 480))

    def test_bandwidth_limits_are_shared_by_concurrent_transfers(self):
        sender, sending = self.start_node("sender")
        receiver, receiving = self.start_node("receiver")
        outbound = self.start_api(sender, sending)
        inbound = self.start_api(receiver, receiving)
        receiver.set_pause(True)
        pairs = []
        for index in range(2):
            source, output = self.root / f"source{index}", self.root / f"output{index}"
            source.mkdir()
            output.mkdir()
            key = StandardKey.generate(version=2)
            folder = sender.add_folder(str(source), key, searchlan=False)
            receiver.add_folder(str(output), StandardKey(key.read_key), searchlan=False,
                                hosts=[f"127.0.0.1:{sender.peer_port}"])
            pairs.append((source / "payload", output / "payload", folder))

        for name, up, down in (("upload", 512, -1), ("download", -1, 512)):
            with self.subTest(direction=name):
                request(outbound, "/api/v2/client/settings", "PATCH", {"ulrate": up})
                request(inbound, "/api/v2/client/settings", "PATCH", {"dlrate": down})
                content = shake_256(name.encode()).digest(1280 * 1024 + 31)
                for source, _, folder in pairs:
                    previous = folder.records.get((b"payload",))
                    source.write_bytes(content)
                    self.eventually(lambda: folder.records.get((b"payload",)) not in (None, previous))

                start = time.monotonic()
                receiver.set_pause(False)
                self.eventually(lambda: len(receiver.sockets) >= 2)
                self.eventually(lambda: all(out.is_file() and out.read_bytes() == content for _, out, _ in pairs))
                elapsed = time.monotonic() - start
                expected = len(content) * len(pairs) / (512 * 1024)
                self.assertGreaterEqual(elapsed, expected * 0.9)
                receiver.set_pause(True)

    def test_schedule_pause_resumes_large_file_after_manual_pause_clears(self):
        clock = [datetime(2026, 12, 7, 8)]
        self.stack.enter_context(patch("rustle_sync.daemon.localtime", side_effect=lambda: clock[0].timetuple()))
        sender, _ = self.start_node("sender")
        receiver, resources = self.start_node("receiver", download_limit=256)
        api = self.start_api(receiver, resources)
        legacy = legacy_session(api)
        rule = {"day": 0, "start": 9, "end": 10, "down_limit": 0, "up_limit": 0}
        legacy("setscheduler", enabled="true", rules=json.dumps([rule]))
        source, output = self.root / "source", self.root / "output"
        source.mkdir()
        output.mkdir()
        content = shake_256(b"scheduled transfer").digest(3 * 1024 * 1024 + 53)
        (source / "payload").write_bytes(content)
        key = StandardKey.generate(version=2)
        sender.add_folder(str(source), key, force=True, searchlan=False)
        folder = receiver.add_folder(str(output), StandardKey(key.read_key), searchlan=False,
                                     hosts=[f"127.0.0.1:{sender.peer_port}"])
        stage = output / ".sync" / (sha(b"payload\0").hex().upper() + ".!sync")

        def verified_first_piece():
            with folder.lock:
                cache = folder.partials.get((b"payload",))
                if cache is None or 0 not in cache.available() or not stage.is_file():
                    return False
                length = cache.piece_size(0)
            with stage.open("rb") as staged:
                return staged.read(length) == content[:length]

        self.eventually(verified_first_piece)
        self.assertFalse((output / "payload").exists())
        clock[0] = datetime(2026, 12, 7, 9)
        self.eventually(lambda: legacy("pause")["value"]["sources"] == [4] and not receiver.sockets)
        self.assertTrue(verified_first_piece())
        legacy("setpause", value="true")
        self.assertEqual(legacy("pause")["value"]["sources"], [1, 4])

        clock[0] = datetime(2026, 12, 7, 10)
        self.eventually(lambda: legacy("pause")["value"]["sources"] == [1])
        self.assertFalse((output / "payload").exists())
        self.assertEqual(receiver.download.limit, 256)
        requested = set()
        block = PieceStream.block

        def count_block(stream, index, offset, size):
            requested.add(index)
            return block(stream, index, offset, size)

        with patch.object(PieceStream, "block", count_block):
            legacy("setpause", value="false")
            self.eventually(lambda: bool(requested))
            with receiver.lock:
                connections = set(receiver.sockets)
            self.assertTrue(connections)
            request(api, "/api/v2/client/settings", "PATCH", {"dlrate": 2048})
            with receiver.lock:
                self.assertTrue(connections.intersection(receiver.sockets))
            self.eventually(lambda: (output / "payload").is_file())
        self.assertNotIn(0, requested)
        self.assertEqual((output / "payload").read_bytes(), content)

    def test_schedule_can_pause_only_one_direction(self):
        self.stack.enter_context(patch("rustle_sync.daemon.localtime", return_value=datetime(2026, 12, 7, 8).timetuple()))
        remote, _ = self.start_node("remote")
        local, resources = self.start_node("local")
        legacy = legacy_session(self.start_api(local, resources))
        rule = {"day": 0, "start": 8, "end": 9, "down_limit": -1, "up_limit": 0}
        legacy("setscheduler", enabled="true", rules=json.dumps([rule]))
        left, right = self.root / "left", self.root / "right"
        left.mkdir()
        right.mkdir()
        (left / "local.txt").write_bytes(b"upload when enabled")
        (right / "remote.txt").write_bytes(b"download while upload is paused")
        key = StandardKey.generate(version=2)
        remote_folder = remote.add_folder(str(right), key, force=True, searchlan=False)
        local.add_folder(str(left), key, force=True, searchlan=False, hosts=[f"127.0.0.1:{remote.peer_port}"])
        self.eventually(lambda: (left / "remote.txt").is_file())
        self.assertFalse((right / "local.txt").exists())
        self.assertFalse(legacy("pause")["value"]["paused"])

        legacy("setpause", value="true")
        (right / "later.txt").write_bytes(b"download when enabled")
        self.eventually(lambda: (b"later.txt",) in remote_folder.tree().entries)
        legacy("setscheduler", enabled="true", rules=json.dumps([{**rule, "down_limit": 0, "up_limit": -1}]))
        legacy("setpause", value="false")
        self.eventually(lambda: (right / "local.txt").is_file())
        self.assertFalse((left / "later.txt").exists())
        legacy("setscheduler", enabled="false", rules=json.dumps([rule]))
        self.eventually(lambda: (left / "later.txt").is_file())

    def test_64_mib_transfer_switches_to_another_source_after_disconnect(self):
        primary, first_resources = self.start_node("primary")
        backup, _ = self.start_node("backup")
        # Exercise failover from a single active source, even when the product defaults to parallel dialing.
        receiver, _ = self.start_node("receiver", download_limit=8192, max_parallel_peers=1)
        root, spare, output = (self.root / name for name in ("primary-files", "backup-files", "receiver-files"))
        for path in (root, spare, output):
            path.mkdir()
        content = shake_256(b"large file failover fixture").digest(64 * 1024 * 1024)
        wanted = sha256(content).digest()
        (root / "payload").write_bytes(content)
        del content
        key = StandardKey.generate(version=2)
        read_key = StandardKey(key.read_key)
        name = (b"payload",)
        source_folder = primary.add_folder(str(root), key, searchlan=False, force=True)
        backup_folder = backup.add_folder(str(spare), read_key, searchlan=False,
                                          hosts=[f"127.0.0.1:{primary.peer_port}"])
        self.eventually(lambda: name in backup_folder.records and backup_folder.records[name].stamp, seconds=40)
        signature = source_folder.records[name].entry[b"sig"]
        self.assertEqual(backup_folder.records[name].entry[b"sig"], signature)
        backup.update_folder(backup_folder.config.id, hosts=[])

        requested = {peer: set() for peer in (primary.peer_id, backup.peer_id)}
        block = PieceStream.block

        def record_block(stream, index, offset, size):
            peer = stream.tunnel.remote_peer
            if stream.tunnel.peer == receiver.peer_id and peer in requested:
                requested[peer].add(index)
            return block(stream, index, offset, size)

        with patch.object(PieceStream, "block", record_block):
            folder = receiver.add_folder(str(output), read_key, searchlan=False, hosts=[
                f"127.0.0.1:{primary.peer_port}", f"127.0.0.1:{backup.peer_port}",
            ])

            def halfway():
                cached = folder.partials.get(name)
                return cached is not None and len(cached.available()) >= cached.count // 2

            self.eventually(halfway, seconds=30)
            verified = folder.partials[name].available()
            self.assertGreaterEqual(len(verified), 512)
            self.assertFalse((output / "payload").exists())
            self.assertTrue(verified <= requested[primary.peer_id])
            first_resources.close()
            self.eventually(lambda: name in folder.records and folder.records[name].stamp, seconds=35)

        self.assertTrue(requested[backup.peer_id])
        self.assertFalse(verified & requested[backup.peer_id])
        self.assertEqual(folder.records[name].entry[b"sig"], signature)
        self.assertEqual(sha256((output / "payload").read_bytes()).digest(), wanted)

    def test_complementary_partial_sources_survive_restart_and_fill_only_missing_pieces(self):
        first, resources = self.start_node("first")
        second, _ = self.start_node("second")
        receiver, receiver_resources = self.start_node("receiver")
        left, right, output = (self.root / name for name in ("first-files", "second-files", "receiver-files"))
        for path in (left, right, output):
            path.mkdir()
        key = StandardKey.generate(version=2)
        read_key = StandardKey(key.read_key)
        data = shake_256(b"complementary piece fixture").digest(33 * 32768 + 17)
        info = metadata(data)
        name = (b"sparse",)
        main = {b"path": list(name), b"state": 1, b"type": 1, b"size": len(data),
                b"hash": sha(info[b"pieces"]), b"npieces": 34, b"perm": 0o644,
                b"owner": first.peer_id, b"time": 100, b"otime": 1}
        entry = {b"main": main, b"sig": key.signer.sign(sha(encode(main)))}
        even, odd = frozenset(range(0, 34, 2)), frozenset(range(1, 34, 2))

        for node, root, selected in ((first, left, even), (second, right, odd)):
            folder = node.add_folder(str(root), read_key, searchlan=False)
            folder.remember_public(key.public)
            cached = folder.open_piece_cache(folder.config, entry, info)
            for index in sorted(selected):
                self.assertTrue(cached.save(index, data[index * cached.length:(index + 1) * cached.length]))
            self.assertFalse((root / "sparse").exists())

        first_id = next(iter(first.folders))
        resources.close()
        first, _ = self.start_node("first")
        self.assertEqual(first.folder(first_id).tree().entries[name][b"have"], len(even))
        folder = receiver.add_folder(str(output), read_key, searchlan=False,
                                     hosts=[f"127.0.0.1:{first.peer_port}"])
        fid = folder.config.id
        self.eventually(lambda: name in folder.partials and folder.partials[name].available() == even)
        self.assertFalse((output / "sparse").exists())
        api = self.start_api(receiver, receiver_resources)
        files = json.loads(request(api, f"/api/v2/folders/{fid}/files")[0])["data"]["files"]
        self.assertEqual([(row["path"], row["progress"]) for row in files], [("sparse", 50)])

        receiver_resources.close()
        receiver, _ = self.start_node("receiver")
        folder = receiver.folder(fid)
        self.assertEqual(folder.partials[name].available(), even)
        self.assertEqual(folder.tree().root, next(iter(second.folders.values())).tree().root)
        self.assertNotEqual(folder.tree().availability()[0], next(iter(second.folders.values())).tree().availability()[0])

        requested = set()
        block = PieceStream.block

        def record_block(stream, index, offset, size):
            if stream.tunnel.peer == receiver.peer_id and stream.tunnel.remote_peer == second.peer_id:
                requested.add(index)
            return block(stream, index, offset, size)

        with patch.object(PieceStream, "block", record_block):
            receiver.update_folder(fid, hosts=[f"127.0.0.1:{second.peer_port}"])
            self.eventually(lambda: name in folder.records and folder.records[name].stamp)
        self.assertEqual(requested, odd)
        self.assertEqual((output / "sparse").read_bytes(), data)
        self.assertNotIn(name, folder.partials)

    def test_applying_remote_xattr_preserves_parent_signature_on_rw_node(self):
        left, right = self.root / "rw_left", self.root / "rw_right"
        for root in (left, right):
            (root / ".sync").mkdir(parents=True)
            (root / ".sync" / "StreamsList").write_bytes(b"user.rsl_fixture\n")

        source = left / "note.txt"
        source.write_bytes(b"original payload")
        _setxattr(source, b"user.rsl_fixture", b"attr-v1", follow_symlinks=False)

        sender, _ = self.start_node("rw-sender")
        receiver, _ = self.start_node("rw-receiver")
        key = StandardKey.generate(version=2)
        sender_folder = sender.add_folder(str(left), key, force=True, searchlan=False)
        receiver_folder = receiver.add_folder(
            str(right), key, force=True, searchlan=False,
            hosts=[f"127.0.0.1:{sender.peer_port}"],
        )

        self.eventually(lambda: (
            (right / "note.txt").is_file()
            and b"user.rsl_fixture" in {
                os.fsencode(name) for name in _listxattr(right / "note.txt", follow_symlinks=False)
            }
        ))
        original_sig = sender_folder.records[(b"note.txt",)].entry[b"sig"]
        receiver_folder.scan()
        self.assertEqual(receiver_folder.records[(b"note.txt",)].entry[b"sig"], original_sig)
        self.assertEqual(receiver_folder.records[(b"note.txt",)].entry[b"main"][b"owner"], sender.peer_id)

        source.write_bytes(b"updated payload")
        self.eventually(lambda: (right / "note.txt").read_bytes() == b"updated payload")

    def test_ignore_symlinks_config_skips_symlinks(self):
        left = self.root / "ignored_links"
        left.mkdir()
        (left / "real.txt").write_bytes(b"ok")
        os.symlink(b"real.txt", left / "skip_me")
        node, _ = self.start_node("no-links", ignore_symlinks=True)
        key = StandardKey.generate(version=2)
        folder = node.add_folder(str(left), key, force=True, searchlan=False)
        self.eventually(lambda: (b"real.txt",) in folder.tree().entries)
        self.assertNotIn((b"skip_me",), folder.tree().entries)

    def test_parallel_multi_peer_swarm_downloads_complementary_sources_concurrently(self):
        first, _ = self.start_node("swarm-a")
        second, _ = self.start_node("swarm-b")
        receiver, _ = self.start_node("swarm-rx", max_parallel_peers=2)
        left, right, output = (self.root / n for n in ("swarm-left", "swarm-right", "swarm-out"))
        for path in (left, right, output):
            path.mkdir()

        key = StandardKey.generate(version=2)
        read_key = StandardKey(key.read_key)
        data = shake_256(b"parallel swarm fixture").digest(40 * 32768 + 19)
        info = metadata(data)
        name = (b"swarm.bin",)
        main = {
            b"path": list(name), b"state": 1, b"type": 1, b"size": len(data),
            b"hash": sha(info[b"pieces"]), b"npieces": 41, b"perm": 0o644,
            b"owner": first.peer_id, b"time": 100, b"otime": 1,
        }
        entry = {b"main": main, b"sig": key.signer.sign(sha(encode(main)))}
        even, odd = frozenset(range(0, 41, 2)), frozenset(range(1, 41, 2))
        for node, root, selected in ((first, left, even), (second, right, odd)):
            folder = node.add_folder(str(root), read_key, searchlan=False)
            folder.remember_public(key.public)
            cached = folder.open_piece_cache(folder.config, entry, info)
            for idx in sorted(selected):
                self.assertTrue(cached.save(idx, data[idx * cached.length:(idx + 1) * cached.length]))

        folder = receiver.add_folder(
            str(output), read_key, searchlan=False,
            hosts=[f"127.0.0.1:{first.peer_port}", f"127.0.0.1:{second.peer_port}"],
        )
        def committed_download():
            # The atomic rename can be observed before the index transaction and
            # the version cache cleanup have finished.
            with folder.lock:
                record = folder.records.get(name)
                return (record is not None and record.entry[b"sig"] == entry[b"sig"]
                        and record.stamp is not None and name not in folder.partials
                        and not (output / ".sync" / (sha(name[0] + b"\0").hex().upper() + ".!sync")).exists())

        self.eventually(committed_download)
        self.assertEqual((output / "swarm.bin").read_bytes(), data)

    def test_interleaved_state_channels_keep_their_advertised_tree(self):
        from ipaddress import IPv4Address
        from rustle_sync.protocol import Tunnel, open_state, transport
        from rustle_sync.tree import Tree

        sender, _ = self.start_node("snapshots")
        source = self.root / "files"
        source.mkdir()
        (source / "first.txt").write_bytes(b"first")
        key = StandardKey.generate(version=2)
        folder = sender.add_folder(str(source), key, force=True, searchlan=False)
        folder.scan()
        address = IPv4Address("127.0.0.1")
        with transport(address, sender.peer_port) as wire:
            tunnel = Tunnel(wire, address, sender.peer_port, key.password, verbose=False)
            first = open_state(tunnel, key.public, key.password)
            (source / "second.txt").write_bytes(b"second")
            folder.scan()
            second = open_state(tunnel, key.public, key.password)
            self.assertNotEqual(first[2], second[2])

            for channel, verifier, root in (first, second):
                tunnel.message(channel, {b"m": b"get_files", b"paths": [b"/"]})
                entries = tunnel.expect(channel, b"files")[b"files"]
                tree = Tree({tuple(e[b"main"][b"path"]): e for e in entries})
                tree.verify(verifier, root)
                tunnel.message(channel, {b"m": b"get_nodes", b"paths": [b"/"]})
                nodes = tunnel.expect(channel, b"nodes")[b"nodes"]
                self.assertEqual(nodes[b"/"], tree.node((), 0, 1000))
                tunnel.message(channel, {b"m": b"get_have_pieces"})
                have = tunnel.expect(channel, b"have_pieces")
                self.assertEqual(have[b"hash"], tree.availability()[0])
                tunnel.mux(4, channel)

    def test_clock_skew_rejects_out_of_sync_peer(self):
        sender, _ = self.start_node("skew-sender", sync_max_time_diff=60)
        left = self.root / "skew_left"
        left.mkdir()
        (left / "file.txt").write_bytes(b"guarded")
        key = StandardKey.generate(version=2)
        sender.add_folder(str(left), key, force=True, searchlan=False)

        from rustle_sync.protocol import Tunnel, transport
        from ipaddress import IPv4Address

        with transport(IPv4Address("127.0.0.1"), sender.peer_port) as wire:
            tunnel = Tunnel(wire, IPv4Address("127.0.0.1"), sender.peer_port, key.password, verbose=False)
            ch = tunnel.open()
            tunnel.message(ch, {
                b"m": b"id", b"name": b"skew-probe", b"peer": tunnel.peer,
                b"pk": key.public, b"share": tunnel.share, b"tags": [], b"v": b"3.1.3",
            })
            tunnel.message(ch, {
                b"m": b"get_root", b"hash": bytes(20), b"force_full_merge": 1,
                b"extra": {}, b"time": int(time.time()) - 600,
            })
            tunnel.expect(ch, b"id")
            with self.assertRaisesRegex(ValueError, "code=300.*Clock skew"):
                tunnel.expect(ch, b"root")

    def test_archive_versions_survive_restart_restore_and_sync(self):
        sender, _ = self.start_node("archive-sender")
        receiver, resources = self.start_node("archive-receiver", sync_trash_ttl=0)
        source, output = self.root / "source", self.root / "output"
        source.mkdir()
        output.mkdir()
        key = StandardKey.generate(version=2)
        sender.add_folder(str(source), key, searchlan=False)
        folder = receiver.add_folder(str(output), key, searchlan=False, hosts=[f"127.0.0.1:{sender.peer_port}"])
        fid = folder.config.id
        (source / "nested").mkdir()
        original = source / "nested" / "file.txt"
        active = output / "nested" / "file.txt"
        # Publish exactly three complete versions. A create or truncating write
        # exposes a transient empty file to the live scanner before write_bytes()
        # writes the payload, and that legitimate version can also be archived.
        # Stage outside the share, on the same filesystem, then replace atomically.
        staged = self.root / "next-archive-version"
        for content in (b"first contents", b"second contents", b"third contents"):
            staged.write_bytes(content)
            staged.replace(original)
            self.eventually(lambda: active.is_file() and active.read_bytes() == content)
        original.unlink()
        (source / "nested").rmdir()
        self.eventually(lambda: not (output / "nested").exists())
        resources.close()

        receiver, resources = self.start_node("archive-receiver", sync_trash_ttl=0)
        api = self.start_api(receiver, resources)
        folder = receiver.folder(fid)
        url = f"/api/v2/folders/{fid}/archive"
        listing = url + "?" + urlencode({"path": "nested/file.txt"})
        entries = json.loads(request(api, listing)[0])["data"]["versions"]
        self.assertEqual([item["reason"] for item in entries], ["delete", "replace", "replace"])
        self.assertEqual([Path(item["archive_path"]).read_bytes() for item in entries],
                         [b"third contents", b"second contents", b"first contents"])
        self.assertEqual(len({item["id"] for item in entries}), 3)
        self.assertEqual(entries[1]["hash"], base64.b64encode(sha(sha(b"second contents"))).decode())
        legacy = legacy_session(api)
        self.assertEqual(legacy("getarchivefilepath", folderid=fid, hash=entries[1]["hash"])["value"],
                         entries[1]["archive_path"])
        tombstone = folder.records[(b"nested", b"file.txt")].entry[b"main"][b"time"]
        restore = url + "/" + entries[1]["id"] + "/restore"
        with self.assertRaises(HTTPError) as error:
            request(api, restore)
        self.assertEqual(error.exception.code, 405)
        request(api, restore, "POST")
        self.eventually(lambda: original.is_file() and original.read_bytes() == b"second contents")
        self.assertEqual(active.read_bytes(), b"second contents")
        self.assertGreater(folder.records[(b"nested", b"file.txt")].entry[b"main"][b"time"], tombstone)

        restore_first = url + "/" + entries[2]["id"] + "/restore"
        with self.assertRaises(HTTPError) as error:
            request(api, restore_first, "POST")
        self.assertEqual(error.exception.code, 409)
        request(api, restore_first, "POST", {"replace": True})
        self.eventually(lambda: original.is_file() and original.read_bytes() == b"first contents")
        entries_after = json.loads(request(api, listing)[0])["data"]["versions"]
        self.assertEqual(entries_after[0]["reason"], "restore")
        self.assertEqual(Path(entries_after[0]["archive_path"]).read_bytes(), b"second contents")

        empty = source / "empty"
        empty.touch()
        self.eventually(lambda: (output / "empty").is_file())
        empty.unlink()
        self.eventually(lambda: not (output / "empty").exists())
        empty_listing = url + "?" + urlencode({"path": "empty"})
        empty_version = json.loads(request(api, empty_listing)[0])["data"]["versions"][0]["id"]
        request(api, url + "/" + empty_version + "/restore", "POST")
        self.assertEqual((output / "empty").read_bytes(), b"")
        self.eventually(lambda: empty.is_file() and empty.read_bytes() == b"")

    def test_archive_retention_preserves_tombstones_and_legacy_files(self):
        sender, _ = self.start_node("sender")
        receiver, resources = self.start_node("receiver", sync_trash_ttl=0)
        source, output = self.root / "source", self.root / "output"
        source.mkdir()
        output.mkdir()
        key = StandardKey.generate(version=2)
        sender.add_folder(str(source), key, searchlan=False)
        folder = receiver.add_folder(str(output), StandardKey(key.read_key), searchlan=False,
                                     hosts=[f"127.0.0.1:{sender.peer_port}"])
        fid = folder.config.id
        api = self.start_api(receiver, resources)
        path = (b"expired",)
        (source / "expired").write_bytes(b"managed old copy")
        self.eventually(lambda: path in folder.records and (output / "expired").is_file())
        (source / "expired").unlink()
        self.eventually(lambda: folder.records[path].entry[b"main"][b"state"] == 2)
        tombstone = folder.records[path].entry[b"sig"]
        archive_root = output / ".sync" / "Archive"
        legacy_path = archive_root / "legacy.txt"
        legacy_path.write_bytes(b"pre-upgrade copy")
        (archive_root / "1790000000000000000-legacy.txt").write_bytes(b"older layout")
        old = time.time() - 40 * 86400
        os.utime(legacy_path, (old, old))
        archive_url = f"/api/v2/folders/{fid}/archive"
        entries = json.loads(request(api, archive_url)[0])["data"]["versions"]
        self.assertEqual(len([item for item in entries if item["path"] == "legacy.txt"]), 2)
        expired = next(item for item in entries if item["path"] == "expired")
        with receiver.store.transaction() as db:
            db.execute("UPDATE archives SET archived_at = 1 WHERE folder = ? AND id = ?", (fid, expired["id"]))
        self.assertTrue(Path(expired["archive_path"]).is_file())
        with self.assertRaises(HTTPError) as error:
            request(api, archive_url + "/" + expired["id"] + "/restore", "POST")
        self.assertEqual(error.exception.code, 403)
        request(api, "/api/v2/client/settings", "PATCH", {"sync_trash_ttl": 1})
        self.eventually(lambda: not Path(expired["archive_path"]).exists())
        self.assertTrue(legacy_path.is_file())
        self.assertEqual(folder.records[path].entry[b"sig"], tombstone)
        self.assertEqual(folder.records[path].entry[b"main"][b"state"], 2)
        self.assertFalse((output / "expired").exists())
        resources.close()
        receiver, _ = self.start_node("receiver", sync_trash_ttl=0)
        self.assertEqual(receiver.sync_trash_ttl, 1)

    def test_default_rescan_interval_is_600s_and_decoupled_from_peer_sync(self):
        store = Store(self.root / "defaults-state")
        self.addCleanup(store.close)
        default_node = Node(store, {"directory_root": str(self.root), "lan_discovery": False, "enable_dht": False,
                                    "enable_utp": False, "enable_file_system_notifications": False})
        self.assertEqual(default_node.interval, 600.0)
        self.assertEqual(default_node.sync_interval, 3.0)

        fast_store = Store(self.root / "fast-state")
        self.addCleanup(fast_store.close)
        fast_node = Node(fast_store, {"directory_root": str(self.root), "folder_rescan_interval": 0.25,
                                      "lan_discovery": False, "enable_dht": False, "enable_utp": False,
                                      "enable_file_system_notifications": False})
        self.assertEqual(fast_node.interval, 0.25)
        self.assertEqual(fast_node.sync_interval, 0.25)

        sender, _ = self.start_node("decoupled-sender", folder_rescan_interval=0.2,
                                    enable_file_system_notifications=False)
        receiver, _ = self.start_node("decoupled-receiver", folder_rescan_interval=600,
                                      enable_file_system_notifications=False)
        receiver.sync_interval = 0.2
        source, output = self.root / "decoupled-src", self.root / "decoupled-dst"
        source.mkdir()
        output.mkdir()
        key = StandardKey.generate(version=2)
        sender.add_folder(str(source), key, searchlan=False)
        folder = receiver.add_folder(str(output), StandardKey(key.read_key), searchlan=False,
                                     hosts=[f"127.0.0.1:{sender.peer_port}"])
        scan_count = 0
        original_scan = folder.scan

        def counted_scan(*args, **kwargs):
            nonlocal scan_count
            scan_count += 1
            return original_scan(*args, **kwargs)

        folder.scan = counted_scan
        self.eventually(lambda: scan_count >= 1)
        initial_scans = scan_count
        (source / "late.txt").write_bytes(b"arrived via decoupled sync")
        self.eventually(lambda: (output / "late.txt").is_file()
                        and (output / "late.txt").read_bytes() == b"arrived via decoupled sync")
        # Periodic peer sync pulled the remote file without triggering extra full directory scans.
        self.assertEqual(scan_count, initial_scans)

    def test_incoming_bittorrent_handshake_closes_without_error_log(self):
        import socket
        from contextlib import nullcontext
        from types import SimpleNamespace
        from rustle_sync.daemon import PeerHandler
        from rustle_sync.protocol import SocketWire

        def run_opening(payload):
            server_sock, client_sock = socket.socketpair()
            try:
                client_sock.sendall(payload)
                client_sock.shutdown(socket.SHUT_WR)
                node = SimpleNamespace(
                    sync_max_time_diff=600,
                    _on_incoming_authenticated=lambda *a, **kw: None,
                    _on_incoming_closed=lambda *a, **kw: None,
                    _tunnel_compression_kwargs=lambda: {},
                    track_socket=lambda sock, timeout=30: nullcontext(SocketWire(sock, timeout=timeout)),
                    get_share=lambda share: None,
                    peer_id=b"\x20" + bytes(19),
                    name="test",
                    advanced=None,
                )
                server = SimpleNamespace(node=node)
                with self.assertLogs("rustle_sync.daemon", level="DEBUG") if payload[:4] != b"\x13Bit" else nullcontext() as cm:
                    PeerHandler(server_sock, ("127.0.0.1", 12345), server)
                return cm.output if payload[:4] != b"\x13Bit" else []
            finally:
                server_sock.close()
                client_sock.close()

        with patch("rustle_sync.daemon.log.debug") as debug_log:
            run_opening(b"\x13BitTorrent protocol" + bytes(48))
            debug_log.assert_not_called()

        logs = run_opening((45).to_bytes(4, "big"))
        self.assertTrue(any("Invalid advanced TLS opening length" in line for line in logs), logs)
