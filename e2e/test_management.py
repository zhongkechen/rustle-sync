# SPDX-License-Identifier: MPL-2.0

"""REST and legacy management workflows."""

import base64
from contextlib import closing
from hashlib import sha1, shake_256
import json
import os
import socket
import sqlite3
import sys
import time
from pathlib import Path

from client_adapters import AdapterHTTPError
from fixtures import DaemonTestCase
from http_helpers import legacy_session, raw_request, wait_until
from disk_contract import stopped_data
from profiles import requires_version
from rustle_adapter import rustle_spec
from sync_scenarios import observe_for, wait_for, write
from wait_policy import quiet_window


class ManagementTests(DaemonTestCase):
    @requires_version("v2", feature="management")
    def test_legacy_webui_context_default(self):
        node = self.start_node("default-context")
        _, call = legacy_session(node)
        self.assertEqual(call("getwebuicontext"), (200, {"status": 200, "context": "{}"}))

    @requires_version("v2", feature="management")
    def test_legacy_webui_context_and_info_authenticated_restart(self):
        context = ' { "layout": ["列表", 1], "flag": true } '
        node = self.make_node("configured-context", api_key="test-info-api-key")
        node.config["webui"] = {"login": "fixture", "password": node.http_password,
                                "api_key": node.api_key, "context": context}
        node.start(10)
        auth = "Basic " + base64.b64encode(f"fixture:{node.http_password}".encode()).decode()

        def check():
            token, call = legacy_session(node, auth=auth)
            for action in ("getwebuicontext", "getappinfo", "getsysteminfo"):
                path = f"/gui/?action={action}&token={token}"
                self.assertEqual(raw_request(node.http_port, "GET", path)[0], 401)
                self.assertEqual(raw_request(node.http_port, "GET", path,
                                             headers={"Authorization": auth})[0], 400)
            self.assertEqual(call("getwebuicontext"),
                             (200, {"status": 200, "context": context}))
            code, app = call("getappinfo")
            self.assertEqual(code, 200)
            self.assertEqual(app, {"status": 200, "value": {"branding": "Rustle Sync",
                             "install": "standalone", "placeholders_enabled": True}})
            code, system = call("getsysteminfo")
            self.assertEqual(code, 200)
            if sys.platform == "win32":
                # Native login identity, not a POSIX uid or an environment hint.
                try:
                    username = os.getlogin()
                except OSError:
                    username = ""
            else:
                import pwd
                try:
                    username = pwd.getpwuid(os.geteuid()).pw_name
                except KeyError:
                    username = ""
            self.assertEqual(system, {"status": 200, "value": {
                "os": "macos" if sys.platform == "darwin" else sys.platform,
                "hostname": socket.gethostname(), "language": "zh-CN", "username": username}})
            # These are allowlisted metadata, not the full startup configuration.
            self.assertNotIn(node.http_password, json.dumps([app, system]))
            self.assertNotIn(node.api_key, json.dumps([app, system]))
            self.assertNotIn(str(node.root), json.dumps([app, system]))
            return call

        old_call = check()
        node.stop()
        node.start(10)
        self.assertEqual(old_call("getwebuicontext")[0], 400)
        check()

    @requires_version("v2", feature="management")
    def test_file_listing_preserves_distinct_byte_paths(self):
        node = self.start_node("raw-file-list")
        folder = node.root / "raw-files"
        folder.mkdir()
        # Fixed protocol IDs hash the original basename bytes, not the JSON
        # display string. Exercise valid UTF-8 on every platform. On Linux
        # additionally create both invalid UTF-8 basenames alongside U+FFFD
        # to catch lossy decoding and identity collisions. macOS filesystems
        # cannot be assumed to represent arbitrary invalid UTF-8 names.
        files = [
            ("a-\ufffd".encode(), "cc2514a55e60443395f4e0c3869fdc2dbca96027", "a-\ufffd", 3),
            ("a-一".encode(), "82bf1ed480b0f31b52622d3e2e73671fcba284d0", "a-一", 4),
            ("a-二".encode(), "9a802b7ceba6f12c544d26e593a2d185d8299b00", "a-二", 5),
        ]
        if sys.platform == "linux":
            files.extend([
                (b"a-\xfe", "5aaec1bcb5e1b2d0db804f17d50b7b90cf305680", r"a-\xfe", 1),
                (b"a-\xff", "6556dfd3f33332a352452cd072e86612c69f6137", r"a-\xff", 2),
            ])
        expected = {file_id: size for _, file_id, _, size in files}
        displayed = {file_id: display for _, file_id, display, _ in files}
        for name, _, _, size in files:
            # Exclusive creation prevents an aliased host path from hiding
            # a collision in the fixture itself.
            with open(os.fsencode(folder) + b"/" + name, "xb") as stream:
                stream.write(bytes([size]) * size)
        added = node.http("POST", "folders", {
            "path": str(folder), "version": 2, "force": True,
            "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
        })
        endpoint = f"folders/{added['id']}/files"

        def check():
            self.assertTrue(wait_until(lambda: len(node.http("GET", endpoint)["files"])
                                       == len(expected), timeout=10))
            rows = node.http("GET", endpoint)["files"]
            self.assertEqual({row["id"]: row["size"] for row in rows}, expected)
            self.assertEqual(len({row["path"] for row in rows}), len(expected))
            self.assertEqual(len({row["name"] for row in rows}), len(expected))
            self.assertEqual({row["id"]: row["path"] for row in rows}, displayed)
            self.assertEqual({row["id"]: row["name"] for row in rows}, displayed)
            _, legacy = legacy_session(node)
            code, result = legacy("getfileslist", folderid=added["id"], path="")
            self.assertEqual(code, 200)
            self.assertEqual({row["id"]: row["path"] for row in result["value"]["files"]}, displayed)
            for row in rows:
                self.assertEqual(node.http("GET", endpoint + "/" + row["id"]), row)
                self.assertEqual(row["progress"], 100)
        check()
        node.stop()
        node.start(10)
        check()

    @staticmethod
    def byte_path_fixture_names(*, raw_bytes):
        names = [
            ("nested/a-\ufffd".encode(), "nested/a-\ufffd"),
            ("nested/a-一".encode(), "nested/a-一"),
            (b"ff", "ff"),
        ]
        if raw_bytes and sys.platform == "linux":
            names.extend([
                (b"nested/a-\xfe", r"nested/a-\xfe"),
                (b"nested/a-\xff", r"nested/a-\xff"),
                (b"\xff", r"\xff"),
            ])
        return names

    @staticmethod
    def write_byte_path_fixture(source, names):
        # Keep the literal spelling ff and, when the protocol fixture is used,
        # the three filenames that collide under lossy UTF-8 conversion.
        records = {}
        for index, (raw, display) in enumerate(names, 1):
            content = bytes([index]) * index
            path = Path(os.fsdecode(os.fsencode(source.share) + b"/" + raw))
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(content)
            records[raw] = (sha1(raw).hexdigest(), display, content)
        return records

    @requires_version("v3", feature="selective-sync")
    def test_utf8_path_selection_and_exclusion_survive_restart(self):
        # UTF-8 filenames are the original client's documented input contract.
        # Keep native-peer coverage for Unicode and hex-looking literal names.
        self.check_byte_path_selection_and_restart(
            self.peer_command, raw_bytes=False,
        )

    @requires_version("v3", feature="selective-sync",
                      peer_fixture="Python raw-byte-path publisher")
    def test_byte_path_selection_and_exclusion_survive_restart(self):
        # The original client's filename contract is UTF-8. A real
        # subprocess running the packaged Python daemon supplies signed
        # records for all byte paths without changing the target assertions.
        self.check_byte_path_selection_and_restart(
            rustle_spec([sys.executable, "-m", "rustle_sync"]), raw_bytes=True,
        )

    def check_byte_path_selection_and_restart(self, source_command, *, raw_bytes):
        target = self.start_node("raw-path-target")
        source = self.start_node("raw-path-source", command=source_command)
        owner = source.add("ab")
        records = self.write_byte_path_fixture(
            source, self.byte_path_fixture_names(raw_bytes=raw_bytes),
        )
        replica = target.http("POST", "folders", {
            "path": str(target.share), "secret": owner["read_key"],
            "selectivesync": True, "deletetotrash": False,
            "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
        })
        fid = replica["id"]
        target.connect(fid, source)
        route = f"folders/{fid}/files"

        def check_rows():
            rows = {row["id"]: row for row in target.http("GET", route)["files"] if row["type"] == 1}
            if set(rows) != {file_id for file_id, _, _ in records.values()}:
                return None
            for file_id, display, content in records.values():
                self.assertEqual(rows[file_id]["path"], display)
                self.assertEqual(rows[file_id]["size"], len(content))
                detail = target.http("GET", f"{route}/{file_id}")
                self.assertEqual((detail["id"], detail["path"], detail["size"]),
                                 (file_id, display, len(content)))
            return rows

        wait_for("all distinct byte paths indexed", 20, check_rows)

        def target_path(raw):
            return Path(os.fsdecode(os.fsencode(target.share) + b"/" + raw))

        def check_selection(selected):
            rows = check_rows()
            if rows is None:
                return False
            for raw, (file_id, _, content) in records.items():
                chosen = raw in selected
                if rows[file_id]["selectedfordownload"] != chosen:
                    return False
                path = target_path(raw)
                if chosen:
                    if not path.is_file() or path.read_bytes() != content or rows[file_id]["progress"] != 100:
                        return False
                elif path.exists():
                    return False
            return True

        self.assertTrue(check_selection(set()))
        choose = b"nested/a-\xfe" if raw_bytes and sys.platform == "linux" else "nested/a-一".encode()
        keep = b"\xff" if raw_bytes and sys.platform == "linux" else "nested/a-\ufffd".encode()
        target.http("PATCH", f"{route}/{records[choose][0]}", {"download": True})
        wait_for("REST selects exactly one byte path", 20, lambda: check_selection({choose}))
        _, legacy = legacy_session(target)
        status, _ = legacy("setfilemode", folderid=fid, path=records[keep][1], selected=1)
        self.assertEqual(status, 200)
        wait_for("legacy selection preserves raw identity", 20, lambda: check_selection({choose, keep}))
        # Choose literal ff as well, and evict only the first path. No sibling
        # may disappear or become wanted because its display looks similar.
        target.http("PATCH", f"{route}/{records[b'ff'][0]}", {"download": True})
        wait_for("literal hex-looking filename selected", 20, lambda: check_selection({choose, keep, b"ff"}))
        target.http("PATCH", f"{route}/{records[choose][0]}", {"download": False})
        wait_for("only the requested byte path evicted", 20, lambda: check_selection({keep, b"ff"}))

        target.stop()
        [(raw_config,)] = stopped_data(target, "SELECT config FROM folders WHERE id=?", (fid,))
        config = json.loads(raw_config)
        self.assertEqual(config["format"], "B")
        self.assertEqual(set(config["selected"]), {keep.hex(), b"ff".hex()})
        self.assertEqual(set(config["excluded"]), {choose.hex()})
        target.start(10)
        wait_for("same byte choices after restart", 20, lambda: check_selection({keep, b"ff"}))
        for raw, (_, _, content) in records.items():
            self.assertEqual(Path(os.fsdecode(os.fsencode(source.share) + b"/" + raw)).read_bytes(), content)

    @requires_version("v3", feature="selective-sync",
                      peer_fixture="Python raw-byte-path receiver")
    def test_byte_path_publisher_preserves_exact_bytes(self):
        # Exercise raw-path publication by the tested implementation in the
        # opposite direction, not just reception from the Python fixture.
        target = self.start_node("raw-path-publisher")
        receiver = self.start_node(
            "raw-path-receiver", command=rustle_spec([sys.executable, "-m", "rustle_sync"]),
        )
        owner = target.add("ab")
        records = self.write_byte_path_fixture(
            target, self.byte_path_fixture_names(raw_bytes=True),
        )
        replica = receiver.add("ab", owner["read_key"])
        receiver.connect(replica["id"], target)
        route = f"folders/{owner['id']}/files"

        def received_all():
            rows = {row["id"]: row for row in target.http("GET", route)["files"] if row["type"] == 1}
            if set(rows) != {file_id for file_id, _, _ in records.values()}:
                return False
            for raw, (file_id, display, payload) in records.items():
                self.assertEqual(rows[file_id]["path"], display)
                self.assertEqual(rows[file_id]["size"], len(payload))
                path = Path(os.fsdecode(os.fsencode(receiver.share) + b"/" + raw))
                if not path.is_file() or path.read_bytes() != payload:
                    return False
            # A lossy display alias must not appear in place of or in
            # addition to a filename. Inspect only ordinary shared files.
            root_bytes = os.fsencode(receiver.share)
            files = set()
            for directory, subdirs, filenames in os.walk(root_bytes):
                if directory == root_bytes and b".sync" in subdirs:
                    subdirs.remove(b".sync")
                files.update(os.path.relpath(os.path.join(directory, f), root_bytes)
                             for f in filenames)
            return files == set(records)

        wait_for("all distinct signed byte paths published and downloaded", 20, received_all)
        # All fixture input bytes remain intact; only the target's API is
        # inspected, and no fixture implementation storage is queried.
        for raw, (_, _, payload) in records.items():
            self.assertEqual(Path(os.fsdecode(os.fsencode(target.share) + b"/" + raw)).read_bytes(), payload)

    @requires_version("v2", feature="management")
    def test_new_peer_ids_use_standard_prefix_and_existing_identity_is_preserved(self):
        identities = set()
        for i in range(3):
            with self.subTest(volume=i):
                node = self.start_node(f"peer-id-{i}")
                db_path = node.state / "rustle-sync.sqlite3"

                def persisted():
                    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
                        row = db.execute("SELECT value FROM settings WHERE name='peer_id'").fetchone()
                    return json.loads(row[0])

                try:
                    peer_id = node.http("GET", "client")["peerid"]
                    self.assertRegex(peer_id, r"^20[0-9a-f]{38}$")
                    self.assertNotIn(peer_id, identities)
                    identities.add(peer_id)
                    self.assertEqual(persisted(), peer_id)
                finally:
                    node.stop()
                node.start(10)
                try:
                    self.assertEqual(node.http("GET", "client")["peerid"], peer_id)
                    self.assertEqual(persisted(), peer_id)
                finally:
                    node.stop()

        # Seed a historical ID in this disposable, stopped volume. New-ID
        # generation must not rewrite it or normalize its first byte.
        old = "1f" + "a5" * 19
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("UPDATE settings SET value=? WHERE name='peer_id'", (json.dumps(old),))
        node.start(10)
        self.assertEqual(node.http("GET", "client")["peerid"], old)
        self.assertEqual(persisted(), old)

    @requires_version("v2", feature="management")
    def test_rejected_client_settings_update_leaves_all_values_unchanged(self):
        node = self.start_node("settings-validation")
        initial = {"devicename": "Before", "defaultsynclevel": 2,
                   "share_file_ttl": 3600, "dlrate": 256}
        node.http("PATCH", "client/settings", initial)

        def assert_settings(expected):
            current = node.http("GET", "client/settings")
            self.assertEqual({key: current[key] for key in expected}, expected)
            _, legacy = legacy_session(node)
            status, value = legacy("settings")
            self.assertEqual(status, 200)
            self.assertEqual({key: value["value"][key] for key in expected}, expected)

        def patch_settings(legacy_api, values):
            if legacy_api:
                _, legacy = legacy_session(node)
                status, result = legacy("setsettings", **values)
                return status, result["value"] if status == 200 else None
            try:
                return 200, node.http("PATCH", "client/settings", values)
            except AdapterHTTPError as exc:
                return exc.status, None

        for legacy_api in (False, True):
            for invalid in ({"defaultsynclevel": 9}, {"share_file_ttl": 365 * 86400 + 1},
                            {"share_file_ttl": -1}):
                with self.subTest(legacy=legacy_api, invalid=invalid):
                    # A valid multi-field prefix must not be applied when a
                    # later field makes the complete request invalid.
                    node.http("PATCH", "client/settings", initial)
                    update = {"devicename": "Rejected", "defaultsynclevel": 1,
                              "share_file_ttl": 7200, "dlrate": 512, **invalid}
                    status, _ = patch_settings(legacy_api, update)
                    self.assertEqual(status, 400)
                    assert_settings(initial)
                    node.stop()
                    node.start(10)
                    assert_settings(initial)

            updated = {"devicename": "Accepted", "defaultsynclevel": 1,
                       "share_file_ttl": 7200, "dlrate": 512}
            status, result = patch_settings(legacy_api, updated)
            self.assertEqual(status, 200)
            self.assertEqual({key: result[key] for key in updated}, updated)
            assert_settings(updated)
            node.stop()
            node.start(10)
            assert_settings(updated)

    @requires_version("v2", feature="management")
    def test_receive_directory_prompt_setting_is_shared_and_persistent(self):
        node = self.start_node("receive-directory-prefs")
        first, second = node.share / "first", node.share / "second"
        first.mkdir()
        second.mkdir()

        def assert_settings(path, show):
            settings = node.http("GET", "client/settings")
            self.assertEqual(settings["files_default_path"], str(path))
            self.assertIs(settings["files_default_show_always"], show)
            self.assertIs(type(settings["network_reloads"]), int)
            _, legacy = legacy_session(node)
            status, result = legacy("filejobpath")
            self.assertEqual(status, 200)
            self.assertEqual(result["value"]["path"], str(path))
            self.assertIs(result["value"]["show_always"], show)

        initial = node.http("GET", "client/settings")
        self.assertIs(initial["files_default_show_always"], True)
        result = node.http("PATCH", "client/settings", {"files_default_show_always": False})
        self.assertIs(result["files_default_show_always"], False)
        assert_settings(initial["files_default_path"], False)

        node.http("PATCH", "client/settings", {"files_default_path": str(first)})
        assert_settings(first, False)
        result = node.http("PATCH", "client/settings",
                           {"files_default_path": str(second), "files_default_show_always": True})
        self.assertIs(result["files_default_show_always"], True)
        assert_settings(second, True)
        with self.assertRaises(AdapterHTTPError) as invalid:
            node.http("PATCH", "client/settings",
                      {"files_default_path": str(first), "files_default_show_always": "false"})
        self.assertEqual(invalid.exception.status, 400)
        assert_settings(second, True)
        node.http("PATCH", "client/settings", {"files_default_show_always": False})
        node.stop()
        node.start(10)
        assert_settings(second, False)

    @requires_version("v2", feature="diagnostics")
    def test_legacy_diagnostics_reports_payload_and_recovers_folder_warning(self):
        target = self.start_node("legacy-diagnostic-target", download_limit=512, api_key="fixture-api")
        peer = self.start_node("legacy-diagnostic-peer", command=self.peer_cli_command)
        owned = peer.add("ab")
        from compat import allocate_ports
        [unavailable] = allocate_ports(1)
        followed = target.http("POST", "folders", {"path": str(target.share), "secret": owned["read_key"],
                               "known_hosts": [f"127.0.0.1:{unavailable}"], "searchlan": False,
                               "searchdht": False, "usetracker": False, "relay": False})
        fid = followed["id"]
        _, legacy = legacy_session(target)

        def call(action, **params):
            status, result = legacy(action, **params)
            self.assertEqual(status, 200, action)
            return result["value"]

        def traffic():
            result = call("getsessionstats")
            rest = target.http("GET", "client/session")
            for field in ("max_speed", "transferred", "total_transferred"):
                self.assertEqual(set(result[field]), {"up", "down"})
                for direction in ("up", "down"):
                    self.assertIs(type(result[field][direction]), int)
                    self.assertGreaterEqual(result[field][direction], 0)
                    self.assertGreaterEqual(rest[field][direction], result[field][direction])
            return result

        self.assertTrue(call("version"))
        self.assertEqual(legacy("getsyncfolders")[0], 200)
        idle = {"up": 0, "down": 0}
        for field in ("max_speed", "transferred", "total_transferred"):
            self.assertEqual(traffic()[field], idle)
        self.assertEqual(call("getpeersstat"), [])
        self.assertEqual(call("getlockedfiles", id=fid, isfolder=1, limit=10), [])
        disks = call("getdisksinfo")
        self.assertTrue(disks)
        self.assertTrue(all(disk["total"] > 0 and disk["used"] >= 0 and disk["free"] >= 0 for disk in disks))
        self.assertEqual(call("getperformancewarnings"),
                         [{"id": disk["id"], "path": disk["path"], "message": "No available disk space"}
                          for disk in disks if disk["free"] == 0])
        self.assertEqual(raw_request(target.http_port, "GET", "/gui/?action=getsessionstats")[0], 401)
        for args in ({"type": 3, "from": 0, "to": 1}, {"type": 0, "from": 2, "to": 1},
                     {"type": 0, "from": "bad", "to": 1}):
            self.assertEqual(legacy("getchartdata", **args)[0], 400)
        self.assertEqual(legacy("getwarnings", id="unknown", isfolder=1)[0], 404)
        self.assertEqual(legacy("getlockedfiles", id=fid, isfolder=0)[0], 400)
        self.assertEqual(legacy("getlockedfiles", id=fid, limit=1001)[0], 400)

        def warnings():
            rows = call("getwarnings", id=fid, isfolder=1, all=1, full=1)
            self.assertTrue(all(row["folder"] == fid and row["message"] for row in rows))
            return rows

        wait_until(warnings, timeout=20)
        # Remove the unavailable address and use the real owner, so the same
        # folder must recover without being unregistered.
        target.http("DELETE", f"folders/{fid}/knownhosts")
        target.connect(fid, peer)
        content = shake_256(b"session transfer diagnostics").digest(4 * 1024 * 1024)
        name = "diagnostics.bin"
        output = target.share / name
        write(peer, name, content)
        def active():
            return traffic()["transferred"]["down"] > 0 and not output.exists()
        wait_for("recorded payload during active download", 20, active)
        wait_for("diagnostics payload arrives", 30, lambda: output.is_file() and output.read_bytes() == content)
        wait_until(lambda: not warnings(), timeout=15)
        self.assertEqual(call("getlockedfiles", id=fid, isfolder=1), [])
        rows = call("getpeersstat")
        peer_id = peer.control("device_identity")["peerid"]
        self.assertTrue(any(row["transfer_id"] == fid and row["id"] == peer_id for row in rows))
        before = traffic()
        self.assertGreaterEqual(before["transferred"]["down"], len(content))
        self.assertGreater(before["max_speed"]["down"], 0)
        self.assertEqual(before["total_transferred"], before["transferred"])

        def chart(kind):
            return call("getchartdata", type=kind, **{"from": 0, "to": int(time.time())})
        wait_for("nonzero sampled transfer chart", 15, lambda: any(p["value"] > 0 for p in chart(1)))
        self.assertTrue(chart(0))
        self.assertTrue(chart(2))
        chart_before = chart(1)
        history = target.http("GET", "client/history")["history"]
        reset = call("resetsessionstats")
        self.assertEqual(reset["transferred"], idle)
        self.assertEqual(reset["max_speed"], idle)
        self.assertEqual(reset["total_transferred"], before["total_transferred"])
        self.assertEqual(traffic(), reset)
        self.assertEqual(chart(1)[:len(chart_before)], chart_before)
        self.assertTrue(set(row["id"] for row in history).issubset(
            {row["id"] for row in target.http("GET", "client/history")["history"]}))
        # The modern reset has the same traffic baseline and preserves totals.
        current = target.http("POST", "client/session/reset", {})
        self.assertEqual(current["transferred"], idle)
        self.assertEqual(current["total_transferred"], before["total_transferred"])
        self.assertEqual(current["max_speed"], idle)

    @requires_version("v2", feature="diagnostics")
    def test_legacy_session_stats_measures_upload(self):
        target = self.start_node("session-upload-target", upload_limit=512)
        peer = self.start_node("session-upload-peer", command=self.peer_cli_command)
        owned = target.add("ab")
        joined = peer.add("ab", owned["read_key"])
        peer.connect(joined["id"], target)
        _, legacy = legacy_session(target)

        def stats():
            status, result = legacy("getsessionstats")
            self.assertEqual(status, 200)
            return result["value"]

        self.assertEqual(stats()["total_transferred"], {"up": 0, "down": 0})
        payload = shake_256(b"session upload statistics").digest(3 * 1024 * 1024)
        name = "upload.bin"
        received = peer.share / name
        write(target, name, payload)
        wait_for("actual upload bytes while transfer is active", 20,
                 lambda: stats()["transferred"]["up"] > 0 and not received.exists())
        wait_for("upload completes", 30, lambda: received.is_file() and received.read_bytes() == payload)
        result = stats()
        self.assertGreaterEqual(result["transferred"]["up"], len(payload))
        self.assertEqual(result["transferred"]["down"], 0)
        self.assertGreater(result["max_speed"]["up"], 0)
        self.assertEqual(result["max_speed"]["down"], 0)
        self.assertEqual(result["transferred"], result["total_transferred"])

    @requires_version("v2", feature="diagnostics")
    def test_diagnostics_history_events_and_preferences(self):
        from concurrent.futures import ThreadPoolExecutor
        node = self.start_node("diagnostics")
        # Consume the startup event and wait for new settings activity.
        cursor = node.http("GET", "events")["next"]
        with ThreadPoolExecutor(max_workers=1) as workers:
            event = workers.submit(node.http, "GET", f"events?after={cursor}&timeout=5")
            time.sleep(0.15)
            self.assertFalse(event.done(), "Event request must wait for new activity")
            node.http("PATCH", "client/settings", {"dlrate": 1234})
            items = event.result(timeout=8)["events"]
        self.assertTrue(any(item["kind"] == "management" for item in items))
        matches = node.http("GET", "client/history?kind=management&q=settings")["history"]
        self.assertTrue(matches)
        self.assertFalse(node.http("GET", "client/history?kind=alert&q=settings")["history"])
        [pref] = node.http("GET", "client/preferences?q=dlrate")["preferences"]
        self.assertEqual(pref["value"], 1234)
        node.http("POST", "client/preferences/reset", {"name": "dlrate"})
        self.assertEqual(node.http("GET", "client/settings")["dlrate"], pref["default"])
        counters = node.http("POST", "client/session/reset", {})
        self.assertEqual(counters["completed_tunnels"], 0)
        self.assertEqual(counters["completed_outbound_tunnels"], 0)
        self.assertEqual(counters["outbound_contacts"], dict.fromkeys((
            "direct_attempts", "direct_failures", "direct_reconciled",
            "direct_skipped", "relay_attempts", "relay_deferrals", "worker_threads",
        ), 0))
        self.assertGreater(counters["since"], 0)
        wait_until(lambda: node.http("GET", "debug/metrics")["samples"])
        self.assertTrue(node.http("GET", "debug/log.json")["lines"])
        _, legacy = legacy_session(node)
        status, data = legacy("history", length=1000, startid=1)
        self.assertEqual(status, 200)
        self.assertTrue(data["value"])
        status, data = legacy("events", after=cursor, timeout=0)
        self.assertEqual(status, 200)
        self.assertTrue(data["value"])
        node.stop()
        node.start(10)
        self.assertTrue(node.http("GET", "client/history?kind=management&q=settings")["history"])
        jobs = node.http("DELETE", f"debug/log?before={int(time.time()) + 1}")
        self.assertGreater(jobs["removed"], 0)
        self.assertFalse(node.http("GET", "client/history?kind=management&q=settings")["history"])

    @requires_version("v2", feature="diagnostics")
    def test_diagnostics_file_history_filters_verified_download(self):
        sender = self.start_node("history-source", command=self.peer_cli_command)
        receiver = self.start_node("history-target")
        owner = sender.add("ab")
        followed = receiver.add("ab", owner["read_key"])
        receiver.connect(followed["id"], sender)
        content = b"verified diagnostic file" * 1000
        (sender.share / "history-example.bin").write_bytes(content)
        received = receiver.share / "history-example.bin"
        wait_until(lambda: received.is_file() and received.read_bytes() == content, timeout=20)
        route = f"client/history?kind=file&q=history-example.bin&folder={followed['id']}"
        wait_until(lambda: receiver.http("GET", route)["history"], timeout=10)
        events = receiver.http("GET", route)["history"]
        self.assertTrue(all(event["folder"] == followed["id"] for event in events))
        self.assertNotIn(owner["key"], json.dumps(events))

    def synced_folder_status(self):
        sender = self.start_node("folder-status-source", command=self.peer_cli_command)
        receiver = self.start_node("folder-status-target")
        owned = sender.add("ab")
        followed = receiver.add("ab", owned["read_key"])
        fid = followed["id"]
        self.assertEqual(receiver.http("GET", f"folders/{fid}")["lastsync"], 0)
        receiver.connect(fid, sender)
        (sender.share / "status.txt").write_bytes(b"observable status")
        wait_until(lambda: (receiver.share / "status.txt").is_file(), timeout=20)

        def status():
            [folder] = receiver.http("GET", "folders")["folders"]
            return folder
        wait_until(lambda: status()["lastsync"] > 0 and status()["onlinepeerscount"] > 0)
        return receiver, fid, status

    @requires_version("v2", feature="management")
    def test_folder_status_reports_sync_activity_and_preferences(self):
        receiver, fid, status = self.synced_folder_status()
        current = status()
        self.assertEqual(current["id"], fid)
        self.assertTrue(current["has_key"])
        self.assertFalse(current["paused"])
        self.assertFalse(current["selectivesync"])
        self.assertEqual(current["error"], 0)
        self.assertNotIn("secret", current)
        activity = receiver.http("GET", "folders/activity")["activity"][0]
        self.assertGreater(activity["lastsync"], 0)
        receiver.http("PATCH", f"folders/{fid}/prefs", {"paused": True})
        current = status()
        self.assertTrue(current["paused"])
        self.assertFalse(current["selectivesync"])
        self.assertEqual((receiver.share / "status.txt").read_bytes(), b"observable status")

    @requires_version("v3", feature="management")
    def test_folder_status_preserves_download_when_selective_sync_enabled(self):
        receiver, fid, status = self.synced_folder_status()
        self.assertFalse(status()["selectivesync"])
        receiver.http("PATCH", f"folders/{fid}/prefs", {"paused": True})
        receiver.http("PATCH", f"folders/{fid}", {"synclevel": 1})
        current = status()
        self.assertTrue(current["paused"])
        self.assertTrue(current["selectivesync"])
        files = receiver.http("GET", f"folders/{fid}/files")["files"]
        downloaded = next(file for file in files if file["path"] == "status.txt")
        self.assertTrue(downloaded["selectedfordownload"])
        self.assertEqual((receiver.share / "status.txt").read_bytes(), b"observable status")

    @requires_version("v2", feature="management")
    def test_folder_status_reports_last_sync_for_responder(self):
        # The target only serves state: the peer initiates every session, so
        # the target never runs its own outbound reconcile. Its lastsync
        # must still advance once the peer has synced from it.
        owner = self.start_node("folder-status-owner")
        reader = self.start_node("folder-status-reader", command=self.peer_cli_command)
        owned = owner.add("ab")
        fid = owned["id"]
        self.assertEqual(owner.http("GET", f"folders/{fid}")["lastsync"], 0)
        followed = reader.add("ab", owned["read_key"])
        reader.connect(followed["id"], owner)
        (owner.share / "served.txt").write_bytes(b"served by responder")
        wait_until(lambda: (reader.share / "served.txt").is_file(), timeout=20)
        wait_until(lambda: owner.http("GET", f"folders/{fid}")["lastsync"] > 0, timeout=20)

    @requires_version("v2", feature="management")
    def test_initial_folder_preferences_are_persisted_before_sync(self):
        sender = self.start_node("initial-pref-source", command=self.peer_command)
        receiver = self.start_node("initial-pref-target")
        owned = sender.add("ab")
        payload = b"source bytes must remain absent until explicit resume"
        (sender.share / "initial-pref.txt").write_bytes(payload)
        received = receiver.share / "initial-pref.txt"
        request = {"path": str(receiver.share), "secret": owned["read_key"],
                   "paused": True, "usehosts": False, "deletetotrash": False,
                   "transferpriority": 3, "searchlan": False, "search_lan": True,
                   "searchdht": False, "usetracker": False, "relay": False,
                   "known_hosts": [f"127.0.0.1:{sender.peer_port}"]}
        # Reject all request validation errors before a registration exists.
        for invalid in ({"transferpriority": 5}, {"transferpriority": 1.5},
                        {"paused": "false"}):
            with self.subTest(invalid=invalid):
                with self.assertRaises(AdapterHTTPError) as error:
                    receiver.http("POST", "folders", {**request, **invalid})
                self.assertEqual(error.exception.status, 400)
                self.assertEqual(receiver.http("GET", "folders")["folders"], [])
        joined = receiver.http("POST", "folders", request)
        fid = joined["id"]
        route = f"folders/{fid}/prefs"
        expected = {"paused": True, "usehosts": False, "deletetotrash": False,
                    "transferpriority": 3, "searchlan": False, "searchdht": False,
                    "usetracker": False, "relay": False}

        def check(expected):
            actual = receiver.http("GET", route)
            self.assertEqual({name: actual[name] for name in expected}, expected)

        check(expected)
        receiver.http("PATCH", route, {"use_tracker": True, "use_relay_server": True,
                                       "search_lan": True, "use_dht": True})
        expected.update(searchlan=True, searchdht=True, usetracker=True, relay=True)
        check(expected)
        receiver.stop()
        receiver.start(10)
        check(expected)
        # Canonical values win over aliases in both registration and updates.
        receiver.http("PATCH", route, {"usetracker": False, "use_tracker": True,
                                       "relay": False, "use_relay_server": True,
                                       "searchlan": False, "search_lan": True,
                                       "searchdht": False, "use_dht": True, "usehosts": True})
        expected.update(searchlan=False, searchdht=False, usetracker=False, relay=False, usehosts=True)
        check(expected)
        with self.assertRaises(AdapterHTTPError) as error:
            receiver.http("PATCH", route, {"paused": False, "transferpriority": True})
        self.assertEqual(error.exception.status, 400)
        check(expected)

        def paused():
            self.assertFalse(received.exists())
            self.assertEqual(receiver.http("GET", f"folders/{fid}/files")["files"], [])

        observe_for("initial pause with reachable preset peer", quiet_window(3), paused)
        receiver.stop()
        receiver.start(10)
        check(expected)
        observe_for("initial pause survives restart even with reachable preset peer", quiet_window(3), paused)
        receiver.http("PATCH", route, {"paused": False})
        wait_until(lambda: received.is_file() and received.read_bytes() == payload, timeout=20)
        expected["paused"] = False
        check(expected)

    @requires_version("v2", feature="management")
    def test_legacy_folder_preferences_accept_share_key_and_name(self):
        node = self.start_node("legacy-folder-lookup")
        folder = node.http("POST", "folders", {"path": str(node.share), "version": 2,
                           "name": "compat-folder", "searchlan": False})
        _, legacy = legacy_session(node)
        fid = folder["id"]
        self.assertNotEqual(legacy("setfolderpref", secret=folder["secret"], name="wrong",
                                   searchlan="true")[0], 200)
        self.assertFalse(node.http("GET", f"folders/{fid}/prefs")["searchlan"])
        status, _ = legacy("setfolderpref", secret=folder["secret"], name="compat-folder", searchlan="true")
        self.assertEqual(status, 200)
        self.assertTrue(node.http("GET", f"folders/{fid}/prefs")["searchlan"])
        # Legacy HTTP fields are strings; initial transfer priority and
        # pause must also survive the same registration path there.
        other = node.root / "legacy-initial-preferences"
        other.mkdir()
        generated = node.http("POST", "secret", {"version": 2})
        status, result = legacy("addsyncfolder", path=str(other), secret=generated["secret"],
                                transferpriority="3", paused="true", searchlan="false")
        self.assertEqual(status, 200)
        other_id = result["value"].get("folderid", result["value"].get("id"))
        prefs = node.http("GET", f"folders/{other_id}/prefs")
        self.assertEqual(prefs["transferpriority"], 3)
        self.assertTrue(prefs["paused"])
        self.assertFalse(prefs["searchlan"])

    @requires_version("v2", feature="diagnostics")
    def test_session_reports_and_resets_uncompressed_transfer(self):
        sender = self.start_node("uncompressed-stats-source")
        self.assertFalse(sender.http("GET", "client/settings")["tunnel_compress_stream"])
        receiver = self.start_node("uncompressed-stats-target", command=self.peer_cli_command)
        owned = sender.add("ab")
        followed = receiver.add("ab", owned["read_key"])
        content = b"repeatable uncompressed counter fixture\n" * 12000
        (sender.share / "compressible.bin").write_bytes(content)
        receiver.connect(followed["id"], sender)
        path = receiver.share / "compressible.bin"
        wait_until(lambda: path.is_file() and path.read_bytes() == content, timeout=20)
        receiver.stop()
        wait_until(lambda: sender.http("GET", "client/session")["completed_tunnels"] > 0, timeout=15)
        counters = sender.http("GET", "client/session")
        self.assertEqual(counters["compressed_tx_raw_bytes"], 0)
        self.assertEqual(counters["compressed_tx_wire_bytes"], 0)
        reset = sender.http("POST", "client/session/reset", {})
        self.assertEqual(reset["completed_tunnels"], 0)
        self.assertEqual(sender.http("GET", "client/session")["completed_tunnels"], 0)

    # The assisting peer must accept compressed tunnel frames. The baseline
    # still exercises the same diagnostics API with an uncompressed tunnel.
    @requires_version("rustle", feature="diagnostics")
    def test_session_reports_and_resets_compressed_bytes(self):
        sender = self.start_node("compression-stats-source", tunnel_compress_stream=True,
                                 tunnel_compress_delay_size=2048, tunnel_compress_delay_time=15000)
        settings = sender.http("GET", "client/settings")
        self.assertTrue(settings["tunnel_compress_stream"])
        self.assertEqual(settings["tunnel_compress_delay_size"], 2048)
        self.assertEqual(settings["tunnel_compress_delay_time"], 15000)
        self.assertTrue(settings["transfer_job_verify_downloaded_files"])
        receiver = self.start_node("compression-stats-target", command=self.peer_cli_command)
        owned = sender.add("ab")
        followed = receiver.add("ab", owned["read_key"])
        content = b"repeatable compression counter fixture\n" * 12000
        (sender.share / "compressible.bin").write_bytes(content)
        receiver.connect(followed["id"], sender)
        path = receiver.share / "compressible.bin"
        wait_until(lambda: path.is_file() and path.read_bytes() == content, timeout=20)
        receiver.stop()  # Incoming tunnels contribute to the sender's counters when they finish.
        wait_until(lambda: sender.http("GET", "client/session")["compressed_tx_wire_bytes"] > 0, timeout=15)
        counters = sender.http("GET", "client/session")
        self.assertGreater(counters["completed_tunnels"], 0)
        self.assertGreater(counters["compressed_tx_raw_bytes"], counters["compressed_tx_wire_bytes"])
        reset = sender.http("POST", "client/session/reset", {})
        for field in ("completed_tunnels", "compressed_tx_raw_bytes", "compressed_tx_wire_bytes"):
            self.assertEqual(reset[field], 0)
            self.assertEqual(sender.http("GET", "client/session")[field], 0)

    @requires_version("v2", feature="diagnostics")
    def test_healthy_share_does_not_alert_for_redundant_unreachable_route(self):
        sender = self.start_node("healthy-alert-source", command=self.peer_cli_command)
        receiver = self.start_node("healthy-alert-target")
        owned = sender.add("ab")
        item = receiver.http("POST", "folders", {
            "path": str(receiver.share), "secret": owned["read_key"],
            "selectivesync": True, "searchlan": False, "searchdht": False,
            "usetracker": False, "relay": False,
        })
        fid = item["id"]
        receiver.connect(fid, sender)
        route = f"folders/{fid}"
        def file_row(name):
            return next((row for row in receiver.http("GET", route + "/files")["files"]
                         if row["path"] == name), None)

        def select_file(name):
            wait_until(lambda: file_row(name), timeout=20)
            self.assertFalse((receiver.share / name).exists())
            receiver.http("PATCH", f"{route}/files/{file_row(name)['id']}", {"download": True})

        write(sender, "before.txt", b"verified initial content")
        select_file("before.txt")
        wait_until(lambda: (receiver.share / "before.txt").is_file(), timeout=20)
        wait_until(lambda: receiver.http("GET", f"folders/{fid}")["lastsync"] > 0, timeout=20)
        self.assertEqual((receiver.share / "before.txt").read_bytes(), b"verified initial content")
        # Reserve a TCP port without listening, so the second known route
        # really fails, independently of LAN, tracker or relay discovery.
        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as broken:
            broken.bind(("127.0.0.1", 0))
            port = broken.getsockname()[1]
            cursor = {event["id"] for event in receiver.http(
                "GET", f"client/history?kind=alert&folder={fid}")["history"]}
            receiver.http("POST", f"folders/{fid}/knownhosts", {"host": "127.0.0.1", "port": port})

            def no_new_alert():
                history = receiver.http("GET", f"client/history?kind=alert&folder={fid}")["history"]
                self.assertFalse([event for event in history if event["id"] not in cursor])
                self.assertFalse([alert for alert in receiver.http("GET", "alerts")["alerts"]
                                  if alert["folder"] == fid])

            # Observe across multiple real contact retry cycles (2, 4, 8s).
            observe_for("healthy folder with unreachable second route", quiet_window(9), no_new_alert)
            write(sender, "after.txt", b"still synchronizing")
            select_file("after.txt")
            wait_until(lambda: (receiver.share / "after.txt").is_file(), timeout=20)
            self.assertEqual((receiver.share / "after.txt").read_bytes(), b"still synchronizing")
            no_new_alert()

    @requires_version("v2", feature="diagnostics")
    def test_diagnostics_alert_acknowledges_and_marks_notification_read(self):
        node = self.start_node("diagnostic-alert")
        from compat import allocate_ports
        [unavailable] = allocate_ports(1)
        folder = node.http("POST", "folders", {"path": str(node.share), "version": 2,
                           "known_hosts": [f"127.0.0.1:{unavailable}"], "searchlan": False})
        folder_id = folder["id"]
        def alerts():
            return node.http("GET", "alerts")["alerts"]
        wait_until(alerts, timeout=20)
        [alert] = alerts()
        self.assertEqual(alert["folder"], folder_id)
        self.assertTrue(node.http("GET", f"alerts/{folder_id}")["message"])
        node.http("PATCH", f"alerts/{folder_id}", {"acknowledged": True})
        self.assertTrue(node.http("GET", f"alerts/{folder_id}")["acknowledged"])
        notices = node.http("GET", "notifications?kind=alert")["notifications"]
        self.assertTrue(notices)
        node.http("DELETE", f"notifications/{notices[0]['id']}")
        ids = {event["id"] for event in node.http("GET", "notifications")["notifications"]}
        self.assertNotIn(notices[0]["id"], ids)
        node.http("DELETE", f"folders/{folder_id}")
        wait_until(lambda: not alerts(), timeout=12)

    def check_advanced_denial(self, *, peer_owns):
        owner = self.start_node("denial-owner", command=self.peer_cli_command if peer_owns else None)
        applicant = self.start_node("denial-applicant", command=None if peer_owns else self.peer_cli_command)
        if peer_owns:
            owner_id = owner.control("advanced_create", path=str(owner.share))["id"]
            invite = owner.control("advanced_invite", id=owner_id, role="read", require_approval=True)["invite"]
        else:
            owner_id = owner.http("POST", "advanced", {"path": str(owner.share)})["id"]
            invite = owner.http("POST", f"advanced/{owner_id}/invites", {})["invite"]
        route = f"advanced/{owner_id}"
        (owner.share / "private.txt").write_bytes(b"not shared with a denied applicant")
        if peer_owns:
            applicant_id = applicant.http("POST", "advanced", {
                "path": str(applicant.share), "invite": invite, "address": f"127.0.0.1:{owner.peer_port}",
            })["id"]
        else:
            applicant_id = applicant.control("advanced_join", invite=invite,
                                             peer_host="127.0.0.1", remote_port=owner.peer_port)["id"]
        applicant_route = f"advanced/{applicant_id}"

        def pending():
            if peer_owns:
                return owner.control("advanced_pending", id=owner_id)["requests"]
            return owner.http("GET", route + "/requests")["requests"]

        wait_until(pending, timeout=20)
        [request] = pending()
        if peer_owns:
            self.assertEqual(applicant.http("GET", applicant_route)["role"], "pending")
        applicant.stop()  # Require the decision to be delivered on reconnect.
        if peer_owns:
            owner.control("advanced_set_member", id=owner_id, member=request["id"], action="deny")
        else:
            owner.http("POST", route + "/members", {"member": request["id"], "action": "deny"})

        def no_grant():
            self.assertEqual(owner.http("GET", route + "/requests")["requests"], [])
            self.assertEqual(owner.http("GET", route + "/members")["members"], [])

        if not peer_owns:
            no_grant()
            owner.stop()
            owner.start(10)
            no_grant()
            with self.assertRaises(AdapterHTTPError) as rejected:
                owner.http("POST", route + "/members", {"member": request["id"], "action": "approve", "role": "read"})
            self.assertEqual(rejected.exception.status, 400)
            no_grant()
            owner.stop()
            owner.start(10)
            no_grant()
        applicant.start(10)
        if peer_owns:
            wait_until(lambda: applicant.http("GET", applicant_route)["role"] == "denied", timeout=20)
            applicant.stop()
            applicant.start(10)
            self.assertEqual(applicant.http("GET", applicant_route)["role"], "denied")

        def protected_file_absent():
            # A snapshot immediately after startup can precede reconnect.
            # Keep both daemons alive, inspect only the protected path on the
            # assisting peer, and recheck the target's actual management state.
            owner.alive()
            applicant.alive()
            path = applicant.share / "private.txt"
            self.assertFalse(path.exists() or path.is_symlink())
            if peer_owns:
                self.assertEqual(applicant.http("GET", applicant_route)["role"], "denied")
            else:
                no_grant()

        observe_for("denied applicant cannot receive protected file", quiet_window(5), protected_file_absent)

    @requires_version("v3", feature="advanced")
    def test_advanced_owner_denies_pending_enrollment(self):
        self.check_advanced_denial(peer_owns=False)

    @requires_version("v3", feature="advanced")
    def test_advanced_peer_owner_denies_pending_enrollment(self):
        self.check_advanced_denial(peer_owns=True)

    @requires_version("v2", feature="management")
    def test_weekly_schedule_pauses_and_survives_restart(self):
        node = self.start_node("weekly-schedule", api_key="fixture-key")
        rules = [{"day": day, "start": 0, "end": 24, "down_limit": 0, "up_limit": 0} for day in range(7)]
        _, legacy = legacy_session(node)
        status, response = legacy("setscheduler", enabled="true", rules=json.dumps(rules))
        self.assertEqual(status, 200)
        self.assertTrue(response["enabled"])
        self.assertEqual(response["value"]["rules"], rules)
        self.assertTrue(node.http("GET", "client")["paused"])
        self.assertEqual(legacy("pause")[1]["value"], {"paused": True, "sources": [4]})
        self.assertEqual(legacy("setpause", value="true")[1]["value"]["sources"], [1, 4])
        self.assertEqual(legacy("getstatuses")[1]["value"], {
            "loading": False, "paused": True, "sources": [1, 4],
            "speed": {"downspeed": 0, "upspeed": 0},
        })
        self.assertEqual(legacy("setpause", value="false")[1]["value"]["sources"], [4])
        node.stop()
        node.start(10)
        self.assertTrue(node.http("GET", "client")["paused"])
        _, legacy = legacy_session(node)
        status, response = legacy("getscheduler")
        self.assertEqual(status, 200)
        self.assertTrue(response["enabled"])
        self.assertEqual(response["value"]["rules"], rules)
        self.assertEqual(legacy("setscheduler", enabled="false", rules=json.dumps(rules))[0], 200)
        self.assertFalse(node.http("GET", "client")["paused"])
        self.assertEqual(legacy("getstatuses")[1]["value"], {
            "loading": False, "paused": False, "sources": [],
            "speed": {"downspeed": 0, "upspeed": 0},
        })

    @requires_version("v2", feature="management")
    def test_legacy_getstatuses_measures_download_speed(self):
        self.check_legacy_transfer_speed(uploading=False)

    @requires_version("v2", feature="management")
    def test_legacy_getstatuses_measures_upload_speed(self):
        self.check_legacy_transfer_speed(uploading=True)

    def check_legacy_transfer_speed(self, *, uploading):
        target = self.start_node("speed-target", **{
            "upload_limit" if uploading else "download_limit": 512,
        })
        peer = self.start_node("speed-peer", command=self.peer_command)
        owner, receiver = (target, peer) if uploading else (peer, target)
        owned = owner.add("ab")
        joined = receiver.add("ab", owned["read_key"])
        receiver.connect(joined["id"], owner)
        _, legacy = legacy_session(target)
        name = "measured-transfer.bin"
        payload = shake_256(b"observed content transfer speed").digest(3 * 1024 * 1024)
        output = receiver.share / name

        def speed():
            status, result = legacy("getstatuses")
            self.assertEqual(status, 200)
            state = result["value"]
            self.assertEqual({key: state[key] for key in ("loading", "paused", "sources")},
                             {"loading": False, "paused": False, "sources": []})
            measured = state["speed"]
            self.assertEqual(set(measured), {"downspeed", "upspeed"})
            for value in measured.values():
                self.assertIs(type(value), int)
                self.assertGreaterEqual(value, 0)
            return measured

        idle = {"downspeed": 0, "upspeed": 0}
        self.assertEqual(speed(), idle)
        write(owner, name, payload)
        direction = "upspeed" if uploading else "downspeed"
        opposite = "downspeed" if uploading else "upspeed"

        def active():
            measured = speed()
            self.assertEqual(measured[opposite], 0)
            return measured[direction] > 0 and not output.exists()

        wait_for("measured transfer speed before completion", 20, active)
        wait_for("rate-limited file arrives", 30,
                 lambda: output.is_file() and output.read_bytes() == payload)
        wait_for("measured speeds return to idle", 5, lambda: speed() == idle)

    @requires_version("v3", feature="devices")
    def test_m_key_discovers_linked_peer_and_folder(self):
        destination = self.root / "linked-folders"
        destination.mkdir()
        owner = self.start_node("identity", command=self.peer_cli_command, share_basename="Advertised")
        linked = self.start_node("linked", folders_storage_path=str(destination))
        master = owner.control("master_create", name="Linked identity", searchlan=False)
        linked.http("POST", "master", {"secret": master["secret"], "defaultsynclevel": 2,
                                        "searchlan": False, "known_hosts": [f"127.0.0.1:{owner.peer_port}"]})
        wait_until(lambda: linked.http("GET", "master")["identity_name"] == "Linked identity", timeout=15)
        wait_until(lambda: len(linked.http("GET", "master/devices")["devices"]) == 2, timeout=15)
        payload = b"linked without mounting the share manually"
        owner.control("share_create", path=str(owner.share), force=True, version=4,
                      name="Advertised", searchlan=False)
        (owner.share / "advertised.txt").write_bytes(payload)
        received = destination / "Advertised" / "advertised.txt"
        wait_until(lambda: received.is_file() and received.read_bytes() == payload, timeout=20)

    @requires_version("v2", feature="management")
    def test_folder_registration_requires_force_for_nonempty_directory(self):
        node = self.start_node("nonempty-registration")
        api = node.http
        database = node.state / "rustle-sync.sqlite3"

        def registration_state():
            with closing(sqlite3.connect(database)) as db:
                return tuple(db.execute(f"SELECT * FROM {table} ORDER BY 1, 2").fetchall()
                             for table in ("folders", "files", "partial_files"))

        for join in (False, True):
            for populated in (False, True):
                for force in (None, False, True):
                    with self.subTest(join=join, populated=populated, force=force):
                        root = node.root / f"registration-{join}-{populated}-{force}"
                        root.mkdir()
                        if populated:
                            (root / "existing").write_bytes(b"local fixture")
                        payload = {"path": str(root), "version": 2, "searchlan": False,
                                   "searchdht": False, "usetracker": False, "relay": False}
                        if join:
                            payload["secret"] = api("POST", "secret", {"version": 2})["secret"]
                        if force is not None:
                            payload["force"] = force
                        if populated and not force:
                            before = api("GET", "folders")
                            saved = registration_state()
                            with self.assertRaises(AdapterHTTPError) as rejected:
                                api("POST", "folders", payload)
                            self.assertEqual(rejected.exception.status, 400)
                            self.assertEqual(api("GET", "folders"), before)
                            self.assertEqual(registration_state(), saved)
                            self.assertEqual(sorted(p.name for p in root.iterdir()), ["existing"])
                            self.assertEqual((root / "existing").read_bytes(), b"local fixture")
                        else:
                            added = api("POST", "folders", payload)
                            self.assertEqual(added["path"], str(root))
                            if populated:
                                wait_until(lambda: any(item["path"] == "existing" for item in
                                           api("GET", f"folders/{added['id']}/files")["files"]),
                                           timeout=10)
                            api("DELETE", f"folders/{added['id']}")

        # Invalid force values cannot silently authorize registration either.
        root = node.root / "invalid-force"
        root.mkdir()
        (root / "existing").write_bytes(b"local fixture")
        before = api("GET", "folders")
        saved = registration_state()
        for force in (None, "yes", 2, []):
            with self.subTest(invalid_force=force):
                with self.assertRaises(AdapterHTTPError) as rejected:
                    api("POST", "folders", {"path": str(root), "version": 2, "force": force})
                self.assertEqual(rejected.exception.status, 400)
                self.assertEqual(api("GET", "folders"), before)
                self.assertEqual(registration_state(), saved)
                self.assertEqual(sorted(p.name for p in root.iterdir()), ["existing"])
                self.assertEqual((root / "existing").read_bytes(), b"local fixture")

        # Legacy calls use string-valued force, with the same refusal and no
        # registration or local changes. Preserve its writable/read-only error codes.
        _, legacy = legacy_session(node)
        for readonly, error in ((False, 105), (True, 106)):
            root = node.root / f"legacy-nonempty-{readonly}"
            root.mkdir()
            (root / "existing").write_bytes(b"local fixture")
            secrets = api("POST", "secret", {"version": 2})
            params = {"path": str(root), "secret": secrets["rosecret" if readonly else "secret"],
                      "searchlan": "false", "searchdht": "false", "usetracker": "false", "relay": "false"}
            before = api("GET", "folders")
            saved = registration_state()
            for fields in ({}, {"force": "false"}):
                status, result = legacy("addsyncfolder", **params, **fields)
                self.assertEqual(status, 200)
                self.assertEqual(result["value"]["error"], error)
                self.assertEqual(api("GET", "folders"), before)
                self.assertEqual(registration_state(), saved)
                self.assertEqual(sorted(p.name for p in root.iterdir()), ["existing"])
                self.assertEqual((root / "existing").read_bytes(), b"local fixture")
            status, result = legacy("addsyncfolder", **params, force="true")
            self.assertEqual(status, 200)
            self.assertEqual(result["value"]["path"], str(root))
            added = [folder for folder in api("GET", "folders")["folders"] if folder["path"] == str(root)]
            self.assertEqual(len(added), 1)
            api("DELETE", f"folders/{added[0]['id']}")

        # Explicit startup configuration retains its existing opt-in behavior.
        configured = node.root / "configured"
        configured.mkdir()
        (configured / "existing").write_bytes(b"configured fixture")
        key = api("POST", "secret", {"version": 2})["secret"]
        node.stop()
        node.config["shared_folders"] = [{"dir": str(configured), "secret": key,
                                          "search_lan": False, "use_dht": False,
                                          "use_tracker": False, "use_relay_server": False}]
        node.start(10)
        added = [folder for folder in api("GET", "folders")["folders"] if folder["path"] == str(configured)]
        self.assertEqual(len(added), 1)
        wait_until(lambda: any(item["path"] == "existing" for item in
                               api("GET", f"folders/{added[0]['id']}/files")["files"]))
        node.stop()
        node.start(10)
        again = [folder for folder in api("GET", "folders")["folders"] if folder["path"] == str(configured)]
        self.assertEqual([folder["id"] for folder in again], [added[0]["id"]])
        self.assertEqual((configured / "existing").read_bytes(), b"configured fixture")

    @requires_version("v2", feature="management")
    def test_folder_patch_rejects_invalid_preferences_without_saving_other_fields(self):
        node = self.start_node("folder-update", api_key="fixture-key")
        entry = node.http("POST", "folders", {"path": str(node.share), "name": "Before", "version": 2})
        route = f"folders/{entry['id']}"
        original = node.http("GET", f"{route}/prefs")
        request = {"name": "After", "transferpriority": 999}
        status, _, body = raw_request(
            node.http_port, "PATCH", f"/api/v2/{route}", body=json.dumps(request),
            headers={"X-Api-Key": node.api_key, "Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["status"], 400)
        self.assertEqual(node.http("GET", route)["name"], "Before")
        self.assertEqual(node.http("GET", f"{route}/prefs"), original)
        node.stop()
        # A newer writer may have added fields this client does not understand.
        database = node.state / "rustle-sync.sqlite3"
        key = (entry["id"],)
        with closing(sqlite3.connect(database)) as db, db:
            raw, = db.execute("SELECT config FROM folders WHERE id=?", key).fetchone()
            config = json.loads(raw)
            config["future_extension"] = {"kept": True}
            db.execute("UPDATE folders SET config=? WHERE id=?", (json.dumps(config), *key))
        node.start(10)
        self.assertEqual(node.http("GET", route)["name"], "Before")
        self.assertEqual(node.http("GET", f"{route}/prefs"), original)

        updated = node.http("PATCH", route, {"name": "After", "transferpriority": 2})
        self.assertEqual(updated["name"], "After")
        self.assertEqual(node.http("GET", f"{route}/prefs")["transferpriority"], 2)
        node.stop()
        with closing(sqlite3.connect(database)) as db:
            raw, = db.execute("SELECT config FROM folders WHERE id=?", key).fetchone()
        saved = json.loads(raw)
        self.assertEqual(saved["name"], "After")
        self.assertEqual(saved["future_extension"], {"kept": True})

    @requires_version("v3", feature="devices")
    def test_m_key_rest_and_legacy_http_api(self):
        node = self.start_node("api-m", api_key="m-tok")
        api = node.http

        # Generate M key via POST secret
        sec = api("POST", "secret", {"master": True})
        self.assertEqual(sec["type"], "M")
        self.assertTrue(sec["secret"].startswith("M"))
        self.assertTrue(sec["rosecret"].startswith("E"))
        self.assertTrue(sec["encryptsecret"].startswith("F"))

        # REST master lifecycle
        st0 = api("GET", "master")
        self.assertFalse(st0["active"])

        st1 = api("POST", "master", {"name": "RestIdentity", "defaultsynclevel": 1, "searchlan": False})
        self.assertTrue(st1["active"])
        self.assertEqual(st1["status"], 2)
        self.assertEqual(st1["identity_name"], "RestIdentity")
        self.assertEqual(st1["defaultsynclevel"], 1)

        devs = api("GET", "master/devices")["devices"]
        self.assertEqual(len(devs), 1)
        self.assertTrue(devs[0]["self"])
        self_id = devs[0]["id"]

        renamed = api("PATCH", f"master/devices/{self_id}", {"name": "MyLinuxBox"})
        self.assertEqual(renamed["name"], "MyLinuxBox")

        # Legacy /gui/?action= compatibility
        _, call = legacy_session(node)

        def legacy(action, **params):
            status, response = call(action, **params)
            self.assertEqual(status, 200)
            return response["value"]

        self.assertEqual(legacy("getmasterfolder")["identity_name"], "RestIdentity")
        self.assertEqual(len(legacy("getmfdevices")), 1)
        self.assertEqual(legacy("setdefaultsynclevel", synclevel=2), 2)
        self.assertEqual(legacy("defaultsynclevel"), 2)
        self.assertEqual(legacy("useridentity")["username"], "RestIdentity")
        self.assertFalse(legacy("disconnectmf")["active"])

    @requires_version("v3", feature="devices")
    def test_remove_folder_from_my_devices_preserves_files_after_offline_rejoin(self):
        self.check_remove_folder_from_my_devices(peer_owns=True)

    @requires_version("v3", feature="devices")
    def test_remove_folder_from_my_devices_owner_persists_removal(self):
        self.check_remove_folder_from_my_devices(peer_owns=False)

    def check_remove_folder_from_my_devices(self, *, peer_owns):
        owner = self.start_node("m-owner", command=self.peer_cli_command if peer_owns else None,
                                share_basename="Shared", folder_rescan_interval=0.25)
        member_storage = self.root / "member-folders"
        member_storage.mkdir()
        member = self.start_node("m-member", command=None if peer_owns else self.peer_cli_command,
                                 folder_rescan_interval=0.25,
                                 folders_storage_path=str(member_storage))
        prefs = {"path": str(owner.share), "name": "Shared", "version": 2}
        created = owner.control("share_create", **prefs) if peer_owns else owner.http("POST", "folders", prefs)
        route = f"folders/{created['id']}"
        rm = "?fromalldevices=true"
        if not peer_owns:
            status, _, _ = raw_request(owner.http_port, "DELETE", f"/api/v2/{route}{rm}")
            self.assertEqual(status, 409)

        identity_prefs = {"name": "Linked devices", "searchlan": False}
        identity = (owner.control("master_create", **identity_prefs) if peer_owns
                    else owner.http("POST", "master", identity_prefs))
        join_prefs = {
            "secret": identity["secret"], "defaultsynclevel": 2, "searchlan": False,
            "known_hosts": [f"127.0.0.1:{owner.peer_port}"],
        }
        if peer_owns:
            member.http("POST", "master", join_prefs)
        else:
            member.control("master_join", **join_prefs)

        def shares(node):
            listing = node.control("share_list") if node is member and not peer_owns else node.http("GET", "folders")
            return listing["folders"] + listing["disconnectedfolders"]

        def linked_share():
            return next((f for f in shares(member) if f["name"] == "Shared"), None)

        wait_until(linked_share, timeout=30)
        linked = linked_share()
        source_file = owner.share / "keep.txt"
        target_file = Path(linked["path"]) / "keep.txt"
        original = b"keep this data on both devices"
        source_file.write_bytes(original)
        self.assertTrue(wait_until(lambda: target_file.is_file() and target_file.read_bytes() == original,
                                   timeout=30), "The linked node never received the file")
        member.stop()  # Exercise propagation of a removal while the member is offline.
        if peer_owns:
            owner.control("share_remove", id=created["id"], from_all_devices=True)
            member.start(10)
            self.assertTrue(wait_until(lambda: not shares(member), timeout=30),
                            "The device did not process removal after reconnecting")
            member.stop()
            member.start(10)
            self.assertFalse(shares(member))
            self.assertEqual(target_file.read_bytes(), original)
            return

        self.assertTrue(owner.http("DELETE", route + rm)["removed"])
        self.assertFalse(shares(owner))
        self.assertEqual(source_file.read_bytes(), original)
        owner.stop()
        owner.start(10)
        self.assertFalse(shares(owner))
        self.assertEqual(source_file.read_bytes(), original)
        status, _, _ = raw_request(
            owner.http_port, "POST", "/api/v2/folders",
            body=json.dumps({"path": str(owner.share), "secret": created["secret"], "force": True}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 409, "An old key must not resurrect a removed share")

        # A fresh folder is independent; the legacy endpoint must also remove
        # a folder that has already been disconnected on this device.
        other = self.root / "other"
        other.mkdir()
        item = owner.http("POST", "folders", {"path": str(other), "version": 2})
        _, legacy = legacy_session(owner)
        status, _ = legacy("removefolder", folderid=item["id"], fromalldevices="false")
        self.assertEqual(status, 200)
        self.assertEqual([f["id"] for f in shares(owner)], [item["id"]])
        status, _ = legacy("removefolder", folderid=item["id"], fromalldevices="true")
        self.assertEqual(status, 200)
        self.assertFalse(shares(owner))

    @requires_version("v3", feature="encrypted-replicas")
    def test_http_api_encrypted_share_creation_secrets_and_f_constraints(self):
        node = self.start_node("api-enc", api_key="testkey")
        d_dir, f_dir = node.share, node.root / "f_share"
        f_dir.mkdir()
        (d_dir / "note.txt").write_bytes(b"api-visible plaintext")
        api = node.http

        sec = api("POST", "secret", {})
        for fields, kind in (({"encrypted": True}, "D"), ({"encrypted": False}, "A"),
                             ({"version": 2}, "A"), ({"version": 4}, "G")):
            with self.subTest(key_request=fields):
                self.assertEqual(api("POST", "secret", fields)["type"], kind)
        self.assertEqual(sec["type"], "D")
        self.assertTrue(sec["secret"].startswith("D"))
        self.assertTrue(sec["rosecret"].startswith("E"))
        self.assertTrue(sec["encryptsecret"].startswith("F"))
        self.assertEqual(len(sec["rosecret"]), 59)
        self.assertEqual(len(sec["encryptsecret"]), 33)

        # A new folder defaults to an encrypted share.
        created = api("POST", "folders", {
            "path": str(d_dir), "force": True, "searchlan": False,
        })
        self.assertTrue(created["encrypted"])
        self.assertEqual(created["secrettype"], "D")
        self.assertTrue(created["iswritable"])
        self.assertTrue(created["secret"].startswith("D"))
        self.assertTrue(created["rosecret"].startswith("E"))
        self.assertTrue(created["encryptsecret"].startswith("F"))
        fid_d = created["id"]

        # File list on D folder shows plaintext filename
        self.assertTrue(wait_until(
            lambda: any(f["path"] == "note.txt" for f in api("GET", f"folders/{fid_d}/files")["files"]),
            timeout=10,
        ))

        # Adding ciphertext-only F folder with selective_sync=true must fail with 400
        payload = {"path": str(f_dir), "secret": sec["encryptsecret"],
                   "selective_sync": True, "searchlan": False}
        status, _, _ = raw_request(
            node.http_port, "POST", "/api/v2/folders", body=json.dumps(payload),
            headers={"X-Api-Key": node.api_key, "Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)

        # Adding F folder normally succeeds with override=True default and encrypted=True
        created_f = api("POST", "folders", {
            "path": str(f_dir), "secret": sec["encryptsecret"], "searchlan": False,
        })
        self.assertTrue(created_f["encrypted"])
        self.assertEqual(created_f["secrettype"], "F")
        self.assertFalse(created_f["iswritable"])

        # Legacy /gui/?action=secret&type=1 returns D/E/F keys
        _, call = legacy_session(node)
        for fields, kind in (({}, "D"), ({"type": "1"}, "D"), ({"type": "0"}, "A"),
                             ({"type": "4"}, "G")):
            with self.subTest(legacy_key_request=fields):
                status, response = call("secret", **fields)
                self.assertEqual(status, 200)
                legacy_sec = response["value"]
                self.assertEqual(legacy_sec["type"], kind)
                if kind == "D":
                    self.assertTrue(legacy_sec["encryptsecret"].startswith("F"))

    @requires_version("v3", feature="management")
    def test_http_api_dht_prefs_settings_and_zero_unsolicited_default(self):
        node = self.start_node("dht", enable_dht=True,
                               enable_file_system_notifications=False)
        call = node.http

        settings = call("GET", "client/settings")
        self.assertGreater(settings["dht_port"], 0)
        self.assertEqual(settings["dht_bootstrap_nodes"], [])
        self.assertEqual(settings["dht_nodes_count"], 0)

        created = call("POST", "folders", {
            "path": str(node.share),
            "version": 4,
            "force": True,
            "searchlan": False,
            "searchdht": True,
        })
        fid = created["id"]
        prefs = call("GET", f"folders/{fid}/prefs")
        self.assertTrue(prefs["searchdht"])

        updated = call("PATCH", f"folders/{fid}/prefs", {"searchdht": False})
        self.assertFalse(updated["searchdht"])

        # Master folder also supports searchdht
        master = call("POST", "master", {"name": "DHT Identity", "searchdht": True})
        self.assertTrue(master["searchdht"])
        master2 = call("PATCH", "master", {"searchdht": False})
        self.assertFalse(master2["searchdht"])

    @requires_version("v2", feature="management")
    def test_http_api_toggles_usetracker_and_relay_prefs(self):
        node = self.start_node("tracker")
        fid = node.add("ab")["id"]
        _, legacy = legacy_session(node)
        status, response = legacy("folderpref", id=fid)
        self.assertEqual(status, 200)
        self.assertFalse(response["value"]["usetracker"])
        self.assertFalse(response["value"]["relay"])

        node.http("PATCH", f"folders/{fid}", {"usetracker": True, "relay": True})
        status, response = legacy("folderpref", id=fid)
        self.assertEqual(status, 200)
        self.assertTrue(response["value"]["usetracker"])
        self.assertTrue(response["value"]["relay"])

    @requires_version("v2", feature="management")
    def test_folder_known_hosts_can_be_replaced_atomically_and_persisted(self):
        node = self.start_node("replace-folder-hosts")
        fid = node.add("ab")["id"]
        path = f"folders/{fid}/knownhosts"

        def addresses(result):
            return [(host["host"], host["port"]) for host in result["knownhosts"]]

        node.http("POST", path, {"host": "127.0.0.1", "port": 47330})
        self.assertEqual(addresses(node.http("PUT", path, {"hosts": ["127.0.0.1:47331"]})),
                         [("127.0.0.1", 47331)])
        _, legacy = legacy_session(node)
        status, result = legacy("knownhosts", id=fid, isfolder="true")
        self.assertEqual(status, 200)
        self.assertEqual([item["peer"] for item in result["value"]], ["127.0.0.1:47331"])
        self.assertEqual(legacy("setknownhosts", id=fid, isfolder="true",
                                hosts="127.0.0.1:47334,127.0.0.1:47335")[0], 200)
        self.assertEqual(addresses(node.http("GET", path)),
                         [("127.0.0.1", 47334), ("127.0.0.1", 47335)])
        replacement = {"hosts": ["127.0.0.1:47332", "[::1]:47333"]}
        expected = [("127.0.0.1", 47332), ("::1", 47333)]
        self.assertEqual(addresses(node.http("PATCH", path, replacement)), expected)
        for invalid in ({}, {"hosts": ["127.0.0.1:47334", "127.0.0.1:0"]},
                        {"hosts": {"127.0.0.1:47334": True}},
                        {"hosts": [f"127.0.0.1:{port}" for port in range(47400, 47465)]}):
            with self.subTest(invalid=invalid):
                with self.assertRaises(AdapterHTTPError) as rejected:
                    node.http("PATCH", path, invalid)
                self.assertEqual(rejected.exception.status, 400)
                self.assertEqual(addresses(node.http("GET", path)), expected)
        node.stop()
        node.start(10)
        self.assertEqual(addresses(node.http("GET", path)), expected)
        self.assertEqual(addresses(node.http("PUT", path, {"hosts": []})), [])
        node.stop()
        node.start(10)
        self.assertEqual(addresses(node.http("GET", path)), [])

    @requires_version("v2", feature="management")
    def test_management_sessions_share_state_and_restart(self):
        node = self.start_node("state", api_key="state-api-key")
        auth = "Basic " + base64.b64encode(f"fixture:{node.http_password}".encode()).decode()
        status, _, _ = raw_request(node.http_port, "GET", "/gui/token.html")
        self.assertEqual(status, 401)
        token, legacy = legacy_session(node, auth=auth, method="POST")
        status, _, _ = raw_request(node.http_port, "GET", f"/gui/?action=version&token={token}",
                                   headers={"Authorization": auth})
        self.assertEqual(status, 400)

        status, response = legacy("addsyncfolder", path=str(node.share), secret="", searchlan="false")
        self.assertEqual(status, 200)
        entry = response["value"]
        fid = entry["folderid"]
        self.assertTrue(entry["secret"].startswith("D"))
        self.assertTrue(entry["rosecret"].startswith("E"))
        self.assertTrue(entry["encryptsecret"].startswith("F"))
        self.assertEqual(legacy("setknownhosts", id=fid, isfolder="true", hosts="127.0.0.1:1")[0], 200)
        hosts = node.http("GET", f"folders/{fid}/knownhosts")["knownhosts"]
        self.assertEqual([(host["host"], host["port"]) for host in hosts], [("127.0.0.1", 1)])
        self.assertEqual(legacy("setpause", value="true")[0], 200)
        old_peer_id = node.http("GET", "client")["peerid"]
        node.stop()
        node.start(10)

        self.assertEqual(node.http("GET", "client")["peerid"], old_peer_id)
        self.assertEqual(legacy("getsyncfolders")[0], 400)
        self.assertEqual(node.http("GET", "folders")["folders"][0]["folderid"], fid)
        self.assertTrue(node.http("GET", "client")["paused"])
        local = node.share / "keep.txt"
        local.write_text("preserved")
        node.http("DELETE", f"folders/{fid}")
        self.assertEqual(local.read_text(), "preserved")
        self.assertEqual(node.http("GET", "folders")["disconnectedfolders"][0]["folderid"], fid)
        connected = node.http("PATCH", f"folders/{fid}", {"path": str(node.share), "synclevel": 2})
        self.assertEqual(connected["path"], str(node.share))
        self.assertEqual(node.http("GET", "folders")["folders"][0]["folderid"], fid)
        self.assertEqual(local.read_text(), "preserved")
