# SPDX-License-Identifier: MPL-2.0

"""Public Web UI and Chromium workflows."""

import base64
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
from threading import Thread

from browser_helpers import find_browser, requires_browser
from client_adapters import AdapterHTTPError, LOOPBACK
from fixtures import DaemonTestCase
from http_helpers import legacy_session, raw_request, wait_until
from profiles import requires_version


@contextmanager
def _browser_peer_bridge(peer, *, peer_owns, join_peers=None, owner_port=None):
    """Let the Node driver stage peer actions without exposing peer HTTP."""
    endpoint = "/" + secrets.token_urlsafe(32)
    join_peers = join_peers or {}
    actions = ({"advanced_create", "advanced_invite", "advanced_pending", "advanced_set_member"}
               if peer_owns else {"advanced_join"})

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def log_message(self, *_args):
            # This control plane can carry test invitations.
            pass

        def do_POST(self):
            if self.path != endpoint:
                self.send_error(404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 64 * 1024:
                    raise ValueError
                message = json.loads(self.rfile.read(length))
                action, fields = message["action"], message["fields"]
                if action not in actions or not isinstance(fields, dict):
                    raise ValueError
                if action == "advanced_join" and (
                    fields.get("path") not in join_peers or fields.get("peer_host") != LOOPBACK
                    or fields.get("remote_port") != owner_port
                ):
                    raise ValueError
            except (KeyError, TypeError, ValueError):
                self.send_error(400)
                return
            endpoint_peer = join_peers[fields["path"]] if action == "advanced_join" else peer
            try:
                body = json.dumps(endpoint_peer.control(action, **fields)).encode()
            except NotImplementedError:
                self.send_error(501)
                return
            except Exception:
                # Do not return private adapter errors or join credentials to Node output.
                self.send_error(502)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer((LOOPBACK, 0), Handler) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        worker.start()
        try:
            yield f"http://{LOOPBACK}:{server.server_port}{endpoint}"
        finally:
            server.shutdown()
            worker.join()


class DashboardTests(DaemonTestCase):
    @requires_version("v2", feature="web")
    def test_redirects_static_assets_security_headers_and_legacy_compat(self):
        port = self.start_node("ui-loopback").http_port
        for path in ("/", "/gui"):
            status, headers, _ = raw_request(port, "GET", path)
            self.assertEqual(status, 302)
            self.assertEqual(headers.get("Location"), "/gui/")

        status, headers, body = raw_request(port, "GET", "/gui/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers.get("Content-Type", ""))
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("script-src 'self'", headers.get("Content-Security-Policy", ""))
        self.assertIn(b"/gui/app.js", body)

        status, headers, body = raw_request(port, "GET", "/gui/app.css")
        self.assertEqual(status, 200)
        self.assertIn("text/css", headers.get("Content-Type", ""))
        self.assertTrue(body.strip())

        status, headers, body = raw_request(port, "GET", "/gui/app.js")
        self.assertEqual(status, 200)
        self.assertIn("application/javascript", headers.get("Content-Type", ""))
        self.assertTrue(body.strip())

        # Non-GET on static UI returns 405
        status, _, _ = raw_request(port, "POST", "/gui/")
        self.assertEqual(status, 405)

        # Legacy /gui/token.html & /gui/?action=version remain intact
        status, headers, html = raw_request(port, "GET", "/gui/token.html")
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        token = html.decode().split(">")[2].split("<")[0]
        status, _, raw = raw_request(
            port, "GET", f"/gui/?action=version&token={token}", headers={"Cookie": cookie},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["status"], 200)

    @requires_version("v2", feature="web")
    def test_basic_auth_protects_webui_assets(self):
        node = self.start_node("ui-basic", api_key="fixture-api-key")
        port = node.http_port
        for path in ("/gui/", "/gui/app.css", "/gui/app.js", "/api/v2/client", "/api/v2/token"):
            status, headers, _ = raw_request(port, "GET", path)
            self.assertEqual(status, 401)
            self.assertIn('Basic realm="Rustle Sync"', headers.get("WWW-Authenticate", ""))

        auth = "Basic " + base64.b64encode(f"fixture:{node.http_password}".encode()).decode("ascii")
        status, _, body = raw_request(port, "GET", "/gui/", headers={"Authorization": auth})
        self.assertEqual(status, 200)
        self.assertIn(b"/gui/app.js", body)

    @requires_version("v2", feature="web")
    def test_two_local_api_key_instances_are_isolated(self):
        # Exercise the existing management contract that Windows launchers
        # will rely on, using two real backend processes (not OS accounts).
        keys = [secrets.token_hex(32), secrets.token_hex(32)]
        nodes = [
            self.start_node(f"private-ui-{i}", api_key=key,
                            webui={"api_key": key}, device_name=f"Private UI {i}")
            for i, key in enumerate(keys)
        ]

        def check():
            for i, node in enumerate(nodes):
                status, _, assets = raw_request(node.http_port, "GET", "/gui/")
                self.assertEqual(status, 200)
                self.assertIn(b"/gui/app.js", assets)
                self.assertFalse(any(key.encode() in assets for key in keys))
                for route in ("/api/v2/client", "/api/v2/client/settings"):
                    for headers in ({}, {"X-Api-Key": keys[1 - i]}):
                        status, _, body = raw_request(node.http_port, "GET", route, headers=headers)
                        self.assertEqual(status, 401)
                        self.assertFalse(any(key.encode() in body for key in keys))
                    status, _, body = raw_request(node.http_port, "GET", route,
                                                  headers={"X-Api-Key": keys[i]})
                    self.assertEqual(status, 200)
                    self.assertFalse(any(key.encode() in body for key in keys))
                self.assertEqual(node.http("GET", "client/settings")["devicename"], f"Private UI {i}")

        check()
        nodes[0].stop()
        self.assertEqual(nodes[1].http("GET", "client/settings")["devicename"], "Private UI 1")
        nodes[0].start(10)
        check()

    @requires_browser
    @requires_version("v2", feature="web")
    def test_browser_api_key_is_not_retained_in_web_storage(self):
        key = secrets.token_urlsafe(32)
        node = self.start_node(
            "ui-api-key", device_name="ApiKeyBrowserFixture", api_key=key,
            webui={"api_key": key},
        )
        # API-key-only mode must not offer a Basic login that the server
        # cannot accept; full Chromium otherwise blocks fetch on its prompt.
        for path in ("/api/v2/client", "/api/v2/client/settings", "/api/v2/folders", "/api/v2/token"):
            status, headers, _ = raw_request(node.http_port, "GET", path)
            self.assertEqual(status, 401)
            self.assertEqual(headers.get("WWW-Authenticate"), 'Bearer realm="Rustle Sync"')
        status, _, _ = raw_request(node.http_port, "GET", "/api/v2/client",
                                   headers={"Authorization": "Bearer " + key})
        self.assertEqual(status, 200)
        self.assertEqual(node.http("GET", "client/settings")["devicename"], "ApiKeyBrowserFixture")
        profile = self.root / "api-key-browser-profile"
        profile.mkdir()
        result = subprocess.run(
            ["node", str(Path(__file__).with_name("chromium_dashboard.mjs")),
             find_browser(), str(profile), f"http://{LOOPBACK}:{node.http_port}/gui/"],
            capture_output=True, text=True, timeout=55,
            env={**os.environ, "HOME": str(profile), "XDG_CONFIG_HOME": str(profile),
                 "XDG_CACHE_HOME": str(profile), "RUSTLE_API_KEY_BROWSER_CASE": key},
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr.replace(key, "<fixture key>"))

    @requires_version("v2", feature="web")
    def test_webui_rest_workflow_create_prefs_rescan_hosts_and_settings(self):
        node = self.start_node("ui-flow", api_key="ui-secret")
        dir_g, dir_d = node.share, node.root / "encrypted"
        dir_d.mkdir()
        (dir_g / "hello.txt").write_bytes(b"hello webui")
        api = node.http

        # 1. Create G (v4) and D (encrypted) folders just like the Web UI add modal
        fg = api("POST", "folders", {
            "path": str(dir_g), "version": 4, "force": True, "searchlan": False,
        })
        self.assertEqual(fg["secrettype"], "G")
        self.assertTrue(fg["secret"].startswith("G"))
        self.assertTrue(fg["rosecret"].startswith("H"))

        fd = api("POST", "folders", {
            "path": str(dir_d), "encrypted": True, "force": True, "searchlan": False,
        })
        self.assertEqual(fd["secrettype"], "D")
        self.assertTrue(fd["encryptsecret"].startswith("F"))

        # 2. Read & update folder prefs via folders/<id>/prefs
        prefs = api("GET", f"folders/{fg['id']}/prefs")
        self.assertFalse(prefs["searchlan"])
        self.assertTrue(prefs["deletetotrash"])

        updated = api("PATCH", f"folders/{fg['id']}/prefs", {
            "usetracker": True, "relay": True, "transferpriority": 2,
        })
        self.assertTrue(updated["usetracker"])
        self.assertTrue(updated["relay"])
        self.assertEqual(updated["transferpriority"], 2)

        # 3. Trigger rescan via POST folders/<id>/rescan
        rescan = api("POST", f"folders/{fg['id']}/rescan")
        self.assertEqual(rescan["folderid"], fg["id"])

        self.assertTrue(wait_until(
            lambda: any(
                item["path"] == "hello.txt"
                for item in api("GET", f"folders/{fg['id']}/files")["files"]
            ),
            timeout=10,
        ))

        # 4. Known host add & remove
        added_host = api("POST", f"folders/{fg['id']}/knownhosts", {
            "host": "127.0.0.1", "port": 36481,
        })
        self.assertEqual(added_host["port"], 36481)
        hosts = api("DELETE", f"folders/{fg['id']}/knownhosts/{added_host['id']}")["knownhosts"]
        self.assertEqual(hosts, [])

        # 5. Global settings update & pause toggle
        settings = api("PATCH", "client/settings", {
            "devicename": "Renamed Node", "dlrate": 512, "ulrate": 256, "sync_trash_ttl": 14,
        })
        self.assertEqual(settings["devicename"], "Renamed Node")
        self.assertEqual(settings["dlrate"], 512)
        self.assertEqual(settings["sync_trash_ttl"], 14)

        paused = api("PATCH", "client", {"paused": True})
        self.assertTrue(paused["paused"])

        # 6. Disconnect folder
        api("DELETE", f"folders/{fd['id']}")
        listing = api("GET", "folders")
        self.assertEqual(len(listing["folders"]), 1)
        self.assertEqual(len(listing["disconnectedfolders"]), 1)

    @requires_browser
    @requires_version("v3", feature="web")
    def test_browser_files_tree_search_and_selective_download(self):
        receiver = self.start_node("receiver")
        owner = self.start_node("owner", command=self.peer_command)
        share = owner.add("ab")
        folder = receiver.http("POST", "folders", {
            "path": str(receiver.share), "secret": share["read_key"],
            "selectivesync": True, "searchlan": False, "searchdht": False,
            "usetracker": False, "relay": False,
        })
        fid = folder["id"]
        receiver.http("PATCH", f"folders/{fid}", {"name": "Tree fixture"})
        receiver.connect(fid, owner)
        files = {
            "alpha/nested/report.txt": b"first report",
            "beta/report.txt": b"second report",
            "root.txt": b"root file",
        }
        for name, payload in files.items():
            path = owner.share / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        other_root = receiver.root / "other"
        (other_root / "alpha" / "nested").mkdir(parents=True)
        (other_root / "alpha" / "nested" / "report.txt").write_bytes(b"unrelated")
        other = receiver.http("POST", "folders", {"path": str(other_root), "force": True, "version": 2})
        receiver.http("PATCH", f"folders/{other['id']}", {"name": "Another fixture"})
        wait_until(lambda: set(files) <= {
            item["path"] for item in receiver.http("GET", f"folders/{fid}/files")["files"]
        }, timeout=15)
        profile = self.root / "files-tree-browser-profile"
        profile.mkdir()
        run = subprocess.run(
            ["node", str(Path(__file__).with_name("chromium_dashboard.mjs")),
             find_browser(), str(profile), f"http://{LOOPBACK}:{receiver.http_port}/gui/"],
            env={**os.environ, "RUSTLE_FILE_TREE_BROWSER_CASE": "1"},
            capture_output=True, text=True, timeout=85,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        selected = receiver.share / "beta/report.txt"
        wait_until(lambda: selected.is_file() and selected.read_bytes() == files["beta/report.txt"], timeout=15)
        for name in files.keys() - {"beta/report.txt"}:
            self.assertFalse((receiver.share / name).exists(), name)

    @requires_browser
    @requires_version("v3", feature="selective-sync")
    def test_browser_imports_and_reports_selective_sync(self):
        self.check_browser_import_selective_sync({"version": 2}, "B")

    @requires_browser
    @requires_version("v3", feature="selective-sync")
    def test_browser_imports_encrypted_read_only_with_selective_sync(self):
        self.check_browser_import_selective_sync({"encrypted": True}, "E")

    @requires_browser
    @requires_version("v3", feature="selective-sync")
    def test_browser_imports_sha256_read_only_with_selective_sync(self):
        self.check_browser_import_selective_sync({"version": 4}, "H")

    def check_browser_import_selective_sync(self, share_options, expected_key_prefix):
        receiver = self.start_node("receiver")
        profile = self.root / "browser-profile"
        profile.mkdir()
        payload = b"Browser import sync payload"
        cases = []
        for name, enabled in (("selective", True), ("full", False)):
            owner = self.start_node(f"owner-{name}", command=self.peer_command)
            source = owner.share
            destination = receiver.share / name
            destination.mkdir(parents=True)
            share = owner.control("share_create", path=str(source), force=True, **share_options,
                                  searchlan=False, searchdht=False, usetracker=False, relay=False)
            (source / "payload.txt").write_bytes(payload)
            cases.append({"name": name, "enabled": enabled, "path": str(destination),
                          "key": share["rosecret"], "host": f"{LOOPBACK}:{owner.peer_port}"})

        result = subprocess.run(
            ["node", str(Path(__file__).with_name("chromium_dashboard.mjs")),
             find_browser(), str(profile), f"http://{LOOPBACK}:{receiver.http_port}/gui/"],
            capture_output=True, text=True, timeout=85,
            env={**os.environ, "HOME": str(profile), "XDG_CONFIG_HOME": str(profile),
                 "XDG_CACHE_HOME": str(profile), "RUSTLE_SELECTIVE_BROWSER_CASE": json.dumps(cases)},
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        folders = {folder["name"]: folder["id"] for folder in receiver.http("GET", "folders")["folders"]}
        def check_imported_types():
            for case in cases:
                detail = receiver.http("GET", f"folders/{folders[case['name']]}")
                self.assertEqual(detail["secrettype"], expected_key_prefix)
                self.assertIs(detail["iswritable"], False)

        check_imported_types()
        selective_file = receiver.share / "selective" / "payload.txt"
        full_file = receiver.share / "full" / "payload.txt"

        def indexed_file():
            files = receiver.http("GET", f"folders/{folders['selective']}/files")["files"]
            return next((file for file in files if file["path"] == "payload.txt"), None)

        self.assertTrue(wait_until(lambda: full_file.is_file() and full_file.read_bytes() == payload, timeout=15))
        self.assertTrue(wait_until(indexed_file, timeout=15))
        self.assertFalse(indexed_file()["selectedfordownload"])
        self.assertFalse(selective_file.exists())
        receiver.stop()
        receiver.start(10)
        check_imported_types()
        for case in cases:
            detail = receiver.http("GET", f"folders/{folders[case['name']]}")
            self.assertIs(detail["selectivesync"], case["enabled"])
            self.assertEqual(detail["synclevel"], 1 if case["enabled"] else 2)
        self.assertFalse(selective_file.exists())
        receiver.http("PATCH", f"folders/{folders['selective']}/files/{indexed_file()['id']}", {"download": True})
        self.assertTrue(wait_until(lambda: selective_file.is_file() and selective_file.read_bytes() == payload, timeout=15))

    @requires_browser
    @requires_version("v3", feature="selective-sync")
    def test_browser_changes_selective_sync_mode_without_evicting_files(self):
        receiver = self.start_node("mode-receiver")
        payload = b"keep these downloaded bytes"
        modes = []
        for name, selective in (("enable-selective", False), ("disable-selective", True)):
            owner = self.start_node(name + "-owner", command=self.peer_command)
            owned = owner.add("ab")
            (owner.share / "original.txt").write_bytes(payload)
            destination = receiver.share / name
            destination.mkdir()
            joined = receiver.http("POST", "folders", {
                "name": name, "path": str(destination), "secret": owned["read_key"],
                "selectivesync": selective, "searchlan": False, "searchdht": False,
                "usetracker": False, "relay": False,
            })
            receiver.connect(joined["id"], owner)
            modes.append((joined["id"], name, selective, destination, owner))

        def file_info(fid, name):
            return next((row for row in receiver.http("GET", f"folders/{fid}/files")["files"]
                         if row["path"] == name), None)

        for fid, name, selective, destination, owner in modes:
            wait_until(lambda: file_info(fid, "original.txt"), timeout=15)
            if selective:
                self.assertFalse((destination / "original.txt").exists())
            else:
                wait_until(lambda: (destination / "original.txt").is_file()
                           and file_info(fid, "original.txt")["progress"] == 100, timeout=15)

        profile = self.root / "selective-mode-profile"
        profile.mkdir()
        result = subprocess.run(
            ["node", str(Path(__file__).with_name("chromium_dashboard.mjs")),
             find_browser(), str(profile), f"http://{LOOPBACK}:{receiver.http_port}/gui/"],
            capture_output=True, text=True, timeout=85,
            env={**os.environ, "HOME": str(profile), "XDG_CONFIG_HOME": str(profile),
                 "XDG_CACHE_HOME": str(profile), "RUSTLE_SELECTIVE_MODE_BROWSER_CASE": json.dumps([
                     {"name": name, "enabled": not selective} for _, name, selective, _, _ in modes
                 ])},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for fid, name, selective, destination, owner in modes:
            detail = receiver.http("GET", f"folders/{fid}")
            self.assertIs(detail["selectivesync"], not selective)
            self.assertEqual(detail["synclevel"], 2 if selective else 1)
            self.assertEqual(receiver.http("GET", f"folders/{fid}/prefs")["transferpriority"], 2)
            wait_until(lambda: (destination / "original.txt").is_file()
                       and (destination / "original.txt").read_bytes() == payload, timeout=15)
            self.assertTrue(file_info(fid, "original.txt")["selectedfordownload"])
            (owner.share / "new.txt").write_bytes(b"new bytes")
            wait_until(lambda: file_info(fid, "new.txt"), timeout=15)
            if not selective:
                self.assertFalse(file_info(fid, "new.txt")["selectedfordownload"])
                self.assertFalse((destination / "new.txt").exists())
            else:
                wait_until(lambda: (destination / "new.txt").is_file()
                           and (destination / "new.txt").read_bytes() == b"new bytes", timeout=15)
        receiver.stop()
        receiver.start(10)
        for fid, name, selective, destination, owner in modes:
            detail = receiver.http("GET", f"folders/{fid}")
            self.assertIs(detail["selectivesync"], not selective)
            self.assertEqual(detail["synclevel"], 2 if selective else 1)
            self.assertEqual(receiver.http("GET", f"folders/{fid}/prefs")["transferpriority"], 2)
            self.assertTrue(file_info(fid, "original.txt")["selectedfordownload"])
            self.assertEqual((destination / "original.txt").read_bytes(), payload)
            if not selective:
                self.assertFalse(file_info(fid, "new.txt")["selectedfordownload"])
                self.assertFalse((destination / "new.txt").exists())

    @requires_browser
    @requires_version("v2", feature="web")
    def test_browser_uses_server_folder_path_hints_and_reconnects_explicit_path(self):
        node = self.start_node("server-path-ui")
        default = node.root / "Shared folders"
        default.mkdir()
        occupied = default / "my-share"
        occupied.mkdir()
        (occupied / "local.txt").write_bytes(b"keep")
        original = default / "报告 files"
        original.mkdir()
        (original / "preserved.txt").write_bytes(b"original data")
        node.http("PATCH", "client/settings", {"folders_storage_path": str(default)})
        _, legacy = legacy_session(node)
        extra = default / "新目录 with spaces"
        self.assertEqual(legacy("adddir", path=str(extra)),
                         (200, {"status": 200, "path": str(extra)}))
        self.assertTrue(extra.is_dir())
        status, listing = legacy("getdir", dir=str(default))
        self.assertEqual(status, 200)
        self.assertEqual({row["name"]: row["path"] for row in listing["folders"]},
                         {path.name: str(path) for path in (occupied, original, extra)})
        status, attributes = legacy("getattr", path=str(extra))
        self.assertEqual(status, 200)
        self.assertTrue(attributes["read"] and attributes["write"] and attributes["dir"])
        self.assertIsInstance(attributes["available_space"], int)
        self.assertGreaterEqual(attributes["available_space"], 0)
        status, refusal = legacy("getdir", dir="relative")
        # Earlier Unix legacy surfaces encode the same rejection differently:
        # Python sends the legacy error code, Rust an HTTP client error.
        if status == 200:
            self.assertEqual(refusal, {"status": 200, "value": {"error": 100,
                            "message": "Expected an absolute server path"}})
        else:
            self.assertEqual(status, 400)
        folder = node.http("POST", "folders", {"path": str(original), "name": "报告 files",
                            "version": 2, "force": True, "searchlan": False,
                            "searchdht": False, "usetracker": False, "relay": False})
        fid = folder["id"]
        node.http("DELETE", f"folders/{fid}")
        self.assertEqual(node.http("GET", "folders")["disconnectedfolders"][0]["id"], fid)

        add_hint = default / "my-share-1"
        unused_reconnect_candidate = default / "报告 files-1"
        # Creation hints avoid existing data; reconnect hints point only to
        # an existing directory without overlapping a registered share.
        for name, expected in (("my-share", add_hint), ("报告 files", unused_reconnect_candidate)):
            self.assertEqual(node.http("POST", "client/suggestedfolderpath",
                                       {"foldername": name})["path"], str(expected))
            self.assertFalse(expected.exists())
        self.assertEqual(node.http("POST", "client/suggestedfolderpath",
                                   {"foldername": "报告 files", "existing": True})["path"], str(original))
        link = default / "alias"
        link.symlink_to(original, target_is_directory=True)
        for request in ({"foldername": "missing", "existing": True},
                        {"foldername": "alias", "existing": True},
                        {"foldername": "报告 files", "existing": "true"}):
            with self.assertRaises(AdapterHTTPError) as refusal:
                node.http("POST", "client/suggestedfolderpath", request)
            self.assertEqual(refusal.exception.status, 400)

        profile = self.root / "server-path-browser-profile"
        profile.mkdir()
        result = subprocess.run(
            ["node", str(Path(__file__).with_name("chromium_dashboard.mjs")),
             find_browser(), str(profile), f"http://{LOOPBACK}:{node.http_port}/gui/"],
            capture_output=True, text=True, timeout=85,
            env={**os.environ, "HOME": str(profile), "XDG_CONFIG_HOME": str(profile),
                 "XDG_CACHE_HOME": str(profile),
                 "RUSTLE_SERVER_PATHS_BROWSER_CASE": json.dumps({"name": "报告 files",
                     "addHint": str(add_hint), "reconnectHint": str(original),
                     "reconnectPath": str(original)})},
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        node.stop()
        node.start(10)
        detail = node.http("GET", f"folders/{fid}")
        self.assertEqual(detail["path"], str(original))
        self.assertEqual(detail["id"], fid)
        with self.assertRaises(AdapterHTTPError) as overlap:
            node.http("POST", "client/suggestedfolderpath",
                      {"foldername": "报告 files", "existing": True})
        self.assertEqual(overlap.exception.status, 400)
        self.assertEqual((original / "preserved.txt").read_bytes(), b"original data")
        self.assertEqual((occupied / "local.txt").read_bytes(), b"keep")
        self.assertFalse(add_hint.exists())
        self.assertFalse(unused_reconnect_candidate.exists())

    @requires_browser
    @requires_version("v3", feature="web")
    def test_browser_add_share_modes_match_created_key_types(self):
        node = self.start_node("add-share-ui")
        cases = []
        for mode, name in (("D", "mode_d"), ("G", "mode_g"), ("A", "mode_a")):
            path = node.root / name
            path.mkdir()
            cases.append({"mode": mode, "name": name, "path": str(path)})
        profile = self.root / "add-share-browser-profile"
        profile.mkdir()
        result = subprocess.run(
            ["node", str(Path(__file__).with_name("chromium_dashboard.mjs")),
             find_browser(), str(profile), f"http://{LOOPBACK}:{node.http_port}/gui/"],
            capture_output=True, text=True, timeout=85,
            env={**os.environ, "HOME": str(profile), "XDG_CONFIG_HOME": str(profile),
                 "XDG_CACHE_HOME": str(profile), "RUSTLE_ADD_SHARE_BROWSER_CASE": json.dumps(cases)},
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        def registered_types():
            listing = node.http("GET", "folders")
            folders = listing["folders"] + listing["disconnectedfolders"]
            return {folder["name"]: folder["secrettype"] for folder in folders}

        expected = {"mode_d": "D", "mode_g": "G", "mode_a": "A"}
        self.assertEqual(registered_types(), expected)
        self.assertFalse(node.http("GET", "master")["active"])
        node.stop()
        node.start(10)
        self.assertEqual(registered_types(), expected)
        self.assertFalse(node.http("GET", "master")["active"])

    @requires_browser
    @requires_version("v3", feature="web")
    def test_browser_joins_https_folder_link_and_keeps_embedded_known_host(self):
        owner = self.start_node("link-owner", command=self.peer_command,
                                link_url="https://links.example.invalid/sharing/open/")
        receiver = self.start_node("link-receiver")
        destination = receiver.root / "joined-from-link"
        destination.mkdir()
        share = owner.control("share_create", path=str(owner.share), name="browser-link-share",
                              version=2, searchlan=False, searchdht=False, usetracker=False, relay=False)
        link = owner.control("share_link", id=share["id"],
                             hosts=[f"{LOOPBACK}:{owner.peer_port}"])["link"]
        profile = self.root / "folder-link-browser-profile"
        profile.mkdir()
        result = subprocess.run(
            ["node", str(Path(__file__).with_name("chromium_dashboard.mjs")),
             find_browser(), str(profile), f"http://{LOOPBACK}:{receiver.http_port}/gui/"],
            capture_output=True, text=True, timeout=85,
            env={**os.environ, "HOME": str(profile), "XDG_CONFIG_HOME": str(profile),
                 "XDG_CACHE_HOME": str(profile),
                 "RUSTLE_FOLDER_LINK_BROWSER_CASE": json.dumps({
                     "link": link, "path": str(destination), "name": "browser-link-share",
                 })},
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr.replace(link, "<folder link>"))
        folders = receiver.http("GET", "folders")["folders"]
        joined = next(folder for folder in folders if folder["name"] == "browser-link-share")
        self.assertIs(joined.get("iswritable"), False)
        hosts = receiver.http("GET", f"folders/{joined['id']}/knownhosts")["knownhosts"]
        self.assertEqual([(item["host"], item["port"]) for item in hosts],
                         [(LOOPBACK, owner.peer_port)])

    @requires_browser
    @requires_version("v2", feature="web")
    def test_headless_chromium_renders_live_dashboard_without_csp_or_js_errors(self):
        # Exercise the combined DHT/compression status label without a public DHT connection.
        node = self.start_node("browser", device_name="ChromiumSmokeNode",
                               enable_dht=True, dht_bootstrap_nodes=[], tunnel_compress_stream=False)
        self.assertGreater(node.http("GET", "client/settings")["dht_port"], 0)
        dir_g, dir_d, profile = (node.root / name for name in ("docs_gh", "vault_def", "chrome_prof"))
        for directory in (dir_g, dir_d, profile):
            directory.mkdir()
        (dir_g / "readme.txt").write_bytes(b"hello")
        node.http("POST", "folders", {"path": str(dir_g), "version": 4, "force": True, "searchlan": False})
        node.http("POST", "folders", {"path": str(dir_d), "encrypted": True, "searchlan": False})
        env = {**os.environ, "HOME": str(profile), "XDG_CONFIG_HOME": str(profile),
               "XDG_CACHE_HOME": str(profile), "RUSTLE_BROWSER_CHECK_DIAGNOSTICS": "1",
               "RUSTLE_BROWSER_CHECK_LANGUAGE": "1"}
        result = subprocess.run(
            [
                "node", str(Path(__file__).with_name("chromium_dashboard.mjs")),
                find_browser(), str(profile), f"http://{LOOPBACK}:{node.http_port}/gui/",
                "ChromiumSmokeNode", "docs_gh", "vault_def", "G · SHA-256 读写", "D · 加密读写",
            ],
            capture_output=True, text=True, timeout=55, env=env,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)

    @requires_browser
    @requires_version("v3", feature="advanced")
    def test_headless_chromium_advanced_share_membership_lifecycle(self):
        self.check_headless_chromium_advanced_share_membership_lifecycle(peer_owns=False)

    @requires_browser
    @requires_version("v3", feature="advanced")
    def test_headless_chromium_advanced_share_member_lifecycle(self):
        self.check_headless_chromium_advanced_share_membership_lifecycle(peer_owns=True)

    @requires_browser
    @requires_version("v3", feature="advanced")
    def test_headless_chromium_advanced_share_member_denial(self):
        self.check_headless_chromium_advanced_share_membership_lifecycle(peer_owns=True, deny_pending=True)

    def check_headless_chromium_advanced_share_membership_lifecycle(self, *, peer_owns, deny_pending=False):
        owner = self.start_node("advanced-owner", command=self.peer_cli_command if peer_owns else None,
                                folder_rescan_interval=0.25)
        member = self.start_node("advanced-member", command=None if peer_owns else self.peer_cli_command,
                                 folder_rescan_interval=0.25)
        profile = self.root / "advanced_chrome_profile"
        profile.mkdir()
        settings = {
            "ownerPath": str(owner.share),
            "memberPath": str(member.share),
            "ownerPort": owner.peer_port,
            "ownerHost": LOOPBACK,
            "peerOwns": peer_owns,
            "denyPending": deny_pending,
        }
        join_peers = {}
        if not peer_owns:
            denied = self.start_node("advanced-denied", command=self.peer_command,
                                     folder_rescan_interval=0.25)
            settings["deniedPath"] = str(denied.share)
            join_peers = {str(member.share): member, str(denied.share): denied}
        target, peer = (member, owner) if peer_owns else (owner, member)
        with _browser_peer_bridge(
            peer, peer_owns=peer_owns, join_peers=join_peers, owner_port=owner.peer_port,
        ) as bridge:
            settings["peerControl"] = bridge
            env = {**os.environ, "HOME": str(profile), "XDG_CONFIG_HOME": str(profile),
                   "XDG_CACHE_HOME": str(profile), "RUSTLE_ADVANCED_BROWSER_CASE": json.dumps(settings)}
            result = subprocess.run(
                ["node", str(Path(__file__).with_name("chromium_dashboard.mjs")),
                 find_browser(), str(profile), f"http://{LOOPBACK}:{target.http_port}/gui/"],
                capture_output=True, text=True, timeout=85, env=env,
            )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        if peer_owns:
            member_shares = member.http("GET", "advanced")["shares"]
            self.assertEqual([item["role"] for item in member_shares],
                             ["denied" if deny_pending else "revoked"])
            if deny_pending:
                self.assertFalse(list(member.share.iterdir()))
            return
        [owner_share] = owner.http("GET", "advanced")["shares"]
        [enrolled] = owner.http("GET", f"advanced/{owner_share['id']}/members")["members"]
        self.assertEqual(enrolled["role"], "revoked")
        self.assertFalse(list(denied.share.iterdir()))
