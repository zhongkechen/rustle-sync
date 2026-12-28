# SPDX-License-Identifier: MPL-2.0

"""HTTP API coverage for joining a folder from a browser link."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from rustle_sync.daemon import Node
from rustle_sync.http_api import ManagementServer
from rustle_sync.store import Store


LINK_URL = "https://links.example.invalid/sharing/open/"
DISCOVERY_OFF = {"searchlan": False, "searchdht": False, "usetracker": False, "relay": False}


def request(base, path, method="GET", body=None):
    query = Request(base + path, method=method, headers={"Content-Type": "application/json"},
                    data=json.dumps(body).encode() if body is not None else None)
    try:
        with urlopen(query, timeout=5) as reply:
            return reply.status, json.loads(reply.read())["data"]
    except HTTPError as error:
        payload = error.read()
        error.close()
        try:
            data = json.loads(payload) if payload else {}
        except json.JSONDecodeError:
            data = {}
        return error.code, data


class FolderLinkJoinTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()

    def start_api(self, name):
        store = Store(self.root / f"{name}-state")
        self.addCleanup(store.close)
        try:
            node = Node(store, {"listening_address": "127.0.0.1", "lan_discovery": False,
                                "enable_dht": False, "enable_utp": False, "folder_rescan_interval": 0.2,
                                "directory_root": str(self.root), "link_url": LINK_URL})
        except PermissionError:
            self.skipTest("Loopback listeners are disabled in this environment")
        self.addCleanup(node.close)
        node.start()
        server = ManagementServer(("127.0.0.1", 0), node, {})
        self.addCleanup(server.server_close)
        thread = Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        return node, f"http://127.0.0.1:{server.server_port}"

    def known_hosts(self, api, folder_id):
        status, data = request(api, f"/api/v2/folders/{folder_id}/knownhosts")
        self.assertEqual(status, 200)
        return [(item["host"], item["port"]) for item in data["knownhosts"]]

    def fresh_link(self, owner, owner_api, index):
        share = self.root / f"owner-{index}"
        share.mkdir()
        status, folder = request(owner_api, "/api/v2/folders", "POST", {
            "path": str(share), "version": 2, "force": True, **DISCOVERY_OFF,
        })
        self.assertEqual(status, 200)
        embedded = f"127.0.0.1:{owner.peer_port}"
        status, created = request(owner_api, f"/api/v2/folders/{folder['id']}/link", "POST", {
            "hosts": [embedded],
        })
        self.assertEqual(status, 200)
        self.assertTrue(created["link"].startswith(LINK_URL + "#"))
        return created["link"], embedded

    def test_https_folder_link_in_secret_or_link_merges_known_hosts(self):
        owner, owner_api = self.start_api("owner")
        _, receiver_api = self.start_api("receiver")
        extra = ("127.0.0.1", 9)
        cases = []
        for field in ("link", "secret"):
            cases.append((field, None, False))
            cases.append((field, [], False))
            cases.append((field, [f"{extra[0]}:{extra[1]}"], True))
            cases.append((field, [f"127.0.0.1:{owner.peer_port}"], False))
        for index, (field, hosts, expect_extra) in enumerate(cases):
            with self.subTest(field=field, known_hosts=hosts):
                link, embedded_host = self.fresh_link(owner, owner_api, index)
                dest = self.root / f"join-{index}"
                dest.mkdir()
                payload = {"path": str(dest), field: link, "force": True, **DISCOVERY_OFF}
                if hosts is not None:
                    payload["known_hosts"] = hosts
                status, joined = request(receiver_api, "/api/v2/folders", "POST", payload)
                self.assertEqual(status, 200, joined)
                self.assertIs(joined.get("iswritable"), False)
                expected = [("127.0.0.1", owner.peer_port)]
                if expect_extra:
                    expected.append(extra)
                self.assertEqual(self.known_hosts(receiver_api, joined["id"]), expected)
                self.assertEqual(embedded_host, f"127.0.0.1:{owner.peer_port}")
