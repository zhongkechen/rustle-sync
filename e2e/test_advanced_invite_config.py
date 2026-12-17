# SPDX-License-Identifier: MPL-2.0

"""Invitation creation must leave unrelated shared-volume settings alone."""

from contextlib import closing
import json
import sqlite3
from urllib.parse import parse_qs, urlsplit

from client_adapters import LOOPBACK
from compat import allocate_ports
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for


class AdvancedInviteConfigTests(DaemonTestCase):
    @requires_version("v3", feature="advanced")
    def test_advanced_invite_preserves_folder_config_after_restart(self):
        node = self.start_node("invite-owner")
        identity = node.http("GET", "client")["peerid"]
        fid = node.control("advanced_create")["id"]
        node.http("PATCH", f"folders/{fid}", {"name": "Custom owner display name"})
        ports = allocate_ports(2)
        for port in ports:
            node.http("POST", f"folders/{fid}/knownhosts", {"host": LOOPBACK, "port": port})

        db_uri = (node.state / "rustle-sync.sqlite3").as_uri() + "?mode=ro"

        def folder_config():
            with closing(sqlite3.connect(db_uri, uri=True)) as db:
                [(raw,)] = db.execute("SELECT config FROM folders WHERE id=?", (fid,))
                return json.loads(raw)

        # The first writable scan binds the root after registration. Take
        # the baseline only once that independent state update has settled.
        root = node.share.stat()
        expected_root = [root.st_dev, root.st_ino]
        wait_for("writable share root to be bound", 15,
                 lambda: folder_config().get("root_identity") == expected_root)
        original = folder_config()
        self.assertEqual(original["name"], "Custom owner display name")
        self.assertCountEqual(original["hosts"], [f"{LOOPBACK}:{port}" for port in ports])

        # Check creation on the original process as well as after both
        # restarts; a restart must not be required to preserve settings.
        for attempt in range(3):
            if attempt:
                node.stop()
                node.start(10)
            self.assertEqual(node.http("GET", "client")["peerid"], identity)
            [share] = node.http("GET", "advanced")["shares"]
            self.assertEqual(share["name"], original["name"])
            self.assertEqual(folder_config(), original, "restart rewrote folder configuration")
            link = node.control("advanced_invite", id=fid)["invite"]
            self.assertEqual(parse_qs(urlsplit(link).fragment)["f"], [original["name"]])
            hosts = node.http("GET", f"folders/{fid}/knownhosts")["knownhosts"]
            self.assertEqual([f"{h['host']}:{h['port']}" for h in hosts], original["hosts"])
            self.assertEqual(folder_config(), original, "invitation rewrote folder configuration")

        self.assertEqual(node.http("GET", f"folders/{fid}")["name"], original["name"])
