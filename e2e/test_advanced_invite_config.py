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

        # The daemon may record the mount identity asynchronously on its
        # first scan. It is not an invitation setting, but once bound it
        # must match the real root and survive subsequent reads/restarts.
        root = node.share.stat()
        bound_identity = None

        def user_config():
            nonlocal bound_identity
            config = folder_config()
            if "root_identity" in config:
                bound_identity = config.pop("root_identity")
                self.assertEqual(bound_identity, [root.st_dev, root.st_ino])
            else:
                self.assertIsNone(bound_identity, "folder root identity was removed")
            return config

        original = user_config()
        self.assertEqual(original["name"], "Custom owner display name")
        self.assertCountEqual(original["hosts"], [f"{LOOPBACK}:{port}" for port in ports])

        for _ in range(2):
            node.stop()
            node.start(10)
            self.assertEqual(node.http("GET", "client")["peerid"], identity)
            [share] = node.http("GET", "advanced")["shares"]
            self.assertEqual(share["name"], original["name"])
            link = node.control("advanced_invite", id=fid)["invite"]
            self.assertEqual(parse_qs(urlsplit(link).fragment)["f"], [original["name"]])
            hosts = node.http("GET", f"folders/{fid}/knownhosts")["knownhosts"]
            self.assertEqual([f"{h['host']}:{h['port']}" for h in hosts], original["hosts"])
            self.assertEqual(user_config(), original, "invitation rewrote folder configuration")

        self.assertEqual(node.http("GET", f"folders/{fid}")["name"], original["name"])
