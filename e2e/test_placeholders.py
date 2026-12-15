# SPDX-License-Identifier: MPL-2.0

"""Managed placeholders must remain removable after restarting the daemon."""

from base64 import b32decode
from hashlib import sha1, sha256

from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for


class PlaceholderPersistenceTests(DaemonTestCase):
    port_pairs = 4

    @requires_version("rustle", feature="selective-sync")
    def test_removed_placeholder_returns_without_restart_or_peer(self):
        owner = self.start_node("owner", command=self.peer_command)
        receiver = self.start_node("receiver")
        share = owner.add("ab")
        folder = receiver.http("POST", "folders", {
            "path": str(receiver.share), "secret": share["read_key"],
            "selectivesync": True, "searchlan": False, "searchdht": False,
            "usetracker": False, "relay": False,
        })
        fid = folder["id"]
        receiver.http("PATCH", f"folders/{fid}/prefs", {"placeholders": True})
        receiver.connect(fid, owner)
        (owner.share / "remote.txt").write_bytes(b"remote-only contents")
        marker = receiver.share / "remote.txt.rsls"
        wait_for("initial managed placeholder", 15, marker.is_file)
        owner.stop()
        original = marker.read_bytes()
        marker.unlink()
        wait_for("placeholder recreated without an index update", 15, marker.is_file)
        self.assertEqual(marker.read_bytes(), original)
        self.assertFalse((receiver.share / "remote.txt").exists())

    @requires_version("rustle", feature="selective-sync")
    def test_placeholder_ownership_survives_restart(self):
        names = ("ordinary", "legacy-rust", "edited", "foreign", "changed")
        owner = self.start_node("owner", command=self.peer_command)
        receiver = self.start_node("receiver")
        pid = receiver.http("GET", "client")["peerid"]
        share = owner.add("ab")
        folder = receiver.http("POST", "folders", {
            "path": str(receiver.share), "secret": share["read_key"],
            "selectivesync": True, "searchlan": False, "searchdht": False,
            "usetracker": False, "relay": False,
        })
        fid = folder["id"]
        route = f"folders/{fid}/prefs"
        receiver.http("PATCH", route, {"placeholders": True})
        receiver.connect(fid, owner)
        for name in names:
            (owner.share / name).write_bytes(b"selective file not kept locally")
        markers = {name: receiver.share / (name + ".rsls") for name in names}
        wait_for("placeholders before restart", 15,
                 lambda: all(marker.is_file() for marker in markers.values()))
        receiver.stop()

        tag = sha256(bytes.fromhex(pid) + b":" + fid.encode("utf-8")).hexdigest().encode()
        # B-key body is the password whose SHA-1 digest is the A/B network share ID.
        share_id = sha1(b32decode(share["read_key"][1:])).digest()
        old_tag = sha256(bytes.fromhex(pid) + b":" + share_id.hex().encode()).hexdigest().encode()
        marker_bytes = markers["ordinary"].read_bytes()
        # Simulate an unchanged marker written by a pre-fix Rust daemon.
        markers["legacy-rust"].write_bytes(marker_bytes[:-65] + old_tag + b"\n")
        preserved = {
            "edited": marker_bytes + b"user contents\n",
            "foreign": marker_bytes[:-65] + b"f" * 64 + b"\n",
        }
        for name, payload in preserved.items():
            markers[name].write_bytes(payload)
        older_suffix = receiver.share / "legacy-rust.rustlelink"
        older_suffix.write_bytes(marker_bytes)

        # Change type in one scan while the receiver is offline.
        owner.stop()
        (owner.share / "changed").unlink()
        (owner.share / "changed").mkdir()
        owner.start(10)
        receiver.start(10)
        wait_for("file replaced by directory", 15, (receiver.share / "changed").is_dir)
        self.assertTrue(receiver.http("GET", route)["placeholders"])
        receiver.http("PATCH", route, {"placeholders": False})
        self.assertFalse(receiver.http("GET", route)["placeholders"])
        wait_for("unchanged owned placeholders to be removed", 10,
                 lambda: not markers["ordinary"].exists() and not markers["legacy-rust"].exists())
        self.assertFalse(markers["changed"].exists())
        self.assertTrue(marker_bytes.endswith(tag + b"\n"), "writer used a non-v1 ownership tag")
        for name, payload in preserved.items():
            self.assertEqual(markers[name].read_bytes(), payload)
        self.assertEqual(older_suffix.read_bytes(), marker_bytes)

        receiver.stop()
        receiver.start(10)
        self.assertEqual(receiver.http("GET", "client")["peerid"], pid)
        self.assertFalse(receiver.http("GET", route)["placeholders"])
        self.assertFalse(markers["ordinary"].exists())
        self.assertFalse(markers["legacy-rust"].exists())
        for name, payload in preserved.items():
            self.assertEqual(markers[name].read_bytes(), payload)
        self.assertEqual(older_suffix.read_bytes(), marker_bytes)
        receiver.stop()
        owner.stop()
