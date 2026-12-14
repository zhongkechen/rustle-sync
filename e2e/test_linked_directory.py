# SPDX-License-Identifier: MPL-2.0

"""Linked shares reserve new local directories without intersecting other shares."""

from contracts import bad_request
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for


class LinkedDirectoryTests(DaemonTestCase):
    def setup_link(self, follower, base):
        follower.http("PATCH", "client/settings", {"folders_storage_path": str(base)})
        owner = self.start_node("source", command=self.peer_command)
        identity = owner.http("POST", "master", {"name": "Fixture devices", "searchlan": False})
        follower.http("POST", "master", {
            "secret": identity["secret"],
            "defaultsynclevel": 2,
            "known_hosts": [f"127.0.0.1:{owner.peer_port}"],
            "searchlan": False,
        })
        wait_for("linked identity", 15,
                 lambda: follower.http("GET", "master")["identity_name"] == "Fixture devices")
        return owner

    @staticmethod
    def publish_reports(owner):
        (owner.share / "new-report.txt").write_bytes(b"new shared report")
        owner.http("POST", "folders", {
            "path": str(owner.share), "name": "Reports", "version": 2,
            "force": True, "searchlan": False,
        })

    @requires_version("rustle", feature="devices")
    def test_linked_folder_preserves_existing_local_directory(self):
        follower = self.start_node("follower")
        occupied = follower.root / "Reports"
        occupied.mkdir()
        note = occupied / "local-note.txt"
        note.write_bytes(b"local fixture note")
        owner = self.setup_link(follower, follower.root)

        suggestion = follower.http("POST", "client/suggestedfolderpath", {"foldername": "Reports"})
        self.assertEqual(suggestion["path"], str(follower.root / "Reports-1"))
        bad_request(follower, "client/suggestedfolderpath", 400, {}, method="POST",
                    payload={"foldername": "."})

        self.publish_reports(owner)
        installed = follower.root / "Reports-1" / "new-report.txt"
        wait_for("linked share in a newly created directory", 18, lambda: installed.is_file())
        self.assertEqual(installed.read_bytes(), b"new shared report")
        self.assertEqual([path.name for path in occupied.iterdir()], ["local-note.txt"])
        self.assertEqual(note.read_bytes(), b"local fixture note")
        self.assertFalse((owner.share / note.name).exists())

    @requires_version("rustle", feature="devices")
    def test_linked_folder_stays_disconnected_with_overlapping_advanced_root(self):
        follower = self.start_node("follower")
        advanced = follower.root / "advanced-fixture"
        nested_default = advanced / "default"
        nested_default.mkdir(parents=True)
        follower.http("POST", "advanced", {"path": str(advanced), "searchlan": False})
        owner = self.setup_link(follower, nested_default)
        self.publish_reports(owner)

        def disconnected():
            views = follower.http("GET", "folders")
            self.assertFalse(any(row["name"] == "Reports" for row in views["folders"]))
            return next((row for row in views["disconnectedfolders"] if row["name"] == "Reports"), None)

        wait_for("a disconnected linked share instead of a nested mount", 18, disconnected)
        view = disconnected()
        self.assertFalse(view["path"])
        self.assertEqual(view["synclevel"], 0)
        self.assertEqual(list(nested_default.iterdir()), [])
