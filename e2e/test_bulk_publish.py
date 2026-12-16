# SPDX-License-Identifier: MPL-2.0

"""Publish a normal multi-page directory through the installed CLI."""

import subprocess

from client_adapters import cli_invocation
from client_adapters import LOOPBACK
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for


class BulkPublishTests(DaemonTestCase):
    @requires_version("v2", feature="sync")
    def test_cli_bulk_publish_to_peer_daemon(self):
        receiver = self.start_node("bulk-receiver", command=self.peer_cli_command)
        key = self.root / "publish.key"
        key.write_text(receiver.add("ab")["key"])
        key.chmod(0o600)
        local = self.root / "source"
        local.mkdir()
        expected = {
            f"note-{index:04}.txt": f"Note {index}\n".encode() if index % 64 == 0 else b""
            for index in range(300)
        }
        for name, content in expected.items():
            (local / name).write_bytes(content)
        completed = subprocess.run(
            cli_invocation(self.command, "cli", "--peer", f"{LOOPBACK}:{receiver.peer_port}",
             "--key-file", str(key), "publish", str(local), "--remote-path", "notes"),
            cwd=self.root, capture_output=True, text=True, timeout=75,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        destination = receiver.share / "notes"
        wait_for("the receiving peer to publish all files", 30,
                 lambda: destination.is_dir() and {item.name for item in destination.iterdir()}
                 == expected.keys())
        self.assertEqual(
            {item.name: item.read_bytes() for item in destination.iterdir()},
            expected,
        )
