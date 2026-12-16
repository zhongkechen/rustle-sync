# SPDX-License-Identifier: MPL-2.0

"""Direct CLI operations against a separate running peer."""

import os
import subprocess
import sys
from client_adapters import cli_invocation
from hashlib import shake_256

from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for


class DirectCliTests(DaemonTestCase):
    @requires_version("v2", feature="sync")
    def test_direct_cli_lists_through_internal_docker_bridge(self):
        server = self.start_node("bridge-peer", command=self.peer_cli_command)
        created = server.add("ab")
        (server.share / "bridge.txt").write_bytes(b"data across a process bridge")
        key = self.root / "key"
        key.write_text(created["read_key"], encoding="ascii")
        key.chmod(0o600)

        docker = self.root / "docker"
        docker.write_text(f"#!{sys.executable}\n" + """import os
import select
import socket
import sys

args = sys.argv[1:]
if args[:2] == ["network", "inspect"]:
    print("true" if args[-1] == "private-test" else "false")
    raise SystemExit(0)
assert args[:6] == ["run", "-i", "--rm", "--pull=never", "--network", "private-test"]
with socket.create_connection((args[-2], int(args[-1])), timeout=5) as peer:
    while True:
        ready, _, _ = select.select([0, peer], [], [], 10)
        if not ready:
            break
        if 0 in ready:
            data = os.read(0, 65536)
            if not data:
                break
            peer.sendall(data)
        if peer in ready:
            data = peer.recv(65536)
            if not data:
                break
            os.write(1, data)
""", encoding="utf-8")
        docker.chmod(0o700)
        env = {**os.environ, "PATH": f"{self.root}{os.pathsep}{os.environ['PATH']}"}
        prefix = cli_invocation(self.command, "cli", "--peer", f"127.0.0.1:{server.peer_port}", "--key-file", str(key))

        def run(network):
            return subprocess.run([*prefix, "--docker-network", network, "list"],
                                  cwd=self.root, env=env, capture_output=True, text=True, timeout=20)

        def listed():
            accepted = run("private-test")
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            return "bridge.txt" in accepted.stdout

        # Allow the peer's initial scan to finish, but observe readiness
        # through the target CLI rather than the peer's own file index.
        wait_for("file listed by the target over the internal bridge", 10, listed)
        rejected = run("public-test")
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("internal", rejected.stderr)

    @requires_version("v2", feature="sync")
    def test_direct_cli_publishes_lists_downloads_and_deletes(self):
        server = self.start_node("server", command=self.peer_cli_command)
        created = server.add("ab")
        key = self.root / "key"
        key.write_text(created["key"], encoding="ascii")
        key.chmod(0o600)
        source = self.root / "payload.bin"
        contents = shake_256(b"one-shot CLI fixture").digest(1200 * 1024 + 29)
        source.write_bytes(contents)
        remote = "nested/跨端.bin"
        prefix = cli_invocation(self.command, "cli", "--peer", f"127.0.0.1:{server.peer_port}",
                  "--key-file", str(key))

        def call(*args):
            run = subprocess.run([*prefix, *map(str, args)], cwd=self.root, capture_output=True,
                                 text=True, timeout=35)
            self.assertEqual(run.returncode, 0, run.stderr)
            return run.stdout

        call("publish", source, "--remote-path", remote)
        remote_file = server.share / remote
        wait_for("CLI publication on the daemon", 10, lambda: remote_file.is_file())
        self.assertEqual(remote_file.read_bytes(), contents)
        self.assertIn(remote, call("list"))
        downloaded = self.root / "downloaded"
        call("pull", downloaded, "--cache", self.root / "cache")
        self.assertEqual((downloaded / remote).read_bytes(), contents)
        resumed = self.root / "resumed"
        call("resume", remote, resumed, self.root / "resume-cache")
        self.assertEqual((resumed / remote).read_bytes(), contents)
        call("delete", remote)
        wait_for("remote deletion", 10, lambda: not remote_file.exists())
        call("pull", downloaded, "--delete")
        self.assertFalse((downloaded / remote).exists())
