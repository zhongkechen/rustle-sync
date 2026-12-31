# SPDX-License-Identifier: MPL-2.0

"""Direct CLI operations against a separate running peer."""

import os
import socket
import subprocess
import sys
from client_adapters import LOOPBACK, cli_invocation
from hashlib import shake_256

from cli_helpers import cli_output, wait_for_cli_list
from docker_bridge_fixture import (BRIDGE_SCOPE, SHIM_SCOPE, docker_scope,
                                   isolated_docker_peer, missing_docker_prerequisite)
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


class DirectCliTests(DaemonTestCase):
    @requires_version("v2", feature="sync")
    @docker_scope(SHIM_SCOPE)
    def test_direct_cli_docker_command_shim_with_real_peer(self):
        server = self.start_node("bridge-peer", command=self.peer_cli_command)
        created = server.add("ab")
        # This command shim is not evidence of a real Docker network.
        # Transfer enough binary data to exceed anonymous pipe buffers.
        payload = shake_256(b"bridge binary fixture").digest(1024 * 1024 + 19)
        (server.share / "bridge.bin").write_bytes(payload)
        key = self.root / "key"
        key.write_text(created["read_key"], encoding="ascii")
        key.chmod(0o600)

        docker = self.root / "docker"
        docker.write_text(f"#!{sys.executable}\n" + """import os
import select
import socket
import sys
from pathlib import Path

args = sys.argv[1:]
if args[:2] == ["network", "inspect"]:
    assert args[:4] == ["network", "inspect", "--format", "{{.Internal}}"]
    assert args[4:-1] in ([], ["--"])
    assert args[-1] in ("private-test", "public-test")
    print("true" if args[-1] == "private-test" else "false")
    raise SystemExit(0)
with Path("docker-shim-runs").open("a") as runs:
    runs.write("run\\n")
assert args == ["run", "-i", "--rm", "--pull=never", "--network", "private-test",
                "ubuntu:24.04", "bash", "-c",
                "exec 3<>/dev/tcp/$1/$2; cat <&3 & cat >&3",
                "relay", "127.0.0.1", os.environ["RUSTLE_SHIM_PEER_PORT"]]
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
            pending = memoryview(data)
            while pending:
                pending = pending[os.write(1, pending):]
""", encoding="utf-8")
        docker.chmod(0o700)
        env = {**os.environ, "PATH": f"{self.root}{os.pathsep}{os.environ['PATH']}",
               "RUSTLE_SHIM_PEER_PORT": str(server.peer_port)}
        prefix = cli_invocation(self.command, "cli", "--peer", f"127.0.0.1:{server.peer_port}", "--key-file", str(key))

        def run(network, *args):
            return subprocess.run([*prefix, "--docker-network", network, *args],
                                  cwd=self.root, env=env, capture_output=True, text=True, timeout=35)

        def listed():
            accepted = run("private-test", "list")
            return "bridge.bin" in cli_output(
                accepted, protected_keys=(created["key"], created["read_key"]), polling=True
            )

        # Allow the peer's initial scan to finish, but observe readiness
        # through the target CLI rather than the peer's own file index.
        wait_for_cli_list("real file listed through the Docker command shim", 10, listed)
        destination = self.root / "bridge-download"
        downloaded = run("private-test", "pull", str(destination))
        cli_output(downloaded, protected_keys=(created["key"], created["read_key"]))
        self.assertEqual((destination / "bridge.bin").read_bytes(), payload)
        runs = self.root / "docker-shim-runs"
        before = runs.read_bytes()
        self.assertTrue(before)
        rejected = run("public-test", "list")
        cli_output(rejected, protected_keys=(created["key"], created["read_key"]),
                   expected_error="internal")
        self.assertFalse(rejected.stdout)
        self.assertEqual(runs.read_bytes(), before)

    @requires_version("v2", feature="sync")
    @docker_scope(BRIDGE_SCOPE, requires_docker=True)
    def test_direct_cli_lists_with_real_docker_bridge(self):
        missing = missing_docker_prerequisite()
        if missing:
            self.skipTest(missing)
        server = self.start_node("real-bridge-peer", command=self.peer_command)
        created = server.add("ab")
        payload = b"real internal Docker network transfer fixture"
        write(server, "bridge.txt", payload)
        keys = (created["key"], created["read_key"])
        with isolated_docker_peer(self.root, server.peer_port) as (address, port, internal, public):
            # A host-direct connection to the actual container destination
            # may not reach it. Otherwise the CLI could ignore its bridge.
            with self.assertRaises(OSError):
                with socket.create_connection((address, port), timeout=2):
                    self.fail("Internal bridge destination is reachable directly from the host")

            def call(network, *args):
                return subprocess.run(cli_invocation(
                    self.command, "cli", "--peer", f"{address}:{port}", "--key-file", "/dev/stdin",
                    "--docker-network", network, *args), cwd=self.root, input=created["read_key"],
                    capture_output=True, text=True, timeout=30)

            expected = f"'bridge.txt'\t{len(payload)}\t1/1"
            wait_for_cli_list("exact signed listing through real Docker network", 20, lambda:
                cli_output(call(internal, "list"), protected_keys=keys, polling=True).strip() == expected)
            cli_output(call(internal, "pull", str(self.root / "downloaded")), protected_keys=keys)
            self.assertEqual((self.root / "downloaded" / "bridge.txt").read_bytes(), payload)

            # This is an actual ordinary Docker bridge, not a fake inspect
            # result. The CLI must reject it before attempting any relay.
            rejected = call(public, "list")
            cli_output(rejected, protected_keys=keys, expected_error="internal")
            self.assertFalse(rejected.stdout)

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

    def _mutation_cli(self, daemon, key, *protected_keys):
        key_file = self.root / "mutation.key"
        with open(key_file, "x", encoding="ascii",
                  opener=lambda path, flags: os.open(path, flags, 0o600)) as key_output:
            key_output.write(key)
        prefix = cli_invocation(self.command, "cli", "--peer",
                                f"{LOOPBACK}:{daemon.peer_port}", "--key-file", str(key_file))

        def call(*args, error=None, polling=False):
            if polling and (args[0] != "list" or error is not None):
                raise AssertionError("Only successful list readiness can be polled")
            result = subprocess.run([*prefix, *map(str, args)], cwd=self.root,
                                    capture_output=True, text=True, timeout=35)
            return cli_output(result, protected_keys=(key, *protected_keys),
                              polling=polling, expected_error=error)

        return call

    def _assert_read_only_cli(self, share_format, key_prefix):
        daemon = self.start_node("readonly-peer", command=self.peer_command)
        owner = daemon.add(share_format)
        key = owner["read_key"]
        self.assertTrue(key.startswith(key_prefix), "Expected the read-only key family")
        call = self._mutation_cli(daemon, key, owner["key"])
        name = "original.bin"
        payload = b"original read-only peer content"
        write(daemon, name, payload)
        wait_for_cli_list("read-only CLI sees the peer file", 15, lambda: name in call("list", polling=True))
        initial = self.root / "initial"
        call("pull", initial)
        self.assertEqual((initial / name).read_bytes(), payload)

        source = self.root / "attempt.bin"
        source.write_bytes(b"attempted unauthorized mutation")
        call("publish", source, "--remote-path", "unauthorized.bin", error="read/write")
        call("publish", source, "--remote-path", name, "--replace", error="read/write")
        call("delete", name, error="read/write")

        # A new CLI connection and output directory cannot reuse the first pull.
        # Both the signed view and actual peer files must still be unchanged.
        listing = call("list")
        self.assertIn(name, listing)
        self.assertNotIn("unauthorized.bin", listing)
        after = self.root / "after"
        call("pull", after)
        self.assertEqual((after / name).read_bytes(), payload)
        self.assertFalse((after / "unauthorized.bin").exists())
        self.assertEqual((daemon.share / name).read_bytes(), payload)
        self.assertFalse((daemon.share / "unauthorized.bin").exists())

    @requires_version("v2", feature="sync")
    def test_read_only_cli_b_key_rejects_mutations(self):
        self._assert_read_only_cli("ab", "B")

    @requires_version("v2", feature="sync")
    def test_read_only_cli_e_key_rejects_mutations(self):
        self._assert_read_only_cli("def", "E")

    @requires_version("v2", feature="sync")
    def test_read_only_cli_h_key_rejects_mutations(self):
        self._assert_read_only_cli("gh", "H")

    @requires_version("v2", feature="sync")
    def test_cli_replacement_requires_explicit_opt_in(self):
        daemon = self.start_node("replace-peer", command=self.peer_command)
        owner = daemon.add("ab")
        call = self._mutation_cli(daemon, owner["key"], owner["read_key"])
        name = "existing.bin"
        original = b"existing content"
        replacement = b"a different and longer replacement"
        write(daemon, name, original)
        wait_for_cli_list("existing file visible to CLI", 15, lambda: name in call("list", polling=True))
        source = self.root / "replacement.bin"
        source.write_bytes(replacement)

        call("publish", source, "--remote-path", name, error="already exists")
        refused = self.root / "refused"
        call("pull", refused)
        self.assertEqual((refused / name).read_bytes(), original)
        self.assertEqual((daemon.share / name).read_bytes(), original)

        call("publish", source, "--remote-path", name, "--replace")
        remote = daemon.share / name
        wait_for("explicit replacement on peer", 15,
                 lambda: remote.is_file() and remote.read_bytes() == replacement)
        accepted = self.root / "accepted"
        call("pull", accepted)
        self.assertEqual((accepted / name).read_bytes(), replacement)

    @requires_version("v2", feature="sync")
    def test_cli_nonempty_tree_deletion_requires_recursive_opt_in(self):
        daemon = self.start_node("delete-peer", command=self.peer_command)
        owner = daemon.add("ab")
        call = self._mutation_cli(daemon, owner["key"], owner["read_key"])
        files = {"tree/child.bin": b"child",
                 "tree/nested/leaf.bin": b"leaf",
                 "tree-sibling/keep.bin": b"unrelated sibling"}
        for name, payload in files.items():
            write(daemon, name, payload)
        def tree_visible():
            listing = call("list", polling=True)
            return all(name in listing for name in files)

        wait_for_cli_list("complete tree visible to CLI", 15, tree_visible)

        call("delete", "tree", error="not empty")
        refused = self.root / "refused"
        call("pull", refused)
        for name, payload in files.items():
            self.assertEqual((refused / name).read_bytes(), payload)
            self.assertEqual((daemon.share / name).read_bytes(), payload)

        call("delete", "tree", "--recursive")
        wait_for("explicit recursive deletion on peer", 15,
                 lambda: not (daemon.share / "tree").exists())
        listing = call("list")
        self.assertNotIn("tree/child.bin", listing)
        self.assertNotIn("tree/nested/leaf.bin", listing)
        self.assertIn("tree-sibling/keep.bin", listing)
        accepted = self.root / "accepted"
        call("pull", accepted)
        self.assertFalse((accepted / "tree").exists())
        self.assertEqual((accepted / "tree-sibling/keep.bin").read_bytes(), files["tree-sibling/keep.bin"])
        self.assertEqual((daemon.share / "tree-sibling/keep.bin").read_bytes(), files["tree-sibling/keep.bin"])
