# SPDX-License-Identifier: MPL-2.0

"""Harness-only checks for Docker case selection, reporting and socket relay."""

from contextlib import redirect_stderr, redirect_stdout
from functools import wraps
from io import StringIO
import json
from pathlib import Path
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import sys
from tempfile import TemporaryDirectory
from subprocess import CompletedProcess
from threading import Thread
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from docker_bridge_fixture import BRIDGE_SCOPE, SHIM_SCOPE, host_gateway, network
    from reporting import render_summary
    from run import main
    import test_direct_cli as scenario


REAL = "test_direct_cli_lists_with_real_docker_bridge"
SHIM = "test_direct_cli_docker_command_shim_with_real_peer"


class DockerBridgeHarnessTests(unittest.TestCase):
    def test_runner_selects_real_bridge_only_when_requested(self):
        with redirect_stdout(StringIO()) as listed:
            self.assertEqual(main(["--list", "--case", "*docker*"]), 0)
        self.assertEqual(listed.getvalue().splitlines(), [SHIM])
        with redirect_stdout(StringIO()) as listed:
            self.assertEqual(main(["--list", "--docker", "--case", "*docker*"]), 0)
        self.assertEqual(set(listed.getvalue().splitlines()), {SHIM, REAL})

    def test_missing_docker_is_reported_as_not_passed_and_shim_is_scoped(self):
        with TemporaryDirectory() as directory, redirect_stderr(StringIO()):
            report = Path(directory) / "report.json"
            original = getattr(scenario.DirectCliTests, SHIM)

            @wraps(original)
            def report_shim(case):
                pass  # Exercise reporting only; never report an actual Docker transfer.

            with (patch.object(scenario.DirectCliTests, SHIM, report_shim),
                  patch.object(scenario, "missing_docker_prerequisite",
                               return_value="missing Docker for harness test")):
                self.assertEqual(main(["--docker", "--case", "*docker*",
                                       "--target-adapter", "rustle_adapter:RustleAdapter",
                                       "--peer-adapter", "rustle_adapter:RustleAdapter",
                                       "--report-json", str(report)]), 1)
            data = json.loads(report.read_text())
            rows = {row["name"]: row for row in data["cases"]}
            self.assertEqual(rows[REAL]["result"], "skipped")
            self.assertEqual(rows[REAL]["scope"], BRIDGE_SCOPE)
            self.assertEqual(rows[SHIM]["scope"], SHIM_SCOPE)
            self.assertIn("not real Docker networking", render_summary(data))

    def test_network_cleanup_removes_only_attached_fixture_containers_after_failure(self):
        calls = []

        def command(*args, **kwargs):
            calls.append(args)
            data = '[{"Internal": true, "Containers": {"fixture-relay": {}}}]'
            return CompletedProcess(args, 0, data if args[:2] == ("network", "inspect") else "", "")

        with patch("docker_bridge_fixture.docker", side_effect=command):
            with self.assertRaisesRegex(RuntimeError, "fixture error"):
                with network("fixture-network", internal=True):
                    raise RuntimeError("fixture error")
        self.assertEqual(calls[-2:], [("rm", "--force", "fixture-relay"),
                                     ("network", "rm", "fixture-network")])

    def test_private_socket_forwards_real_data_both_directions(self):
        if not hasattr(socket, "AF_UNIX"):
            self.skipTest("Unix sockets are unavailable for this harness check")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM):
                pass
        except PermissionError:
            self.skipTest("Environment prohibits creating Unix sockets")
        class Echo(BaseRequestHandler):
            def handle(self):
                self.request.sendall(self.request.recv(65536))

        with TemporaryDirectory() as directory, ThreadingTCPServer(("127.0.0.1", 0), Echo) as source:
            source.daemon_threads = True
            thread = Thread(target=source.serve_forever, kwargs={"poll_interval": 0.1})
            thread.start()
            path = Path(directory) / "peer.sock"
            try:
                with host_gateway(path, source.server_address[1]):
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                        client.settimeout(5)
                        client.connect(str(path))
                        client.sendall(b"real socket data")
                        self.assertEqual(client.recv(65536), b"real socket data")
                self.assertFalse(path.exists())
            finally:
                source.shutdown()
                thread.join()
