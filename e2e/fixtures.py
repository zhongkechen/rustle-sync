# SPDX-License-Identifier: MPL-2.0

"""Isolated process, port and filesystem fixtures for end-to-end TestCases."""

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from urllib.error import URLError

from compat import allocate_ports, command_prefix
from client_adapters import HTTP, LOOPBACK, RustleAdapter
from sync_scenarios import wait_for


def default_command():
    return command_prefix(os.environ.get("RUSTLE_SYNC_E2E_COMMAND", "rustle-sync"))


class DaemonTestCase(unittest.TestCase):
    cli_command = None
    peer_cli_command = None
    port_pairs = 3

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.command = self.cli_command or default_command()
        self.peer_command = self.peer_cli_command or self.command
        ports = allocate_ports(2 * self.port_pairs)
        self.ports = iter(zip(ports[::2], ports[1::2]))

    def make_node(self, name, *, api_key=None, listen_host=LOOPBACK, command=None, **config):
        node = RustleAdapter(command or self.command, name, self.root / name, *next(self.ports),
                             api_key=api_key, listen_host=listen_host,
                             config={"directory_root": str(self.root), **config})
        self.addCleanup(node.stop)
        return node

    def start_node(self, name, **config):
        node = self.make_node(name, **config)
        node.start(10)
        return node

    def hub_command(self, port, *args, relay_port=None):
        relay = ["--no-relay"] if relay_port is None else ["--relay", f"{LOOPBACK}:{relay_port}"]
        return [*self.command, "hub", *relay, "--conf", f"{LOOPBACK}:{port}", *args]

    @contextmanager
    def start_hub(self, port, *args, relay_port=None):
        origin = f"http://{LOOPBACK}:{port}"
        command = self.hub_command(port, *args, relay_port=relay_port)
        with subprocess.Popen(command, cwd=self.root,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as hub:
            def ready():
                if hub.poll() is not None:
                    raise RuntimeError(f"Hub exited with status {hub.returncode}")
                try:
                    with HTTP.open(origin + "/sync.conf", timeout=2) as response:
                        return response.status == 200
                except (URLError, TimeoutError):
                    return False

            try:
                wait_for("hub HTTP listener", 10, ready)
                yield origin
            finally:
                if hub.poll() is None:
                    hub.terminate()
                    try:
                        hub.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        hub.kill()
