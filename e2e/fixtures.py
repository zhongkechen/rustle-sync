# SPDX-License-Identifier: MPL-2.0

"""Isolated process, port and filesystem fixtures for end-to-end TestCases."""

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4
from urllib.error import URLError

from compat import allocate_ports
from client_adapters import HTTP, LOOPBACK, cli_invocation
from sync_scenarios import wait_for
from wait_policy import wait_limit


class DaemonTestCase(unittest.TestCase):
    cli_command = None
    peer_cli_command = None
    port_pairs = 3
    logs = None

    def setUp(self):
        fixture = getattr(getattr(self, self._testMethodName), "peer_fixture", None)
        if not self.cli_command or not (self.peer_cli_command or fixture):
            raise RuntimeError("Explicit adapter commands required; run through e2e/run.py")
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.command = self.cli_command
        self.peer_command = self.peer_cli_command
        ports = allocate_ports(2 * self.port_pairs)
        self.ports = iter(zip(ports[::2], ports[1::2]))
        self.nodes = []

    def make_node(self, name, *, api_key=None, listen_host=LOOPBACK, command=None,
                  share_basename=None, serve_args=(), **config):
        # Keep the fixture's directory choice out of the daemon configuration.
        fixture = {} if share_basename is None else {"share_basename": share_basename}
        node = (command or self.command).make(name, self.root / name, *next(self.ports),
                             api_key=api_key, listen_host=listen_host, serve_args=serve_args,
                             config={"directory_root": str(self.root), **config}, **fixture)
        self.nodes.append(node)
        self.addCleanup(self.stop_node, node)
        return node

    def stop_node(self, node):
        if self.logs is not None:
            node.stop()
        else:
            getattr(node, "close", node.stop)()
        if self.logs is not None and node.log.is_file():
            case = self.id().rsplit(".", 1)[-1]
            destination = self.logs / f"{case}-{node.role}-{uuid4().hex}.log"
            with open(destination, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as out:
                out.write(node.log.read_bytes())

    def start_node(self, name, **config):
        node = self.make_node(name, **config)
        node.start(wait_limit(10))
        return node

    def hub_command(self, port, *args, relay_port=None):
        relay = ["--no-relay"] if relay_port is None else ["--relay", f"{LOOPBACK}:{relay_port}"]
        return cli_invocation(self.command, "hub", *relay, "--conf", f"{LOOPBACK}:{port}", *args)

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
