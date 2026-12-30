# SPDX-License-Identifier: MPL-2.0

"""Disposable real Docker bridge for a generic, loopback-only assisting peer."""

from contextlib import contextmanager, suppress
import ipaddress
import json
import os
from pathlib import Path
from select import select
import shutil
import socket
from socketserver import BaseRequestHandler, ThreadingUnixStreamServer
import subprocess
import sys
from threading import Thread
from uuid import uuid4

from client_adapters import LOOPBACK
from sync_scenarios import wait_for


RELAY_IMAGE = "ubuntu:24.04"  # The installed CLI's actual relay image.
GATEWAY_IMAGE = "python:3.13-slim"
GATEWAY_PORT = 34343
SHIM_SCOPE = "Docker command shim with a real peer (not real Docker networking)"
BRIDGE_SCOPE = "Real isolated Docker bridge to a loopback-only peer via a Unix-socket gateway"


def docker_scope(scope, *, requires_docker=False):
    def decorate(case):
        case.workflow_scope = scope
        case.requires_docker = requires_docker
        return case
    return decorate


def docker(*args, timeout=30, check=True):
    return subprocess.run(["docker", *map(str, args)], check=check, timeout=timeout,
                          capture_output=True, text=True)


def missing_docker_prerequisite():
    if sys.platform != "linux":
        return "Real isolated Docker bridge coverage requires a Linux runner"
    if not shutil.which("docker"):
        return "Docker CLI is required for the real bridge case"
    try:
        if docker("info", "--format", "{{.ServerVersion}}", check=False).returncode:
            return "A reachable Docker daemon is required for the real bridge case"
        for image in (RELAY_IMAGE, GATEWAY_IMAGE):
            if docker("image", "inspect", image, check=False).returncode:
                return f"Pre-pull {image} for the real bridge case"
    except (OSError, subprocess.TimeoutExpired):
        return "Docker prerequisite check did not complete"
    return None


def copy_streams(first, second):
    """Bidirectional real TCP/Unix forwarding; neither side invents data."""
    ports = {first: second, second: first}
    while True:
        ready, _, _ = select(list(ports), [], [], 15)
        if not ready:
            return
        for incoming in ready:
            data = incoming.recv(65536)
            if not data:
                ports[incoming].shutdown(socket.SHUT_WR)
                del ports[incoming]
            else:
                ports[incoming].sendall(data)
        if not ports:
            return


@contextmanager
def host_gateway(path, peer_port):
    """Expose only a fixture Unix socket to the internal-network container."""
    class Handler(BaseRequestHandler):
        def handle(self):
            with suppress(OSError), socket.create_connection((LOOPBACK, peer_port), timeout=5) as peer:
                self.request.settimeout(15)
                peer.settimeout(15)
                copy_streams(self.request, peer)

    with ThreadingUnixStreamServer(str(path), Handler) as server:
        server.daemon_threads = True
        path.chmod(0o600)
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        worker.start()
        try:
            yield
        finally:
            server.shutdown()
            worker.join()
            path.unlink(missing_ok=True)


_GATEWAY_SCRIPT = r"""
import select
import socket
import socketserver
import sys

class Gateway(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as host:
                host.settimeout(15)
                host.connect("/peer.sock")
                self.request.settimeout(15)
                ports = {self.request: host, host: self.request}
                while ports:
                    ready, _, _ = select.select(list(ports), [], [], 15)
                    if not ready:
                        return
                    for incoming in ready:
                        data = incoming.recv(65536)
                        if not data:
                            ports[incoming].shutdown(socket.SHUT_WR)
                            del ports[incoming]
                        else:
                            ports[incoming].sendall(data)
        except OSError:
            return

with socketserver.ThreadingTCPServer(("0.0.0.0", int(sys.argv[1])), Gateway) as server:
    server.daemon_threads = True
    print("ready", flush=True)
    server.serve_forever()
"""


@contextmanager
def network(name, *, internal):
    flags = ["--internal", "--opt", "com.docker.network.bridge.gateway_mode_ipv4=isolated"] if internal else []
    # The isolated gateway mode has no host address on the bridge. A normal
    # internal network on Linux can still expose its containers to the host.
    created = False
    try:
        docker("network", "create", *flags, name)
        created = True
        config = json.loads(docker("network", "inspect", name).stdout)[0]
        if config["Internal"] is not internal:
            raise AssertionError("Docker created a network with the wrong isolation setting")
        yield name
    finally:
        inspected = docker("network", "inspect", name, check=False)
        if inspected.returncode == 0:
            config = json.loads(inspected.stdout)[0]
            # A CLI failure can leave its --rm relay attached briefly. Clean
            # only containers joined to this uniquely named disposable network.
            for identifier in (config.get("Containers") or {}):
                remove_container(identifier)
            docker("network", "rm", name)
        elif created or "not found" not in inspected.stderr.lower():
            inspected.check_returncode()


def remove_container(name):
    result = docker("rm", "--force", name, check=False)
    if result.returncode and "no such container" not in result.stderr.lower():
        result.check_returncode()


@contextmanager
def container_gateway(name, internal, path):
    # No published ports, credentials, Docker socket, host network, or source
    # tree access. The only mounted object is this scenario's private socket.
    try:
        docker("run", "--detach", "--name", name, "--pull=never", "--network", internal,
               "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop=ALL",
               "--security-opt=no-new-privileges", "--read-only",
               "--mount", f"type=bind,source={path},target=/peer.sock,readonly",
               GATEWAY_IMAGE, "python", "-u", "-c", _GATEWAY_SCRIPT, GATEWAY_PORT)
        wait_for("real Docker gateway ready", 20, lambda:
                 "ready" in docker("logs", name).stdout.splitlines())
        config = json.loads(docker("inspect", name).stdout)[0]
        if not config["State"]["Running"] or set(config["NetworkSettings"]["Networks"]) != {internal}:
            raise AssertionError("Gateway is not solely attached to the internal network")
        if any(value for value in (config["NetworkSettings"].get("Ports") or {}).values()):
            raise AssertionError("Gateway unexpectedly has published ports")
        address = config["NetworkSettings"]["Networks"][internal]["IPAddress"]
        yield str(ipaddress.IPv4Address(address))
    finally:
        remove_container(name)


@contextmanager
def isolated_docker_peer(root, peer_port):
    """Real isolated network destination for a real assisting daemon."""
    prefix = f"rustle-e2e-{uuid4().hex}"
    path = Path(root) / "bridge.sock"
    with host_gateway(path, peer_port), network(prefix + "-internal", internal=True) as internal, \
            network(prefix + "-public", internal=False) as public, \
            container_gateway(prefix + "-gateway", internal, path) as address:
        yield address, GATEWAY_PORT, internal, public
