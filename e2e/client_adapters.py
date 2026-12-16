# SPDX-License-Identifier: MPL-2.0

"""Process control adapters; shared assertions live in sync_scenarios."""
from contextvars import ContextVar
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from urllib.request import ProxyHandler, build_opener

from sync_scenarios import progress, wait_for


adapter_timeout = ContextVar("adapter_timeout", default=5.0)


LOOPBACK = "127.0.0.1"
HTTP = build_opener(ProxyHandler({}))


def rustle_command(command):
    """Translate a native CLI choice to the same command-adapter protocol as any peer."""
    return (sys.executable, str(Path(__file__).with_name("rustle_command.py").resolve()), json.dumps(command))


def cli_invocation(command, *args):
    """Run a CLI contract through the adapter, preserving stdout and exit status."""
    return [*command, "exec", *args]


class CommandAdapter:
    def __init__(self, command, role, root, peer_port, http_port, *,
                 api_key=None, config=None, serve_args=(), listen_host=LOOPBACK):
        self.command = command
        self.role = role
        self.root = root
        self.peer_port = peer_port
        self.http_port = http_port
        self.share = root / "share"
        self.state = root / "state"
        self.log = root / "daemon.log"
        self.process = None
        self.api_key = api_key
        self.config = dict(config or {})
        self.serve_args = tuple(serve_args)
        self.listen_host = listen_host
        self.http_password = secrets.token_urlsafe(24) if api_key is not None else None
        self.start_options_file = root / "adapter-start.json"
        self.share.mkdir(parents=True)
        self.state.mkdir()

    def options(self):
        options = {
            "host": LOOPBACK, "peer_port": self.peer_port, "http_port": self.http_port,
            "state_dir": str(self.state), "share_dir": str(self.share),
        }
        if self.start_options_file.is_file():
            options["start_options_file"] = str(self.start_options_file)
        return options

    def start(self, timeout):
        progress(f"START node {self.role}")
        command = self.launch_command()
        with self.log.open("ab") as log:
            start_log = log.tell()
            self.process = subprocess.Popen(command, cwd=self.root, stdout=log, stderr=log,
                                            stdin=subprocess.DEVNULL)
        try:
            wait_for(f"{self.role} readiness", timeout, self.ready)
        except RuntimeError as error:
            if self.process.poll() is None:
                raise
            # Share only a bounded, recognized reason, not raw application
            # logs that can contain credentials or private adapter details.
            with self.log.open("rb") as log:
                end = log.seek(0, 2)
                log.seek(max(start_log, end - 8192))
                tail = log.read(8192).lower()
            if b"address already in use" in tail:
                detail = "loopback address already in use"
            elif b"permission denied" in tail:
                detail = "permission denied"
            elif b"missing peer id" in tail:
                detail = "missing persisted device ID"
            else:
                detail = "startup reason not recognized"
            raise RuntimeError(
                f"{error}; startup with sync port {self.peer_port}, management port {self.http_port}: {detail}"
            ) from None

    def alive(self):
        if self.process.poll() is not None:
            raise RuntimeError(f"{self.role} exited with status {self.process.returncode}")

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            progress(f"STOP node {self.role} pid={self.process.pid}")
            self.process.terminate()
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                progress(f"KILL node {self.role} after 8s")
                self.process.kill()
                self.process.wait()
            progress(f"STOPPED node {self.role} status={self.process.returncode}")

    def launch_command(self):
        # Startup carries only a file path on argv, never credentials.
        with os.fdopen(os.open(self.start_options_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600),
                       "w", encoding="utf-8") as stream:
            json.dump({"api_key": self.api_key, "http_password": self.http_password,
                       "config": self.config, "listen_host": self.listen_host,
                       "serve_args": self.serve_args}, stream)
        return [*self.command, "start", json.dumps(self.options())]

    def control(self, action, /, **fields):
        try:
            result = subprocess.run([*self.command, action], cwd=self.root, text=True,
                                    input=json.dumps(self.options() | fields),
                                    capture_output=True, timeout=adapter_timeout.get())
        except (OSError, subprocess.TimeoutExpired, UnicodeError):
            raise RuntimeError(f"{self.role}: adapter {action} could not complete") from None
        if action == "ready" and result.returncode == 1:
            return False
        if result.returncode:
            # Adapter output can contain generated keys; do not emit it to CI logs.
            raise RuntimeError(f"{self.role}: adapter {action} exited {result.returncode}")
        if action == "ready":
            return True
        try:
            response = json.loads(result.stdout)
        except ValueError:
            raise RuntimeError(f"{self.role}: adapter {action} returned invalid JSON") from None
        if isinstance(response, dict) and "http_error" in response:
            code = response["http_error"]
            status = f"HTTP {code}" if type(code) is int and 100 <= code <= 599 else "invalid HTTP error"
            raise RuntimeError(f"{self.role}: adapter {action}: {status}")
        return response

    def http(self, method, path, payload=None):
        response = self.control("http", method=method, path=path, payload=payload)
        if not isinstance(response, dict) or "data" not in response:
            raise RuntimeError(f"{self.role}: adapter http did not return a data envelope")
        return response["data"]

    def ready(self):
        self.alive()
        return self.control("ready")

    def add(self, share_format, key=None):
        if key is None:
            return self.control("create", share_format=share_format)
        return self.control("join", share_format=share_format, key=key)

    def connect(self, folder_id, other):
        self.control("connect", id=folder_id, peer_host=LOOPBACK, remote_port=other.peer_port)
