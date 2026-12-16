# SPDX-License-Identifier: MPL-2.0

"""Process control adapters; shared assertions live in sync_scenarios."""
import json
from pathlib import Path
import secrets
import subprocess
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import ProxyHandler, Request, build_opener

from sync_scenarios import progress, wait_for


LOOPBACK = "127.0.0.1"
HTTP = build_opener(ProxyHandler({}))
FORMATS = {"ab": {"version": 2}, "gh": {"version": 4}, "def": {"encrypted": True}}


class ProcessAdapter:
    def __init__(self, command, role, root, peer_port, http_port):
        self.command = command
        self.role = role
        self.root = Path(root).resolve()
        self.peer_port = peer_port
        self.http_port = http_port
        self.share = self.root / "share"
        self.state = self.root / "state"
        self.log = self.root / "daemon.log"
        self.process = None
        self.share.mkdir(parents=True)
        self.state.mkdir()

    def options(self):
        return {
            "host": LOOPBACK, "peer_port": self.peer_port, "http_port": self.http_port,
            "state_dir": str(self.state), "share_dir": str(self.share),
        }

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
        raise NotImplementedError

    def ready(self):
        raise NotImplementedError


class RustleAdapter(ProcessAdapter):
    def __init__(self, *args, api_key=None, config=None, serve_args=(), listen_host=LOOPBACK):
        super().__init__(*args)
        self.api_key = api_key
        self.config = dict(config or {})
        self.serve_args = tuple(serve_args)
        self.listen_host = listen_host
        self.http_password = secrets.token_urlsafe(24) if api_key is not None else None

    def launch_command(self):
        config = self.root / "config.json"
        config.write_text(json.dumps({
            "directory_root": str(self.root), "folder_rescan_interval": 0.25,
            "lan_discovery": False, "enable_dht": False, "enable_utp": False,
            "use_upnp": False, "tunnel_protocols": ["tcp"],
            **({"webui": {"login": "fixture", "password": self.http_password, "api_key": self.api_key}}
               if self.api_key is not None else {}),
            **self.config,
        }), encoding="utf-8")
        host = f"[{self.listen_host}]" if ":" in self.listen_host else self.listen_host
        return [*self.command, "serve", "--config", str(config),
                   "--storage", str(self.state), "--listen", f"{host}:{self.peer_port}",
                   "--http", f"{LOOPBACK}:{self.http_port}", *self.serve_args]

    def http(self, method, path, payload=None):
        url = f"http://{LOOPBACK}:{self.http_port}/api/v2/{path}"
        body = None if payload is None else json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if self.api_key is not None:
            headers["X-Api-Key"] = self.api_key
        req = Request(url, body, headers, method=method)
        try:
            with HTTP.open(req, timeout=3) as reply:
                return json.load(reply)["data"]
        except HTTPError as exc:
            raise RuntimeError(f"{self.role}: {method} {path}: HTTP {exc.code}") from None

    def ready(self):
        self.alive()
        try:
            self.http("GET", "client")
            return True
        except (URLError, TimeoutError):
            return False

    def add(self, share_format, key=None):
        payload = {"path": str(self.share), "force": True, "searchlan": False,
                   "searchdht": False, "usetracker": False, "relay": False}
        payload.update(FORMATS[share_format] if key is None else {"secret": key})
        details = self.http("POST", "folders", payload)
        result = {"id": details["id"]}
        if key is None:
            result.update(key=details["secret"], read_key=details["rosecret"])
        return result

    def connect(self, folder_id, other):
        self.http("POST", f"folders/{quote(str(folder_id), safe='')}/knownhosts",
                  {"host": LOOPBACK, "port": other.peer_port})

    def control(self, action, /, **fields):
        if action == "advanced_create":
            return self.http("POST", "advanced", {"path": str(self.share)})
        if action == "advanced_join":
            return self.http("POST", "advanced", {
                "path": str(self.share), "invite": fields["invite"],
                "address": f'{fields["peer_host"]}:{fields["remote_port"]}',
            })
        path = f'advanced/{quote(str(fields["id"]), safe="")}'
        if action == "advanced_state":
            return self.http("GET", path)
        if action == "advanced_invite":
            return self.http("POST", path + "/invites", {})
        if action == "advanced_pending":
            return self.http("GET", path + "/requests")
        if action == "advanced_set_member":
            payload = {key: value for key, value in fields.items() if key != "id"}
            return self.http("POST", path + "/members", payload)
        raise ValueError("Unsupported advanced adapter action")


class CommandAdapter(ProcessAdapter):
    def launch_command(self):
        return [*self.command, "start", json.dumps(self.options())]

    def control(self, action, /, **fields):
        result = subprocess.run([*self.command, action], cwd=self.root, text=True,
                                input=json.dumps(self.options() | fields),
                                capture_output=True, timeout=5)
        if action == "ready" and result.returncode == 1:
            return False
        if result.returncode:
            # Adapter output can contain generated keys; do not emit it to CI logs.
            raise RuntimeError(f"{self.role}: adapter {action} exited {result.returncode}")
        return True if action == "ready" else json.loads(result.stdout)

    def ready(self):
        self.alive()
        return self.control("ready")

    def add(self, share_format, key=None):
        if key is None:
            return self.control("create", share_format=share_format)
        return self.control("join", share_format=share_format, key=key)

    def connect(self, folder_id, other):
        self.control("connect", id=folder_id, peer_host=LOOPBACK, remote_port=other.peer_port)
