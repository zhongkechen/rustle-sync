# SPDX-License-Identifier: MPL-2.0

"""Command-adapter provider for the Rustle Sync CLI (either implementation)."""
import json
import os
from pathlib import Path
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request

from client_adapters import HTTP, LOOPBACK


FORMATS = {"ab": {"version": 2}, "gh": {"version": 4}, "def": {"encrypted": True}}


class Client:
    def __init__(self, options):
        self.share = Path(options["share_dir"])
        self.state = Path(options["state_dir"])
        self.http_port = options["http_port"]
        self.peer_port = options["peer_port"]
        path = options.get("start_options_file")
        self.start_options = json.loads(Path(path).read_text(encoding="utf-8")) if path else {}
        self.api_key = self.start_options.get("api_key")

    def serve(self, command):
        options = self.start_options
        root = self.share.parent
        config = root / "config.json"
        with os.fdopen(os.open(config, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600),
                       "w", encoding="utf-8") as stream:
            json.dump({
                "directory_root": str(root), "folder_rescan_interval": 0.25,
                "lan_discovery": False, "enable_dht": False, "enable_utp": False,
                "use_upnp": False, "tunnel_protocols": ["tcp"],
                **({"webui": {"login": "fixture", "password": options["http_password"],
                              "api_key": self.api_key}} if self.api_key is not None else {}),
                **options.get("config", {}),
            }, stream)
        host = options.get("listen_host", LOOPBACK)
        host = f"[{host}]" if ":" in host else host
        os.execvp(command[0], [*command, "serve", "--config", str(config),
                               "--storage", str(self.state), "--listen", f"{host}:{self.peer_port}",
                               "--http", f"{LOOPBACK}:{self.http_port}", *options.get("serve_args", ())])

    def http(self, method, path, payload=None):
        url = f"http://{LOOPBACK}:{self.http_port}/api/v2/{path}"
        body = None if payload is None else json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if self.api_key is not None:
            headers["X-Api-Key"] = self.api_key
        with HTTP.open(Request(url, body, headers, method=method), timeout=3) as reply:
            return json.load(reply)["data"]

    def control(self, action, /, **fields):
        if action in ("create", "join"):
            payload = {"path": str(self.share), "force": True, "searchlan": False,
                       "searchdht": False, "usetracker": False, "relay": False}
            payload.update(FORMATS[fields["share_format"]] if action == "create"
                           else {"secret": fields["key"]})
            details = self.http("POST", "folders", payload)
            result = {"id": details["id"]}
            if action == "create":
                result.update(key=details["secret"], read_key=details["rosecret"])
            return result
        if action == "connect":
            self.http("POST", f"folders/{quote(str(fields['id']), safe='')}/knownhosts",
                      {"host": fields["peer_host"], "port": fields["remote_port"]})
            return {}
        if action == "rescan_read_only":
            route = f"folders/{quote(str(fields['id']), safe='')}"
            if self.http("GET", route)["iswritable"] is not False:
                raise ValueError("reader is not registered read-only")
            self.http("POST", route + "/rescan")
            return {}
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
            payload = {key: fields[key] for key in ("action", "member", "role") if key in fields}
            return self.http("POST", path + "/members", payload)
        raise ValueError("Unsupported advanced adapter action")


def main(argv):
    encoded_command, action, *args = argv
    command = json.loads(encoded_command)
    if not isinstance(command, list) or not command or not all(isinstance(arg, str) for arg in command):
        raise ValueError("expected a nonempty CLI command")
    if action == "exec":
        os.execvp(command[0], [*command, *args])
    options = json.loads(args[0]) if action == "start" else json.load(sys.stdin)
    client = Client(options)
    if action == "start":
        client.serve(command)
    if action == "ready":
        try:
            client.http("GET", "client")
        except (URLError, TimeoutError):
            return 1
        return 0
    try:
        if action == "http":
            result = {"data": client.http(options["method"], options["path"], options.get("payload"))}
        else:
            result = client.control(action, **options)
    except HTTPError as error:
        error.close()
        result = {"http_error": error.code}
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, KeyError, IndexError):
        # No credentials, response body, or private state in adapter diagnostics.
        print("Rustle command adapter could not complete the action", file=sys.stderr)
        sys.exit(2)
