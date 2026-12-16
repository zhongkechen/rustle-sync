# SPDX-License-Identifier: MPL-2.0

"""In-process adapter for either Rustle Sync implementation."""
import json
import os
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request

from client_adapters import TargetAdapter, AdapterHTTPError, AdapterSpec, HTTP, LOOPBACK


FORMATS = {"ab": {"version": 2}, "gh": {"version": 4}, "def": {"encrypted": True}}


def rustle_spec(command):
    return AdapterSpec(RustleAdapter, {"command": list(command)})


class RustleAdapter(TargetAdapter):
    @classmethod
    def cli_command(cls, options, *args):
        command = options.get("command")
        if not isinstance(command, list) or not command or not all(isinstance(arg, str) and arg for arg in command):
            raise ValueError("RustleAdapter requires an executable; pass the corresponding --target-command or --peer-command")
        return [*command, *args]

    def launch_command(self):
        config = self.root / "config.json"
        with os.fdopen(os.open(config, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600),
                       "w", encoding="utf-8") as stream:
            json.dump({
                "directory_root": str(self.root), "folder_rescan_interval": 0.25,
                "lan_discovery": False, "enable_dht": False, "enable_utp": False,
                "use_upnp": False, "tunnel_protocols": ["tcp"],
                **({"webui": {"login": "fixture", "password": self.http_password,
                              "api_key": self.api_key}} if self.api_key is not None else {}),
                **self.config,
            }, stream)
        host = f"[{self.listen_host}]" if ":" in self.listen_host else self.listen_host
        return self.cli_command(self.options, "serve", "--config", str(config),
                                "--storage", str(self.state), "--listen", f"{host}:{self.peer_port}",
                                "--http", f"{LOOPBACK}:{self.http_port}", *self.serve_args)

    def ready(self):
        self.alive()
        try:
            self.http("GET", "client")
        except (URLError, TimeoutError):
            return False
        except RuntimeError:
            return False
        return True

    def http(self, method, path, payload=None):
        url = f"http://{LOOPBACK}:{self.http_port}/api/v2/{path}"
        body = None if payload is None else json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if self.api_key is not None:
            headers["X-Api-Key"] = self.api_key
        try:
            with HTTP.open(Request(url, body, headers, method=method), timeout=3) as reply:
                return json.load(reply)["data"]
        except HTTPError as error:
            error.close()
            raise AdapterHTTPError(self.role, method, path, error.code) from None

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
        if action in ("share_create", "share_join"):
            return self.http("POST", "folders", fields)
        if action == "share_list":
            return self.http("GET", "folders")
        if action in ("share_rescan", "share_remove", "share_ready", "share_link"):
            route = f"folders/{quote(str(fields['id']), safe='')}"
            if action == "share_rescan":
                return self.http("POST", route + "/rescan")
            if action == "share_remove":
                suffix = "?fromalldevices=true" if fields.get("from_all_devices") else ""
                return self.http("DELETE", route + suffix)
            if action == "share_link":
                return self.http("POST", route + "/link", {k: v for k, v in fields.items() if k != "id"})
            name = fields.get("name")
            if name is None:
                return self.http("GET", route)["id"] == fields["id"]
            return any(row["path"] == name for row in self.http("GET", route + "/files")["files"])
        if action == "device_identity":
            return {"peerid": self.http("GET", "client")["peerid"]}
        if action in ("master_create", "master_join"):
            return self.http("POST", "master", fields)
        if action in ("job_send", "job_receive"):
            return self.http("POST", "jobs/" + action.removeprefix("job_"), fields)
        if action == "advanced_create":
            return self.http("POST", "advanced", {"path": str(self.share), **fields})
        if action == "advanced_join":
            payload = {"path": str(self.share), **fields}
            host, port = payload.pop("peer_host", None), payload.pop("remote_port", None)
            if host is not None and port is not None:
                payload["address"] = f"{host}:{port}"
            return self.http("POST", "advanced", payload)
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
