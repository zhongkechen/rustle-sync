# SPDX-License-Identifier: MPL-2.0

"""Headless HTTP management for the persistent node."""

import base64
from hashlib import sha256
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
import logging
import os
import pwd
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import ssl
import sys
import time
from threading import BoundedSemaphore, Lock
from urllib.parse import parse_qs, urlsplit

from . import __version__ as VERSION
from .archive import ARCHIVE, retention_days
from .codec import sha
from .daemon import ManagementError, endpoint, host_list, validate_default_sync_level, validate_share_file_ttl
from .diagnostics import PREFERENCES, integer, preferences
from .protocol import StandardKey
from .schedule import rate
from .socket_binding import bind_tcp_server
from .windows_paths import windows_display_path, windows_server_path
from .share_links import parse_folder_link
from .tracker import format_host_port
from .tree import is_sync_path
from .webui import APP_CSS, APP_JS, INDEX_HTML, WEBUI_HEADERS


log = logging.getLogger(__name__)


def flag(value):
    if value in (True, 1, "true", "1"):
        return True
    if value in (False, 0, "false", "0"):
        return False
    raise ValueError("Expected a boolean")


def value(data):
    return {"status": 200, "value": data}


def data(payload):
    return {"status": 200, "data": payload}


def folder_view(folder):
    with folder.lock:
        config = folder.config
        connected = config.path is not None
        count = sum(peer["online"] for peer in folder.peer_statuses())
        return {
            "id": config.id, "folderid": config.id, "name": config.name, "path": config.path or "",
            "synclevel": (1 if config.selective else 2) if connected else 0,
            "selectivesync": config.selective, "iswritable": folder.key.signer is not None,
            "encrypted": folder.key.encrypted,
            "has_key": True, "secrettype": config.key[0] if config.key else "advanced", "paused": config.paused,
            "onlinepeerscount": count, "lastsync": folder.last_sync,
            "error": folder.install_error_message() or folder.error or 0,
        }


def management_file_name(raw):
    # Backslash cannot occur in an indexable path. Escape invalid UTF-8
    # bytes only; leave valid Unicode (including U+FFFD) unchanged.
    return "".join(
        f"\\x{ord(char) - 0xdc00:02x}" if "\udc80" <= char <= "\udcff" else char
        for char in raw.decode("utf-8", "surrogateescape")
    )


def raw_management_path(display):
    # Restore the surrogate-escaped filesystem path for selective operations.
    # Only high bytes have escapes; malformed/ASCII escapes remain invalid
    # path components and are rejected by select_file.
    raw = re.sub(r"\\x([89a-f][0-9a-f])",
                 lambda match: chr(0xdc00 + int(match.group(1), 16)), display)
    if "\\" in display and management_file_name(os.fsencode(raw)) != display:
        raise ValueError("Invalid escaped file path")
    return raw


def file_views(folder):
    with folder.lock:
        files = []
        for wire_path in sorted(folder.records.keys() | folder.partials.keys()):
            cached = folder.partials.get(wire_path)
            record = folder.records.get(wire_path)
            logical = folder.logical_main((cached or record).entry[b"main"])
            disk_path = tuple(logical[b"path"])
            if logical[b"state"] != 1 or logical[b"type"] not in (1, 2, 3) or not folder.visible(disk_path):
                continue
            joined = b"/".join(disk_path)
            progress = min(99, len(cached.available()) * 100 // cached.count) if cached else (100 if record.stamp else 0)
            row = {"id": sha(joined).hex(), "name": management_file_name(disk_path[-1]), "path": management_file_name(joined),
                   "type": logical[b"type"], "size": logical.get(b"size", 0),
                   "selectedfordownload": folder.wanted(folder.config, disk_path),
                   "progress": progress}
            if logical[b"type"] == 3 and b"link" in logical:
                row["link"] = os.fsdecode(logical[b"link"])
            files.append(row)
    return sorted(files, key=lambda item: item["path"])


def archived_path(root, item):
    return str(root.joinpath(*(os.fsdecode(name) for name in (*ARCHIVE, *item.stored))))


def archive_view(root, item):
    return {"id": item.id, "path": os.fsdecode(b"/".join(item.path)), "archive_path": archived_path(root, item),
            "hash": base64.b64encode(item.hash).decode("ascii"), "archived_at": item.archived_at // 10**9,
            "size": item.stamp[2], "reason": item.reason}


def _container_management():
    # Official images set this so Docker-published loopback management can
    # stay passwordless, matching the macOS app default.
    return os.environ.get("RUSTLE_SYNC_CONTAINER") == "1"


def _is_loopback_host(host):
    if not host:
        return False
    try:
        addr = ip_address(host.split("%", 1)[0])
        addr = getattr(addr, "ipv4_mapped", None) or addr
        return addr.is_loopback
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    for _, _, _, _, sockaddr in infos:
        try:
            addr = ip_address(sockaddr[0].split("%", 1)[0])
            addr = getattr(addr, "ipv4_mapped", None) or addr
            if not addr.is_loopback:
                return False
        except ValueError:
            return False
    return True


def _same_origin(headers, secure):
    origins = headers.get_all("Origin") or []
    if not origins:
        return True
    hosts = headers.get_all("Host") or []
    scheme = "https" if secure else "http"
    return (len(origins) == len(hosts) == 1 and bool(hosts[0])
            and origins[0] == f"{scheme}://{hosts[0]}")


def _management_credentials(config):
    username = config.get("login")
    password = config.get("password")
    password_hash = config.get("password_hash_unified")
    salt = config.get("password_hash_salt_unified")
    api_key = config.get("api_key")
    if any(value is not None and not isinstance(value, str)
           for value in (username, password, password_hash, salt, api_key)):
        raise ValueError("Management credentials must be strings")
    if api_key is not None and not api_key.strip():
        raise ValueError("Management API key must not be blank")
    if any(value is not None for value in (username, password, password_hash)):
        if not username or ":" in username or not (password or password_hash):
            raise ValueError("Basic management authentication requires a login and password or hash")
        if password_hash and not re.fullmatch(r"[0-9a-fA-F]{64}", password_hash):
            raise ValueError("Invalid Basic management password hash")
    return username, password, password_hash or None, salt or "", api_key or None


class ManagementServer(ThreadingHTTPServer):
    # Match PeerServer and the Rust management connection cap so a handful of
    # stalled clients cannot occupy every request thread.
    max_requests = 64
    handshake_timeout = 5

    def __init__(self, address, node, config):
        self.node = node
        self.context = config.get("context", "{}")
        self.username, self.password, self.password_hash, self.salt, self.api_key = (
            _management_credentials(config)
        )
        self._incoming = BoundedSemaphore(self.max_requests)
        self.session_lock = Lock()
        self.sessions = {}
        self.legacy_diagnostic_cursors = {}
        self.container = _container_management()
        if not _is_loopback_host(address[0]) and not (
            self.username and (self.password or self.password_hash) or self.api_key
        ) and not self.container:
            raise ValueError("A non-loopback management listener requires credentials")
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        tls = None
        if config.get("force_https"):
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(config["ssl_certificate"], config["ssl_private_key"])
        self._tls = tls
        super().__init__(address, ManagementHandler)
        self.cookie = f"GUID_{secrets.token_hex(8)}_{self.server_port}"

    def server_bind(self):
        bind_tcp_server(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port

    def process_request(self, request, address):
        if not self._incoming.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self._incoming.release()
            raise

    def process_request_thread(self, request, address):
        try:
            if self._tls is not None:
                try:
                    request.settimeout(self.handshake_timeout)
                    request = self._tls.wrap_socket(request, server_side=True)
                except OSError:
                    self.shutdown_request(request)
                    return
            super().process_request_thread(request, address)
        finally:
            self._incoming.release()

    def issue(self, *, legacy):
        cookie, token = secrets.token_hex(24), secrets.token_hex(24)
        now = time.monotonic()
        with self.session_lock:
            self.sessions = {key: pair for key, pair in self.sessions.items() if pair[1] > now}
            if len(self.sessions) >= 256:
                self.sessions.pop(next(iter(self.sessions)))
            self.sessions[cookie] = token, now + 1800, legacy
        return cookie, token

    def valid_session(self, cookie, token):
        if not token or not token.isascii():
            return False
        with self.session_lock:
            now = time.monotonic()
            if cookie is not None:
                pair = self.sessions.get(cookie)
                return (pair is not None and pair[2] and pair[1] > now
                        and secrets.compare_digest(pair[0], token))
            return any(not legacy and expires > now and secrets.compare_digest(actual, token)
                       for actual, expires, legacy in self.sessions.values())


class ManagementHandler(BaseHTTPRequestHandler):
    server_version = "rustle-sync"
    timeout = 5

    @property
    def node(self):
        return self.server.node

    def log_message(self, _format, *_args):
        # In the legacy API the query string contains tokens and can contain a share key.
        pass

    def respond(self, code, payload, content_type="application/json; charset=utf-8", **headers):
        raw = json.dumps(payload, ensure_ascii=True).encode() if isinstance(payload, dict) else payload
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        headers.setdefault("Referrer_Policy", "no-referrer")
        for name, content in headers.items():
            self.send_header(name.replace("_", "-"), content)
        self.end_headers()
        self.wfile.write(raw)

    def basic(self):
        server = self.server
        if not self.basic_required():
            if server.api_key:
                return False
            hostname = urlsplit("//" + self.headers.get("Host", "")).hostname
            if hostname != "localhost":
                try:
                    addr = ip_address((hostname or "").split("%", 1)[0])
                    addr = getattr(addr, "ipv4_mapped", None) or addr
                    if not addr.is_loopback:
                        return False
                except ValueError:
                    return False
            # Docker publishes the container listener through a non-loopback
            # client address even when the host port is bound to loopback.
            return (
                getattr(self.server, "container", False)
                or _is_loopback_host(self.client_address[0])
            )
        header = self.headers.get("Authorization", "")
        scheme, _, encoded = header.partition(" ")
        if scheme.lower() != "basic":
            return False
        try:
            user, sep, password = base64.b64decode(encoded, validate=True).partition(b":")
        except ValueError:
            return False
        if not sep or not secrets.compare_digest(user, (server.username or "").encode()):
            return False
        if server.password_hash is not None:
            return secrets.compare_digest(sha256(server.salt.encode() + password).hexdigest(), server.password_hash.lower())
        return secrets.compare_digest(password, (server.password or "").encode())

    def cookie(self):
        try:
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
            return cookies[self.server.cookie].value if self.server.cookie in cookies else ""
        except CookieError:
            return ""

    def bearer(self):
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        return token if scheme.lower() == "bearer" else ""

    def primary_authorized(self):
        api_key = self.server.api_key
        supplied = self.headers.get("X-Api-Key", self.bearer())
        return self.basic() or bool(api_key and secrets.compare_digest(api_key.encode(), supplied.encode()))

    def api_authorized(self, _params=None):
        return self.primary_authorized() or self.server.valid_session(None, self.bearer())

    def unauthorized(self, *, basic=True):
        # API-key-only clients can authenticate with Bearer, not Basic.
        # A Basic challenge would open a browser login prompt before fetch
        # can deliver the 401 to the dashboard's API-key form.
        scheme = "Basic" if basic else "Bearer"
        self.respond(401, {"status": 401, "error": "Authentication required"},
                     WWW_Authenticate=f'{scheme} realm="Rustle Sync"')

    def issued(self, legacy):
        cookie, token = self.server.issue(legacy=legacy)
        if legacy:
            header = {"Set_Cookie": f"{self.server.cookie}={cookie}; Path=/; HttpOnly; SameSite=Strict"}
            if isinstance(self.connection, ssl.SSLSocket):
                header["Set_Cookie"] += "; Secure"
            html = f"<!doctype html><div id='token' style='display:none'>{token}</div>".encode()
            self.respond(200, html, "text/html; charset=utf-8", **header)
        else:
            self.respond(200, data({"token": token}))

    def body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 1024 * 1024:
            raise ManagementError("Request body exceeds the limit", status=413)
        if not length:
            return {}
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("Incomplete request body")
        body = json.loads(raw)
        if not isinstance(body, dict):
            raise ValueError("Expected a JSON object")
        return body

    def form(self):
        length = int(self.headers.get("Content-Length") or "0")
        if not 0 <= length <= 65536:
            raise ManagementError("Request body exceeds the limit", status=413)
        if not length:
            return {}
        kind = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if kind != "application/x-www-form-urlencoded":
            raise ValueError("Invalid legacy management form")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("Incomplete request body")
        return {key: values[-1] for key, values in parse_qs(
            raw.decode(), keep_blank_values=True, max_num_fields=128,
        ).items()}

    def basic_required(self):
        return self.server.username is not None

    def serve_webui_asset(self, payload, content_type):
        if self.command != "GET":
            self.respond(405, {"status": 405, "error": "Unsupported HTTP method"})
            return
        if self.basic_required() and not self.basic():
            self.unauthorized()
            return
        self.respond(200, payload, content_type, **WEBUI_HEADERS)

    def do_GET(self):
        url = urlsplit(self.path)
        try:
            if not _same_origin(self.headers, isinstance(self.connection, ssl.SSLSocket)):
                raise ManagementError("Cross-origin management request", status=403)
            params = {key: values[-1] for key, values in parse_qs(
                url.query, keep_blank_values=True, max_num_fields=128,
            ).items()}
            if url.path == "/gui/" and self.command == "POST":
                params.update(self.form())
            if url.path in ("/", "/gui"):
                if self.command != "GET":
                    self.respond(405, {"status": 405, "error": "Unsupported HTTP method"})
                    return
                self.respond(302, b"", "text/plain; charset=utf-8", Location="/gui/")
            elif url.path == "/gui/" and "action" not in params:
                self.serve_webui_asset(INDEX_HTML, "text/html; charset=utf-8")
            elif url.path == "/gui/app.css":
                self.serve_webui_asset(APP_CSS, "text/css; charset=utf-8")
            elif url.path == "/gui/app.js":
                self.serve_webui_asset(APP_JS, "application/javascript; charset=utf-8")
            elif url.path == "/gui/token.html":
                if self.basic():
                    self.issued(legacy=True)
                else:
                    self.unauthorized()
            elif url.path == "/gui/" and "action" in params:
                if not self.basic():
                    self.unauthorized()
                    return
                token = params.get("token", "")
                if not self.server.valid_session(self.cookie(), token):
                    self.respond(400, b"invalid request", "text/plain; charset=utf-8")
                    return
                self.respond(200, self.legacy(params.pop("action"), params))
            elif url.path.startswith("/api/v2/"):
                path = tuple(url.path[8:].strip("/").split("/"))
                # Minting a new short-lived token requires primary credentials,
                # not an existing session token.
                mint = path == ("token",) and self.command in ("GET", "POST")
                if not (self.primary_authorized() if mint else self.api_authorized()):
                    self.unauthorized(basic=self.basic_required())
                    return
                if mint:
                    self.issued(legacy=False)
                else:
                    if self.command in ("POST", "PUT", "PATCH", "DELETE"):
                        params.update(self.body())
                    result = self.rest(path, params)
                    self.record_management_event(path, result)
                    self.respond(200, data(result))
            else:
                self.respond(404, {"status": 404, "error": "Unknown management endpoint"})
        except ManagementError as error:
            if url.path == "/gui/" and error.code is not None:
                self.respond(200, value({"error": error.code, "message": str(error)}))
            else:
                self.respond(error.status, {"status": error.status, "error": str(error)})
        except sqlite3.Error:
            self.respond(500, {"status": 500, "error": "Storage operation failed"})
        except (ValueError, KeyError, TypeError, AttributeError, OSError, OverflowError) as error:
            self.respond(400, {"status": 400, "error": str(error)})

    do_POST = do_PUT = do_PATCH = do_DELETE = do_GET

    @staticmethod
    def _generate_key(params):
        req_type = str(params.get("type", "")).strip()
        req_version = params.get("version")
        master = flag(params.get("master", False)) or req_type in ("M", "m", "master")
        encrypted = flag(params["encrypted"]) if "encrypted" in params else None
        if req_type in ("1", "D", "d", "encrypted"):
            encrypted = True
        version = None
        if req_version is not None and str(req_version).strip() != "":
            version = int(req_version)
        elif req_type in ("4", "G", "g", "v4", "sha256"):
            version = 4
        elif req_type in ("3",):
            version = 3
        elif req_type in ("0", "2", "A", "a", "v2"):
            version = 2
        return StandardKey.generate(encrypted=encrypted, version=version, master=master)

    def add_folder(self, params, *, legacy=False):
        if params.get("origin_id"):
            raise ManagementError("Advanced identity shares are unavailable", status=501)
        req_type = str(params.get("type", "")).strip()
        if flag(params.get("master", False)) or req_type in ("M", "m", "master"):
            raise ManagementError("add identity keys through the master endpoint", status=400)
        encrypted = flag(params.get("encrypted", False))
        raw_secret = params.get("secret", "").strip()
        raw_link = params.get("link") or (raw_secret if raw_secret.startswith(("http://", "https://")) else "")
        hosts = params.get("known_hosts", [])
        name = params.get("name")
        if raw_link:
            if raw_secret and raw_secret != raw_link:
                raise ValueError("Provide a folder key or a link, not both")
            key, link_name, link_hosts = parse_folder_link(raw_link)
            name = name or link_name or None
            hosts = (*link_hosts, *host_list(hosts))
            if encrypted and not key.encrypted:
                raise ValueError("Expected an encrypted folder link")
        elif raw_secret:
            key = StandardKey(raw_secret)
            if encrypted and not key.encrypted:
                raise ValueError("Expected an encrypted D, E, or F share key when encrypted=true")
        else:
            key = self._generate_key(params)
        if key.is_master:
            raise ManagementError("add identity keys through the master endpoint", status=400)
        # Parse before registration: paused/discovery flags and validation must
        # be effective before the daemon can advertise or reconcile the share.
        settings = self.pref_updates(params, legacy=legacy)
        for key_name, default in (
            ("searchlan", True), ("searchdht", self.node.default_use_dht),
            ("usetracker", self.node.default_use_tracker), ("relay", self.node.default_use_relay),
            ("override", key.is_ciphertext_only),
        ):
            settings.setdefault(key_name, default)
        return self.node.add_folder(
            params["path"], key, name=name,
            hosts=hosts, force=flag(params.get("force", False)),
            selective=flag(params.get("selectivesync", params.get("selective_sync", False))),
            **settings,
        )

    def prefs(self, folder):
        config = folder.config
        return {"relay": config.relay, "usetracker": config.usetracker, "searchlan": config.searchlan,
                "searchdht": config.searchdht,
                "usehosts": config.usehosts, "deletetotrash": config.deletetotrash, "override": config.override,
                "transferpriority": config.transferpriority, "paused": config.paused,
                "placeholders": config.placeholders}

    def pref_updates(self, params, *, legacy=False):
        def boolean(raw):
            if legacy:
                return flag(raw)
            if type(raw) is not bool:
                raise ValueError("Expected a boolean")
            return raw

        settings = {
            key: boolean(params[key])
            for key in ("relay", "usetracker", "searchlan", "searchdht", "usehosts",
                        "deletetotrash", "override", "paused", "placeholders")
            if key in params
        }
        for key, alias in (
            ("searchlan", "search_lan"), ("searchdht", "use_dht"),
            ("usetracker", "use_tracker"), ("relay", "use_relay_server"),
        ):
            if key not in settings and alias in params:
                settings[key] = boolean(params[alias])
        if "transferpriority" in params:
            priority = int(params["transferpriority"]) if legacy else params["transferpriority"]
            if type(priority) is not int or priority not in range(5):
                raise ValueError("Invalid transfer priority")
            settings["transferpriority"] = priority
        return settings

    def set_prefs(self, folder, params, *, legacy=False):
        return self.node.update_folder(folder.config.id, **self.pref_updates(params, legacy=legacy))

    def secret(self, params):
        folder_id = params.get("folderid")
        if folder_id:
            folder = self.node.folder(folder_id)
            if not folder.config.key:
                raise ManagementError("Advanced shares use authenticated invitations", status=400)
            key = folder.key
        else:
            raw_secret = params.get("secret", "").strip()
            if raw_secret:
                key = StandardKey(raw_secret)
            else:
                key = self._generate_key(params)
        result = {"secret": key.key.decode("ascii"), "rosecret": key.read_key, "type": key.kind}
        if key.encrypt_key is not None:
            result["encryptsecret"] = key.encrypt_key
        return result

    def folders(self):
        with self.node.lock:
            return [folder_view(folder) for folder in self.node.folders.values()]

    def client_settings(self):
        node = self.node
        with node.lock:
            result = {
                "devicename": node.name, "listeningport": node.peer_port,
                "webui_port": self.server.server_port,
                "webui_localhost": _is_loopback_host(self.server.server_address[0]),
                "folders_storage_path": node.default_path,
                "files_default_path": node.files_default_path,
                "files_default_show_always": node.files_default_show_always,
                "network_reloads": node.network_reloads,
                "share_file_ttl": node.share_file_ttl,
                "transfer_job_verify_downloaded_files": bool(getattr(node, "transfer_job_verify_downloaded_files", True)),
                "defaultsynclevel": node.default_sync_level,
                "sync_trash_ttl": node.sync_trash_ttl,
                "use_upnp": bool(getattr(node, "use_upnp", False)),
                "dht_port": int(getattr(node, "dht_port", 0)),
                "udp_port": int(getattr(node, "udp_port", 0)),
                "dht_nodes_count": node.dht.routing.size() if getattr(node, "dht", None) is not None else 0,
                "dht_bootstrap_nodes": list(node.dht.bootstrap_nodes) if getattr(node, "dht", None) is not None else [],
                "tunnel_compress_stream": bool(getattr(node, "tunnel_compress_stream", False)),
                "tunnel_compress_delay_size": int(getattr(node, "tunnel_compress_delay_size", 102400)),
                "tunnel_compress_delay_time": int(getattr(node, "tunnel_compress_delay_time", 10000)),
                **node.rates,
            }
            mapping = node.port_mapper.mapping if getattr(node, "port_mapper", None) is not None else None
            if mapping is not None:
                result["external_port"] = mapping.external_port
                result["external_ip"] = mapping.external_ip
                result["nat_protocol"] = mapping.protocol
            elif getattr(node, "external_port", 0):
                result["external_port"] = node.external_port
            return result

    def set_client_settings(self, params):
        rates = {field: rate(params[field]) or -1 for field in ("dlrate", "ulrate") if field in params}
        days = retention_days(params["sync_trash_ttl"]) if "sync_trash_ttl" in params else None
        name = None
        directory = None
        if "devicename" in params:
            name = params["devicename"].strip()
            if not 1 <= len(name) <= 255:
                raise ValueError("Invalid device name")
        if "folders_storage_path" in params:
            directory = str(self.node.path(params["folders_storage_path"], existing=True))
        files_dir = str(self.node.path(params["files_default_path"], existing=True)) if "files_default_path" in params else None
        show_always = None
        if "files_default_show_always" in params:
            show_always = params["files_default_show_always"]
            if not isinstance(show_always, bool):
                raise ValueError("show_always must be a boolean")
        # The setters validate these ranges too, but a multi-field request
        # must be rejected before any earlier setting is saved or published.
        share_ttl = validate_share_file_ttl(params["share_file_ttl"]) if "share_file_ttl" in params else None
        default_sync = validate_default_sync_level(params["defaultsynclevel"]) if "defaultsynclevel" in params else None
        node = self.node
        with node.lock:
            if name is not None:
                node.store.set_setting("device_name", name)
                node.name = name
                if node.master_folder is not None:
                    node._publish_local_master_records()
                    node.rescan("__master__")
            if directory is not None:
                node.store.set_setting("folders_storage_path", directory)
                node.default_path = directory
            if files_dir is not None:
                node.set_file_job_path(files_dir, show_always=show_always)
            elif show_always is not None:
                node.set_file_job_prompt(show_always)
            if share_ttl is not None:
                node.set_share_file_ttl(share_ttl)
            if default_sync is not None:
                node.set_default_sync_level(default_sync)
            if rates:
                node.set_rates(**rates)
            if days is not None:
                node.set_archive_retention(days)
            return self.client_settings()

    def legacy(self, action, params):
        node = self.node
        if action == "history":
            filters = {**params, "limit": params.get("length", 100)}
            if "startid" in params:
                filters["after"] = max(0, int(params["startid"]) - 1)
            rows = node.diagnostics.journal(filters)["history"]
            types = {"warning": 1, "error": 2}
            return value([{**row, "type": 3 if row["kind"] == "file" else types.get(row["level"], 0)}
                          for row in rows])
        if action == "events":
            token = params["token"]
            with self.server.session_lock:
                cursors = self.server.legacy_diagnostic_cursors
                cursor = cursors.get(token)
            if cursor is None:
                cursor = node.diagnostics.journal({}, events=True)["next"]
            result = node.diagnostics.journal(
                {**params, "after": params.get("after", cursor), "timeout": params.get("timeout", 25)},
                events=True,
            )
            with self.server.session_lock:
                if len(cursors) >= 256 and token not in cursors:
                    cursors.pop(next(iter(cursors)))
                cursors[token] = result["next"]
            return value([{"id": item["id"], "value": item} for item in result["events"]])
        if action == "getnotifications":
            return value(node.diagnostics.journal(params, notifications=True)["notifications"])
        if action == "deletenotification":
            if not node.diagnostics.mark_read(int(params["id"])):
                raise ManagementError("Unknown notification", status=404)
            return value({"read": True})
        if action == "getlog":
            return {"status": 200, "lines": [item["message"] for item in node.diagnostics.journal(params)["history"]]}
        if action in ("getsessionstats", "resetsessionstats", "getpeersstat", "getchartdata",
                      "getdisksinfo", "getperformancewarnings", "getwarnings", "getlockedfiles"):
            if self.command not in ("GET", "POST"):
                raise ValueError("Unsupported method")
            d = node.diagnostics
            if action == "resetsessionstats":
                result = d.traffic_statistics(reset=True)
                d.record("management", "Transfer counters reset")
                return value(result)
            if action == "getsessionstats":
                return value(d.traffic_statistics())
            if action == "getchartdata":
                return value(d.chart(params))
            if action == "getdisksinfo":
                return value(d.disks())
            if action == "getperformancewarnings":
                return value(d.performance_warnings())
            if action == "getpeersstat":
                with node.lock:
                    folders = sorted((f for f in node.folders.values() if not f.config.service),
                                     key=lambda f: f.config.id)
                return value([{"transfer_id": folder.config.id,
                               **{k: peer.get(k) for k in ("id", "name", "online", "lastseen", "transport", "address")}}
                              for folder in folders for peer in folder.peer_statuses(paused=node.paused)])
            fid = params.get("id") or params.get("folderid")
            if not fid or not flag(params.get("isfolder", "1")):
                raise ValueError("A folder id is required")
            folder = node.folder(fid)
            if folder.config.service:
                raise ManagementError("Unknown folder", status=404)
            if action == "getwarnings":
                for option in ("all", "full"):
                    if option in params:
                        flag(params[option])
                return value([warning for warning in d.alerts() if warning["folder"] == fid])
            limit = integer(params, "limit", 100, 1, 1000)
            with folder.lock:
                rows = [{"path": management_file_name(b"/".join(path)),
                         "error": code, "type": "busy"}
                        for path, code in sorted(folder.locked_files.items())[:limit]]
            return value(rows)
        if action == "version":
            return value(VERSION)
        if action == "getwebuicontext":
            return {"status": 200, "context": self.server.context}
        if action == "getappinfo":
            return value({"branding": "Rustle Sync", "install": "standalone",
                          "placeholders_enabled": True})
        if action == "getsysteminfo":
            # Report the effective account, not Web UI credentials or environment overrides.
            try:
                username = pwd.getpwuid(os.geteuid()).pw_name
                username.encode("utf-8")
            except (KeyError, OSError, UnicodeError):
                username = ""
            try:
                hostname = socket.gethostname()
                hostname.encode("utf-8")
            except (OSError, UnicodeError):
                hostname = ""
            return value({"os": "macos" if sys.platform == "darwin" else sys.platform,
                          "hostname": hostname, "language": "zh-CN", "username": username})
        if action == "licenseagreed":
            return value({"usertermsagreed": True, "licenseagreed": True, "iswebuicredentialsset": True,
                          "passwordset": self.server.password is not None or self.server.password_hash is not None})
        if action == "getsyncfolders":
            return {"status": 200, "folders": self.folders()}
        if action == "getdisconnectedfolders":
            return value([folder for folder in self.folders() if folder["synclevel"] == 0])
        if action == "secret":
            return value(self.secret(params))
        if action == "addsyncfolder":
            folder = self.add_folder(params, legacy=True)
            return value({"folderid": folder.config.id, "path": folder.config.path, "error": 0,
                          **self.secret({"folderid": folder.config.id})})
        if action in ("settings", "setsettings"):
            return value(self.set_client_settings(params) if action == "setsettings" else self.client_settings())
        if action in ("getscheduler", "setscheduler"):
            with node.lock:
                if action == "setscheduler":
                    node.set_weekly_schedule(flag(params["enabled"]), json.loads(params["rules"]))
                enabled, rules = node.weekly_schedule()
            return {"status": 200, "enabled": enabled, "value": {"rules": rules}}
        if action in ("pause", "setpause", "getstatuses"):
            if action == "setpause":
                node.set_pause(flag(params["value"]))
            pause = node.pause_status()
            if action == "getstatuses":
                pause.update(loading=False, speed={"downspeed": node.download.speed(),
                                                   "upspeed": node.upload.speed()})
            return value(pause)
        if action in ("getfoldersstoragepath", "setfoldersstoragepath", "getfoldersettings"):
            if action == "setfoldersstoragepath":
                self.set_client_settings({"folders_storage_path": params["path"]})
            if action == "getfoldersettings":
                return {"status": 200, "folders": {"default": node.default_path}}
            return value({"path": node.default_path})
        if action in ("getdir", "adddir", "getattr", "getsuggestedpath"):
            return self.dir_action(action, params)
        if action == "getpendingrequests":
            return value(node.advanced.legacy_pending())
        if action in ("setrequeststatus", "setuserpermission"):
            pending = action == "setrequeststatus"
            level = params["status" if pending else "access"]
            if level not in ("1", "2", "3"):
                raise ValueError("Unsupported advanced access level")
            change = ("deny" if pending else "revoke") if level == "1" else ("approve" if pending else "role")
            role = {"2": "read", "3": "write"}.get(level)
            return value(node.advanced.set_member(
                params["folderid"], params["fingerprint" if pending else "userid"], change, role,
            ))
        if action == "getmasterfolder":
            status = node.master_status()
            if not status.get("active"):
                return value({"secret": ""})
            return value(status)
        if action == "getmfdevices":
            return value(node.master_devices())
        if action == "setmfsecret":
            raw_secret = params.get("secret", "").strip() or None
            def_level = int(params["defaultsynclevel"]) if "defaultsynclevel" in params else None
            return value(node.init_master_folder(
                secret=raw_secret,
                identity_name=params.get("username") or params.get("name"),
                hosts=params.get("known_hosts", ()),
                searchlan=flag(params.get("searchlan", params.get("search_lan", True))),
                searchdht=flag(params.get("searchdht", params.get("use_dht", node.default_use_dht))),
                usetracker=flag(params.get("usetracker", params.get("use_tracker", node.default_use_tracker))),
                relay=flag(params.get("relay", params.get("use_relay_server", node.default_use_relay))),
                defaultsynclevel=def_level,
            ))
        if action == "disconnectmf":
            return value(node.disconnect_master_folder())
        if action == "renamedevice":
            return value(node.rename_master_device(params["peerid"], params["name"]))
        if action in ("defaultsynclevel", "setdefaultsynclevel"):
            if action == "setdefaultsynclevel":
                node.set_default_sync_level(params["synclevel"])
            return value(node.default_sync_level)
        if action in ("useridentity", "setuseridentity"):
            if action == "setuseridentity":
                username = params.get("username", "").strip()
                if node.master_folder is None:
                    node.init_master_folder(identity_name=username)
                else:
                    node.update_master_folder(identity_name=username)
            status = node.master_status()
            return value({"username": status.get("identity_name", ""), "active": status["active"]})
        if action == "addmasterjob":
            ttl = int(params["ttl"]) if "ttl" in params and str(params["ttl"]).strip() != "" else None
            job = node.add_master_job(
                name=params.get("name"),
                hosts=params.get("known_hosts", params.get("hosts", ())),
                searchlan=flag(params.get("searchlan", params.get("search_lan", True))),
                searchdht=flag(params.get("searchdht", params.get("use_dht", node.default_use_dht))),
                usetracker=flag(params.get("usetracker", params.get("use_tracker", node.default_use_tracker))),
                relay=flag(params.get("relay", params.get("use_relay_server", node.default_use_relay))),
                ttl=ttl,
            )
            return value({"id": job["id"], **job})
        if action == "addpathtojob":
            return value(node.add_path_to_job(params["id"], params["path"]))
        if action == "commitmasterjob":
            hosts = params.get("hosts")
            return value(node.commit_master_job(
                params["id"],
                way=params.get("way", "app-menu"),
                bulk=flag(params["bulk"]) if "bulk" in params else None,
                hosts=hosts if hosts is not None else None,
            ))
        if action == "setjobttl":
            return value(node.set_job_ttl(params["id"], int(params["ttl"])))
        if action == "createjoblink":
            hosts = params.get("hosts")
            return value(node.create_job_link(
                params["id"], name=params.get("name"), hosts=hosts if hosts is not None else None,
            ))
        if action == "parselink":
            return value(node.parse_job_link(params["link"]))
        if action == "addslavejob":
            job = node.add_slave_job(
                params["link"],
                dest_path=params.get("path") or None,
                hosts=params.get("known_hosts", params.get("hosts", ())),
                searchlan=flag(params.get("searchlan", params.get("search_lan", True))),
                searchdht=flag(params.get("searchdht", params.get("use_dht", node.default_use_dht))),
                usetracker=flag(params.get("usetracker", params.get("use_tracker", node.default_use_tracker))),
                relay=flag(params.get("relay", params.get("use_relay_server", node.default_use_relay))),
            )
            return value({"id": job["id"], **job})
        if action == "getsyncjobs":
            return value({"jobs": node.list_jobs()})
        if action == "getsharedfiles":
            return value({"files": node.job_files(params["id"])})
        if action in ("jobpref", "setjobpref"):
            jid = params["id"]
            if action == "setjobpref":
                updates = {
                    k: flag(params[k])
                    for k in ("relay", "usetracker", "searchlan", "searchdht", "usehosts")
                    if k in params
                }
                if "searchdht" not in updates and "use_dht" in params:
                    updates["searchdht"] = flag(params["use_dht"])
                return value(node.set_job_prefs(jid, **updates))
            return value(node.job_prefs(jid))
        if action in ("filejobpath", "setfilejobpath"):
            if action == "setfilejobpath":
                show = flag(params["show_always"]) if "show_always" in params else None
                return value(node.set_file_job_path(params["path"], show_always=show))
            return value(node.file_job_path())
        if action == "removejob":
            return value(node.remove_job(params["id"]))
        if action in ("knownhosts", "setknownhosts") and not flag(params.get("isfolder", True)):
            jid = params.get("id", params.get("folderid"))
            if not jid:
                raise ManagementError("Missing job ID", status=400)
            if action == "setknownhosts":
                hosts = node.set_job_known_hosts(jid, params.get("hosts", ""))
            else:
                hosts = node.job_known_hosts(jid)
            return value([{"peer": host} for host in hosts])

        fid = params.get("folderid", params.get("id"))
        if not fid and action == "setfolderpref" and params.get("secret"):
            share = StandardKey(params["secret"]).share
            with node.lock:
                fid = next((folder.config.id for folder in node.folders.values()
                            if folder.key.share == share and folder.config.name == params.get("name")), None)
        if not fid:
            raise ManagementError("Unknown action or missing folder ID", status=404)
        folder = node.folder(fid)
        if action == "getarchivefilepath":
            digest = base64.b64decode(params["hash"], validate=True)
            if len(digest) != folder.key.digest_size:
                raise ValueError("Expected the Base64-encoded archive content hash")
            root, items = node.archives(folder, identifier=digest)
            return value(archived_path(root, items[0]) if items else "")
        if action in ("rescanfolder", "updatepath", "removefolder", "adddisconnectedfolder"):
            if action == "updatepath":
                node.update_folder(fid, path=params["newpath"])
            elif action == "adddisconnectedfolder":
                node.update_folder(fid, path=params["path"], selective=flag(params.get("selectivesync", False)))
            elif action == "removefolder":
                if flag(params.get("fromalldevices", False)):
                    node.remove_folder_from_master(fid)
                else:
                    node.update_folder(fid, path=None)
            else:
                node.rescan(fid)
            return value({"folderid": fid})
        if action in ("knownhosts", "setknownhosts"):
            if not flag(params.get("isfolder", True)):
                raise ManagementError("Expected a folder ID")
            if action == "setknownhosts":
                node.update_folder(fid, hosts=params.get("hosts", ""))
            return value([{"peer": host} for host in folder.config.hosts])
        if action in ("folderpref", "setfolderpref"):
            return value(self.prefs(self.set_prefs(folder, params, legacy=True) if action == "setfolderpref" else folder))
        if action == "getfileslist":
            parent = params.get("path", "").strip("/")
            files = [item for item in file_views(folder) if item["path"].rpartition("/")[0] == parent]
            return value({"files": files, "totalsize": len(files), "requestid": params.get("requestid", "")})
        if action == "getpeers":
            return value(node.folder_peer_statuses(folder))
        if action == "setselectivesync":
            node.set_selective(fid, flag(params["selectivesync"]), clear=flag(params.get("clearfoldercontents", False)))
            return value({"folderid": fid})
        if action == "setfilemode":
            node.select_file(fid, raw_management_path(params["path"]), flag(params["selected"]),
                             remove=flag(params.get("removefromall", False)))
            return value({"folderid": fid})
        raise ManagementError("Unknown management action", status=404)

    def dir_action(self, action, params, *, existing=False):
        node = self.node

        def user_path(raw):
            return windows_server_path(raw) if sys.platform == "win32" else raw

        def display_path(path):
            return windows_display_path(str(path)) if sys.platform == "win32" else str(path)

        if action == "getsuggestedpath":
            return {"status": 200, "path": display_path(node.suggested_folder_path(
                params.get("foldername"), existing=existing))}
        if action == "getattr":
            path = node.path(user_path(params["path"]))
            return {"status": 200, "read": os.access(path, os.R_OK), "write": os.access(path, os.W_OK),
                    "exec": os.access(path, os.X_OK), "dir": path.is_dir(),
                    "available_space": os.statvfs(path).f_bavail * os.statvfs(path).f_frsize if path.exists() else 0}
        raw = params.get("dir") or params.get("path")
        path = node.path(user_path(raw) if raw else str(node.directory_root))
        if action == "adddir":
            displayed = display_path(path)
            path.mkdir()
            return {"status": 200, "path": displayed}
        parts = sorted(path.iterdir())
        return {"status": 200, "folders": [{"name": entry.name, "path": display_path(entry)} for entry in parts if entry.is_dir()],
                "files": [{"name": entry.name, "path": display_path(entry)} for entry in parts if entry.is_file()]
                if flag(params.get("files", False)) else []}

    def record_management_event(self, path, result):
        # Log only predefined operation names and daemon IDs, never payloads.
        method = self.command
        folder, message = None, None
        if path == ("folders",) and method == "POST":
            folder, message = result.get("id"), "Folder added"
        elif len(path) >= 2 and path[0] == "folders":
            folder = path[1] if path[1].isascii() and path[1].isdigit() else None
            if len(path) == 2 and method == "DELETE":
                message = "Folder removed" if result.get("removed") else "Folder disconnected"
            elif len(path) == 2 and method in ("PUT", "PATCH"):
                message = "Folder updated"
            elif len(path) == 3 and path[2] == "rescan" and method == "POST":
                message = "Folder rescan requested"
        elif path in (("client",), ("client", "settings"), ("client", "schedule")) and method in ("PUT", "PATCH"):
            message = "Client settings updated"
        elif path == ("advanced",) and method == "POST":
            folder, message = result.get("id"), "Advanced share created or joined"
        if message is not None:
            try:
                self.node.diagnostics.record("folder" if folder else "management", message, folder=folder)
            except (OSError, sqlite3.Error):
                log.warning("Could not persist the management diagnostic event")

    def diagnostics_route(self, path, params):
        d = self.node.diagnostics
        method = self.command
        if path in (("client", "history"), ("events",), ("notifications",)) and method == "GET":
            return d.journal(params, events=path == ("events",), notifications=path == ("notifications",))
        if len(path) == 2 and path[0] == "notifications" and method == "DELETE":
            if not d.mark_read(int(path[1])):
                raise ManagementError("Unknown notification", status=404)
            return {"read": True}
        if path == ("alerts",) and method == "GET":
            return {"alerts": d.alerts()}
        if len(path) == 2 and path[0] == "alerts":
            if method == "PATCH" and flag(params.get("acknowledged", False)):
                if not d.acknowledge(path[1]):
                    raise ManagementError("Unknown alert", status=404)
            elif method != "GET":
                raise ManagementError("Set acknowledged to true to acknowledge an alert", status=400)
            for alert in d.alerts():
                if alert["id"] == path[1]:
                    return alert
            raise ManagementError("Unknown alert", status=404)
        if path == ("client", "session") and method == "GET":
            return d.statistics()
        if path == ("client", "session", "reset") and method == "POST":
            d.reset_stats()
            d.record("management", "Session counters reset")
            return d.statistics()
        if path == ("debug", "metrics") and method == "GET":
            return d.metrics()
        if path in (("debug", "log"), ("debug", "log.json")) and method == "GET":
            return {"lines": d.journal(params)["history"]}
        if path == ("debug", "log") and method == "DELETE":
            return d.prune(params)
        if path == ("client", "preferences") and method == "GET":
            return preferences(self.client_settings(), str(params.get("q", "")))
        if path == ("client", "preferences", "reset") and method == "POST":
            name = params.get("name")
            if name not in PREFERENCES:
                raise ManagementError("Unknown or non-resettable preference", status=404)
            current = self.set_client_settings({name: PREFERENCES[name][1]})
            d.record("management", "Preference reset: " + name)
            return preferences(current, name)["preferences"][0]
        raise ManagementError("Unknown diagnostic endpoint", status=404)

    def rest(self, path, params):
        method, node = self.command, self.node
        if path[0] in ("events", "notifications", "alerts", "debug") or (
            len(path) >= 2 and path[0] == "client" and path[1] in ("history", "session", "preferences")
        ):
            return self.diagnostics_route(path, params)
        if path == ("client",) and method in ("GET", "PUT", "PATCH"):
            if method != "GET" and "paused" in params:
                node.set_pause(flag(params["paused"]))
            url = urlsplit(node.link_url) if node.link_url else None
            return {"version": VERSION, "peerid": node.peer_id.hex(), "paused": node.paused,
                    "link_url": node.link_url, "link_domain": f"{url.scheme}://{url.netloc}" if url else None}
        if path == ("client", "settings") and method in ("GET", "PUT", "PATCH"):
            return self.client_settings() if method == "GET" else self.set_client_settings(params)
        if path == ("client", "shutdown") and method == "POST":
            node.stopping.set()
            return {}
        if path == ("client", "suggestedfolderpath") and method == "POST":
            existing = params.get("existing", False)
            if not isinstance(existing, bool):
                raise ValueError("existing must be a boolean")
            return {"path": self.dir_action("getsuggestedpath", params, existing=existing)["path"]}
        if path == ("secret",) and method == "POST":
            return self.secret(params)
        if path[0] == "advanced":
            return self.rest_advanced(path[1:], params)
        if path == ("master",):
            if method == "GET":
                return node.master_status()
            if method == "POST":
                raw_secret = params.get("secret", "").strip() or None
                def_level = int(params["defaultsynclevel"]) if "defaultsynclevel" in params else None
                return node.init_master_folder(
                    secret=raw_secret,
                    identity_name=params.get("name") or params.get("identity_name") or params.get("username"),
                    hosts=params.get("known_hosts", ()),
                    searchlan=flag(params.get("searchlan", params.get("search_lan", True))),
                    searchdht=flag(params.get("searchdht", params.get("use_dht", node.default_use_dht))),
                    usetracker=flag(params.get("usetracker", params.get("use_tracker", node.default_use_tracker))),
                    relay=flag(params.get("relay", params.get("use_relay_server", node.default_use_relay))),
                    defaultsynclevel=def_level,
                )
            if method in ("PUT", "PATCH"):
                return node.update_master_folder(
                    hosts=params.get("known_hosts"),
                    searchlan=flag(params["searchlan"]) if "searchlan" in params else None,
                    searchdht=flag(params["searchdht"]) if "searchdht" in params else (
                        flag(params["use_dht"]) if "use_dht" in params else None
                    ),
                    usetracker=flag(params["usetracker"]) if "usetracker" in params else None,
                    relay=flag(params["relay"]) if "relay" in params else None,
                    defaultsynclevel=int(params["defaultsynclevel"]) if "defaultsynclevel" in params else None,
                    identity_name=params.get("identity_name", params.get("name")),
                )
            if method == "DELETE":
                return node.disconnect_master_folder()
            raise ManagementError("Unsupported HTTP method", status=405)
        if path == ("master", "devices") and method == "GET":
            return {"devices": node.master_devices()}
        if len(path) == 3 and path[:2] == ("master", "devices") and method in ("PUT", "PATCH"):
            return node.rename_master_device(path[2], params["name"])
        if path[0] == "jobs":
            return self.rest_jobs(path[1:], params)
        if path == ("folders",) and method in ("GET", "POST"):
            if method == "POST":
                folder = self.add_folder(params)
                return {**folder_view(folder), **self.secret({"folderid": folder.config.id})}
            folders = self.folders()
            return {"folders": [f for f in folders if f["synclevel"]],
                    "disconnectedfolders": [f for f in folders if not f["synclevel"]]}
        if path == ("folders", "activity") and method == "GET":
            return {"activity": self.folders()}
        if path[0] != "folders" or len(path) < 2:
            raise ManagementError("Unknown REST endpoint", status=404)
        folder = node.folder(path[1])
        if len(path) == 2:
            if method == "DELETE":
                if flag(params.get("deletedirectory", False)):
                    raise ManagementError("Deleting the local directory is unavailable", status=501)
                if flag(params.get("fromalldevices", False)):
                    return node.remove_folder_from_master(folder.config.id)
                node.update_folder(folder.config.id, path=None)
            elif method in ("PUT", "PATCH"):
                updates = {key: params[key] for key in ("name", "path") if key in params}
                if "synclevel" in params:
                    mode = int(params["synclevel"])
                    if mode not in (0, 1, 2):
                        raise ValueError("Invalid sync level")
                    if mode == 0:
                        updates["path"] = None
                    else:
                        updates["selective"] = mode == 1
                updates.update(self.pref_updates(params))
                folder = node.update_folder(folder.config.id, **updates)
            elif method != "GET":
                raise ManagementError("Unsupported HTTP method", status=405)
            secrets = self.secret({"folderid": folder.config.id}) if folder.config.key else {}
            return {**folder_view(folder), **secrets}
        endpoint_name = path[2]
        if endpoint_name == "link" and len(path) == 3:
            if method != "POST":
                raise ManagementError("Unsupported HTTP method", status=405)
            return node.create_folder_link(folder.config.id, readonly=flag(params.get("readonly", True)),
                                           hosts=params.get("hosts", ()))
        if endpoint_name == "archive":
            if len(path) == 3 and method == "GET":
                relative = None
                if "path" in params:
                    relative = tuple(os.fsencode(params["path"]).split(b"/"))
                    if not is_sync_path(relative):
                        raise ValueError("Expected a relative file path in the share")
                root, items = node.archives(folder, path=relative)
                return {"versions": [archive_view(root, item) for item in items]}
            if len(path) == 5 and path[4] == "restore":
                if method != "POST":
                    raise ManagementError("Unsupported HTTP method", status=405)
                if not re.fullmatch(r"[0-9a-f]{32}", path[3]):
                    raise ValueError("Invalid archive version ID")
                target = node.restore_archive(folder, path[3], replace=flag(params.get("replace", False)))
                return {"id": path[3], "path": str(target)}
        if endpoint_name == "rescan" and len(path) == 3 and method == "POST":
            node.rescan(folder.config.id)
            return {"folderid": folder.config.id}
        if endpoint_name == "prefs" and len(path) == 3 and method in ("GET", "PUT", "PATCH"):
            if method != "GET":
                folder = self.set_prefs(folder, params)
            return self.prefs(folder)
        if endpoint_name == "knownhosts":
            return self.rest_hosts(folder, path[3:], params)
        if endpoint_name == "files":
            files = file_views(folder)
            if len(path) == 3 and method == "GET":
                return {"files": files}
            if len(path) == 4 and method in ("GET", "PUT", "PATCH"):
                file = next((entry for entry in files if entry["id"] == path[3]), None)
                if file is None:
                    raise ManagementError("Unknown file", status=404)
                if method != "GET":
                    remove = params.get("remove", False)
                    if not isinstance(remove, bool):
                        raise ValueError("remove must be a boolean")
                    node.select_file(folder.config.id, raw_management_path(file["path"]),
                                     flag(params["download"]), remove=remove)
                    if remove:
                        return {"id": file["id"], "removed": True}
                    file = next((entry for entry in file_views(folder) if entry["id"] == path[3]), None)
                    if file is None:
                        raise ManagementError("Unknown file", status=404)
                return file
        if endpoint_name == "activity" and len(path) == 3 and method == "GET":
            return folder_view(folder)
        if endpoint_name == "peers" and method == "GET":
            peers = node.folder_peer_statuses(folder)
            if len(path) == 3:
                return {"peers": peers}
            if len(path) == 4:
                for peer in peers:
                    if peer.get("id") == path[3]:
                        return peer
                raise ManagementError("Unknown peer", status=404)
        raise ManagementError("Unknown REST endpoint", status=404)

    def rest_advanced(self, path, params):
        service = self.node.advanced
        if not path and self.command == "GET":
            return service.list_shares()
        if not path and self.command == "POST":
            return service.create(
                params["path"], link=params.get("invite"), address=params.get("address"),
                searchlan=flag(params.get("searchlan", True)),
                usetracker=flag(params["usetracker"]) if "usetracker" in params else None,
            )
        if len(path) == 1 and self.command == "GET":
            return service.status(path[0])
        if len(path) == 2:
            fid, resource = path
            if resource == "invites" and self.command == "POST":
                kwargs = {}
                if "ttl" in params:
                    kwargs["ttl"] = params["ttl"]
                if "max_uses" in params:
                    kwargs["max_uses"] = params["max_uses"]
                return service.invite(fid, **kwargs)
            if resource == "invites" and self.command == "GET":
                return service.invites(fid)
            if resource == "requests" and self.command == "GET":
                return service.pending(fid)
            if resource == "members" and self.command == "GET":
                return service.members(fid)
            if resource == "members" and self.command == "POST":
                return service.set_member(fid, params["member"], params["action"], params.get("role"))
        if len(path) == 3 and path[1] == "invites" and self.command == "DELETE":
            return service.revoke_invite(path[0], path[2])
        raise ManagementError("Unknown advanced share endpoint", status=404)

    def rest_jobs(self, tail, params):
        method, node = self.command, self.node
        if not tail:
            if method == "GET":
                return {"jobs": node.list_jobs(), **node.file_job_path()}
            raise ManagementError("Unsupported HTTP method", status=405)
        if tail == ("parse",) and method == "POST":
            return node.parse_job_link(params["link"])
        if tail == ("send",) and method == "POST":
            ttl = int(params["ttl"]) if "ttl" in params and str(params["ttl"]).strip() != "" else None
            version = int(params["version"]) if "version" in params and str(params["version"]).strip() != "" else 4
            hosts = params.get("known_hosts", params.get("hosts", ()))
            job = node.add_master_job(
                name=params.get("name"),
                hosts=hosts,
                searchlan=flag(params.get("searchlan", params.get("search_lan", True))),
                searchdht=flag(params.get("searchdht", params.get("use_dht", node.default_use_dht))),
                usetracker=flag(params.get("usetracker", params.get("use_tracker", node.default_use_tracker))),
                relay=flag(params.get("relay", params.get("use_relay_server", node.default_use_relay))),
                ttl=ttl,
                version=version,
            )
            raw_paths = params.get("paths")
            if raw_paths is None and "path" in params and params["path"]:
                raw_paths = [params["path"]]
            if raw_paths:
                if isinstance(raw_paths, str):
                    raw_paths = [raw_paths]
                try:
                    for item in raw_paths:
                        node.add_path_to_job(job["id"], str(item))
                    if flag(params.get("commit", True)):
                        link_hosts = params.get("advertise_hosts", hosts)
                        return node.commit_master_job(job["id"], hosts=link_hosts if link_hosts else None)
                except Exception:
                    node.remove_job(job["id"])
                    raise
                return node.get_job(job["id"])
            return job
        if tail == ("receive",) and method == "POST":
            return node.add_slave_job(
                params["link"],
                dest_path=params.get("path") or None,
                hosts=params.get("known_hosts", params.get("hosts", ())),
                searchlan=flag(params.get("searchlan", params.get("search_lan", True))),
                searchdht=flag(params.get("searchdht", params.get("use_dht", node.default_use_dht))),
                usetracker=flag(params.get("usetracker", params.get("use_tracker", node.default_use_tracker))),
                relay=flag(params.get("relay", params.get("use_relay_server", node.default_use_relay))),
            )
        jid = tail[0]
        if len(tail) == 1:
            if method == "GET":
                return node.get_job(jid)
            if method == "DELETE":
                return node.remove_job(jid)
            raise ManagementError("Unsupported HTTP method", status=405)
        sub = tail[1]
        if len(tail) == 2:
            if sub == "paths" and method == "POST":
                raw_paths = params.get("paths")
                if raw_paths is None:
                    return node.add_path_to_job(jid, params["path"])
                if isinstance(raw_paths, str):
                    raw_paths = [raw_paths]
                last = {"id": jid, "result": True, "files_count": 0}
                for item in raw_paths:
                    last = node.add_path_to_job(jid, str(item))
                return last
            if sub == "commit" and method == "POST":
                hosts = params.get("advertise_hosts", params.get("hosts"))
                return node.commit_master_job(
                    jid,
                    way=params.get("way", "app-menu"),
                    bulk=flag(params["bulk"]) if "bulk" in params else None,
                    hosts=hosts if hosts is not None else None,
                )
            if sub == "ttl" and method in ("PUT", "PATCH"):
                return node.set_job_ttl(jid, int(params["ttl"]))
            if sub == "link" and method in ("GET", "POST"):
                hosts = params.get("advertise_hosts", params.get("hosts"))
                return node.create_job_link(jid, name=params.get("name"), hosts=hosts if hosts is not None else None)
            if sub == "files" and method == "GET":
                return {"files": node.job_files(jid)}
            if sub == "prefs" and method in ("GET", "PUT", "PATCH"):
                if method == "GET":
                    return node.job_prefs(jid)
                updates = {
                    k: flag(params[k])
                    for k in ("relay", "usetracker", "searchlan", "searchdht", "usehosts")
                    if k in params
                }
                if "searchdht" not in updates and "use_dht" in params:
                    updates["searchdht"] = flag(params["use_dht"])
                return node.set_job_prefs(jid, **updates)
            if sub == "knownhosts" and method in ("GET", "PUT", "PATCH"):
                if method != "GET":
                    hosts = node.set_job_known_hosts(jid, params.get("hosts", params.get("known_hosts", ())))
                else:
                    hosts = node.job_known_hosts(jid)
                return {"knownhosts": [self.host_view(h) for h in hosts]}
        raise ManagementError("Unknown transfer-job endpoint", status=404)

    def rest_hosts(self, folder, tail, params):
        method = self.command
        with self.node.lock:
            hosts = list(folder.config.hosts)
            if not tail and method == "POST":
                raw_host = params["host"]
                if ":" in raw_host and not raw_host.startswith("["):
                    raw_host = f"[{raw_host}]"
                host, port = endpoint(f'{raw_host}:{params["port"]}')
                entry = format_host_port(host, port)
                self.node.update_folder(folder.config.id, hosts=[*hosts, entry])
                return self.host_view(entry)
            if not tail and method in ("PUT", "PATCH"):
                raw_hosts = params["hosts"]
                if isinstance(raw_hosts, str):
                    raw_hosts = raw_hosts.split(",")
                if not isinstance(raw_hosts, list) or not all(isinstance(host, str) for host in raw_hosts):
                    raise ValueError("Expected a list of known host addresses")
                candidates = [host.strip() for host in raw_hosts if host.strip()]
                for entry in candidates:
                    host, _ = endpoint(entry)
                    if not (re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host)
                            or (":" in host and "%" not in host)):
                        raise ValueError("Invalid known peer address")
                hosts = host_list(candidates)
                if len(hosts) > 64:
                    raise ValueError("Too many known peers")
                self.node.update_folder(folder.config.id, hosts=hosts)
            elif method == "DELETE" and len(tail) <= 1:
                if tail and not any(self.host_view(host)["id"] == tail[0] for host in hosts):
                    raise ManagementError("Unknown known host", status=404)
                hosts = [host for host in hosts if self.host_view(host)["id"] != tail[0]] if tail else []
                self.node.update_folder(folder.config.id, hosts=hosts)
            elif tail or method != "GET":
                raise ManagementError("Unknown known-host endpoint", status=404)
            return {"knownhosts": [self.host_view(host) for host in hosts]}

    @staticmethod
    def host_view(entry):
        host, port = endpoint(entry)
        return {"id": sha(entry.encode()).hex(), "host": host, "port": port}
