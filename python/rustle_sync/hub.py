# SPDX-License-Identifier: MPL-2.0

"""Lightweight Tracker, Relay, configuration and share-link HTTP server."""

from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import signal
import socket
from threading import Event, Thread

from .socket_binding import bind_tcp_server
from .daemon import endpoint
from .dht import DhtNode
from .relay import RelayServer
from .share_links import LINK_CSP, LINK_CSS, LINK_JS, LINK_PAGE, normalize_link_path
from .tracker import DEFAULT_PEER_TTL, TrackerServer, format_host_port


class _SyncConfHandler(BaseHTTPRequestHandler):
    server_version = "rustle-sync-hub"

    def log_message(self, format, *args):
        return

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path, sep, _ = self.path.partition("?")
        try:
            canonical = normalize_link_path(path)
        except ValueError:
            canonical = None
        is_link = self.server.link_enabled and canonical in self.server.link_routes
        if path == "/sync.conf":
            body = self.server.sync_conf_bytes()
            content_type = "application/x-www-form-urlencoded"
        elif is_link and not sep:
            content_type, body = {
                "/link.js": ("text/javascript; charset=utf-8", LINK_JS),
                "/link.css": ("text/css; charset=utf-8", LINK_CSS),
            }.get(canonical, ("text/html; charset=utf-8", LINK_PAGE))
        else:
            self.send_response(400 if is_link else 404)
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if is_link:
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", LINK_CSP)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


class SyncConfServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, payload_provider, *, link_enabled=True, link_path="/link"):
        self.link_enabled = link_enabled
        self.link_path = link_path
        self.link_routes = {"/", "/link", "/link.js", "/link.css", link_path}
        self._payload_provider = payload_provider
        if ":" in server_address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(server_address, _SyncConfHandler)

    def server_bind(self):
        bind_tcp_server(self, dual_wildcard=True)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port

    @property
    def port(self) -> int:
        return self.server_address[1]

    def sync_conf_bytes(self) -> bytes:
        return json.dumps(self._payload_provider(), separators=(",", ":")).encode("utf-8")


class HubServer:
    """Runs TCP Tracker, TCP Relay, optional BEP-5/BEP-32 DHT bootstrap node, and HTTP /sync.conf together."""

    def __init__(
        self,
        *,
        tracker_address: tuple[str, int] | None = ("127.0.0.1", 0),
        relay_address: tuple[str, int] | None = ("127.0.0.1", 0),
        conf_address: tuple[str, int] | None = ("127.0.0.1", 0),
        dht_address: tuple[str, int] | None = None,
        link_enabled: bool = True,
        link_path: str = "/link",
        public_host: str | None = None,
        public_host6: str | None = None,
        refresh: int = 3600,
        peer_ttl: float = DEFAULT_PEER_TTL,
    ):
        link_path = normalize_link_path(link_path)
        if link_path in ("/sync.conf", "/link.js", "/link.css"):
            raise ValueError("Link landing path is reserved by the hub")
        self.public_host = public_host
        self.public_host6 = public_host6.strip("[]") if public_host6 else None
        self.refresh = int(refresh)
        # Do not leave previously bound services (including Tracker's
        # active uTP endpoint) behind if a later startup bind fails. At
        # this point serve_forever has not started; shutdown would block.
        with ExitStack() as cleanup:
            self.tracker = TrackerServer(tracker_address, peer_ttl=peer_ttl) if tracker_address is not None else None
            if self.tracker is not None:
                cleanup.callback(self.tracker.server_close)
            self.relay = RelayServer(relay_address) if relay_address is not None else None
            if self.relay is not None:
                cleanup.callback(self.relay.server_close)
            self.dht = DhtNode(bind_address=dht_address, peer_ttl=peer_ttl) if dht_address is not None else None
            if self.dht is not None:
                cleanup.callback(self.dht.stop)
            self.conf = (
                SyncConfServer(conf_address, self.sync_conf_payload, link_enabled=link_enabled, link_path=link_path)
                if conf_address is not None else None
            )
            if self.conf is not None:
                cleanup.callback(self.conf.server_close)
            self._threads: list[Thread] = []
            cleanup.pop_all()

    def _endpoint_entry(self, bind_host: str, port: int) -> dict[str, str]:
        entry: dict[str, str] = {}
        if self.public_host:
            if ":" in self.public_host:
                entry["addr6"] = format_host_port(self.public_host, port)
            else:
                entry["addr"] = f"{self.public_host}:{port}"
        elif ":" in bind_host:
            host6 = "::1" if bind_host in ("::", "") else bind_host
            entry["addr6"] = format_host_port(host6, port)
        else:
            host4 = "127.0.0.1" if bind_host in ("0.0.0.0", "") else bind_host
            entry["addr"] = f"{host4}:{port}"
        if self.public_host6:
            entry["addr6"] = format_host_port(self.public_host6, port)
        return entry

    def sync_conf_payload(self) -> dict:
        payload: dict = {"trackers": [], "relays": [], "refresh": self.refresh}
        if self.tracker is not None:
            payload["trackers"].append(self._endpoint_entry(self.tracker.server_address[0], self.tracker.port))
        if self.relay is not None:
            payload["relays"].append(self._endpoint_entry(self.relay.server_address[0], self.relay.port))
        if self.dht is not None:
            payload["dht_nodes"] = [self._endpoint_entry(self.dht.bind_host, self.dht.port)]
        return payload

    @property
    def conf_url(self) -> str | None:
        if self.conf is None:
            return None
        bind_host = self.conf.server_address[0]
        if self.public_host:
            host = self.public_host
        elif ":" in bind_host:
            host = "::1" if bind_host in ("::", "") else bind_host
        else:
            host = "127.0.0.1" if bind_host in ("0.0.0.0", "") else bind_host
        return f"http://{format_host_port(host, self.conf.port)}/sync.conf"

    def start(self) -> "HubServer":
        if self.dht is not None:
            self.dht.start()
        for name, srv in (("rustle-sync-hub-tracker", self.tracker), ("rustle-sync-hub-relay", self.relay), ("rustle-sync-hub-conf", self.conf)):
            if srv is not None:
                thread = Thread(target=srv.serve_forever, name=name, daemon=True)
                thread.start()
                self._threads.append(thread)
        return self

    def close(self) -> None:
        if self.dht is not None:
            self.dht.stop()
        for srv in (self.conf, self.relay, self.tracker):
            if srv is not None:
                srv.shutdown()
                srv.server_close()
        for thread in self._threads:
            thread.join(timeout=5.0)
        self._threads.clear()

    def __enter__(self) -> "HubServer":
        return self.start()

    def __exit__(self, *_):
        self.close()


def hub_main(args) -> None:
    tracker_addr = None if args.no_tracker else endpoint(args.tracker, allow_zero=True)
    relay_addr = None if args.no_relay else endpoint(args.relay, allow_zero=True)
    conf_addr = None if args.no_conf else endpoint(args.conf, allow_zero=True)
    dht_addr = endpoint(args.dht, allow_zero=True) if getattr(args, "dht", None) else None
    stopping = Event()

    def _stop(*_):
        stopping.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    with HubServer(
        tracker_address=tracker_addr,
        relay_address=relay_addr,
        conf_address=conf_addr,
        dht_address=dht_addr,
        link_enabled=not args.no_link,
        link_path=args.link_path,
        public_host=args.public_host,
        public_host6=getattr(args, "public_host6", None),
        refresh=args.refresh,
        peer_ttl=args.peer_ttl,
    ) as hub:
        if hub.tracker is not None:
            print(f"Tracker TCP {format_host_port(hub.tracker.server_address[0], hub.tracker.port)}", flush=True)
        if hub.relay is not None:
            print(f"Relay TCP {format_host_port(hub.relay.server_address[0], hub.relay.port)}", flush=True)
        if hub.dht is not None:
            print(f"DHT UDP {format_host_port(hub.dht.bind_host, hub.dht.port)}", flush=True)
        if hub.conf is not None:
            print(f"sync.conf HTTP {hub.conf_url}", flush=True)
            if hub.conf.link_enabled:
                print(f"Link HTTP {hub.conf_url.removesuffix('/sync.conf')}{hub.conf.link_path}", flush=True)
        stopping.wait()
