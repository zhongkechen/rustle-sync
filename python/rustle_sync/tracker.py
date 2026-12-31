# SPDX-License-Identifier: MPL-2.0

"""TCP Tracker client, lightweight Tracker server, and sync.conf endpoint selection."""

from collections import deque
from contextlib import suppress
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address
import json
import logging
import os
from pathlib import Path
import select
import socket
import socketserver
import struct
from threading import Event, Lock, RLock, Thread
import time
import urllib.request
from weakref import ReferenceType, ref

from .socket_binding import bind_tcp_server
from . import __version__
from .codec import decode, encode, pack, sha, uint
from .hub_io import BoundedTCPServer, ConnectionBudget, Output, keepalive, records
from .udp_limits import ResponseBudget
from .utp import UtpEndpoint


log = logging.getLogger(__name__)
UDP_TRACKER_PREFIX = b"RESSN\x00"

KEEPALIVE_INTERVAL = 20.0
RESPONSE_TIMEOUT = 30.0
DEFAULT_REFRESH_INTERVAL = 300.0
DEFAULT_CONFIG_REFRESH = 3600.0
UNPARSED_CONFIG_RETRY = 30.0
DEFAULT_PEER_TTL = 600.0
MAX_TRACKER_RECORD = 1024 * 1024
MAX_TRACKER_REQUEST = 8 * 1024
MAX_TRACKER_PEERS = 128
MAX_TRACKER_SHARES = 4096
MAX_TRACKER_RECORDS = 8192
MAX_TRACKER_RECORDS_PER_IP = 512
MAX_LOCAL_ADDRESSES = 16


@dataclass(frozen=True)
class ServiceEndpoint:
    addr: str | None = None
    addr6: str | None = None

    @property
    def key(self) -> str:
        return self.addr or self.addr6 or ""

    def targets(self) -> tuple[str, ...]:
        return tuple(target for target in (self.addr, self.addr6) if target)


@dataclass(frozen=True)
class TrackerPeer:
    peer_id: bytes
    tcp_addresses: tuple[str, ...]
    local_addresses: tuple[str, ...] = ()
    utp_addresses: tuple[str, ...] = ()

    @property
    def candidate_hosts(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((*self.local_addresses, *self.tcp_addresses)))


def format_host_port(host: str, port: int) -> str:
    clean = host.strip().strip("[]")
    if ":" in clean:
        return f"[{clean}]:{port}"
    return f"{clean}:{port}"


def parse_host_port(raw: str) -> tuple[str, int]:
    text = raw.strip()
    if text.startswith("["):
        host, sep, port_text = text[1:].partition("]:")
        if not sep or not host or not port_text.isascii() or not port_text.isdecimal():
            raise ValueError(f"Expected [IPv6]:port endpoint, got {raw!r}")
        IPv6Address(host.split("%", 1)[0])
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError(f"Port out of range in endpoint {raw!r}")
        return host, port
    host, sep, port_text = text.rpartition(":")
    if not sep or not host or ":" in host or not port_text.isascii() or not port_text.isdecimal():
        raise ValueError(f"Expected host:port or [IPv6]:port endpoint, got {raw!r}")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError(f"Port out of range in endpoint {raw!r}")
    return host, port


def parse_ipv4_endpoint(raw: str) -> tuple[str, int]:
    return parse_host_port(raw)


def normalize_endpoints(items) -> tuple[ServiceEndpoint, ...]:
    endpoints = []
    for item in items or ():
        if isinstance(item, ServiceEndpoint):
            endpoints.append(item)
        elif isinstance(item, str):
            host, port = parse_host_port(item)
            if ":" in host:
                endpoints.append(ServiceEndpoint(addr6=format_host_port(host, port)))
            else:
                endpoints.append(ServiceEndpoint(addr=f"{host}:{port}"))
        elif isinstance(item, dict):
            addr = item.get("addr")
            addr6 = item.get("addr6")
            if addr is not None:
                host, port = parse_host_port(str(addr))
                addr = format_host_port(host, port)
            if addr6 is not None:
                raw6 = str(addr6).strip()
                if raw6:
                    host6, port6 = parse_host_port(raw6)
                    addr6 = format_host_port(host6, port6)
                else:
                    addr6 = None
            if addr or addr6:
                endpoints.append(ServiceEndpoint(addr=addr, addr6=addr6))
        else:
            raise ValueError(f"Unsupported service endpoint entry: {item!r}")
    return tuple(endpoints)


def serialize_endpoints(endpoints) -> list[dict[str, str]]:
    result = []
    for ep in normalize_endpoints(endpoints):
        entry: dict[str, str] = {}
        if ep.addr:
            entry["addr"] = ep.addr
        if ep.addr6:
            entry["addr6"] = ep.addr6
        if entry:
            result.append(entry)
    return result


def parse_sync_conf(raw: bytes | str) -> dict:
    payload = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    if not isinstance(payload, dict):
        raise ValueError("sync.conf must be a JSON object")
    result = {}
    if "trackers" in payload:
        if not isinstance(payload["trackers"], list):
            raise ValueError("sync.conf trackers must be a list")
        result["trackers"] = normalize_endpoints(payload["trackers"])
    if "relays" in payload:
        if not isinstance(payload["relays"], list):
            raise ValueError("sync.conf relays must be a list")
        result["relays"] = normalize_endpoints(payload["relays"])
    if "dht_nodes" in payload:
        if not isinstance(payload["dht_nodes"], list):
            raise ValueError("sync.conf dht_nodes must be a list")
        result["dht_nodes"] = normalize_endpoints(payload["dht_nodes"])
    if "refresh" in payload and payload["refresh"] is not None:
        refresh = int(payload["refresh"])
        if refresh < 0:
            raise ValueError("sync.conf refresh must be nonnegative")
        result["refresh"] = refresh
    return result


def fetch_sync_conf(source: str, *, timeout: float = 10.0) -> dict:
    text = source.strip()
    if text.startswith(("http://", "https://")):
        req = urllib.request.Request(
            text,
            headers={
                "User-Agent": f"rustle-sync/{__version__}",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200:
                raise OSError(f"sync.conf returned HTTP {resp.status}")
            return parse_sync_conf(resp.read(MAX_TRACKER_RECORD))
    return parse_sync_conf(Path(text).read_bytes())


def relay_selection_key(local_peer_id: bytes, remote_peer_id: bytes) -> bytes:
    if len(local_peer_id) != 20 or len(remote_peer_id) != 20:
        raise ValueError("Expected 20-byte peer IDs for relay selection")
    return bytes(a ^ b for a, b in zip(local_peer_id, remote_peer_id))


def select_endpoint(key_bytes: bytes, endpoints, *, mode: int = 0) -> ServiceEndpoint | None:
    """Select a tracker or relay endpoint using the reference client's 3.1.3 scoring rules."""
    items = normalize_endpoints(endpoints)
    if not items:
        return None
    if key_bytes and len(items) == 1:
        return items[0]
    best = None
    best_score = None
    key_prefix = uint(sha(key_bytes)[:4]) if mode == 1 else 0
    for item in items:
        ip_bytes = None
        port = 0
        if item.addr:
            try:
                host, port = parse_host_port(item.addr)
                ip_bytes = IPv4Address(socket.gethostbyname(host)).packed
            except (OSError, ValueError):
                ip_bytes = None
        if ip_bytes is None and item.addr6:
            try:
                host6, port = parse_host_port(item.addr6)
                ip_bytes = IPv6Address(host6.split("%", 1)[0]).packed
            except ValueError:
                ip_bytes = None
        if ip_bytes is None:
            continue
        if mode == 1:
            score = abs(key_prefix - uint(sha(ip_bytes)[:4]))
        else:
            score = uint(sha(key_bytes + ip_bytes + struct.pack("!H", port))[:4])
        if best_score is None or score < best_score:
            best = item
            best_score = score
    return best or items[0]


def encode_compact_addr(address: str | IPv4Address | IPv6Address, port: int | None = None) -> bytes:
    addr = ip_address(address) if isinstance(address, str) else address
    if port is None:
        return addr.packed
    if not 0 <= port <= 65535:
        raise ValueError("Compact address port out of range")
    return addr.packed + struct.pack("!H", port)


def decode_compact_addr(raw: bytes) -> tuple[str, int]:
    if not isinstance(raw, bytes):
        raise ValueError("Compact address must be bytes")
    if len(raw) == 4:
        return str(IPv4Address(raw)), 0
    if len(raw) == 6:
        return str(IPv4Address(raw[:4])), struct.unpack("!H", raw[4:6])[0]
    if len(raw) == 16:
        return str(IPv6Address(raw)), 0
    if len(raw) == 18:
        return str(IPv6Address(raw[:16])), struct.unpack("!H", raw[16:18])[0]
    raise ValueError(f"Unsupported compact address length: {len(raw)}")


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise EOFError("Tracker peer closed the connection")
        buf.extend(chunk)
    return bytes(buf)


def send_tracker_message(sock: socket.socket, message: dict | None) -> None:
    if message is None:
        sock.sendall(b"\x00\x00\x00\x00")
        return
    body = encode(message)
    if len(body) > MAX_TRACKER_RECORD:
        raise ValueError("Tracker message exceeds size limit")
    sock.sendall(pack(len(body)) + body)


def read_tracker_message(sock: socket.socket, *, max_size: int = MAX_TRACKER_RECORD) -> dict | None:
    size = uint(_recv_exact(sock, 4))
    if size == 0:
        return None
    if size > max_size:
        raise ValueError("Tracker response exceeds size limit")
    payload = decode(_recv_exact(sock, size))
    if not isinstance(payload, dict):
        raise ValueError("Tracker payload must be a bencode dictionary")
    return payload


def _format_host(ip_str: str, port: int) -> str | None:
    if not 1 <= port <= 65535:
        return None
    try:
        addr = ip_address(ip_str.split("%", 1)[0])
        addr = getattr(addr, "ipv4_mapped", None) or addr
    except ValueError:
        return None
    if addr.is_unspecified:
        return None
    return f"[{addr}]:{port}" if addr.version == 6 else f"{addr}:{port}"


def parse_peers_response(message: dict, self_peer_id: bytes) -> tuple[tuple[str, int] | None, list[TrackerPeer]]:
    external = None
    raw_ea = message.get(b"ea")
    if isinstance(raw_ea, bytes) and len(raw_ea) in (6, 18):
        with suppress(ValueError):
            external = decode_compact_addr(raw_ea)

    peers = []
    raw_peers = message.get(b"peers")
    if not isinstance(raw_peers, list):
        return external, peers

    for item in raw_peers:
        if not isinstance(item, dict):
            continue
        pid = item.get(b"p")
        if not isinstance(pid, bytes) or len(pid) != 20 or pid == self_peer_id:
            continue
        lp = item.get(b"lp", 0)
        up = item.get(b"up", 0)
        if not isinstance(lp, int):
            lp = 0
        if not isinstance(up, int):
            up = 0

        tcp_addrs = []
        # Some Trackers supply a compact external endpoint separately from
        # tcp_list/lp. Treat it only as a candidate, never as authenticated identity.
        raw_a = item.get(b"a")
        if isinstance(raw_a, bytes) and len(raw_a) in (6, 18):
            with suppress(ValueError):
                ip_str, port = decode_compact_addr(raw_a)
                addr = ip_address(ip_str)
                addr = getattr(addr, "ipv4_mapped", None) or addr
                if not addr.is_multicast:
                    formatted = _format_host(str(addr), port)
                    if formatted:
                        tcp_addrs.append(formatted)
        raw_tcp = item.get(b"tcp_list")
        if lp > 0 and isinstance(raw_tcp, list):
            for entry in raw_tcp:
                with suppress(ValueError):
                    ip_str, _ = decode_compact_addr(entry)
                    formatted = _format_host(ip_str, lp)
                    if formatted:
                        tcp_addrs.append(formatted)

        utp_addrs = []
        raw_utp = item.get(b"utp_list")
        if isinstance(raw_utp, list):
            for entry in raw_utp:
                with suppress(ValueError):
                    ip_str, embedded_port = decode_compact_addr(entry)
                    formatted = _format_host(ip_str, embedded_port)
                    if formatted:
                        utp_addrs.append(formatted)
                    if up > 0 and ":" not in ip_str:
                        alt = _format_host(ip_str, up)
                        if alt:
                            utp_addrs.append(alt)

        local_addrs = []
        raw_la = item.get(b"la")
        if isinstance(raw_la, bytes):
            with suppress(ValueError):
                ip_str, port = decode_compact_addr(raw_la)
                formatted = _format_host(ip_str, port)
                if formatted:
                    local_addrs.append(formatted)

        raw_la_list = item.get(b"la_list")
        if isinstance(raw_la_list, bytes):
            with suppress(ValueError):
                decoded = decode(raw_la_list)
                if isinstance(decoded, list):
                    for entry in decoded:
                        with suppress(ValueError):
                            ip_str, port = decode_compact_addr(entry)
                            formatted = _format_host(ip_str, port)
                            if formatted:
                                local_addrs.append(formatted)

        peers.append(TrackerPeer(
            peer_id=pid,
            tcp_addresses=tuple(dict.fromkeys(tcp_addrs)),
            local_addresses=tuple(dict.fromkeys(local_addrs)),
            utp_addresses=tuple(dict.fromkeys(utp_addrs)),
        ))

    return external, peers


def build_get_peers(
    peer_id: bytes, share: bytes, *, listen_port: int = 0, udp_port: int = 0,
    local_addr: tuple[str, int] | None = None, local_addrs: tuple[tuple[str, int], ...] = (),
) -> dict:
    msg = {
        b"m": b"get_peers",
        b"pv": 2,
        b"peer": peer_id,
        b"share": share,
    }
    if listen_port > 0:
        msg[b"lp"] = listen_port
    if udp_port > 0:
        msg[b"up"] = udp_port
    if local_addr is not None:
        msg[b"la"] = encode_compact_addr(local_addr[0], local_addr[1])
    if local_addrs:
        msg[b"la_list"] = encode([encode_compact_addr(ip, port) for ip, port in local_addrs])
    return msg


def query_tracker_tcp(
    host: str, port: int, peer_id: bytes, share: bytes, *,
    listen_port: int = 0, local_addr: tuple[str, int] | None = None, timeout: float = 10.0,
) -> tuple[tuple[str, int] | None, list[TrackerPeer]]:
    """Run one TCP get_peers exchange against a Tracker server."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        send_tracker_message(sock, build_get_peers(
            peer_id, share, listen_port=listen_port, local_addr=local_addr,
        ))
        while True:
            reply = read_tracker_message(sock)
            if reply is None:
                continue
            return parse_peers_response(reply, peer_id)


class _TrackerConn:
    def __init__(self, endpoint: ServiceEndpoint, sock: socket.socket):
        self.endpoint = endpoint
        self.sock = sock
        now = time.monotonic()
        self.last_send = now
        self.waiting_since: float | None = None
        self.queried: dict[bytes, float] = {}


class TrackerClient:
    """Persistent TCP Tracker client supporting lb/ha modes, keepalives, and sync.conf refresh."""

    def __init__(
        self, peer_id: bytes, listen_port: int, *,
        shares_provider, on_peers,
        trackers=(), mode: str = "ha",
        sync_conf_url: str | None = None,
        config_refresh_interval: float = DEFAULT_CONFIG_REFRESH,
        on_config_update=None,
        refresh_interval: float = DEFAULT_REFRESH_INTERVAL,
        keepalive_interval: float = KEEPALIVE_INTERVAL,
        response_timeout: float = RESPONSE_TIMEOUT,
        local_addr_provider=None,
        local_addrs_provider=None,
        udp_port: int = 0,
        utp_endpoint: UtpEndpoint | None = None,
        protocols: tuple[str, ...] = ("utp", "tcp"),
    ):
        self.peer_id = peer_id
        self.listen_port = listen_port
        self.udp_port = int(udp_port)
        self.utp_endpoint = utp_endpoint
        self.protocols = tuple(p for p in protocols if p in ("utp", "tcp")) or ("tcp",)
        self.shares_provider = shares_provider
        self.on_peers = on_peers
        self.mode = mode if mode in ("lb", "ha") else "ha"
        self.sync_conf_url = sync_conf_url
        self.config_refresh_interval = float(config_refresh_interval)
        self.on_config_update = on_config_update
        self.refresh_interval = float(refresh_interval)
        self.keepalive_interval = float(keepalive_interval)
        self.response_timeout = float(response_timeout)
        self.local_addr_provider = local_addr_provider
        self.local_addrs_provider = local_addrs_provider

        self._lock = RLock()
        self._endpoints: tuple[ServiceEndpoint, ...] = normalize_endpoints(trackers)
        self._config_parsed = bool(self._endpoints)
        self._last_config_fetch = 0.0
        self._conns: dict[str, _TrackerConn] = {}
        self._retry_at: dict[str, float] = {}
        self._pending_shares: dict[str, list[bytes]] = {}
        self.external_addr: tuple[str, int] | None = None
        self.stopping = Event()
        self.wakeup = Event()
        self._reload_requested = Event()

    def reload_network(self) -> None:
        """Close active Tracker sockets, clear backoff, and refresh config/peers."""
        with self._lock:
            self._last_config_fetch = 0.0
        self._reload_requested.set()
        self.wakeup.set()

    def endpoints(self) -> tuple[ServiceEndpoint, ...]:
        with self._lock:
            return self._endpoints

    def set_endpoints(self, endpoints) -> None:
        normalized = normalize_endpoints(endpoints)
        with self._lock:
            self._endpoints = normalized
            if normalized:
                self._config_parsed = True
        self.wakeup.set()

    def _maybe_refresh_config(self, now: float) -> None:
        if not self.sync_conf_url or self.config_refresh_interval <= 0:
            return
        with self._lock:
            interval = self.config_refresh_interval if self._config_parsed else UNPARSED_CONFIG_RETRY
            if self._last_config_fetch and now - self._last_config_fetch < interval:
                return
            self._last_config_fetch = now
        try:
            parsed = fetch_sync_conf(self.sync_conf_url, timeout=10.0)
        except (OSError, ValueError) as exc:
            log.debug("Could not refresh sync.conf from %s: %s", self.sync_conf_url, exc)
            return
        with self._lock:
            if "trackers" in parsed and parsed["trackers"]:
                self._endpoints = parsed["trackers"]
                self._config_parsed = True
            if "refresh" in parsed and parsed["refresh"] > 0:
                self.config_refresh_interval = float(parsed["refresh"])
        if self.on_config_update is not None:
            self.on_config_update(parsed)

    def _desired_assignments(self, shares: list[bytes]) -> dict[str, tuple[ServiceEndpoint, list[bytes]]]:
        endpoints = self.endpoints()
        if not endpoints or not shares:
            return {}
        assigned: dict[str, tuple[ServiceEndpoint, list[bytes]]] = {}
        for share in shares:
            targets = endpoints[:16] if self.mode == "ha" else (select_endpoint(share, endpoints),)
            for ep in targets:
                if ep is None or not ep.key:
                    continue
                if ep.key not in assigned:
                    assigned[ep.key] = (ep, [])
                assigned[ep.key][1].append(share)
        return assigned

    def _close_conn(self, addr: str, *, backoff: float = 0.0) -> None:
        conn = self._conns.pop(addr, None)
        self._pending_shares.pop(addr, None)
        if conn is not None:
            with suppress(OSError):
                conn.sock.close()
        if backoff > 0:
            self._retry_at[addr] = time.monotonic() + backoff

    def _connect(self, ep: ServiceEndpoint) -> _TrackerConn | None:
        last_exc: Exception | None = None
        sock = None
        for proto in self.protocols:
            if proto == "utp" and self.utp_endpoint is None:
                continue
            for target in ep.targets():
                try:
                    host, port = parse_host_port(target)
                    if proto == "utp":
                        assert self.utp_endpoint is not None
                        sock = self.utp_endpoint.connect(host, port, timeout=2.0)
                    else:
                        sock = socket.create_connection((host, port), timeout=5.0)
                    sock.settimeout(5.0)
                    with suppress(OSError):
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    break
                except (OSError, ValueError) as exc:
                    last_exc = exc
                    sock = None
            if sock is not None:
                break
        if sock is None:
            log.debug("Tracker %s connect failed: %s", ep.key, last_exc)
            self._retry_at[ep.key] = time.monotonic() + 5.0
            return None
        conn = _TrackerConn(ep, sock)
        self._conns[ep.key] = conn
        self._pending_shares[ep.key] = []
        return conn

    def _send_queries(self, conn: _TrackerConn, shares: list[bytes], now: float) -> bool:
        key = conn.endpoint.key
        local_addr = self.local_addr_provider() if self.local_addr_provider is not None else None
        local_addrs = tuple(self.local_addrs_provider()) if self.local_addrs_provider is not None else ()
        sent_any = False
        for share in shares:
            last = conn.queried.get(share)
            if last is not None and now - last <= self.refresh_interval:
                continue
            try:
                send_tracker_message(conn.sock, build_get_peers(
                    self.peer_id, share, listen_port=self.listen_port, udp_port=self.udp_port,
                    local_addr=local_addr, local_addrs=local_addrs,
                ))
            except OSError as exc:
                log.debug("Tracker %s send get_peers failed: %s", key, exc)
                self._close_conn(key, backoff=5.0)
                return False
            conn.queried[share] = now
            conn.last_send = now
            if conn.waiting_since is None:
                conn.waiting_since = now
            self._pending_shares.setdefault(key, []).append(share)
            sent_any = True
        return sent_any or True

    def _handle_incoming(self, addr: str, conn: _TrackerConn) -> None:
        try:
            reply = read_tracker_message(conn.sock)
        except (EOFError, OSError, ValueError) as exc:
            log.debug("Tracker %s read failed: %s", addr, exc)
            self._close_conn(addr, backoff=5.0)
            return
        if reply is None:
            return
        conn.waiting_since = None
        share = reply.get(b"share")
        queue = self._pending_shares.get(addr, [])
        if not isinstance(share, bytes):
            share = queue.pop(0) if queue else None
        elif share in queue:
            queue.remove(share)
        external, peers = parse_peers_response(reply, self.peer_id)
        if external is not None:
            self.external_addr = external
        if share is not None and reply.get(b"m", b"peers") == b"peers":
            try:
                self.on_peers(share, peers, external)
            except Exception:
                log.exception("Tracker peer callback failed")

    def run(self) -> None:
        try:
            while not self.stopping.is_set():
                self.wakeup.clear()
                if self._reload_requested.is_set():
                    self._reload_requested.clear()
                    for addr in list(self._conns):
                        self._close_conn(addr)
                    self._retry_at.clear()
                now = time.monotonic()
                self._maybe_refresh_config(now)
                shares = list(self.shares_provider())
                assignments = self._desired_assignments(shares)

                for addr in list(self._conns):
                    if addr not in assignments:
                        self._close_conn(addr)

                for addr, (ep, ep_shares) in assignments.items():
                    conn = self._conns.get(addr)
                    if conn is None:
                        if self._retry_at.get(addr, 0) > now:
                            continue
                        conn = self._connect(ep)
                        if conn is None:
                            continue
                    if not self._send_queries(conn, ep_shares, now):
                        continue
                    if conn.waiting_since is not None and now - conn.waiting_since > self.response_timeout:
                        log.debug("Tracker %s not responding", addr)
                        self._close_conn(addr, backoff=5.0)
                        continue
                    if now - conn.last_send >= self.keepalive_interval:
                        try:
                            send_tracker_message(conn.sock, None)
                            conn.last_send = now
                        except OSError:
                            self._close_conn(addr, backoff=5.0)

                if not self._conns:
                    self.wakeup.wait(1.0)
                    continue

                sockets = {conn.sock: (addr, conn) for addr, conn in self._conns.items()}
                try:
                    readable, _, _ = select.select(list(sockets), [], [], 0.5)
                except (OSError, ValueError):
                    continue
                for sock in readable:
                    addr, conn = sockets[sock]
                    if addr in self._conns:
                        self._handle_incoming(addr, conn)
        finally:
            for addr in list(self._conns):
                self._close_conn(addr)

    def stop(self) -> None:
        self.stopping.set()
        self.wakeup.set()


@dataclass
class _RegisteredPeer:
    peer_id: bytes
    remote_ip: str
    remote_port: int
    listen_port: int
    udp_port: int
    udp_external_port: int
    local_addr: bytes | None
    local_addrs: bytes | None
    last_seen: float
    writer: ReferenceType | None = None


class _TrackerClientSession:
    def __init__(self, sock):
        self.output = Output(sock, 32)

    def send(self, msg):
        body = encode(msg)
        if len(body) > MAX_TRACKER_RECORD:
            raise ValueError("Tracker message exceeds size limit")
        return self.output.send(pack(len(body)) + body)


def _tracker_record_size(buffer):
    size = uint(bytes(buffer[:4]))
    if size > MAX_TRACKER_REQUEST:
        raise ValueError("Tracker request exceeds size limit")
    return size + 4


def _permits_registration(prior, incoming, *, datagram):
    # A raw datagram cannot establish reachability at a new source address.
    return not datagram or prior is None or prior == incoming


def _normalize_local_addresses(msg):
    lengths = (4, 6, 16, 18)
    addr = msg.get(b"la")
    if not isinstance(addr, bytes) or len(addr) not in lengths:
        addr = None
    raw = msg.get(b"la_list")
    addrs = None
    if isinstance(raw, bytes) and len(raw) <= MAX_LOCAL_ADDRESSES * 22 + 2:
        try:
            decoded = decode(raw)
        except ValueError:
            decoded = None
        if (isinstance(decoded, list) and len(decoded) <= MAX_LOCAL_ADDRESSES
                and all(isinstance(item, bytes) and len(item) in lengths for item in decoded)):
            addrs = encode(decoded)
    return addr, addrs


def _datagram_response_limit(request_bytes):
    return min(request_bytes * 4, 4096)


def _tracker_datagram(reply, limit):
    base = {**reply, b"peers": []}
    size = len(UDP_TRACKER_PREFIX) + len(encode(base))
    if size > limit:
        return None
    for peer in reply[b"peers"]:
        length = len(encode(peer))
        if size + length <= limit:
            base[b"peers"].append(peer)
            size += length
    return UDP_TRACKER_PREFIX + encode(base)


class _TrackerRequestHandler(socketserver.BaseRequestHandler):
    def handle(self):
        server: TrackerServer = self.server  # type: ignore[assignment]
        raw_ip, remote_port = self.client_address[:2]
        server.serve_stream(self.request, raw_ip, remote_port, transport="tcp")


class TrackerServer(BoundedTCPServer):
    """Lightweight self-hosted tracker server for TCP and uTP."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self, server_address, *, peer_ttl: float = DEFAULT_PEER_TTL,
        client_timeout: float = 1.0, enable_utp: bool = True,
    ):
        self.peer_ttl = float(peer_ttl)
        self.client_timeout = float(client_timeout)
        self.stopping = Event()
        self.budget = ConnectionBudget(512, 64)
        self._lock = RLock()
        self._shares: dict[bytes, dict[bytes, _RegisteredPeer]] = {}
        self._peer_counts = {}
        self._record_count = 0
        self._last_pruned = 0.0
        self._udp_response_budget = ResponseBudget()
        self._sessions = set()
        self._received_requests = deque(maxlen=4096)
        self.utp: UtpEndpoint | None = None
        if ":" in server_address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(server_address, _TrackerRequestHandler)
        if enable_utp:
            try:
                self.utp = UtpEndpoint(
                    (self.server_address[0], self.port),
                    on_incoming=self._handle_utp_stream,
                    on_datagram=self._handle_udp_datagram,
                    enable_ipv6=self.address_family == socket.AF_INET6,
                )
            except OSError as exc:
                if os.name == "nt":
                    # The advertised Tracker endpoint has no separate UDP
                    # port. Refuse partial ownership before Hub publication.
                    log.warning("Tracker uTP listener unavailable on port %d: %s", self.port, exc)
                    self.server_close()
                    raise
                log.debug("Tracker uTP listener unavailable on port %d: %s", self.port, exc)

    def server_bind(self):
        bind_tcp_server(self, dual_wildcard=True)

    def serve_stream(self, sock: socket.socket, remote_ip: str, remote_port: int, *, transport: str = "tcp") -> None:
        sock.settimeout(self.client_timeout)
        with suppress(OSError):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        keepalive(sock)
        session = _TrackerClientSession(sock)
        with self._lock:
            self._sessions.add(session)
        try:
            for data in records(sock, self.stopping, session.output, 4, _tracker_record_size,
                                idle=75, initial=75):
                if len(data) == 4:
                    continue
                msg = decode(data[4:])
                if not isinstance(msg, dict) or msg.get(b"m") != b"get_peers":
                    continue
                reply, pushes = self.handle_get_peers(
                    msg, remote_ip, remote_port, session=session, transport=transport,
                )
                if reply is not None and not session.send(reply):
                    return
                for target_session, push_msg in pushes:
                    target_session.send(push_msg)
        except (EOFError, OSError, ValueError):
            pass
        finally:
            session.output.close()
            with self._lock:
                self._sessions.discard(session)

    def _handle_utp_stream(self, sock: socket.socket, peer_addr: tuple[str, int]) -> None:
        with sock:
            if not self.budget.acquire(peer_addr[0]):
                return
            try:
                self.serve_stream(sock, peer_addr[0], peer_addr[1], transport="utp")
            finally:
                self.budget.release(peer_addr[0])

    def _handle_udp_datagram(self, data: bytes, peer_addr: tuple[str, int]) -> None:
        udp = self.utp
        if not data.startswith(UDP_TRACKER_PREFIX) or udp is None or len(data) > MAX_TRACKER_REQUEST:
            return
        if not self._udp_response_budget.allow(self.budget.key(peer_addr[0])):
            return
        try:
            msg = decode(data[len(UDP_TRACKER_PREFIX):])
        except ValueError:
            return
        if not isinstance(msg, dict) or msg.get(b"m") != b"get_peers":
            return
        reply, _ = self.handle_get_peers(msg, peer_addr[0], peer_addr[1], transport="utp", datagram=True)
        if reply is not None:
            datagram = _tracker_datagram(reply, _datagram_response_limit(len(data)))
            if datagram is not None:
                udp.send_datagram(datagram, peer_addr)

    @property
    def port(self):
        return self.server_address[1]

    @property
    def received_requests(self):
        with self._lock:
            return list(self._received_requests)

    def format_peer_entry(self, item: _RegisteredPeer) -> dict:
        entry: dict = {b"p": item.peer_id}
        if item.listen_port > 0:
            entry[b"lp"] = item.listen_port
            with suppress(ValueError):
                entry[b"tcp_list"] = [encode_compact_addr(item.remote_ip, item.listen_port)]
        utp_port = item.udp_external_port or item.udp_port
        if utp_port > 0:
            if item.udp_port > 0:
                entry[b"up"] = item.udp_port
            with suppress(ValueError):
                entry[b"utp_list"] = [encode_compact_addr(item.remote_ip, utp_port)]
        if item.local_addr is not None:
            entry[b"la"] = item.local_addr
        if item.local_addrs is not None:
            entry[b"la_list"] = item.local_addrs
        return entry

    def _decrease(self, ip):
        self._record_count -= 1
        self._peer_counts[ip] -= 1
        if not self._peer_counts[ip]:
            del self._peer_counts[ip]

    def _prune(self, share, now):
        if now - self._last_pruned >= 1.0:
            buckets = tuple(self._shares)
            self._last_pruned = now
        else:
            buckets = (share,)
        for key in buckets:
            bucket = self._shares.get(key)
            if bucket is None:
                continue
            expired = [pid for pid, item in bucket.items() if now - item.last_seen > self.peer_ttl]
            for peer_id in expired:
                self._decrease(bucket.pop(peer_id).remote_ip)
            if not bucket:
                del self._shares[key]

    def handle_get_peers(self, msg, remote_ip, remote_port, *, session=None, transport="tcp", datagram=False):
        peer_id = msg.get(b"peer")
        share = msg.get(b"share")
        if not isinstance(peer_id, bytes) or len(peer_id) != 20:
            return None, []
        if not isinstance(share, bytes) or len(share) not in (20, 32):
            return None, []
        try:
            remote_ip = str(self.budget.key(remote_ip))
        except ValueError:
            return None, []
        lp, up = msg.get(b"lp", 0), msg.get(b"up", 0)
        lp = lp if isinstance(lp, int) and 0 <= lp <= 65535 else 0
        up = up if isinstance(up, int) and 0 <= up <= 65535 else 0
        raw_la, raw_la_list = _normalize_local_addresses(msg)
        udp_ext_port = remote_port if transport == "utp" else 0

        now = time.monotonic()
        new_peer = _RegisteredPeer(
            peer_id=peer_id, remote_ip=remote_ip, remote_port=remote_port,
            listen_port=lp, udp_port=up, udp_external_port=udp_ext_port,
            local_addr=raw_la, local_addrs=raw_la_list, last_seen=now,
            writer=ref(session) if session is not None else None,
        )
        with self._lock:
            self._prune(share, now)
            bucket = self._shares.get(share)
            prev = bucket.get(peer_id) if bucket is not None else None
            if not _permits_registration(prev.remote_ip if prev is not None else None,
                                         remote_ip, datagram=datagram):
                return None, []
            if ((bucket is None and len(self._shares) >= MAX_TRACKER_SHARES)
                    or (prev is None and self._record_count >= MAX_TRACKER_RECORDS)
                    or (prev is None and bucket is not None and len(bucket) >= MAX_TRACKER_PEERS)
                    or ((prev is None or prev.remote_ip != remote_ip)
                        and self._peer_counts.get(remote_ip, 0) >= MAX_TRACKER_RECORDS_PER_IP)):
                return None, []
            if prev is None or prev.remote_ip != remote_ip:
                if prev is not None:
                    self._decrease(prev.remote_ip)
                self._record_count += 1
                self._peer_counts[remote_ip] = self._peer_counts.get(remote_ip, 0) + 1
            if prev is not None and prev.remote_ip == remote_ip and session is None:
                new_peer.writer = prev.writer
            if bucket is None:
                bucket = self._shares[share] = {}
            bucket[peer_id] = new_peer
            debug = {b"m": b"get_peers", b"peer": peer_id, b"share": share, b"lp": lp, b"up": up}
            if raw_la is not None:
                debug[b"la"] = raw_la
            if raw_la_list is not None:
                debug[b"la_list"] = raw_la_list
            self._received_requests.append(debug)
            others = [item for pid, item in bucket.items() if pid != peer_id]
            changed = prev is None or self.format_peer_entry(prev) != self.format_peer_entry(new_peer)
            pushes = []
            if changed and session is not None:
                push = {b"m": b"peers", b"share": share, b"peers": [self.format_peer_entry(new_peer)]}
                for item in others:
                    if item.writer is not None:
                        target = item.writer()
                        if target is not None and target is not session:
                            pushes.append((target, push))

        reply = {b"m": b"peers", b"share": share, b"peers": [self.format_peer_entry(item) for item in others]}
        with suppress(ValueError):
            reply[b"ea"] = encode_compact_addr(remote_ip, remote_port)
        return reply, pushes

    def service_actions(self):
        with self._lock:
            self._prune(b"", time.monotonic())

    def shutdown(self):
        self.stopping.set()
        with self._lock:
            for session in self._sessions:
                session.output.close()
        if self.utp is not None:
            self.utp.close()
            self.utp = None
        super().shutdown()

    def server_close(self):
        if self.utp is not None:
            self.utp.close()
            self.utp = None
        super().server_close()
