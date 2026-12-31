# SPDX-License-Identifier: MPL-2.0

"""BEP-5 / BEP-32 Kademlia DHT node for decentralized peer discovery (IPv4 & IPv6)."""

from contextlib import suppress
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address
import logging
import secrets
import select
import socket
import struct
from threading import Condition, Event, RLock, Thread
import time

from .codec import decode, encode, sha
from .tracker import format_host_port, parse_host_port
from .udp_limits import ResponseBudget


log = logging.getLogger(__name__)

K_BUCKET_SIZE = 8
ALPHA = 3
NODE_ID_LEN = 20
DEFAULT_REFRESH_INTERVAL = 180.0
DEFAULT_PEER_TTL = 1800.0
TOKEN_ROTATE_INTERVAL = 300.0
QUERY_TIMEOUT = 2.0
MAX_PEERS_PER_HASH = 128
MAX_STORED_HASHES = 4096
MAX_KRPC_PACKET = 4096
CLIENT_VERSION = b"RS01"

# Opt-in public BitTorrent Mainline DHT routers (never contacted unless explicitly configured).
PUBLIC_BOOTSTRAP_NODES = (
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "router.utorrent.com:6881",
)


MAX_NODES_PER_IP = 4
MAX_PEERS_PER_HASH_PER_IP = 4


def dht_info_hash(share: bytes) -> bytes:
    """Derive the 20-byte BEP-5 DHT info_hash from a 20-byte (A/B/D/E/F/M) or 32-byte (G/H) share ID."""
    if not isinstance(share, bytes) or len(share) not in (20, 32):
        raise ValueError("Expected a 20-byte or 32-byte share ID")
    return share[:20]


def xor_distance(a: bytes, b: bytes) -> int:
    return int.from_bytes(a, "big") ^ int.from_bytes(b, "big")


def bucket_index(own_id: bytes, other_id: bytes) -> int:
    dist = xor_distance(own_id, other_id)
    return dist.bit_length() - 1 if dist else 0


def canonical_ip(raw_ip: str) -> IPv4Address | IPv6Address:
    addr = ip_address(raw_ip.split("%", 1)[0])
    return getattr(addr, "ipv4_mapped", None) or addr


def is_usable_peer_addr(ip_str: str, port: int) -> bool:
    if not isinstance(port, int) or not 1 <= port <= 65535:
        return False
    try:
        addr = canonical_ip(ip_str)
    except ValueError:
        return False
    return not (addr.is_unspecified or addr.is_multicast)


def encode_compact_peer(ip_str: str, port: int) -> bytes:
    addr = canonical_ip(ip_str)
    if not 1 <= port <= 65535:
        raise ValueError("Port out of range")
    return addr.packed + struct.pack("!H", port)


def decode_compact_peer(raw: bytes) -> tuple[str, int]:
    if not isinstance(raw, bytes):
        raise ValueError("Compact peer must be bytes")
    if len(raw) == 6:
        return str(IPv4Address(raw[:4])), struct.unpack("!H", raw[4:6])[0]
    if len(raw) == 18:
        return str(IPv6Address(raw[:16])), struct.unpack("!H", raw[16:18])[0]
    raise ValueError(f"Unsupported compact peer length: {len(raw)}")


def encode_compact_nodes(nodes: list["Contact"], *, version: int = 4) -> bytes:
    out = bytearray()
    for contact in nodes:
        try:
            addr = canonical_ip(contact.ip)
        except ValueError:
            continue
        if addr.version != version or not 1 <= contact.port <= 65535:
            continue
        out.extend(contact.node_id)
        out.extend(addr.packed)
        out.extend(struct.pack("!H", contact.port))
    return bytes(out)


def decode_compact_nodes(raw: bytes, *, version: int = 4) -> list["Contact"]:
    if not isinstance(raw, bytes):
        return []
    step = 26 if version == 4 else 38
    if len(raw) % step != 0:
        return []
    result = []
    addr_cls = IPv4Address if version == 4 else IPv6Address
    addr_len = 4 if version == 4 else 16
    for offset in range(0, len(raw), step):
        nid = raw[offset:offset + 20]
        ip_obj = addr_cls(raw[offset + 20:offset + 20 + addr_len])
        port = struct.unpack_from("!H", raw, offset + 20 + addr_len)[0]
        if is_usable_peer_addr(str(ip_obj), port):
            result.append(Contact(nid, str(ip_obj), port))
    return result


@dataclass
class Contact:
    node_id: bytes
    ip: str
    port: int
    last_seen: float = 0.0
    failed: int = 0

    @property
    def address(self) -> tuple[str, int]:
        return (self.ip, self.port)

    @property
    def ip_version(self) -> int:
        return canonical_ip(self.ip).version

    def is_good(self, now: float) -> bool:
        return self.failed == 0 and self.last_seen > 0 and (now - self.last_seen) < 900.0

    def is_bad(self) -> bool:
        return self.failed >= 3


class RoutingTable:
    """160-bucket Kademlia routing table (K=8)."""

    def __init__(self, node_id: bytes, *, k: int = K_BUCKET_SIZE):
        if len(node_id) != NODE_ID_LEN:
            raise ValueError("DHT node ID must be 20 bytes")
        self.node_id = node_id
        self.k = k
        self._lock = RLock()
        self._buckets: list[list[Contact]] = [[] for _ in range(160)]

    def add_node(self, node_id: bytes, ip_str: str, port: int, *, seen: bool = True) -> bool:
        if not isinstance(node_id, bytes) or len(node_id) != NODE_ID_LEN or node_id == self.node_id:
            return False
        if not is_usable_peer_addr(ip_str, port):
            return False
        norm_ip = str(canonical_ip(ip_str))
        now = time.monotonic() if seen else 0.0
        idx = bucket_index(self.node_id, node_id)
        with self._lock:
            bucket = self._buckets[idx]
            visits = sum(c.ip == norm_ip and c.node_id != node_id and not c.is_bad()
                         for other in self._buckets for c in other)
            if visits >= MAX_NODES_PER_IP:
                return False
            for pos, existing in enumerate(bucket):
                if existing.node_id == node_id:
                    if not seen and existing.last_seen:
                        return False
                    existing.ip = norm_ip
                    existing.port = port
                    if seen:
                        existing.last_seen = now
                        existing.failed = 0
                    bucket.append(bucket.pop(pos))
                    return True
            contact = Contact(node_id, norm_ip, port, last_seen=now)
            if len(bucket) < self.k:
                bucket.append(contact)
                return True
            for pos, existing in enumerate(bucket):
                if existing.is_bad():
                    bucket.pop(pos)
                    bucket.append(contact)
                    return True
            for pos, existing in enumerate(bucket):
                if not existing.is_good(time.monotonic()):
                    bucket.pop(pos)
                    bucket.append(contact)
                    return True
            return False

    def mark_failed(self, ip_str: str, port: int) -> None:
        try:
            norm_ip = str(canonical_ip(ip_str))
        except ValueError:
            return
        with self._lock:
            for bucket in self._buckets:
                for contact in bucket:
                    if contact.ip == norm_ip and contact.port == port:
                        contact.failed += 1

    def closest_nodes(self, target_id: bytes, count: int = K_BUCKET_SIZE, *,
                      version: int | None = None, verified_only: bool = False) -> list[Contact]:
        if len(target_id) != NODE_ID_LEN:
            raise ValueError("Target ID must be 20 bytes")
        with self._lock:
            candidates = []
            for bucket in self._buckets:
                for contact in bucket:
                    if contact.is_bad() or verified_only and not contact.last_seen:
                        continue
                    if version is not None and contact.ip_version != version:
                        continue
                    candidates.append(contact)
        candidates.sort(key=lambda item: xor_distance(item.node_id, target_id))
        return candidates[:count]

    def all_nodes(self) -> list[Contact]:
        with self._lock:
            return [c for bucket in self._buckets for c in bucket if not c.is_bad()]

    def size(self) -> int:
        with self._lock:
            return sum(1 for bucket in self._buckets for c in bucket if not c.is_bad())

    def verified_address(self, address):
        with self._lock:
            return any(c.address == address and c.last_seen and not c.is_bad()
                       for bucket in self._buckets for c in bucket)

    def export_nodes(self, limit: int = 128) -> list[dict]:
        nodes = sorted((c for c in self.all_nodes() if c.last_seen),
                       key=lambda c: c.last_seen, reverse=True)[:limit]
        return [{"id": c.node_id.hex(), "ip": c.ip, "port": c.port} for c in nodes]

    def import_nodes(self, items) -> int:
        added = 0
        for item in items or ():
            if not isinstance(item, dict):
                continue
            try:
                nid = bytes.fromhex(str(item["id"]))
                ip_str = str(item["ip"])
                port = int(item["port"])
            except (KeyError, ValueError, TypeError):
                continue
            if self.add_node(nid, ip_str, port, seen=False):
                added += 1
        return added


class PeerStore:
    """TTL-bounded peer announcement storage per 20-byte info_hash."""

    def __init__(self, *, peer_ttl: float = DEFAULT_PEER_TTL):
        self.peer_ttl = float(peer_ttl)
        self._lock = RLock()
        self._peers: dict[bytes, dict[tuple[str, int], float]] = {}

    def add(self, info_hash: bytes, ip_str: str, port: int) -> None:
        if len(info_hash) != NODE_ID_LEN or not is_usable_peer_addr(ip_str, port):
            return
        norm_ip = str(canonical_ip(ip_str))
        now = time.monotonic()
        with self._lock:
            if info_hash not in self._peers and len(self._peers) >= MAX_STORED_HASHES:
                self._prune_locked(now)
                if len(self._peers) >= MAX_STORED_HASHES:
                    self._peers.pop(next(iter(self._peers)))
            bucket = self._peers.setdefault(info_hash, {})
            addr = (norm_ip, port)
            if addr not in bucket:
                peers_from_ip = [(key, time) for key, time in bucket.items() if key[0] == norm_ip]
                if len(peers_from_ip) >= MAX_PEERS_PER_HASH_PER_IP:
                    bucket.pop(min(peers_from_ip, key=lambda key: key[1])[0])
            bucket[addr] = now
            if len(bucket) > MAX_PEERS_PER_HASH:
                oldest = min(bucket.items(), key=lambda kv: kv[1])[0]
                bucket.pop(oldest, None)

    def get(self, info_hash: bytes, *, version: int | None = None) -> list[tuple[str, int]]:
        now = time.monotonic()
        with self._lock:
            bucket = self._peers.get(info_hash)
            if not bucket:
                return []
            expired = [addr for addr, ts in bucket.items() if now - ts > self.peer_ttl]
            for addr in expired:
                bucket.pop(addr, None)
            if not bucket:
                self._peers.pop(info_hash, None)
                return []
            result = []
            for ip_str, port in bucket:
                if version is not None and canonical_ip(ip_str).version != version:
                    continue
                result.append((ip_str, port))
            return result

    def _prune_locked(self, now: float) -> None:
        for ih in list(self._peers):
            bucket = self._peers[ih]
            for addr in [a for a, ts in bucket.items() if now - ts > self.peer_ttl]:
                bucket.pop(addr, None)
            if not bucket:
                self._peers.pop(ih, None)

    def clear(self) -> None:
        with self._lock:
            self._peers.clear()


class _PendingQuery:
    def __init__(self, target: tuple[str, int], *, deadline=None):
        self.target = target
        self.deadline = deadline
        self.cond = Condition()
        self.done = False
        self.reply: dict | None = None

    def set_reply(self, msg: dict) -> None:
        with self.cond:
            self.reply = msg
            self.done = True
            self.cond.notify_all()

    def wait(self, timeout: float) -> dict | None:
        with self.cond:
            if not self.done:
                self.cond.wait(timeout)
            return self.reply


def expand_bootstrap_nodes(items) -> tuple[str, ...]:
    """Normalize configured bootstrap node strings, expanding 'public' preset when opted in."""
    result: list[str] = []
    for raw in items or ():
        text = str(raw).strip()
        if not text:
            continue
        if text.lower() == "public":
            result.extend(PUBLIC_BOOTSTRAP_NODES)
            continue
        host, port = parse_host_port(text)
        result.append(format_host_port(host, port))
    return tuple(dict.fromkeys(result))


def resolve_endpoint(raw: str) -> list[tuple[str, int]]:
    host, port = parse_host_port(raw)
    try:
        addr = canonical_ip(host)
        return [(str(addr), port)]
    except ValueError:
        pass
    resolved = []
    with suppress(OSError):
        for _, _, _, _, sockaddr in socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM):
            with suppress(ValueError):
                addr = canonical_ip(sockaddr[0])
                resolved.append((str(addr), port))
    return list(dict.fromkeys(resolved))


class DhtNode:
    """BEP-5 / BEP-32 Kademlia DHT node supporting standalone UDP or UtpEndpoint multiplexing."""

    def __init__(
        self,
        node_id: bytes | None = None,
        *,
        bind_address: tuple[str, int] = ("0.0.0.0", 0),
        utp_endpoint=None,
        bootstrap_nodes=(),
        shares_provider=None,
        on_peers=None,
        on_external=None,
        announce_port_provider=None,
        implied_port: bool = False,
        refresh_interval: float = DEFAULT_REFRESH_INTERVAL,
        peer_ttl: float = DEFAULT_PEER_TTL,
        query_timeout: float = QUERY_TIMEOUT,
        initial_nodes=(),
    ):
        self.node_id = secrets.token_bytes(NODE_ID_LEN) if node_id is None else bytes(node_id)
        if len(self.node_id) != NODE_ID_LEN:
            raise ValueError("DHT node ID must be 20 bytes")
        self.utp_endpoint = utp_endpoint
        self.bootstrap_nodes = expand_bootstrap_nodes(bootstrap_nodes)
        self.shares_provider = shares_provider
        self.on_peers = on_peers
        self.on_external = on_external
        self.announce_port_provider = announce_port_provider
        self.implied_port = bool(implied_port)
        self.refresh_interval = float(refresh_interval)
        self.query_timeout = float(query_timeout)

        self._response_budget = ResponseBudget()
        self.routing = RoutingTable(self.node_id)
        self._restored_hints = RoutingTable(self.node_id)
        self._restored_hints.import_nodes(initial_nodes)
        self.peers = PeerStore(peer_ttl=peer_ttl)

        self._lock = RLock()
        self._pending: dict[bytes, _PendingQuery] = {}
        self._token_secret = secrets.token_bytes(20)
        self._prev_token_secret = self._token_secret
        self._token_rotated_at = time.monotonic()
        self._last_announced: dict[bytes, float] = {}
        self._bootstrapped_at = 0.0

        self.stopping = Event()
        self.wakeup = Event()
        self._sock: socket.socket | None = None
        self._sock_family = socket.AF_INET
        self._threads: list[Thread] = []

        self._prev_utp_on_datagram = None
        if self.utp_endpoint is not None:
            prev_cb = self.utp_endpoint.on_datagram
            self._prev_utp_on_datagram = prev_cb
            if prev_cb is not None:
                def _chained_datagram(data: bytes, sender: tuple[str, int]) -> None:
                    if data.startswith(b"d"):
                        self.handle_datagram(data, sender)
                    else:
                        prev_cb(data, sender)
                self._utp_cb = _chained_datagram
            else:
                self._utp_cb = self.handle_datagram
            self.utp_endpoint.on_datagram = self._utp_cb
            self.bind_host = self.utp_endpoint._sock.getsockname()[0]
            self.port = self.utp_endpoint.port
        else:
            host, port = bind_address
            self.bind_host = host
            if ":" in host:
                sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                if host in ("::", ""):
                    with suppress(OSError):
                        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                sock.bind((host, port))
                self._sock_family = socket.AF_INET6
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.bind((host, port))
                self._sock_family = socket.AF_INET
            sock.setblocking(False)
            self._sock = sock
            self.port = sock.getsockname()[1]

    def start(self) -> "DhtNode":
        if self._sock is not None:
            rx = Thread(target=self._recv_loop, name="rustle-sync-dht-rx", daemon=True)
            rx.start()
            self._threads.append(rx)
        if self.shares_provider is not None or self.bootstrap_nodes:
            maint = Thread(target=self._maintenance_loop, name="rustle-sync-dht-maint", daemon=True)
            maint.start()
            self._threads.append(maint)
        return self

    def stop(self) -> None:
        self.stopping.set()
        self.wakeup.set()
        with self._lock:
            for pending in self._pending.values():
                with pending.cond:
                    pending.done = True
                    pending.cond.notify_all()
            self._pending.clear()
        if self.utp_endpoint is not None and self.utp_endpoint.on_datagram == getattr(self, "_utp_cb", None):
            self.utp_endpoint.on_datagram = self._prev_utp_on_datagram
        for thread in self._threads:
            thread.join(timeout=2)
        self._threads.clear()
        if self._sock is not None:
            with suppress(OSError):
                self._sock.close()
            self._sock = None

    def reload_network(self) -> None:
        with self._lock:
            self._bootstrapped_at = 0.0
            self._last_announced.clear()
        self.wakeup.set()

    def add_bootstrap_nodes(self, endpoints) -> None:
        expanded = expand_bootstrap_nodes(endpoints)
        if not expanded:
            return
        with self._lock:
            merged = tuple(dict.fromkeys((*self.bootstrap_nodes, *expanded)))
            if merged == self.bootstrap_nodes:
                return
            self.bootstrap_nodes = merged
            self._bootstrapped_at = 0.0
            self._last_announced.clear()
        self.wakeup.set()

    def _rotate_tokens_if_needed(self) -> None:
        now = time.monotonic()
        with self._lock:
            if now - self._token_rotated_at >= TOKEN_ROTATE_INTERVAL:
                self._prev_token_secret = self._token_secret
                self._token_secret = secrets.token_bytes(20)
                self._token_rotated_at = now

    def _make_token(self, ip_str: str, *, secret: bytes | None = None) -> bytes:
        self._rotate_tokens_if_needed()
        sec = self._token_secret if secret is None else secret
        return sha(sec + canonical_ip(ip_str).packed)[:8]

    def _valid_token(self, ip_str: str, token: bytes) -> bool:
        if not isinstance(token, bytes) or len(token) != 8:
            return False
        self._rotate_tokens_if_needed()
        with self._lock:
            cur, prev = self._token_secret, self._prev_token_secret
        return (
            secrets.compare_digest(token, self._make_token(ip_str, secret=cur))
            or secrets.compare_digest(token, self._make_token(ip_str, secret=prev))
        )

    def _send_raw(self, payload: bytes, addr: tuple[str, int]) -> None:
        if self.stopping.is_set():
            return
        if self.utp_endpoint is not None:
            self.utp_endpoint.send_datagram(payload, addr)
            return
        sock = self._sock
        if sock is None:
            return
        ip_str, port = addr
        try:
            ip_obj = canonical_ip(ip_str)
            if self._sock_family == socket.AF_INET6:
                target = (f"::ffff:{ip_obj}" if ip_obj.version == 4 else str(ip_obj), port)
            else:
                if ip_obj.version != 4:
                    return
                target = (str(ip_obj), port)
            sock.sendto(payload, target)
        except (OSError, ValueError):
            log.debug("DHT send failed to %s:%d", ip_str, port, exc_info=True)

    def _send_krpc(self, msg: dict, addr: tuple[str, int]) -> None:
        self._send_raw(encode(msg), addr)

    def _recv_loop(self) -> None:
        sock = self._sock
        if sock is None:
            return
        while not self.stopping.is_set():
            try:
                readable, _, _ = select.select([sock], [], [], 0.25)
            except (OSError, ValueError):
                break
            if not readable:
                continue
            while not self.stopping.is_set():
                try:
                    data, sender = sock.recvfrom(MAX_KRPC_PACKET)
                except BlockingIOError:
                    break
                except OSError:
                    return
                try:
                    norm_ip = str(canonical_ip(sender[0]))
                except ValueError:
                    continue
                self.handle_datagram(data, (norm_ip, sender[1]))

    def handle_datagram(self, data: bytes, sender: tuple[str, int]) -> None:
        """Process one incoming KRPC UDP packet."""
        if not data or len(data) > MAX_KRPC_PACKET or not data.startswith(b"d"):
            return
        try:
            msg = decode(data)
        except ValueError:
            return
        if not isinstance(msg, dict):
            return
        y = msg.get(b"y")
        tx = msg.get(b"t")
        if not isinstance(tx, bytes) or not 1 <= len(tx) <= 16:
            return
        if y == b"q":
            if self._response_budget.allow(str(canonical_ip(sender[0]))):
                self._handle_query(tx, msg, sender)
        elif y in (b"r", b"e"):
            with self._lock:
                pending = self._pending.get(tx)
                if pending is None or pending.target != (str(canonical_ip(sender[0])), sender[1]):
                    return
                self._pending.pop(tx)
                if pending.deadline is not None and time.monotonic() >= pending.deadline:
                    return
            if y == b"r":
                resp = msg.get(b"r")
                if isinstance(resp, dict) and isinstance(resp.get(b"id"), bytes) and len(resp[b"id"]) == NODE_ID_LEN:
                    self.routing.add_node(resp[b"id"], sender[0], sender[1], seen=True)
            if pending is not None:
                pending.set_reply(msg)

    def _send_error(self, tx: bytes, code: int, text: bytes, sender: tuple[str, int]) -> None:
        self._send_krpc({b"t": tx, b"y": b"e", b"e": [code, text], b"v": CLIENT_VERSION}, sender)

    def _want_versions(self, args: dict, sender_ip: str) -> set[int]:
        raw = args.get(b"want")
        if isinstance(raw, list) and raw:
            versions = set()
            if b"n4" in raw:
                versions.add(4)
            if b"n6" in raw:
                versions.add(6)
            if versions:
                return versions
        return {canonical_ip(sender_ip).version}

    def _expire_challenges_locked(self, now):
        expired = [ticket for ticket, query in self._pending.items()
                   if query.deadline is not None and now >= query.deadline]
        for ticket in expired:
            self._pending.pop(ticket, None)

    def _validate_contact(self, sender):
        sender = (str(canonical_ip(sender[0])), sender[1])
        if self.routing.verified_address(sender):
            return
        now = time.monotonic()
        with self._lock:
            self._expire_challenges_locked(now)
            if len(self._pending) >= 512 or any(query.target == sender for query in self._pending.values()):
                return
            ticket = secrets.token_bytes(8)
            if ticket in self._pending:
                return
            self._pending[ticket] = _PendingQuery(sender, deadline=now + self.query_timeout)
        self._send_krpc({b"t": ticket, b"y": b"q", b"q": b"ping", b"a": {b"id": self.node_id}}, sender)

    def _handle_query(self, tx: bytes, msg: dict, sender: tuple[str, int]) -> None:
        method = msg.get(b"q")
        args = msg.get(b"a")
        if not isinstance(method, bytes) or not isinstance(args, dict):
            self._send_error(tx, 203, b"Protocol Error", sender)
            return
        remote_id = args.get(b"id")
        if not isinstance(remote_id, bytes) or len(remote_id) != NODE_ID_LEN:
            self._send_error(tx, 203, b"Invalid node id", sender)
            return

        self._validate_contact(sender)
        if method == b"ping":
            self._send_krpc({b"t": tx, b"y": b"r", b"r": {b"id": self.node_id}, b"v": CLIENT_VERSION}, sender)
            return

        if method == b"find_node":
            target = args.get(b"target")
            if not isinstance(target, bytes) or len(target) != NODE_ID_LEN:
                self._send_error(tx, 203, b"Invalid target", sender)
                return
            reply: dict = {b"id": self.node_id}
            wants = self._want_versions(args, sender[0])
            if 4 in wants:
                reply[b"nodes"] = encode_compact_nodes(self.routing.closest_nodes(target, version=4, verified_only=True), version=4)
            if 6 in wants:
                reply[b"nodes6"] = encode_compact_nodes(self.routing.closest_nodes(target, version=6, verified_only=True), version=6)
            self._send_krpc({b"t": tx, b"y": b"r", b"r": reply, b"v": CLIENT_VERSION}, sender)
            return

        if method == b"get_peers":
            info_hash = args.get(b"info_hash")
            if not isinstance(info_hash, bytes) or len(info_hash) != NODE_ID_LEN:
                self._send_error(tx, 203, b"Invalid info_hash", sender)
                return
            reply = {b"id": self.node_id, b"token": self._make_token(sender[0])}
            wants = self._want_versions(args, sender[0])
            compact_values = []
            for peer_ip, peer_port in self.peers.get(info_hash):
                if canonical_ip(peer_ip).version in wants:
                    with suppress(ValueError):
                        compact_values.append(encode_compact_peer(peer_ip, peer_port))
            if compact_values:
                reply[b"values"] = compact_values
            if 4 in wants:
                reply[b"nodes"] = encode_compact_nodes(self.routing.closest_nodes(info_hash, version=4, verified_only=True), version=4)
            if 6 in wants:
                reply[b"nodes6"] = encode_compact_nodes(self.routing.closest_nodes(info_hash, version=6, verified_only=True), version=6)
            if is_usable_peer_addr(sender[0], sender[1]):
                self._send_krpc({b"t": tx, b"y": b"r", b"r": reply, b"v": CLIENT_VERSION,
                                 b"ip": encode_compact_peer(sender[0], sender[1])}, sender)
            return

        if method == b"announce_peer":
            info_hash = args.get(b"info_hash")
            token = args.get(b"token")
            implied = args.get(b"implied_port", 0)
            port = sender[1] if implied else args.get(b"port")
            if (
                not isinstance(info_hash, bytes) or len(info_hash) != NODE_ID_LEN
                or not isinstance(port, int) or not 1 <= port <= 65535
            ):
                self._send_error(tx, 203, b"Invalid announce_peer arguments", sender)
                return
            if not self._valid_token(sender[0], token):
                self._send_error(tx, 203, b"Invalid announce token", sender)
                return
            self.peers.add(info_hash, sender[0], port)
            self._send_krpc({b"t": tx, b"y": b"r", b"r": {b"id": self.node_id}, b"v": CLIENT_VERSION}, sender)
            if self.on_peers is not None and is_usable_peer_addr(sender[0], port):
                try:
                    self.on_peers(info_hash, [format_host_port(sender[0], port)])
                except Exception:
                    log.exception("DHT announce callback failed")
            return

        self._send_error(tx, 204, b"Method Unknown", sender)

    def _query(self, addr: tuple[str, int], method: bytes, args: dict, *, timeout: float | None = None) -> dict | None:
        if self.stopping.is_set():
            return None
        tx = secrets.token_bytes(4)
        pending = _PendingQuery((str(canonical_ip(addr[0])), addr[1]))
        with self._lock:
            self._expire_challenges_locked(time.monotonic())
            if len(self._pending) >= 512 or tx in self._pending:
                return None
            self._pending[tx] = pending
        full_args = {b"id": self.node_id, **args}
        self._send_krpc({b"t": tx, b"y": b"q", b"q": method, b"a": full_args, b"v": CLIENT_VERSION}, addr)
        reply = pending.wait(self.query_timeout if timeout is None else timeout)
        with self._lock:
            self._pending.pop(tx, None)
        if reply is None:
            self.routing.mark_failed(addr[0], addr[1])
            return None
        if reply.get(b"y") != b"r" or not isinstance(reply.get(b"r"), dict):
            return None
        # The pending transaction and sender were matched in handle_datagram.
        # Process our observed UDP endpoint before returning any peer values.
        if method == b"get_peers" and self.on_external is not None and b"ip" in reply:
            node_id = reply[b"r"].get(b"id")
            if isinstance(node_id, bytes) and len(node_id) == NODE_ID_LEN:
                with suppress(ValueError):
                    address = decode_compact_peer(reply[b"ip"])
                    if is_usable_peer_addr(*address):
                        self.on_external(address)
        return reply[b"r"]

    def ping(self, addr: tuple[str, int], *, timeout: float | None = None) -> bytes | None:
        resp = self._query(addr, b"ping", {}, timeout=timeout)
        if resp and isinstance(resp.get(b"id"), bytes) and len(resp[b"id"]) == NODE_ID_LEN:
            return resp[b"id"]
        return None

    def find_node(self, addr: tuple[str, int], target_id: bytes, *, timeout: float | None = None) -> list[Contact]:
        resp = self._query(addr, b"find_node", {b"target": target_id, b"want": [b"n4", b"n6"]}, timeout=timeout)
        if not resp:
            return []
        found = decode_compact_nodes(resp.get(b"nodes", b""), version=4)
        found.extend(decode_compact_nodes(resp.get(b"nodes6", b""), version=6))
        return found

    def bootstrap(self, endpoints=None) -> int:
        """Populate the routing table from configured bootstrap nodes via iterative find_node."""
        targets = expand_bootstrap_nodes(self.bootstrap_nodes if endpoints is None else endpoints)
        seed_addrs: list[tuple[str, int]] = []
        for ep in targets:
            seed_addrs.extend(resolve_endpoint(ep))
        seed_addrs.extend(c.address for c in self._restored_hints.closest_nodes(self.node_id, 16))
        hints = {}
        for addr in dict.fromkeys(seed_addrs):
            if self.stopping.is_set():
                break
            hints.update((node.address, node) for node in self.find_node(addr, self.node_id))
        # Use referrals as lookup candidates only, not as verified routes.
        queried: set[tuple[str, int]] = set(seed_addrs)
        for _ in range(3):
            if self.stopping.is_set():
                break
            ranked = sorted(hints.values(), key=lambda c: xor_distance(c.node_id, self.node_id))
            batch = [c for c in ranked if c.address not in queried][:ALPHA]
            if not batch:
                break
            for contact in batch:
                queried.add(contact.address)
                self.find_node(contact.address, self.node_id)
        with self._lock:
            self._bootstrapped_at = time.monotonic()
        return self.routing.size()

    def lookup_and_announce(
        self,
        info_hash: bytes,
        *,
        announce_port: int = 0,
        implied_port: bool | None = None,
        max_rounds: int = 8,
    ) -> list[str]:
        """Iteratively query get_peers for `info_hash`, collect peers, and announce ourselves."""
        if len(info_hash) != NODE_ID_LEN:
            raise ValueError("info_hash must be 20 bytes")
        shortlist: dict[tuple[str, int], bytes | None] = {}
        for contact in self.routing.closest_nodes(info_hash, K_BUCKET_SIZE):
            shortlist[contact.address] = contact.node_id
        if not shortlist and self.bootstrap_nodes:
            for ep in self.bootstrap_nodes:
                for addr in resolve_endpoint(ep):
                    shortlist.setdefault(addr, None)

        queried: set[tuple[str, int]] = set()
        tokens: dict[tuple[str, int], tuple[bytes, bytes]] = {}
        discovered: dict[str, None] = {}

        for _ in range(max_rounds):
            if self.stopping.is_set():
                break
            unqueried = [addr for addr in shortlist if addr not in queried]
            if not unqueried:
                break
            unqueried.sort(
                key=lambda a: xor_distance(shortlist[a], info_hash) if shortlist[a] is not None else (1 << 161),
            )
            batch = unqueried[:ALPHA]
            progressed = False
            for addr in batch:
                if self.stopping.is_set():
                    break
                queried.add(addr)
                resp = self._query(addr, b"get_peers", {b"info_hash": info_hash, b"want": [b"n4", b"n6"]})
                if not resp:
                    continue
                progressed = True
                rid = resp.get(b"id")
                tok = resp.get(b"token")
                if isinstance(rid, bytes) and len(rid) == NODE_ID_LEN and isinstance(tok, bytes) and tok:
                    tokens[addr] = (rid, tok)
                raw_values = resp.get(b"values")
                if isinstance(raw_values, list):
                    for item in raw_values:
                        with suppress(ValueError):
                            p_ip, p_port = decode_compact_peer(item)
                            if is_usable_peer_addr(p_ip, p_port):
                                discovered[format_host_port(str(canonical_ip(p_ip)), p_port)] = None
                nodes = decode_compact_nodes(resp.get(b"nodes", b""), version=4)
                nodes.extend(decode_compact_nodes(resp.get(b"nodes6", b""), version=6))
                for node in nodes:
                    if node.node_id != self.node_id:
                        shortlist.setdefault(node.address, node.node_id)
            if not progressed:
                break

        # Announce to the closest K responding nodes that gave us a token
        use_implied = self.implied_port if implied_port is None else bool(implied_port)
        if (announce_port > 0 or use_implied) and tokens:
            ranked = sorted(tokens.items(), key=lambda kv: xor_distance(kv[1][0], info_hash))[:K_BUCKET_SIZE]
            for addr, (_, tok) in ranked:
                if self.stopping.is_set():
                    break
                ann_args: dict = {
                    b"info_hash": info_hash,
                    b"port": announce_port if announce_port > 0 else self.port,
                    b"token": tok,
                }
                if use_implied:
                    ann_args[b"implied_port"] = 1
                self._query(addr, b"announce_peer", ann_args)

        hosts = list(discovered)
        if hosts and self.on_peers is not None:
            try:
                self.on_peers(info_hash, hosts)
            except Exception:
                log.exception("DHT peer callback failed")
        return hosts

    def _maintenance_loop(self) -> None:
        while not self.stopping.is_set():
            self.wakeup.clear()
            now = time.monotonic()
            shares = list(self.shares_provider()) if self.shares_provider is not None else []
            with self._lock:
                bootstrap_nodes = self.bootstrap_nodes
                bootstrapped_at = self._bootstrapped_at
            if (shares or self.shares_provider is None) and (bootstrap_nodes or self._restored_hints.size()) and (
                self.routing.size() == 0 or now - bootstrapped_at >= 900.0
            ):
                self.bootstrap(bootstrap_nodes)
            if shares and (self.routing.size() > 0 or bootstrap_nodes):
                ann_port = self.announce_port_provider() if self.announce_port_provider is not None else 0
                for raw_share in shares:
                    if self.stopping.is_set():
                        break
                    try:
                        ih = dht_info_hash(raw_share)
                    except ValueError:
                        continue
                    with self._lock:
                        last = self._last_announced.get(ih)
                        if last is not None and now - last < self.refresh_interval:
                            continue
                        self._last_announced[ih] = now
                    self.lookup_and_announce(ih, announce_port=ann_port)
            self.wakeup.wait(min(5.0, max(0.2, self.refresh_interval / 4)))
