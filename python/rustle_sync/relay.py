# SPDX-License-Identifier: MPL-2.0

"""TCP Relay client, logical socket multiplexer, and lightweight Relay server."""

from collections import deque
from contextlib import suppress
from dataclasses import dataclass, field
import logging
import secrets
import select
import socket
import socketserver
import struct
from threading import Event, Lock, RLock, Thread
import time

from .hub_io import BoundedTCPServer, ConnectionBudget, Output, keepalive, records
from .tracker import ServiceEndpoint, normalize_endpoints, parse_host_port, relay_selection_key, select_endpoint


log = logging.getLogger(__name__)

RELAY_VERSION = 1
RELAY_HEADER_SIZE = 34
RELAY_MAX_PAYLOAD = 1400
RELAY_MAX_FRAME = 1499

OP_REGISTER = 1
OP_CONNECT = 2
OP_ACCEPT = 3
OP_DATA = 4
OP_CLOSE = 5

DEFAULT_IDLE_TIMEOUT = 30.0
HEADER_STRUCT = struct.Struct("!HBB6s20sI")


@dataclass(frozen=True)
class RelayFrame:
    opcode: int
    peer_id: bytes
    conn_id: int
    payload: bytes = b""
    reserved: bytes = b"\x00" * 6
    version: int = RELAY_VERSION


def pack_relay_frame(
    opcode: int, peer_id: bytes, conn_id: int, payload: bytes = b"", *,
    reserved: bytes = b"\x00" * 6, version: int = RELAY_VERSION,
) -> bytes:
    if len(peer_id) != 20:
        raise ValueError("Relay peer_id must be 20 bytes")
    if len(reserved) != 6:
        raise ValueError("Relay reserved field must be 6 bytes")
    if len(payload) > RELAY_MAX_PAYLOAD:
        raise ValueError(f"Relay payload exceeds {RELAY_MAX_PAYLOAD} bytes")
    total = RELAY_HEADER_SIZE + len(payload)
    if total > RELAY_MAX_FRAME:
        raise ValueError(f"Relay frame exceeds {RELAY_MAX_FRAME} bytes")
    return HEADER_STRUCT.pack(total, version, opcode, reserved, peer_id, conn_id & 0xFFFFFFFF) + payload


def unpack_relay_frame(buffer: bytearray) -> RelayFrame | None:
    if len(buffer) < RELAY_HEADER_SIZE:
        return None
    total, version, opcode, reserved, peer_id, conn_id = HEADER_STRUCT.unpack_from(buffer, 0)
    if version != RELAY_VERSION:
        raise ValueError(f"Unsupported Relay version: {version}")
    if not RELAY_HEADER_SIZE <= total <= RELAY_MAX_FRAME:
        raise ValueError(f"Invalid Relay frame length: {total}")
    if len(buffer) < total:
        return None
    payload = bytes(buffer[RELAY_HEADER_SIZE:total])
    del buffer[:total]
    return RelayFrame(opcode=opcode, peer_id=peer_id, conn_id=conn_id, payload=payload, reserved=reserved, version=version)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise EOFError("Relay peer closed connection")
        buf.extend(chunk)
    return bytes(buf)


def read_relay_frame(sock: socket.socket) -> RelayFrame:
    header = _recv_exact(sock, RELAY_HEADER_SIZE)
    total, version, opcode, reserved, peer_id, conn_id = HEADER_STRUCT.unpack(header)
    if version != RELAY_VERSION:
        raise ValueError(f"Unsupported Relay version: {version}")
    if not RELAY_HEADER_SIZE <= total <= RELAY_MAX_FRAME:
        raise ValueError(f"Invalid Relay frame length: {total}")
    payload = _recv_exact(sock, total - RELAY_HEADER_SIZE) if total > RELAY_HEADER_SIZE else b""
    return RelayFrame(opcode=opcode, peer_id=peer_id, conn_id=conn_id, payload=payload, reserved=reserved, version=version)


@dataclass
class _LogicalChannel:
    key: tuple[bytes, int]
    bridge: socket.socket
    accepted: Event
    to_app: bytearray = field(default_factory=bytearray)
    closed: bool = False
    remote_closed: bool = False
    rejected: bool = False


class RelayConnection:
    """One persistent TCP parent connection to a Relay endpoint multiplexing logical streams."""

    def __init__(
        self, endpoint: ServiceEndpoint, peer_id: bytes, *,
        on_incoming=None, idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
        keep_registered: bool = False,
    ):
        if not endpoint.key:
            raise ValueError("Relay endpoint requires an addr or addr6")
        self.endpoint = endpoint
        self.peer_id = peer_id
        self.on_incoming = on_incoming
        self.idle_timeout = float(idle_timeout)
        self.keep_registered = keep_registered

        self._lock = RLock()
        self._stopping = Event()
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self._sock: socket.socket | None = None
        self._connected = Event()
        self._rx_buf = bytearray()
        self._tx_buf = bytearray()
        self._channels: dict[tuple[bytes, int], _LogicalChannel] = {}
        self._last_activity = 0.0
        self._thread = Thread(target=self._loop, name=f"rustle-sync-relay-{endpoint.addr}", daemon=True)
        self._thread.start()

    def _wake(self) -> None:
        with suppress(OSError):
            self._wake_w.send(b"\x01")

    def _drain_wake(self) -> None:
        with suppress(OSError):
            while self._wake_r.recv(256):
                pass

    def _queue_frame(self, opcode: int, peer_id: bytes, conn_id: int, payload: bytes = b"") -> None:
        raw = pack_relay_frame(opcode, peer_id, conn_id, payload)
        with self._lock:
            if self._sock is None:
                return
            self._tx_buf.extend(raw)
            if opcode == OP_DATA:
                self._last_activity = time.monotonic()
        self._wake()

    def _ensure_parent_locked(self) -> bool:
        if self._sock is not None:
            return True
        last_exc: Exception | None = None
        sock = None
        for target in self.endpoint.targets():
            try:
                host, port = parse_host_port(target)
                sock = socket.create_connection((host, port), timeout=5.0)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setblocking(False)
                break
            except (OSError, ValueError) as exc:
                last_exc = exc
                sock = None
        if sock is None:
            log.debug("Relay %s connect failed: %s", self.endpoint.key, last_exc)
            return False
        self._sock = sock
        self._rx_buf.clear()
        self._tx_buf = bytearray(pack_relay_frame(OP_REGISTER, self.peer_id, 0))
        self._last_activity = time.monotonic()
        self._connected.set()
        return True

    def _teardown_parent(self) -> None:
        with self._lock:
            sock = self._sock
            self._sock = None
            self._connected.clear()
            self._rx_buf.clear()
            self._tx_buf.clear()
            channels = list(self._channels.values())
            self._channels.clear()
        if sock is not None:
            with suppress(OSError):
                sock.close()
        for ch in channels:
            ch.closed = True
            ch.rejected = True
            ch.accepted.set()
            with suppress(OSError):
                ch.bridge.close()

    def _close_logical(self, key: tuple[bytes, int], *, notify_relay: bool) -> None:
        with self._lock:
            ch = self._channels.pop(key, None)
        if ch is None:
            return
        ch.closed = True
        if not ch.accepted.is_set():
            ch.rejected = True
            ch.accepted.set()
        with suppress(OSError):
            ch.bridge.close()
        if notify_relay:
            self._queue_frame(OP_CLOSE, key[0], key[1])

    def _handle_frame(self, frame: RelayFrame) -> None:
        key = (frame.peer_id, frame.conn_id)
        if frame.opcode == OP_CONNECT:
            if self.on_incoming is None or self._stopping.is_set():
                self._queue_frame(OP_CLOSE, frame.peer_id, frame.conn_id)
                return
            with self._lock:
                if key in self._channels:
                    self._queue_frame(OP_CLOSE, frame.peer_id, frame.conn_id)
                    return
                app_sock, bridge_sock = socket.socketpair()
                bridge_sock.setblocking(False)
                accepted = Event()
                accepted.set()
                ch = _LogicalChannel(key=key, bridge=bridge_sock, accepted=accepted)
                self._channels[key] = ch
            self._queue_frame(OP_ACCEPT, frame.peer_id, frame.conn_id)

            def _dispatch():
                try:
                    self.on_incoming(app_sock, frame.peer_id, self.endpoint)
                except Exception:
                    log.exception("Incoming relayed peer handler failed")
                    with suppress(OSError):
                        app_sock.close()
                    self._close_logical(key, notify_relay=True)

            Thread(target=_dispatch, name=f"rustle-sync-relay-in-{frame.conn_id:08x}", daemon=True).start()
            return

        if frame.opcode == OP_CLOSE:
            with self._lock:
                ch = self._channels.get(key)
                if ch is not None and ch.to_app:
                    ch.remote_closed = True
                    return
            self._close_logical(key, notify_relay=False)
            return

        with self._lock:
            ch = self._channels.get(key)
        if ch is None:
            self._queue_frame(OP_CLOSE, frame.peer_id, frame.conn_id)
            return

        if frame.opcode == OP_ACCEPT:
            ch.accepted.set()
        elif frame.opcode == OP_DATA:
            if frame.payload:
                with self._lock:
                    ch.to_app.extend(frame.payload)

    def connect(self, remote_peer_id: bytes, *, timeout: float = 10.0) -> socket.socket:
        if len(remote_peer_id) != 20:
            raise ValueError("Expected a 20-byte remote peer ID")
        if self._stopping.is_set():
            raise OSError("Relay connection is closing")
        deadline = time.monotonic() + timeout
        with self._lock:
            if not self._ensure_parent_locked():
                raise OSError(f"Could not connect to Relay {self.endpoint.addr}")
            conn_id = secrets.randbits(32) or 1
            key = (remote_peer_id, conn_id)
            while key in self._channels:
                conn_id = secrets.randbits(32) or 1
                key = (remote_peer_id, conn_id)
            app_sock, bridge_sock = socket.socketpair()
            bridge_sock.setblocking(False)
            accepted = Event()
            ch = _LogicalChannel(key=key, bridge=bridge_sock, accepted=accepted)
            self._channels[key] = ch
            self._tx_buf.extend(pack_relay_frame(OP_CONNECT, remote_peer_id, conn_id))
            self._last_activity = time.monotonic()
        self._wake()

        remaining = max(0.0, deadline - time.monotonic())
        if not accepted.wait(remaining):
            with suppress(OSError):
                app_sock.close()
            self._close_logical(key, notify_relay=True)
            error = TimeoutError(f"Timed out waiting for Relay accept on {self.endpoint.addr}")
            error.peer_transient_io = True
            raise error
        if ch.rejected or ch.closed:
            with suppress(OSError):
                app_sock.close()
            error = ConnectionRefusedError(f"Relay rejected connection to {remote_peer_id.hex()}")
            error.peer_transient_io = True
            raise error
        return app_sock

    def ensure_registered(self) -> None:
        with self._lock:
            self.keep_registered = True
            self._ensure_parent_locked()
        self._wake()

    def _loop(self) -> None:
        next_reconnect = 0.0
        try:
            while not self._stopping.is_set():
                now = time.monotonic()
                with self._lock:
                    sock = self._sock
                    if sock is None and self.keep_registered and now >= next_reconnect:
                        if not self._ensure_parent_locked():
                            next_reconnect = now + 5.0
                        sock = self._sock
                    channels = list(self._channels.values())
                    has_tx = bool(self._tx_buf)
                    last_act = self._last_activity

                if sock is None:
                    self._drain_wake()
                    try:
                        select.select([self._wake_r], [], [], 0.5)
                    except (OSError, ValueError):
                        pass
                    self._drain_wake()
                    continue

                if self.idle_timeout > 0 and not channels and not self.keep_registered and now - last_act >= self.idle_timeout:
                    self._teardown_parent()
                    continue

                rlist = [self._wake_r, sock]
                wlist = [sock] if has_tx else []
                bridge_map: dict[socket.socket, _LogicalChannel] = {}
                for ch in channels:
                    if ch.closed:
                        continue
                    bridge_map[ch.bridge] = ch
                    if ch.accepted.is_set():
                        rlist.append(ch.bridge)
                    if ch.to_app:
                        wlist.append(ch.bridge)

                try:
                    readable, writable, _ = select.select(rlist, wlist, [], 0.25)
                except (OSError, ValueError):
                    self._teardown_parent()
                    next_reconnect = time.monotonic() + 2.0
                    continue

                if self._wake_r in readable:
                    self._drain_wake()

                if sock in readable:
                    try:
                        chunk = sock.recv(65536)
                    except BlockingIOError:
                        chunk = None
                    except OSError:
                        chunk = b""
                    if chunk == b"":
                        self._teardown_parent()
                        next_reconnect = time.monotonic() + 2.0
                        continue
                    if chunk:
                        with self._lock:
                            self._last_activity = time.monotonic()
                            self._rx_buf.extend(chunk)
                        try:
                            while True:
                                with self._lock:
                                    frame = unpack_relay_frame(self._rx_buf)
                                if frame is None:
                                    break
                                self._handle_frame(frame)
                        except ValueError as exc:
                            log.debug("Invalid Relay frame from %s: %s", self.endpoint.addr, exc)
                            self._teardown_parent()
                            next_reconnect = time.monotonic() + 2.0
                            continue

                for bridge in readable:
                    if bridge not in bridge_map:
                        continue
                    ch = bridge_map[bridge]
                    if ch.remote_closed:
                        continue
                    try:
                        data = bridge.recv(RELAY_MAX_PAYLOAD)
                    except BlockingIOError:
                        continue
                    except OSError:
                        data = b""
                    if not data:
                        self._close_logical(ch.key, notify_relay=True)
                    else:
                        self._queue_frame(OP_DATA, ch.key[0], ch.key[1], data)

                for bridge in writable:
                    if bridge not in bridge_map:
                        continue
                    ch = bridge_map[bridge]
                    with self._lock:
                        if not ch.to_app:
                            should_close = ch.remote_closed
                            pending = b""
                        else:
                            pending = bytes(ch.to_app)
                            should_close = False
                    if pending:
                        try:
                            sent = bridge.send(pending)
                        except BlockingIOError:
                            continue
                        except OSError:
                            self._close_logical(ch.key, notify_relay=not ch.remote_closed)
                            continue
                        if sent > 0:
                            with self._lock:
                                del ch.to_app[:sent]
                                should_close = ch.remote_closed and not ch.to_app
                    if should_close:
                        self._close_logical(ch.key, notify_relay=False)

                if sock in writable:
                    with self._lock:
                        pending = bytes(self._tx_buf)
                    if pending:
                        try:
                            sent = sock.send(pending)
                        except BlockingIOError:
                            sent = 0
                        except OSError:
                            self._teardown_parent()
                            next_reconnect = time.monotonic() + 2.0
                            continue
                        if sent > 0:
                            with self._lock:
                                del self._tx_buf[:sent]
        finally:
            self._teardown_parent()
            with suppress(OSError):
                self._wake_r.close()
            with suppress(OSError):
                self._wake_w.close()

    def close(self) -> None:
        self._stopping.set()
        self._wake()
        if self._thread.is_alive():
            self._thread.join(timeout=5.0)


class RelayPool:
    """Manages RelayConnection instances across configured Relay endpoints."""

    def __init__(
        self, peer_id: bytes, relays=(), *,
        on_incoming=None, idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
    ):
        self.peer_id = peer_id
        self.on_incoming = on_incoming
        self.idle_timeout = float(idle_timeout)
        self._lock = RLock()
        self._endpoints: tuple[ServiceEndpoint, ...] = normalize_endpoints(relays)
        self._conns: dict[str, RelayConnection] = {}
        self._closed = False

    def endpoints(self) -> tuple[ServiceEndpoint, ...]:
        with self._lock:
            return self._endpoints

    def set_endpoints(self, relays, *, register: bool = False) -> None:
        normalized = normalize_endpoints(relays)
        with self._lock:
            if self._closed:
                return
            self._endpoints = normalized
            valid = {ep.key for ep in normalized if ep.key}
            removed = [self._conns.pop(addr) for addr in list(self._conns) if addr not in valid]
        for conn in removed:
            conn.close()
        if register:
            self.register_all()

    def register_all(self) -> None:
        with self._lock:
            if self._closed:
                return
            endpoints = [ep for ep in self._endpoints if ep.key]
        for ep in endpoints:
            self._get_or_create(ep, keep_registered=True).ensure_registered()

    def _get_or_create(self, ep: ServiceEndpoint, *, keep_registered: bool = False) -> RelayConnection:
        key = ep.key
        with self._lock:
            conn = self._conns.get(key)
            if conn is None:
                conn = RelayConnection(
                    ep, self.peer_id, on_incoming=self.on_incoming,
                    idle_timeout=self.idle_timeout, keep_registered=keep_registered,
                )
                self._conns[key] = conn
            return conn

    def select_relay(self, remote_peer_id: bytes) -> ServiceEndpoint | None:
        key = relay_selection_key(self.peer_id, remote_peer_id)
        return select_endpoint(key, self.endpoints())

    def connect(self, remote_peer_id: bytes, *, timeout: float = 10.0) -> tuple[socket.socket, ServiceEndpoint]:
        ep = self.select_relay(remote_peer_id)
        if ep is None or not ep.key:
            raise OSError("No Relay endpoints configured")
        conn = self._get_or_create(ep, keep_registered=True)
        return conn.connect(remote_peer_id, timeout=timeout), ep

    def reload_network(self, *, register: bool = False) -> None:
        """Close all Relay parent sockets and optionally re-register on the new network."""
        with self._lock:
            if self._closed:
                return
            conns = list(self._conns.values())
            self._conns.clear()
        for conn in conns:
            conn.close()
        if register:
            self.register_all()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            conns = list(self._conns.values())
            self._conns.clear()
        for conn in conns:
            conn.close()


RELAY_ROUTE_TTL = 15.0
MAX_RELAY_ROUTES = 4096
MAX_RELAY_ROUTES_PER_PEER = 128
MAX_RELAY_ROUTES_PER_IP = 512


def _unique_ips(ips):
    first, second = ips
    return (first,) if first == second else (first, second)


def _connection_alive(sock):
    try:
        poller = select.poll()
        poller.register(sock, select.POLLHUP | select.POLLERR | select.POLLNVAL)
        return not poller.poll(0)
    except (OSError, ValueError):
        return False


class _RouteBook:
    def __init__(self):
        self.entries = {}
        self.counts = {}
        self.ip_counts = {}

    def add(self, route, initiator, now, ips):
        if (route in self.entries or len(self.entries) >= MAX_RELAY_ROUTES
                or any(self.counts.get(peer, 0) >= MAX_RELAY_ROUTES_PER_PEER for peer in route[:2])
                or any(self.ip_counts.get(ip, 0) >= MAX_RELAY_ROUTES_PER_IP for ip in _unique_ips(ips))):
            return False
        for peer in route[:2]:
            self.counts[peer] = self.counts.get(peer, 0) + 1
        for ip in _unique_ips(ips):
            self.ip_counts[ip] = self.ip_counts.get(ip, 0) + 1
        self.entries[route] = initiator, now + RELAY_ROUTE_TTL, ips
        return True

    def accept(self, route, initiator, now):
        entry = self.entries.get(route)
        if entry is None or entry[0] != initiator or entry[1] is None or entry[1] <= now:
            return False
        self.entries[route] = initiator, None, entry[2]
        return True

    def remove(self, route):
        entry = self.entries.pop(route, None)
        if entry is None:
            return False
        for peer in route[:2]:
            self.counts[peer] -= 1
            if not self.counts[peer]:
                del self.counts[peer]
        for ip in _unique_ips(entry[2]):
            self.ip_counts[ip] -= 1
            if not self.ip_counts[ip]:
                del self.ip_counts[ip]
        return True

    def expired(self, now):
        return [route for route, (_, deadline, _) in self.entries.items()
                if deadline is not None and deadline <= now]


class _RelayClientSession:
    def __init__(self, sock, ip):
        self.output = Output(sock, 256)
        self.peer_id = None
        self.ip = ip

    def alive(self):
        return not self.output.closed.is_set() and _connection_alive(self.output.sock)

    def send_frame(self, opcode, peer_id, conn_id, payload=b""):
        return self.output.send(pack_relay_frame(opcode, peer_id, conn_id, payload))


def _relay_record_size(buffer):
    size, version, opcode, *_ = HEADER_STRUCT.unpack_from(buffer)
    if (version != RELAY_VERSION or not OP_REGISTER <= opcode <= OP_CLOSE
            or not RELAY_HEADER_SIZE <= size <= RELAY_HEADER_SIZE + RELAY_MAX_PAYLOAD):
        raise ValueError("Invalid Relay frame")
    return size


class _RelayServerHandler(socketserver.BaseRequestHandler):
    def handle(self):
        server: RelayServer = self.server  # type: ignore[assignment]
        sock: socket.socket = self.request
        sock.settimeout(server.client_timeout)
        with suppress(OSError):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        keepalive(sock)
        session = _RelayClientSession(sock, server.budget.key(self.client_address[0]))
        try:
            for data in records(sock, server.stopping, session.output,
                                RELAY_HEADER_SIZE, _relay_record_size):
                frame = unpack_relay_frame(bytearray(data))
                server.route_frame(session, frame)
        except (EOFError, OSError, ValueError):
            pass
        finally:
            session.output.close()
            server.unregister(session)


class RelayServer(BoundedTCPServer):
    """Lightweight self-hosted TCP relay server."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, *, client_timeout: float = 1.0):
        self.client_timeout = float(client_timeout)
        self.stopping = Event()
        self.budget = ConnectionBudget(1024, 64)
        self._lock = RLock()
        self._peers: dict[bytes, _RelayClientSession] = {}
        self._routes = _RouteBook()
        self._observed_frames = deque(maxlen=4096)
        if ":" in server_address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(server_address, _RelayServerHandler)

    def server_bind(self):
        if self.address_family == socket.AF_INET6 and self.server_address[0] in ("::", ""):
            with suppress(OSError):
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    @property
    def port(self):
        return self.server_address[1]

    @property
    def observed_frames(self):
        with self._lock:
            return list(self._observed_frames)

    def route_frame(self, sender, frame):
        with self._lock:
            self._observed_frames.append((frame.opcode, frame.peer_id, frame.conn_id, len(frame.payload), frame.reserved))
            if sender.peer_id is None:
                if frame.opcode != OP_REGISTER or frame.payload:
                    raise ValueError("Expected an available Relay registration")
                existing = self._peers.get(frame.peer_id)
                if existing is not None:
                    if existing.alive():
                        raise ValueError("Expected an available Relay registration")
                    existing.output.close()
                    self._drop_peer(existing)
                # Vacant IDs remain unauthenticated; a live owner is never replaced.
                sender.peer_id = frame.peer_id
                self._peers[frame.peer_id] = sender
                return
            local, remote, conn_id = sender.peer_id, frame.peer_id, frame.conn_id
            target = self._peers.get(remote)
            route = min(local, remote), max(local, remote), conn_id
            allowed = False
            if target is not None and local != remote:
                if frame.opcode == OP_CONNECT:
                    allowed = self._routes.add(
                        route, local, time.monotonic(), (sender.ip, target.ip),
                    )
                elif frame.opcode == OP_ACCEPT:
                    allowed = self._routes.accept(route, remote, time.monotonic())
                elif frame.opcode == OP_DATA:
                    state = self._routes.entries.get(route)
                    allowed = state is not None and state[1] is None
                elif frame.opcode == OP_CLOSE:
                    allowed = self._routes.remove(route)
            if allowed:
                if target.send_frame(frame.opcode, local, conn_id, frame.payload):
                    return
                self._routes.remove(route)
            if frame.opcode != OP_CLOSE:
                sender.send_frame(OP_CLOSE, remote, conn_id)

    def service_actions(self):
        with self._lock:
            for first, second, conn_id in self._routes.expired(time.monotonic()):
                self._routes.remove((first, second, conn_id))
                for local, remote in ((first, second), (second, first)):
                    target = self._peers.get(local)
                    if target is not None:
                        target.send_frame(OP_CLOSE, remote, conn_id)

    def _drop_peer(self, session):
        peer_id = session.peer_id
        if peer_id is None or self._peers.get(peer_id) is not session:
            return
        del self._peers[peer_id]
        for first, second, conn_id in list(self._routes.entries):
            if peer_id not in (first, second):
                continue
            self._routes.remove((first, second, conn_id))
            target = self._peers.get(second if peer_id == first else first)
            if target is not None:
                target.send_frame(OP_CLOSE, peer_id, conn_id)

    def unregister(self, session):
        with self._lock:
            self._drop_peer(session)

    def shutdown(self):
        self.stopping.set()
        with self._lock:
            for session in self._peers.values():
                session.output.close()
        super().shutdown()
