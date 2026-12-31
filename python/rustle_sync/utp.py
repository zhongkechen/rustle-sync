# SPDX-License-Identifier: MPL-2.0

"""BEP 29 uTP v1 reliable UDP transport and single-port multiplexer."""

from contextlib import suppress
from dataclasses import dataclass, field
from ipaddress import ip_address
import logging
import secrets
import selectors
import socket
import struct
from threading import Event, RLock, Thread
import time

from .socket_binding import open_udp_socket


log = logging.getLogger(__name__)

UTP_VERSION = 1
ST_DATA = 0
ST_FIN = 1
ST_STATE = 2
ST_RESET = 3
ST_SYN = 4

EXT_NONE = 0
EXT_SACK = 1

UTP_HEADER = struct.Struct("!BBHIIIHH")
UTP_HEADER_SIZE = UTP_HEADER.size  # 20 bytes
UTP_MSS = 1380
UTP_RECV_WINDOW = 512 * 1024
UTP_MIN_CWND = 2 * UTP_MSS
UTP_INIT_CWND = 8 * UTP_MSS
UTP_MAX_CWND = 512 * 1024
UTP_TARGET_DELAY_US = 100_000  # BEP 29 LEDBAT target: 100 ms
UTP_MAX_CWND_INCREASE = 3000   # BEP 29 MAX_CWND_INCREASE_PACKETS_PER_RTT
UTP_BASE_DELAY_WINDOW = 120.0
UTP_MIN_RTO = 0.25
UTP_MAX_RTO = 3.0
UTP_MAX_TRANSMISSIONS = 12
UTP_FAST_RETRANSMIT_INTERVAL = 0.05
UTP_KEEPALIVE_INTERVAL = 15.0
UTP_IDLE_TIMEOUT = 45.0
UTP_HALF_CLOSE_TIMEOUT = 8.0
UTP_MAX_LINKS = 128
UTP_MAX_LINKS_PER_IP = 16
UTP_MAX_SEGMENT = 4096
UTP_MAX_PENDING = 128
UTP_MAX_PENDING_PER_IP = 4
UTP_PENDING_TIMEOUT = 4.0
UTP_MAX_SYN_RETRIES = 8

CS_SYN_SENT = 1
CS_CONNECTED = 2
CS_FIN_SENT = 3
CS_CLOSED = 4


def _now_us() -> int:
    return (time.monotonic_ns() // 1000) & 0xFFFFFFFF


def _seq_diff(a: int, b: int) -> int:
    """Signed 16-bit wrapping difference (a - b) in [-32768, 32767]."""
    return ((a - b + 0x8000) & 0xFFFF) - 0x8000


def _u32_diff(a: int, b: int) -> int:
    """Signed 32-bit wrapping difference (a - b)."""
    return ((a - b + 0x80000000) & 0xFFFFFFFF) - 0x80000000


def canonical_udp_addr(addr: tuple) -> tuple[str, int]:
    """Normalize a socket sockaddr tuple to `(canonical_ip_str, port)`."""
    raw_ip, port = addr[0], int(addr[1])
    clean = raw_ip.split("%", 1)[0]
    try:
        parsed = ip_address(clean)
        parsed = getattr(parsed, "ipv4_mapped", None) or parsed
        return str(parsed), port
    except ValueError:
        return clean, port


@dataclass(frozen=True)
class UtpPacket:
    pkt_type: int
    version: int
    conn_id: int
    timestamp_us: int
    timestamp_diff_us: int
    wnd_size: int
    seq_nr: int
    ack_nr: int
    payload: bytes = b""
    sack: bytes = b""


def pack_utp_packet(
    pkt_type: int,
    conn_id: int,
    timestamp_us: int,
    timestamp_diff_us: int,
    wnd_size: int,
    seq_nr: int,
    ack_nr: int,
    payload: bytes = b"",
    *,
    sack: bytes = b"",
) -> bytes:
    type_ver = ((pkt_type & 0x0F) << 4) | UTP_VERSION
    ext = EXT_SACK if sack else EXT_NONE
    header = UTP_HEADER.pack(
        type_ver,
        ext,
        conn_id & 0xFFFF,
        timestamp_us & 0xFFFFFFFF,
        timestamp_diff_us & 0xFFFFFFFF,
        min(wnd_size, 0xFFFFFFFF),
        seq_nr & 0xFFFF,
        ack_nr & 0xFFFF,
    )
    if sack:
        if len(sack) > 255:
            sack = sack[:252]
        return header + bytes((EXT_NONE, len(sack))) + sack + payload
    return header + payload


def unpack_utp_packet(data: bytes) -> UtpPacket | None:
    if len(data) < UTP_HEADER_SIZE:
        return None
    type_ver, ext, conn_id, ts_us, ts_diff_us, wnd_size, seq_nr, ack_nr = UTP_HEADER.unpack_from(data, 0)
    version = type_ver & 0x0F
    pkt_type = (type_ver >> 4) & 0x0F
    if version != UTP_VERSION or pkt_type > ST_SYN:
        return None
    pos = UTP_HEADER_SIZE
    sack = b""
    next_ext = ext
    while next_ext != EXT_NONE:
        if pos + 2 > len(data):
            return None
        following = data[pos]
        ext_len = data[pos + 1]
        pos += 2
        if pos + ext_len > len(data):
            return None
        if next_ext == EXT_SACK:
            sack = data[pos:pos + ext_len]
        pos += ext_len
        next_ext = following
    return UtpPacket(
        pkt_type=pkt_type,
        version=version,
        conn_id=conn_id,
        timestamp_us=ts_us,
        timestamp_diff_us=ts_diff_us,
        wnd_size=wnd_size,
        seq_nr=seq_nr,
        ack_nr=ack_nr,
        payload=data[pos:],
        sack=sack,
    )


@dataclass
class _InflightPacket:
    seq_nr: int
    pkt_type: int
    conn_id: int
    payload: bytes
    sent_at: float
    transmissions: int = 1
    sacked: bool = False


@dataclass(frozen=True)
class _PendingSyn:
    incoming_seq: int
    challenge_seq: int
    received_at: float


@dataclass
class _UtpConn:
    peer_addr: tuple[str, int]
    send_id: int
    recv_id: int
    bridge: socket.socket
    state: int
    seq_nr: int
    ack_nr: int
    connected: Event
    syn_seq: int | None = None
    reply_micro: int = 0
    peer_wnd: int = UTP_RECV_WINDOW
    cwnd: int = UTP_INIT_CWND
    srtt: float = 0.0
    rttvar: float = 0.0
    rto: float = 0.5
    base_delay: int | None = None
    base_delay_at: float = 0.0
    last_rx: float = field(default_factory=time.monotonic)
    last_tx: float = field(default_factory=time.monotonic)
    inflight: dict[int, _InflightPacket] = field(default_factory=dict)
    tx_queue: bytearray = field(default_factory=bytearray)
    to_app: bytearray = field(default_factory=bytearray)
    ooo_recv: dict[int, tuple[int, bytes]] = field(default_factory=dict)
    ooo_bytes: int = 0
    dup_acks: int = 0
    last_ack_seen: int | None = None
    local_eof: bool = False
    fin_sent: bool = False
    fin_started: float | None = None
    remote_eof: bool = False
    app_eof_sent: bool = False
    need_ack: bool = False
    failed: bool = False
    closed: bool = False

    def inflight_bytes(self) -> int:
        return sum(max(1, len(item.payload)) for item in self.inflight.values() if not item.sacked)

    def recv_window(self) -> int:
        return max(0, UTP_RECV_WINDOW - len(self.to_app) - self.ooo_bytes)

    def build_sack(self) -> bytes:
        if not self.ooo_recv:
            return b""
        bits = 0
        max_bit = -1
        base = (self.ack_nr + 2) & 0xFFFF
        for seq in self.ooo_recv:
            offset = _seq_diff(seq, base)
            if 0 <= offset < 64:
                bits |= 1 << offset
                if offset > max_bit:
                    max_bit = offset
        if max_bit < 0:
            return b""
        # BEP 29 specifies SACK bitmask length is a multiple of 4 bytes (at least 4).
        byte_len = ((max_bit // 32) + 1) * 4
        out = bytearray(byte_len)
        for idx in range(byte_len):
            out[idx] = (bits >> (idx * 8)) & 0xFF
        return bytes(out)

    def update_rtt(self, sample: float) -> None:
        if sample <= 0:
            return
        if self.srtt == 0.0:
            self.srtt = sample
            self.rttvar = sample / 2.0
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - sample)
            self.srtt = 0.875 * self.srtt + 0.125 * sample
        self.rto = min(UTP_MAX_RTO, max(UTP_MIN_RTO, self.srtt + max(0.05, 4.0 * self.rttvar)))

    def update_ledbat(self, ts_diff_us: int, acked_bytes: int, now: float) -> None:
        if acked_bytes <= 0 or ts_diff_us == 0:
            return
        if self.base_delay is None or now - self.base_delay_at >= UTP_BASE_DELAY_WINDOW:
            self.base_delay = ts_diff_us
            self.base_delay_at = now
            queuing_delay = 0
        else:
            diff = _u32_diff(ts_diff_us, self.base_delay)
            if diff < 0:
                self.base_delay = ts_diff_us
                self.base_delay_at = now
                queuing_delay = 0
            else:
                queuing_delay = diff
        off_target = max(-1.0, min(1.0, (UTP_TARGET_DELAY_US - queuing_delay) / UTP_TARGET_DELAY_US))
        delta = int(UTP_MAX_CWND_INCREASE * off_target * (acked_bytes / max(self.cwnd, UTP_MSS)))
        self.cwnd = max(UTP_MIN_CWND, min(UTP_MAX_CWND, self.cwnd + delta))


class UtpEndpoint:
    """Single-UDP-port BEP 29 uTP v1 multiplexer with socketpair() app bridging."""

    def __init__(
        self,
        bind_address: tuple[str, int] = ("0.0.0.0", 0),
        *,
        on_incoming=None,
        on_datagram=None,
        enable_ipv6: bool = True,
        udp_socket=None,
        dual_wildcard: bool = True,
    ):
        self.on_incoming = on_incoming
        self.on_datagram = on_datagram
        self._lock = RLock()
        self._stopping = Event()
        self._conns: dict[tuple[tuple[str, int], int], _UtpConn] = {}
        self._pending_syn: dict[tuple[tuple[str, int], int], _PendingSyn] = {}
        self._syn_index: dict[tuple[tuple[str, int], int, int], _UtpConn] = {}
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)

        if udp_socket is not None:
            self._sock = udp_socket
            self._is_ipv6 = self._sock.family == socket.AF_INET6
        else:
            try:
                self._sock, self._is_ipv6 = self._open_udp_socket(
                    bind_address, enable_ipv6=enable_ipv6, dual_wildcard=dual_wildcard,
                )
            except BaseException:
                self._wake_r.close()
                self._wake_w.close()
                raise
        self._sock.setblocking(False)
        self.bind_host = self._sock.getsockname()[0]
        self.port = int(self._sock.getsockname()[1])

        self._thread = Thread(target=self._loop, name=f"rustle-sync-utp-{self.port}", daemon=True)
        self._thread.start()

    @staticmethod
    def _open_udp_socket(bind_address: tuple[str, int], *, enable_ipv6: bool,
                         dual_wildcard: bool = True) -> tuple[socket.socket, bool]:
        host, port = bind_address
        want_v6 = (":" in host) or (host == "0.0.0.0" and enable_ipv6 and socket.has_ipv6)
        if want_v6:
            try:
                sock = open_udp_socket(
                    ("::" if host in ("0.0.0.0", "::", "") else host, port),
                    socket.AF_INET6, reuse_address=True, dual_wildcard=dual_wildcard,
                )
                return sock, True
            except OSError:
                if ":" in host:
                    raise
        return open_udp_socket((host, port), socket.AF_INET, reuse_address=True), False

    def _wake(self) -> None:
        with suppress(OSError):
            self._wake_w.send(b"\x00")

    def _drain_wake(self) -> None:
        with suppress(OSError):
            while self._wake_r.recv(256):
                pass

    def _format_dest(self, addr: tuple[str, int]) -> tuple[str, int]:
        host, port = addr
        if self._is_ipv6 and ":" not in host:
            return f"::ffff:{host}", port
        return host, port

    def send_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        """Send a raw UDP datagram from the shared uTP socket (e.g. RESSN\\0 or punch probe)."""
        dest = self._format_dest(addr)
        with suppress(OSError):
            self._sock.sendto(data, dest)

    def _send_raw(self, conn: _UtpConn, pkt_type: int, conn_id: int, seq_nr: int, payload: bytes = b"", *, with_sack: bool = False) -> None:
        sack = conn.build_sack() if with_sack else b""
        pkt = pack_utp_packet(
            pkt_type=pkt_type,
            conn_id=conn_id,
            timestamp_us=_now_us(),
            timestamp_diff_us=conn.reply_micro,
            wnd_size=conn.recv_window(),
            seq_nr=seq_nr,
            ack_nr=conn.ack_nr,
            payload=payload,
            sack=sack,
        )
        conn.last_tx = time.monotonic()
        self.send_datagram(pkt, conn.peer_addr)

    def _resolve_peer(self, host: str, port: int) -> tuple[str, int]:
        clean = host.strip().strip("[]").split("%", 1)[0]
        try:
            parsed = ip_address(clean)
            parsed = getattr(parsed, "ipv4_mapped", None) or parsed
            return str(parsed), int(port)
        except ValueError:
            family = socket.AF_UNSPEC if self._is_ipv6 else socket.AF_INET
            infos = socket.getaddrinfo(clean, port, family=family, type=socket.SOCK_DGRAM)
            return canonical_udp_addr(infos[0][4])

    def punch(self, host: str, port: int) -> None:
        """Send a lightweight UDP NAT hole-punch probe from the shared uTP socket."""
        try:
            peer_addr = self._resolve_peer(host, port)
        except OSError:
            return
        # Minimal 1-byte non-uTP probe (ignored by uTP parser, opens NAT pinhole cleanly).
        self.send_datagram(b"\x00", peer_addr)

    def connect(self, host: str, port: int, *, timeout: float = 5.0) -> socket.socket:
        """Open a BEP 29 uTP v1 connection (also acts as UDP NAT hole punch) and return a bridged socket."""
        if self._stopping.is_set():
            raise OSError("uTP endpoint is closed")
        peer_addr = self._resolve_peer(host, port)
        if not self._is_ipv6 and ":" in peer_addr[0]:
            raise OSError("IPv4-only uTP endpoint cannot dial IPv6 peer")

        with self._lock:
            if not self._may_open(peer_addr):
                raise OSError("uTP connection unavailable")
            app_sock, bridge_sock = socket.socketpair()
            bridge_sock.setblocking(False)
            connected = Event()
            for _ in range(32):
                recv_id = secrets.randbelow(65534)
                key = (peer_addr, recv_id)
                if key not in self._conns and key not in self._pending_syn:
                    break
            else:
                app_sock.close()
                bridge_sock.close()
                raise OSError("Could not allocate uTP connection_id")
            send_id = (recv_id + 1) & 0xFFFF
            conn = _UtpConn(
                peer_addr=peer_addr,
                send_id=send_id,
                recv_id=recv_id,
                bridge=bridge_sock,
                state=CS_SYN_SENT,
                seq_nr=2,  # ST_SYN uses seq_nr=1
                ack_nr=0,
                connected=connected,
                syn_seq=1,
                rto=0.3,
            )
            now = time.monotonic()
            conn.inflight[1] = _InflightPacket(
                seq_nr=1, pkt_type=ST_SYN, conn_id=recv_id, payload=b"", sent_at=now,
            )
            self._conns[(peer_addr, recv_id)] = conn
        self._send_raw(conn, ST_SYN, recv_id, 1)
        self._wake()

        if not connected.wait(timeout=timeout):
            self._teardown_conn(conn, send_reset=True)
            with suppress(OSError):
                app_sock.close()
            error = TimeoutError(f"Timed out connecting via uTP to {peer_addr[0]}:{peer_addr[1]}")
            error.peer_transient_io = True
            raise error
        if conn.failed or conn.closed:
            with suppress(OSError):
                app_sock.close()
            error = ConnectionRefusedError(f"uTP connection rejected by {peer_addr[0]}:{peer_addr[1]}")
            error.peer_transient_io = True
            raise error
        return app_sock

    def _teardown_conn(self, conn: _UtpConn, *, send_reset: bool = False) -> None:
        with self._lock:
            if conn.closed:
                return
            conn.closed = True
            conn.state = CS_CLOSED
            self._conns.pop((conn.peer_addr, conn.recv_id), None)
            if conn.syn_seq is not None:
                self._syn_index.pop((conn.peer_addr, conn.send_id, conn.syn_seq), None)
        if send_reset:
            self._send_raw(conn, ST_RESET, conn.send_id, conn.seq_nr)
        conn.connected.set()
        with suppress(OSError):
            conn.bridge.close()

    def _handle_ack(self, conn: _UtpConn, pkt: UtpPacket, now: float) -> None:
        conn.peer_wnd = pkt.wnd_size
        if not conn.inflight:
            return
        # Ignore stale/future ACKs outside the bounded send sequence range.
        oldest = next(iter(conn.inflight))
        if _seq_diff(pkt.ack_nr, (oldest - 1) & 0xFFFF) < 0 or _seq_diff(conn.seq_nr, pkt.ack_nr) <= 0:
            return
        acked_bytes = 0
        acked_any = False

        # Cumulative ACK: remove all inflight packets with seq <= pkt.ack_nr
        for seq in list(conn.inflight):
            if _seq_diff(pkt.ack_nr, seq) >= 0:
                entry = conn.inflight.pop(seq)
                acked_any = True
                # SACK already credited these bytes and the first RTT sample.
                if not entry.sacked:
                    acked_bytes += max(1, len(entry.payload))
                    if entry.transmissions == 1:
                        conn.update_rtt(now - entry.sent_at)

        # SACK bitmask processing (BEP 29 extension type 1)
        sacked_count = 0
        if pkt.sack:
            base = (pkt.ack_nr + 2) & 0xFFFF
            for byte_idx, val in enumerate(pkt.sack):
                if not val:
                    continue
                for bit_idx in range(8):
                    if val & (1 << bit_idx):
                        s_seq = (base + byte_idx * 8 + bit_idx) & 0xFFFF
                        entry = conn.inflight.get(s_seq)
                        if entry is not None:
                            sacked_count += 1
                            if not entry.sacked:
                                entry.sacked = True
                                acked_bytes += max(1, len(entry.payload))
                                if entry.transmissions == 1:
                                    conn.update_rtt(now - entry.sent_at)

        if acked_bytes > 0:
            conn.update_ledbat(pkt.timestamp_diff_us, acked_bytes, now)

        if acked_any:
            conn.dup_acks = 0
            conn.last_ack_seen = pkt.ack_nr
        elif conn.inflight and pkt.pkt_type == ST_STATE:
            if conn.last_ack_seen == pkt.ack_nr:
                conn.dup_acks += 1
            else:
                conn.last_ack_seen = pkt.ack_nr
                conn.dup_acks = 1
            if conn.dup_acks >= 3 or sacked_count >= 3:
                # Fast retransmit the oldest un-sacked packet
                oldest = min(
                    (e for e in conn.inflight.values() if not e.sacked),
                    key=lambda e: _seq_diff(e.seq_nr, (pkt.ack_nr + 1) & 0xFFFF),
                    default=None,
                )
                if (oldest is not None and oldest.transmissions < UTP_MAX_TRANSMISSIONS
                        and now - oldest.sent_at >= UTP_FAST_RETRANSMIT_INTERVAL):
                    conn.cwnd = max(UTP_MIN_CWND, conn.cwnd // 2)
                    oldest.sent_at = now
                    oldest.transmissions += 1
                    self._send_raw(conn, oldest.pkt_type, oldest.conn_id, oldest.seq_nr, oldest.payload)
                    conn.dup_acks = 0

    def _may_open(self, peer_addr):
        return (len(self._conns) < UTP_MAX_LINKS
                and sum(addr[0] == peer_addr[0] for addr, _ in self._conns) < UTP_MAX_LINKS_PER_IP)

    def _deliver_in_order(self, conn: _UtpConn) -> None:
        while True:
            next_seq = (conn.ack_nr + 1) & 0xFFFF
            buffered = conn.ooo_recv.pop(next_seq, None)
            if buffered is None:
                break
            pkt_type, payload = buffered
            conn.ooo_bytes -= len(payload)
            conn.ack_nr = next_seq
            if payload:
                conn.to_app.extend(payload)
            if pkt_type == ST_FIN:
                conn.remote_eof = True
                conn.ooo_recv.clear()
                conn.ooo_bytes = 0
                break

    def _handle_incoming_packet(self, data: bytes, sender: tuple) -> None:
        peer_addr = canonical_udp_addr(sender)
        pkt = unpack_utp_packet(data)
        if pkt is None:
            if self.on_datagram is not None and len(data) > 1:
                try:
                    self.on_datagram(data, peer_addr)
                except Exception:
                    log.debug("uTP datagram callback failed", exc_info=True)
            return

        now = time.monotonic()
        with self._lock:
            conn = self._conns.get((peer_addr, pkt.conn_id))
            if conn is None and pkt.pkt_type == ST_RESET:
                # Some peers send ST_RESET with conn_id = our send_id (= recv_id + 1)
                conn = self._conns.get((peer_addr, (pkt.conn_id - 1) & 0xFFFF))

            if pkt.pkt_type == ST_SYN:
                if pkt.payload or pkt.ack_nr != 0:
                    return
                existing = self._syn_index.get((peer_addr, pkt.conn_id, pkt.seq_nr))
                if existing is not None and not existing.closed:
                    existing.last_rx = now
                    existing.reply_micro = (_now_us() - pkt.timestamp_us) & 0xFFFFFFFF
                    self._send_raw(existing, ST_STATE, existing.send_id, existing.seq_nr)
                    return
                if self.on_incoming is None or self._stopping.is_set():
                    reply = pack_utp_packet(
                        ST_RESET, pkt.conn_id, _now_us(), (_now_us() - pkt.timestamp_us) & 0xFFFFFFFF,
                        0, 0, pkt.seq_nr,
                    )
                    self.send_datagram(reply, peer_addr)
                    return
                recv_id = (pkt.conn_id + 1) & 0xFFFF
                key = (peer_addr, recv_id)
                if key in self._conns or not self._may_open(peer_addr):
                    return
                pending = self._pending_syn.get(key)
                if pending is None:
                    if (len(self._pending_syn) >= UTP_MAX_PENDING
                            or sum(addr[0] == peer_addr[0] for addr, _ in self._pending_syn)
                            >= UTP_MAX_PENDING_PER_IP):
                        return
                    pending = _PendingSyn(pkt.seq_nr, secrets.randbelow(65536), now)
                    self._pending_syn[key] = pending
                elif pending.incoming_seq != pkt.seq_nr:
                    return
                # No socketpair or application task exists until return traffic
                # acknowledges our independently chosen initial sequence number.
                reply = pack_utp_packet(
                    ST_STATE, pkt.conn_id, _now_us(), (_now_us() - pkt.timestamp_us) & 0xFFFFFFFF,
                    UTP_RECV_WINDOW, pending.challenge_seq, pending.incoming_seq,
                )
                self.send_datagram(reply, peer_addr)
                return

            key = (peer_addr, pkt.conn_id)
            pending = self._pending_syn.get(key) if conn is None else None
            if pending is not None:
                if (pkt.pkt_type not in (ST_DATA, ST_FIN, ST_STATE)
                        or pkt.seq_nr != (pending.incoming_seq + 1) & 0xFFFF
                        or pkt.ack_nr not in (pending.challenge_seq, (pending.challenge_seq - 1) & 0xFFFF)
                        or len(pkt.payload) > UTP_MAX_SEGMENT):
                    return
                self._pending_syn.pop(key)
                if not self._may_open(peer_addr):
                    return
                app_sock, bridge_sock = socket.socketpair()
                bridge_sock.setblocking(False)
                connected = Event()
                connected.set()
                send_id = (pkt.conn_id - 1) & 0xFFFF
                recv_id = pkt.conn_id
                conn = _UtpConn(
                    peer_addr=peer_addr, send_id=send_id, recv_id=recv_id, bridge=bridge_sock,
                    state=CS_CONNECTED, seq_nr=pending.challenge_seq, ack_nr=pending.incoming_seq,
                    connected=connected, syn_seq=pending.incoming_seq, last_rx=now,
                )
                self._conns[key] = conn
                self._syn_index[(peer_addr, send_id, pending.incoming_seq)] = conn

                def _dispatch():
                    try:
                        self.on_incoming(app_sock, peer_addr)
                    except Exception:
                        log.debug("Incoming uTP peer handler closed", exc_info=True)
                        with suppress(OSError):
                            app_sock.close()

                Thread(
                    target=_dispatch,
                    name=f"rustle-sync-utp-in-{peer_addr[0]}:{peer_addr[1]}",
                    daemon=True,
                ).start()

        if conn is None or conn.closed:
            if pkt.pkt_type != ST_RESET:
                reply = pack_utp_packet(
                    ST_RESET, pkt.conn_id, _now_us(), (_now_us() - pkt.timestamp_us) & 0xFFFFFFFF,
                    0, 0, pkt.seq_nr,
                )
                self.send_datagram(reply, peer_addr)
            return

        conn.last_rx = now
        conn.reply_micro = (_now_us() - pkt.timestamp_us) & 0xFFFFFFFF

        if pkt.pkt_type == ST_RESET:
            conn.failed = True
            self._teardown_conn(conn, send_reset=False)
            return

        if conn.state == CS_SYN_SENT:
            if pkt.pkt_type in (ST_STATE, ST_DATA) and pkt.ack_nr == 1:
                conn.inflight.pop(1, None)
                conn.ack_nr = (pkt.seq_nr - 1) & 0xFFFF
                conn.state = CS_CONNECTED
                conn.peer_wnd = pkt.wnd_size
                conn.connected.set()
                if pkt.pkt_type == ST_STATE:
                    return
            else:
                return

        self._handle_ack(conn, pkt, now)

        if pkt.pkt_type in (ST_DATA, ST_FIN):
            if conn.remote_eof or len(pkt.payload) > UTP_MAX_SEGMENT:
                conn.need_ack = True
                return
            expected = (conn.ack_nr + 1) & 0xFFFF
            diff = _seq_diff(pkt.seq_nr, expected)
            if diff == 0 and len(pkt.payload) <= conn.recv_window():
                conn.ack_nr = pkt.seq_nr
                if pkt.payload:
                    conn.to_app.extend(pkt.payload)
                if pkt.pkt_type == ST_FIN:
                    conn.remote_eof = True
                    conn.ooo_recv.clear()
                    conn.ooo_bytes = 0
                else:
                    self._deliver_in_order(conn)
                conn.need_ack = True
            elif 0 < diff < 512:
                if (pkt.seq_nr not in conn.ooo_recv
                        and len(pkt.payload) + UTP_MAX_SEGMENT <= conn.recv_window()):
                    conn.ooo_recv[pkt.seq_nr] = (pkt.pkt_type, pkt.payload)
                    conn.ooo_bytes += len(pkt.payload)
                # Send SACK immediately for out-of-order packets
                self._send_raw(conn, ST_STATE, conn.send_id, conn.seq_nr, with_sack=True)
                conn.need_ack = False
            else:
                # Duplicate old packet; re-ACK so peer advances
                conn.need_ack = True

        if conn.fin_sent and not conn.inflight and conn.remote_eof and not conn.to_app:
            self._teardown_conn(conn, send_reset=False)

    def _flush_tx(self, conn: _UtpConn, now: float) -> None:
        if conn.state != CS_CONNECTED and conn.state != CS_FIN_SENT:
            return
        max_window = min(conn.cwnd, conn.peer_wnd)
        while conn.tx_queue and conn.inflight_bytes() < max_window and len(conn.inflight) < 256:
            available = min(UTP_MSS, max_window - conn.inflight_bytes())
            chunk = bytes(conn.tx_queue[:available])
            del conn.tx_queue[:available]
            seq = conn.seq_nr
            conn.seq_nr = (conn.seq_nr + 1) & 0xFFFF
            conn.inflight[seq] = _InflightPacket(
                seq_nr=seq, pkt_type=ST_DATA, conn_id=conn.send_id, payload=chunk, sent_at=now,
            )
            self._send_raw(conn, ST_DATA, conn.send_id, seq, chunk, with_sack=bool(conn.ooo_recv))
            conn.need_ack = False

        if conn.local_eof and not conn.tx_queue and not conn.fin_sent:
            seq = conn.seq_nr
            conn.seq_nr = (conn.seq_nr + 1) & 0xFFFF
            conn.fin_sent = True
            conn.fin_started = now
            conn.state = CS_FIN_SENT
            conn.inflight[seq] = _InflightPacket(
                seq_nr=seq, pkt_type=ST_FIN, conn_id=conn.send_id, payload=b"", sent_at=now,
            )
            self._send_raw(conn, ST_FIN, conn.send_id, seq)
            conn.need_ack = False

        if conn.need_ack:
            self._send_raw(conn, ST_STATE, conn.send_id, conn.seq_nr, with_sack=bool(conn.ooo_recv))
            conn.need_ack = False

    def _check_timers(self, now: float) -> None:
        with self._lock:
            self._pending_syn = {key: pending for key, pending in self._pending_syn.items()
                                 if now - pending.received_at < UTP_PENDING_TIMEOUT}
            conns = list(self._conns.values())
        for conn in conns:
            if conn.closed:
                continue
            if (now - conn.last_rx > UTP_IDLE_TIMEOUT
                    or conn.fin_started is not None and now - conn.fin_started > UTP_HALF_CLOSE_TIMEOUT):
                conn.failed = True
                self._teardown_conn(conn, send_reset=False)
                continue

            retransmitted = False
            for entry in list(conn.inflight.values()):
                if entry.sacked:
                    continue
                rto = conn.rto * (1.5 ** min(entry.transmissions - 1, 5))
                if entry.pkt_type == ST_SYN:
                    rto = min(1.5, 0.25 * (1.6 ** min(entry.transmissions - 1, 4)))
                if now - entry.sent_at >= rto:
                    if entry.pkt_type == ST_SYN and entry.transmissions >= UTP_MAX_SYN_RETRIES:
                        conn.failed = True
                        self._teardown_conn(conn, send_reset=False)
                        break
                    if entry.transmissions >= UTP_MAX_TRANSMISSIONS:
                        conn.failed = True
                        self._teardown_conn(conn, send_reset=True)
                        break
                    entry.sent_at = now
                    entry.transmissions += 1
                    conn.cwnd = max(UTP_MIN_CWND, conn.cwnd // 2)
                    self._send_raw(conn, entry.pkt_type, entry.conn_id, entry.seq_nr, entry.payload)
                    retransmitted = True
                    break

            if conn.closed:
                continue

            if not retransmitted and conn.state == CS_CONNECTED and now - conn.last_tx >= UTP_KEEPALIVE_INTERVAL:
                self._send_raw(conn, ST_STATE, conn.send_id, conn.seq_nr)

            if conn.remote_eof and conn.local_eof and not conn.to_app and not conn.tx_queue and not conn.inflight:
                self._teardown_conn(conn, send_reset=False)
            elif conn.fin_sent and not conn.inflight and conn.remote_eof and not conn.to_app:
                self._teardown_conn(conn, send_reset=False)

    def _loop(self) -> None:
        try:
            while not self._stopping.is_set():
                now = time.monotonic()
                self._check_timers(now)

                read_list = [self._wake_r, self._sock]
                write_list = []
                bridge_map: dict[socket.socket, _UtpConn] = {}
                with self._lock:
                    conns = list(self._conns.values())
                for conn in conns:
                    if conn.closed:
                        continue
                    self._flush_tx(conn, now)
                    bridge_map[conn.bridge] = conn
                    if not conn.local_eof and len(conn.tx_queue) < UTP_MAX_CWND:
                        read_list.append(conn.bridge)
                    if conn.to_app or (conn.remote_eof and not conn.app_eof_sent):
                        write_list.append(conn.bridge)

                try:
                    interests = {stream: selectors.EVENT_READ for stream in read_list}
                    for stream in write_list:
                        interests[stream] = interests.get(stream, 0) | selectors.EVENT_WRITE
                    with selectors.DefaultSelector() as poller:
                        for stream, mask in interests.items():
                            poller.register(stream, mask)
                        events = poller.select(0.05)
                    readable = [key.fileobj for key, mask in events if mask & selectors.EVENT_READ]
                    writable = [key.fileobj for key, mask in events if mask & selectors.EVENT_WRITE]
                except (OSError, ValueError):
                    self._stopping.wait(0.05)
                    continue

                if self._wake_r in readable:
                    self._drain_wake()

                if self._sock in readable:
                    for _ in range(128):
                        try:
                            data, sender = self._sock.recvfrom(65535)
                        except BlockingIOError:
                            break
                        except OSError:
                            break
                        self._handle_incoming_packet(data, sender)

                now = time.monotonic()
                for bridge in readable:
                    conn = bridge_map.get(bridge)
                    if conn is None or conn.closed or conn.local_eof:
                        continue
                    try:
                        chunk = bridge.recv(16384)
                    except BlockingIOError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        conn.local_eof = True
                    else:
                        conn.tx_queue.extend(chunk)
                    self._flush_tx(conn, now)

                for bridge in writable:
                    conn = bridge_map.get(bridge)
                    if conn is None or conn.closed:
                        continue
                    if conn.to_app:
                        try:
                            sent = bridge.send(bytes(conn.to_app))
                        except BlockingIOError:
                            continue
                        except OSError:
                            self._teardown_conn(conn, send_reset=not conn.remote_eof)
                            continue
                        if sent > 0:
                            notify = conn.recv_window() == 0
                            del conn.to_app[:sent]
                            if notify:
                                conn.need_ack = True
                    if conn.remote_eof and not conn.to_app and not conn.app_eof_sent:
                        conn.app_eof_sent = True
                        with suppress(OSError):
                            bridge.shutdown(socket.SHUT_WR)
                        if conn.local_eof and not conn.inflight:
                            self._teardown_conn(conn, send_reset=False)
        finally:
            with self._lock:
                conns = list(self._conns.values())
            for conn in conns:
                self._teardown_conn(conn, send_reset=False)
            with suppress(OSError):
                self._sock.close()
            with suppress(OSError):
                self._wake_r.close()
            with suppress(OSError):
                self._wake_w.close()

    def close(self) -> None:
        self._stopping.set()
        self._wake()
        if self._thread.is_alive():
            self._thread.join(timeout=5.0)
