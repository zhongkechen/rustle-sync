# SPDX-License-Identifier: MPL-2.0

"""Tests for BEP 29 uTP v1 transport, loss/reordering recovery, and Dual Cone NAT UDP hole punching."""

from contextlib import suppress
import hashlib
from pathlib import Path
import random
import select
import socket
import struct
import tempfile
from threading import Event, Lock, Thread
import time
import unittest

from rustle_sync.daemon import Node
from rustle_sync.hub import HubServer
from rustle_sync.protocol import StandardKey
from rustle_sync.relay import OP_DATA
from rustle_sync.store import Store
from rustle_sync.utp import (
    EXT_NONE, EXT_SACK, ST_DATA, ST_FIN, ST_RESET, ST_STATE, ST_SYN,
    CS_CONNECTED, UTP_HEADER_SIZE, UTP_MAX_TRANSMISSIONS, UTP_MSS, UTP_RECV_WINDOW,
    UtpEndpoint, UtpPacket, _InflightPacket, _UtpConn, _seq_diff, pack_utp_packet, unpack_utp_packet,
)


def eventually(predicate, *, timeout=20.0, interval=0.1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError("Condition was not satisfied before timeout")


class _MockConeNatSocket:
    """Real Port-Restricted Cone NAT UDP proxy socket.

    Every outbound sendto(data, dst) records dst in the NAT pinhole table and
    emits the packet from a separate WAN-side UDP socket (with a NAT-rewritten
    port). Inbound packets arriving at the WAN socket are STRICTLY DROPPED
    unless the sender's (ip, port) is already in the pinhole table!
    """

    def __init__(self, *, drop_rate: float = 0.0, reorder: bool = False):
        self.drop_rate = drop_rate
        self.reorder = reorder
        self._rng = random.Random(42)
        self._lock = Lock()
        self._pinholes: set[tuple[str, int]] = set()
        self.dropped_unsolicited = 0
        self.forwarded_in = 0
        self.forwarded_out = 0
        self._stopping = Event()

        # WAN-facing UDP socket seen by Tracker and remote peers (NAT-rewritten port!)
        self._wan = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._wan.bind(("127.0.0.1", 0))
        self._wan.setblocking(False)
        self.wan_addr = ("127.0.0.1", self._wan.getsockname()[1])

        # LAN-facing UDP socketpair exposed to UtpEndpoint via select/recvfrom/sendto
        self._lan_app = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._lan_app.bind(("127.0.0.1", 0))
        self._lan_app.setblocking(False)
        self._lan_app_addr = ("127.0.0.1", self._lan_app.getsockname()[1])

        self._lan_nat = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._lan_nat.bind(("127.0.0.1", 0))
        self._lan_nat.setblocking(False)
        self._inbox: list[tuple[bytes, tuple[str, int]]] = []
        self._held: tuple[bytes, tuple[str, int]] | None = None

        self.family = socket.AF_INET
        self._thread = Thread(target=self._run, name=f"mock-cone-nat-{self.wan_addr[1]}", daemon=True)
        self._thread.start()

    def fileno(self):
        return self._lan_app.fileno()

    def setblocking(self, flag):
        self._lan_app.setblocking(flag)

    def getsockname(self):
        return self._lan_app.getsockname()

    def sendto(self, data: bytes, dst: tuple[str, int]) -> int:
        dest = (dst[0], int(dst[1]))
        with self._lock:
            self._pinholes.add(dest)
            self.forwarded_out += 1
        if self.drop_rate > 0 and self._rng.random() < self.drop_rate:
            return len(data)
        if self.reorder:
            if self._held is None and self._rng.random() < 0.15:
                self._held = (data, dest)
                return len(data)
            if self._held is not None:
                held_data, held_dst = self._held
                self._held = None
                with suppress(OSError):
                    self._wan.sendto(data, dest)
                with suppress(OSError):
                    self._wan.sendto(held_data, held_dst)
                return len(data)
        return self._wan.sendto(data, dest)

    def recvfrom(self, bufsize: int) -> tuple[bytes, tuple[str, int]]:
        _ = self._lan_app.recvfrom(64)  # consume wakeup byte
        with self._lock:
            if not self._inbox:
                raise BlockingIOError()
            return self._inbox.pop(0)

    def _run(self):
        while not self._stopping.is_set():
            try:
                readable, _, _ = select.select([self._wan], [], [], 0.05)
            except (OSError, ValueError):
                break
            if self._wan in readable:
                while True:
                    try:
                        data, sender = self._wan.recvfrom(65535)
                    except BlockingIOError:
                        break
                    except OSError:
                        return
                    src = (sender[0], int(sender[1]))
                    with self._lock:
                        allowed = src in self._pinholes
                        if not allowed:
                            self.dropped_unsolicited += 1
                            continue
                        self.forwarded_in += 1
                        self._inbox.append((data, src))
                    with suppress(OSError):
                        self._lan_nat.sendto(b"!", self._lan_app_addr)

    def close(self):
        self._stopping.set()
        if self._thread.is_alive():
            self._thread.join(timeout=3.0)
        for s in (self._wan, self._lan_app, self._lan_nat):
            with suppress(OSError):
                s.close()


class UtpAndHolePunchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_utp_packet_codec_sack_and_seq_wrapping(self):
        self.assertEqual(_seq_diff(0, 65535), 1)
        self.assertEqual(_seq_diff(65535, 0), -1)
        self.assertEqual(_seq_diff(10, 5), 5)

        sack_mask = bytes([0b00000101, 0, 0, 0])
        raw = pack_utp_packet(
            ST_DATA, conn_id=0x1234, timestamp_us=0x01020304, timestamp_diff_us=5000,
            wnd_size=65536, seq_nr=42, ack_nr=41, payload=b"hello-utp", sack=sack_mask,
        )
        self.assertEqual(raw[0], (ST_DATA << 4) | 1)
        self.assertEqual(raw[1], EXT_SACK)
        pkt = unpack_utp_packet(raw)
        assert pkt is not None
        self.assertEqual(pkt.pkt_type, ST_DATA)
        self.assertEqual(pkt.version, 1)
        self.assertEqual(pkt.conn_id, 0x1234)
        self.assertEqual(pkt.timestamp_us, 0x01020304)
        self.assertEqual(pkt.timestamp_diff_us, 5000)
        self.assertEqual(pkt.wnd_size, 65536)
        self.assertEqual(pkt.seq_nr, 42)
        self.assertEqual(pkt.ack_nr, 41)
        self.assertEqual(pkt.sack, sack_mask)
        self.assertEqual(pkt.payload, b"hello-utp")

        # Unknown extension must be cleanly skipped before payload.
        header = struct.pack("!BBHIIIHH", (ST_STATE << 4) | 1, 2, 100, 1, 2, 3, 4, 5)
        with_unknown_ext = header + bytes((EXT_NONE, 4, 9, 8, 7, 6)) + b"tail"
        pkt2 = unpack_utp_packet(with_unknown_ext)
        assert pkt2 is not None
        self.assertEqual(pkt2.pkt_type, ST_STATE)
        self.assertEqual(pkt2.payload, b"tail")
        self.assertEqual(len(pack_utp_packet(ST_SYN, 7, 0, 0, 0, 1, 0)), UTP_HEADER_SIZE)
        self.assertIsNone(unpack_utp_packet(b"too-short"))
        self.assertIsNone(unpack_utp_packet(b"\x02" + bytes(19)))  # version 2 rejected

    def test_sack_credit_wrap_and_fast_retransmit_match_rust(self):
        # Real UDP observation of the shared acknowledgement rules, without
        # any sleep-based assumptions about the fast-retransmit deadline.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(0.1)
            endpoint = UtpEndpoint(("127.0.0.1", 0), enable_ipv6=False)
            app, bridge = socket.socketpair()
            try:
                now = time.monotonic()
                conn = _UtpConn(receiver.getsockname(), 7, 8, bridge, CS_CONNECTED,
                                3, 0, Event())
                for offset in range(5):
                    seq = (65534 + offset) & 0xffff
                    conn.inflight[seq] = _InflightPacket(
                        seq, ST_DATA, 7, bytes([offset]) * UTP_MSS, now)

                def ack(seq, sack, elapsed):
                    packet = UtpPacket(ST_STATE, 1, 8, 0, 10_000, UTP_RECV_WINDOW,
                                       10, seq, sack=sack)
                    endpoint._handle_ack(conn, packet, now + elapsed)

                # Future/stale ACKs may not release packets or manufacture
                # three SACKs. Then three genuine SACKs trigger fast recovery.
                ack(3, b"\xff", 0.08)
                ack(65532, b"\xff", 0.08)
                self.assertEqual(len(conn.inflight), 5)
                self.assertFalse(any(p.sacked for p in conn.inflight.values()))
                ack(65533, b"\x07\x00\x00\x00", 0.08)
                outgoing = unpack_utp_packet(receiver.recv(4096))
                self.assertEqual((outgoing.seq_nr, outgoing.payload), (65534, bytes(UTP_MSS)))
                self.assertEqual(len(conn.inflight), 5)
                self.assertEqual(conn.inflight_bytes(), 2 * UTP_MSS)
                credited = (conn.cwnd, conn.srtt, conn.rttvar)
                ack(65533, b"\x07\x00\x00\x00", 0.081)
                self.assertEqual((conn.cwnd, conn.srtt, conn.rttvar), credited)
                ack(1, b"", 0.09)
                self.assertEqual(list(conn.inflight), [2])
                self.assertEqual((conn.srtt, conn.rttvar), credited[1:])
                self.assertEqual(conn.cwnd, credited[0] + 3000 * UTP_MSS // credited[0])
                conn.inflight[2].transmissions = UTP_MAX_TRANSMISSIONS
                for _ in range(3):
                    ack(1, b"", 0.2)
                with self.assertRaises(TimeoutError):
                    receiver.recv(4096)
            finally:
                endpoint.close()
                app.close()
                bridge.close()

    def test_utp_stream_recovers_from_packet_loss_and_reordering(self):
        received = bytearray()
        done = Event()
        payload = hashlib.shake_256(b"utp-lossy-256k").digest(256 * 1024 + 37)

        def on_in(sock, _addr):
            with sock:
                sock.settimeout(15.0)
                while True:
                    chunk = sock.recv(8192)
                    if not chunk:
                        break
                    received.extend(chunk)
                sock.sendall(b"UTP-DONE")
            done.set()

        # Route client through a 8% packet-loss + packet-reordering UDP socket!
        lossy_sock = _MockConeNatSocket(drop_rate=0.08, reorder=True)
        server = UtpEndpoint(("127.0.0.1", 0), on_incoming=on_in, enable_ipv6=False)
        client = UtpEndpoint(("127.0.0.1", 0), udp_socket=lossy_sock, enable_ipv6=False)
        try:
            with client.connect("127.0.0.1", server.port, timeout=10.0) as sock:
                sock.settimeout(20.0)
                sock.sendall(payload)
                sock.shutdown(socket.SHUT_WR)
                ack = b""
                while len(ack) < 8:
                    chunk = sock.recv(64)
                    if not chunk:
                        break
                    ack += chunk
            self.assertTrue(done.wait(timeout=15.0))
            self.assertEqual(ack, b"UTP-DONE")
            self.assertEqual(bytes(received), payload)
        finally:
            client.close()
            server.close()

    def test_daemon_pure_utp_sync_without_tcp(self):
        key = StandardKey.generate(version=2)
        dir_a = self.root / "utp_a"
        dir_b = self.root / "utp_b"
        dir_a.mkdir()
        dir_b.mkdir()
        payload_ab = hashlib.shake_256(b"utp-a-to-b").digest(512 * 1024 + 13)
        payload_ba = hashlib.shake_256(b"utp-b-to-a").digest(128 * 1024 + 7)
        (dir_a / "from_a.bin").write_bytes(payload_ab)

        store_a = Store(self.root / "utp_state_a")
        store_b = Store(self.root / "utp_state_b")
        node_a = Node(store_a, {
            "listening_address": "127.0.0.1",
            "lan_discovery": False,
            "tunnel_protocols": "utp",
            "folder_rescan_interval": 0.5,
            "directory_root": str(self.root),
        })
        node_b = Node(store_b, {
            "listening_address": "127.0.0.1",
            "lan_discovery": False,
            "tunnel_protocols": "utp",
            "folder_rescan_interval": 0.5,
            "directory_root": str(self.root),
        })
        try:
            node_a.start()
            node_b.start()
            node_a.add_folder(str(dir_a), key, force=True, searchlan=False)
            folder_b = node_b.add_folder(
                str(dir_b), key, force=True, searchlan=False,
                hosts=[f"127.0.0.1:{node_a.udp_port}"],
            )
            eventually(
                lambda: (dir_b / "from_a.bin").is_file()
                and (dir_b / "from_a.bin").read_bytes() == payload_ab,
                timeout=20,
            )
            def reports_utp_peer():
                with folder_b.lock:
                    record = folder_b.peers.get(f"utp:127.0.0.1:{node_a.udp_port}", {})
                    return record.get("transport") == "utp" and record.get("online")

            eventually(reports_utp_peer, timeout=10)

            (dir_b / "from_b.bin").write_bytes(payload_ba)
            eventually(
                lambda: (dir_a / "from_b.bin").is_file()
                and (dir_a / "from_b.bin").read_bytes() == payload_ba,
                timeout=20,
            )
        finally:
            node_a.close()
            node_b.close()
            store_a.close()
            store_b.close()

    def test_dual_cone_nat_udp_hole_punching_via_utp_tracker_without_relay(self):
        with HubServer(conf_address=None, public_host="127.0.0.1") as hub:
            key = StandardKey.generate(version=2)
            dir_a = self.root / "nat_a"
            dir_b = self.root / "nat_b"
            dir_a.mkdir()
            dir_b.mkdir()
            payload = hashlib.shake_256(b"punched-through-dual-cone-nat").digest(256 * 1024 + 19)
            (dir_a / "punched.bin").write_bytes(payload)

            # Both nodes sit behind separate Port-Restricted Cone NATs and have unreachable TCP ports.
            with socket.socket() as unused:
                unused.bind(("127.0.0.1", 0))
                dead_tcp_port = unused.getsockname()[1]

            nat_a = _MockConeNatSocket()
            nat_b = _MockConeNatSocket()
            # Verify unsolicited packets directly to NAT-A WAN port are truly dropped!
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.sendto(b"unsolicited-attack", nat_a.wan_addr)
            eventually(lambda: nat_a.dropped_unsolicited >= 1, timeout=5)

            store_a = Store(self.root / "nat_state_a")
            store_b = Store(self.root / "nat_state_b")
            node_a = Node(
                store_a,
                {
                    "listening_address": "127.0.0.1",
                    "lan_discovery": False,
                    "trackers": [f"127.0.0.1:{hub.tracker.port}"],
                    "relays": [f"127.0.0.1:{hub.relay.port}"],
                    "tracker_protocols": "utp",
                    "tunnel_protocols": "tcp;utp;relay",
                    "folder_rescan_interval": 0.5,
                    "relay_fallback_delay": 5.0,
                    "directory_root": str(self.root),
                },
                utp_socket=nat_a,
            )
            node_b = Node(
                store_b,
                {
                    "listening_address": "127.0.0.1",
                    "lan_discovery": False,
                    "trackers": [f"127.0.0.1:{hub.tracker.port}"],
                    "relays": [f"127.0.0.1:{hub.relay.port}"],
                    "tracker_protocols": "utp",
                    "tunnel_protocols": "tcp;utp;relay",
                    "folder_rescan_interval": 0.5,
                    "relay_fallback_delay": 5.0,
                    "directory_root": str(self.root),
                },
                utp_socket=nat_b,
            )
            # Block direct TCP completely (dead port) so ONLY UDP hole punching via NAT WAN ports can work!
            for node in (node_a, node_b):
                assert node.tracker is not None
                node.tracker.listen_port = dead_tcp_port
                node.tracker.local_addr_provider = lambda p=dead_tcp_port: ("127.0.0.1", p)
            try:
                node_a.start()
                node_b.start()
                folder_a = node_a.add_folder(str(dir_a), key, force=True, searchlan=False, usetracker=True, relay=True)
                folder_b = node_b.add_folder(str(dir_b), key, force=True, searchlan=False, usetracker=True, relay=True)

                eventually(
                    lambda: (dir_b / "punched.bin").is_file()
                    and (dir_b / "punched.bin").read_bytes() == payload,
                    timeout=20,
                )
                # Confirm ZERO Relay OP_DATA frames were used: traffic punched directly through both Cone NATs!
                relay_data_frames = [f for f in hub.relay.observed_frames if f[0] == OP_DATA]
                self.assertEqual(relay_data_frames, [])
                self.assertGreater(nat_a.forwarded_in, 50)
                self.assertGreater(nat_b.forwarded_in, 50)

                # Confirm bidirectional sync works through the punched NAT pinholes!
                reply_data = b"bidirectional reply straight through dual cone NATs!"
                (dir_b / "reply_nat.txt").write_bytes(reply_data)
                eventually(
                    lambda: (dir_a / "reply_nat.txt").is_file()
                    and (dir_a / "reply_nat.txt").read_bytes() == reply_data,
                    timeout=15,
                )
                self.assertEqual([f for f in hub.relay.observed_frames if f[0] == OP_DATA], [])
                with folder_a.lock, folder_b.lock:
                    utp_seen = any(
                        peer.get("transport") == "utp"
                        for peer in (*folder_a.peers.values(), *folder_b.peers.values())
                    )
                self.assertTrue(utp_seen, f"Expected uTP transport record: A={folder_a.peers!r} B={folder_b.peers!r}")
            finally:
                node_a.close()
                node_b.close()
                store_a.close()
                store_b.close()


if __name__ == "__main__":
    unittest.main()
