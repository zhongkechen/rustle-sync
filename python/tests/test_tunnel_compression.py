# SPDX-License-Identifier: MPL-2.0

"""Tests for 0x06 outer tunnel stream compression (TunnelCompressor)."""

import hashlib
from ipaddress import IPv4Address
import json
from pathlib import Path
import socket
import tempfile
from threading import Thread
import time
import unittest
from urllib.request import urlopen
import zlib

from rustle_sync.codec import pack, uint
from rustle_sync.daemon import Node
from rustle_sync.http_api import ManagementServer
from rustle_sync.protocol import SocketWire, StandardKey, Tunnel
from rustle_sync.store import Store


def eventually(predicate, *, timeout=20.0, interval=0.1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError("Condition was not satisfied before timeout")


class _CaptureWire:
    """In-memory wire capturing exact post-SRP encrypted or pre-encryption bytes for 0x06 inspection."""

    def __init__(self, sock):
        self.inner = SocketWire(sock, timeout=10)
        self.sock = sock
        self.written = bytearray()

    def read(self, size):
        return self.inner.read(size)

    def write(self, data):
        self.written.extend(data)
        self.inner.write(data)


class TunnelCompressionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def _make_tunnel_pair(self, *, client_compress=True, server_compress=False, server_allow_rx=True, delay_size=4096):
        key = StandardKey.generate(version=2)
        s_client, s_server = socket.socketpair()
        server_box = {}
        err_box = {}

        def accept_side():
            try:
                wire = SocketWire(s_server, timeout=10)
                server_box["tunnel"] = Tunnel.accept(
                    wire, lambda share: key.password if share == key.share else None,
                    b"S" * 20,
                    compress_stream=server_compress,
                    compress_delay_size=delay_size,
                    allow_compressed_rx=server_allow_rx,
                )
            except Exception as exc:
                err_box["err"] = exc

        t = Thread(target=accept_side, daemon=True)
        t.start()
        c_wire = _CaptureWire(s_client)
        c_tunnel = Tunnel(
            c_wire, IPv4Address("127.0.0.1"), 36481, key.password, b"C" * 20,
            verbose=False,
            compress_stream=client_compress,
            compress_delay_size=delay_size,
        )
        t.join(timeout=5)
        if "err" in err_box:
            raise err_box["err"]
        return s_client, s_server, c_tunnel, server_box["tunnel"]

    def test_0x06_wire_layout_coalescing_split_frames_and_guards(self):
        s_c, s_s, c_tun, s_tun = self._make_tunnel_pair(client_compress=True, delay_size=4096)
        try:
            ch = b"\x01\x02\x03\x04"
            payload1 = b"AAAA-compressible-block-" * 100
            payload2 = b"BBBB-compressible-block-" * 100

            # Enqueue two 0x03 frames (2400B + 2400B > 4096B delay_size -> coalesced into one 0x06 frame!)
            c_tun.mux(3, ch, payload1)
            self.assertEqual(c_tun.compressed_tx_frames, 0)  # buffered below threshold
            c_tun.mux(3, ch, payload2)
            self.assertEqual(c_tun.compressed_tx_frames, 1)  # flushed as a single 0x06 frame
            self.assertLess(c_tun.compressed_tx_wire_bytes, c_tun.compressed_tx_raw_bytes // 5)

            op1, ch1, rx1 = s_tun.read_frame()
            self.assertTrue(s_tun.has_buffered_rx())  # second inner frame already decompressed in rx buffer!
            op2, ch2, rx2 = s_tun.read_frame()
            self.assertFalse(s_tun.has_buffered_rx())
            self.assertEqual((op1, ch1, rx1), (3, ch, payload1))
            self.assertEqual((op2, ch2, rx2), (3, ch, payload2))
            self.assertEqual(s_tun.compressed_rx_frames, 1)

            # Incompressible random payload must skip 0x06 wrapping so it doesn't expand wire traffic.
            prev_tx = c_tun.compressed_tx_frames
            incompressible = hashlib.shake_256(b"random-incompressible").digest(6000)
            c_tun.mux(3, ch, incompressible)
            c_tun.flush_compressed()
            self.assertEqual(c_tun.compressed_tx_frames, prev_tx)
            op3, ch3, rx3 = s_tun.read_frame()
            self.assertEqual((op3, ch3, rx3), (3, ch, incompressible))

            # Split a single inner 0x03 frame across TWO consecutive 0x06 frames (exact boundary stress test).
            inner_payload = b"SPLIT-ACROSS-0x06-" * 40
            raw_inner = b"\x02" + pack(10 + len(inner_payload)) + b"\x03" + ch + inner_payload
            part_a = zlib.compress(raw_inner[:7])   # splits right inside the 10-byte inner header!
            part_b = zlib.compress(raw_inner[7:])
            c_tun.send(b"\x02" + pack(10 + len(part_a)) + b"\x06" + bytes(4) + part_a)
            c_tun.send(b"\x02" + pack(10 + len(part_b)) + b"\x06" + bytes(4) + part_b)
            op4, ch4, rx4 = s_tun.read_frame()
            self.assertEqual((op4, ch4, rx4), (3, ch, inner_payload))

            # Nested 0x06 inside 0x06 must be rejected.
            nested_inner = b"\x02" + pack(10 + 4) + b"\x06" + bytes(4) + b"abcd"
            nested_outer = zlib.compress(nested_inner)
            c_tun.send(b"\x02" + pack(10 + len(nested_outer)) + b"\x06" + bytes(4) + nested_outer)
            with self.assertRaises(ValueError):
                s_tun.read_frame()
        finally:
            s_c.close()
            s_s.close()

    def test_idle_heartbeat_yields_without_consuming_next_frame_or_resetting_limit(self):
        s_c, s_s, sender, receiver = self._make_tunnel_pair()
        try:
            channel = b"test"
            sender.ping()
            sender.mux(3, channel, b"next")
            sender.flush_compressed()
            self.assertEqual(receiver.read_frame(yield_heartbeat=True), (5, bytes(4), b""))
            self.assertEqual(receiver.read_frame(), (3, channel, b"next"))
            sender.ping()
            sender.mux(3, channel, b"active")
            sender.flush_compressed()
            self.assertEqual(receiver.read_frame(), (3, channel, b"active"))

            # A heartbeat between two compressed fragments is not part of
            # the inner frame and must not corrupt its bytes.
            payload = b"fragmented" * 80
            inner = b"\x02" + pack(10 + len(payload)) + b"\x03" + channel + payload
            def compressed(part):
                data = zlib.compress(part)
                sender.send(b"\x02" + pack(10 + len(data)) + b"\x06" + bytes(4) + data)
            compressed(inner[:7])
            sender.ping()
            compressed(inner[7:])
            self.assertEqual(receiver.read_frame(yield_heartbeat=True), (3, channel, payload))

            for _ in range(63):
                sender.ping()
                self.assertEqual(receiver.read_frame(yield_heartbeat=True)[0], 5)
            sender.ping()
            with self.assertRaisesRegex(ValueError, "Too many consecutive tunnel heartbeats"):
                receiver.read_frame(yield_heartbeat=True)
        finally:
            s_c.close()
            s_s.close()

    def test_0x06_rejected_when_allow_compressed_rx_is_false(self):
        s_c, s_s, c_tun, s_tun = self._make_tunnel_pair(client_compress=True, server_allow_rx=False, delay_size=512)
        try:
            c_tun.mux(3, b"\x01\x01\x01\x01", b"Z" * 1024)
            c_tun.flush_compressed()
            with self.assertRaises(ValueError):
                s_tun.read_frame()
        finally:
            s_c.close()
            s_s.close()

    def test_daemon_bidirectional_sync_with_tunnel_compression_over_tcp_and_utp(self):
        for proto in ("tcp", "utp"):
            with self.subTest(transport=proto):
                key = StandardKey.generate(version=2)
                dir_a = self.root / f"comp_{proto}_a"
                dir_b = self.root / f"comp_{proto}_b"
                dir_a.mkdir()
                dir_b.mkdir()

                # 2 MiB highly compressible structured log + 256 KiB random incompressible binary
                compressible = (b"2026-12-08 INFO rustle-sync tunnel_compress_stream 0x06 zlib frame test line\n" * 30000)
                random_bin = hashlib.shake_256(f"rand-{proto}".encode()).digest(256 * 1024 + 17)
                (dir_a / "logs.txt").write_bytes(compressible)
                (dir_a / "random.bin").write_bytes(random_bin)

                store_a = Store(self.root / f"comp_state_{proto}_a")
                store_b = Store(self.root / f"comp_state_{proto}_b")
                node_a = Node(store_a, {
                    "listening_address": "127.0.0.1",
                    "lan_discovery": False,
                    "tunnel_protocols": proto,
                    "tunnel_compress_stream": True,
                    "tunnel_compress_delay_size": 32768,
                    "tunnel_compress_delay_time": 10000,
                    "folder_rescan_interval": 0.5,
                    "directory_root": str(self.root),
                })
                node_b = Node(store_b, {
                    "listening_address": "127.0.0.1",
                    "lan_discovery": False,
                    "tunnel_protocols": proto,
                    "tunnel_compress_stream": True,
                    "tunnel_compress_delay_size": 32768,
                    "tunnel_compress_delay_time": 10000,
                    "folder_rescan_interval": 0.5,
                    "directory_root": str(self.root),
                })
                try:
                    node_a.start()
                    node_b.start()
                    node_a.add_folder(str(dir_a), key, force=True, searchlan=False)
                    target_port = node_a.udp_port if proto == "utp" else node_a.peer_port
                    node_b.add_folder(
                        str(dir_b), key, force=True, searchlan=False,
                        hosts=[f"127.0.0.1:{target_port}"],
                    )
                    eventually(
                        lambda: (dir_b / "logs.txt").is_file()
                        and (dir_b / "logs.txt").read_bytes() == compressible
                        and (dir_b / "random.bin").is_file()
                        and (dir_b / "random.bin").read_bytes() == random_bin,
                        timeout=25,
                    )

                    # Bidirectional compressed sync B -> A
                    reply_text = (b"reply-compressible-payload-from-node-b\n" * 10000)
                    (dir_b / "reply_logs.txt").write_bytes(reply_text)
                    eventually(
                        lambda: (dir_a / "reply_logs.txt").is_file()
                        and (dir_a / "reply_logs.txt").read_bytes() == reply_text,
                        timeout=25,
                    )
                finally:
                    node_a.close()
                    node_b.close()
                    store_a.close()
                    store_b.close()

                # Verify real 0x06 frames were transmitted & compressed wire size is <10% of raw size!
                total_tx_frames = node_a.compression_stats["tx_frames"] + node_b.compression_stats["tx_frames"]
                total_rx_frames = node_a.compression_stats["rx_frames"] + node_b.compression_stats["rx_frames"]
                total_raw = node_a.compression_stats["tx_raw_bytes"] + node_b.compression_stats["tx_raw_bytes"]
                total_wire = node_a.compression_stats["tx_wire_bytes"] + node_b.compression_stats["tx_wire_bytes"]
                self.assertGreater(total_tx_frames, 0)
                self.assertGreater(total_rx_frames, 0)
                self.assertGreater(total_raw, 1_500_000)
                self.assertLess(total_wire, total_raw * 0.10)

    def test_asymmetric_compression_and_client_settings_exposure(self):
        key = StandardKey.generate(version=2)
        dir_a = self.root / "asym_a"
        dir_b = self.root / "asym_b"
        dir_a.mkdir()
        dir_b.mkdir()
        text_data = b"asymmetric tunnel compression check\n" * 5000
        (dir_a / "asym.txt").write_bytes(text_data)

        store_a = Store(self.root / "asym_state_a")
        store_b = Store(self.root / "asym_state_b")
        node_a = Node(store_a, {
            "listening_address": "127.0.0.1",
            "lan_discovery": False,
            "tunnel_compress_stream": True,
            "tunnel_compress_delay_size": 16384,
            "tunnel_compress_delay_time": 5000,
            "folder_rescan_interval": 0.5,
            "directory_root": str(self.root),
        })
        node_b = Node(store_b, {
            "listening_address": "127.0.0.1",
            "lan_discovery": False,
            "tunnel_compress_stream": False,  # default receiver still decompresses 0x06 transparently
            "folder_rescan_interval": 0.5,
            "directory_root": str(self.root),
        })
        try:
            node_a.start()
            node_b.start()
            node_a.add_folder(str(dir_a), key, force=True, searchlan=False)
            node_b.add_folder(
                str(dir_b), StandardKey(key.read_key), searchlan=False,
                hosts=[f"127.0.0.1:{node_a.peer_port}"],
            )
            eventually(
                lambda: (dir_b / "asym.txt").is_file()
                and (dir_b / "asym.txt").read_bytes() == text_data,
                timeout=15,
            )
            with ManagementServer(("127.0.0.1", 0), node_a, {}) as http:
                t = Thread(target=http.serve_forever, daemon=True)
                t.start()
                try:
                    with urlopen(f"http://127.0.0.1:{http.server_port}/api/v2/client/settings") as resp:
                        settings = json.loads(resp.read())["data"]
                    self.assertTrue(settings["tunnel_compress_stream"])
                    self.assertEqual(settings["tunnel_compress_delay_size"], 16384)
                    self.assertEqual(settings["tunnel_compress_delay_time"], 5000)
                finally:
                    http.shutdown()
                    t.join(timeout=5)
        finally:
            node_a.close()
            node_b.close()
            store_a.close()
            store_b.close()
        self.assertGreater(node_a.compression_stats["tx_frames"], 0)
        self.assertGreater(node_b.compression_stats["rx_frames"], 0)
        self.assertEqual(node_b.compression_stats["tx_frames"], 0)


if __name__ == "__main__":
    unittest.main()
