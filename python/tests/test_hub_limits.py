# SPDX-License-Identifier: MPL-2.0

import socket
import threading
import time
import unittest
from ipaddress import ip_address
from threading import Event

from rustle_sync.codec import decode, encode
from rustle_sync.hub import HubServer
from rustle_sync.hub_io import ConnectionBudget, Output, records
from rustle_sync.relay import (
    MAX_RELAY_ROUTES_PER_IP, MAX_RELAY_ROUTES_PER_PEER, OP_ACCEPT, OP_CLOSE, OP_CONNECT,
    OP_DATA, OP_REGISTER, RELAY_ROUTE_TTL, RelayServer, _RouteBook, pack_relay_frame,
    read_relay_frame,
)
from rustle_sync.tracker import (
    MAX_LOCAL_ADDRESSES, MAX_TRACKER_PEERS, TrackerServer, UDP_TRACKER_PREFIX,
    _datagram_response_limit, _normalize_local_addresses, _tracker_datagram,
    encode_compact_addr, read_tracker_message, send_tracker_message,
)


def eventually(predicate, *, timeout=5.0, interval=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError("Condition did not become true before timeout")


def start_relay():
    server = RelayServer(("127.0.0.1", 0))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def start_tracker(*, enable_utp=False, peer_ttl=600.0):
    server = TrackerServer(("127.0.0.1", 0), enable_utp=enable_utp, peer_ttl=peer_ttl)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def connect_relay(port, peer_id):
    sock = socket.create_connection(("127.0.0.1", port), timeout=3)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.sendall(pack_relay_frame(OP_REGISTER, peer_id, 0))
    sock.settimeout(2)
    return sock


class HubBookkeepingTests(unittest.TestCase):
    def test_failed_later_hub_bind_releases_earlier_tracker_tcp_and_udp(self):
        # Relay's bind fails after the actual Tracker has allocated TCP and
        # its uTP/UDP listener. A failed Hub constructor must release both.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as relay:
            relay.bind(("127.0.0.1", 0))
            relay.listen()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserve_tcp:
                reserve_tcp.bind(("127.0.0.1", 0))
                tracker = reserve_tcp.getsockname()
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve_udp:
                    reserve_udp.bind(tracker)
            with self.assertRaises(OSError):
                HubServer(tracker_address=tracker, relay_address=relay.getsockname(), conf_address=None)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reclaimed_tcp:
                reclaimed_tcp.bind(tracker)
                reclaimed_tcp.listen()
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reclaimed_udp:
                    reclaimed_udp.bind(tracker)
                    self.assertEqual(reclaimed_tcp.getsockname(), reclaimed_udp.getsockname())

    def test_connection_budget_reuses_released_capacity(self):
        budget = ConnectionBudget(2, 1)
        self.assertTrue(budget.acquire("127.0.0.1"))
        self.assertTrue(budget.acquire("::1"))
        budget.release("127.0.0.1")
        self.assertTrue(budget.acquire("::ffff:127.0.0.1"))
        budget.release("127.0.0.1")
        budget.release("::1")

    def test_route_book_releases_expired_and_closed_entries(self):
        left, right = bytes(20), bytes([1]) * 20
        route = left, right, 7
        ips = ip_address("127.0.0.1"), ip_address("127.0.0.1")
        routes = _RouteBook()
        self.assertTrue(routes.add(route, left, 0, ips))
        self.assertEqual(routes.expired(0), [])
        self.assertEqual(routes.expired(RELAY_ROUTE_TTL), [route])
        self.assertTrue(routes.remove(route))
        self.assertEqual(routes.counts, {})
        self.assertEqual(routes.ip_counts, {})
        self.assertTrue(routes.add(route, left, RELAY_ROUTE_TTL, ips))
        self.assertTrue(routes.accept(route, left, RELAY_ROUTE_TTL))
        self.assertEqual(routes.expired(RELAY_ROUTE_TTL * 2), [])
        self.assertTrue(routes.remove(route))
        self.assertEqual(routes.counts, {})
        self.assertEqual(routes.ip_counts, {})

    def test_route_book_enforces_per_peer_and_per_ip_quotas(self):
        left = bytes([1]) * 20
        ip = ip_address("127.0.0.1")
        routes = _RouteBook()
        for index in range(MAX_RELAY_ROUTES_PER_PEER):
            right = bytes([2, index // 256, index % 256]) + bytes(17)
            self.assertTrue(routes.add((left, right, index), left, 0, (ip, ip)))
        self.assertFalse(routes.add((left, bytes([9]) * 20, 999), left, 0, (ip, ip)))

        routes = _RouteBook()
        for index in range(MAX_RELAY_ROUTES_PER_IP):
            first = bytes([3, index // 256, index % 256]) + bytes(17)
            second = bytes([4, index // 256, index % 256]) + bytes(17)
            self.assertTrue(routes.add((first, second, index), first, 0, (ip, ip)))
        self.assertFalse(routes.add((bytes([8]) * 20, bytes([7]) * 20, 1), bytes([8]) * 20, 0, (ip, ip)))
        self.assertEqual(routes.ip_counts[ip], MAX_RELAY_ROUTES_PER_IP)

    def test_fragmented_normal_records_preserve_order(self):
        class Fragments:
            def __init__(self):
                self.parts = iter((b"\x04p", None, b"on", None, b"g\x02ok", b""))

            def recv(self, _):
                part = next(self.parts)
                if part is None:
                    raise TimeoutError()
                return part

        output = type("Status", (), {"closed": Event()})()
        self.assertEqual(list(records(Fragments(), Event(), output, 1, lambda b: b[0] + 1)),
                         [b"\x04pong", b"\x02ok"])

    def test_write_error_closes_output(self):
        left, right = socket.socketpair()
        output = Output(left, 4)
        right.close()
        try:
            eventually(lambda: output.send(b"payload") is False, timeout=2)
            self.assertTrue(output.closed.is_set())
        finally:
            output.close()
            left.close()

    def test_normal_compact_addresses_and_datagram_size(self):
        compact = b"\x7f\x00\x00\x01\x10\xe1"
        self.assertEqual(_normalize_local_addresses({b"la": compact, b"la_list": encode([compact])}),
                         (compact, encode([compact])))
        peers = [{b"p": bytes([i]) * 20} for i in range(1, 9)]
        packet = _tracker_datagram({b"m": b"peers", b"peers": peers}, 90)
        self.assertLessEqual(len(packet), 90)
        result = decode(packet[len(UDP_TRACKER_PREFIX):])
        self.assertEqual(result[b"peers"], peers[:2])

    def test_invalid_local_addresses_are_dropped(self):
        self.assertEqual(_normalize_local_addresses({b"la": b"x" * 40}), (None, None))
        self.assertEqual(_normalize_local_addresses({b"la": b"12345"}), (None, None))
        too_many = encode([encode_compact_addr("127.0.0.1", 4000 + i) for i in range(MAX_LOCAL_ADDRESSES + 1)])
        self.assertEqual(_normalize_local_addresses({b"la_list": too_many})[1], None)
        mixed = encode([encode_compact_addr("127.0.0.1", 4000), b"bad"])
        self.assertEqual(_normalize_local_addresses({b"la_list": mixed})[1], None)
        for length in (4, 6, 16, 18):
            self.assertEqual(_normalize_local_addresses({b"la": bytes([1]) * length})[0], bytes([1]) * length)

    def test_datagram_reply_stays_within_budget_for_many_large_peers(self):
        local = encode_compact_addr("192.0.2.10", 4321)
        addresses = encode([encode_compact_addr("192.0.2.10", 4000 + i) for i in range(MAX_LOCAL_ADDRESSES)])
        peers = [{b"p": bytes([i]) * 20, b"la": local, b"la_list": addresses} for i in range(1, MAX_TRACKER_PEERS + 1)]
        started = time.monotonic()
        packet = _tracker_datagram({b"m": b"peers", b"share": b"s" * 20, b"peers": peers},
                                   _datagram_response_limit(2048))
        self.assertLess(time.monotonic() - started, 0.2)
        self.assertLessEqual(len(packet), 4096)
        selected = decode(packet[len(UDP_TRACKER_PREFIX):])[b"peers"]
        self.assertTrue(selected)
        self.assertLess(len(selected), MAX_TRACKER_PEERS)
        self.assertTrue(all(peer[b"la_list"] == addresses for peer in selected))


class HubServerRegressionTests(unittest.TestCase):
    def test_active_register_cannot_hijack_peer_or_inherit_routes(self):
        server = start_relay()
        victim, other = b"V" * 20, b"B" * 20
        victim_sock = connect_relay(server.port, victim)
        other_sock = connect_relay(server.port, other)
        try:
            eventually(lambda: victim in server._peers and other in server._peers)
            other_sock.sendall(pack_relay_frame(OP_CONNECT, victim, 7))
            incoming = read_relay_frame(victim_sock)
            self.assertEqual((incoming.opcode, incoming.peer_id, incoming.conn_id), (OP_CONNECT, other, 7))
            victim_sock.sendall(pack_relay_frame(OP_ACCEPT, other, 7))
            accepted = read_relay_frame(other_sock)
            self.assertEqual((accepted.opcode, accepted.conn_id), (OP_ACCEPT, 7))

            attacker = socket.create_connection(("127.0.0.1", server.port), timeout=3)
            attacker.sendall(pack_relay_frame(OP_REGISTER, victim, 0))
            attacker.settimeout(1)
            with self.assertRaises((EOFError, OSError, TimeoutError)):
                read_relay_frame(attacker)
            attacker.close()

            other_sock.sendall(pack_relay_frame(OP_DATA, victim, 7, b"still-here"))
            data = read_relay_frame(victim_sock)
            self.assertEqual(data.payload, b"still-here")
            self.assertIn(victim, server._peers)
            self.assertEqual(len(server._routes.entries), 1)
            self.assertEqual(server._observed_frames.maxlen, 4096)
        finally:
            victim_sock.close()
            other_sock.close()
            server.shutdown()
            server.server_close()

    def test_replacing_a_dead_registration_tears_down_old_routes(self):
        server = start_relay()
        victim, other = b"V" * 20, b"B" * 20
        victim_sock = connect_relay(server.port, victim)
        other_sock = connect_relay(server.port, other)
        try:
            eventually(lambda: victim in server._peers and other in server._peers)
            other_sock.sendall(pack_relay_frame(OP_CONNECT, victim, 9))
            read_relay_frame(victim_sock)
            victim_sock.sendall(pack_relay_frame(OP_ACCEPT, other, 9))
            read_relay_frame(other_sock)
            victim_sock.close()
            eventually(lambda: victim not in server._peers)
            closed = read_relay_frame(other_sock)
            self.assertEqual((closed.opcode, closed.peer_id, closed.conn_id), (OP_CLOSE, victim, 9))
            self.assertFalse(server._routes.entries)

            replacement = connect_relay(server.port, victim)
            eventually(lambda: victim in server._peers)
            other_sock.sendall(pack_relay_frame(OP_DATA, victim, 9, b"stale"))
            reply = read_relay_frame(other_sock)
            self.assertEqual((reply.opcode, reply.conn_id), (OP_CLOSE, 9))
            replacement.settimeout(0.3)
            with self.assertRaises((TimeoutError, OSError)):
                read_relay_frame(replacement)
            replacement.close()
        finally:
            other_sock.close()
            server.shutdown()
            server.server_close()

    def test_half_open_connect_expires_and_releases_quota(self):
        server = start_relay()
        left, right = b"L" * 20, b"R" * 20
        left_sock = connect_relay(server.port, left)
        right_sock = connect_relay(server.port, right)
        try:
            eventually(lambda: left in server._peers and right in server._peers)
            left_sock.sendall(pack_relay_frame(OP_CONNECT, right, 3))
            incoming = read_relay_frame(right_sock)
            self.assertEqual(incoming.opcode, OP_CONNECT)
            eventually(lambda: len(server._routes.entries) == 1)
            time.sleep(RELAY_ROUTE_TTL + 0.4)
            eventually(lambda: not server._routes.entries)
            self.assertEqual(read_relay_frame(left_sock).opcode, OP_CLOSE)
            self.assertEqual(read_relay_frame(right_sock).opcode, OP_CLOSE)
            left_sock.sendall(pack_relay_frame(OP_CONNECT, right, 4))
            eventually(lambda: len(server._routes.entries) == 1)
        finally:
            left_sock.close()
            right_sock.close()
            server.shutdown()
            server.server_close()

    def test_write_error_closes_the_affected_relay_connection(self):
        server = start_relay()
        left, right = b"L" * 20, b"R" * 20
        left_sock = connect_relay(server.port, left)
        right_sock = connect_relay(server.port, right)
        try:
            eventually(lambda: left in server._peers and right in server._peers)
            left_sock.sendall(pack_relay_frame(OP_CONNECT, right, 5))
            eventually(lambda: len(server._routes.entries) == 1)
            right_sock.close()
            eventually(lambda: right not in server._peers)
            left_sock.sendall(pack_relay_frame(OP_DATA, right, 5, b"after-close"))
            closed = read_relay_frame(left_sock)
            self.assertEqual((closed.opcode, closed.conn_id), (OP_CLOSE, 5))
        finally:
            left_sock.close()
            server.shutdown()
            server.server_close()

    def test_relay_and_tracker_preserve_partial_reads_across_timeouts(self):
        relay = start_relay()
        tracker = start_tracker()
        try:
            relay_sock = socket.create_connection(("127.0.0.1", relay.port), timeout=3)
            frame = pack_relay_frame(OP_REGISTER, b"R" * 20, 0)
            relay_sock.sendall(frame[:10])
            time.sleep(relay.client_timeout + 0.4)
            relay_sock.sendall(frame[10:])
            eventually(lambda: b"R" * 20 in relay._peers)
            relay_sock.close()

            tracker_sock = socket.create_connection(("127.0.0.1", tracker.port), timeout=3)
            body = encode({b"m": b"get_peers", b"peer": b"P" * 20, b"share": b"S" * 20})
            packet = len(body).to_bytes(4, "big") + body
            tracker_sock.sendall(packet[:2])
            time.sleep(tracker.client_timeout + 0.4)
            tracker_sock.sendall(packet[2:])
            tracker_sock.settimeout(3)
            reply = read_tracker_message(tracker_sock)
            self.assertEqual(reply[b"m"], b"peers")
            tracker_sock.close()
        finally:
            relay.shutdown()
            relay.server_close()
            tracker.shutdown()
            tracker.server_close()

    def test_tracker_drops_invalid_local_addresses_and_bounds_debug_state(self):
        tracker = start_tracker(peer_ttl=0.05)
        share = b"S" * 20
        try:
            first = socket.create_connection(("127.0.0.1", tracker.port), timeout=3)
            send_tracker_message(first, {
                b"m": b"get_peers", b"peer": b"1" * 20, b"share": share, b"lp": 4000,
                b"la": b"x" * 40, b"la_list": encode([b"y" * 30]),
            })
            self.assertEqual(read_tracker_message(first)[b"peers"], [])
            first.close()

            second = socket.create_connection(("127.0.0.1", tracker.port), timeout=3)
            send_tracker_message(second, {
                b"m": b"get_peers", b"peer": b"2" * 20, b"share": share, b"lp": 4001,
            })
            peers = read_tracker_message(second)[b"peers"]
            self.assertEqual(len(peers), 1)
            self.assertNotIn(b"la", peers[0])
            self.assertNotIn(b"la_list", peers[0])
            second.close()

            self.assertEqual(tracker._received_requests.maxlen, 4096)
            self.assertLessEqual(len(tracker.received_requests), 4096)
            time.sleep(1.2)
            self.assertNotIn(share, tracker._shares)
        finally:
            tracker.shutdown()
            tracker.server_close()

    def test_udp_tracker_reply_stays_within_byte_budget(self):
        tracker = start_tracker(enable_utp=True)
        share = b"U" * 20
        local = encode_compact_addr("127.0.0.1", 4321)
        addresses = encode([encode_compact_addr("127.0.0.1", 4000 + i) for i in range(MAX_LOCAL_ADDRESSES)])
        sockets = []
        try:
            self.assertIsNotNone(tracker.utp)
            for index in range(12):
                sock = socket.create_connection(("127.0.0.1", tracker.port), timeout=3)
                send_tracker_message(sock, {
                    b"m": b"get_peers", b"peer": bytes([index + 1]) * 20, b"share": share,
                    b"lp": 4000 + index, b"la": local, b"la_list": addresses,
                })
                read_tracker_message(sock)
                sockets.append(sock)
            request = encode({
                b"m": b"get_peers", b"peer": b"Q" * 20, b"share": share, b"lp": 4999,
            })
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.settimeout(2)
            started = time.monotonic()
            udp.sendto(UDP_TRACKER_PREFIX + request, ("127.0.0.1", tracker.port))
            packet, _ = udp.recvfrom(65535)
            self.assertLess(time.monotonic() - started, 0.5)
            self.assertLessEqual(len(packet), _datagram_response_limit(len(UDP_TRACKER_PREFIX) + len(request)))
            reply = decode(packet[len(UDP_TRACKER_PREFIX):])
            self.assertEqual(reply[b"m"], b"peers")
            self.assertTrue(reply[b"peers"])
            udp.close()
        finally:
            for sock in sockets:
                sock.close()
            tracker.shutdown()
            tracker.server_close()
