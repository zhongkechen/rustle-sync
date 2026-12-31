# SPDX-License-Identifier: MPL-2.0

"""Tests for TCP Tracker, TCP Relay, sync.conf hub, and daemon fallback integration."""

import hashlib
import json
import socket
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from rustle_sync.codec import sha
from rustle_sync.daemon import Node
from rustle_sync.hub import HubServer
from rustle_sync.protocol import StandardKey
from rustle_sync.relay import (
    OP_ACCEPT, OP_CLOSE, OP_CONNECT, OP_DATA, OP_REGISTER,
    RELAY_HEADER_SIZE, RelayPool, RelayServer, _RelayClientSession, pack_relay_frame, unpack_relay_frame,
)
from rustle_sync.store import Store
from rustle_sync.tracker import (
    ServiceEndpoint, TrackerClient, TrackerServer, decode_compact_addr, encode_compact_addr,
    fetch_sync_conf, parse_peers_response, parse_sync_conf, query_tracker_tcp,
    relay_selection_key, select_endpoint, send_tracker_message, read_tracker_message,
)


def eventually(predicate, *, timeout=20.0, interval=0.1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError("Condition did not become true before timeout")


class TrackerRelayUnitTests(unittest.TestCase):
    def test_tracker_datagram_budget_has_a_ceiling_but_no_floor(self):
        from rustle_sync.tracker import _datagram_response_limit

        self.assertEqual(_datagram_response_limit(0), 0)
        self.assertEqual(_datagram_response_limit(100), 400)
        self.assertEqual(_datagram_response_limit(2048), 4096)

    def test_tracker_address_change_policy_distinguishes_streams(self):
        from rustle_sync.tracker import _permits_registration

        first, second = "192.0.2.1", "192.0.2.2"
        self.assertTrue(_permits_registration(None, first, datagram=True))
        self.assertTrue(_permits_registration(first, first, datagram=True))
        self.assertFalse(_permits_registration(first, second, datagram=True))
        self.assertTrue(_permits_registration(first, second, datagram=False))

    def test_compact_addresses_and_endpoint_selection(self):
        self.assertEqual(decode_compact_addr(encode_compact_addr("192.0.2.10")), ("192.0.2.10", 0))
        self.assertEqual(decode_compact_addr(encode_compact_addr("192.0.2.10", 3838)), ("192.0.2.10", 3838))
        self.assertEqual(decode_compact_addr(encode_compact_addr("2001:db8::1")), ("2001:db8::1", 0))
        self.assertEqual(decode_compact_addr(encode_compact_addr("2001:db8::1", 3000)), ("2001:db8::1", 3000))

        relays = [
            ServiceEndpoint(addr="198.51.100.1:3001"),
            ServiceEndpoint(addr="198.51.100.2:3001"),
            ServiceEndpoint(addr="198.51.100.3:3001"),
            ServiceEndpoint(addr="198.51.100.4:3001"),
        ]
        peer_a = sha(b"peer-a")
        peer_b = sha(b"peer-b")
        # Both peers compute the exact same XOR key and converge on the same Relay endpoint.
        self.assertEqual(relay_selection_key(peer_a, peer_b), relay_selection_key(peer_b, peer_a))
        chosen_a = select_endpoint(relay_selection_key(peer_a, peer_b), relays, mode=0)
        chosen_b = select_endpoint(relay_selection_key(peer_b, peer_a), relays, mode=0)
        self.assertIsNotNone(chosen_a)
        self.assertEqual(chosen_a, chosen_b)

        chosen_m1 = select_endpoint(sha(b"share-key"), relays, mode=1)
        self.assertIn(chosen_m1, relays)

    def test_tracker_assignments_default_to_ha_and_explicit_lb_remains(self):
        endpoints = [ServiceEndpoint(addr=f"127.0.0.1:{port}") for port in range(3000, 3017)]
        share = b"k" * 20
        kwargs = {"shares_provider": lambda: [share], "on_peers": None, "trackers": endpoints}
        default = TrackerClient(b"p" * 20, 4000, **kwargs)
        self.assertEqual(list(default._desired_assignments([share])),
                         [ep.key for ep in endpoints[:16]])
        lb = TrackerClient(b"p" * 20, 4000, mode="lb", **kwargs)
        self.assertEqual(list(lb._desired_assignments([share])),
                         [select_endpoint(share, endpoints).key])

    def test_compact_external_candidates_are_validated_and_deduplicated(self):
        peer = b"p" * 20
        own = b"s" * 20
        ipv4 = encode_compact_addr("192.0.2.10", 4321)
        ipv6 = encode_compact_addr("2001:db8::1", 4322)
        _, peers = parse_peers_response({b"peers": [
            {b"p": peer, b"a": ipv4, b"la": ipv4},
            {b"p": peer, b"a": ipv6},
            {b"p": peer, b"a": b"bad"},
            {b"p": peer, b"a": encode_compact_addr("192.0.2.1")},
            {b"p": peer, b"a": encode_compact_addr("192.0.2.1", 0)},
            {b"p": peer, b"a": encode_compact_addr("224.0.0.1", 257)},
            {b"p": peer, b"a": encode_compact_addr("0.0.0.0", 257)},
            {b"p": own, b"a": ipv4},
        ]}, own)
        self.assertEqual([p.candidate_hosts for p in peers if p.candidate_hosts],
                         [("192.0.2.10:4321",), ("[2001:db8::1]:4322",)])
        self.assertTrue(all(p.peer_id == peer and not p.utp_addresses for p in peers))

    def test_sync_conf_parse_and_http_fetch(self):
        parsed = parse_sync_conf(json.dumps({
            "trackers": [{"addr": "127.0.0.1:3000", "addr6": "[::1]:3000"}],
            "relays": [{"addr": "127.0.0.1:3001"}],
            "refresh": 1800,
        }))
        self.assertEqual(parsed["trackers"][0].addr, "127.0.0.1:3000")
        self.assertEqual(parsed["trackers"][0].addr6, "[::1]:3000")
        self.assertEqual(parsed["relays"][0].addr, "127.0.0.1:3001")
        self.assertEqual(parsed["refresh"], 1800)

        with HubServer(public_host="127.0.0.1", refresh=120) as hub:
            fetched = fetch_sync_conf(hub.conf_url)
            self.assertEqual(fetched["trackers"][0].addr, f"127.0.0.1:{hub.tracker.port}")
            self.assertEqual(fetched["relays"][0].addr, f"127.0.0.1:{hub.relay.port}")
            self.assertEqual(fetched["refresh"], 120)

    def test_tracker_server_roundtrip_and_keepalive(self):
        with HubServer(relay_address=None, conf_address=None) as hub:
            share = sha(b"test-share")
            peer_a = sha(b"peer-a")
            peer_b = sha(b"peer-b")

            # Peer A registers with a keepalive frame before get_peers.
            with socket.create_connection(("127.0.0.1", hub.tracker.port), timeout=5) as sock:
                send_tracker_message(sock, None)
                send_tracker_message(sock, {
                    b"m": b"get_peers", b"pv": 2, b"peer": peer_a, b"share": share,
                    b"lp": 41234, b"la": encode_compact_addr("127.0.0.1", 41234),
                })
                reply_a = read_tracker_message(sock)
                ea_a, peers_a = parse_peers_response(reply_a, peer_a)
                self.assertIsNotNone(ea_a)
                self.assertEqual(peers_a, [])

            # Peer B queries and discovers Peer A.
            ea_b, peers_b = query_tracker_tcp(
                "127.0.0.1", hub.tracker.port, peer_b, share,
                listen_port=45678, local_addr=("127.0.0.1", 45678),
            )
            self.assertIsNotNone(ea_b)
            self.assertEqual(len(peers_b), 1)
            self.assertEqual(peers_b[0].peer_id, peer_a)
            self.assertIn("127.0.0.1:41234", peers_b[0].tcp_addresses)
            self.assertIn("127.0.0.1:41234", peers_b[0].local_addresses)

            # Live push: while Peer A stays connected, Peer C joins and Peer A receives unsolicited m=peers.
            peer_c = sha(b"peer-c")
            with socket.create_connection(("127.0.0.1", hub.tracker.port), timeout=5) as sock_a:
                sock_a.settimeout(5)
                send_tracker_message(sock_a, {
                    b"m": b"get_peers", b"pv": 2, b"peer": peer_a, b"share": share, b"lp": 41234,
                })
                _ = read_tracker_message(sock_a)
                query_tracker_tcp("127.0.0.1", hub.tracker.port, peer_c, share, listen_port=49999)
                pushed = read_tracker_message(sock_a)
                _, pushed_peers = parse_peers_response(pushed, peer_a)
                self.assertEqual([p.peer_id for p in pushed_peers], [peer_c])
                self.assertIn("127.0.0.1:49999", pushed_peers[0].tcp_addresses)

    def test_relay_frame_codec_and_multiplexed_data_transfer(self):
        pid = sha(b"relay-peer")
        raw = pack_relay_frame(OP_DATA, pid, 0x12345678, b"hello relay")
        self.assertEqual(len(raw), RELAY_HEADER_SIZE + 11)
        buf = bytearray(raw)
        frame = unpack_relay_frame(buf)
        self.assertEqual(buf, bytearray())
        self.assertEqual(frame.opcode, OP_DATA)
        self.assertEqual(frame.peer_id, pid)
        self.assertEqual(frame.conn_id, 0x12345678)
        self.assertEqual(frame.payload, b"hello relay")

        with HubServer(tracker_address=None, conf_address=None) as hub:
            relay_ep = f"127.0.0.1:{hub.relay.port}"
            peer_a = sha(b"relay-a")
            peer_b = sha(b"relay-b")
            received_payload = bytearray()
            done = []

            def on_incoming(sock, remote_id, ep):
                try:
                    self.assertEqual(remote_id, peer_a)
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        received_payload.extend(chunk)
                        if len(received_payload) >= 65536:
                            sock.sendall(b"ACK-OK")
                            break
                finally:
                    sock.close()
                    done.append(True)

            pool_b = RelayPool(peer_b, [relay_ep], on_incoming=on_incoming)
            pool_a = RelayPool(peer_a, [relay_ep])
            try:
                pool_b.register_all()
                eventually(lambda: peer_b in hub.relay._peers, timeout=5)

                # Offline peer gets cleanly rejected via OP_CLOSE.
                with self.assertRaises(ConnectionRefusedError):
                    pool_a.connect(sha(b"offline-peer"), timeout=5)

                sock, ep = pool_a.connect(peer_b, timeout=5)
                self.assertEqual(ep.addr, relay_ep)
                blob = hashlib.shake_256(b"relay-stream").digest(65536)
                with sock:
                    sock.sendall(blob)
                    sock.settimeout(5)
                    ack = sock.recv(16)
                self.assertEqual(ack, b"ACK-OK")
                eventually(lambda: bool(done), timeout=5)
                self.assertEqual(bytes(received_payload), blob)
            finally:
                pool_a.close()
                pool_b.close()


class DaemonTrackerRelayIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_daemon_falls_back_to_tcp_relay_when_direct_tcp_is_unreachable(self):
        with HubServer(public_host="127.0.0.1", refresh=60) as hub:
            key = StandardKey.generate(version=2)
            dir_a, dir_b = self.root / "relay_a", self.root / "relay_b"
            dir_a.mkdir()
            dir_b.mkdir()
            big_payload = hashlib.shake_256(b"relayed-2mib").digest(2 * 1024 * 1024 + 99)
            (dir_a / "relayed_big.bin").write_bytes(big_payload)

            # Reserve an unused port so direct TCP to Node A is guaranteed refused (simulating NAT).
            with socket.socket() as unused:
                unused.bind(("127.0.0.1", 0))
                dead_port = unused.getsockname()[1]

            store_a = Store(self.root / "rstate_a")
            store_b = Store(self.root / "rstate_b")
            node_a = Node(store_a, {
                "listening_address": "127.0.0.1",
                "lan_discovery": False,
                "folder_rescan_interval": 0.5,
                "directory_root": str(self.root),
                "trackers": [f"127.0.0.1:{hub.tracker.port}"],
                "relays": [f"127.0.0.1:{hub.relay.port}"],
                "tracker_protocols": "tcp",
                "tunnel_protocols": "tcp;relay",
                "tracker_refresh_interval": 1.0,
                "relay_fallback_delay": 0.2,
            })
            # Force Node A to advertise the unreachable port to Tracker (NAT simulation).
            node_a.tracker.listen_port = dead_port
            node_a.tracker.local_addr_provider = lambda: ("127.0.0.1", dead_port)

            node_b = Node(store_b, {
                "listening_address": "127.0.0.1",
                "lan_discovery": False,
                "folder_rescan_interval": 0.5,
                "directory_root": str(self.root),
                "trackers": [f"127.0.0.1:{hub.tracker.port}"],
                "relays": [f"127.0.0.1:{hub.relay.port}"],
                "tracker_protocols": "tcp",
                "tunnel_protocols": "tcp;relay",
                "tracker_refresh_interval": 1.0,
                "relay_fallback_delay": 0.2,
            })
            node_b.tracker.listen_port = dead_port
            node_b.tracker.local_addr_provider = lambda: ("127.0.0.1", dead_port)
            try:
                node_a.start()
                node_b.start()
                folder_a = node_a.add_folder(str(dir_a), key, force=True, searchlan=False, usetracker=True, relay=True)
                folder_b = node_b.add_folder(str(dir_b), key, force=True, searchlan=False, usetracker=True, relay=True)

                eventually(
                    lambda: (dir_b / "relayed_big.bin").is_file()
                    and (dir_b / "relayed_big.bin").read_bytes() == big_payload,
                    timeout=25,
                )
                # Confirm traffic genuinely traversed Relay (OP_CONNECT + OP_ACCEPT + OP_DATA).
                opcodes = {entry[0] for entry in hub.relay.observed_frames}
                self.assertTrue({OP_REGISTER, OP_CONNECT, OP_ACCEPT, OP_DATA}.issubset(opcodes))
                relay_addr = f"127.0.0.1:{hub.relay.port}"
                relay_key_b = f"relay:{node_a.peer_id.hex()}"
                relay_key_a = f"relay:{node_b.peer_id.hex()}"
                # The file can arrive before the outgoing relay session records its result.
                try:
                    eventually(
                        lambda: (
                            folder_b.peers.get(relay_key_b, {}).get("via") == relay_addr
                            or folder_a.peers.get(relay_key_a, {}).get("via") == relay_addr
                        ),
                        timeout=10,
                    )
                except AssertionError as exc:
                    raise AssertionError(
                        f"Expected relayed peer record on either node: A={folder_a.peers!r}, B={folder_b.peers!r}"
                    ) from exc
            finally:
                node_a.close()
                node_b.close()
                store_a.close()
                store_b.close()

    def test_node_accepts_folder_config_section(self):
        store = Store(self.root / "fc_state")
        node = Node(store, {
            "listening_address": "127.0.0.1",
            "lan_discovery": False,
            "directory_root": str(self.root),
            "folder_config": {
                "trackers": [{"addr": "127.0.0.1:3000"}],
                "relays": [{"addr": "127.0.0.1:3001"}],
            },
        })
        try:
            self.assertIsNotNone(node.tracker)
            self.assertEqual([ep.addr for ep in node.tracker.endpoints()], ["127.0.0.1:3000"])
            self.assertEqual([ep.addr for ep in node.relay_pool.endpoints()], ["127.0.0.1:3001"])
        finally:
            node.close()
            store.close()

    def test_sync_conf_cache_persists_and_recovers_when_conf_server_is_offline(self):
        with HubServer(public_host="127.0.0.1", refresh=900) as hub:
            conf_url = hub.conf_url
            assert conf_url is not None
            key = StandardKey.generate(version=2)
            dir_a = self.root / "cache_a"
            dir_b = self.root / "cache_b"
            dir_a.mkdir()
            dir_b.mkdir()

            store_a = Store(self.root / "cache_state_a")
            node_a = Node(store_a, {
                "listening_address": "127.0.0.1",
                "lan_discovery": False,
                "sync_conf_url": conf_url,
                "folder_rescan_interval": 0.5,
                "directory_root": str(self.root),
            })
            try:
                node_a.start()
                node_a.add_folder(str(dir_a), key, force=True, searchlan=False, usetracker=True, relay=True)
                eventually(lambda: conf_url in (store_a.setting("sync_conf_cache", {}) or {}))
                cached = store_a.setting("sync_conf_cache", {})[conf_url]
                self.assertEqual(cached["trackers"], [{"addr": f"127.0.0.1:{hub.tracker.port}"}])
                self.assertEqual(cached["relays"], [{"addr": f"127.0.0.1:{hub.relay.port}"}])
                self.assertEqual(cached["refresh"], 900)
            finally:
                node_a.close()
                store_a.close()

            # Shut down only the HTTP sync.conf server; Tracker and Relay stay up.
            assert hub.conf is not None
            hub.conf.shutdown()
            hub.conf.server_close()
            hub.conf = None

            (dir_a / "from_cached_tracker.txt").write_bytes(b"recovered from sqlite sync_conf_cache")
            store_a2 = Store(self.root / "cache_state_a")
            store_b = Store(self.root / "cache_state_b")
            node_a2 = Node(store_a2, {
                "listening_address": "127.0.0.1",
                "lan_discovery": False,
                "sync_conf_url": conf_url,
                "folder_rescan_interval": 0.5,
                "directory_root": str(self.root),
            })
            node_b = Node(store_b, {
                "listening_address": "127.0.0.1",
                "lan_discovery": False,
                "trackers": [f"127.0.0.1:{hub.tracker.port}"],
                "relays": [f"127.0.0.1:{hub.relay.port}"],
                "folder_rescan_interval": 0.5,
                "directory_root": str(self.root),
            })
            try:
                self.assertEqual([ep.addr for ep in node_a2.tracker.endpoints()], [f"127.0.0.1:{hub.tracker.port}"])
                self.assertEqual([ep.addr for ep in node_a2.relay_pool.endpoints()], [f"127.0.0.1:{hub.relay.port}"])
                self.assertEqual(node_a2.config_refresh_interval, 900.0)
                node_a2.start()
                node_b.start()
                node_b.add_folder(str(dir_b), StandardKey(key.read_key), searchlan=False, usetracker=True, relay=True)
                eventually(
                    lambda: (dir_b / "from_cached_tracker.txt").is_file()
                    and (dir_b / "from_cached_tracker.txt").read_bytes() == b"recovered from sqlite sync_conf_cache",
                    timeout=15,
                )
            finally:
                node_a2.close()
                node_b.close()
                store_a2.close()
                store_b.close()

    def test_network_hot_change_triggers_reload_across_lan_tracker_and_relay(self):
        with HubServer(conf_address=None, public_host="127.0.0.1") as hub:
            key = StandardKey.generate(version=2)
            dir_a = self.root / "reload_a"
            dir_b = self.root / "reload_b"
            dir_a.mkdir()
            dir_b.mkdir()

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind(("127.0.0.1", 0))
                lan_port = udp.getsockname()[1]

            snapshot_state = [("127.0.0.1", "127.0.0.1")]
            store_a = Store(self.root / "reload_state_a")
            store_b = Store(self.root / "reload_state_b")
            node_a = Node(
                store_a,
                {
                    "listening_address": "127.0.0.1",
                    "lan_discovery": True,
                    "lan_port": lan_port,
                    "bind_interface": "127.0.0.1",
                    "trackers": [f"127.0.0.1:{hub.tracker.port}"],
                    "relays": [f"127.0.0.1:{hub.relay.port}"],
                    "folder_rescan_interval": 0.5,
                    "network_check_interval": 0.2,
                    "directory_root": str(self.root),
                },
                network_snapshot_provider=lambda: tuple(snapshot_state),
            )
            node_b = Node(store_b, {
                "listening_address": "127.0.0.1",
                "lan_discovery": False,
                "trackers": [f"127.0.0.1:{hub.tracker.port}"],
                "relays": [f"127.0.0.1:{hub.relay.port}"],
                "folder_rescan_interval": 0.5,
                "network_check_interval": 0,
                "directory_root": str(self.root),
            })
            try:
                node_a.start()
                node_b.start()
                folder_a = node_a.add_folder(str(dir_a), key, force=True, searchlan=True, usetracker=True, relay=True)
                node_b.add_folder(str(dir_b), StandardKey(key.read_key), searchlan=False, usetracker=True, relay=True)

                def relay_register_count(pid):
                    return sum(
                        1 for entry in hub.relay.observed_frames
                        if entry[0] == OP_REGISTER and entry[1] == pid
                    )

                eventually(lambda: relay_register_count(node_a.peer_id) >= 1)
                initial_regs = relay_register_count(node_a.peer_id)

                # Seed a backed-off peer entry and verify network change clears its backoff.
                with folder_a.lock:
                    folder_a.peers["127.0.0.1:1"] = {
                        "online": False, "failures": 5, "retry_at": time.monotonic() + 60.0,
                    }

                # Simulate a network interface change (e.g. Wi-Fi switch / new IP).
                snapshot_state.append(("10.20.30.40", "10.20.30.255"))
                eventually(lambda: node_a.network_reloads >= 1, timeout=10)
                eventually(lambda: relay_register_count(node_a.peer_id) > initial_regs, timeout=10)
                with folder_a.lock:
                    self.assertNotIn("retry_at", folder_a.peers["127.0.0.1:1"])
                    self.assertNotIn("failures", folder_a.peers["127.0.0.1:1"])

                (dir_a / "after_reload.txt").write_bytes(b"synced after hot network reload")
                eventually(
                    lambda: (dir_b / "after_reload.txt").is_file()
                    and (dir_b / "after_reload.txt").read_bytes() == b"synced after hot network reload",
                    timeout=15,
                )
            finally:
                node_a.close()
                node_b.close()
                store_a.close()
                store_b.close()

    def test_relay_upgrades_to_direct_tcp_and_retires_relayed_session(self):
        with HubServer(conf_address=None, public_host="127.0.0.1") as hub:
            key = StandardKey.generate(version=2)
            dir_a = self.root / "upgrade_a"
            dir_b = self.root / "upgrade_b"
            dir_a.mkdir()
            dir_b.mkdir()
            phase1_data = hashlib.shake_256(b"phase1-relay").digest(96 * 1024)
            (dir_a / "phase1_relay.bin").write_bytes(phase1_data)

            with socket.socket() as unused:
                unused.bind(("127.0.0.1", 0))
                dead_port = unused.getsockname()[1]

            store_a = Store(self.root / "upgrade_state_a")
            store_b = Store(self.root / "upgrade_state_b")
            node_a = Node(store_a, {
                "listening_address": "127.0.0.1",
                "lan_discovery": False,
                "trackers": [f"127.0.0.1:{hub.tracker.port}"],
                "relays": [f"127.0.0.1:{hub.relay.port}"],
                "tracker_protocols": "tcp",
                "tunnel_protocols": "tcp;relay",
                "folder_rescan_interval": 0.5,
                "relay_fallback_delay": 0.3,
                "direct_upgrade_interval": 0.5,
                "network_check_interval": 0,
                "directory_root": str(self.root),
            })
            node_b = Node(store_b, {
                "listening_address": "127.0.0.1",
                "lan_discovery": False,
                "trackers": [f"127.0.0.1:{hub.tracker.port}"],
                "relays": [f"127.0.0.1:{hub.relay.port}"],
                "tracker_protocols": "tcp",
                "tunnel_protocols": "tcp;relay",
                "folder_rescan_interval": 0.5,
                "relay_fallback_delay": 0.3,
                "direct_upgrade_interval": 0.5,
                "network_check_interval": 0,
                "directory_root": str(self.root),
            })
            # Phase 1: both sides advertise an unreachable port so only Relay works.
            for node in (node_a, node_b):
                assert node.tracker is not None
                node.tracker.listen_port = dead_port
                node.tracker.local_addr_provider = lambda p=dead_port: ("127.0.0.1", p)
            # Observe frames accepted for forwarding, not every OP_DATA
            # that arrives at the server. A closing parent can still deliver
            # an old frame that the Relay correctly discards.
            peers = {node_a.peer_id, node_b.peer_id}
            forwarded = []
            original_send = _RelayClientSession.send_frame

            def observe_send(session, opcode, peer_id, conn_id, payload=b""):
                sent = original_send(session, opcode, peer_id, conn_id, payload)
                if sent and opcode == OP_DATA and {session.peer_id, peer_id} == peers:
                    forwarded.append(conn_id)
                return sent

            observer = patch.object(_RelayClientSession, "send_frame", observe_send)
            observer.start()
            self.addCleanup(observer.stop)
            try:
                node_a.start()
                node_b.start()
                folder_a = node_a.add_folder(str(dir_a), key, force=True, searchlan=False, usetracker=True, relay=True)
                folder_b = node_b.add_folder(str(dir_b), StandardKey(key.read_key), searchlan=False, usetracker=True, relay=True)

                eventually(
                    lambda: (dir_b / "phase1_relay.bin").is_file()
                    and (dir_b / "phase1_relay.bin").read_bytes() == phase1_data,
                    timeout=20,
                )
                self.assertTrue(forwarded, "initial transfer did not traverse Relay")

                # Phase 2: direct TCP becomes reachable; Tracker pushes node_a's real port.
                node_a.tracker.listen_port = node_a.peer_port
                node_a.tracker.local_addr_provider = lambda: ("127.0.0.1", node_a.peer_port)
                node_a.tracker.reload_network()

                direct_host = f"127.0.0.1:{node_a.peer_port}"
                relay_key_b = f"relay:{node_a.peer_id.hex()}"
                relay_key_a = f"relay:{node_b.peer_id.hex()}"

                def upgraded_to_direct():
                    with folder_b.lock:
                        direct_ok = (
                            folder_b.peers.get(direct_host, {}).get("online") is True
                            and folder_b.peers.get(direct_host, {}).get("transport") == "tcp"
                        )
                        relay_b_off = not folder_b.peers.get(relay_key_b, {}).get("online")
                    with folder_a.lock:
                        relay_a_off = not folder_a.peers.get(relay_key_a, {}).get("online")
                    with node_a.lock:
                        a_relayed_in = any(
                            kind == "relay"
                            for entries in node_a._active_incoming.values()
                            for kind, _ in entries
                        )
                    with hub.relay._lock:
                        relay_retired = not hub.relay._routes.entries
                    return (direct_ok and relay_b_off and relay_a_off
                            and not a_relayed_in and relay_retired)

                eventually(upgraded_to_direct, timeout=15)

                # Phase 3: the route is retired at the server, not just
                # marked offline in the daemon. No subsequent sync data
                # may be forwarded through Relay.
                with hub.relay._lock:
                    relay_data_before = len(forwarded)
                phase3_data = hashlib.shake_256(b"phase3-direct-only").digest(128 * 1024)
                (dir_a / "phase3_direct_only.bin").write_bytes(phase3_data)
                eventually(
                    lambda: (dir_b / "phase3_direct_only.bin").is_file()
                    and (dir_b / "phase3_direct_only.bin").read_bytes() == phase3_data,
                    timeout=15,
                )
                with hub.relay._lock:
                    self.assertEqual(relay_data_before, len(forwarded))
                    self.assertFalse(hub.relay._routes.entries)
            finally:
                node_a.close()
                node_b.close()
                store_a.close()
                store_b.close()


if __name__ == "__main__":
    unittest.main()
