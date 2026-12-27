# SPDX-License-Identifier: MPL-2.0

"""Unit, multi-hop Kademlia, IPv6, Hub sync.conf, and daemon integration tests for BEP-5/BEP-32 DHT."""

from contextlib import closing
import json
from pathlib import Path
import secrets
import socket
from tempfile import TemporaryDirectory
import time
import unittest

from rustle_sync.daemon import MAX_SELF_ENDPOINTS, SELF_ENDPOINT_TTL, Node
from rustle_sync.dht import (
    K_BUCKET_SIZE,
    PUBLIC_BOOTSTRAP_NODES,
    DhtNode,
    PeerStore,
    RoutingTable,
    bucket_index,
    decode_compact_nodes,
    decode_compact_peer,
    dht_info_hash,
    encode_compact_nodes,
    encode_compact_peer,
    expand_bootstrap_nodes,
    xor_distance,
)
from rustle_sync.hub import HubServer
from rustle_sync.protocol import StandardKey
from rustle_sync.store import Store
from rustle_sync.tracker import parse_sync_conf


def wait_until(predicate, timeout=15.0, interval=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


def _has_ipv6_loopback():
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


class DhtCodecAndTableTests(unittest.TestCase):
    def test_info_hash_and_bootstrap_expansion(self):
        key_a = StandardKey.generate(version=2)
        key_g = StandardKey.generate(version=4)
        key_d = StandardKey.generate(encrypted=True)
        key_m = StandardKey.generate(master=True)

        self.assertEqual(dht_info_hash(key_a.share), key_a.share)
        self.assertEqual(len(dht_info_hash(key_g.share)), 20)
        self.assertEqual(dht_info_hash(key_g.share), key_g.share[:20])
        self.assertEqual(dht_info_hash(key_d.share), key_d.share)
        self.assertEqual(dht_info_hash(key_m.share), key_m.share)

        with self.assertRaises(ValueError):
            dht_info_hash(b"short")

        # Default is strictly empty; "public" is opt-in only
        self.assertEqual(expand_bootstrap_nodes(()), ())
        self.assertEqual(expand_bootstrap_nodes(["127.0.0.1:6881"]), ("127.0.0.1:6881",))
        self.assertEqual(expand_bootstrap_nodes(["public"]), PUBLIC_BOOTSTRAP_NODES)

    def test_compact_peer_and_node_codecs_v4_and_v6(self):
        c4 = encode_compact_peer("192.0.2.10", 36481)
        self.assertEqual(len(c4), 6)
        self.assertEqual(decode_compact_peer(c4), ("192.0.2.10", 36481))

        # IPv4-mapped IPv6 normalizes to compact IPv4
        self.assertEqual(encode_compact_peer("::ffff:192.0.2.10", 36481), c4)

        c6 = encode_compact_peer("2001:db8::1", 51413)
        self.assertEqual(len(c6), 18)
        self.assertEqual(decode_compact_peer(c6), ("2001:db8::1", 51413))

        nid1 = bytes([0x11]) * 20
        nid2 = bytes([0x22]) * 20
        table = RoutingTable(bytes(20))
        table.add_node(nid1, "198.51.100.1", 6881)
        table.add_node(nid2, "2001:db8::2", 6882)

        raw4 = encode_compact_nodes(table.closest_nodes(nid1, version=4), version=4)
        self.assertEqual(len(raw4), 26)
        dec4 = decode_compact_nodes(raw4, version=4)
        self.assertEqual(len(dec4), 1)
        self.assertEqual((dec4[0].node_id, dec4[0].ip, dec4[0].port), (nid1, "198.51.100.1", 6881))

        raw6 = encode_compact_nodes(table.closest_nodes(nid2, version=6), version=6)
        self.assertEqual(len(raw6), 38)
        dec6 = decode_compact_nodes(raw6, version=6)
        self.assertEqual(len(dec6), 1)
        self.assertEqual((dec6[0].node_id, dec6[0].ip, dec6[0].port), (nid2, "2001:db8::2", 6882))

    def test_routing_table_eviction_and_persistence(self):
        self_id = bytes(20)
        table = RoutingTable(self_id)
        # All IDs with MSB=1 fall into bucket 159
        ids = [bytes([0x80 | i]) + bytes(19) for i in range(K_BUCKET_SIZE + 2)]
        for i in range(K_BUCKET_SIZE):
            self.assertEqual(bucket_index(self_id, ids[i]), 159)
            self.assertTrue(table.add_node(ids[i], f"10.0.0.{i + 1}", 6881))
        self.assertEqual(table.size(), K_BUCKET_SIZE)

        # Bucket full of fresh good nodes rejects newcomer
        self.assertFalse(table.add_node(ids[K_BUCKET_SIZE], "10.0.0.99", 6881))

        # Mark one node bad (3 consecutive failures), then newcomer evicts it
        for _ in range(3):
            table.mark_failed("10.0.0.1", 6881)
        self.assertTrue(table.add_node(ids[K_BUCKET_SIZE], "10.0.0.99", 6881))
        self.assertEqual(table.size(), K_BUCKET_SIZE)

        # Export & import roundtrip preserves closest ordering
        exported = table.export_nodes()
        restored = RoutingTable(self_id)
        restored.import_nodes(exported)
        self.assertEqual(restored.size(), K_BUCKET_SIZE)
        closest = restored.closest_nodes(ids[1], count=3)
        self.assertLessEqual(xor_distance(closest[0].node_id, ids[1]), xor_distance(closest[1].node_id, ids[1]))

    def test_peer_store_ttl(self):
        store = PeerStore(peer_ttl=0.15)
        ih = secrets.token_bytes(20)
        store.add(ih, "127.0.0.1", 40001)
        self.assertEqual(store.get(ih), [("127.0.0.1", 40001)])
        time.sleep(0.2)
        self.assertEqual(store.get(ih), [])


class DhtProtocolTests(unittest.TestCase):
    def test_krpc_ping_announce_invalid_token_and_implied_port(self):
        server = DhtNode(bind_address=("127.0.0.1", 0), query_timeout=1.0).start()
        observations = []
        client = DhtNode(bind_address=("127.0.0.1", 0), query_timeout=1.0, on_external=observations.append).start()
        try:
            self.assertEqual(client.ping(("127.0.0.1", server.port)), server.node_id)

            ih = secrets.token_bytes(20)
            # Invalid token is rejected with KRPC error (returns None from _query)
            bad = client._query(
                ("127.0.0.1", server.port),
                b"announce_peer",
                {b"info_hash": ih, b"port": 44444, b"token": b"deadbeef"},
            )
            self.assertIsNone(bad)
            self.assertEqual(server.peers.get(ih), [])

            # Valid get_peers -> announce_peer with implied_port=1 stores client's UDP source port
            resp = client._query(("127.0.0.1", server.port), b"get_peers", {b"info_hash": ih})
            self.assertIsNotNone(resp)
            self.assertEqual(observations, [("127.0.0.1", client.port)])
            tok = resp[b"token"]
            ok = client._query(
                ("127.0.0.1", server.port),
                b"announce_peer",
                {b"info_hash": ih, b"port": 12345, b"implied_port": 1, b"token": tok},
            )
            self.assertIsNotNone(ok)
            self.assertEqual(server.peers.get(ih), [("127.0.0.1", client.port)])
        finally:
            client.stop()
            server.stop()

    def test_multihop_kademlia_iterative_lookup(self):
        """Bootstrap -> RelayNode -> PeerA; PeerB only knows Bootstrap and discovers PeerA iteratively."""
        target_ih = bytes([0xAA]) * 20
        bootstrap_id = bytes([0x01]) + bytes(19)
        # RelayNode's ID is XOR-close to target_ih (0xAA...)
        relay_id = bytes([0xAA, 0x00]) + bytes(18)
        peer_a_id = bytes([0x55]) + bytes(19)
        peer_b_id = bytes([0x33]) + bytes(19)

        bootstrap = DhtNode(node_id=bootstrap_id, bind_address=("127.0.0.1", 0), query_timeout=1.0).start()
        relay = DhtNode(node_id=relay_id, bind_address=("127.0.0.1", 0), query_timeout=1.0).start()
        peer_a = DhtNode(
            node_id=peer_a_id,
            bind_address=("127.0.0.1", 0),
            bootstrap_nodes=[f"127.0.0.1:{bootstrap.port}"],
            query_timeout=1.0,
        ).start()
        peer_b = DhtNode(
            node_id=peer_b_id,
            bind_address=("127.0.0.1", 0),
            bootstrap_nodes=[f"127.0.0.1:{bootstrap.port}"],
            query_timeout=1.0,
        ).start()
        try:
            # Relay registers with Bootstrap so Bootstrap knows Relay
            self.assertEqual(relay.ping(("127.0.0.1", bootstrap.port)), bootstrap.node_id)
            self.assertTrue(wait_until(
                lambda: bootstrap.routing.verified_address(("127.0.0.1", relay.port)), timeout=3.0,
            ), "bootstrap did not verify the relay before lookup")

            # PeerA bootstraps via Bootstrap, discovers Relay, and announces port 45678 for target_ih
            peer_a.bootstrap()
            peer_a.lookup_and_announce(target_ih, announce_port=45678)

            # Confirm Relay received PeerA's announcement; wipe Bootstrap's peer store to prove multi-hop lookup
            self.assertIn(("127.0.0.1", 45678), relay.peers.get(target_ih))
            bootstrap.peers.clear()

            # PeerB only knows Bootstrap; iterative lookup walks Bootstrap -> Relay -> finds PeerA!
            peer_b.bootstrap()
            found = peer_b.lookup_and_announce(target_ih, announce_port=45679)
            self.assertIn("127.0.0.1:45678", found)
            # And PeerB's own announce also landed on Relay
            self.assertIn(("127.0.0.1", 45679), relay.peers.get(target_ih))
        finally:
            peer_b.stop()
            peer_a.stop()
            relay.stop()
            bootstrap.stop()

    @unittest.skipUnless(_has_ipv6_loopback(), "IPv6 loopback unavailable")
    def test_ipv6_bep32_dht_lookup_and_announce(self):
        bootstrap = DhtNode(bind_address=("::1", 0), query_timeout=1.0).start()
        node_a = DhtNode(
            bind_address=("::1", 0),
            bootstrap_nodes=[f"[::1]:{bootstrap.port}"],
            query_timeout=1.0,
        ).start()
        node_b = DhtNode(
            bind_address=("::1", 0),
            bootstrap_nodes=[f"[::1]:{bootstrap.port}"],
            query_timeout=1.0,
        ).start()
        try:
            ih = secrets.token_bytes(20)
            node_a.bootstrap()
            node_a.lookup_and_announce(ih, announce_port=50123)
            node_b.bootstrap()
            found = node_b.lookup_and_announce(ih, announce_port=50124)
            self.assertIn("[::1]:50123", found)
        finally:
            node_b.stop()
            node_a.stop()
            bootstrap.stop()


class DhtDaemonIntegrationTests(unittest.TestCase):
    def test_self_endpoints_are_exact_canonical_bounded_and_temporary(self):
        config = {"listening_address": "127.0.0.1", "external_port": 4444, "enable_utp": False}
        with TemporaryDirectory() as tmp, closing(Store(Path(tmp))) as store, closing(Node(store, config)) as node:
            node._observe_external(("::ffff:192.0.2.42", 1234))
            now = time.monotonic()
            self.assertTrue(node._is_self_endpoint("192.0.2.42:1234", now))
            self.assertTrue(node._is_self_endpoint("[::ffff:192.0.2.42]:4444", now))
            self.assertFalse(node._is_self_endpoint("192.0.2.42:1235", now))
            self.assertFalse(node._is_self_endpoint("192.0.2.43:4444", now))
            self.assertFalse(node._is_self_endpoint("192.0.2.42:1234", now + SELF_ENDPOINT_TTL))
            for invalid in (("::", 1), ("0.0.0.0", 1), ("ff02::1", 1), ("192.0.2.43", 0)):
                node._observe_external(invalid)
            self.assertEqual(len(node._self_endpoints), 2)
            for port in range(1, MAX_SELF_ENDPOINTS + 1):
                node._remember_self_endpoint(("2001:db8::1", port))
            self.assertEqual(len(node._self_endpoints), MAX_SELF_ENDPOINTS)
            self.assertFalse(node._is_self_endpoint("192.0.2.42:1234", now))
            self.assertTrue(node._is_self_endpoint("[2001:db8::1]:1", time.monotonic()))

    def test_dht_refresh_and_port_defaults(self):
        with TemporaryDirectory() as tmp, closing(Store(Path(tmp))) as store:
            config = {"listening_address": "127.0.0.1", "enable_utp": True}
            with closing(Node(store, config)) as node:
                self.assertEqual(node.dht.refresh_interval, 180)
                self.assertIs(node.dht.utp_endpoint, node.utp)
                self.assertFalse(node.dht.implied_port)
                self.assertEqual(node._dht_announce_port(), node.advertised_port)
            for seconds in (0.1, 86400):
                with self.subTest(seconds=seconds), closing(Node(store, {**config, "dht_refresh_interval": seconds})) as node:
                    self.assertEqual(node.dht.refresh_interval, seconds)
            for invalid in (0.09, 86401, float("nan"), float("inf"), True, "300"):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "dht_refresh_interval"):
                    Node(store, {**config, "dht_refresh_interval": invalid})

    def test_hub_sync_conf_and_decentralized_gh_and_def_sync(self):
        """Two daemons with NO known_hosts, NO LAN, NO Tracker, NO Relay sync G/H and D/E purely via DHT."""
        key_g = StandardKey.generate(version=4)
        key_h = StandardKey(key_g.read_key)
        key_d = StandardKey.generate(encrypted=True)
        key_e = StandardKey(key_d.read_key)

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("s1", "s2", "g1", "g2", "d1", "d2"):
                (root / name).mkdir()
            (root / "g1" / "hello_dht.txt").write_text("G/H synced purely via BEP-5 DHT!", encoding="utf-8")
            (root / "d1" / "secret_dht.txt").write_text("Encrypted D/E synced purely via DHT!", encoding="utf-8")

            # Hub runs ONLY DHT bootstrap + /sync.conf (no Tracker, no Relay!)
            with HubServer(
                tracker_address=None,
                relay_address=None,
                conf_address=("127.0.0.1", 0),
                dht_address=("127.0.0.1", 0),
            ) as hub:
                payload = hub.sync_conf_payload()
                self.assertIn("dht_nodes", payload)
                parsed = parse_sync_conf(json.dumps(payload))
                self.assertEqual(len(parsed["dht_nodes"]), 1)

                cfg_base = {
                    "listening_address": "127.0.0.1",
                    "listening_port": 0,
                    "lan_discovery": False,
                    "folder_rescan_interval": 0.25,
                    "enable_file_system_notifications": False,
                    "sync_conf_url": hub.conf_url,
                    "dht_refresh_interval": 0.5,
                    "dht_query_timeout": 1.0,
                    "enable_utp": True,
                }
                s1 = Store(root / "s1")
                s2 = Store(root / "s2")
                n1 = Node(s1, {**cfg_base, "device_name": "DHT-Node-1"})
                n2 = Node(s2, {**cfg_base, "device_name": "DHT-Node-2"})
                try:
                    # Verify uTP + DHT UDP port multiplexing
                    self.assertIsNotNone(n1.utp)
                    self.assertIsNotNone(n1.dht)
                    self.assertEqual(n1.dht_port, n1.utp.port)

                    n1.add_folder(str(root / "g1"), key_g, searchlan=False, searchdht=True, usetracker=False, relay=False, force=True)
                    n2.add_folder(str(root / "g2"), key_h, searchlan=False, searchdht=True, usetracker=False, relay=False, force=True)
                    n1.add_folder(str(root / "d1"), key_d, searchlan=False, searchdht=True, usetracker=False, relay=False, force=True)
                    n2.add_folder(str(root / "d2"), key_e, searchlan=False, searchdht=True, usetracker=False, relay=False, force=True)

                    n1.start()
                    n2.start()

                    synced = wait_until(
                        lambda: (root / "g2" / "hello_dht.txt").is_file()
                        and (root / "d2" / "secret_dht.txt").is_file(),
                        timeout=15.0,
                    )
                    self.assertTrue(synced, "Files should sync purely via DHT discovery")
                    self.assertEqual((root / "g2" / "hello_dht.txt").read_text(encoding="utf-8"), "G/H synced purely via BEP-5 DHT!")
                    self.assertEqual((root / "d2" / "secret_dht.txt").read_text(encoding="utf-8"), "Encrypted D/E synced purely via DHT!")
                finally:
                    n1.close()
                    n2.close()
                    s1.close()
                    s2.close()

    def test_routing_table_persistence_survives_bootstrap_shutdown(self):
        """After restart with bootstrap gone and dht_bootstrap_nodes=[], persisted routing table still discovers peers."""
        key = StandardKey.generate(version=4)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("s1", "s2", "f1", "f2"):
                (root / name).mkdir()
            (root / "f1" / "round1.txt").write_text("before restart", encoding="utf-8")

            bootstrap = DhtNode(bind_address=("127.0.0.1", 0), query_timeout=1.0).start()
            base_cfg = {
                "listening_address": "127.0.0.1",
                "listening_port": 0,
                "lan_discovery": False,
                "folder_rescan_interval": 0.25,
                "enable_file_system_notifications": False,
                "dht_refresh_interval": 0.4,
                "dht_query_timeout": 1.0,
            }
            # Phase 1: bootstrap via bootstrap node, learn each other's DHT addresses, persist on close
            s1, s2 = Store(root / "s1"), Store(root / "s2")
            n1 = Node(s1, {**base_cfg, "dht_bootstrap_nodes": [f"127.0.0.1:{bootstrap.port}"]})
            n2 = Node(s2, {**base_cfg, "dht_bootstrap_nodes": [f"127.0.0.1:{bootstrap.port}"]})
            try:
                n1.add_folder(str(root / "f1"), key, searchlan=False, searchdht=True, usetracker=False, relay=False, force=True)
                n2.add_folder(str(root / "f2"), key, searchlan=False, searchdht=True, usetracker=False, relay=False, force=True)
                n1.start()
                n2.start()
                self.assertTrue(wait_until(lambda: (root / "f2" / "round1.txt").is_file(), timeout=15.0))
                self.assertTrue(wait_until(lambda: n1.dht.routing.size() >= 2 and n2.dht.routing.size() >= 2, timeout=10.0))
                n1_udp_port = n1.dht_port
                n2_udp_port = n2.dht_port
            finally:
                n1.close()
                n2.close()
                s1.close()
                s2.close()
                bootstrap.stop()

            # Phase 2: bootstrap is dead; restart n1 & n2 on same UDP ports with NO bootstrap nodes!
            (root / "f1" / "round2.txt").write_text("after bootstrap shutdown", encoding="utf-8")
            s1, s2 = Store(root / "s1"), Store(root / "s2")
            n1 = Node(s1, {**base_cfg, "listening_port": n1_udp_port, "dht_bootstrap_nodes": []})
            n2 = Node(s2, {**base_cfg, "listening_port": n2_udp_port, "dht_bootstrap_nodes": []})
            try:
                # Stored addresses are lookup hints, not verified routes.
                self.assertEqual(n1.dht.routing.size(), 0)
                self.assertEqual(n2.dht.routing.size(), 0)
                self.assertGreaterEqual(n1.dht._restored_hints.size(), 1)
                self.assertGreaterEqual(n2.dht._restored_hints.size(), 1)
                n1.start()
                n2.start()
                self.assertTrue(wait_until(
                    lambda: n1.dht.routing.size() >= 1 and n2.dht.routing.size() >= 1, timeout=10.0,
                ))
                self.assertTrue(
                    wait_until(lambda: (root / "f2" / "round2.txt").is_file(), timeout=15.0),
                    "Persisted DHT routing table should rediscover peers without bootstrap node",
                )
                self.assertEqual((root / "f2" / "round2.txt").read_text(encoding="utf-8"), "after bootstrap shutdown")
            finally:
                n1.close()
                n2.close()
                s1.close()
                s2.close()

    def test_pure_utp_multiplexed_with_dht_implied_port(self):
        """With tunnel_protocols=['utp'] (TCP disabled), DHT implied_port=1 and uTP share one UDP socket and sync."""
        key = StandardKey.generate(version=4)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("s1", "s2", "f1", "f2"):
                (root / name).mkdir()
            (root / "f1" / "utp_dht.txt").write_text("Synced via uTP + DHT implied_port!", encoding="utf-8")

            bootstrap = DhtNode(bind_address=("127.0.0.1", 0), query_timeout=1.0).start()
            cfg = {
                "listening_address": "127.0.0.1",
                "listening_port": 0,
                "lan_discovery": False,
                "folder_rescan_interval": 0.25,
                "enable_file_system_notifications": False,
                "tunnel_protocols": ["utp"],
                "enable_utp": True,
                "dht_bootstrap_nodes": [f"127.0.0.1:{bootstrap.port}"],
                "dht_refresh_interval": 0.4,
                "dht_query_timeout": 1.0,
            }
            s1, s2 = Store(root / "s1"), Store(root / "s2")
            n1, n2 = Node(s1, cfg), Node(s2, cfg)
            try:
                self.assertTrue(n1.dht.implied_port)
                self.assertEqual(n1.dht_port, n1.utp.port)
                n1.add_folder(str(root / "f1"), key, searchlan=False, searchdht=True, usetracker=False, relay=False, force=True)
                n2.add_folder(str(root / "f2"), key, searchlan=False, searchdht=True, usetracker=False, relay=False, force=True)
                n1.start()
                n2.start()
                self.assertTrue(
                    wait_until(lambda: (root / "f2" / "utp_dht.txt").is_file(), timeout=15.0),
                    "uTP-only sync discovered via DHT implied_port should succeed",
                )
                self.assertEqual((root / "f2" / "utp_dht.txt").read_text(encoding="utf-8"), "Synced via uTP + DHT implied_port!")
            finally:
                n1.close()
                n2.close()
                s1.close()
                s2.close()
                bootstrap.stop()


if __name__ == "__main__":
    unittest.main()
