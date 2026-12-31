# SPDX-License-Identifier: MPL-2.0

"""Unit tests for direct-upgrade retry backoff."""

import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import RLock
import time

from rustle_sync.daemon import Node
from rustle_sync.dht import dht_info_hash
from rustle_sync.protocol import StandardKey
from rustle_sync.store import Store
from rustle_sync.tracker import TrackerPeer


class RetryBackoffTests(unittest.TestCase):
    def test_direct_upgrade_delay_backs_off_to_five_minutes(self):
        node = Node.__new__(Node)
        node.direct_upgrade_interval = 10.0
        self.assertEqual(
            [node._direct_upgrade_delay(n) for n in range(7)],
            [10.0, 20.0, 40.0, 80.0, 160.0, 300.0, 300.0],
        )
        node.direct_upgrade_interval = 0.0
        self.assertEqual(node._direct_upgrade_delay(3), 0.0)
        node.direct_upgrade_interval = 600.0
        self.assertEqual(node._direct_upgrade_delay(2), 600.0)

    def test_relay_availability_never_shortens_direct_failure_deadline(self):
        node, folder = self._folder()
        node.direct_upgrade_interval = 0.5
        peer = "01" * 20
        address = "127.0.0.1:1234"
        keys = (address, f"utp:{address}")
        now = 100.0
        for delay in (2, 4, 8, 16, 32, 64, 128, 256, 300, 300):
            for endpoint in keys:
                previous = folder.peers.get(endpoint, {})
                folder.peers[endpoint] = node._direct_failure_state(previous, "unreachable", now)
            # Authenticating or completing a relay belongs to its separate
            # endpoint. In particular the short upgrade interval cannot
            # override the ordinary direct deadline.
            folder.set_peer_endpoint(f"relay:{peer}", {"id": peer, "online": True, "transport": "relay"})
            folder.finish_contact(f"relay:{peer}", True, folder.sync_revision, now)
            for endpoint in keys:
                state = folder.peers[endpoint]
                self.assertEqual(state["retry_at"], now + delay)
                self.assertGreaterEqual(node._direct_retry_due(state, True), now + delay)
                self.assertEqual(node._direct_retry_due(state, False), now + delay)
            now += 310
        folder.set_peer_endpoint(address, {"id": peer, "online": True, "transport": "tcp"})
        self.assertEqual(node._direct_retry_due(folder.peers[address], True), 0)
        self.assertEqual(node._direct_failure_state(folder.peers[address], "lost", now)["retry_at"], now + 2)
        self.assertEqual(folder.peers[f"utp:{address}"]["failures"], 9)

    def test_incoming_direct_uses_live_authenticated_session_and_share(self):
        node = Node.__new__(Node)
        node.lock = RLock()
        peer = "01" * 20
        node._active_incoming = {("folder", peer): [("relay", object())]}
        self.assertFalse(node._incoming_direct("folder", peer))
        for transport in ("tcp", "utp"):
            session = object()
            node._active_incoming[("folder", peer)].append((transport, session))
            self.assertTrue(node._incoming_direct("folder", peer))
            self.assertFalse(node._incoming_direct("other", peer))
            self.assertFalse(node._incoming_direct("folder", None))
            self.assertFalse(node._incoming_direct("folder", "02" * 20))
            node._active_incoming[("folder", peer)].remove((transport, session))
            self.assertFalse(node._incoming_direct("folder", peer))

    def _folder(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        store = self.enterContext(closing(Store(root / "state")))
        node = self.enterContext(closing(Node(store, {
            "listening_address": "127.0.0.1", "lan_discovery": False,
            "enable_dht": False, "enable_utp": False,
            "directory_root": str(root),
        })))
        path = root / "share"
        path.mkdir()
        folder = node.add_folder(str(path), StandardKey.generate(version=2),
                                 searchlan=True, searchdht=True, usetracker=True, relay=False)
        return node, folder

    def _seed_failed(self, folder, address):
        retry = time.monotonic() + 300
        with folder.lock:
            for key in (address, f"utp:{address}"):
                folder.peers[key] = {"online": False, "failures": 8, "retry_at": retry}
        return retry

    def _assert_failed(self, folder, address, retry):
        for key in (address, f"utp:{address}"):
            self.assertEqual(folder.peers[key]["retry_at"], retry)
            self.assertEqual(folder.peers[key]["failures"], 8)

    def _assert_reset(self, folder, address):
        for key in (address, f"utp:{address}"):
            self.assertNotIn("retry_at", folder.peers[key])
            self.assertNotIn("failures", folder.peers[key])

    def test_tracker_refresh_reordering_and_new_route_only_reset_new_history(self):
        node, folder = self._folder()
        peer = bytes([1]) * 20
        first, second, new = ("192.0.2.1:1", "192.0.2.2:2", "192.0.2.3:3")
        node.tracker_discovered(folder.key.share, [TrackerPeer(peer, (first, second))])
        retry = self._seed_failed(folder, first)
        self._seed_failed(folder, second)
        self._seed_failed(folder, new)
        node.tracker_discovered(folder.key.share, [TrackerPeer(peer, (second, first))])
        self._assert_failed(folder, first, retry)
        node.tracker_discovered(folder.key.share, [TrackerPeer(peer, (new, first, second))])
        self._assert_failed(folder, first, retry)
        self._assert_reset(folder, new)
        # The same address can become fresh again after observation expiry.
        node.tracker_peers[folder.config.id][peer]["seen"] = time.monotonic() - 601
        node.tracker_discovered(folder.key.share, [TrackerPeer(peer, (first,))])
        self._assert_reset(folder, first)

    def test_dht_refresh_and_lan_rebroadcast_preserve_backoff_until_fresh(self):
        node, folder = self._folder()
        address = "192.0.2.4:4"
        hash_id = dht_info_hash(folder.key.share)
        node.dht_discovered(hash_id, [address])
        retry = self._seed_failed(folder, address)
        node.dht_discovered(hash_id, [address])
        self._assert_failed(folder, address, retry)
        node.dht_peers[folder.config.id][address] = time.monotonic() - 1801
        node.dht_discovered(hash_id, [address])
        self._assert_reset(folder, address)
        peer = bytes([2]) * 20
        node.discovered(folder.key.share, address, peer_id=peer)
        retry = self._seed_failed(folder, address)
        node.discovered(folder.key.share, address, peer_id=peer)
        self._assert_failed(folder, address, retry)
        node.discovered(folder.key.share, address, peer_id=bytes([3]) * 20)
        self._assert_reset(folder, address)
