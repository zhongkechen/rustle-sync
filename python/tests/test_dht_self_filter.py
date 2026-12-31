# SPDX-License-Identifier: MPL-2.0

"""Unit tests for DHT self-endpoint filtering."""

from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch

from rustle_sync.daemon import Node
from rustle_sync.dht import dht_info_hash
from rustle_sync.protocol import StandardKey
from rustle_sync.store import Store


class DhtSelfFilterTests(unittest.TestCase):
    def _make_node(self):
        root = self.enterContext(TemporaryDirectory())
        store = self.enterContext(closing(Store(Path(root))))
        return self.enterContext(closing(Node(store, {
            "listening_address": "127.0.0.1", "external_port": 36481, "enable_utp": False,
        })))

    def test_record_self_endpoint_prunes_and_filters_dht_peers(self):
        node = self._make_node()
        self_addr = "198.51.100.10:36481"
        other_addr = "203.0.113.20:36481"
        node.dht_peers["f1"] = {self_addr: time.monotonic(), other_addr: time.monotonic()}

        self.assertFalse(node._is_self_endpoint(self_addr))
        node._record_self_endpoint(("198.51.100.10", 36481))
        self.assertTrue(node._is_self_endpoint(self_addr))
        self.assertNotIn(self_addr, node.dht_peers["f1"])
        self.assertIn(other_addr, node.dht_peers["f1"])

    def test_external_observation_filters_matching_ports_without_deadlock(self):
        node = self._make_node()
        self_addr = "198.51.100.10:36481"
        ephemeral = "198.51.100.10:49999"
        other_addr = "203.0.113.20:36481"
        node.dht_peers["f1"] = {
            self_addr: time.monotonic(),
            ephemeral: time.monotonic(),
            other_addr: time.monotonic(),
        }

        node._observe_external(("198.51.100.10", 33166))
        self.assertTrue(node._is_self_endpoint("198.51.100.10:33166"))
        self.assertTrue(node._is_self_endpoint(self_addr))
        self.assertFalse(node._is_self_endpoint(ephemeral))
        self.assertFalse(node._is_self_endpoint(other_addr))
        self.assertNotIn(self_addr, node.dht_peers["f1"])
        self.assertIn(ephemeral, node.dht_peers["f1"])
        self.assertIn(other_addr, node.dht_peers["f1"])

    def _folder(self, node, **settings):
        root = self.enterContext(TemporaryDirectory())
        return node.add_folder(root, StandardKey.generate(version=2),
                               searchlan=False, usetracker=False, relay=False,
                               searchdht=True, **settings)

    def test_late_observation_during_dht_insert_cannot_restore_self_candidate(self):
        node = self._make_node()
        folder = self._folder(node)
        self_addr = "198.51.100.10:33166"
        other_addr = "198.51.100.10:33167"
        lookup = node._dht_candidates

        def observed(fid, now):
            node._observe_external(("198.51.100.10", 33166))
            return lookup(fid, now)

        with patch.object(node, "_dht_candidates", side_effect=observed):
            node.dht_discovered(dht_info_hash(folder.key.share), [self_addr, other_addr])
        self.assertNotIn(self_addr, node.dht_peers[folder.config.id])
        self.assertIn(other_addr, node.dht_peers[folder.config.id])

    def test_tcp_worker_rechecks_self_address_after_candidate_snapshot(self):
        node = self._make_node()
        folder = self._folder(node)
        self_addr = "198.51.100.10:33166"
        other_addr = "198.51.100.10:33167"
        node.dht_peers[folder.config.id] = {
            self_addr: time.monotonic(), other_addr: time.monotonic(),
        }

        def observe_after_snapshot(host, now):
            if host == self_addr:
                node._observe_external(("198.51.100.10", 33166))
            return False

        with patch.object(folder, "idle_contact_waiting", side_effect=observe_after_snapshot), \
                patch("rustle_sync.daemon.sync_peer", side_effect=OSError("fixture")) as dial:
            node.sync_folder(folder, scan=False)
        self.assertEqual([(c.args[1], c.args[2]) for c in dial.call_args_list],
                         [("198.51.100.10", 33167)])
        self.assertNotIn(self_addr, folder.peers)

    def test_utp_worker_rechecks_self_address_before_connect(self):
        node = self._make_node()
        folder = self._folder(node)
        self_addr = "198.51.100.10:33166"
        other_addr = "198.51.100.10:33167"
        node.dht_peers[folder.config.id] = {
            self_addr: time.monotonic(), other_addr: time.monotonic(),
        }
        transport = Mock()
        transport.connect.side_effect = OSError("fixture")

        def observe_after_snapshot(host, now):
            if host == f"utp:{self_addr}":
                node._observe_external(("198.51.100.10", 33166))
            return False

        with patch.object(node, "tunnel_protocols", ("utp",)), \
                patch.object(node, "utp", transport), \
                patch.object(folder, "idle_contact_waiting", side_effect=observe_after_snapshot):
            node.sync_folder(folder, scan=False)
        self.assertEqual([c.args for c in transport.connect.call_args_list],
                         [("198.51.100.10", 33167)])
        self.assertNotIn(f"utp:{self_addr}", folder.peers)

    def test_explicit_host_not_suppressed_by_dht_self_observation(self):
        node = self._make_node()
        host = "198.51.100.10:33166"
        folder = self._folder(node, hosts=[host])
        node.dht_peers[folder.config.id] = {host: time.monotonic()}
        node._observe_external(("198.51.100.10", 33166))
        with patch("rustle_sync.daemon.sync_peer", side_effect=OSError("fixture")) as dial:
            node.sync_folder(folder, scan=False)
        self.assertEqual([(c.args[1], c.args[2]) for c in dial.call_args_list],
                         [("198.51.100.10", 33166)])
