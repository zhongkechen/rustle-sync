# SPDX-License-Identifier: MPL-2.0

"""Unit tests for DHT self-endpoint filtering."""

from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest

from rustle_sync.daemon import Node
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
