# SPDX-License-Identifier: MPL-2.0

"""Unit tests for DHT self-endpoint filtering."""

import threading
import time
import unittest

from rustle_sync.daemon import Node


class DhtSelfFilterTests(unittest.TestCase):
    def _make_node(self):
        node = Node.__new__(Node)
        node.lock = threading.Lock()
        node.peer_port = 36481
        node.advertised_port = 36481
        node.udp_port = 0
        node.dht_peers = {}
        node._self_endpoints = {}
        node._self_ips = {}
        return node

    def test_record_self_endpoint_prunes_and_filters_dht_peers(self):
        node = self._make_node()
        self_addr = "198.51.100.10:36481"
        other_addr = "203.0.113.20:36481"
        node.dht_peers["f1"] = {self_addr: time.monotonic(), other_addr: time.monotonic()}

        self.assertFalse(node._is_self_endpoint(self_addr))
        node._record_self_endpoint(self_addr)
        self.assertTrue(node._is_self_endpoint(self_addr))
        self.assertNotIn(self_addr, node.dht_peers["f1"])
        self.assertIn(other_addr, node.dht_peers["f1"])

    def test_record_self_ip_filters_matching_port_without_deadlock(self):
        node = self._make_node()
        self_addr = "198.51.100.10:36481"
        ephemeral = "198.51.100.10:49999"
        other_addr = "203.0.113.20:36481"
        node.dht_peers["f1"] = {
            self_addr: time.monotonic(),
            ephemeral: time.monotonic(),
            other_addr: time.monotonic(),
        }

        node._record_self_ip("198.51.100.10")
        self.assertTrue(node._is_self_endpoint(self_addr))
        self.assertFalse(node._is_self_endpoint(ephemeral))
        self.assertFalse(node._is_self_endpoint(other_addr))
        self.assertNotIn(self_addr, node.dht_peers["f1"])
        self.assertIn(ephemeral, node.dht_peers["f1"])
        self.assertIn(other_addr, node.dht_peers["f1"])
