# SPDX-License-Identifier: MPL-2.0
"""Tests for fixture LAN port negotiation."""

import multiprocessing
import socket
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from client_adapters import allocate_lan_port


def endpoint(port=None):
    return SimpleNamespace(adapter=SimpleNamespace(required_lan_port=port))


class LanPortTests(TestCase):
    @patch("client_adapters.socket.socket")
    def test_parallel_allocation_retries_a_port_held_for_another_worker(self, sock):
        ports = multiprocessing.get_context("spawn").Array("b", 65536)
        ports[42000] = 1
        probe = sock.return_value.__enter__.return_value
        probe.getsockname.side_effect = [("127.0.0.1", 42000), ("127.0.0.1", 42001)]
        with patch("client_adapters.worker_ports", ports):
            self.assertEqual(allocate_lan_port(endpoint()), 42001)
        self.assertEqual(ports[42001], 1)

    @patch("client_adapters.socket.socket")
    def test_dynamic_ipv4(self, sock):
        probe = sock.return_value.__enter__.return_value
        probe.getsockname.return_value = ("127.0.0.1", 42000)
        self.assertEqual(allocate_lan_port(endpoint(), endpoint()), 42000)
        probe.bind.assert_called_once_with(("127.0.0.1", 0))

    @patch("client_adapters.socket.socket")
    def test_fixed_ipv4(self, sock):
        probe = sock.return_value.__enter__.return_value
        probe.getsockname.return_value = ("127.0.0.1", 3838)
        self.assertEqual(allocate_lan_port(endpoint(), endpoint(3838)), 3838)
        sock.assert_called_once_with(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind.assert_called_once_with(("127.0.0.1", 3838))

    @patch("client_adapters.socket.socket")
    def test_fixed_ipv6(self, sock):
        probe = sock.return_value.__enter__.return_value
        probe.getsockname.return_value = ("::1", 3838, 0, 0)
        self.assertEqual(allocate_lan_port(endpoint(3838), endpoint(), host="::1"), 3838)
        sock.assert_called_once_with(socket.AF_INET6, socket.SOCK_DGRAM)
        probe.bind.assert_called_once_with(("::1", 3838))

    @patch("client_adapters.socket.socket")
    def test_busy_fixed_port_never_falls_back(self, sock):
        probe = sock.return_value.__enter__.return_value
        probe.bind.side_effect = OSError("address in use")
        with self.assertRaisesRegex(RuntimeError, "unavailable"):
            allocate_lan_port(endpoint(), endpoint(3838))
        probe.bind.assert_called_once_with(("127.0.0.1", 3838))

    def test_incompatible_requirements(self):
        with self.assertRaisesRegex(ValueError, "different"):
            allocate_lan_port(endpoint(3838), endpoint(4242))
