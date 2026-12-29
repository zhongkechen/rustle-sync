# SPDX-License-Identifier: MPL-2.0
"""Tests for fixture LAN port negotiation."""

from contextlib import ExitStack
import errno
import multiprocessing
import socket
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from client_adapters import allocate_lan_port, reserve_port, fixture_port_range


def endpoint(port=None):
    return SimpleNamespace(adapter=SimpleNamespace(required_lan_port=port))


class LanPortTests(TestCase):
    @patch("client_adapters.random.sample", return_value=[22000, 22001])
    @patch("client_adapters.socket.socket")
    def test_parallel_allocation_retries_a_port_held_for_another_worker(self, sock, sample):
        ports = multiprocessing.get_context("spawn").Array("b", 65536)
        ports[22000] = 1
        with patch("client_adapters.worker_ports", ports):
            self.assertEqual(allocate_lan_port(endpoint()), 22001)
        self.assertEqual(ports[22001], 1)

    @patch("client_adapters.random.sample", return_value=[22000])
    @patch("client_adapters.socket.socket")
    def test_dynamic_ipv4_uses_explicit_port_and_checks_both_protocols(self, sock, sample):
        probe = sock.return_value.__enter__.return_value
        self.assertEqual(allocate_lan_port(endpoint(), endpoint()), 22000)
        self.assertEqual([call.args for call in sock.call_args_list],
                         [(socket.AF_INET, socket.SOCK_STREAM), (socket.AF_INET, socket.SOCK_DGRAM)])
        self.assertEqual([call.args[0] for call in probe.bind.call_args_list],
                         [("127.0.0.1", 22000), ("127.0.0.1", 22000)])

    @patch("client_adapters.random.sample", return_value=[22000, 22001])
    @patch("client_adapters.socket.socket")
    def test_busy_udp_port_retries_for_tcp_allocation(self, sock, sample):
        probe = sock.return_value.__enter__.return_value
        probe.bind.side_effect = [None, OSError(errno.EADDRINUSE, "occupied"), None, None]
        with ExitStack() as stack:
            self.assertEqual(reserve_port(stack, "127.0.0.1", socket.AF_INET, socket.SOCK_STREAM), 22001)

    def test_linux_custom_ephemeral_range_is_excluded(self):
        fixture_port_range.cache_clear()
        try:
            with patch("client_adapters.Path.read_text", return_value="18000 40000"):
                ports = fixture_port_range()
                self.assertTrue(ports)
                self.assertTrue(ports.stop <= 18000 or ports.start > 40000)
        finally:
            fixture_port_range.cache_clear()

    def test_probe_holds_both_real_sockets_until_released(self):
        with ExitStack() as stack:
            port = reserve_port(stack, "127.0.0.1", socket.AF_INET, socket.SOCK_STREAM)
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                with socket.socket(socket.AF_INET, kind) as probe:
                    with self.assertRaises(OSError) as cm:
                        probe.bind(("127.0.0.1", port))
                    self.assertEqual(cm.exception.errno, errno.EADDRINUSE)
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(socket.AF_INET, kind) as probe:
                probe.bind(("127.0.0.1", port))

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
