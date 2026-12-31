# SPDX-License-Identifier: MPL-2.0

"""Operating-system listener tests against the production binding module."""

import contextlib
import errno
import importlib.util
from ipaddress import ip_address
import os
from pathlib import Path
import socket
import socketserver
import unittest

# Load the actual module directly, without claiming the remaining native
# Windows daemon imports/runtime are supported.
spec = importlib.util.spec_from_file_location(
    "socket_binding", Path(__file__).resolve().parents[1] / "rustle_sync" / "socket_binding.py",
)
binding = importlib.util.module_from_spec(spec)
spec.loader.exec_module(binding)


class TCPServer(socketserver.TCPServer):
    # Exercise the production policy even when the existing service class
    # requests address reuse for the Unix restart contract.
    allow_reuse_address = True

    def __init__(self, address, family, *, dual_wildcard=False):
        self.address_family = family
        self.dual_wildcard = dual_wildcard
        super().__init__(address, socketserver.BaseRequestHandler)

    def server_bind(self):
        binding.bind_tcp_server(self, dual_wildcard=self.dual_wildcard)


def reserve_udp_blocker_and_tcp(stack, host, family):
    # TCP and UDP ephemeral/excluded port ranges are independent. Reserve
    # an actual UDP blocker, then select a port also available to TCP. Keep
    # rejected UDP reservations held until the fixture exits so the OS does
    # not immediately recycle a port forbidden to TCP. Retry only bind-time
    # occupancy or Windows' port reservation denial during fixture setup.
    for _ in range(32):
        blocker = stack.enter_context(binding.open_udp_socket((host, 0), family))
        port = blocker.getsockname()[1]
        try:
            tcp = stack.enter_context(TCPServer((host, port), family))
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE and getattr(exc, "winerror", None) not in (10013, 10048):
                raise
            last_error = exc
            continue
        return blocker, tcp
    raise AssertionError("Could not reserve a TCP port with a UDP blocker") from last_error


def exchange(server, address):
    with socket.create_connection(address, timeout=2) as client:
        server.socket.settimeout(2)
        accepted, source = server.get_request()
        with accepted:
            accepted.settimeout(2)
            assert source[1] == client.getsockname()[1]
            assert accepted.getsockname()[1] == server.server_address[1]
            client.sendall(b"a")
            assert accepted.recv(1) == b"a"
            accepted.sendall(b"b")
            assert client.recv(1) == b"b"
            return source


class ListenerBindingTests(unittest.TestCase):
    def test_explicit_tcp_and_udp_keep_family_and_actual_port(self):
        for host, family in [("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)]:
            with self.subTest(host=host):
                with TCPServer((host, 0), family, dual_wildcard=True) as server:
                    self.assertEqual(server.server_address[0], host)
                    port = server.server_address[1]
                    self.assertGreater(port, 0)
                    with self.assertRaises(OSError):
                        TCPServer((host, port), family)
                    self.assertEqual(exchange(server, (host, port))[0], host)
                with binding.open_udp_socket((host, 0), family) as udp:
                    self.assertEqual(udp.getsockname()[0], host)
                    port = udp.getsockname()[1]
                    with self.assertRaises(OSError):
                        binding.open_udp_socket((host, port), family)
                    udp.settimeout(2)
                    with binding.open_udp_socket((host, 0), family) as sender:
                        sender.sendto(b"udp", (host, port))
                        data, address = udp.recvfrom(16)
                        self.assertEqual(data, b"udp")
                        self.assertEqual(address, sender.getsockname())

    def test_dual_wildcard_tcp_uses_one_port_for_both_families(self):
        with TCPServer(("::", 0), socket.AF_INET6, dual_wildcard=True) as server:
            port = server.server_address[1]
            self.assertGreater(port, 0)
            self.assertEqual(str(ip_address(exchange(server, ("127.0.0.1", port))[0]).ipv4_mapped), "127.0.0.1")
            self.assertEqual(exchange(server, ("::1", port))[0], "::1")
        # Dual wildcard UDP uses the identical port for both source families.
        with binding.open_udp_socket(("::", 0), socket.AF_INET6) as udp:
            udp.settimeout(2)
            port = udp.getsockname()[1]
            for host, family, expected in (
                ("127.0.0.1", socket.AF_INET, "127.0.0.1"),
                ("::1", socket.AF_INET6, "::1"),
            ):
                with binding.open_udp_socket((host, 0), family) as sender:
                    sender.sendto(b"dual", (host, port))
                    data, address = udp.recvfrom(16)
                    self.assertEqual(data, b"dual")
                    observed = ip_address(address[0])
                    self.assertEqual((str(getattr(observed, "ipv4_mapped", None) or observed), address[1]),
                                     (expected, sender.getsockname()[1]))

    def test_udp_fallback_actual_shared_explicit_and_zero_ports(self):
        for host, family in [("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)]:
            with self.subTest(host=host), contextlib.ExitStack() as stack:
                blocker, tcp = reserve_udp_blocker_and_tcp(stack, host, family)
                port = blocker.getsockname()[1]
                bound = tcp.server_address[:2]
                self.assertEqual(bound, (host, port))
                utp = stack.enter_context(binding.bind_peer_udp(
                    bound, lambda addr: binding.open_udp_socket(addr, family),
                ))
                actual = utp.getsockname()[1]
                self.assertGreater(actual, 0)
                self.assertNotEqual(actual, port)
                self.assertEqual(utp.getsockname()[0], host)
                self.assertTrue(binding.dht_uses_peer_socket(actual, None))
                self.assertTrue(binding.dht_uses_peer_socket(actual, actual))
                self.assertFalse(binding.dht_uses_peer_socket(actual, port))
                self.assertFalse(binding.dht_uses_peer_socket(actual, 0))
                self.assertFalse(binding.dht_uses_peer_socket(None, None))
                with utp.dup() as shared:
                    self.assertEqual(shared.getsockname(), utp.getsockname())
                    shared.settimeout(2)
                    with binding.open_udp_socket((host, 0), family) as dedicated:
                        self.assertNotEqual(dedicated.getsockname()[1], actual)
                        dedicated.sendto(b"actual-fallback", (host, actual))
                        self.assertEqual(shared.recvfrom(32), (b"actual-fallback", dedicated.getsockname()))
                with self.assertRaises(OSError):
                    binding.open_udp_socket(bound, family)
                blocker.close()
                with binding.bind_peer_udp(bound, lambda addr: binding.open_udp_socket(addr, family)) as preferred:
                    self.assertEqual(preferred.getsockname()[:2], bound)
                    self.assertEqual(tcp.server_address[:2], bound)

    def test_unconnected_listener_rebind(self):
        for host, family in [("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)]:
            with self.subTest(host=host):
                with TCPServer((host, 0), family) as server:
                    bound = server.server_address[:2]
                with TCPServer(bound, family) as replacement:
                    self.assertEqual(replacement.server_address[:2], bound)

    if os.name == "nt":
        def test_windows_dual_wildcard_rejects_reuse_tcp_and_udp(self):
            with TCPServer(("::", 0), socket.AF_INET6, dual_wildcard=True) as server:
                with binding.open_udp_socket(("::", server.server_address[1]), socket.AF_INET6):
                    port = server.server_address[1]
                    for family, host in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
                        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                            with self.subTest(host=host, kind=kind), socket.socket(family, kind) as rival:
                                rival.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                                with self.assertRaises(OSError):
                                    rival.bind((host, port))

        def test_windows_v6_only_wildcard_can_coexist_on_same_port(self):
            with TCPServer(("::", 0), socket.AF_INET6, dual_wildcard=False) as v6:
                port = v6.server_address[1]
                with TCPServer(("0.0.0.0", port), socket.AF_INET) as v4:
                    self.assertEqual(exchange(v6, ("::1", port))[0], "::1")
                    self.assertEqual(exchange(v4, ("127.0.0.1", port))[0], "127.0.0.1")
            with binding.open_udp_socket(("::", 0), socket.AF_INET6, dual_wildcard=False) as v6:
                port = v6.getsockname()[1]
                with binding.open_udp_socket(("0.0.0.0", port), socket.AF_INET) as v4:
                    for udp, host, family in ((v6, "::1", socket.AF_INET6), (v4, "127.0.0.1", socket.AF_INET)):
                        udp.settimeout(2)
                        with binding.open_udp_socket((host, 0), family) as source:
                            source.sendto(b"separate", (host, port))
                            self.assertEqual(udp.recvfrom(32), (b"separate", source.getsockname()))



# Real IP Helper inventory, tested without requiring the full native daemon.
from ipaddress import ip_address

adapter_spec = importlib.util.spec_from_file_location(
    "windows_adapters", Path(__file__).resolve().parents[1] / "rustle_sync" / "windows_adapters.py",
)
adapters = importlib.util.module_from_spec(adapter_spec)
adapter_spec.loader.exec_module(adapters)


class AdapterInventoryTests(unittest.TestCase):
    def test_deterministic_selection_and_route_precedence(self):
        def addr(address, prefix, index, name):
            return adapters.Address(ip_address(address), prefix, index,
                                    index if address.startswith("fe80:") else 0,
                                    name, f"adapter-{index}")
        addresses = [addr("192.0.2.10", 24, 4, "网络"), addr("192.0.2.2", 24, 4, "网络"),
                     addr("fe80::1", 64, 4, "网络"), addr("fe80::1", 64, 8, "Other")]
        result = adapters.select(addresses, "网络", False)
        self.assertEqual(result.address, ip_address("192.0.2.2"))
        self.assertEqual(result.broadcast(), ip_address("192.0.2.255"))
        self.assertEqual(adapters.select(addresses, "fe80::1%Other", True).scope, 8)
        for value in ("fe80::1", "fe80::1%99", "missing"):
            self.assertIsNone(adapters.select(addresses, value, True))
        routes = [adapters.Route(1, 99, ip_address("203.0.113.1")),
                  adapters.Route(20, 4, ip_address("192.0.2.1"))]
        self.assertEqual(adapters.gateway(routes, addresses), ip_address("192.0.2.1"))
        self.assertIsNone(adapters.gateway(routes, addresses, index=99))
        self.assertEqual(adapters.gateway([], [], explicit=ip_address("198.51.100.1")),
                         ip_address("198.51.100.1"))

    if os.name == "nt":
        def test_native_inventory_contains_bindable_loopback(self):
            addresses = adapters.addresses()
            for host, family in [("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)]:
                with self.subTest(host=host):
                    address = adapters.select(addresses, host, family == socket.AF_INET6)
                    self.assertIsNotNone(address)
                    self.assertTrue(address.index and address.name and address.id)
                    with socket.socket(family, socket.SOCK_DGRAM) as sock:
                        sock.bind((host, 0))
            self.assertTrue(all(a.prefix <= a.address.max_prefixlen for a in addresses))
            routes = adapters.routes()
            gateway = adapters.gateway(routes, addresses)
            if gateway is not None:
                self.assertIn(gateway, [r.gateway for r in routes])

if __name__ == "__main__":
    unittest.main()
