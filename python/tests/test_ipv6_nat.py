# SPDX-License-Identifier: MPL-2.0

"""Tests for end-to-end IPv6 discovery/sync and UPnP IGD / NAT-PMP port mapping."""

from contextlib import suppress
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import struct
import tempfile
from threading import Event, Thread
import time
import unittest
from pathlib import Path
from urllib.request import urlopen

from rustle_sync import Client
from rustle_sync.daemon import Node, endpoint, host_list
from rustle_sync.http_api import ManagementServer
from rustle_sync.hub import HubServer
from rustle_sync.lan import MODE_MULTICAST, _is_usable_ipv6
from rustle_sync.nat import default_gateway_ipv4, parse_igd_description
from rustle_sync.protocol import StandardKey
from rustle_sync.relay import OP_DATA
from rustle_sync.store import Store
from rustle_sync.tracker import TrackerServer, decode_compact_addr, parse_peers_response


def eventually(predicate, *, timeout=15.0, interval=0.1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError("Condition was not satisfied before timeout")


def _has_ipv6_loopback() -> bool:
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
            return True
    except OSError:
        return False


class _MockUpnpIgd:
    """Minimal SSDP + HTTP/SOAP UPnP IGD server for end-to-end tests."""

    def __init__(self, external_ip: str = "203.0.113.42"):
        self.external_ip = external_ip
        self.added: list[tuple[str, int, int, str]] = []
        self.deleted: list[tuple[int, str]] = []
        self.stopping = Event()

        mock = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _fmt, *_args):
                return

            def do_GET(self):
                if self.path == "/rootDesc.xml":
                    body = (
                        '<?xml version="1.0"?>'
                        '<root xmlns="urn:schemas-upnp-org:device-1-0">'
                        "<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
                        "<deviceList><device><deviceList><device><serviceList><service>"
                        "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
                        "<controlURL>/ctl/IPConn</controlURL>"
                        "</service></serviceList></device></deviceList></device></deviceList>"
                        "</device></root>"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/xml")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8", errors="ignore")
                action = self.headers.get("SOAPAction", "")
                if "AddPortMapping" in action:
                    def _tag(name):
                        start = body.find(f"<{name}>")
                        end = body.find(f"</{name}>")
                        return body[start + len(name) + 2:end] if start != -1 and end != -1 else ""
                    mock.added.append((
                        _tag("NewInternalClient"), int(_tag("NewInternalPort")),
                        int(_tag("NewExternalPort")), _tag("NewProtocol"),
                    ))
                    resp = b'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>'
                elif "GetExternalIPAddress" in action:
                    resp = (
                        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
                        '<u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">'
                        f"<NewExternalIPAddress>{mock.external_ip}</NewExternalIPAddress>"
                        "</u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
                    ).encode("utf-8")
                elif "DeletePortMapping" in action:
                    def _tag(name):
                        start = body.find(f"<{name}>")
                        end = body.find(f"</{name}>")
                        return body[start + len(name) + 2:end] if start != -1 and end != -1 else ""
                    mock.deleted.append((int(_tag("NewExternalPort")), _tag("NewProtocol")))
                    resp = b'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:DeletePortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>'
                else:
                    self.send_response(500)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/xml")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.ssdp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.ssdp_sock.bind(("127.0.0.1", 0))
        self.ssdp_sock.settimeout(0.2)
        self.ssdp_port = self.ssdp_sock.getsockname()[1]
        self._http_thread = Thread(target=self.http.serve_forever, daemon=True)
        self._ssdp_thread = Thread(target=self._serve_ssdp, daemon=True)

    def _serve_ssdp(self):
        location = f"http://127.0.0.1:{self.http.server_port}/rootDesc.xml"
        reply = (
            "HTTP/1.1 200 OK\r\n"
            f"LOCATION: {location}\r\n"
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            "USN: uuid:mock-igd::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            "\r\n"
        ).encode("ascii")
        while not self.stopping.is_set():
            try:
                data, sender = self.ssdp_sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            if b"M-SEARCH" in data:
                with suppress(OSError):
                    self.ssdp_sock.sendto(reply, sender)

    def __enter__(self):
        self._http_thread.start()
        self._ssdp_thread.start()
        return self

    def __exit__(self, *_):
        self.stopping.set()
        self.http.shutdown()
        self.http.server_close()
        with suppress(OSError):
            self.ssdp_sock.close()
        self._http_thread.join(timeout=5)
        self._ssdp_thread.join(timeout=5)


class _MockNatPmpGateway:
    """Minimal RFC 6886 NAT-PMP UDP gateway for end-to-end tests."""

    def __init__(self, external_ip: str = "198.51.100.7", mapped_port: int = 45678, lifetime: int = 1800):
        self.external_ip = external_ip
        self.mapped_port = mapped_port
        self.lifetime = lifetime
        self.mappings: list[tuple[int, int, int]] = []
        self.deletions: list[int] = []
        self.stopping = Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._thread = Thread(target=self._serve, daemon=True)

    def _serve(self):
        ext_bytes = socket.inet_aton(self.external_ip)
        while not self.stopping.is_set():
            try:
                data, sender = self.sock.recvfrom(64)
            except TimeoutError:
                continue
            except OSError:
                break
            if len(data) < 2 or data[0] != 0:
                continue
            op = data[1]
            if op == 0:
                resp = struct.pack("!BBHI", 0, 128, 0, 100) + ext_bytes
                self.sock.sendto(resp, sender)
            elif op in (1, 2) and len(data) >= 12:
                _, _, _, internal_port, external_port, lifetime = struct.unpack("!BBHHHI", data[:12])
                if external_port == 0 and lifetime == 0:
                    self.deletions.append(internal_port)
                    resp = struct.pack("!BBHIHHI", 0, 128 + op, 0, 101, internal_port, 0, 0)
                else:
                    assigned = self.mapped_port if self.mapped_port else (external_port or internal_port)
                    self.mappings.append((internal_port, assigned, self.lifetime))
                    resp = struct.pack("!BBHIHHI", 0, 128 + op, 0, 101, internal_port, assigned, self.lifetime)
                self.sock.sendto(resp, sender)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_):
        self.stopping.set()
        with suppress(OSError):
            self.sock.close()
        self._thread.join(timeout=5)


class Ipv6AndNatTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_ipv6_endpoint_parsing_and_nat_helpers(self):
        self.assertEqual(endpoint("[::1]:36481"), ("::1", 36481))
        self.assertEqual(endpoint("[2001:db8::1]:3000"), ("2001:db8::1", 3000))
        self.assertEqual(host_list(["[::1]:3000", "127.0.0.1:3001"]), ("[::1]:3000", "127.0.0.1:3001"))

        from ipaddress import IPv6Address
        self.assertFalse(_is_usable_ipv6(IPv6Address("fe80::1")))
        self.assertFalse(_is_usable_ipv6(IPv6Address("::1")))
        self.assertTrue(_is_usable_ipv6(IPv6Address("::1"), allow_loopback=True))
        self.assertTrue(_is_usable_ipv6(IPv6Address("2001:db8::10")))

        # Verify Linux /proc/net/route default gateway parser (little-endian 192.168.1.1 = 0101A8C0).
        route_file = self.root / "route"
        route_file.write_text(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
            "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
            encoding="ascii",
        )
        gw = default_gateway_ipv4(route_file)
        expected_gw = str(socket.inet_ntoa(struct.pack("=I", 0x0101A8C0)))
        self.assertEqual(gw, expected_gw)

        parsed = parse_igd_description(
            "http://192.168.1.1:5000/rootDesc.xml",
            b"<root><device><serviceList><service>"
            b"<serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>"
            b"<controlURL>/upnp/control/WANIPConn1</controlURL>"
            b"</service></serviceList></device></root>",
        )
        self.assertEqual(
            parsed,
            ("urn:schemas-upnp-org:service:WANIPConnection:2", "http://192.168.1.1:5000/upnp/control/WANIPConn1"),
        )

    @unittest.skipUnless(_has_ipv6_loopback(), "IPv6 loopback unavailable")
    def test_ipv6_direct_sync_client_and_dual_stack_listener(self):
        key = StandardKey.generate(version=2)
        dir_a = self.root / "v6_a"
        dir_b = self.root / "v6_b"
        pull_out = self.root / "v6_pull"
        dir_a.mkdir()
        dir_b.mkdir()
        (dir_a / "hello_v6.txt").write_bytes(b"synced directly over ipv6 tcp")

        store_a = Store(self.root / "v6_state_a")
        store_b = Store(self.root / "v6_state_b")
        # Default 0.0.0.0 with enable_ipv6=True binds dual-stack [::] accepting both IPv4 & IPv6.
        node_a = Node(store_a, {
            "listening_address": "0.0.0.0",
            "lan_discovery": False,
            "folder_rescan_interval": 0.5,
            "directory_root": str(self.root),
        })
        node_b = Node(store_b, {
            "listening_address": "::1",
            "lan_discovery": False,
            "folder_rescan_interval": 0.5,
            "directory_root": str(self.root),
        })
        try:
            node_a.start()
            node_b.start()
            node_a.add_folder(str(dir_a), key, force=True, searchlan=False)
            ipv6_endpoint = f"[::1]:{node_a.peer_port}"
            folder_b = node_b.add_folder(
                str(dir_b), key, force=True, searchlan=False,
                hosts=[ipv6_endpoint],
            )

            def synced_over_ipv6_tcp():
                # File publication can finish before the outgoing peer state is recorded.
                with folder_b.lock:
                    peer = folder_b.peers.get(ipv6_endpoint, {})
                    if not (peer.get("online") and peer.get("transport") == "tcp"):
                        return False
                return (
                    (dir_b / "hello_v6.txt").is_file()
                    and (dir_b / "hello_v6.txt").read_bytes() == b"synced directly over ipv6 tcp"
                )

            eventually(synced_over_ipv6_tcp, timeout=15)

            # Verify direct Client works against dual-stack node_a via BOTH IPv6 ::1 and IPv4 127.0.0.1!
            c6 = Client("::1", node_a.peer_port, key.key)
            self.assertEqual([f.path for f in c6.list_files()], ["hello_v6.txt"])
            c6.pull(pull_out)
            self.assertEqual((pull_out / "hello_v6.txt").read_bytes(), b"synced directly over ipv6 tcp")

            c4 = Client("127.0.0.1", node_a.peer_port, key.key)
            self.assertEqual([f.path for f in c4.list_files()], ["hello_v6.txt"])

            # Verify ManagementServer also listens on IPv6 ::1 without credentials.
            with ManagementServer(("::1", 0), node_b, {}) as http:
                t = Thread(target=http.serve_forever, daemon=True)
                t.start()
                try:
                    with urlopen(f"http://[::1]:{http.server_port}/api/v2/folders") as resp:
                        self.assertEqual(resp.status, 200)
                        body = json.loads(resp.read())
                    self.assertEqual(len(body["data"]["folders"]), 1)
                finally:
                    http.shutdown()
                    t.join(timeout=5)
        finally:
            node_a.close()
            node_b.close()
            store_a.close()
            store_b.close()

    @unittest.skipUnless(_has_ipv6_loopback(), "IPv6 loopback unavailable")
    def test_ipv6_lan_discovery_syncs_without_known_hosts(self):
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp:
            udp.bind(("::", 0))
            lan_port = udp.getsockname()[1]

        key = StandardKey.generate(version=2)
        dir_a = self.root / "lan6_a"
        dir_b = self.root / "lan6_b"
        dir_a.mkdir()
        dir_b.mkdir()
        (dir_a / "mcast6.txt").write_bytes(b"discovered by IPv6 LAN")

        store_a = Store(self.root / "lan6_state_a")
        store_b = Store(self.root / "lan6_state_b")
        node_a = Node(store_a, {
            "listening_address": "::1",
            "lan_discovery": True,
            "lan_discovery_mode": MODE_MULTICAST,
            "lan_port": lan_port,
            "bind_interface": "::1",
            "folder_rescan_interval": 0.5,
            "directory_root": str(self.root),
        })
        node_b = Node(store_b, {
            "listening_address": "::1",
            "lan_discovery": True,
            "lan_discovery_mode": MODE_MULTICAST,
            "lan_port": lan_port,
            "bind_interface": "::1",
            "folder_rescan_interval": 0.5,
            "directory_root": str(self.root),
        })
        try:
            node_a.start()
            node_b.start()
            folder_a = node_a.add_folder(
                str(dir_a), key, force=True, searchlan=True, searchdht=False, usetracker=False, relay=False,
            )
            folder_b = node_b.add_folder(
                str(dir_b), StandardKey(key.read_key), searchlan=True, searchdht=False, usetracker=False, relay=False,
            )

            def ipv6_peer_recorded():
                # Incoming sessions are keyed by peer ID; outgoing sessions use
                # the discovered `[::1]:port` endpoint. Either direction can
                # initiate after a one-sided loopback unicast delivery.
                host_a = f"[::1]:{node_a.peer_port}"
                host_b = f"[::1]:{node_b.peer_port}"
                incoming_on_a = folder_a.peers.get(f"incoming:{node_b.peer_id.hex()}", {})
                incoming_on_b = folder_b.peers.get(f"incoming:{node_a.peer_id.hex()}", {})
                outgoing_on_b = folder_b.peers.get(host_a, {})
                outgoing_on_a = folder_a.peers.get(host_b, {})
                return (
                    outgoing_on_b.get("id") == node_a.peer_id.hex()
                    or outgoing_on_a.get("id") == node_b.peer_id.hex()
                    or (incoming_on_a.get("address") == "::1" and incoming_on_a.get("id") == node_b.peer_id.hex())
                    or (incoming_on_b.get("address") == "::1" and incoming_on_b.get("id") == node_a.peer_id.hex())
                )

            def synced_over_ipv6_lan():
                path = dir_b / "mcast6.txt"
                if not path.is_file() or path.read_bytes() != b"discovered by IPv6 LAN":
                    return False
                with folder_a.lock, folder_b.lock:
                    return ipv6_peer_recorded()

            eventually(synced_over_ipv6_lan, timeout=15)
            with folder_a.lock, folder_b.lock:
                self.assertTrue(
                    ipv6_peer_recorded(),
                    f"Expected IPv6 discovered peer on either node: A={folder_a.peers!r}, B={folder_b.peers!r}",
                )
        finally:
            node_a.close()
            node_b.close()
            store_a.close()
            store_b.close()

    @unittest.skipUnless(_has_ipv6_loopback(), "IPv6 loopback unavailable")
    def test_ipv6_tracker_sync_conf_and_relay_fallback(self):
        with HubServer(
            tracker_address=("::1", 0),
            relay_address=("::1", 0),
            conf_address=("::1", 0),
            public_host6="::1",
            refresh=120,
        ) as hub:
            assert hub.conf_url is not None
            self.assertIn("[::1]:", hub.conf_url)

            key = StandardKey.generate(version=2)
            dir_a = self.root / "tr6_a"
            dir_b = self.root / "tr6_b"
            dir_a.mkdir()
            dir_b.mkdir()
            (dir_a / "via_tracker6.txt").write_bytes(b"ipv6 tracker discovery")

            store_a = Store(self.root / "tr6_state_a")
            store_b = Store(self.root / "tr6_state_b")
            node_a = Node(store_a, {
                "listening_address": "::1",
                "lan_discovery": False,
                "sync_conf_url": hub.conf_url,
                "folder_rescan_interval": 0.5,
                "tracker_protocols": "tcp",
                "tunnel_protocols": "tcp",
                "directory_root": str(self.root),
            })
            node_b = Node(store_b, {
                "listening_address": "::1",
                "lan_discovery": False,
                "sync_conf_url": hub.conf_url,
                "folder_rescan_interval": 0.5,
                "tracker_protocols": "tcp",
                "tunnel_protocols": "tcp",
                "directory_root": str(self.root),
            })
            try:
                node_a.start()
                node_b.start()
                node_a.add_folder(str(dir_a), key, force=True, searchlan=False, searchdht=False, usetracker=True, relay=False)
                folder_b = node_b.add_folder(str(dir_b), StandardKey(key.read_key), searchlan=False, searchdht=False, usetracker=True, relay=False)
                def synced_over_tracker():
                    # Either endpoint can initiate TCP after tracker discovery.
                    # The target indexes inbound sessions by peer ID, not port.
                    with folder_b.lock:
                        direct = any(
                            peer.get("id") == node_a.peer_id.hex()
                            and peer.get("online") and peer.get("transport") == "tcp"
                            for peer in folder_b.peers.values()
                        )
                    announced = {
                        req.get(b"peer") for req in hub.tracker.received_requests
                        if req.get(b"share") == key.share
                    }
                    path = dir_b / "via_tracker6.txt"
                    return (direct and {node_a.peer_id, node_b.peer_id} <= announced
                            and path.is_file() and path.read_bytes() == b"ipv6 tracker discovery")

                eventually(synced_over_tracker, timeout=15)
            finally:
                node_a.close()
                node_b.close()
                store_a.close()
                store_b.close()

            # Phase B: IPv6 Relay fallback when direct IPv6 ports are unreachable.
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as unused:
                unused.bind(("::1", 0))
                dead_port = unused.getsockname()[1]

            dir_c = self.root / "rel6_a"
            dir_d = self.root / "rel6_b"
            dir_c.mkdir()
            dir_d.mkdir()
            payload = hashlib.shake_256(b"ipv6-relay").digest(128 * 1024)
            (dir_c / "via_relay6.bin").write_bytes(payload)
            key2 = StandardKey.generate(version=2)

            store_c = Store(self.root / "rel6_state_a")
            store_d = Store(self.root / "rel6_state_b")
            node_c = Node(store_c, {
                "listening_address": "::1",
                "lan_discovery": False,
                "trackers": [f"[::1]:{hub.tracker.port}"],
                "relays": [f"[::1]:{hub.relay.port}"],
                "tracker_protocols": "tcp",
                "tunnel_protocols": "tcp;relay",
                "folder_rescan_interval": 0.5,
                "relay_fallback_delay": 0.2,
                "directory_root": str(self.root),
            })
            node_d = Node(store_d, {
                "listening_address": "::1",
                "lan_discovery": False,
                "trackers": [f"[::1]:{hub.tracker.port}"],
                "relays": [f"[::1]:{hub.relay.port}"],
                "tracker_protocols": "tcp",
                "tunnel_protocols": "tcp;relay",
                "folder_rescan_interval": 0.5,
                "relay_fallback_delay": 0.2,
                "directory_root": str(self.root),
            })
            for node in (node_c, node_d):
                assert node.tracker is not None
                node.tracker.listen_port = dead_port
                node.tracker.local_addr_provider = lambda p=dead_port: ("::1", p)
            try:
                node_c.start()
                node_d.start()
                node_c.add_folder(str(dir_c), key2, force=True, searchlan=False, usetracker=True, relay=True)
                node_d.add_folder(str(dir_d), StandardKey(key2.read_key), searchlan=False, usetracker=True, relay=True)
                eventually(
                    lambda: (dir_d / "via_relay6.bin").is_file()
                    and (dir_d / "via_relay6.bin").read_bytes() == payload,
                    timeout=20,
                )
                self.assertIn(OP_DATA, {entry[0] for entry in hub.relay.observed_frames})
            finally:
                node_c.close()
                node_d.close()
                store_c.close()
                store_d.close()

    def test_upnp_igd_port_mapping_advertises_to_tracker_and_cleans_up(self):
        with _MockUpnpIgd("203.0.113.42") as igd, TrackerServer(("127.0.0.1", 0)) as tracker:
            t_thread = Thread(target=tracker.serve_forever, daemon=True)
            t_thread.start()
            store = Store(self.root / "upnp_state")
            share_dir = self.root / "upnp_share"
            share_dir.mkdir()
            node = Node(store, {
                "listening_address": "127.0.0.1",
                "lan_discovery": False,
                "use_upnp": True,
                "external_port": 44321,
                "upnp_ssdp_address": f"127.0.0.1:{igd.ssdp_port}",
                "upnp_timeout": 1.0,
                "trackers": [f"127.0.0.1:{tracker.port}"],
                "directory_root": str(self.root),
            })
            try:
                node.start()
                node.add_folder(str(share_dir), StandardKey.generate(version=2), force=True, searchlan=False, usetracker=True)
                eventually(lambda: node.port_mapper is not None and node.port_mapper.mapping is not None, timeout=10)
                mapping = node.port_mapper.mapping
                assert mapping is not None
                self.assertEqual(mapping.protocol, "upnp")
                self.assertEqual(mapping.external_ip, "203.0.113.42")
                self.assertEqual(mapping.external_port, 44321)
                self.assertTrue(node._is_self_endpoint("203.0.113.42:44321"))
                self.assertEqual(mapping.internal_port, node.peer_port)
                self.assertTrue(any(ext == 44321 and proto == "TCP" for _, _, ext, proto in igd.added))

                # Confirm Tracker received the mapped external port (lp=44321) and external IP in la_list!
                def tracker_saw_mapped():
                    for req in tracker.received_requests:
                        if req.get(b"lp") == 44321 and b"la_list" in req:
                            _, peers = parse_peers_response({b"peers": [{b"p": b"X" * 20, b"la_list": req[b"la_list"]}]}, b"Y" * 20)
                            if peers and "203.0.113.42:44321" in peers[0].local_addresses:
                                return True
                    return False

                eventually(tracker_saw_mapped, timeout=10)
            finally:
                node.close()
                store.close()
                tracker.shutdown()
                t_thread.join(timeout=5)
            self.assertIn((44321, "TCP"), igd.deleted)

    def test_natpmp_fallback_port_mapping_and_cleanup(self):
        # Bind an unresponsive UDP port so UPnP SSDP times out quickly and falls back to NAT-PMP.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent_ssdp, _MockNatPmpGateway(
            external_ip="198.51.100.7", mapped_port=45678, lifetime=1800,
        ) as gw:
            silent_ssdp.bind(("127.0.0.1", 0))
            silent_port = silent_ssdp.getsockname()[1]

            store = Store(self.root / "natpmp_state")
            node = Node(store, {
                "listening_address": "127.0.0.1",
                "lan_discovery": False,
                "use_upnp": True,
                "upnp_ssdp_address": f"127.0.0.1:{silent_port}",
                "upnp_timeout": 0.3,
                "natpmp_gateway": "127.0.0.1",
                "natpmp_port": gw.port,
                "directory_root": str(self.root),
            })
            try:
                node.start()
                eventually(lambda: node.port_mapper is not None and node.port_mapper.mapping is not None, timeout=10)
                mapping = node.port_mapper.mapping
                assert mapping is not None
                self.assertEqual(mapping.protocol, "natpmp")
                self.assertEqual(mapping.external_ip, "198.51.100.7")
                self.assertEqual(mapping.external_port, 45678)
                self.assertEqual(mapping.lease_duration, 1800)
                self.assertEqual(node.advertised_port, 45678)
                self.assertTrue(node._is_self_endpoint("198.51.100.7:45678"))
                self.assertFalse(node._is_self_endpoint("198.51.100.7:45679"))
            finally:
                internal_port = node.peer_port
                node.close()
                store.close()
            self.assertIn(internal_port, gw.deletions)


if __name__ == "__main__":
    unittest.main()
