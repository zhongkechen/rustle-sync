# SPDX-License-Identifier: MPL-2.0

"""LAN and Tracker discovery workflows."""

import hashlib
import json
import socket
import sys

from client_adapters import HTTP, LOOPBACK
from compat import allocate_ports
from disk_contract import decode, encode
from fixtures import DaemonTestCase
from http_helpers import wait_until
from profiles import requires_version


class DiscoveryTests(DaemonTestCase):
    def check_advanced_discovery(self, owner, member, *, tracker):
        prefs = {"searchlan": not tracker, "usetracker": tracker}
        owner_id = owner.http("POST", "advanced", {"path": str(owner.share), **prefs})["id"]
        route = f"advanced/{owner_id}"
        content = b"advanced data after explicit approval"
        (owner.share / "approval.txt").write_bytes(content)
        invite = owner.http("POST", f"{route}/invites", {})["invite"]
        member_id = member.http("POST", "advanced", {
            "path": str(member.share), "invite": invite, **prefs,
        })["id"]
        member_route = f"advanced/{member_id}"
        received = member.share / "approval.txt"
        self.assertEqual(member.http("GET", member_route)["role"], "pending")
        wait_until(lambda: owner.http("GET", f"{route}/requests")["requests"], timeout=25)
        [request] = owner.http("GET", f"{route}/requests")["requests"]
        self.assertFalse(received.exists(), "Discovery must not grant access before approval")
        # The pending enrollment must survive restart without a configured address.
        member.stop()
        member.start(10)
        self.assertEqual(member.http("GET", member_route)["role"], "pending")
        owner.http("POST", f"{route}/members", {
            "member": request["id"], "action": "approve", "role": "read",
        })
        wait_until(lambda: member.http("GET", member_route)["role"] == "read", timeout=25)
        wait_until(lambda: received.is_file() and received.read_bytes() == content, timeout=25)

    @requires_version("v3", feature="advanced")
    def test_advanced_enrollment_discovers_owner_via_self_hosted_tracker(self):
        tracker_port, hub_port = next(self.ports)
        with self.start_hub(hub_port, "--tracker", f"{LOOPBACK}:{tracker_port}",
                            "--public-host", LOOPBACK) as origin:
            config = {"sync_conf_url": origin + "/sync.conf", "tracker_refresh_interval": 0.5,
                      "tracker_protocols": ["tcp"], "lan_discovery": False}
            owner = self.start_node("advanced-tracker-owner", **config)
            member = self.start_node("advanced-tracker-member", command=self.peer_cli_command, **config)
            self.check_advanced_discovery(owner, member, tracker=True)

    @requires_version("v3", feature="advanced")
    def test_advanced_enrollment_discovers_owner_via_lan(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind((LOOPBACK, 0))
            lan_port = probe.getsockname()[1]
        lan_mode = 1 if sys.platform == "darwin" else 2
        config = {"lan_discovery": True, "lan_port": lan_port,
                  "lan_discovery_mode": lan_mode, "bind_interface": LOOPBACK}
        owner = self.start_node("advanced-lan-owner", **config)
        member = self.start_node("advanced-lan-member", command=self.peer_cli_command, **config)
        self.check_advanced_discovery(owner, member, tracker=False)

    @requires_version("v2", feature="discovery")
    def test_daemon_discovers_peer_via_utp_tracker(self):
        tracker_port, hub_port = next(self.ports)
        with self.start_hub(hub_port, "--tracker", f"{LOOPBACK}:{tracker_port}",
                            "--public-host", LOOPBACK) as origin:
            # Plain UDP registration is a separate legacy Tracker path.
            # Verify that bounded datagrams still register peers, not just look them up.
            prefix = b"RESSN\0"
            fixture_share = b"tracker-e2e-fixture!"
            def announce(sock, identity):
                request = prefix + encode({b"m": b"get_peers", b"peer": identity, b"share": fixture_share})
                sock.sendto(request, (LOOPBACK, tracker_port))
                reply, _ = sock.recvfrom(4096)
                self.assertTrue(reply.startswith(prefix))
                return decode(reply[len(prefix):])

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as first, \
                 socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as second:
                for sock in (first, second):
                    sock.bind((LOOPBACK, 0))
                    sock.settimeout(3)
                first_id = b"a" * 20
                self.assertEqual(announce(first, first_id)[b"peers"], [])
                self.assertIn(first_id, [entry[b"p"] for entry in announce(second, b"b" * 20)[b"peers"]])

            config = {"tunnel_protocols": ["utp"], "tracker_protocols": ["utp"],
                      "enable_utp": True, "sync_conf_url": origin + "/sync.conf",
                      "tracker_refresh_interval": 1.0}
            sender = self.start_node("tracker-python", command=self.peer_cli_command, **config)
            receiver = self.start_node("tracker-target", **config)
            content = b"discovered using the shared uTP Tracker socket"
            (sender.share / "from-utp-tracker.txt").write_bytes(content)
            prefs = {"searchlan": False, "searchdht": False, "usetracker": True, "relay": False}
            folder = sender.http("POST", "folders", {"path": str(sender.share), "force": True, "version": 2, **prefs})
            receiver.http("POST", "folders", {"path": str(receiver.share), "force": True, "secret": folder["rosecret"], **prefs})
            received = receiver.share / "from-utp-tracker.txt"
            wait_until(lambda: received.is_file() and received.read_bytes() == content, timeout=30)

    @requires_version("v2", feature="discovery")
    def test_daemon_discovers_peer_on_ipv6_loopback(self):
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.bind(("::1", 0))
            lan_port = probe.getsockname()[1]
        config = {"lan_discovery": True, "lan_discovery_mode": 1, "bind_interface": "lo", "lan_port": lan_port}
        sender = self.start_node("ip6-python", command=self.peer_cli_command, listen_host="::1", **config)
        receiver = self.start_node("ip6-target", listen_host="::1", **config)
        content = b"learned via IPv6 only"
        (sender.share / "ip6.txt").write_bytes(content)
        folder = sender.http("POST", "folders", {"path": str(sender.share), "force": True, "version": 2, "searchlan": True})
        receiver.http("POST", "folders", {"path": str(receiver.share), "force": True, "secret": folder["rosecret"], "searchlan": True})
        received = receiver.share / "ip6.txt"
        wait_until(lambda: received.is_file() and received.read_bytes() == content, timeout=20)

    @requires_version("v2", feature="transport")
    def test_daemon_syncs_peer_over_utp_only(self):
        config = {"tunnel_protocols": ["utp"], "enable_utp": True}
        python = self.start_node("utp-python", command=self.peer_cli_command, **config)
        target = self.start_node("utp-target", **config)
        owner = python.add("ab")
        shared = target.add("ab", owner["key"])
        target.connect(shared["id"], python)
        payload = hashlib.shake_256(b"utp-only").digest(512 * 1024 + 13)
        (python.share / "utp-in.bin").write_bytes(payload)
        first = target.share / "utp-in.bin"
        wait_until(lambda: first.is_file() and first.read_bytes() == payload, timeout=20)
        (target.share / "utp-out.bin").write_bytes(payload)
        reply = python.share / "utp-out.bin"
        wait_until(lambda: reply.is_file() and reply.read_bytes() == payload, timeout=20)

    @requires_version("v2", feature="discovery")
    def test_daemon_syncs_with_peer_over_tcp_relay(self):
        tracker_port, relay_port, hub_port = allocate_ports(3)
        with self.start_hub(hub_port, "--tracker", f"{LOOPBACK}:{tracker_port}",
                            "--public-host", LOOPBACK, relay_port=relay_port) as origin:
            config = {"sync_conf_url": origin + "/sync.conf", "tunnel_protocols": ["relay"],
                      "tracker_refresh_interval": 1.0, "relay_fallback_delay": 0.0}
            sender = self.start_node("relay-sender", command=self.peer_cli_command, **config)
            receiver = self.start_node("relay-receiver", **config)
            content = b"transferred through a TCP relay" * 65536
            (sender.share / "relayed.txt").write_bytes(content)
            prefs = {"searchlan": False, "usetracker": True, "relay": True, "searchdht": False}
            owner = sender.http("POST", "folders", {"path": str(sender.share), "force": True, "version": 2, **prefs})
            receiver.http("POST", "folders", {"path": str(receiver.share), "force": True, "secret": owner["rosecret"], **prefs})
            received = receiver.share / "relayed.txt"
            wait_until(lambda: received.is_file() and received.read_bytes() == content, timeout=40)

    @requires_version("v2", feature="discovery")
    def test_daemon_discovers_peer_via_dht_sync_conf(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind((LOOPBACK, 0))
            dht_port = probe.getsockname()[1]
        _, hub_port = next(self.ports)
        with self.start_hub(hub_port, "--no-tracker", "--dht", f"{LOOPBACK}:{dht_port}",
                            "--public-host", LOOPBACK) as origin:
            config = {"sync_conf_url": origin + "/sync.conf", "enable_dht": True,
                      "dht_refresh_interval": 1.0}
            sender = self.start_node("dht-sender", command=self.peer_cli_command, **config)
            receiver = self.start_node("dht-receiver", **config)
            content = b"discovered through DHT only"
            (sender.share / "dht.txt").write_bytes(content)
            prefs = {"searchlan": False, "usetracker": False, "relay": False, "searchdht": True}
            owner = sender.http("POST", "folders", {"path": str(sender.share), "force": True, "version": 2, **prefs})
            receiver.http("POST", "folders", {"path": str(receiver.share), "force": True, "secret": owner["rosecret"], **prefs})
            received = receiver.share / "dht.txt"
            wait_until(lambda: received.is_file() and received.read_bytes() == content, timeout=20)

    @requires_version("v2", feature="discovery")
    def test_dht_discovers_peer_on_shared_utp_socket(self):
        self.check_dht_on_shared_utp_socket(listen_host="::")

    @requires_version("v2", feature="discovery")
    def test_dht_discovers_peer_after_shared_utp_port_fallback(self):
        self.check_dht_on_shared_utp_socket(listen_host=LOOPBACK, force_fallback=True)

    def check_dht_on_shared_utp_socket(self, *, listen_host, force_fallback=False):
        _, hub_port = next(self.ports)
        with self.start_hub(hub_port, "--no-tracker", "--dht", f"{LOOPBACK}:0",
                            "--public-host", LOOPBACK) as origin:
            with HTTP.open(origin + "/sync.conf", timeout=5) as response:
                dht_nodes = json.load(response)["dht_nodes"]
            config = {"enable_dht": True, "enable_utp": True, "tunnel_protocols": ["utp"],
                      "dht_refresh_interval": 1.0, "dht_query_timeout": 0.5,
                      "folder_defaults": {"use_dht": True}, "folder_config": {"dht_nodes": dht_nodes}}
            sender = self.make_node("dht-utp-sender", command=self.peer_cli_command,
                                    listen_host=listen_host, **config)
            if force_fallback:
                # Reserve the same IPv4 loopback UDP endpoint the sender
                # will try first, without listening on other interfaces.
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as occupied:
                    occupied.bind((LOOPBACK, sender.peer_port))
                    sender.start(10)
            else:
                sender.start(10)
            receiver = self.start_node("dht-utp-target", listen_host=listen_host, **config)
            for node in (sender, receiver):
                settings = node.http("GET", "client/settings")
                self.assertGreater(settings["dht_port"], 0)
                self.assertEqual(settings["dht_port"], settings["udp_port"])
                if force_fallback and node is sender:
                    self.assertNotEqual(settings["udp_port"], settings["listeningport"])
            payload = b"IPv4 DHT discovered a peer on its shared uTP socket"
            (sender.share / "dht-utp.txt").write_bytes(payload)
            created = sender.http("POST", "folders", {"path": str(sender.share), "force": True,
                                                     "version": 2, "searchlan": False})
            followed = receiver.http("POST", "folders", {"path": str(receiver.share),
                                                        "secret": created["rosecret"], "searchlan": False})
            self.assertTrue(receiver.http("GET", f"folders/{followed['id']}/prefs")["searchdht"])
            received = receiver.share / "dht-utp.txt"
            wait_until(lambda: received.is_file() and received.read_bytes() == payload, timeout=25)

    @requires_version("v2", feature="discovery")
    def test_lan_discovery_syncs_without_known_hosts(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind((LOOPBACK, 0))
            lan_port = probe.getsockname()[1]
        lan_mode = 1 if sys.platform == "darwin" else 2
        config = {"lan_discovery": True, "lan_port": lan_port,
                  "lan_discovery_mode": lan_mode, "bind_interface": LOOPBACK}
        sender = self.start_node("lan-sender", command=self.peer_command, **config)
        receiver = self.start_node("lan-receiver", **config)
        (sender.share / "discovered.txt").write_bytes(b"found over udp lan")
        owner = sender.http("POST", "folders", {"path": str(sender.share), "force": True, "version": 2, "searchlan": True})
        receiver.http("POST", "folders", {"path": str(receiver.share), "secret": owner["rosecret"],
                                          "searchlan": True})
        received = receiver.share / "discovered.txt"
        wait_until(lambda: received.is_file() and received.read_bytes() == b"found over udp lan")

    @requires_version("v2", feature="discovery")
    def test_daemon_discovers_and_syncs_via_sync_conf_and_tcp_tracker(self):
        tracker_port, hub_port = next(self.ports)
        with self.start_hub(hub_port, "--tracker", f"{LOOPBACK}:{tracker_port}",
                            "--public-host", LOOPBACK, "--refresh", "60") as origin:
            config = {"sync_conf_url": origin + "/sync.conf", "tracker_refresh_interval": 1.0}
            sender = self.start_node("tracker-sender", command=self.peer_command, **config)
            receiver = self.start_node("tracker-receiver", **config)
            content = b"discovered via tcp tracker!\n"
            (sender.share / "from_tracker.txt").write_bytes(content)
            # No known hosts and no LAN discovery.
            owner = sender.http("POST", "folders", {"path": str(sender.share), "force": True, "version": 2,
                                                       "searchlan": False, "usetracker": True, "relay": False})
            receiver.http("POST", "folders", {"path": str(receiver.share), "secret": owner["secret"],
                                              "searchlan": False, "usetracker": True, "relay": False})
            received = receiver.share / "from_tracker.txt"
            wait_until(lambda: received.is_file() and received.read_bytes() == content, timeout=15)
            reply = b"bidirectional over tracker discovery"
            (receiver.share / "reply.txt").write_bytes(reply)
            delivered = sender.share / "reply.txt"
            wait_until(lambda: delivered.is_file() and delivered.read_bytes() == reply, timeout=15)
