# SPDX-License-Identifier: MPL-2.0

"""Transfer files over independently configured transport and discovery paths."""

import socket

from client_adapters import LOOPBACK
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


class TransportTests(DaemonTestCase):
    port_pairs = 4

    def expect_file(self, node, name, data):
        path = node.share / name
        wait_for(f"{node.role} to receive {name}", 25, lambda: path.is_file() and path.read_bytes() == data)

    def online_transports(self, node, folder_id):
        peers = node.http("GET", f"folders/{folder_id}/peers")["peers"]
        return {peer["transport"] for peer in peers if peer.get("online") and peer.get("transport")}

    @requires_version("v2", feature="transport")
    def test_relay_fallback_then_tcp_upgrade_without_hub(self):
        tracker_port, conf_port = next(self.ports)
        relay_port, unreachable_port = next(self.ports)
        unreachable = socket.socket()
        self.addCleanup(unreachable.close)
        unreachable.bind((LOOPBACK, unreachable_port))  # Reserve it without listening.
        with self.start_hub(conf_port, "--tracker", f"{LOOPBACK}:{tracker_port}", "--public-host", LOOPBACK,
                            relay_port=relay_port):
            settings = {
                "trackers": [f"{LOOPBACK}:{tracker_port}"], "relays": [f"{LOOPBACK}:{relay_port}"],
                "tunnel_protocols": ["tcp", "relay"], "lan_discovery": False, "enable_dht": False,
                "external_port": unreachable_port, "relay_fallback_delay": 0.3,
                "direct_upgrade_interval": 0.5, "tracker_refresh_interval": 0.5,
            }
            sender = self.start_node("relay-source", command=self.peer_command, **settings)
            receiver = self.start_node("relay-recipient", tracker_protocols=["tcp"], **settings)
            toggles = {"searchlan": False, "searchdht": False, "usetracker": True, "relay": True}
            owner = sender.control("share_create", path=str(sender.share), version=2, **toggles)
            follower = receiver.http("POST", "folders", {
                "path": str(receiver.share), "secret": owner["rosecret"], **toggles,
            })
            fid = follower["id"]
            write(sender, "relayed.bin", b"relay path\n" * 16384)
            self.expect_file(receiver, "relayed.bin", b"relay path\n" * 16384)
            wait_for("an online relay peer before exposing a direct address", 20,
                     lambda: "relay" in self.online_transports(receiver, fid))

            receiver.connect(fid, sender)
            wait_for("direct TCP to replace the relayed connection", 20,
                     lambda: self.online_transports(receiver, fid) == {"tcp"})

        payload = b"direct after hub stopped\n"
        write(sender, "direct.bin", payload)
        destination = receiver.share / "direct.bin"
        # The destination becomes visible before an outbound reconciliation
        # finishes and publishes its successful transport status. Require both
        # observations within the original file-delivery deadline.
        wait_for("exact direct file and online TCP after the hub stops", 25, lambda: (
            destination.is_file() and destination.read_bytes() == payload
            and "tcp" in self.online_transports(receiver, fid)
        ))

    @requires_version("v2", feature="transport")
    def test_utp_only_transfers_both_directions(self):
        settings = {"enable_utp": True, "tunnel_protocols": ["utp"]}
        sender = self.start_node("utp-source", command=self.peer_command, **settings)
        receiver = self.start_node("utp-recipient", **settings)
        owner = sender.add("ab")
        follower = receiver.add("ab", owner["key"])
        receiver.connect(follower["id"], sender)
        write(sender, "utp.bin", b"uTP download" * 32768)
        self.expect_file(receiver, "utp.bin", b"uTP download" * 32768)
        write(receiver, "reply.txt", b"uTP upload")
        self.expect_file(sender, "reply.txt", b"uTP upload")
        wait_for("public peer status to report uTP", 10,
                 lambda: self.online_transports(receiver, follower["id"]) == {"utp"})

    @requires_version("rustle", feature="discovery")
    def test_dht_only_discovery_transfers_without_known_hosts(self):
        _, hub_port = next(self.ports)
        with self.start_hub(hub_port, "--no-tracker", "--dht", f"{LOOPBACK}:0",
                            "--public-host", LOOPBACK) as origin:
            settings = {"enable_dht": True, "sync_conf_url": origin + "/sync.conf",
                        "lan_discovery": False, "dht_query_timeout": 1, "dht_refresh_interval": 0.5}
            sender = self.start_node("dht-source", command=self.peer_command, **settings)
            receiver = self.start_node("dht-recipient", **settings)
            toggles = {"searchlan": False, "searchdht": True, "usetracker": False, "relay": False}
            owner = sender.control("share_create", path=str(sender.share), version=4, **toggles)
            follower = receiver.http("POST", "folders", {
                "path": str(receiver.share), "secret": owner["secret"], **toggles,
            })
            write(sender, "discovered.txt", b"DHT discovered the source")
            self.expect_file(receiver, "discovered.txt", b"DHT discovered the source")
            write(receiver, "reply.txt", b"DHT peers can sync in reverse")
            self.expect_file(sender, "reply.txt", b"DHT peers can sync in reverse")
            self.assertFalse(receiver.http("GET", f"folders/{follower['id']}/knownhosts")["knownhosts"])

    @requires_version("v2", feature="transport")
    def test_ipv6_only_direct_tcp_transfer(self):
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
        sender = self.start_node("ipv6-source", command=self.peer_command, listen_host="::1")
        receiver = self.start_node("ipv6-recipient", listen_host="::1")
        owner = sender.add("ab")
        follower = receiver.add("ab", owner["read_key"])
        route = f"folders/{follower['id']}/knownhosts"
        known = receiver.http("POST", route, {"host": "::1", "port": sender.peer_port})
        self.assertEqual((known["host"], known["port"]), ("::1", sender.peer_port))
        self.assertEqual(receiver.http("GET", route)["knownhosts"], [known])
        write(sender, "ipv6.bin", b"IPv6 loopback" * 16384)
        self.expect_file(receiver, "ipv6.bin", b"IPv6 loopback" * 16384)
        wait_for("public peer status to report a direct IPv6 connection", 10, lambda: any(
            peer["address"] == f"[::1]:{sender.peer_port}" and peer.get("transport") == "tcp" and peer.get("online")
            for peer in receiver.http("GET", f"folders/{follower['id']}/peers")["peers"]
        ))
