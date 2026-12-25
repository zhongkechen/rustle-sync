# SPDX-License-Identifier: MPL-2.0

"""Transfer files over independently configured transport and discovery paths."""

import socket
import time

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

    def wait_for_idle_cadence(self, label, completed, authenticated):
        # Observe the transition away from the normal 3s cadence before
        # starting the steady-state 25s tunnel measurement. A count of two
        # alone may still be inside the verified idle warmup.
        last_count, last_change = completed(), time.monotonic()

        def settled():
            nonlocal last_count, last_change
            now = time.monotonic()
            current = completed()
            if current != last_count:
                last_count, last_change = current, now
            return authenticated() and now - last_change >= 5

        wait_for(label, 18, settled)

    @requires_version("v2", feature="transport")
    def test_idle_direct_reconciliation_reduces_tunnels_and_wakes_for_edits(self):
        # Production synchronization cadence, one known-host initiator:
        # the peer has no alternative path by which to mask the retry.
        settings = {"folder_rescan_interval": 3, "lan_discovery": False, "enable_dht": False,
                    "tunnel_protocols": ["tcp"]}
        source = self.start_node("idle-source", command=self.peer_command, **settings)
        target = self.start_node("idle-target", **settings)
        owner = source.add("ab")
        follower = target.add("ab", owner["key"])
        target.connect(follower["id"], source)
        write(source, "initial.txt", b"initial state")
        self.expect_file(target, "initial.txt", b"initial state")

        def completed():
            return target.http("GET", "client/session")["completed_tunnels"]

        self.wait_for_idle_cadence("settled authenticated direct reconcile", completed,
                                   lambda: completed() >= 2)
        start = completed()
        # Deliberate measurement interval, not a synchronization sleep.
        time.sleep(25)
        count = completed() - start
        print(f"Idle direct completed tunnels in 25s: {count}", flush=True)
        self.assertGreaterEqual(count, 1, "Remote-only peers still require periodic polling")
        self.assertLessEqual(count, 4, "Idle tunnel budget exceeded")
        wait_for("next idle poll", 18, lambda: completed() > start + count)
        write(target, "local-wakeup.txt", b"local edit bypasses idle cooldown")
        wait_for("local edit during cooldown", 6, lambda: (
            (source.share / "local-wakeup.txt").is_file()
            and (source.share / "local-wakeup.txt").read_bytes() == b"local edit bypasses idle cooldown"
        ))
        write(source, "remote-wakeup.txt", b"remote-only edit")
        wait_for("remote update despite bounded idle polling", 18, lambda: (
            (target.share / "remote-wakeup.txt").is_file()
            and (target.share / "remote-wakeup.txt").read_bytes() == b"remote-only edit"
        ))

    @requires_version("v2", feature="transport")
    def test_idle_relay_reconciliation_reduces_tunnels(self):
        tracker_port, conf_port = next(self.ports)
        relay_port, unreachable_port = next(self.ports)
        with socket.socket() as unreachable:
            unreachable.bind((LOOPBACK, unreachable_port))
            with self.start_hub(conf_port, "--tracker", f"{LOOPBACK}:{tracker_port}",
                                "--public-host", LOOPBACK, relay_port=relay_port):
                settings = {
                    "trackers": [f"{LOOPBACK}:{tracker_port}"], "relays": [f"{LOOPBACK}:{relay_port}"],
                    "external_port": unreachable_port, "relay_fallback_delay": 0.3,
                    "lan_discovery": False, "enable_dht": False, "folder_rescan_interval": 3,
                }
                # Exercise the peer's normal Tracker selection and relay fallback.
                # Restrict only the target's transport: both advertised TCP
                # endpoints are unreachable, and no known hosts or LAN discovery
                # can provide a direct route. The peer may need to attempt a
                # preferred Tracker transport before falling back to TCP.
                source = self.start_node("idle-relay-source", command=self.peer_command,
                                         tunnel_protocols=["tcp", "relay"], **settings)
                target = self.start_node("idle-relay-target", tunnel_protocols=["relay"],
                                         tracker_protocols=["tcp"], **settings)
                toggles = {"searchlan": False, "searchdht": False, "usetracker": True, "relay": True}
                owner = source.control("share_create", path=str(source.share), version=2, **toggles)
                folder = target.http("POST", "folders", {
                    "path": str(target.share), "secret": owner["secret"], **toggles,
                })
                fid = folder["id"]
                write(source, "initial.txt", b"relay initial state")
                self.expect_file(target, "initial.txt", b"relay initial state")
                wait_for("relay is the only online transport", 15,
                         lambda: self.online_transports(target, fid) == {"relay"})

                def completed():
                    return target.http("GET", "client/session")["completed_outbound_tunnels"]

                self.wait_for_idle_cadence("settled authenticated relay reconcile", completed,
                                           lambda: target.http("GET", "client/session")["completed_tunnels"] >= 2)
                start = completed()
                time.sleep(25)
                count = completed() - start
                print(f"Idle relay completed outbound tunnels in 25s: {count}", flush=True)
                # The assisting peer may initiate its own tunnels, so only
                # constrain the tested target's outgoing contact scheduler.
                self.assertLessEqual(count, 4, "Idle outgoing relay tunnel budget exceeded")
                # A disconnected tunnel is allowed to leave the existing
                # five-second online window during idle cooldown. Observe
                # the authenticated transport at the next bounded poll.
                wait_for("relay remains the only online transport after idle polling", 15,
                         lambda: self.online_transports(target, fid) == {"relay"})
                write(target, "local-relay.txt", b"local relay wake")
                wait_for("local update via relay", 10, lambda: (
                    (source.share / "local-relay.txt").is_file()
                    and (source.share / "local-relay.txt").read_bytes() == b"local relay wake"
                ))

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
