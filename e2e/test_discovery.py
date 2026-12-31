# SPDX-License-Identifier: MPL-2.0

"""LAN, Tracker and DHT discovery workflows."""

import hashlib
from ipaddress import IPv6Address
from contextlib import suppress
import base64
import ssl
import time
import json
from select import select
import socket
import socketserver
import struct
from threading import Event, Lock, Thread
import sys

from client_adapters import HTTP, LOOPBACK, allocate_lan_port
from compat import allocate_ports
from disk_contract import decode, encode
from fixtures import DaemonTestCase
from http_helpers import wait_until
from profiles import requires_version
from sync_scenarios import observe_for, progress, wait_for
from test_recovery import count_downstream_from
from standard_tls_peer import context, exchange
from lan_handshake_peer import run_listener


class DiscoveryTests(DaemonTestCase):
    port_pairs = 6

    def serve_fixture(self, server):
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def dht_seed(self, ports, observed=None):
        def compact(port):
            return socket.inet_aton(LOOPBACK) + struct.pack("!H", port)

        class Seed(socketserver.BaseRequestHandler):
            def handle(self):
                packet, udp = self.request
                query = decode(packet)
                result = {b"id": b"s" * 20}
                reply = {b"t": query[b"t"], b"y": b"r", b"r": result}
                if query.get(b"q") == b"get_peers":
                    result[b"values"] = [compact(port) for port in ports]
                    if observed is not None:
                        reply[b"ip"] = compact(observed)
                udp.sendto(encode(reply), self.client_address)

        port = self.serve_fixture(socketserver.UDPServer((LOOPBACK, 0), Seed))
        return f"{LOOPBACK}:{port}"

    @requires_version("rustle", feature="discovery")
    def test_dht_excludes_observed_and_hairpin_addresses_but_keeps_other_ports(self):
        sender = self.start_node("source", command=self.peer_command)
        owner = sender.add("ab")
        payload = b"another device using the same IP"
        (sender.share / "other.txt").write_bytes(payload)
        target = self.make_node("target", listen_host="0.0.0.0", enable_ipv6=False,
                                enable_dht=True, dht_refresh_interval=0.5, max_parallel_peers=4)
        # Forward one unknown port back into the real daemon. The other port
        # is already identified by the DHT node's view of our UDP source.
        proxy, chunks = count_downstream_from(target.peer_port)
        attempts = []

        def count_dial(request, address):
            attempts.append(address)
            return True

        proxy.verify_request = count_dial
        hairpin = self.serve_fixture(proxy)
        with socket.socket() as mapped:
            mapped.bind((LOOPBACK, 0))
            mapped.listen()
            observed = mapped.getsockname()[1]
            seed = self.dht_seed([observed, target.peer_port, hairpin, sender.peer_port], observed)
            target.config["dht_bootstrap_nodes"] = [seed]
            target.start(10)
            folder = target.http("POST", "folders", {
                "secret": owner["read_key"], "path": str(target.share), "searchdht": True,
                "searchlan": False, "usetracker": False, "relay": False,
            })
            received = target.share / "other.txt"
            route = f"folders/{folder['id']}/peers"

            def addresses():
                return [row["address"] for row in target.http("GET", route)["peers"]]

            wait_for("looped-back handshake and DHT-only file delivery", 15, lambda: (
                chunks and received.is_file() and received.read_bytes() == payload
                and f"{LOOPBACK}:{hairpin}" not in addresses()
            ))

            def check():
                self.assertEqual(addresses(), [f"{LOOPBACK}:{sender.peer_port}"])
                self.assertEqual(len(attempts), 1)
                readable, _, _ = select([mapped], [], [], 0)
                self.assertFalse(readable, "dialed the UDP endpoint reported by the DHT")

            # Cover repeated get_peers replies and the first failed-contact retry.
            observe_for("no self addresses or repeated hairpin dials", 3, check)

    @requires_version("v2", feature="discovery")
    def test_tracker_prefers_verified_direct_route_and_recovers_on_loss(self):
        # The Tracker advertises one reachable external endpoint, followed by
        # a distinct unusable local endpoint of the *same* peer. Both fixture
        # listeners are loopback-only: no traffic goes to an actual private LAN.
        # The selected peer only registers and supplies files. All diagnostic
        # queries and dial/transfer assertions concern the selected target.
        key = exchange({"operation": "generate"})
        share = bytes.fromhex(key["share"])
        registered = Event()
        advertise_alternate = Event()
        primary_lost = Event()
        lock = Lock()
        registrations = {}
        target_id = None
        primary_connections = []
        counts = {"primary": 0, "alternate": 0, "replies": 0}

        def compact(port):
            return socket.inet_aton(LOOPBACK) + struct.pack("!H", port)

        class Tracker(socketserver.StreamRequestHandler):
            def handle(self):
                self.request.settimeout(5)
                try:
                    while header := self.rfile.read(4):
                        size = struct.unpack("!I", header)[0]
                        if size == 0:
                            continue
                        if size > 8192:
                            return
                        request = decode(self.rfile.read(size))
                        if request.get(b"m") != b"get_peers":
                            return
                        peers = []
                        if request.get(b"share") == share:
                            pid = request[b"peer"]
                            with lock:
                                if target_id is None:
                                    registrations["source"] = pid
                                    registered.set()
                                elif pid == target_id and pid != registrations.get("source"):
                                    item = {b"p": registrations["source"], b"a": compact(primary_port)}
                                    if advertise_alternate.is_set():
                                        item[b"la"] = compact(alternate_port)
                                        item[b"la_list"] = encode([compact(alternate_port)])
                                        counts["replies"] += 1
                                    peers = [item]
                        reply = encode({b"m": b"peers", b"share": request[b"share"], b"peers": peers})
                        self.wfile.write(struct.pack("!I", len(reply)) + reply)
                except (OSError, EOFError):
                    return

        server = socketserver.ThreadingTCPServer((LOOPBACK, 0), Tracker)
        server.daemon_threads = True
        tracker = self.serve_fixture(server)
        config = {"enable_dht": False, "lan_discovery": False, "enable_utp": False,
                  "folder_config": {"trackers": [{"addr": f"{LOOPBACK}:{tracker}"}]},
                  "tunnel_protocols": ["tcp"]}
        prefs = {"searchlan": False, "searchdht": False, "usetracker": True, "relay": False}
        source = self.start_node("direct-source", command=self.peer_command, **config)
        source.control("share_join", path=str(source.share), secret=key["write_key"], **prefs)
        primary, primary_bytes = count_downstream_from(source.peer_port)
        alternate, alternate_bytes = count_downstream_from(source.peer_port)
        primary_port = primary.server_address[1]
        alternate_port = alternate.server_address[1]

        def primary_dial(request, address):
            with lock:
                counts["primary"] += 1
                if primary_lost.is_set():
                    return False
                primary_connections.append(request)
                return True

        def alternate_dial(request, address):
            with lock:
                counts["alternate"] += 1
            return primary_lost.is_set()

        primary.verify_request = primary_dial
        alternate.verify_request = alternate_dial
        self.serve_fixture(primary)
        self.serve_fixture(alternate)
        wait_for("source registered on isolated Tracker", 10, registered.is_set)
        target = self.start_node("direct-target", tracker_protocols=["tcp"], tracker_refresh_interval=0.5,
                                 folder_rescan_interval=0.5, max_parallel_peers=4, **config)
        # Only the target ever receives the synthetic candidate addresses;
        # any connection to the two proxies is therefore a target-side dial.
        tested_peer_id = bytes.fromhex(target.http("GET", "client")["peerid"])
        with lock:
            target_id = tested_peer_id
        folder = target.http("POST", "folders", {
            "secret": key["read_key"], "path": str(target.share), **prefs,
        })
        self.assertEqual(target.http("GET", f"folders/{folder['id']}/knownhosts")["knownhosts"], [])
        (source.share / "first.txt").write_bytes(b"first direct route")
        first = target.share / "first.txt"
        wait_for("first file and completed direct reconciliation", 20, lambda: (
            first.is_file() and first.read_bytes() == b"first direct route"
            and counts["primary"] > 0 and bool(primary_bytes)
            and target.http("GET", "client/session")["completed_outbound_tunnels"] >= 1
        ))
        initial = sum(primary_bytes)
        advertise_alternate.set()
        wait_for("repeated ambiguous local candidate announcements", 10, lambda: counts["replies"] >= 3)
        (source.share / "second.txt").write_bytes(b"second direct route")
        second = target.share / "second.txt"
        wait_for("new file still uses the direct route", 20, lambda: (
            second.is_file() and second.read_bytes() == b"second direct route"
            and sum(primary_bytes) > initial
        ))
        observe_for("alternate endpoint is not repeatedly dialed", 4,
                    lambda: self.assertEqual(counts["alternate"], 0))

        # The preferred route is now broken. The very same local candidate is
        # reachable, and must be retried rather than permanently blacklisted.
        with lock:
            primary_lost.set()
            # Break any already-open tunnel too, not just future connects.
            # The remote peer may keep its TCP session open across updates.
            for connection in primary_connections:
                with suppress(OSError):
                    connection.shutdown(socket.SHUT_RDWR)
        (source.share / "third.txt").write_bytes(b"new route after direct loss")
        third = target.share / "third.txt"
        wait_for("fallback to the previously suppressed endpoint", 25, lambda: (
            third.is_file() and third.read_bytes() == b"new route after direct loss"
            and counts["alternate"] > 0 and bool(alternate_bytes)
        ))

    @requires_version("v2", feature="discovery")
    def test_tracker_refresh_preserves_retry_and_serializes_unverified_routes(self):
        # Every advertised route belongs to one real selected peer; only the
        # target receives these addresses. A rejected TCP connection supplies
        # real retry evidence and the forwarding gates make simultaneous
        # unauthenticated attempts observable, without judging the peer.
        key = exchange({"operation": "generate"})
        share = bytes.fromhex(key["share"])
        registered = Event()
        advertise_new = Event()
        release = Event()
        lock = Lock()
        registrations = {}
        target_id = None
        failed_times = []
        alternative_times = []
        replies = 0

        def compact(port):
            return socket.inet_aton(LOOPBACK) + struct.pack("!H", port)

        class Tracker(socketserver.StreamRequestHandler):
            def handle(self):
                nonlocal replies
                self.request.settimeout(5)
                try:
                    while header := self.rfile.read(4):
                        size = struct.unpack("!I", header)[0]
                        if size == 0:
                            continue
                        if size > 8192:
                            return
                        request = decode(self.rfile.read(size))
                        if request.get(b"m") != b"get_peers":
                            return
                        peers = []
                        if request.get(b"share") == share:
                            pid = request[b"peer"]
                            with lock:
                                if target_id is None:
                                    registrations["source"] = pid
                                    registered.set()
                                elif pid == target_id and pid != registrations.get("source"):
                                    item = {b"p": registrations["source"], b"a": compact(failed_port)}
                                    if advertise_new.is_set():
                                        item[b"la_list"] = encode([compact(port) for port in alternate_ports])
                                    peers = [item]
                                    replies += 1
                        reply = encode({b"m": b"peers", b"share": request[b"share"], b"peers": peers})
                        self.wfile.write(struct.pack("!I", len(reply)) + reply)
                except (OSError, EOFError):
                    return

        server = socketserver.ThreadingTCPServer((LOOPBACK, 0), Tracker)
        server.daemon_threads = True
        tracker = self.serve_fixture(server)
        config = {"enable_dht": False, "lan_discovery": False, "enable_utp": False,
                  "folder_config": {"trackers": [{"addr": f"{LOOPBACK}:{tracker}"}]},
                  "tunnel_protocols": ["tcp"]}
        prefs = {"searchlan": False, "searchdht": False, "usetracker": True, "relay": False}
        source = self.start_node("retry-source", command=self.peer_command, **config)
        source.control("share_join", path=str(source.share), secret=key["write_key"], **prefs)

        # Count a genuine connection accepted and immediately closed.
        failed, _ = count_downstream_from(source.peer_port)

        def reject(request, address):
            with lock:
                failed_times.append(time.monotonic())
            return False

        failed.verify_request = reject
        failed_port = self.serve_fixture(failed)
        alternate_ports = []
        for _ in range(2):
            alternate, _ = count_downstream_from(source.peer_port, release=release)

            def gate(request, address):
                with lock:
                    alternative_times.append(time.monotonic())
                return True

            alternate.verify_request = gate
            alternate_ports.append(self.serve_fixture(alternate))
        self.addCleanup(release.set)
        wait_for("source registered on isolated Tracker", 10, registered.is_set)
        target = self.start_node("retry-target", tracker_protocols=["tcp"], tracker_refresh_interval=0.5,
                                 folder_rescan_interval=0.5, max_parallel_peers=4, **config)
        tested_peer_id = bytes.fromhex(target.http("GET", "client")["peerid"])
        with lock:
            target_id = tested_peer_id
        folder = target.http("POST", "folders", {
            "secret": key["read_key"], "path": str(target.share), **prefs,
        })
        self.assertEqual(target.http("GET", f"folders/{folder['id']}/knownhosts")["knownhosts"], [])
        payload = b"retry recovery via newly advertised route"
        (source.share / "retry.txt").write_bytes(payload)
        wait_for("two failed connections and repeated Tracker replies", 12,
                 lambda: len(failed_times) >= 2 and replies >= 3)
        with lock:
            self.assertGreaterEqual(failed_times[1] - failed_times[0], 1.8,
                                    "unchanged advertisements canceled initial backoff")

        # The second failure requires a four-second backoff. Keep the Tracker
        # replying during the observation window; retry state must stay intact.
        observe_for("unchanged advertisements cannot reset retry backoff", 1.4,
                    lambda: self.assertEqual(len(failed_times), 2))

        # Newly advertised alternatives must be considered immediately even
        # while that failed endpoint is cooling down. Hold traffic before
        # authentication, so suppression cannot merely be an already verified
        # direct session. There should be one, not two, outbound candidate dials.
        advertise_new.set()
        wait_for("first new candidate dial", 8, lambda: bool(alternative_times))
        observe_for("one unauthenticated candidate for the same peer", 1.2,
                    lambda: self.assertEqual(len(alternative_times), 1))
        release.set()
        wait_for("delivery over freshly discovered candidate", 15, lambda: (
            (target.share / "retry.txt").is_file()
            and (target.share / "retry.txt").read_bytes() == payload
            and target.http("GET", "client/session")["completed_outbound_tunnels"] >= 1
        ))
        print("Retry backoff maintained; one outstanding direct dial before authentication", flush=True)

    @requires_version("v2", feature="discovery")
    def test_relay_fallback_preserves_failed_direct_retry_history(self):
        # Only the tested target receives the synthetic Tracker addresses.
        # The two loopback listeners reject actual TCP handshakes; the real
        # assisting peer supplies data over the real relay and later TCP.
        key = exchange({"operation": "generate"})
        share = bytes.fromhex(key["share"])
        registered, recover = Event(), Event()
        lock = Lock()
        source_id = target_id = None
        failed_times = [[], []]
        failed_ports = []

        def compact(port):
            return socket.inet_aton(LOOPBACK) + struct.pack("!H", port)

        class Tracker(socketserver.StreamRequestHandler):
            def handle(self):
                nonlocal source_id
                self.request.settimeout(5)
                try:
                    while header := self.rfile.read(4):
                        size = struct.unpack("!I", header)[0]
                        if size == 0:
                            continue
                        if size > 8192:
                            return
                        request = decode(self.rfile.read(size))
                        if request.get(b"m") != b"get_peers":
                            continue
                        peers = []
                        if request.get(b"share") == share:
                            with lock:
                                pid = request[b"peer"]
                                if target_id is None:
                                    source_id = pid
                                    registered.set()
                                elif pid == target_id and source_id:
                                    routes = [*failed_ports]
                                    if recover.is_set():
                                        routes.insert(0, recovered_port)
                                    peers = [{b"p": source_id, b"a": compact(routes[0]),
                                              b"la_list": encode([compact(port) for port in routes[1:]])}]
                        reply = encode({b"m": b"peers", b"share": request[b"share"], b"peers": peers})
                        self.wfile.write(struct.pack("!I", len(reply)) + reply)
                except (OSError, EOFError):
                    return

        tracker_server = socketserver.ThreadingTCPServer((LOOPBACK, 0), Tracker)
        tracker_server.daemon_threads = True
        tracker = self.serve_fixture(tracker_server)
        relay_port, conf_port = next(self.ports)
        with self.start_hub(conf_port, "--no-tracker", "--public-host", LOOPBACK, relay_port=relay_port):
            settings = {
                "enable_dht": False, "lan_discovery": False, "enable_utp": False,
                "folder_config": {"trackers": [{"addr": f"{LOOPBACK}:{tracker}"}]},
                "relays": [f"{LOOPBACK}:{relay_port}"],
                "tunnel_protocols": ["tcp", "relay"],
                "relay_fallback_delay": 0.3, "direct_upgrade_interval": 0.5,
                "tracker_protocols": ["tcp"], "tracker_refresh_interval": 0.5,
                "folder_rescan_interval": 0.5,
            }
            prefs = {"searchlan": False, "searchdht": False, "usetracker": True, "relay": True}
            source = self.start_node("relay-retry-source", command=self.peer_command, **settings)
            source.control("share_join", path=str(source.share), secret=key["write_key"], **prefs)
            for i in range(2):
                rejected, _ = count_downstream_from(source.peer_port)

                def reject(request, address, i=i):
                    with lock:
                        failed_times[i].append(time.monotonic())
                    return False

                rejected.verify_request = reject
                failed_ports.append(self.serve_fixture(rejected))
            recovered, _ = count_downstream_from(source.peer_port)
            recovered_port = self.serve_fixture(recovered)
            wait_for("assisting peer registered", 10, registered.is_set)
            target = self.start_node("relay-retry-target", **settings)
            with lock:
                target_id = bytes.fromhex(target.http("GET", "client")["peerid"])
            folder = target.http("POST", "folders", {
                "secret": key["read_key"], "path": str(target.share), **prefs,
            })
            payload = b"relay data while two direct routes fail"
            (source.share / "via-relay.txt").write_bytes(payload)
            received = target.share / "via-relay.txt"
            wait_for("first direct attempt", 10, lambda: any(failed_times))
            with lock:
                deadline = min(times[0] for times in failed_times if times) + 12
            wait_for("relay delivery with two unreachable direct routes", 25,
                     lambda: received.is_file() and received.read_bytes() == payload)
            # Hold the same twelve-second workload on both the old and fixed
            # implementations, regardless of how quickly a retry is attempted.
            time.sleep(max(0, deadline - time.monotonic()))
            with lock:
                counts = [sum(t < deadline for t in times) for times in failed_times]
                print(f"Target direct dials in 12 seconds: {counts}", flush=True)
            window_stats = target.http("GET", "client/session").get("outbound_contacts")
            if window_stats is not None:
                print(f"Target outbound contact totals at 12 seconds: {window_stats}", flush=True)
            wait_for("three direct attempts per route", 25,
                     lambda: all(len(times) >= 3 for times in failed_times))
            with lock:
                intervals = [[round(b - a, 3) for a, b in zip(times, times[1:])] for times in failed_times]
                print(f"Target direct retry intervals (seconds): {intervals}", flush=True)
                for gaps in intervals:
                    self.assertGreaterEqual(gaps[0], 1.8, "Relay reset first direct failure")
                    self.assertGreaterEqual(gaps[1], 3.8, "Relay reset second direct failure")

            # Both routes should now be cooling down for at least eight seconds.
            # A new file must still arrive over the relay, without needing a
            # direct retry to wake the independently scheduled relay poll.
            with lock:
                before = [len(times) for times in failed_times]
            (source.share / "relay-update.txt").write_bytes(b"independent relay poll")
            target.http("POST", f"folders/{folder['id']}/rescan")
            updated = target.share / "relay-update.txt"
            wait_for("relay update independent of direct retries", 7,
                     lambda: updated.is_file() and updated.read_bytes() == b"independent relay poll")
            with lock:
                for observed, times in zip(before, failed_times):
                    if len(times) > observed and observed >= 3:
                        self.assertGreaterEqual(times[observed] - times[observed - 1], 7.8)

            stats = target.http("GET", "client/session")["outbound_contacts"]
            self.assertGreaterEqual(stats["direct_failures"], 6)
            self.assertGreater(stats["relay_attempts"], 0)
            self.assertEqual(stats["direct_attempts"],
                             stats["direct_failures"] + stats["direct_reconciled"])
            print(f"Target outbound contact totals: {stats}", flush=True)
            # A newly advertised real route must not inherit the failed routes'
            # backoff or wait for their deadlines.
            recover.set()
            wait_for("new reachable route reconciles directly", 15, lambda: any(
                row.get("online") and row.get("transport") == "tcp"
                for row in target.http("GET", f"folders/{folder['id']}/peers")["peers"]
            ))
            (source.share / "direct-update.txt").write_bytes(b"after direct recovery")
            direct = target.share / "direct-update.txt"
            wait_for("exact content after direct recovery", 15,
                     lambda: direct.is_file() and direct.read_bytes() == b"after direct recovery")

    @requires_version("rustle", feature="discovery")
    def test_dht_rechecks_cached_candidates_after_tracker_observation(self):
        with socket.socket() as mapped:
            mapped.bind((LOOPBACK, 0))
            # Listen before advertising the endpoint. On macOS a TCP connect
            # started while a socket is bound but not listening may complete
            # later, when listen() is called. That is not a new DHT dial.
            mapped.listen()
            port = mapped.getsockname()[1]

            class Tracker(socketserver.StreamRequestHandler):
                def handle(self):
                    size = int.from_bytes(self.rfile.read(4), "big")
                    query = decode(self.rfile.read(size))
                    reply = encode({b"m": b"peers", b"share": query[b"share"], b"peers": [],
                                    b"ea": socket.inet_aton(LOOPBACK) + struct.pack("!H", port)})
                    self.wfile.write(struct.pack("!I", len(reply)) + reply)

            tracker = self.serve_fixture(socketserver.TCPServer((LOOPBACK, 0), Tracker))
            target = self.start_node("target", enable_dht=True, dht_refresh_interval=0.5,
                                     dht_bootstrap_nodes=[self.dht_seed([port])],
                                     trackers=[f"{LOOPBACK}:{tracker}"], tracker_protocols=["tcp"],
                                     tracker_refresh_interval=0.5, tunnel_protocols=["tcp"])
            folder = target.http("POST", "folders", {
                "version": 2, "path": str(target.share), "searchdht": True,
                "searchlan": False, "usetracker": False, "relay": False,
            })
            route = f"folders/{folder['id']}"

            def candidates():
                return [row["address"] for row in target.http("GET", route + "/peers")["peers"]]

            wait_for("unidentified DHT endpoint", 10, lambda: candidates() == [f"{LOOPBACK}:{port}"])
            # Accept the initial, legitimate DHT dial and keep its handshake
            # outstanding until the Tracker has identified the endpoint. This
            # establishes a causal boundary: no delayed pre-observation TCP
            # handshake can be mistaken for a subsequent redial.
            wait_for("initial DHT connection", 10, lambda: select([mapped], [], [], 0)[0])
            initial, _ = mapped.accept()
            with initial:
                target.http("PATCH", route + "/prefs", {"usetracker": True})
                wait_for("Tracker identifies the cached endpoint as local", 10, lambda: not candidates())
                self.assertFalse(select([mapped], [], [], 0)[0], "duplicate in-flight DHT dial")
            # Closing the pending handshake now allows the worker to finish
            # and retry, which must not create another connection.

            def check():
                self.assertFalse(candidates())
                readable, _, _ = select([mapped], [], [], 0)
                self.assertFalse(readable, "redialed the endpoint identified by the Tracker")

            observe_for("subsequent replies cannot restore a self address", 3, check)

    def check_advanced_discovery(self, owner, member, *, tracker):
        prefs = {"searchlan": not tracker, "usetracker": tracker}
        owner_id = owner.control("advanced_create", path=str(owner.share), **prefs)["id"]
        content = b"advanced data after explicit approval"
        (owner.share / "approval.txt").write_bytes(content)
        invite = owner.control("advanced_invite", id=owner_id, role="read", require_approval=True)["invite"]
        member_id = member.http("POST", "advanced", {
            "path": str(member.share), "invite": invite, **prefs,
        })["id"]
        member_route = f"advanced/{member_id}"
        received = member.share / "approval.txt"
        self.assertEqual(member.http("GET", member_route)["role"], "pending")
        def pending():
            return owner.control("advanced_pending", id=owner_id)["requests"]

        wait_until(pending, timeout=25)
        # The peer's request ID is only an input to the approval operation.
        request = pending()[0]
        self.assertFalse(received.exists(), "Discovery must not grant access before approval")
        # The pending enrollment must survive restart without a configured address.
        member.stop()
        member.start(10)
        self.assertEqual(member.http("GET", member_route)["role"], "pending")
        owner.control("advanced_set_member", id=owner_id, member=request["id"], action="approve", role="read")
        wait_until(lambda: member.http("GET", member_route)["role"] == "read", timeout=25)
        wait_until(lambda: received.is_file() and received.read_bytes() == content, timeout=25)

    @requires_version("v3", feature="advanced")
    def test_advanced_enrollment_discovers_owner_via_self_hosted_tracker(self):
        tracker_port, hub_port = next(self.ports)
        with self.start_hub(hub_port, "--tracker", f"{LOOPBACK}:{tracker_port}",
                            "--public-host", LOOPBACK) as origin:
            config = {"sync_conf_url": origin + "/sync.conf", "tracker_refresh_interval": 0.5,
                      "lan_discovery": False, "enable_dht": False}
            owner = self.start_node("advanced-tracker-owner", command=self.peer_command, **config)
            member = self.start_node("advanced-tracker-member", tracker_protocols=["tcp"], **config)
            self.check_advanced_discovery(owner, member, tracker=True)

    @requires_version("v3", feature="advanced")
    def test_advanced_enrollment_discovers_owner_via_lan(self):
        lan_port = allocate_lan_port(self.command, self.peer_command)
        # Only the owner advertises a pending invitation. Loopback does not
        # advertise broadcast capability on Linux, so use IPv4 multicast.
        config = {"lan_discovery": True, "lan_port": lan_port,
                  "lan_discovery_mode": 1, "bind_interface": LOOPBACK}
        owner = self.start_node("advanced-lan-owner", command=self.peer_command, **config)
        member = self.start_node("advanced-lan-member", **config)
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
                      "tracker_refresh_interval": 1.0, "lan_discovery": False, "enable_dht": False}
            sender = self.start_node("tracker-python", command=self.peer_cli_command, **config)
            receiver = self.start_node("tracker-target", **config)
            content = b"discovered using the shared uTP Tracker socket"
            prefs = {"searchlan": False, "searchdht": False, "usetracker": True, "relay": False}
            folder = sender.control("share_create", path=str(sender.share), version=2, **prefs)
            (sender.share / "from-utp-tracker.txt").write_bytes(content)
            receiver.http("POST", "folders", {"path": str(receiver.share), "force": True, "secret": folder["rosecret"], **prefs})
            received = receiver.share / "from-utp-tracker.txt"
            wait_until(lambda: received.is_file() and received.read_bytes() == content, timeout=30)

    def _ipv6_lan_log_paths(self, *nodes):
        multicast = []
        fallback = []
        for node in nodes:
            text = node.log.read_text(encoding="utf-8", errors="replace") if node.log.is_file() else ""
            for line in text.splitlines():
                lowered = line.lower()
                if "ipv6 lan multicast" in lowered:
                    multicast.append(line.strip())
                if "ipv6 lan loopback unicast fallback" in lowered:
                    fallback.append(line.strip())
        return multicast, fallback

    @requires_version("v2", feature="discovery")
    def test_daemon_discovers_peer_on_ipv6_loopback(self):
        prefs = {"searchlan": True, "searchdht": False, "usetracker": False, "relay": False}
        for reverse in (False, True):
            with self.subTest(receiver_first=reverse):
                lan_port = allocate_lan_port(self.command, self.peer_cli_command, host="::1")
                # Concrete ::1 listeners never open an IPv4 LAN socket. Binding
                # ::1 keeps discovery on IPv6 even if a dual-stack listener is
                # introduced later. Verbose logs distinguish multicast from
                # the loopback unicast fallback without treating TCP as proof
                # of group delivery.
                config = {"lan_discovery": True, "lan_discovery_mode": 1,
                          "bind_interface": "::1", "lan_port": lan_port,
                          "enable_dht": False, "enable_utp": False,
                          "tunnel_protocols": ["tcp"]}
                sender = self.make_node(f"ip6-source-{int(reverse)}", command=self.peer_cli_command,
                                        listen_host="::1", serve_args=("--verbose",), **config)
                receiver = self.make_node(f"ip6-target-{int(reverse)}", listen_host="::1",
                                          serve_args=("--verbose",), **config)
                try:
                    for node in ((receiver, sender) if reverse else (sender, receiver)):
                        node.start(10)
                    content = b"learned via IPv6 only"
                    folder = sender.control("share_create", path=str(sender.share), version=2, **prefs)
                    (sender.share / "ip6.txt").write_bytes(content)
                    joined = receiver.http("POST", "folders", {
                        "path": str(receiver.share), "force": True, "secret": folder["rosecret"], **prefs,
                    })
                    route = f"folders/{joined['id']}"
                    self.assertEqual(receiver.http("GET", route + "/knownhosts")["knownhosts"], [])
                    received = receiver.share / "ip6.txt"

                    def ipv6_session():
                        for peer in receiver.http("GET", route + "/peers")["peers"]:
                            if not peer.get("online") or peer.get("transport") != "tcp" or peer.get("discovered"):
                                continue
                            address = peer.get("address") or ""
                            host, port = address, None
                            if address.startswith("["):
                                host, sep, port = address[1:].partition("]:")
                                if not sep or not port.isdecimal():
                                    continue
                            try:
                                parsed = IPv6Address(host)
                            except ValueError:
                                continue
                            if parsed.ipv4_mapped is None:
                                # Incoming roster rows store the remote IPv6
                                # address without a port; outgoing rows keep
                                # the discovered `[addr]:port` endpoint.
                                direction = ("target initiated" if port == str(sender.peer_port)
                                             else "peer initiated")
                                return {"family": "ipv6", "address": address, "direction": direction}
                        return None

                    session = None

                    def complete():
                        nonlocal session
                        if not received.is_file() or received.read_bytes() != content:
                            return False
                        session = ipv6_session()
                        return session is not None

                    wait_for("exact file and authenticated IPv6 LAN-discovered TCP peer", 20, complete)
                    self.assertEqual(receiver.http("GET", route + "/knownhosts")["knownhosts"], [])
                    multicast, fallback = self._ipv6_lan_log_paths(sender, receiver)
                    self.assertTrue(multicast, "Expected IPv6 multicast join or send diagnostics")
                    self.assertTrue(
                        any("accepted" in line.lower() for line in fallback),
                        f"Expected IPv6 loopback unicast fallback send to be accepted: {fallback!r}",
                    )
                    progress(
                        f"IPv6 LAN discovery destination: multicast={multicast[-1]!r}; "
                        f"loopback unicast fallback={fallback[-1]!r}"
                    )
                    progress(
                        f"IPv6 LAN peer session: family={session['family']}; "
                        f"address={session['address']}; direction={session['direction']}"
                    )
                    progress(f"IPv6 LAN file result: exact bytes; receiver_first={reverse}")
                finally:
                    receiver.stop()
                    sender.stop()

        with self.subTest(ipv4_control=True):
            lan_port = allocate_lan_port(self.command, self.peer_cli_command, host="::1")
            # An IPv4 literal disables the IPv6 LAN socket. Combined with ::1
            # listeners, IPv4 discovery cannot create a peer session.
            config = {"lan_discovery": True, "lan_discovery_mode": 1,
                      "bind_interface": LOOPBACK, "lan_port": lan_port,
                      "enable_dht": False, "enable_utp": False,
                      "tunnel_protocols": ["tcp"]}
            sender = self.make_node("ip6-ipv4-control-source", command=self.peer_cli_command,
                                    listen_host="::1", **config)
            receiver = self.make_node("ip6-ipv4-control-target", listen_host="::1", **config)
            try:
                sender.start(10)
                receiver.start(10)
                folder = sender.control("share_create", path=str(sender.share), version=2, **prefs)
                (sender.share / "ip6.txt").write_bytes(b"must not arrive over IPv4")
                joined = receiver.http("POST", "folders", {
                    "path": str(receiver.share), "force": True, "secret": folder["rosecret"], **prefs,
                })
                route = f"folders/{joined['id']}"
                self.assertEqual(receiver.http("GET", route + "/knownhosts")["knownhosts"], [])
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    self.assertFalse(
                        (receiver.share / "ip6.txt").exists(),
                        "IPv4-only LAN bind must not sync the IPv6 loopback share",
                    )
                    online = [
                        peer for peer in receiver.http("GET", route + "/peers")["peers"]
                        if peer.get("online") and not peer.get("discovered")
                    ]
                    self.assertEqual(online, [], f"IPv4 control observed a live peer: {online!r}")
                    time.sleep(0.2)
                progress("IPv6 LAN IPv4 control: no file and no authenticated peer")
            finally:
                receiver.stop()
                sender.stop()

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
                      "tracker_refresh_interval": 1.0, "relay_fallback_delay": 0.0,
                      "lan_discovery": False, "enable_dht": False}
            sender = self.start_node("relay-sender", command=self.peer_cli_command, **config)
            receiver = self.start_node("relay-receiver", tracker_protocols=["tcp"], **config)
            content = b"transferred through a TCP relay" * 65536
            prefs = {"searchlan": False, "usetracker": True, "relay": True, "searchdht": False}
            owner = sender.control("share_create", path=str(sender.share), version=2, **prefs)
            (sender.share / "relayed.txt").write_bytes(content)
            receiver.http("POST", "folders", {"path": str(receiver.share), "force": True, "secret": owner["rosecret"], **prefs})
            received = receiver.share / "relayed.txt"
            wait_until(lambda: received.is_file() and received.read_bytes() == content, timeout=40)

    @requires_version("rustle", feature="discovery")
    def test_daemon_discovers_peer_via_dht_sync_conf(self):
        dht_port = allocate_lan_port()
        _, hub_port = next(self.ports)
        with self.start_hub(hub_port, "--no-tracker", "--dht", f"{LOOPBACK}:{dht_port}",
                            "--public-host", LOOPBACK) as origin:
            # Bootstrap via the test Hub's sync.conf, not public DHT nodes or known hosts.
            config = {"sync_conf_url": origin + "/sync.conf", "enable_dht": True,
                      "lan_discovery": False, "dht_refresh_interval": 1.0}
            sender = self.start_node("dht-sender", command=self.peer_cli_command, **config)
            receiver = self.start_node("dht-receiver", **config)
            content = b"discovered through DHT only"
            prefs = {"searchlan": False, "usetracker": False, "relay": False, "searchdht": True}
            owner = sender.control("share_create", path=str(sender.share), version=2, **prefs)
            (sender.share / "dht.txt").write_bytes(content)
            receiver.http("POST", "folders", {"path": str(receiver.share), "force": True, "secret": owner["rosecret"], **prefs})
            received = receiver.share / "dht.txt"
            wait_until(lambda: received.is_file() and received.read_bytes() == content, timeout=20)

    @requires_version("rustle", feature="discovery")
    def test_dht_discovers_peer_on_shared_utp_socket(self):
        self.check_dht_on_shared_utp_socket(listen_host="::")

    @requires_version("rustle", feature="discovery")
    def test_dht_discovers_peer_after_shared_utp_port_fallback(self):
        self.check_dht_on_shared_utp_socket(listen_host=LOOPBACK, force_fallback=True)

    @requires_version("rustle", feature="discovery")
    def test_dht_announces_utp_port_with_explicit_udp_ports(self):
        _, hub_port = next(self.ports)
        with self.start_hub(hub_port, "--no-tracker", "--dht", f"{LOOPBACK}:0",
                            "--public-host", LOOPBACK) as origin:
            with HTTP.open(origin + "/sync.conf", timeout=5) as response:
                seed = json.load(response)["dht_nodes"][0]["addr"]
            config = {"enable_dht": True, "enable_utp": True, "tunnel_protocols": ["utp"],
                      "lan_discovery": False, "dht_bootstrap_nodes": [seed], "dht_refresh_interval": 1}
            prefs = {"searchlan": False, "searchdht": True, "usetracker": False, "relay": False}
            # Zero requests a separate ephemeral DHT socket. Check the Hub's record
            # before the other peer joins so a reverse connection cannot mask a bad port.
            sender = self.start_node("separate", dht_port=0, **config)
            settings = sender.http("GET", "client/settings")
            self.assertGreater(settings["dht_port"], 0)
            self.assertNotEqual(settings["dht_port"], settings["udp_port"])
            key = exchange({"operation": "generate"})
            sender.control("share_join", path=str(sender.share), secret=key["write_key"], **prefs)
            info_hash = bytes.fromhex(key["share"])
            query = encode({b"t": b"check", b"y": b"q", b"q": b"get_peers",
                            b"a": {b"id": b"x" * 20, b"info_hash": info_hash}})
            expected = socket.inet_aton(LOOPBACK) + settings["udp_port"].to_bytes(2, "big")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect((LOOPBACK, int(seed.rsplit(":", 1)[1])))
                probe.settimeout(1)

                def announced():
                    probe.send(query)
                    # The Hub may challenge a new contact with a ping before replying.
                    for _ in range(2):
                        reply = decode(probe.recv(4096))
                        if reply.get(b"t") == b"check":
                            observed = socket.inet_aton(LOOPBACK) + probe.getsockname()[1].to_bytes(2, "big")
                            self.assertEqual(reply.get(b"ip"), observed)
                            values = reply[b"r"].get(b"values", [])
                            if values:
                                self.assertEqual(values, [expected])
                                return True
                            break
                    return False

                wait_for("Hub to publish the sender's uTP endpoint", 10, announced)

            receiver = self.make_node("shared", command=self.peer_command, **config)
            receiver.config["dht_port"] = receiver.peer_port
            receiver.start(10)
            content = b"uTP transfer with explicit DHT ports"
            (sender.share / "ports.txt").write_bytes(content)
            receiver.control("share_join", path=str(receiver.share), secret=key["read_key"], **prefs)
            received = receiver.share / "ports.txt"
            wait_for("DHT discovery with explicit UDP ports", 25,
                     lambda: received.is_file() and received.read_bytes() == content)

    def check_dht_on_shared_utp_socket(self, *, listen_host, force_fallback=False):
        _, hub_port = next(self.ports)
        with self.start_hub(hub_port, "--no-tracker", "--dht", f"{LOOPBACK}:0",
                            "--public-host", LOOPBACK) as origin:
            with HTTP.open(origin + "/sync.conf", timeout=5) as response:
                dht_nodes = json.load(response)["dht_nodes"]
            config = {"enable_dht": True, "enable_utp": True, "tunnel_protocols": ["utp"], "lan_discovery": False,
                      "dht_refresh_interval": 1.0, "dht_query_timeout": 0.5,
                      "folder_defaults": {"use_dht": True}, "folder_config": {"dht_nodes": dht_nodes}}
            sender = self.start_node("dht-utp-sender", command=self.peer_command,
                                     listen_host=listen_host, **config)
            receiver = self.make_node("dht-utp-target", listen_host=listen_host, **config)
            if force_fallback:
                # Reserve the same IPv4 loopback UDP endpoint the target
                # will try first, without listening on other interfaces.
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as occupied:
                    occupied.bind((LOOPBACK, receiver.peer_port))
                    receiver.start(10)
            else:
                receiver.start(10)
            settings = receiver.http("GET", "client/settings")
            self.assertGreater(settings["dht_port"], 0)
            self.assertEqual(settings["dht_port"], settings["udp_port"])
            if force_fallback:
                self.assertNotEqual(settings["udp_port"], settings["listeningport"])
            payload = b"IPv4 DHT discovered a peer on its shared uTP socket"
            prefs = {"searchlan": False, "searchdht": True, "usetracker": False, "relay": False}
            created = sender.control("share_create", path=str(sender.share), version=2, **prefs)
            (sender.share / "dht-utp.txt").write_bytes(payload)
            followed = receiver.http("POST", "folders", {
                "path": str(receiver.share), "secret": created["rosecret"], **prefs,
            })
            self.assertTrue(receiver.http("GET", f"folders/{followed['id']}/prefs")["searchdht"])
            received = receiver.share / "dht-utp.txt"
            wait_until(lambda: received.is_file() and received.read_bytes() == payload, timeout=25)

    def check_ipv4_lan_discovery(self, mode):
        lan_port = allocate_lan_port(self.command, self.peer_command, host=LOOPBACK)
        # An IPv4 literal disables the IPv6 LAN socket. Mode 1 sends IPv4
        # multicast only; mode 2 sends broadcast only. No other rendezvous
        # mechanism or previously learned endpoint is available in these
        # fresh installations.
        config = {"lan_discovery": True, "lan_port": lan_port,
                  "lan_discovery_mode": mode, "bind_interface": LOOPBACK,
                  "enable_dht": False}
        prefs = {"searchlan": True, "searchdht": False, "usetracker": False, "relay": False}
        description = f"IPv4 LAN mode={mode} UDP port={lan_port}"
        progress(f"{description}: starting fresh endpoints")
        sender = self.start_node("lan-sender", command=self.peer_command, listen_host=LOOPBACK, **config)
        receiver = self.start_node("lan-receiver", listen_host=LOOPBACK, **config)
        progress(f"{description}: both endpoints ready")
        owner = sender.control("share_create", path=str(sender.share), version=2, **prefs)
        content = b"found over udp lan"
        (sender.share / "discovered.txt").write_bytes(content)
        receiver.http("POST", "folders", {"path": str(receiver.share), "secret": owner["rosecret"], **prefs})
        progress(f"{description}: owner and reader registered")
        received = receiver.share / "discovered.txt"
        wait_for(f"{description} exact file contents", 10,
                 lambda: received.is_file() and received.read_bytes() == content)

    @requires_version("v2", feature="discovery", peer_fixture="standard TLS-PSK client")
    def test_inbound_standard_tls_psk_authenticates_share_and_transfers_file(self):
        # This protocol fixture is an active TLS client, not the selected peer.
        # Both real target implementations must accept the same encrypted bytes.
        self.assertTrue(getattr(ssl, "HAS_PSK", False), "TLS-PSK fixture requires Python 3.13+ with PSK support")
        target = self.start_node("psk-receiver", listen_host=LOOPBACK)
        key = exchange({"operation": "generate"})
        entry = target.http("POST", "folders", {"path": str(target.share), "secret": key["read_key"],
                                          "searchlan": False, "searchdht": False, "usetracker": False, "relay": False})
        sibling = target.root / "other-share"
        sibling.mkdir()
        other = exchange({"operation": "generate"})
        target.http("POST", "folders", {"path": str(sibling), "secret": other["read_key"],
                                          "searchlan": False, "searchdht": False, "usetracker": False, "relay": False})
        identity = base64.b32encode(bytes.fromhex(key["share"])).decode("ascii")
        password = bytes.fromhex(key["password"])

        def rejected(identity, password):
            ctx = context(identity, password, "DHE-PSK-AES128-GCM-SHA256")
            with socket.create_connection((LOOPBACK, target.peer_port), timeout=5) as sock:
                with self.assertRaises((ssl.SSLError, ConnectionError)):
                    ctx.wrap_socket(sock)
            self.assertEqual(list(target.share.glob("*.bin")), [])

        rejected(base64.b32encode(bytes(20)).decode(), password)
        rejected(identity, bytes(20))
        rejected(identity.lower(), password)
        rejected(base64.b32encode(bytes.fromhex(other["share"])).decode(), password)
        target.http("PATCH", f"folders/{entry['id']}/prefs", {"paused": True})
        rejected(identity, password)
        target.http("PATCH", f"folders/{entry['id']}/prefs", {"paused": False})

        # A fragmented first record must reach the TLS library intact, not be
        # consumed as the four-byte length of an advanced certificate opening.
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        fragmented = context(identity, password, "DHE-PSK-AES128-GCM-SHA256").wrap_bio(incoming, outgoing)
        with socket.create_connection((LOOPBACK, target.peer_port), timeout=5) as sock:
            with self.assertRaises(ssl.SSLWantReadError):
                fragmented.do_handshake()
            hello = outgoing.read()
            self.assertEqual(hello[0], 0x16)
            self.assertGreater(len(hello), 5)
            for part in (hello[:1], hello[1:3], hello[3:]):
                sock.sendall(part)
                time.sleep(0.02)
            deadline = time.monotonic() + 5
            while True:
                try:
                    fragmented.do_handshake()
                    sock.sendall(outgoing.read())
                    break
                except ssl.SSLWantReadError:
                    sock.sendall(outgoing.read())
                    sock.settimeout(max(0.001, deadline - time.monotonic()))
                    data = sock.recv(65536)
                    self.assertTrue(data)
                    incoming.write(data)
            self.assertEqual(fragmented.cipher()[0], "DHE-PSK-AES128-GCM-SHA256")

        for i, cipher in enumerate(("DHE-PSK-AES128-GCM-SHA256", "DHE-PSK-AES256-GCM-SHA384")):
            with self.subTest(cipher=cipher):
                name = f"tls-{i}.bin"
                payload = b"verified standard TLS-PSK file" * (i + 1)
                self.assertIs(exchange({"operation": "publish", "write_key": key["write_key"],
                                        "port": target.peer_port, "cipher": cipher, "index": i,
                                        "name": name, "payload": payload.hex()}), True)
                wait_for("TLS-PSK published contents", 15,
                         lambda: (target.share / name).is_file() and (target.share / name).read_bytes() == payload)
                self.assertFalse((sibling / name).exists())
        self.assertNotIn("rustle_sync", sys.modules, "runner imported implementation")

    @requires_version("v2", feature="discovery", peer_fixture="standard TLS-PSK client")
    def test_inbound_tunnel_heartbeat_does_not_delay_first_sync(self):
        for i, heartbeats in enumerate((0, 1, 3)):
            with self.subTest(heartbeats=heartbeats):
                target = self.start_node(f"heartbeat-receiver-{i}", listen_host=LOOPBACK)
                key = exchange({"operation": "generate"})
                target.http("POST", "folders", {"path": str(target.share), "secret": key["read_key"],
                            "searchlan": False, "searchdht": False, "usetracker": False, "relay": False})
                name = f"heartbeat-{i}.bin"
                payload = b"daemon initiated first reconciliation" * (i + 1)
                self.assertIs(exchange({"operation": "reconcile_after_heartbeat",
                                        "write_key": key["write_key"], "port": target.peer_port,
                                        "cipher": "DHE-PSK-AES128-GCM-SHA256", "index": i,
                                        "heartbeats": heartbeats, "name": name,
                                        "payload": payload.hex()}), True)
                wait_for("same-connection signed file contents", 15,
                         lambda: (target.share / name).is_file() and (target.share / name).read_bytes() == payload)
        self.assertNotIn("rustle_sync", sys.modules, "runner imported implementation")

    @requires_version("v2", feature="discovery")
    def test_lan_discovery_syncs_without_known_hosts(self):
        self.check_ipv4_lan_discovery(1 if sys.platform == "darwin" else 2)

    @requires_version("v2", feature="discovery")
    def test_ipv4_multicast_lan_discovery_syncs_without_known_hosts(self):
        self.check_ipv4_lan_discovery(1)

    @requires_version("v2", feature="discovery", peer_fixture="standard LAN listener")
    def test_outbound_lan_selects_handshake_from_remote_peer_id(self):
        import sqlite3
        from contextlib import closing

        ports = allocate_ports(10)
        self.ports = iter(zip(ports[::2], ports[1::2]))
        for i, (prefix, cipher, outcome, old_local) in enumerate((
            (0x1f, None, "transfer", False),
            (0x20, "DHE-PSK-AES128-GCM-SHA256", "transfer", True),
            (0xf0, "DHE-PSK-AES256-GCM-SHA384", "transfer", False),
            (0x20, "DHE-PSK-AES128-GCM-SHA256", "wrong_psk", False),
            (0x20, "DHE-PSK-AES256-GCM-SHA384", "wrong_id", False),
        )):
            with self.subTest(prefix=prefix, outcome=outcome):
                port = allocate_lan_port(self.command, host=LOOPBACK)
                target = self.start_node(f"lan-handshake-{i}", listen_host=LOOPBACK,
                                         lan_discovery=True, lan_port=port, lan_discovery_mode=2,
                                         bind_interface=LOOPBACK, enable_dht=False,
                                         tunnel_protocols=["tcp"], enable_utp=False)
                try:
                    if old_local:
                        target.stop()
                        local = "1f" + "a5" * 19
                        with closing(sqlite3.connect(target.state / "rustle-sync.sqlite3")) as db, db:
                            db.execute("UPDATE settings SET value=? WHERE name='peer_id'", (json.dumps(local),))
                        target.start(10)
                        self.assertEqual(target.http("GET", "client")["peerid"], local)
                    local = target.http("GET", "client")["peerid"]
                    key = exchange({"operation": "generate"})
                    target.http("POST", "folders", {"path": str(target.share), "secret": key["read_key"],
                                "searchlan": True, "searchdht": False, "usetracker": False, "relay": False})
                    advertised = (bytes([prefix]) + bytes([i + 1]) * 19).hex()
                    actual = "20" + "fe" * 19 if outcome == "wrong_id" else advertised
                    name = f"lan-handshake-{i}.bin"
                    payload = b"daemon originated signed transfer"
                    result = run_listener({"write_key": key["write_key"], "lan_port": port,
                                           "advertised": advertised, "actual": actual, "local": local,
                                           "cipher": cipher, "outcome": outcome, "name": name,
                                           "payload": payload.hex()})
                    self.assertEqual(result, {"opening": "tls" if prefix >= 0x20 else "srp", "outcome": outcome})
                    if outcome == "transfer":
                        wait_for("signed file on outbound LAN connection", 10,
                                 lambda: (target.share / name).is_file() and (target.share / name).read_bytes() == payload)
                    else:
                        self.assertFalse((target.share / name).exists())
                finally:
                    target.stop()
        self.assertNotIn("rustle_sync", sys.modules, "runner imported implementation")

    @requires_version("v2", feature="discovery")
    def test_default_tracker_queries_all_endpoints_and_uses_compact_external_address(self):
        # Two independent Tracker shards, with a real source registered only
        # on the second shard. Its response deliberately contains only p/a,
        # not la, tcp_list or lp. Neither peer can discover the other elsewhere.
        # Generate one disposable A/B fixture before any peer announces, so
        # the tracker knows the expected wire share ID independently of the peer.
        key = exchange({"operation": "generate"})
        expected_share = bytes.fromhex(key["share"])
        queried = [Event(), Event()]
        lock = Lock()
        registrations = {}

        def source_registered():
            with lock:
                return expected_share in registrations

        class TrackerHandler(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(5)
                with self.request.makefile("rb") as stream:
                    try:
                        while header := stream.read(4):
                            size = struct.unpack("!I", header)[0]
                            if not size:
                                continue
                            if size > 8192:
                                return
                            request = decode(stream.read(size))
                            if request.get(b"m") != b"get_peers":
                                return
                            share, peer_id = request[b"share"], request[b"peer"]
                            peers = []
                            with lock:
                                # An unrelated service share cannot register the source.
                                if (self.server.shard == 1 and share == expected_share
                                        and share not in registrations):
                                    registrations[share] = peer_id
                                if (share == expected_share and share in registrations
                                        and registrations[share] != peer_id):
                                    if self.server.shard == 1:
                                        peers = [{b"p": registrations[share],
                                                  b"a": socket.inet_aton(LOOPBACK) +
                                                  struct.pack("!H", sender.peer_port)}]
                                    queried[self.server.shard].set()
                            body = encode({b"m": b"peers", b"share": share, b"peers": peers})
                            self.request.sendall(struct.pack("!I", len(body)) + body)
                    except (OSError, EOFError):
                        return

        servers = []
        for shard in range(2):
            server = socketserver.ThreadingTCPServer((LOOPBACK, 0), TrackerHandler)
            server.daemon_threads = True
            server.shard = shard
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            servers.append(server)
        endpoints = [{"addr": f"{LOOPBACK}:{s.server_address[1]}"} for s in servers]
        # A running peer can advertise another share first. Simulate that
        # ordering on the same shard without querying any peer internals.
        unrelated = encode({b"m": b"get_peers", b"pv": 2,
                            b"share": b"unrelated-share-0001", b"peer": b"unrelated-peer-00001"})
        with socket.create_connection(servers[1].server_address, timeout=5) as probe:
            probe.sendall(struct.pack("!I", len(unrelated)) + unrelated)
            with probe.makefile("rb") as stream:
                size = struct.unpack("!I", stream.read(4))[0]
                self.assertEqual(decode(stream.read(size))[b"peers"], [])
        # The source has one explicitly configured shard. The target reads
        # the full sync.conf, rather than injecting known hosts into either daemon.
        all_conf = self.root / "all-sync.conf"
        all_conf.write_text(json.dumps({"trackers": endpoints}))
        common = {"lan_discovery": False, "enable_dht": False,
                  "enable_utp": False, "tunnel_protocols": ["tcp"],
                  "tracker_refresh_interval": 1.0}
        prefs = {"searchlan": False, "searchdht": False, "usetracker": True, "relay": False}
        sender = self.start_node("shard-source", command=self.peer_command,
                                 folder_config={"trackers": endpoints[1:]}, **common)
        sender.control("share_join", path=str(sender.share), secret=key["write_key"], **prefs)
        payload = b"file from second independent Tracker shard"
        (sender.share / "shard.txt").write_bytes(payload)
        wait_for("source registered the expected share on the second shard", 15, source_registered)
        receiver = self.start_node("shard-target", sync_conf_url=str(all_conf),
                                   tracker_protocols=["tcp"], **common)
        joined = receiver.http("POST", "folders", {
            "path": str(receiver.share), "secret": key["read_key"], **prefs,
        })
        self.assertEqual(receiver.http("GET", f"folders/{joined['id']}/knownhosts")["knownhosts"], [])
        wait_for("default Tracker registered with both shards", 15,
                 lambda: all(event.is_set() for event in queried))
        received = receiver.share / "shard.txt"
        wait_for("exact bytes via compact external address only", 15,
                 lambda: received.is_file() and received.read_bytes() == payload)

    @requires_version("v2", feature="discovery")
    def test_daemon_discovers_and_syncs_via_sync_conf_and_tcp_tracker(self):
        tracker_port, hub_port = next(self.ports)
        with self.start_hub(hub_port, "--tracker", f"{LOOPBACK}:{tracker_port}",
                            "--public-host", LOOPBACK, "--refresh", "60") as origin:
            config = {"sync_conf_url": origin + "/sync.conf", "tracker_refresh_interval": 1.0,
                      "lan_discovery": False, "enable_dht": False}
            sender = self.start_node("tracker-sender", command=self.peer_command, **config)
            receiver = self.start_node("tracker-receiver", tracker_protocols=["tcp"],
                                       tunnel_protocols=["tcp"], **config)
            content = b"discovered via tcp tracker!\n"
            # No known hosts and no LAN discovery.
            prefs = {"searchlan": False, "searchdht": False, "usetracker": True, "relay": False}
            owner = sender.control("share_create", path=str(sender.share), version=2, **prefs)
            (sender.share / "from_tracker.txt").write_bytes(content)
            receiver.http("POST", "folders", {"path": str(receiver.share), "secret": owner["secret"], **prefs})
            received = receiver.share / "from_tracker.txt"
            wait_until(lambda: received.is_file() and received.read_bytes() == content, timeout=15)
            reply = b"bidirectional over tracker discovery"
            (receiver.share / "reply.txt").write_bytes(reply)
            delivered = sender.share / "reply.txt"
            wait_until(lambda: delivered.is_file() and delivered.read_bytes() == reply, timeout=15)
