# SPDX-License-Identifier: MPL-2.0

"""Live sync.conf endpoint replacement without restarting the target."""

from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
from threading import Event, Lock, Thread

from client_adapters import LOOPBACK
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import observe_for, wait_for, write


class DiscoveryRefreshTests(DaemonTestCase):
    port_pairs = 7

    def check_endpoint_refresh(self, *, relay):
        old_tracker, old_conf = next(self.ports)
        new_tracker, new_conf = next(self.ports)
        old_relay, new_relay = next(self.ports)
        unreachable_port, _ = next(self.ports)
        protocol = "relay" if relay else "tcp"

        def config(tracker, relay_port):
            return json.dumps({
                "trackers": [{"addr": f"{LOOPBACK}:{tracker}"}],
                "relays": [{"addr": f"{LOOPBACK}:{relay_port}"}] if relay else [],
                # Keep the refresh observable and bounded without waiting for
                # the production-hourly interval or touching target settings.
                "refresh": 1,
            }).encode()

        bodies = [config(old_tracker, old_relay), config(new_tracker, new_relay)]
        generation = 0
        requests = [0, 0]
        lock = Lock()
        refreshed = Event()

        class Configuration(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                if self.path != "/sync.conf":
                    self.send_error(404)
                    return
                with lock:
                    current = generation
                    body = bodies[current]
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                with lock:
                    requests[current] += 1
                if current == 1:
                    refreshed.set()

        # Only the target reads this mutable endpoint. The assisting peers
        # use their respective actual Hub servers for discovery.
        with ExitStack() as stack:
            server = stack.enter_context(ThreadingHTTPServer((LOOPBACK, 0), Configuration))
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            stack.callback(worker.join, 5)
            stack.callback(server.shutdown)
            origin = f"http://{LOOPBACK}:{server.server_address[1]}/sync.conf"
            new_origin = stack.enter_context(self.start_hub(
                new_conf, "--tracker", f"{LOOPBACK}:{new_tracker}", "--public-host", LOOPBACK,
                relay_port=new_relay if relay else None,
            ))
            settings = {
                "tracker_refresh_interval": 0.5, "config_refresh_interval": 1,
                "tunnel_protocols": [protocol],
                "lan_discovery": False, "enable_dht": False, "enable_utp": False,
                "use_upnp": False, "relay_fallback_delay": 0.0,
            }
            if relay:
                # Even an accidental direct attempt to an advertised
                # endpoint cannot succeed. Verify the target roster's actual
                # authenticated transport as well as the file bytes.
                unreachable = stack.enter_context(socket.socket())
                unreachable.bind((LOOPBACK, unreachable_port))
                settings["external_port"] = unreachable_port

            prefs = {"searchlan": False, "searchdht": False, "usetracker": True, "relay": relay}
            with self.start_hub(
                old_conf, "--tracker", f"{LOOPBACK}:{old_tracker}", "--public-host", LOOPBACK,
                relay_port=old_relay if relay else None,
            ) as old_origin:
                old_source = self.start_node("old-source", command=self.peer_command,
                                             sync_conf_url=old_origin + "/sync.conf", **settings)
                target = self.start_node("refresh-target", sync_conf_url=origin,
                                         tracker_protocols=["tcp"], **settings)
                process = target.process
                owner = old_source.control("share_create", path=str(old_source.share), version=2, **prefs)
                fid = target.http("POST", "folders", {
                    "path": str(target.share), "secret": owner["rosecret"], **prefs,
                })["id"]
                old_id = old_source.control("device_identity")["peerid"]

                def online_via(peer_id):
                    peers = target.http("GET", f"folders/{fid}/peers")["peers"]
                    return any(p["id"] == peer_id and p["online"] and p["transport"] == protocol
                               for p in peers)

                initial = b"baseline through original Hub"
                write(old_source, "baseline.txt", initial)
                baseline = target.share / "baseline.txt"
                wait_for("baseline exact bytes through original Hub", 30, lambda: (
                    baseline.is_file() and baseline.read_bytes() == initial and online_via(old_id)
                ))
                self.assertEqual(target.http("GET", f"folders/{fid}/knownhosts")["knownhosts"], [])
                old_source.stop()

            # The original Hub process has exited, including its Tracker and
            # Relay listeners. No original source or cached tunnel can serve
            # the new file. A fresh, independently registered peer knows only
            # the replacement Hub's endpoints.
            for port in (old_tracker, old_relay) if relay else (old_tracker,):
                with socket.socket() as probe:
                    probe.settimeout(1)
                    self.assertNotEqual(probe.connect_ex((LOOPBACK, port)), 0,
                                        "Original Hub endpoint is still reachable")
            new_source = self.start_node("new-source", command=self.peer_command,
                                         sync_conf_url=new_origin + "/sync.conf", **settings)
            new_source.control("share_join", path=str(new_source.share), secret=owner["secret"], **prefs)
            new_id = new_source.control("device_identity")["peerid"]
            self.assertNotEqual(new_id, old_id)
            payload = b"new file discoverable only through replacement Hub"
            write(new_source, "after-refresh.txt", payload)
            received = target.share / "after-refresh.txt"

            with lock:
                old_reads = requests[0]
            def stale_config_refetched():
                with lock:
                    return requests[0] > old_reads

            wait_for("live target re-reads the still-stale configuration", 15,
                     stale_config_refetched)

            def check_stale():
                target.alive()
                new_source.alive()
                self.assertFalse(received.exists(), "Transfer bypassed the old Hub configuration")
                self.assertFalse(online_via(new_id), "Replacement peer discovered before its endpoints")

            observe_for("stale configuration cannot discover the new source", 2, check_stale)
            with lock:
                generation = 1
            wait_for("target fetches replacement sync.conf", 20, refreshed.is_set)
            wait_for("replacement Hub delivers exact bytes over the selected transport", 40, lambda: (
                received.is_file() and received.read_bytes() == payload and online_via(new_id)
            ))

            # Target process, registered share, original content and lack of
            # known hosts remain unchanged through the complete transition.
            target.alive()
            self.assertIs(target.process, process)
            self.assertEqual(target.http("GET", f"folders/{fid}")["id"], fid)
            self.assertEqual(baseline.read_bytes(), initial)
            self.assertEqual(target.http("GET", f"folders/{fid}/knownhosts")["knownhosts"], [])

    @requires_version("v2", feature="discovery")
    def test_live_sync_conf_replaces_tracker_without_restart(self):
        self.check_endpoint_refresh(relay=False)

    @requires_version("v2", feature="discovery")
    def test_live_sync_conf_replaces_tracker_and_forced_relay_without_restart(self):
        self.check_endpoint_refresh(relay=True)
