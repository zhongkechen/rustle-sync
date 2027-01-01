# SPDX-License-Identifier: MPL-2.0

"""Normal concurrent HTTPS requests and management shutdown."""

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import base64
import http.client
import json
import socket
import ssl
import subprocess
import time

from client_adapters import LOOPBACK
from fixtures import DaemonTestCase
from http_helpers import raw_request
from process_control import request_graceful_stop
from profiles import requires_version


class ManagementWorkerTests(DaemonTestCase):
    def certificate(self):
        certificate, private_key = self.root / "localhost.pem", self.root / "localhost.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", f"subjectAltName=IP:{LOOPBACK}",
            "-keyout", str(private_key), "-out", str(certificate),
        ], check=True, capture_output=True)
        return certificate, private_key

    def status(self, node, *, tls=None, timeout=5, key=None):
        if tls is None:
            client = http.client.HTTPConnection(LOOPBACK, node.http_port, timeout=timeout)
        else:
            client = http.client.HTTPSConnection(
                LOOPBACK, node.http_port,
                context=ssl.create_default_context(cafile=str(tls)), timeout=timeout)
        try:
            api_key = key if key is not None else node.api_key
            headers = {"X-Api-Key": api_key} if api_key else {}
            client.request("GET", "/api/v2/client", headers=headers)
            response = client.getresponse()
            response.read()
            return response.status
        finally:
            client.close()

    @requires_version("v2", feature="management")
    def test_concurrent_https_status_requests_and_shutdown(self):
        certificate, private_key = self.certificate()
        key = "fixture-management-api-key"
        node = self.make_node("management-workers", webui={
            "api_key": key, "force_https": True,
            "ssl_certificate": str(certificate), "ssl_private_key": str(private_key),
        })
        context = ssl.create_default_context(cafile=str(certificate))

        def read_status():
            client = http.client.HTTPSConnection(LOOPBACK, node.http_port, context=context, timeout=5)
            try:
                client.request("GET", "/api/v2/client", headers={"X-Api-Key": key})
                response = client.getresponse()
                response.read()
                return response.status
            finally:
                client.close()

        def ready():
            node.alive()
            try:
                return read_status() == 200
            except OSError:
                return False

        node.ready = ready
        node.start(10)
        # An idle listener must still accept new clients after the 5s write timeout.
        time.sleep(6)
        node.alive()
        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses = list(pool.map(lambda _: read_status(), range(6)))
        self.assertEqual(statuses, [200] * 6)
        request_graceful_stop(node.process)
        self.assertEqual(node.process.wait(timeout=8), 0)

    @requires_version("v2", feature="management")
    def test_stalled_management_clients_do_not_block_requests_or_shutdown(self):
        node = self.make_node("management-stall", api_key="stall-api-key")
        node.start(10)
        idle = socket.create_connection((LOOPBACK, node.http_port), timeout=2)
        stalled = socket.create_connection((LOOPBACK, node.http_port), timeout=2)
        try:
            stalled.sendall(
                b"PATCH /api/v2/client HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"X-Api-Key: stall-api-key\r\nContent-Type: application/json\r\n"
                b"Content-Length: 100\r\n\r\n"
            )
            self.assertEqual(self.status(node), 200)
            request_graceful_stop(node.process)
            self.assertEqual(node.process.wait(timeout=8), 0)
        finally:
            idle.close()
            stalled.close()

    @requires_version("v2", feature="management")
    def test_https_handshake_stall_does_not_block_requests_or_shutdown(self):
        certificate, private_key = self.certificate()
        key = "fixture-management-api-key"
        node = self.make_node("management-https-stall", webui={
            "api_key": key, "force_https": True,
            "ssl_certificate": str(certificate), "ssl_private_key": str(private_key),
        })

        def ready():
            node.alive()
            try:
                return self.status(node, tls=certificate, key=key) == 200
            except OSError:
                return False

        node.ready = ready
        node.start(10)
        stalled = socket.create_connection((LOOPBACK, node.http_port), timeout=2)
        try:
            self.assertEqual(self.status(node, tls=certificate, key=key), 200)
            request_graceful_stop(node.process)
            self.assertEqual(node.process.wait(timeout=8), 0)
        finally:
            stalled.close()

    @requires_version("v2", feature="management")
    def test_encoded_and_form_event_polls_do_not_block_management(self):
        node = self.start_node("management-events", api_key="events-api-key")
        auth = "Basic " + base64.b64encode(f"fixture:{node.http_password}".encode()).decode()
        status, headers, body = raw_request(
            node.http_port, "GET", "/gui/token.html", headers={"Authorization": auth})
        self.assertEqual(status, 200)
        token = body.decode().split(">")[2].split("<")[0]
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        request_headers = {"Authorization": auth, "Cookie": cookie}
        status, _, encoded = raw_request(
            node.http_port, "GET", f"/gui/?action=event%73&token={token}&timeout=0",
            headers=request_headers)
        self.assertEqual(status, 200)
        self.assertIn(b'"status"', encoded)
        status, _, form = raw_request(
            node.http_port, "POST", f"/gui/?token={token}&timeout=0",
            headers={**request_headers, "Content-Type": "application/x-www-form-urlencoded"},
            body=b"action=events")
        self.assertEqual(status, 200)
        self.assertIn(b'"status"', form)
        self.assertEqual(self.status(node), 200)

    @requires_version("v2", feature="management")
    def test_management_concurrency_limit_recovers_after_idle_clients(self):
        node = self.make_node("management-load", api_key="load-api-key")
        node.start(10)
        held = [socket.create_connection((LOOPBACK, node.http_port), timeout=2) for _ in range(16)]
        try:
            self.assertEqual(self.status(node), 200)
        finally:
            for sock in held:
                sock.close()
        self.assertEqual(self.status(node), 200)

    @requires_version("v2", feature="diagnostics")
    def test_diagnostics_events_wake_on_new_settings_and_quiet_timeout(self):
        node = self.start_node("event-long-poll")
        cursor = node.http("GET", "events")["next"]
        route = "events?kind=management&q=settings"
        timeout = 15

        def poll():
            # The usual adapter's three-second HTTP timeout is deliberately
            # shorter than this server-side long poll.
            started = time.monotonic()
            status, _, body = raw_request(
                node.http_port, "GET", f"/api/v2/{route}&after={cursor}&timeout={timeout}",
                timeout=timeout + 5,
            )
            return status, json.loads(body), time.monotonic() - started

        # Both implementations expose an eight-waiter bound. A ninth
        # simultaneous request must receive HTTP 429 while the other eight
        # are outstanding. This public observation establishes that the
        # server has entered its event wait path before we change settings;
        # merely submitting a future or sleeping cannot establish that.
        with ThreadPoolExecutor(max_workers=9) as workers:
            pending = set(workers.submit(poll) for _ in range(9))
            done, pending = wait(pending, timeout=5, return_when=FIRST_COMPLETED)
            self.assertEqual(len(done), 1, "Expected the waiter-capacity response")
            status, _, _ = done.pop().result()
            self.assertEqual(status, 429)
            self.assertEqual(len(pending), 8)
            self.assertFalse(any(future.done() for future in pending))

            node.http("PATCH", "client/settings", {"dlrate": 1234})
            # The event is new, matching and delivered before the configured
            # timeout to every waiter in the already-admitted cohort.
            batches = []
            for future in pending:
                status, payload, elapsed = future.result(timeout=5)
                self.assertEqual(status, 200)
                self.assertLess(elapsed, timeout)
                batch = payload["data"]
                self.assertEqual(len(batch["events"]), 1)
                event, = batch["events"]
                self.assertEqual(event["kind"], "management")
                self.assertEqual(event["message"], "Client settings updated")
                self.assertGreater(event["id"], cursor)
                self.assertGreaterEqual(batch["next"], event["id"])
                self.assertFalse(batch["truncated"])
                self.assertFalse(batch["has_more"])
                batches.append((event["id"], batch["next"]))

        self.assertEqual(len(set(batches)), 1, "Waiters must see the same new event and cursor")
        self.assertEqual(node.http("GET", "client/settings")["dlrate"], 1234)
        next_cursor = batches[0][1]
        follow_up = node.http("GET", f"{route}&after={next_cursor}")
        self.assertEqual(follow_up["events"], [])
        self.assertGreaterEqual(follow_up["next"], next_cursor)

        started = time.monotonic()
        quiet = node.http("GET", f"{route}&after={follow_up['next']}&timeout=1")
        self.assertGreaterEqual(time.monotonic() - started, 1)
        self.assertEqual(quiet["events"], [])
        self.assertGreaterEqual(quiet["next"], follow_up["next"])
        self.assertFalse(quiet["has_more"])
        self.assertFalse(quiet["truncated"])
