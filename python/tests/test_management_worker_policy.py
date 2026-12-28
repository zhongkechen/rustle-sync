# SPDX-License-Identifier: MPL-2.0

"""Management worker slot accounting and stalled-connection isolation."""

from contextlib import ExitStack
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import BoundedSemaphore, Semaphore, Thread
import base64
import http.client
import socket
import ssl
import subprocess
import time
import unittest
from unittest.mock import Mock, patch

from rustle_sync.daemon import Node
from rustle_sync.http_api import ManagementHandler, ManagementServer
from rustle_sync.store import Store


AUTH = "Basic " + base64.b64encode(b"admin:fixture-password").decode()


class ManagementWorkerTests(unittest.TestCase):
    def test_management_workers_are_bounded_and_reusable(self):
        server = object.__new__(ManagementServer)
        server._incoming = BoundedSemaphore(2)
        server._tls = None
        server.shutdown_request = Mock()
        requests = [object() for _ in range(4)]
        with (patch.object(ThreadingHTTPServer, "process_request") as dispatch,
              patch.object(ThreadingHTTPServer, "process_request_thread") as worker):
            for request in requests[:3]:
                server.process_request(request, None)
            self.assertEqual(dispatch.call_count, 2)
            server.shutdown_request.assert_called_once_with(requests[2])
            server.process_request_thread(requests[0], None)
            worker.assert_called_once_with(requests[0], None)
            server.process_request(requests[3], None)
            self.assertEqual(dispatch.call_count, 3)

    def test_default_limits_match_peer_connection_cap(self):
        self.assertEqual(ManagementServer.max_requests, 64)
        self.assertEqual(ManagementServer.handshake_timeout, 5)
        self.assertEqual(ManagementHandler.timeout, 5)


class ManagementStallTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(TemporaryDirectory())).resolve()

    def start_api(self, name, config):
        store = Store(self.root / name)
        self.stack.callback(store.close)
        node = Node(store, {"listening_address": "127.0.0.1", "lan_discovery": False,
                            "folder_rescan_interval": 0.2, "directory_root": str(self.root)})
        self.stack.callback(node.close)
        node.start()
        server = self.stack.enter_context(ManagementServer(("127.0.0.1", 0), node, config))
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            thread.join(timeout=8)
            self.assertFalse(thread.is_alive())

        self.stack.callback(stop)
        return server

    def certificate(self):
        certificate, private_key = self.root / "localhost.pem", self.root / "localhost.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", str(private_key), "-out", str(certificate),
        ], check=True, capture_output=True)
        return certificate, private_key

    def status(self, port, *, tls=None, timeout=3):
        if tls is None:
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        else:
            client = http.client.HTTPSConnection(
                "127.0.0.1", port, context=ssl.create_default_context(cafile=str(tls)), timeout=timeout)
        try:
            client.request("GET", "/api/v2/client")
            response = client.getresponse()
            response.read()
            return response.status
        finally:
            client.close()

    def session(self, port):
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            client.request("GET", "/gui/token.html", headers={"Authorization": AUTH})
            response = client.getresponse()
            body = response.read()
            self.assertEqual(response.status, 200)
            token = body.decode().split(">")[2].split("<")[0]
            cookie = response.getheader("Set-Cookie").split(";", 1)[0]
            return token, cookie
        finally:
            client.close()

    def test_stalled_http_client_and_body_do_not_block_requests_or_shutdown(self):
        server = self.start_api("http-stall", {})
        port = server.server_port
        idle = socket.create_connection(("127.0.0.1", port), timeout=2)
        stalled = socket.create_connection(("127.0.0.1", port), timeout=2)
        try:
            stalled.sendall(
                b"PATCH /api/v2/client HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\nContent-Length: 100\r\n\r\n"
            )
            self.assertEqual(self.status(port), 200)
            stalled.settimeout(8)
            started = time.monotonic()
            stalled.recv(64)
            self.assertLess(time.monotonic() - started, 7)
            started = time.monotonic()
            server.shutdown()
            self.assertLess(time.monotonic() - started, 6)
        finally:
            idle.close()
            stalled.close()

    def test_https_handshake_stall_does_not_block_requests_or_shutdown(self):
        certificate, private_key = self.certificate()
        server = self.start_api("https-stall", {
            "force_https": True,
            "ssl_certificate": str(certificate), "ssl_private_key": str(private_key),
        })
        port = server.server_port
        stalled = socket.create_connection(("127.0.0.1", port), timeout=2)
        try:
            self.assertEqual(self.status(port, tls=certificate), 200)
            started = time.monotonic()
            server.shutdown()
            self.assertLess(time.monotonic() - started, 6)
        finally:
            stalled.close()

    def test_encoded_and_form_event_polls_are_routed(self):
        server = self.start_api("events", {"login": "admin", "password": "fixture-password"})
        token, cookie = self.session(server.server_port)
        headers = {"Authorization": AUTH, "Cookie": cookie}

        def call(method, path, body=None, extra=None):
            client = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            try:
                client.request(method, path, body=body, headers={**headers, **(extra or {})})
                response = client.getresponse()
                return response.status, response.read()
            finally:
                client.close()

        status, body = call("GET", f"/gui/?action=event%73&token={token}&timeout=0")
        self.assertEqual(status, 200)
        self.assertIn(b'"status": 200', body)
        status, body = call(
            "POST", f"/gui/?token={token}&timeout=0", body=b"action=events",
            extra={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 200)
        self.assertIn(b'"status": 200', body)

    def test_connection_cap_rejects_excess_clients_cleanly(self):
        server = self.start_api("cap", {})
        port = server.server_port
        held = []
        admitted = Semaphore(0)
        worker = server.process_request_thread

        def counted_worker(request, address):
            admitted.release()
            worker(request, address)

        # A successful TCP connect does not mean the server has accepted the
        # connection and claimed a worker slot. Filling the small listen
        # backlog in a burst can take longer than the idle handler timeout.
        # Synchronize on actual worker admission and keep fixture sockets open
        # long enough to verify the real default 64-slot cap; the normal
        # five-second timeout is covered by the separate stall tests.
        with (patch.object(server, "process_request_thread", new=counted_worker),
              patch.object(ManagementHandler, "timeout", 30)):
            try:
                for _ in range(ManagementServer.max_requests):
                    held.append(socket.create_connection(("127.0.0.1", port), timeout=2))
                    self.assertTrue(admitted.acquire(timeout=2), "management worker was not admitted")
                with self.assertRaises(OSError):
                    self.status(port, timeout=1)
            finally:
                for sock in held:
                    sock.close()
        deadline = time.monotonic() + 6
        while True:
            try:
                self.assertEqual(self.status(port), 200)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)
