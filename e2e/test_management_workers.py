# SPDX-License-Identifier: MPL-2.0

"""Normal concurrent HTTPS requests and management shutdown."""

from concurrent.futures import ThreadPoolExecutor
import http.client
import ssl
import subprocess
import time

from client_adapters import LOOPBACK
from fixtures import DaemonTestCase
from profiles import requires_version


class ManagementWorkerTests(DaemonTestCase):
    @requires_version("rustle", feature="management")
    def test_concurrent_https_status_requests_and_shutdown(self):
        certificate, private_key = self.root / "localhost.pem", self.root / "localhost.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", f"subjectAltName=IP:{LOOPBACK}",
            "-keyout", str(private_key), "-out", str(certificate),
        ], check=True, capture_output=True)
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
        node.process.terminate()
        self.assertEqual(node.process.wait(timeout=8), 0)
