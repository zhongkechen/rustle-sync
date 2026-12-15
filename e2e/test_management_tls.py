# SPDX-License-Identifier: MPL-2.0

"""Legitimate HTTPS management client with a disposable certificate."""

import http.client
import json
import ssl
import subprocess

from client_adapters import LOOPBACK
from fixtures import DaemonTestCase
from profiles import requires_version


class ManagementTlsTests(DaemonTestCase):
    @requires_version("rustle", feature="management")
    def test_tls_same_origin_management_update_and_rest_session(self):
        certificate, private_key = self.root / "localhost.pem", self.root / "localhost.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", f"subjectAltName=IP:{LOOPBACK}",
            "-keyout", str(private_key), "-out", str(certificate),
        ], check=True, capture_output=True)
        key = "fixture-management-api-key"
        node = self.make_node("management-tls", webui={
            "api_key": key, "force_https": True,
            "ssl_certificate": str(certificate), "ssl_private_key": str(private_key),
        })
        context = ssl.create_default_context(cafile=str(certificate))
        origin = f"https://{LOOPBACK}:{node.http_port}"

        def request(method, path, *, headers=None, body=None):
            client = http.client.HTTPSConnection(LOOPBACK, node.http_port, context=context, timeout=5)
            try:
                client.request(method, path, body=body, headers={"Origin": origin, **(headers or {})})
                response = client.getresponse()
                return response.status, response.getheader("Referrer-Policy"), json.loads(response.read())
            finally:
                client.close()

        def ready():
            node.alive()
            try:
                return request("GET", "/api/v2/client", headers={"X-Api-Key": key})[0] == 200
            except OSError:
                return False

        node.ready = ready
        node.start(10)
        # A configured key is required even for this loopback client.
        self.assertEqual(request("GET", "/api/v2/client")[0], 401)
        self.assertEqual(request("GET", "/api/v2/token")[0], 401)
        status, referrer, response = request("PATCH", "/api/v2/client",
                                            headers={"X-Api-Key": key, "Content-Type": "application/json"},
                                            body='{"paused":true}')
        self.assertEqual(status, 200)
        self.assertEqual(referrer, "no-referrer")

        status, referrer, response = request("GET", "/api/v2/token", headers={"X-Api-Key": key})
        self.assertEqual(status, 200)
        self.assertEqual(referrer, "no-referrer")
        token = response["data"]["token"]
        status, _, response = request("GET", "/api/v2/client", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(status, 200)
        self.assertTrue(response["data"]["paused"])
