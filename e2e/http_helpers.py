# SPDX-License-Identifier: MPL-2.0

"""HTTP and assertion helpers shared by end-to-end cases."""

import base64
import http.client
import json
import re
from urllib.parse import urlencode

from client_adapters import HTTP, LOOPBACK
from sync_scenarios import wait_for


def raw_request(port, method, path, *, headers=None, body=None, timeout=5):
    conn = http.client.HTTPConnection(LOOPBACK, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()


def legacy_session(node, *, auth=None, method="GET"):
    if auth is None and node.http_password is not None:
        auth = "Basic " + base64.b64encode(f"fixture:{node.http_password}".encode()).decode()
    headers = {"Authorization": auth} if auth else {}
    status, response_headers, body = raw_request(node.http_port, method, "/gui/token.html", headers=headers)
    if status != 200:
        raise RuntimeError(f"Legacy session returned HTTP {status}")
    token = re.search(rb">([^<]+)<", body)[1].decode()
    headers["Cookie"] = response_headers["Set-Cookie"].partition(";")[0]

    def call(action, **params):
        path = "/gui/?" + urlencode({"token": token, "action": action, **params})
        status, _, body = raw_request(node.http_port, "GET", path, headers=headers)
        return status, json.loads(body) if status == 200 else None

    return token, call


def wait_until(predicate, timeout=10):
    wait_for("observable daemon state", timeout, predicate)
    return True
