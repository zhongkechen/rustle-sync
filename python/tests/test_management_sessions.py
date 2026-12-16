# SPDX-License-Identifier: MPL-2.0

"""Authentication and Origin policy tests without an HTTP listener."""

from email.message import Message
from threading import Lock
import time
import unittest

from rustle_sync.http_api import ManagementHandler, ManagementServer, _same_origin


class ManagementSessionPolicyTests(unittest.TestCase):
    def test_origin_requires_one_value_and_matching_transport(self):
        headers = Message()
        headers["Host"] = "localhost:8888"
        self.assertTrue(_same_origin(headers, True))
        headers["Origin"] = "https://localhost:8888"
        self.assertTrue(_same_origin(headers, True))
        self.assertFalse(_same_origin(headers, False))
        headers["Origin"] = "https://localhost:8888"
        self.assertFalse(_same_origin(headers, True))

    def test_legacy_and_api_session_purposes_do_not_overlap(self):
        server = object.__new__(ManagementServer)
        server.sessions = {}
        server.session_lock = Lock()
        server.api_key = "fixture-key"

        request = object.__new__(ManagementHandler)
        request.server = server
        request.basic = lambda: False
        legacy_cookie, legacy_token = server.issue(legacy=True)
        api_cookie, api_token = server.issue(legacy=False)
        self.assertTrue(server.valid_session(legacy_cookie, legacy_token))
        self.assertFalse(server.valid_session(api_cookie, api_token))
        self.assertFalse(server.valid_session(None, legacy_token))
        request.headers = {"Authorization": f"Bearer {api_token}"}
        self.assertTrue(request.api_authorized())
        self.assertFalse(request.primary_authorized())
        server.sessions[api_cookie] = (api_token, time.monotonic(), False)
        self.assertFalse(request.api_authorized())
        request.headers = {"X-Api-Key": "fixture-key"}
        self.assertTrue(request.primary_authorized())
