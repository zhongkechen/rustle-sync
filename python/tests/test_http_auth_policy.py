# SPDX-License-Identifier: MPL-2.0

"""Management authentication decision tests with synthetic request context."""

import base64
from hashlib import sha256
from types import SimpleNamespace
import unittest

from rustle_sync.http_api import ManagementHandler, _management_credentials


def handler(config, headers=None):
    username, password, password_hash, salt, api_key = _management_credentials(config)
    result = object.__new__(ManagementHandler)
    result.server = SimpleNamespace(
        username=username, password=password, password_hash=password_hash, salt=salt,
        api_key=api_key, cookie="fixture-session", valid_session=lambda *args, **kw: False,
    )
    result.headers = {"Host": "localhost", **(headers or {})}
    result.client_address = ("127.0.0.1", 0)
    return result


class HttpAuthPolicyTests(unittest.TestCase):
    def test_key_only_disables_unauthenticated_loopback_mode(self):
        self.assertTrue(handler({}).basic())
        config = {"api_key": "fixture-key"}
        self.assertFalse(handler(config).basic())
        self.assertFalse(handler(config, {"X-Api-Key": "other-key"}).api_authorized({}))
        self.assertTrue(handler(config, {"X-Api-Key": "fixture-key"}).api_authorized({}))

    def test_basic_validates_cleartext_and_hash(self):
        header = {"Authorization": "Basic " + base64.b64encode(b"user:fixture-password").decode()}
        digest = sha256(b"fixture-saltfixture-password").hexdigest()
        for config in (
            {"login": "user", "password": "fixture-password"},
            {"login": "user", "password_hash_unified": digest,
             "password_hash_salt_unified": "fixture-salt"},
        ):
            with self.subTest(hashed="password_hash_unified" in config):
                self.assertFalse(handler(config).basic())
                self.assertTrue(handler(config, header).basic())

    def test_reject_incomplete_or_malformed_basic_configuration(self):
        for config in (
            {"login": "user"},
            {"password": "fixture-password"},
            {"api_key": ""},
            {"api_key": " "},
            {"login": "", "password": "fixture-password"},
            {"login": "user", "password": ""},
            {"login": "user:other", "password": "fixture-password"},
            {"login": "user", "password_hash_unified": "not-a-digest"},
        ):
            with self.subTest(config=config):
                with self.assertRaises(ValueError):
                    _management_credentials(config)
