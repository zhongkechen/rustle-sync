# SPDX-License-Identifier: MPL-2.0

"""Management authentication decision tests with synthetic request context."""

import base64
from hashlib import sha256
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from rustle_sync.daemon import Node
from rustle_sync.http_api import ManagementHandler, ManagementServer, _management_credentials
from rustle_sync.store import Store


def handler(config, headers=None, client="127.0.0.1", container=False):
    username, password, password_hash, salt, api_key = _management_credentials(config)
    result = object.__new__(ManagementHandler)
    result.server = SimpleNamespace(
        username=username, password=password, password_hash=password_hash, salt=salt,
        api_key=api_key, cookie="fixture-session", valid_session=lambda *args, **kw: False,
        container=container,
    )
    result.headers = {"Host": "localhost", **(headers or {})}
    result.client_address = (client, 0)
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

    def test_unauthenticated_access_requires_loopback_client_unless_container(self):
        self.assertTrue(handler({}).basic())
        self.assertTrue(handler({}, headers={"Host": "127.0.0.1"}).basic())
        self.assertFalse(handler({}, client="172.17.0.1").basic())
        self.assertTrue(handler({}, client="172.17.0.1", container=True).basic())
        self.assertFalse(handler({}, headers={"Host": "192.0.2.10"}, client="172.17.0.1",
                                 container=True).basic())
        password = {"login": "user", "password": "fixture-password"}
        self.assertFalse(handler(password, client="172.17.0.1", container=True).basic())

    def test_container_mode_allows_passwordless_non_loopback_listener(self):
        with TemporaryDirectory() as root:
            root = Path(root)
            store = Store(root / "state")
            node = Node(store, {"listening_address": "127.0.0.1", "lan_discovery": False,
                                "folder_rescan_interval": 0.2, "directory_root": str(root)})
            try:
                with self.assertRaisesRegex(ValueError, "non-loopback management listener requires credentials"):
                    ManagementServer(("0.0.0.0", 0), node, {})
                with patch.dict(os.environ, {"RUSTLE_SYNC_CONTAINER": "1"}):
                    with ManagementServer(("0.0.0.0", 0), node, {}) as server:
                        self.assertTrue(server.container)
                        self.assertEqual(server.server_address[0], "0.0.0.0")
            finally:
                node.close()
                store.close()
