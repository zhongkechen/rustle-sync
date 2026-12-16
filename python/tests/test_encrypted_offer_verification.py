# SPDX-License-Identifier: MPL-2.0

"""Check the authentication boundary for incoming encrypted manifests."""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rustle_sync.codec import encode
from rustle_sync.peer import PeerSession, PendingOffers


class EncryptedOfferTests(unittest.TestCase):
    def setUp(self):
        # Only the state-handler boundary is under test. Neither the signature
        # check nor the metadata interpretation performs cryptography here.
        self.calls = Mock()
        self.public = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        self.session = SimpleNamespace(
            advanced=None,
            incoming=True,
            offers=PendingOffers(),
            tunnel=SimpleNamespace(message=Mock()),
            folder=SimpleNamespace(
                public=self.public,
                key=SimpleNamespace(
                    digest_size=20,
                    encrypted=True,
                    enc_key=bytes(16),
                    verify_manifest=self.calls.verify,
                ),
                logical_main=self.calls.interpret,
            ),
        )
        self.main = {
            b"path": [b"fixture"],
            b"type": 1,
            b"state": 1,
            b"owner": bytes(20),
            b"time": 1,
            b"epart": b"opaque test metadata",
        }
        self.entry = {b"main": self.main, b"sig": bytes(64)}
        self.message = {b"m": b"files", b"files": [self.entry]}

    def handle_offer(self):
        PeerSession.state(self.session, 1, None, self.message, len(encode(self.message)))

    def test_invalid_signature_never_interprets_encrypted_metadata(self):
        self.calls.verify.side_effect = InvalidSignature
        with self.assertRaises(InvalidSignature):
            self.handle_offer()
        self.calls.verify.assert_called_once()
        self.calls.interpret.assert_not_called()
        self.assertFalse(self.session.offers)

    def test_verified_offer_is_interpreted_and_queued(self):
        self.handle_offer()
        self.assertEqual([item[0] for item in self.calls.mock_calls], ["verify", "interpret"])
        (_, signature, main), kwargs = self.calls.verify.call_args
        self.assertEqual(kwargs, {})
        self.assertEqual(signature, self.entry[b"sig"])
        self.assertIs(main, self.main)
        self.calls.interpret.assert_called_once_with(self.main)
        self.assertEqual(len(self.session.offers.batches), 1)
        self.assertEqual(self.session.offers.batches[0][1], [self.entry])

    def test_ciphertext_only_replica_verifies_without_interpreting_metadata(self):
        self.session.folder.key.enc_key = None
        self.handle_offer()
        self.calls.verify.assert_called_once()
        self.calls.interpret.assert_not_called()
        self.assertEqual(len(self.session.offers.batches), 1)
