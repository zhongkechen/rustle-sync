# SPDX-License-Identifier: MPL-2.0

import copy
import hashlib
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from rustle_sync.encrypted_objects import (
    MAX_PIECE,
    ObjectKind,
    ObjectSealer,
    _cipher,
    _parameters,
    open_piece,
    replica_membership,
    verify_ciphertext,
)


class EncryptedObjectTests(unittest.TestCase):
    def test_shared_piece_vectors(self):
        fixture = Path(__file__).resolve().parents[2] / "rust/src/encrypted_objects_vectors.json"
        vectors = json.loads(fixture.read_text(encoding="utf-8"))
        share, secret, version = (
            bytes.fromhex(vectors[key]) for key in ("share_id", "read_secret", "version")
        )
        membership = replica_membership(secret, share)
        self.assertEqual(membership.hex(), vectors["replica_membership"])
        for piece in vectors["pieces"]:
            with self.subTest(kind=piece["kind"], index=piece["index"]):
                kind = ObjectKind(piece["kind"].encode("ascii"))
                other = ObjectKind.CONTENT if kind == ObjectKind.METADATA else ObjectKind.METADATA
                index = piece["index"]
                plaintext, ciphertext, digest = (
                    bytes.fromhex(piece[key]) for key in ("plaintext", "ciphertext", "digest")
                )
                length = len(plaintext)
                nonce, aad = _parameters(share, kind, version, index, length)
                self.assertEqual(
                    _cipher(secret, share, kind, version).encrypt(nonce, plaintext, aad),
                    ciphertext,
                )
                verify_ciphertext(ciphertext, length, digest)
                self.assertEqual(
                    open_piece(secret, share, kind, version, index, length, ciphertext, digest),
                    plaintext,
                )
                for wrong in (
                    (membership, share, kind, version, index),
                    (secret, bytes(32), kind, version, index),
                    (secret, share, other, version, index),
                    (secret, share, kind, bytes(32), index),
                    (secret, share, kind, version, index + 1),
                ):
                    with self.assertRaisesRegex(ValueError, "authentication failed"):
                        open_piece(*wrong, length, ciphertext, digest)

                altered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
                with self.assertRaisesRegex(ValueError, "wrong encrypted object digest"):
                    verify_ciphertext(altered, length, digest)
                with self.assertRaisesRegex(ValueError, "wrong encrypted object length"):
                    verify_ciphertext(ciphertext[:-1], length, digest)
                with self.assertRaisesRegex(ValueError, "authentication failed"):
                    open_piece(
                        secret, share, kind, version, index, length, altered,
                        hashlib.sha256(altered).digest(),
                    )

    def test_fresh_version_and_bounded_pieces(self):
        secret = bytes([3]) * 32
        share = bytes([4]) * 32
        sealer = ObjectSealer(secret, share, ObjectKind.CONTENT)
        second = ObjectSealer(secret, share, ObjectKind.CONTENT)
        self.assertNotEqual(sealer.version, second.version)
        with self.assertRaises(TypeError):
            copy.copy(sealer)
        with self.assertRaises(TypeError):
            copy.deepcopy(sealer)
        with self.assertRaisesRegex(ValueError, "invalid object piece length"):
            sealer.seal_next(bytes(MAX_PIECE + 1))
        ciphertext = sealer.seal_next(b"one")
        digest = hashlib.sha256(ciphertext).digest()
        self.assertEqual(
            open_piece(secret, share, ObjectKind.CONTENT, sealer.version, 0, 3, ciphertext, digest),
            b"one",
        )
        with self.assertRaisesRegex(ValueError, "invalid object piece position"):
            _parameters(share, ObjectKind.CONTENT, sealer.version, (1 << 64) - 1, 0)


    def test_concurrent_sealing_assigns_each_position_once(self):
        share = bytes([5]) * 32
        secret = bytes([6]) * 32
        kind = ObjectKind.CONTENT
        sealer = ObjectSealer(secret, share, kind)
        with ThreadPoolExecutor(max_workers=8) as pool:
            ciphertexts = list(pool.map(lambda _: sealer.seal_next(b"x"), range(64)))
        self.assertEqual(len(set(ciphertexts)), 64)
        cipher = _cipher(secret, share, kind, sealer.version)
        expected = set()
        for index in range(64):
            nonce, aad = _parameters(share, kind, sealer.version, index, 1)
            expected.add(cipher.encrypt(nonce, b"x", aad))
        self.assertEqual(set(ciphertexts), expected)
