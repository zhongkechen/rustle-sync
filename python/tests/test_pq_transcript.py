# SPDX-License-Identifier: MPL-2.0

import json
from pathlib import Path
import unittest

from rustle_sync.codec import decode, frame, pack
from rustle_sync.pq_transcript import GREETING, SRP_DICTIONARY_LIMIT, Purpose, derive_psk, derive_selected_psk, transcript_digest
from rustle_sync.pq_transcript import (
    EnabledMode, SrpSelection, classify_srp_selection, NegotiatedTransport, NewShareProtocol, PskSelection, VerifiedRoute,
    meets_new_share_transport_floor, verifies_srp_upgrade, ProviderCapabilities, supports_enabled_mode,
)
from rustle_sync.protocol import authenticate, authenticate_responder


VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "resources/test-vectors/adr0002.json").read_text()
)


class ScriptedWire:
    def __init__(self, reads):
        self.reads = iter(reads)
        self.writes = []

    def read(self, size):
        expected = next(self.reads, None)
        if expected is None or len(expected) != size:
            raise AssertionError(f"Unexpected {size}-byte read")
        return expected

    def write(self, data):
        self.writes.append(data)


class PqTranscriptTest(unittest.TestCase):
    def test_classifies_mutual_opt_in_and_rejects_invalid_extension_fields(self):
        for case in VECTORS["srp_selection"]:
            with self.subTest(case=case["name"], mode=case["mode"]):
                frames = [bytes.fromhex(value) for value in VECTORS["transcript"]["frames"]]
                for index, replacement in case["replacements"].items():
                    frames[int(index)] = bytes.fromhex(replacement)
                mode = EnabledMode(case["mode"])
                if case["expect"] == "reject":
                    with self.assertRaises(ValueError):
                        classify_srp_selection(mode, *frames)
                else:
                    self.assertIs(classify_srp_selection(mode, *frames), SrpSelection(case["expect"]))

    def test_selected_psk_binds_exact_valid_exchange(self):
        session = bytes.fromhex(VECTORS["session"])
        transcript = VECTORS["transcript"]
        for case in VECTORS["srp_selection"]:
            with self.subTest(case=case["name"], mode=case["mode"]):
                frames = [bytes.fromhex(value) for value in transcript["frames"]]
                for index, replacement in case["replacements"].items():
                    frames[int(index)] = bytes.fromhex(replacement)
                for purpose in Purpose:
                    if case["expect"] != "hybrid":
                        with self.assertRaises(ValueError):
                            derive_selected_psk(EnabledMode(case["mode"]), session, purpose, *frames)
                    else:
                        self.assertEqual(
                            derive_selected_psk(EnabledMode(case["mode"]), session, purpose, *frames).hex(),
                            transcript[purpose.value.decode()],
                        )
        frames = [bytes.fromhex(value) for value in transcript["frames"]]
        original = derive_selected_psk(EnabledMode.REQUIRED, session, Purpose.SHARE, *frames)
        changed = [frames[0], frame(decode(frames[1][4:])), *frames[2:]]
        self.assertNotEqual(
            derive_selected_psk(EnabledMode.REQUIRED, session, Purpose.SHARE, *changed),
            original,
        )
        self.assertNotEqual(
            derive_selected_psk(EnabledMode.REQUIRED, session, Purpose.INVITE, *frames),
            original,
        )

    def test_selected_psk_refuses_mutable_frames(self):
        session = bytes.fromhex(VECTORS["session"])
        frames = [bytes.fromhex(value) for value in VECTORS["transcript"]["frames"]]
        frames[1] = bytearray(frames[1])
        with self.assertRaisesRegex(ValueError, "immutable SRP frame bytes"):
            derive_selected_psk(EnabledMode.REQUIRED, session, Purpose.SHARE, *frames)

    def test_requires_the_actual_srp_external_psk_and_negotiated_parameters(self):
        for name, version, group, suite, selected, early_data, accept in VECTORS["srp_upgrade"]:
            with self.subTest(case=name):
                self.assertEqual(verifies_srp_upgrade(
                    version, group, suite, PskSelection(selected) if selected else None, early_data,
                ), accept)

    def test_enabled_startup_requires_complete_provider_capabilities(self):
        for case in VECTORS["provider_preflight"]:
            with self.subTest(case=case["name"]):
                provider = (None if case["provider"] is None
                            else ProviderCapabilities(**case["provider"]))
                for mode in EnabledMode:
                    self.assertEqual(supports_enabled_mode(mode, provider), case["accept"])

        # An arbitrary truthy provider claim is not positive evidence.
        self.assertFalse(supports_enabled_mode(EnabledMode.PREFER, {}))
        self.assertFalse(supports_enabled_mode(EnabledMode.REQUIRED, ProviderCapabilities()))
        self.assertFalse(supports_enabled_mode("prefer", ProviderCapabilities()))

    def test_mandatory_per_share_transport_floor(self):
        for case in VECTORS["new_share_floor"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(
                    meets_new_share_transport_floor(
                        NewShareProtocol(case["pinned"]),
                        NewShareProtocol(case["opening"]) if case["opening"] else None,
                        VerifiedRoute(case["route"]) if case["route"] else None,
                        NegotiatedTransport(**case["tls"]) if case["tls"] else None,
                    ),
                    case["accept"],
                )

    def test_shared_derivation_and_exact_transcript_vectors(self):
        session = bytes.fromhex(VECTORS["session"])
        transcript = VECTORS["transcript"]
        frames = [bytes.fromhex(value) for value in transcript["frames"]]
        exact = transcript_digest(*frames)
        self.assertEqual(exact.hex(), transcript["digest"])
        changed = [frames[0], frame(decode(frames[1][4:])), *frames[2:]]
        self.assertNotEqual(transcript_digest(*changed), exact)
        self.assertNotEqual(transcript_digest(*frames[:2], frames[3], frames[2]), exact)
        for vector in (VECTORS["derivation"], transcript):
            digest = bytes.fromhex(vector["digest"])
            for purpose in Purpose:
                self.assertEqual(derive_psk(session, digest, purpose).hex(), vector[purpose.value.decode()])

    def test_rejects_missing_trailing_and_oversized_frame_bytes(self):
        good = bytes.fromhex(VECTORS["transcript"]["frames"][0])
        size = SRP_DICTIONARY_LIMIT + 1
        for malformed in (good[:3], good[:-1], pack(0), good + b"\0", pack(size) + bytes(size)):
            with self.subTest(length=len(malformed)), self.assertRaises(ValueError):
                transcript_digest(good, malformed, good, good)

    def test_initiator_rejects_oversized_offer_before_body_read(self):
        wire = ScriptedWire([pack(SRP_DICTIONARY_LIMIT + 1)])
        with self.assertRaisesRegex(ValueError, "Invalid dictionary length"):
            authenticate(wire, b"synthetic-test-key")

    def test_initiator_rejects_oversized_proof_before_body_read(self):
        offer = frame({b"salt": bytes(16), b"pub": b"\x02"})
        wire = ScriptedWire([offer[:4], offer[4:], pack(SRP_DICTIONARY_LIMIT + 1)])
        with self.assertRaisesRegex(ValueError, "Invalid dictionary length"):
            authenticate(wire, b"synthetic-test-key")
        self.assertEqual(len(wire.writes), 2)

    def test_responder_rejects_oversized_opening_before_body_read(self):
        wire = ScriptedWire([GREETING, pack(SRP_DICTIONARY_LIMIT + 1)])
        with self.assertRaisesRegex(ValueError, "Invalid dictionary length"):
            authenticate_responder(wire, lambda _: b"synthetic-test-key")


if __name__ == "__main__":
    unittest.main()
