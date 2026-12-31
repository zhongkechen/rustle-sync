# SPDX-License-Identifier: MPL-2.0

import base64
import json
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, RLock
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.x509.oid import NameOID

from rustle_sync.advanced import (
    AdvancedKey, DirectAuthority, Enrollment, Identity, Invitation, _check_acl_wire_size, reconcile_acl,
    sign_invite_proof, verify_denial, verify_invite_proof,
)
from rustle_sync.advanced_acl import (
    certificate_name_id, entry_digest, verify_direct_access_certificate,
    verify_direct_member_manifest, verify_document, verify_manifest_signature,
)
from rustle_sync.advanced_service import AdvancedShares
from rustle_sync.codec import encode, frame, sha
from rustle_sync.encrypted import keccak256
from rustle_sync.index import Folder
from rustle_sync.protocol import decode_record
from rustle_sync.store import FolderConfig, Store


class AclWireSizeTests(unittest.TestCase):
    def test_counts_complete_wire_envelope_including_entry_hash(self):
        record = {b"main": b"example", b"signature": b"signature", b"hash": b"digest"}
        exact = len(encode({b"m": b"acl_entries", b"list": [record]}))
        entries = [record]
        _check_acl_wire_size(entries, exact)
        with self.assertRaisesRegex(ValueError, "wire record limit"):
            _check_acl_wire_size(entries, exact - 1)


OWNER = bytes(range(32))
MEMBER = bytes(reversed(range(32)))


def subject(user, ident):
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, base64.b32encode(user).decode().rstrip("=")),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, str(ident)),
    ])


def issue(user, serial, public, key, issuer, *, ca):
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(subject(user, serial)).issuer_name(issuer)
            .serial_number(123).public_key(public).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))


def entry(private, fields):
    main = {b"owner": b"p" * 20, b"time": 0, b"otime": 1, b"state": 1, **fields}
    signature = private.sign(encode(main),
                             padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=20),
                             hashes.SHA256())
    item = {b"main": main, b"signature": {b"issuer": OWNER + (9).to_bytes(8, "big"), b"value": signature}}
    item[b"hash"] = entry_digest(item)
    return item


def document(entries):
    for item in entries:
        item[b"hash"] = entry_digest(item)
    return {b"entries": entries, b"hash": sha(b"".join(item[b"hash"] for item in entries))}


class AdvancedACLTests(unittest.TestCase):
    def test_invitation_record_encodings(self):
        path = Path(__file__).resolve().parents[2] / "resources/test-vectors/advanced-records.json"
        vectors = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(decode_record(bytes.fromhex(vectors["pending"])), {b"m": b"pending"})
        self.assertEqual(
            decode_record(bytes.fromhex(vectors["approved_zlib"])),
            {b"m": b"access", b"status": b"approved"},
        )
        for name in ("truncated_zlib", "trailing_byte"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                decode_record(bytes.fromhex(vectors[name]))

    def test_legacy_unsigned_refusal_requires_exact_envelope(self):
        from rustle_sync.advanced import legacy_enrollment_denial

        path = Path(__file__).resolve().parents[2] / "resources/test-vectors/advanced-records.json"
        vectors = json.loads(path.read_text(encoding="utf-8"))
        reply = decode_record(bytes.fromhex(vectors["unsigned_rejected"]))
        invite = Invitation(b"s" * 32, b"i" * 20)
        self.assertTrue(legacy_enrollment_denial(reply, invite, None))
        for field in (b"root_cert", b"signature", b"access_cert", b"acl", b"unexpected"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                legacy_enrollment_denial({**reply, field: b""}, invite, None)
        with self.assertRaises(ValueError):
            legacy_enrollment_denial({b"m": b"denied"}, invite, None)

    def test_signed_denial_binds_owner_invitation_and_applicant(self):
        owner = Identity.generate(b"owner")
        applicant = Identity.generate(b"applicant")
        _, enrollment = DirectAuthority.create(owner, b"o" * 20)
        share = keccak256(enrollment.root)
        invite = Invitation(share, b"a" * 20)
        other_invite = Invitation(share, b"b" * 20)
        authority = DirectAuthority(enrollment.root, owner, b"o" * 20)
        response = authority.denial(share, sha(invite.secret), applicant.user)
        verify_denial(response, invite, applicant)
        for invitation, identity in ((other_invite, applicant), (invite, owner)):
            with self.assertRaises(InvalidSignature):
                verify_denial(response, invitation, identity)
        with self.assertRaises(ValueError):
            verify_denial(response, Invitation(b"x" * 32, invite.secret), applicant)


    def test_enrollment_denial_envelope_decisions(self):
        from rustle_sync.advanced import verified_enrollment_denial

        owner = Identity.generate(b"owner")
        applicant = Identity.generate(b"applicant")
        _, enrollment = DirectAuthority.create(owner, b"o" * 20)
        share = keccak256(enrollment.root)
        invite = Invitation(share, b"a" * 20)
        authority = DirectAuthority(enrollment.root, owner, b"o" * 20)
        signed = authority.denial(share, sha(invite.secret), applicant.user)
        cases = (
            ("native", "denied", "-", "valid", "true"),
            ("compat", "access", "rejected", "valid", "true"),
            ("unsigned", "access", "rejected", "missing", "error"),
            ("tampered", "access", "rejected", "invalid", "error"),
            ("wrong-invite", "access", "rejected", "wrong-invite", "error"),
            ("wrong-member", "access", "rejected", "wrong-member", "error"),
            ("wrong-share", "access", "rejected", "wrong-share", "error"),
            ("pending", "pending", "-", "missing", "false"),
            ("approved", "access", "approved", "valid", "false"),
            ("revoked", "access", "revoked", "valid", "false"),
        )
        for name, message, status, proof, expected in cases:
            with self.subTest(case=name):
                response = dict(signed) if proof != "missing" else {}
                response[b"m"] = message.encode()
                if status != "-":
                    response[b"status"] = status.encode()
                if proof == "invalid":
                    response[b"signature"] = b"x" * len(signed[b"signature"])
                current = Invitation(
                    b"x" * 32 if proof == "wrong-share" else share,
                    b"b" * 20 if proof == "wrong-invite" else invite.secret,
                )
                identity = owner if proof == "wrong-member" else applicant
                if expected == "error":
                    with self.assertRaises((ValueError, InvalidSignature)):
                        verified_enrollment_denial(response, current, identity)
                else:
                    self.assertEqual(verified_enrollment_denial(response, current, identity),
                                     expected == "true")

    @classmethod
    def setUpClass(cls):
        cls.authority = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.member = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.signer = ed25519.Ed25519PrivateKey.generate()
        cls.root = issue(OWNER, 9, cls.authority.public_key(), cls.authority, subject(OWNER, 9), ca=True)
        cls.cert = issue(MEMBER, 17, cls.member.public_key(), cls.authority, subject(OWNER, 9), ca=False)
        pub = cls.member.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
        file_key = cls.signer.public_key().public_bytes_raw()
        cls.acl = document([
            entry(cls.authority, {b"type": 3, b"cert": cls.root}),
            entry(cls.authority, {b"type": 1, b"name": b"member",
                                  b"public_keys": {b"access": pub, b"authority": pub, b"file": file_key}}),
            entry(cls.authority, {b"type": 2, b"id": b"M" * 8, b"user": MEMBER,
                                  b"state": 2, b"valid_signatures": [b"x" * 64, b"y" * 64]}),
        ])

    def test_direct_certificate_and_acl(self):
        self.assertEqual(certificate_name_id(subject(OWNER, 9)), OWNER + (9).to_bytes(8, "big"))
        self.assertEqual(verify_direct_access_certificate(self.cert, self.root), MEMBER + (17).to_bytes(8, "big"))
        entries = verify_document(self.acl, self.root)
        self.assertEqual([item[b"main"][b"type"] for item in entries], [3, 1, 2])
        self.assertEqual(entries[-1][b"main"][b"valid_signatures"], [b"x" * 64, b"y" * 64])

    def test_reordered_or_modified_document_is_rejected(self):
        changed = deepcopy(self.acl)
        changed[b"entries"].reverse()
        with self.assertRaisesRegex(ValueError, "document digest"):
            verify_document(changed, self.root)
        changed = deepcopy(self.acl)
        changed[b"entries"][2][b"main"][b"valid_signatures"].reverse()
        with self.assertRaisesRegex(ValueError, "ACL signature"):
            verify_document(document(changed[b"entries"]), self.root)

    def test_untrusted_issuance_is_rejected(self):
        unrelated = issue(OWNER, 9, self.member.public_key(), self.member, subject(OWNER, 9), ca=True)
        from cryptography.exceptions import InvalidSignature
        with self.assertRaises(InvalidSignature):
            verify_direct_access_certificate(self.cert, unrelated)
        with self.assertRaisesRegex(ValueError, "ACL signature"):
            verify_document(self.acl, unrelated)
        with self.assertRaisesRegex(ValueError, "CA certificate"):
            verify_document(self.acl, self.cert)

    def test_manifest_signature_and_authorized_member(self):
        main = {b"path": [b"file"], b"user": MEMBER, b"type": 1}
        sig = self.signer.sign(encode(main))
        key = self.signer.public_key().public_bytes_raw()
        verify_manifest_signature(main, sig, {MEMBER: key})
        with self.assertRaisesRegex(ValueError, "not authorized"):
            verify_manifest_signature(main, sig, {})
        with self.assertRaisesRegex(ValueError, "manifest signature"):
            verify_manifest_signature({**main, b"path": [b"other"]}, sig, {MEMBER: key})


    def test_direct_member_write_grant_and_demotion(self):
        root, member, revoked = deepcopy(self.acl[b"entries"])
        active = entry(self.authority, {b"type": 2, b"id": b"M" * 8, b"user": MEMBER})
        main = {b"path": [b"file"], b"user": MEMBER, b"type": 1}
        sig = self.signer.sign(encode(main))
        current = document([root, member, active])
        verify_direct_member_manifest(main, sig, self.cert, current, self.root)
        for snapshot in (
            document([root, member]),
            document([root, member, revoked]),
            document([root, member, active, revoked]),
        ):
            with self.assertRaisesRegex(ValueError, "active write grant"):
                verify_direct_member_manifest(main, sig, self.cert, snapshot, self.root)
        withdrawn = entry(self.authority, {**member[b"main"], b"state": 2})
        for snapshot in (document([root, withdrawn, active]), document([root, member, member, active])):
            with self.assertRaisesRegex(ValueError, "active identity"):
                verify_direct_member_manifest(main, sig, self.cert, snapshot, self.root)

    def test_direct_member_manifest_uses_certificate_identity_and_file_key(self):
        root, member, _ = deepcopy(self.acl[b"entries"])
        active = entry(self.authority, {b"type": 2, b"id": b"M" * 8, b"user": MEMBER})
        current = document([root, member, active])
        claims_other = {b"path": [b"file"], b"user": OWNER, b"type": 1}
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify_direct_member_manifest(
                claims_other, self.signer.sign(encode(claims_other)), self.cert, current, self.root,
            )
        main = {**claims_other, b"user": MEMBER}
        with self.assertRaisesRegex(ValueError, "manifest signature"):
            verify_direct_member_manifest(main, b"z" * 64, self.cert, current, self.root)
        other_cert = issue(MEMBER, 17, self.authority.public_key(), self.authority, subject(OWNER, 9), ca=False)
        with self.assertRaisesRegex(ValueError, "active identity"):
            verify_direct_member_manifest(
                main, self.signer.sign(encode(main)), other_cert, current, self.root,
            )


class AdvancedMembershipTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.owner = Identity.generate(b"owner")
        cls.member = Identity.generate(b"member")
        cls.authority, cls.enrollment = DirectAuthority.create(cls.owner, b"o" * 20)
        cls.owner_key = AdvancedKey(cls.enrollment, cls.owner)
        cls.member_certificate = cls.authority.access_cert(cls.member.user, cls.member.public_keys())
        cls.granted = cls.authority.update_member(
            cls.owner_key, cls.member.user, "write", [],
            identity={b"name": cls.member.name, b"public_keys": cls.member.public_keys()},
        )

    def member_key(self):
        return AdvancedKey(Enrollment(self.enrollment.root, self.member_certificate, self.granted), self.member)

    def test_verify_manifest_allow_unauthorized_preserves_auth_checks(self):
        import time

        local_owner = Identity.generate(b"owner2")
        local_member = Identity.generate(b"member2")
        outsider = Identity.generate(b"outsider")
        authority, enrollment = DirectAuthority.create(local_owner, b"o" * 20)
        owner_key = AdvancedKey(enrollment, local_owner)
        read_doc = authority.update_member(
            owner_key, local_member.user, "read", [],
            identity={b"name": local_member.name, b"public_keys": local_member.public_keys()},
        )
        owner_key.accept_acl(read_doc)

        def sign(who, name, timestamp):
            main = {b"path": [name], b"user": who.user, b"time": timestamp}
            return main, who.file.sign(encode(main))

        demoted_main, demoted_sig = sign(local_member, b"demoted-local.txt", 100)
        with self.assertRaisesRegex(ValueError, "no matching advanced write grant"):
            owner_key.verify_manifest(None, demoted_sig, demoted_main)
        self.assertFalse(owner_key.verify_manifest_allow_unauthorized(demoted_sig, demoted_main))

        bad_sig = bytes([demoted_sig[0] ^ 0xFF]) + demoted_sig[1:]
        with self.assertRaises(Exception):
            owner_key.verify_manifest_allow_unauthorized(bad_sig, demoted_main)

        outsider_main, outsider_sig = sign(outsider, b"outsider.txt", 100)
        with self.assertRaisesRegex(ValueError, "no matching advanced write grant"):
            owner_key.verify_manifest_allow_unauthorized(outsider_sig, outsider_main)

        revoked_doc = authority.update_member(owner_key, local_member.user, "revoked", [])
        owner_key.accept_acl(revoked_doc)
        with self.assertRaisesRegex(ValueError, "no matching advanced write grant"):
            owner_key.verify_manifest_allow_unauthorized(demoted_sig, demoted_main)

        owner_main, owner_sig = sign(local_owner, b"demotion-barrier.txt", int(time.time()) + 1)
        self.assertTrue(owner_key.verify_manifest_allow_unauthorized(owner_sig, owner_main))

    def test_advanced_folders_never_enter_standard_metadata_import_gate(self):
        with TemporaryDirectory() as temp, closing(Store(Path(temp) / "state")) as store:
            for name, key in (("owner", self.owner_key), ("member", self.member_key())):
                root = Path(temp) / name
                root.mkdir()
                for selective in (False, True):
                    config = FolderConfig(name + str(selective), "", name, str(root), selective=selective)
                    store.put_folder(config)
                    folder = Folder(config, store, b"m" * 20, key=key)
                    self.assertFalse(folder.metadata_only_reader())
                    self.assertTrue(folder.try_metadata_import(b"R" * 20))
                    folder.finish_metadata_import(b"R" * 20)

    def test_advanced_mtls_enforces_tls_1_2_minimum_in_both_roles(self):
        member = self.member_key()
        owner = AdvancedKey(Enrollment(self.enrollment.root, self.enrollment.access, self.granted), self.owner)
        preface = frame({b"share": member.share})

        def accept(sock):
            # The daemon consumes the share-selection preface before wrapping
            # the server socket. Preserve that protocol boundary here.
            received = bytearray()
            while len(received) < len(preface):
                chunk = sock.recv(len(preface) - len(received))
                if not chunk:
                    raise EOFError("incomplete share selection")
                received.extend(chunk)
            self.assertEqual(received, preface)
            with owner.wrap_tls(sock, server_side=True) as secure:
                self.assertEqual(secure.advanced_user, member.user)
                self.assertIn(secure.version(), ("TLSv1.2", "TLSv1.3"))
                self.assertEqual(secure.recv(1), b"x")
                secure.sendall(b"y")
                self.assertEqual(secure.context.minimum_version, ssl.TLSVersion.TLSv1_2)

        with ThreadPoolExecutor(max_workers=1) as executor:
            client, server = socket.socketpair()
            with client, server:
                client.settimeout(5)
                server.settimeout(5)
                accepted = executor.submit(accept, server)
                with member.wrap_tls(client, server_side=False) as secure:
                    self.assertEqual(secure.advanced_user, owner.user)
                    self.assertIn(secure.version(), ("TLSv1.2", "TLSv1.3"))
                    secure.sendall(b"x")
                    self.assertEqual(secure.recv(1), b"y")
                    self.assertEqual(secure.context.minimum_version, ssl.TLSVersion.TLSv1_2)
                accepted.result(timeout=5)

    def test_wire_limit_blocks_untransportable_acl_updates(self):
        with TemporaryDirectory() as directory:
            volume = Path(directory)
            with closing(Store(volume / "state")) as store:
                root = volume / "share"
                root.mkdir()
                node = SimpleNamespace(
                    lock=RLock(), peer_id=b"o" * 20, store=store, folders={},
                    ignore_symlinks=False, sync_extended_attributes=False, posix_fs_acl_mode=0, changed=Event(),
                )
                service = AdvancedShares(node)
                config = FolderConfig("owner", "", root.name, str(root))
                pending = {
                    b"name": self.member.name, b"public_keys": self.member.public_keys(),
                }
                initial = {
                    b"owner": 1, b"root": self.enrollment.root, b"access": self.enrollment.access,
                    b"acl": self.enrollment.acl, b"identity": self.owner.private_data(),
                    b"members": {self.member.user: pending},
                }
                store.put_advanced_share(config, initial)
                folder = node.folders[config.id] = service.load(config)
                before = deepcopy(store.advanced_share(config.id))

                # Lower only the validator limit: exercise rejection with a normal,
                # locally generated membership rather than constructing a large ACL.
                limit = len(encode({b"m": b"acl_entries", b"list": before[b"acl"][b"entries"]}))
                with patch("rustle_sync.protocol.MAX_RECORD", limit):
                    with self.assertRaisesRegex(ValueError, "wire record limit"):
                        service.set_member(config.id, self.member.user.hex(), "approve", "write")

                self.assertEqual(store.advanced_share(config.id), before)
                self.assertEqual(service.state[config.id], before)
                self.assertEqual(folder.key.acl, before[b"acl"])
                self.assertFalse(node.changed.is_set())

                service.set_member(config.id, self.member.user.hex(), "approve", "write")
                self.assertIn(b"access_cert", store.advanced_share(config.id)[b"members"][self.member.user])
                self.assertTrue(node.changed.is_set())

                def reduce_permissions(action, role=None):
                    current = store.advanced_share(config.id)[b"acl"]
                    limit = len(encode({b"m": b"acl_entries", b"list": current[b"entries"]}))
                    with patch("rustle_sync.protocol.MAX_RECORD", limit):
                        with self.assertRaisesRegex(ValueError, "wire record limit"):
                            service.set_member(config.id, self.member.user.hex(), action, role)
                    self.assertEqual(store.advanced_share(config.id)[b"acl"], current)
                    service.set_member(config.id, self.member.user.hex(), action, role)
                    stored = store.advanced_share(config.id)[b"acl"]
                    self.assertEqual(folder.key.acl, stored)
                    return service.load(config).key

                demoted = reduce_permissions("role", "read")
                self.assertTrue(demoted.active(self.member.user))
                self.assertFalse(any(grant[b"state"] == 1 for grant in demoted.write_entries(self.member.user)))
                service.set_member(config.id, self.member.user.hex(), "role", "write")
                revoked = reduce_permissions("revoke")
                self.assertFalse(revoked.active(self.member.user))
                self.assertFalse(any(grant[b"state"] == 1 for grant in revoked.write_entries(self.member.user)))

    def test_demotion_keeps_only_accepted_member_versions_in_the_tree(self):
        key = self.member_key()
        with TemporaryDirectory() as directory:
            root = Path(directory) / "share"
            root.mkdir()
            store = Store(Path(directory) / "state")
            self.addCleanup(store.close)
            config = FolderConfig("member", "", root.name, str(root))
            store.put_folder(config)
            folder = Folder(config, store, b"m" * 20, key=key)
            (root / "accepted").write_bytes(b"already synced")
            (root / "unaccepted").write_bytes(b"only present locally")
            folder.scan()
            accepted = folder.records[(b"accepted",)].entry
            unaccepted = folder.records[(b"unaccepted",)].entry
            self.assertEqual(set(folder.tree().entries), {(b"accepted",), (b"unaccepted",)})

            demoted = self.authority.update_member(key, key.user, "read", [accepted])
            key.accept_acl(demoted)
            self.assertEqual(set(folder.tree().entries), {(b"accepted",)})
            self.assertFalse(folder.remote_wins(unaccepted))
            self.assertEqual((root / "unaccepted").read_bytes(), b"only present locally")
            with self.assertRaisesRegex(ValueError, "stale|revoked"):
                key.accept_acl(self.granted)

    def test_owner_updates_a_member_when_connecting_to_its_stale_acl(self):
        member = self.member_key()
        owner = AdvancedKey(Enrollment(self.enrollment.root, self.enrollment.access, self.granted), self.owner)
        owner.accept_acl(self.authority.update_member(owner, member.user, "read", []))
        nodes = [{b"id": ident, b"hash": entry[b"hash"]} for ident, entry in member.entries().items()]
        remote_root = {b"acl_hash": member.acl[b"hash"]}

        def deliver(channel, message):
            if message[b"m"] == b"acl_entries":
                member.accept_entries(message[b"list"])

        tunnel = Mock()
        tunnel.message.side_effect = deliver
        tunnel.expect.side_effect = [{b"list": nodes}, {}, {b"acl_hash": owner.acl[b"hash"]}]
        root = reconcile_acl(tunnel, b"test", owner, {b"m": b"get_root"}, remote_root)
        self.assertEqual(root[b"acl_hash"], member.acl[b"hash"])
        self.assertEqual(owner.acl, member.acl)
        self.assertIsNone(member.signer)

    def test_enrollment_accepts_signed_revocation_before_first_sync(self):
        key = self.member_key()
        revoked = self.authority.update_member(key, key.user, "revoked", [])
        invitation = Invitation(key.share, b"i" * 20)
        reply = {b"root_cert": self.enrollment.root, b"access_cert": self.member_certificate,
                 b"acl": revoked[b"entries"]}
        enrolled = AdvancedKey(Enrollment.approved(reply, invitation, self.member), self.member)
        self.assertFalse(enrolled.active(enrolled.user))
        self.assertIsNone(enrolled.signer)

    def test_invite_proof_is_bound_to_the_tunnel_session(self):
        binding = b"b" * 32
        share = self.member_key().share
        proof = sign_invite_proof(self.member, share, b"i" * 20, binding)
        verify_invite_proof(self.member.public_keys(), proof, share, b"i" * 20, self.member.user, binding)
        with self.assertRaisesRegex(ValueError, "did not verify"):
            verify_invite_proof(
                self.member.public_keys(), proof, share, b"i" * 20, self.member.user, b"c" * 32,
            )

    def test_large_history_revocation_caps_signatures_to_the_wire_limit(self):
        key = AdvancedKey(Enrollment(self.enrollment.root, self.enrollment.access, self.granted), self.owner)
        prior = [{b"sig": bytes([index % 256]) * 64, b"main": {b"user": self.member.user}} for index in range(80)]
        current = key.acl[b"entries"]
        limit = len(encode({b"m": b"acl_entries", b"list": current})) + 2500
        with patch("rustle_sync.protocol.MAX_RECORD", limit):
            revoked = self.authority.update_member(key, self.member.user, "revoked", prior)
        encoded = encode({b"m": b"acl_entries", b"list": revoked[b"entries"]})
        self.assertLessEqual(len(encoded), limit)
        closed = [entry[b"main"] for entry in revoked[b"entries"] if entry[b"main"][b"type"] == 2
                  and entry[b"main"][b"user"] == self.member.user and entry[b"main"][b"state"] == 2]
        self.assertEqual(len(closed), 1)
        self.assertLess(len(closed[0][b"valid_signatures"]), 80)
        self.assertGreater(len(closed[0][b"valid_signatures"]), 0)

    def test_non_owner_pushes_a_newer_acl_to_a_stale_peer(self):
        stale = self.member_key()
        newer = self.member_key()
        newer.accept_acl(self.authority.update_member(
            AdvancedKey(Enrollment(self.enrollment.root, self.enrollment.access, self.granted), self.owner),
            newer.user, "read", [],
        ))
        nodes = [{b"id": ident, b"hash": entry[b"hash"]} for ident, entry in stale.entries().items()]
        remote_root = {b"acl_hash": stale.acl[b"hash"]}
        pushed = []

        def deliver(channel, message):
            if message[b"m"] == b"acl_entries":
                pushed.extend(message[b"list"])
                stale.accept_entries(message[b"list"])

        def expect(channel, kind):
            if kind == b"acl_nodes":
                return {b"list": nodes}
            if kind == b"acl_entries":
                requested = expect.requested
                return {b"list": [
                    {b"main": stale.entries()[ident][b"main"], b"signature": stale.entries()[ident][b"signature"]}
                    for ident in requested
                ]}
            if kind == b"acl_entries_accepted":
                return {}
            if kind == b"root":
                return {b"acl_hash": newer.acl[b"hash"]}
            raise AssertionError(kind)

        tunnel = Mock()
        def message(channel, payload):
            if payload[b"m"] == b"get_acl_entries":
                expect.requested = payload[b"list"]
            deliver(channel, payload)
        tunnel.message.side_effect = message
        tunnel.expect.side_effect = expect
        root = reconcile_acl(tunnel, b"test", newer, {b"m": b"get_root"}, remote_root)
        self.assertTrue(pushed)
        self.assertEqual(root[b"acl_hash"], newer.acl[b"hash"])
        self.assertEqual(stale.acl[b"hash"], newer.acl[b"hash"])
        self.assertIsNone(newer.signer)
