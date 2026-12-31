# SPDX-License-Identifier: MPL-2.0

"""Direct enrollment for certificate-based shares."""

import base64
import binascii
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
import secrets
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import RLock
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.x509.oid import NameOID

from .advanced_acl import (
    certificate_name_id, entry_digest, verify_direct_access_certificate, verify_document, verify_manifest_signature,
)
from .codec import decode, encode, frame, sha
from .encrypted import keccak256

INVITE_POP_DOMAIN = b"rustle-advanced-invite-pop-v1"
_INVITE_POP_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=20)


def invite_pop_message(share, invite, user, binding):
    if not all(isinstance(value, bytes) for value in (share, invite, user, binding)):
        raise ValueError("Invalid invitation proof fields")
    if len(share) != 32 or len(invite) != 20 or len(user) != 32 or len(binding) != 32:
        raise ValueError("Invalid invitation proof fields")
    return encode({
        b"binding": binding, b"domain": INVITE_POP_DOMAIN, b"invite": invite,
        b"share": share, b"user": user,
    })


def sign_invite_proof(identity, share, invite, binding):
    message = invite_pop_message(share, invite, identity.user, binding)
    return {
        b"access": identity.access.sign(message, _INVITE_POP_PSS, hashes.SHA256()),
        b"authority": identity.authority.sign(message, _INVITE_POP_PSS, hashes.SHA256()),
        b"file": identity.file.sign(message),
    }


def verify_invite_proof(keys, proof, share, invite, user, binding):
    if not isinstance(proof, dict) or set(proof) != {b"access", b"authority", b"file"}:
        raise ValueError("Invalid invitation proof of possession")
    message = invite_pop_message(share, invite, user, binding)
    try:
        for name in (b"access", b"authority"):
            public = serialization.load_der_public_key(keys[name])
            if not isinstance(public, rsa.RSAPublicKey):
                raise ValueError("Invalid invitation proof of possession")
            public.verify(proof[name], message, _INVITE_POP_PSS, hashes.SHA256())
        ed25519.Ed25519PublicKey.from_public_bytes(keys[b"file"]).verify(proof[b"file"], message)
    except Exception as error:
        raise ValueError("Invitation proof of possession did not verify") from error


def _base32(text, size):
    try:
        value = base64.b32decode(text + "=" * (-len(text) % 8))
    except (ValueError, binascii.Error):
        raise ValueError("Invalid advanced invitation encoding") from None
    if len(value) != size or base64.b32encode(value).decode("ascii").rstrip("=") != text:
        raise ValueError("Invalid advanced invitation encoding")
    return value


@dataclass(frozen=True)
class Invitation:
    share: bytes
    secret: bytes

    @classmethod
    def parse(cls, link):
        parsed = urlsplit(link)
        if parsed.scheme == "https" and parsed.hostname == "link.resilio.com":
            fields = parsed.fragment
        elif parsed.scheme in ("rslsync", "btsync"):
            fields = link.split("://", 1)[-1].lstrip("?#")
        else:
            raise ValueError("Expected an advanced sharing invitation")
        values = parse_qs(fields, strict_parsing=True, max_num_fields=16)
        if values.get("t") != ["2"] or len(values.get("s", ())) != 1 or len(values.get("i", ())) != 1:
            raise ValueError("Invalid advanced invitation fields")
        secret = values["i"][0]
        if not secret.startswith("C"):
            raise ValueError("Unsupported advanced invitation credential")
        return cls(_base32(values["s"][0], 32), _base32(secret[1:], 20))

    def link(self, name):
        fields = {"f": name, "t": 2, "s": _base32_text(self.share), "i": "C" + _base32_text(self.secret),
                  "v": "3.1", "a": 2}
        return "https://link.resilio.com/#" + urlencode(fields)


def _base32_text(raw):
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def rsa_der(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)


@dataclass(frozen=True)
class Identity:
    name: bytes
    access: rsa.RSAPrivateKey
    authority: rsa.RSAPrivateKey
    file: ed25519.Ed25519PrivateKey

    @classmethod
    def generate(cls, name):
        return cls(name, rsa.generate_private_key(65537, 2048), rsa.generate_private_key(65537, 2048),
                   ed25519.Ed25519PrivateKey.generate())

    def public_keys(self):
        return {b"access": rsa_der(self.access.public_key()), b"authority": rsa_der(self.authority.public_key()),
                b"file": self.file.public_key().public_bytes_raw()}

    @property
    def user(self):
        return keccak256(encode(self.public_keys()))

    def private_data(self):
        return {b"name": self.name, b"access": _pem_private(self.access),
                b"authority": _pem_private(self.authority), b"file": _pem_private(self.file)}

    @classmethod
    def from_private_data(cls, value):
        return cls(value[b"name"], *(serialization.load_pem_private_key(value[field], None)
                                    for field in (b"access", b"authority", b"file")))


def acl_entry_id(entry):
    main = entry[b"main"]
    if main[b"type"] == 1:
        return keccak256(encode(main[b"public_keys"]))
    if main[b"type"] == 2:
        return main[b"id"]
    if main[b"type"] == 3:
        return certificate_name_id(x509.load_der_x509_certificate(main[b"cert"]).subject)
    raise ValueError("Unsupported ACL entry type")


def _check_acl_wire_size(entries, limit):
    # A peer may legitimately ask for every record in the signed ACL.
    # Include per-entry hashes because the Rust sender includes them.
    if len(encode({b"m": b"acl_entries", b"list": entries})) > limit:
        raise ValueError("Advanced ACL exceeds the wire record limit")


def acl_document(entries):
    if not isinstance(entries, list) or len(entries) > 4096:
        raise ValueError("Invalid advanced ACL entry list")
    records = {}
    for entry in entries:
        digest = entry_digest(entry)
        ident = acl_entry_id(entry)
        if ident in records:
            raise ValueError("Duplicate ACL entry ID")
        records[ident] = {b"main": entry[b"main"], b"signature": entry[b"signature"], b"hash": digest}
    ordered = [records[ident] for ident in sorted(records)]
    return {b"entries": ordered, b"hash": sha(b"".join(entry[b"hash"] for entry in ordered))}


def _acl_wire_entry(entry):
    return {b"main": entry[b"main"], b"signature": entry[b"signature"]}


def _fetch_acl_entries(tunnel, channel, requested, advertised):
    fetched = {}
    pending = list(requested)
    while pending:
        batch = pending[:32]
        pending = pending[32:]
        tunnel.message(channel, {b"m": b"get_acl_entries", b"list": batch})
        received = tunnel.expect(channel, b"acl_entries")[b"list"]
        if len(received) != len(batch):
            raise ValueError("Peer omitted required ACL entries")
        for ident, entry in zip(batch, received):
            if acl_entry_id(entry) != ident or advertised[ident] != entry_digest(entry):
                raise ValueError("Advanced ACL entry differs from the advertised snapshot")
            fetched[ident] = entry
    return fetched


def _newer_acl_entry(local, remote):
    if local is None:
        return remote
    if remote is None:
        return local
    before, after = local[b"main"], remote[b"main"]
    if (after[b"time"], after[b"otime"]) > (before[b"time"], before[b"otime"]):
        return remote
    if (before[b"time"], before[b"otime"]) > (after[b"time"], after[b"otime"]):
        return local
    if local[b"hash"] != remote[b"hash"]:
        raise ValueError("Advanced ACL update is stale or changes the identity of a grant")
    return local


def reconcile_acl(tunnel, channel, key, get_root, root):
    expected = root[b"acl_hash"]
    if expected == key.acl[b"hash"]:
        return root
    tunnel.message(channel, {b"m": b"get_acl_nodes"})
    nodes = tunnel.expect(channel, b"acl_nodes")[b"list"]
    local = key.entries()
    advertised = {node[b"id"]: node[b"hash"] for node in nodes}
    if len(advertised) != len(nodes) or len(advertised) > 4096:
        raise ValueError("Invalid advanced ACL snapshot")
    if key.user == key.owner:
        # A member can still present its previous ACL when the owner dials it.
        # Send only the owner-signed entries that member is missing.
        updates = [_acl_wire_entry(entry)
                   for ident, entry in local.items() if entry[b"hash"] != advertised.get(ident)]
        if not updates:
            raise ValueError("Peer advertises an inconsistent advanced ACL")
        tunnel.message(channel, {b"m": b"acl_entries", b"list": updates})
        tunnel.expect(channel, b"acl_entries_accepted")
        expected = key.acl[b"hash"]
        tunnel.message(channel, {**get_root, b"acl_hash": expected})
        root = tunnel.expect(channel, b"root")
        if root[b"acl_hash"] != expected:
            raise ValueError("Peer did not install the owner's advanced ACL")
        return root
    missing = [ident for ident, digest in advertised.items()
               if ident not in local or local[ident][b"hash"] != digest]
    remote_entries = _fetch_acl_entries(tunnel, channel, missing, advertised) if missing else {}
    merged = dict(local)
    push = []
    for ident, remote in remote_entries.items():
        chosen = _newer_acl_entry(local.get(ident), remote)
        merged[ident] = chosen
        if chosen is local.get(ident) and advertised.get(ident) != chosen[b"hash"]:
            push.append(_acl_wire_entry(chosen))
    for ident, entry in local.items():
        if ident not in advertised:
            push.append(_acl_wire_entry(entry))
            merged[ident] = entry
    if push:
        tunnel.message(channel, {b"m": b"acl_entries", b"list": push})
        tunnel.expect(channel, b"acl_entries_accepted")
    document = acl_document(list(merged.values()))
    if document[b"hash"] != key.acl[b"hash"]:
        key.accept_acl(document)
    if not key.active(key.user):
        key.mark_revoked()
        raise EOFError("Local advanced membership is revoked")
    expected = key.acl[b"hash"]
    tunnel.message(channel, {**get_root, b"acl_hash": expected})
    root = tunnel.expect(channel, b"root")
    if root[b"acl_hash"] != expected:
        raise ValueError("Advanced ACL changes during reconciliation")
    return root


@dataclass(frozen=True)
class Enrollment:
    root: bytes
    access: bytes
    acl: dict

    @classmethod
    def approved(cls, response, invitation, identity):
        root, access = response[b"root_cert"], response[b"access_cert"]
        if not isinstance(root, bytes) or keccak256(root) != invitation.share:
            raise ValueError("Invitation does not match the approved root certificate")
        subject = verify_direct_access_certificate(access, root)
        if subject[:32] != identity.user:
            raise ValueError("Access certificate does not match the enrolling identity")
        certificate = x509.load_der_x509_certificate(access)
        if rsa_der(certificate.public_key()) != rsa_der(identity.access.public_key()):
            raise ValueError("Access certificate does not match the enrolling access key")
        document = acl_document(response[b"acl"])
        verify_document(document, root)
        if not any(entry[b"main"][b"type"] == 1 and acl_entry_id(entry) == identity.user
                   for entry in document[b"entries"]):
            raise ValueError("Approved ACL does not include the enrolling identity")
        return cls(root, access, document)


def validate_disk_identity(record):
    """Verify legacy enrollment before opening any folders or updating state."""
    if any(field in record for field in (b"descriptor", b"share_id", b"keypairs", b"device_credential",
                                         b"acl_tip", b"cutoffs", b"reservations")):
        raise ValueError("Mixed advanced share protocols")
    owner = record[b"owner"]
    if owner not in (0, 1) or any(record.get(k, 0) not in (0, 1) for k in (b"revoked", b"denied")):
        raise ValueError("Invalid advanced share flags")
    identity = Identity.from_private_data(record[b"identity"])
    identity.name.decode("utf-8")
    if not (isinstance(identity.access, rsa.RSAPrivateKey) and isinstance(identity.authority, rsa.RSAPrivateKey)
            and isinstance(identity.file, ed25519.Ed25519PrivateKey)):
        raise ValueError("Invalid advanced identity keys")
    denied = bool(record.get(b"denied"))
    if b"root" not in record:
        if (record.get(b"revoked") or owner or b"access" in record or b"acl" in record or not isinstance(record[b"share"], bytes)
                or len(record[b"share"]) != 32 or not isinstance(record[b"invite"], bytes)
                or len(record[b"invite"]) != (0 if denied else 20)):
            raise ValueError("Invalid pending or denied advanced enrollment")
        return record[b"share"]
    if denied or record.get(b"invite", b"") != b"":
        raise ValueError("Enrolled share has an outstanding invitation or denial")
    root, access, acl = record[b"root"], record[b"access"], record[b"acl"]
    share = keccak256(root)
    if record.get(b"share", share) != share:
        raise ValueError("Stored advanced root differs from invitation")
    certificate = x509.load_der_x509_certificate(access)
    authority = certificate_name_id(x509.load_der_x509_certificate(root).subject)[:32]
    if (verify_direct_access_certificate(access, root)[:32] != identity.user
            or rsa_der(certificate.public_key()) != rsa_der(identity.access.public_key())
            or (authority == identity.user) != bool(owner)):
        raise ValueError("Stored advanced enrollment differs from identity")
    verify_document(acl, root)
    if not any(entry[b"main"][b"type"] == 1 and acl_entry_id(entry) == identity.user
               for entry in acl[b"entries"]):
        raise ValueError("Stored ACL omits local identity")
    return share


def _pem_private(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _certificate(user, public, issuer, private, *, ca=False):
    now = datetime.now(timezone.utc)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, _base32_text(user)),
        # Keep generated name serials representable as signed 64-bit integers
        # for clients that use a signed decimal parser.
        x509.NameAttribute(NameOID.SERIAL_NUMBER, str(secrets.randbelow((1 << 63) - 1) + 1)),
    ])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer or subject)
            .public_key(public).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=10)).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(private.public_key()), critical=False))
    return cert.sign(private, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


class InvitationDenied(Exception):
    """This invitation exchange returned an explicit refusal."""


def denial_message(share, invite_id, user):
    return b"rustle-sync advanced denial v1\0" + share + invite_id + user


def verify_denial(response, invitation, identity):
    root = response[b"root_cert"]
    if not isinstance(root, bytes) or keccak256(root) != invitation.share:
        raise ValueError("Denial does not match the invited share")
    public = x509.load_der_x509_certificate(root).public_key()
    if not isinstance(public, rsa.RSAPublicKey):
        raise ValueError("Invalid advanced share authority")
    public.verify(response[b"signature"], denial_message(invitation.share, sha(invitation.secret), identity.user),
                  padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=20), hashes.SHA256())


class DirectAuthority:
    """Issue direct certificates and signed ACL updates under a locally owned root."""

    def __init__(self, root, identity, peer_id):
        self.root = root
        self.identity = identity
        self.peer_id = peer_id
        subject = x509.load_der_x509_certificate(root).subject
        self.subject = subject
        self.issuer = certificate_name_id(subject)

    @classmethod
    def create(cls, identity, peer_id):
        private = identity.authority
        root = _certificate(identity.user, private.public_key(), None, private, ca=True)
        authority = cls(root, identity, peer_id)
        entries = [authority.entry(3, {b"cert": root}),
                   authority.entry(1, {b"name": identity.name, b"public_keys": identity.public_keys()}),
                   authority.entry(2, {b"id": secrets.token_bytes(8), b"user": identity.user})]
        return authority, Enrollment(root, authority.access_cert(identity.user, identity.public_keys()),
                                     acl_document(entries))

    def denial(self, share, invite_id, user):
        signature = self.identity.authority.sign(
            denial_message(share, invite_id, user),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=20), hashes.SHA256(),
        )
        return {b"m": b"denied", b"root_cert": self.root, b"signature": signature}

    def access_cert(self, user, public_keys):
        public = serialization.load_der_public_key(public_keys[b"access"])
        if not isinstance(public, rsa.RSAPublicKey) or public.key_size < 2048:
            raise ValueError("Advanced identity requires a valid RSA access key")
        return _certificate(user, public, self.subject, self.identity.authority)

    def revocation_list(self, certificates):
        now = datetime.now(timezone.utc)
        builder = (x509.CertificateRevocationListBuilder().issuer_name(self.subject)
                   .last_update(now - timedelta(minutes=10)).next_update(now + timedelta(days=3650)))
        for raw in certificates:
            cert = x509.load_der_x509_certificate(raw)
            revoked = x509.RevokedCertificateBuilder().serial_number(cert.serial_number).revocation_date(now)
            builder = builder.add_revoked_certificate(revoked.build())
        return builder.sign(self.identity.authority, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    def entry(self, kind, fields, *, previous=None, state=1, start=0):
        main = {b"type": kind, b"state": state, b"owner": self.peer_id, b"time": start, b"otime": 1}
        if previous is not None:
            main[b"time"] = max(previous[b"time"], start)
            main[b"otime"] = previous[b"otime"] + 1
        main.update(fields)
        sig = self.identity.authority.sign(encode(main), padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=20),
                                           hashes.SHA256())
        return {b"main": main, b"signature": {b"issuer": self.issuer, b"value": sig}}

    def update_member(self, key, user, role, prior_files, *, identity=None):
        entries = key.entries()
        previous = entries.get(user)
        if previous is None:
            if identity is None or role == "revoked" or keccak256(encode(identity[b"public_keys"])) != user:
                raise ValueError("Unknown advanced share member")
            entries[user] = self.entry(1, identity)
        elif previous[b"main"][b"state"] != 1:
            raise ValueError("Advanced share member has been revoked")
        elif role == "revoked":
            old = previous[b"main"]
            entries[user] = self.entry(1, {b"name": old[b"name"], b"public_keys": old[b"public_keys"]},
                                       previous=old, state=2, start=int(time.time()))

        active = [grant for grant in key.write_entries(user) if grant[b"state"] == 1]
        if role == "write" and not active:
            ident = secrets.token_bytes(8)
            entries[ident] = self.entry(2, {b"id": ident, b"user": user}, start=int(time.time()))
        if role != "write" and active:
            known = {
                signature
                for grant in key.write_entries(user) if grant[b"state"] == 2
                for signature in grant.get(b"valid_signatures", ())
            }
            signatures = []
            seen = set(known)
            for entry in prior_files:
                signature = entry[b"sig"]
                if entry[b"main"].get(b"user") == user and signature not in seen:
                    seen.add(signature)
                    signatures.append(signature)
            from .protocol import MAX_RECORD

            def closed(selected):
                updated = dict(entries)
                for grant in active:
                    ident = grant[b"id"]
                    updated[ident] = self.entry(
                        2, {b"id": ident, b"user": user, b"valid_signatures": selected},
                        previous=grant, state=2, start=int(time.time()),
                    )
                return updated

            selected = list(signatures)
            while True:
                candidate = closed(selected)
                document = acl_document(list(candidate.values()))
                try:
                    _check_acl_wire_size(document[b"entries"], MAX_RECORD)
                    return document
                except ValueError:
                    if not selected:
                        raise
                    selected.pop()
        from .protocol import MAX_RECORD

        document = acl_document(list(entries.values()))
        _check_acl_wire_size(document[b"entries"], MAX_RECORD)
        return document


class AdvancedKey:
    """Current signed grants and the TLS credentials for an enrolled member."""

    encrypted = is_ciphertext_only = is_master = v4 = False
    sign_raw = True
    hash_fn = staticmethod(sha)
    digest_size = 20
    enc_key = None
    public = None
    password = b""
    read_key = encrypt_key = None

    def __init__(self, enrollment, identity, *, on_acl=None, on_revoked=None, revoked=False, lock=None):
        self.enrollment = enrollment
        self.identity = identity
        self.user = identity.user
        self.share = keccak256(enrollment.root)
        self.owner = certificate_name_id(x509.load_der_x509_certificate(enrollment.root).subject)[:32]
        self.on_acl = on_acl
        self.on_revoked = on_revoked
        self.revoked = revoked
        self.revocations = None
        self.lock = lock if lock is not None else RLock()
        verify_document(enrollment.acl, enrollment.root)
        self.acl = enrollment.acl

    @property
    def acl(self):
        return self._acl[0]

    @acl.setter
    def acl(self, document):
        entries = {acl_entry_id(entry): entry for entry in document[b"entries"]}
        grants = {}
        for entry in entries.values():
            main = entry[b"main"]
            if main[b"type"] == 2:
                grants.setdefault(main[b"user"], []).append(main)
        self._acl = document, entries, grants

    def entries(self):
        return self._acl[1].copy()

    def write_entries(self, user):
        return self._acl[2].get(user, ())

    def active(self, user):
        member = self._acl[1].get(user)
        return member is not None and member[b"main"][b"type"] == 1 and member[b"main"][b"state"] == 1

    @property
    def write_since(self):
        _, entries, grants = self._acl
        member = entries.get(self.user)
        if self.revoked or member is None or member[b"main"][b"state"] != 1:
            return None
        return min((grant[b"time"] for grant in grants.get(self.user, ()) if grant[b"state"] == 1), default=None)

    @property
    def signer(self):
        return self.identity.file if self.write_since is not None else None

    def sign_manifest(self, wire_main):
        signer = self.signer
        if signer is None or wire_main.get(b"user") != self.user:
            raise ValueError("Advanced share has no local write grant")
        return signer.sign(encode(wire_main))

    def verify(self, signature, raw):
        self.verify_manifest(self, signature, decode(raw))

    def manifest_key(self, signature, wire_main):
        _, entries, grants = self._acl
        user = wire_main[b"user"]
        entry = entries.get(user)
        if entry is None or entry[b"main"][b"type"] != 1:
            return None
        identity = entry[b"main"]
        if any(
            (grant[b"state"] == 1 and identity[b"state"] == 1 and wire_main[b"time"] >= grant[b"time"])
            or (grant[b"state"] == 2 and signature in grant.get(b"valid_signatures", []))
            for grant in grants.get(user, ())
        ):
            return identity[b"public_keys"][b"file"]
        return None

    def verify_manifest(self, verifier, signature, wire_main):
        public = self.manifest_key(signature, wire_main)
        if public is None:
            raise ValueError("File has no matching advanced write grant")
        verify_manifest_signature(wire_main, signature, {wire_main[b"user"]: public})

    def verify_manifest_allow_unauthorized(self, signature, wire_main):
        """Authenticate a remote snapshot entry from an active member even if it lacks a write grant.

        Returns False only for validly signed entries from an active member
        with no matching write grant. Unknown or revoked signers and invalid
        signatures still raise.
        """
        public = self.manifest_key(signature, wire_main)
        if public is not None:
            verify_manifest_signature(wire_main, signature, {wire_main[b"user"]: public})
            return True
        user = wire_main.get(b"user")
        entry = self.entries().get(user) if isinstance(user, bytes) and len(user) == 32 else None
        if entry is None or entry[b"main"][b"type"] != 1 or entry[b"main"][b"state"] != 1:
            raise ValueError("File has no matching advanced write grant")
        verify_manifest_signature(wire_main, signature, {user: entry[b"main"][b"public_keys"][b"file"]})
        return False

    def accept_acl(self, document):
        verify_document(document, self.enrollment.root)
        with self.lock:
            self._install_acl(document)

    def _install_acl(self, document):
        previous = self.entries()
        incoming = {acl_entry_id(entry): entry for entry in document[b"entries"]}
        for ident, old in previous.items():
            candidate = incoming.get(ident)
            if candidate == old:
                continue
            if candidate is None:
                raise ValueError("Advanced ACL update removed a known grant")
            before, after = old[b"main"], candidate[b"main"]
            if before[b"type"] != after[b"type"] or before[b"state"] == 2 and after[b"state"] != 2:
                raise ValueError("Advanced ACL update changed a grant's identity or revoked state")
            if (after[b"time"], after[b"otime"]) <= (before[b"time"], before[b"otime"]):
                raise ValueError("Advanced ACL update is stale")
        if self.on_acl is not None:
            self.on_acl(document)
        self.acl = document

    def accept_entries(self, entries):
        incoming = acl_document(entries)
        if not incoming[b"entries"]:
            return
        with self.lock:
            merged = self.entries()
            for entry in incoming[b"entries"]:
                merged[acl_entry_id(entry)] = entry
            self.accept_acl(acl_document(list(merged.values())))

    def mark_revoked(self):
        with self.lock:
            if self.on_revoked is not None:
                self.on_revoked()
            self.revoked = True

    def authenticate_cert(self, cert, *, allow_revoked=False):
        user = verify_direct_access_certificate(cert, self.enrollment.root)[:32]
        record = self.entries().get(user)
        if (record is None or record[b"main"][b"type"] != 1
                or record[b"main"][b"state"] != 1 and not allow_revoked):
            raise ValueError("Peer does not hold an active advanced access grant")
        if rsa_der(x509.load_der_x509_certificate(cert).public_key()) != record[b"main"][b"public_keys"][b"access"]:
            raise ValueError("Peer certificate does not match the authenticated ACL identity")
        return user

    def wrap_tls(self, sock, *, server_side):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server_side else ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False
        context.verify_mode = ssl.CERT_REQUIRED
        root = x509.load_der_x509_certificate(self.enrollment.root).public_bytes(serialization.Encoding.PEM)
        revocations = self.revocations if server_side else None
        with TemporaryDirectory(prefix="rustle-tls-") as directory:
            directory = Path(directory)
            if revocations is None:
                context.load_verify_locations(cadata=root.decode("ascii"))
            else:
                trust = directory / "authority.pem"
                trust.write_bytes(root + revocations)
                context.load_verify_locations(cafile=trust)
                context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
            cert_path, key_path = directory / "access.pem", directory / "key.pem"
            cert_path.write_bytes(x509.load_der_x509_certificate(self.enrollment.access)
                                  .public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(_pem_private(self.identity.access))
            context.load_cert_chain(cert_path, key_path)
        if not server_side:
            sock.sendall(frame({b"share": self.share}))
        secure = context.wrap_socket(sock, server_side=server_side)
        try:
            secure.advanced_user = self.authenticate_cert(secure.getpeercert(binary_form=True), allow_revoked=server_side)
        except Exception:
            secure.close()
            raise
        return secure


def verified_enrollment_denial(response, invitation, identity):
    """Recognize both envelopes, but never trust an unsigned rejection."""
    message = response.get(b"m")
    if message != b"denied" and not (
        message == b"access" and response.get(b"status") == b"rejected"
    ):
        return False
    if b"root_cert" not in response or b"signature" not in response:
        raise ValueError("The enrollment denial has no owner proof")
    verify_denial(response, invitation, identity)
    return True


def legacy_enrollment_denial(response, invitation, identity):
    """Classify a refusal only on the outstanding legacy invitation stream."""
    # The invitation credential authenticates the exchange, not the owner.
    # Only the exact legacy record can omit proof. Any extra field, including
    # partial proof or a credential, must go through the signed path.
    if response == {b"m": b"access", b"status": b"rejected"}:
        return True
    return verified_enrollment_denial(response, invitation, identity)


@contextmanager
def access_connection(invitation, identity, host, port, peer_id, *, timeout=8):
    """Keep an authenticated invitation request open until approval or cancellation."""
    from .protocol import SocketWire, Tunnel

    with socket.create_connection((host, port), timeout=timeout) as sock:
        endpoint = ip_address(sock.getpeername()[0].split("%", 1)[0])
        tunnel = Tunnel(SocketWire(sock, timeout=timeout), endpoint, port, invitation.secret, peer_id,
                        share=sha(invitation.secret), verbose=False)
        channel = tunnel.open()
        if tunnel.invite_binding is None:
            raise ValueError("Invitation tunnel binding is unavailable")
        tunnel.message(channel, {
            b"m": b"get_access", b"version": 0x03010003, b"tunnel_revocation": 1,
            b"identity": {b"name": identity.name, b"public_keys": identity.public_keys()},
            b"proof": sign_invite_proof(identity, invitation.share, sha(invitation.secret), tunnel.invite_binding),
        })

        def reply():
            response = tunnel.record(channel, strict=True)
            if response.get(b"m") == b"pending":
                return None
            if legacy_enrollment_denial(response, invitation, identity):
                raise InvitationDenied("The enrollment request was refused")
            if response.get(b"m") != b"access" or response.get(b"status") not in (b"approved", b"revoked"):
                raise ValueError("The invitation request was refused")
            if response.get(b"status") == b"revoked" and b"acl" not in response:
                return Enrollment(response.get(b"root_cert", b""), response.get(b"access_cert", b""), None)
            return Enrollment.approved(response, invitation, identity)

        yield reply


def request_access(invitation, identity, host, port, peer_id, *, timeout=8):
    with access_connection(invitation, identity, host, port, peer_id, timeout=timeout) as reply:
        return reply()
