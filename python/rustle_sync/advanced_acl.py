# SPDX-License-Identifier: MPL-2.0

"""Validation primitives for certificate-based advanced shares.

The caller must obtain the pinned root using an authenticated enrollment flow.
A matching digest alone does not imply authority. These helpers do not perform
certificate-chain authorization for live peers or make access decisions.
"""

import base64
import binascii
from collections.abc import Mapping
import hmac
import re

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.x509.oid import NameOID

from .codec import encode, sha


def _bytes(value, length):
    if not isinstance(value, bytes) or len(value) != length:
        raise ValueError(f"Expected {length} bytes")
    return value


def _dictionary(value):
    if not isinstance(value, dict) or any(not isinstance(key, bytes) for key in value):
        raise ValueError("Expected a bencode dictionary")
    return value


def _single_name_attribute(name, oid):
    attributes = name.get_attributes_for_oid(oid)
    if len(attributes) != 1:
        raise ValueError("Invalid certificate identity")
    return attributes[0].value


def certificate_name_id(name: x509.Name) -> bytes:
    """Encode a certificate subject or issuer name as a 40-byte identity."""
    user = _single_name_attribute(name, NameOID.COMMON_NAME)
    serial = _single_name_attribute(name, NameOID.SERIAL_NUMBER)
    if not re.fullmatch(r"[A-Z2-7]{52}", user) or not re.fullmatch(r"[0-9]{1,20}", serial):
        raise ValueError("Invalid certificate identity")
    try:
        decoded = base64.b32decode(user + "====")
    except binascii.Error:
        raise ValueError("Invalid certificate user identifier") from None
    if base64.b32encode(decoded).decode().rstrip("=") != user or int(serial) >= 1 << 64:
        raise ValueError("Invalid certificate identity")
    return decoded + int(serial).to_bytes(8, "big")


def _ca_public_key(cert):
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        raise ValueError("Missing CA basic constraints") from None
    key = cert.public_key()
    if not constraints.ca or not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("Expected a CA certificate with an RSA key of at least 2048 bits")
    return key


def verify_direct_access_certificate(cert_der: bytes, trusted_root_der: bytes) -> bytes:
    """Verify direct issuance and return the subject ID, not a TLS acceptance decision."""
    root = x509.load_der_x509_certificate(trusted_root_der)
    _ca_public_key(root)
    cert = x509.load_der_x509_certificate(cert_der)
    if cert.issuer != root.subject:
        raise ValueError("Access certificate was not issued by the pinned root")
    cert.verify_directly_issued_by(root)
    return certificate_name_id(cert.subject)


def entry_digest(entry: dict) -> bytes:
    """Digest used to identify an ACL entry during the delta exchange."""
    entry = _dictionary(entry)
    main = _dictionary(entry.get(b"main"))
    signature = _dictionary(entry.get(b"signature"))
    return sha(encode({b"main": main, b"signature": signature}))


def _validate_main(main: dict) -> None:
    for field in (b"type", b"state", b"time", b"otime"):
        if type(main.get(field)) is not int:
            raise ValueError("Missing or invalid ACL integer field")
    if main[b"state"] not in (1, 2):
        raise ValueError("Unsupported ACL state")
    _bytes(main.get(b"owner"), 20)
    kind = main[b"type"]
    if kind == 1:
        if not isinstance(main.get(b"name"), bytes):
            raise ValueError("Missing ACL identity name")
        keys = _dictionary(main.get(b"public_keys"))
        _bytes(keys.get(b"file"), 32)
        for field in (b"access", b"authority"):
            raw = keys.get(field)
            if not isinstance(raw, bytes) or not 0 < len(raw) <= 4096:
                raise ValueError("Invalid ACL public key")
            key = serialization.load_der_public_key(raw)
            if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
                raise ValueError("Expected an RSA key of at least 2048 bits")
    elif kind == 2:
        _bytes(main.get(b"id"), 8)
        _bytes(main.get(b"user"), 32)
        retained = main.get(b"valid_signatures")
        if retained is not None:
            if main[b"state"] != 2 or not isinstance(retained, list):
                raise ValueError("Expected a revoked entry with a historical signature list")
            for signature in retained:
                _bytes(signature, 64)
    elif kind == 3:
        raw = main.get(b"cert")
        if not isinstance(raw, bytes) or not 0 < len(raw) <= 8192:
            raise ValueError("Missing or invalid authority certificate")
        certificate = x509.load_der_x509_certificate(raw)
        _ca_public_key(certificate)
        certificate_name_id(certificate.subject)
    else:
        raise ValueError("Unsupported ACL entry type")


def verify_document(document: dict, trusted_root_der: bytes) -> tuple[dict, ...]:
    """Verify ordered digests and entries issued directly by the pinned root.

    Deliberately rejects delegated *signers* until a caller can establish the
    delegation chain and revocation policy. Type-3 records signed by the root
    can be retained as data; their presence does not confer authority here.
    """
    document = _dictionary(document)
    entries = document.get(b"entries")
    if not isinstance(entries, list) or not entries:
        raise ValueError("Expected a nonempty ACL document")
    expected = _bytes(document.get(b"hash"), 20)
    root = x509.load_der_x509_certificate(trusted_root_der)
    issuer = certificate_name_id(root.subject)
    public = _ca_public_key(root)
    checksums = bytearray()
    for entry in entries:
        digest = entry_digest(entry)
        if not hmac.compare_digest(digest, _bytes(entry.get(b"hash"), 20)):
            raise ValueError("ACL entry digest does not match")
        signature = entry[b"signature"]
        if _bytes(signature.get(b"issuer"), 40) != issuer:
            raise ValueError("ACL entry was not signed by the pinned authority")
        value = _bytes(signature.get(b"value"), (public.key_size + 7) // 8)
        main = entry[b"main"]
        try:
            public.verify(value, encode(main), padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=20),
                          hashes.SHA256())
        except InvalidSignature:
            raise ValueError("Invalid ACL signature") from None
        _validate_main(main)
        checksums.extend(digest)
    if not hmac.compare_digest(sha(bytes(checksums)), expected):
        raise ValueError("ACL document digest does not match")
    return tuple(entries)


def verify_manifest_signature(main: dict, signature: bytes, member_keys: Mapping[bytes, bytes]) -> None:
    """Verify a manifest with the caller's already authorized member-key mapping.

    This intentionally does not consume untrusted ACL entries as key mappings.
    Timing, role, delegation and revocation still belong to the authorization layer.
    """
    main = _dictionary(main)
    user = _bytes(main.get(b"user"), 32)
    public = member_keys.get(user)
    if public is None:
        raise ValueError("Manifest signer is not authorized")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(_bytes(public, 32)).verify(
            _bytes(signature, 64), encode(main))
    except InvalidSignature:
        raise ValueError("Invalid member manifest signature") from None


def verify_direct_member_manifest(
    main: dict,
    signature: bytes,
    access_cert_der: bytes,
    acl_document: dict,
    trusted_root_der: bytes,
) -> None:
    """Verify a new write against an already accepted, current ACL snapshot.

    The caller must authenticate the peer and pin the root during enrollment,
    and must persist the ACL and reject stale snapshots before calling this
    function. This does not authorize delegated issuers or historical writes.
    """
    subject = verify_direct_access_certificate(access_cert_der, trusted_root_der)
    certificate = x509.load_der_x509_certificate(access_cert_der)
    access_key = certificate.public_key()
    if not isinstance(access_key, rsa.RSAPublicKey) or access_key.key_size < 2048:
        raise ValueError("Invalid member access key")
    entries = verify_document(acl_document, trusted_root_der)
    user = subject[:32]
    if _bytes(_dictionary(main).get(b"user"), 32) != user:
        raise ValueError("Manifest signer does not match the access certificate")

    identity_records = []
    write_records = []
    for entry in entries:
        record = entry[b"main"]
        if record[b"type"] == 1:
            public = serialization.load_der_public_key(record[b"public_keys"][b"access"])
            if public.public_numbers() == access_key.public_numbers():
                identity_records.append(record)
        elif record[b"type"] == 2 and record[b"user"] == user:
            write_records.append(record)
    if len(identity_records) != 1 or identity_records[0][b"state"] != 1:
        raise ValueError("Member does not have an unambiguous active identity")
    if len(write_records) != 1 or write_records[0][b"state"] != 1:
        raise ValueError("Member does not have an unambiguous active write grant")
    verify_manifest_signature(main, signature, {user: identity_records[0][b"public_keys"][b"file"]})
