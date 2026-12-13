# SPDX-License-Identifier: MPL-2.0

"""ADR 0002 transcript binding; does not enable a peer transport mode."""

from enum import Enum
from hashlib import sha384

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


GREETING = b"RESSN\0"
SRP_DICTIONARY_LIMIT = 4096
_OUTPUT_LEN = 48
_LABEL = b"rustle-sync/pq1/tls13/"


class Purpose(Enum):
    SHARE = b"share"
    INVITE = b"invite"


def transcript_digest(opening, offer, initiator_proof, responder_proof):
    """Hash the actual length-prefixed bytes, not re-encoded dictionaries."""
    digest = sha384(GREETING)
    for frame in (opening, offer, initiator_proof, responder_proof):
        if len(frame) < 4:
            raise ValueError("truncated SRP frame header")
        size = int.from_bytes(frame[:4], "big")
        if not 0 < size <= SRP_DICTIONARY_LIMIT or size != len(frame) - 4:
            raise ValueError("invalid SRP frame length")
        digest.update(frame)
    return digest.digest()


def derive_psk(session, digest, purpose):
    """Derive only after the proofs verify and from the local credential's purpose."""
    if len(session) != 40 or len(digest) != _OUTPUT_LEN or not isinstance(purpose, Purpose):
        raise ValueError("invalid SRP PSK material")
    return HKDF(
        algorithm=hashes.SHA384(),
        length=_OUTPUT_LEN,
        salt=bytes(_OUTPUT_LEN),
        info=_LABEL + purpose.value + digest,
    ).derive(session)
