# SPDX-License-Identifier: MPL-2.0

"""ADR 0002 transcript binding; does not enable a peer transport mode."""

from dataclasses import dataclass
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


class PskSelection(Enum):
    EXTERNAL = "external"
    TICKET = "ticket"
    CERTIFICATE = "certificate"


def verifies_srp_upgrade(version: int, group: int, suite: int,
                         selected: PskSelection | None, early_data: bool) -> bool:
    """Check verified provider evidence before admitting the tunnel.

    A provider's generic session-reused bit is not proof of a selected
    single-use external PSK: some providers also set it for ticket resumption.
    The caller must distinguish the connection's SRP-derived PSK.
    """
    return (version == 0x0304 and group == 0x11EC and suite == 0x1302
            and selected is PskSelection.EXTERNAL and not early_data)


class NewShareProtocol(Enum):
    V5 = "v5"
    ADVANCED_PQ = "advanced-pq"


class VerifiedRoute(Enum):
    DIRECT_TCP = "direct-tcp"
    OTHER = "other-verified"


@dataclass(frozen=True)
class NegotiatedTransport:
    version: int
    group: int
    early_data: bool
    resumed: bool
    exporter: bool


def meets_new_share_transport_floor(
    pinned: NewShareProtocol,
    opening: NewShareProtocol | None,
    route: VerifiedRoute | None,
    tls: NegotiatedTransport | None,
) -> bool:
    """Check transport prerequisites only, not peer membership or authorization.

    The caller must parse one bounded dedicated opening, verify the route for
    the registration, disable early data and resumption before negotiation,
    and obtain evidence from the provider, not from the peer. Reapply on
    every connection. Process defaults and legacy fallback do not apply.
    """
    return (
        isinstance(pinned, NewShareProtocol)
        and opening is pinned
        and isinstance(route, VerifiedRoute)
        and tls is not None
        and tls.version == 0x0304  # TLS 1.3
        and tls.group == 0x11EC  # X25519MLKEM768
        and not tls.early_data
        and not tls.resumed
        and (pinned is not NewShareProtocol.ADVANCED_PQ
             or route is VerifiedRoute.DIRECT_TCP and tls.exporter)
    )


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
