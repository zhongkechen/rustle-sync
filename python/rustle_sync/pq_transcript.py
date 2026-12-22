# SPDX-License-Identifier: MPL-2.0

"""ADR 0002 transcript binding; does not enable a peer transport mode."""

from dataclasses import dataclass
from enum import Enum
from hashlib import sha384

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .codec import decode


GREETING = b"RESSN\0"
SRP_DICTIONARY_LIMIT = 4096
_OUTPUT_LEN = 48
_LABEL = b"rustle-sync/pq1/tls13/"


class Purpose(Enum):
    SHARE = b"share"
    INVITE = b"invite"


class EnabledMode(Enum):
    PREFER = "prefer"
    REQUIRED = "required"


@dataclass(frozen=True)
class ProviderCapabilities:
    """Locally verified capabilities, never claims received from a peer.

    Each flag must describe both client and server roles and every route to
    which the startup policy applies. Missing evidence is unsupported.
    """

    configure_hybrid_group: bool = False
    inspect_negotiated_group: bool = False
    external_tls13_psk: bool = False
    enforce_psk_dhe_and_suite: bool = False
    inspect_external_psk_selection: bool = False
    enforce_fresh_handshake: bool = False
    mutual_tls: bool = False
    fragmented_byte_streams: bool = False


def supports_enabled_mode(mode: EnabledMode, provider: ProviderCapabilities | None) -> bool:
    """Preflight prefer/required before opening connections.

    Both modes need the same provider facilities: prefer can continue legacy
    before mutual selection, not after a provider failure. A successful
    preflight is not evidence that a connection has negotiated hybrid TLS.
    The future adapter must establish these capabilities itself.
    """
    return (
        isinstance(mode, EnabledMode)
        and isinstance(provider, ProviderCapabilities)
        and all(flag is True for flag in (
            provider.configure_hybrid_group, provider.inspect_negotiated_group,
            provider.external_tls13_psk, provider.enforce_psk_dhe_and_suite,
            provider.inspect_external_psk_selection, provider.enforce_fresh_handshake,
            provider.mutual_tls, provider.fragmented_byte_streams,
        ))
    )


class SrpSelection(Enum):
    LEGACY = "legacy"
    HYBRID = "hybrid"


def _frame_body(frame):
    if len(frame) < 4:
        raise ValueError("truncated SRP frame header")
    size = int.from_bytes(frame[:4], "big")
    if not 0 < size <= SRP_DICTIONARY_LIMIT or size != len(frame) - 4:
        raise ValueError("invalid SRP frame length")
    return frame[4:]


def classify_srp_selection(mode: EnabledMode, opening, offer,
                           initiator_proof, responder_proof) -> SrpSelection:
    """Validate the extension placement and mutual opt-in, before tunnel admission.

    This is only for enabled SRP paths. The caller still validates the SRP
    fields and proofs and must close on any error after selection, never
    falling back to a legacy cipher. It must not use this for new share
    protocols or to decide provider capability.
    """
    if not isinstance(mode, EnabledMode):
        raise ValueError("expected an enabled SRP policy")
    selected = []
    for index, frame in enumerate((opening, offer, initiator_proof, responder_proof)):
        fields = decode(_frame_body(frame), strict_numbers=True)
        if not isinstance(fields, dict):
            raise ValueError("expected SRP dictionary")
        present = b"rs_pq" in fields
        if present and (index > 1 or fields[b"rs_pq"] != 1):
            raise ValueError("invalid SRP upgrade field")
        selected.append(present)
    offered, echoed = selected[:2]
    if echoed and not offered:
        raise ValueError("unsolicited SRP upgrade selection")
    if not echoed and mode is EnabledMode.REQUIRED:
        raise ValueError("required SRP upgrade not selected")
    return SrpSelection.HYBRID if echoed else SrpSelection.LEGACY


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
        _frame_body(frame)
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


def derive_selected_psk(mode: EnabledMode, session, purpose: Purpose,
                        opening, offer, initiator_proof, responder_proof):
    """Derive the TLS PSK only for an already authenticated, selected exchange.

    The caller must first verify the SRP proofs and choose the local credential
    purpose. This function is not a negotiation or proof verifier. In either
    enabled mode a missing selection, malformed exchange or derivation failure
    is an error; never interpret it as permission to fall back after selection.
    """
    frames = (opening, offer, initiator_proof, responder_proof)
    # Keep the same immutable wire bytes through validation and hashing.
    if any(type(frame) is not bytes for frame in frames):
        raise ValueError("expected immutable SRP frame bytes")
    if classify_srp_selection(mode, *frames) is not SrpSelection.HYBRID:
        raise ValueError("SRP upgrade was not selected")
    return derive_psk(session, transcript_digest(*frames), purpose)
