# SPDX-License-Identifier: MPL-2.0

"""Wire peers for test_invitation_lifecycle. Run only as fixture subprocesses."""

from ipaddress import ip_address
import json
import secrets
import socket
import sys
from unittest import TestCase

from cryptography.exceptions import InvalidSignature

from client_adapters import LOOPBACK
from rustle_sync.advanced import DirectAuthority, Identity, Invitation, verify_denial
from rustle_sync.codec import sha
from rustle_sync.encrypted import keccak256
from rustle_sync.protocol import SocketWire, Tunnel


def send_result(value):
    print(json.dumps(value), flush=True)


def applicant():
    check = TestCase()
    port, token, verify_signature = json.loads(input())
    invite = Invitation.parse(token)
    first = Identity.generate(b"applicant")
    barrier = Identity.generate(b"other applicant")

    with socket.create_connection((LOOPBACK, port), timeout=5) as sock:
        tunnel = Tunnel(SocketWire(sock, timeout=5), ip_address(LOOPBACK), port,
                        invite.secret, bytes(range(1, 21)), share=sha(invite.secret), verbose=False)

        def request(identity, tunnel=tunnel):
            channel = tunnel.open()
            tunnel.message(channel, {b"m": b"get_access", b"version": 0x03010003,
                                     b"identity": {b"name": identity.name,
                                                   b"public_keys": identity.public_keys()}})
            return channel, tunnel.record(channel)

        old, reply = request(first)
        check.assertEqual(reply[b"m"], b"pending")
        tunnel.mux(4, old)
        # Another pending reply proves the owner has processed the first
        # close, before we change the decision for that first applicant.
        other, reply = request(barrier)
        check.assertEqual(reply[b"m"], b"pending")
        send_result([first.user.hex(), barrier.user.hex()])
        check.assertEqual(json.loads(input()), "retry")
        tunnel.mux(4, other)
        latest, reply = request(first)
        check.assertNotIn(latest, (old, other))
        check.assertEqual((reply[b"m"], reply[b"status"]), (b"access", b"rejected"))
        if verify_signature:
            verify_denial(reply, invite, first)
            with check.assertRaises(InvalidSignature):
                verify_denial(reply, invite, barrier)
            with check.assertRaises(InvalidSignature):
                verify_denial(reply, Invitation(invite.share, bytes(len(invite.secret))), first)
        send_result("rejected")

    other_invite = Invitation.parse(json.loads(input()))
    check.assertNotEqual(other_invite.secret, invite.secret)
    with socket.create_connection((LOOPBACK, port), timeout=5) as sock:
        other_tunnel = Tunnel(
            SocketWire(sock, timeout=5), ip_address(LOOPBACK), port,
            other_invite.secret, bytes(range(1, 21)), share=sha(other_invite.secret), verbose=False,
        )
        with check.assertRaises(EOFError):
            request(first, other_tunnel)
    send_result("closed")


def owner():
    check = TestCase()
    check.assertEqual(json.loads(input()), "listen")
    peer_id = secrets.token_bytes(20)
    _, authority = DirectAuthority.create(Identity.generate(b"Fixture owner"), peer_id)
    invitation = Invitation(keccak256(authority.root), secrets.token_bytes(20))
    route = sha(invitation.secret)

    with socket.socket() as listener:
        listener.bind((LOOPBACK, 0))
        listener.listen()
        listener.settimeout(10)
        address = f"{LOOPBACK}:{listener.getsockname()[1]}"

        send_result([invitation.link("Fixture"), address])
        conn, _ = listener.accept()
        with conn:
            tunnel = Tunnel.accept(SocketWire(conn, timeout=8),
                                   lambda found: invitation.secret if found == route else None,
                                   peer_id)
            operation, channel, payload = tunnel.read_frame()
            check.assertEqual((operation, payload), (1, b""))
            tunnel.mux(2, channel)
            check.assertEqual(tunnel.record(channel, strict=True)[b"m"], b"get_access")
            tunnel.message(channel, {b"m": b"access", b"status": b"rejected"})
            tunnel.flush_compressed()

        check.assertEqual(json.loads(input()), "confirm")
        send_result("rejected")


if __name__ == "__main__":
    {"applicant": applicant, "owner": owner}[sys.argv[1]]()
