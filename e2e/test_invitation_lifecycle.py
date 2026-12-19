# SPDX-License-Identifier: MPL-2.0

"""Exercise the owner-facing lifecycle of ordinary advanced invitations."""

from client_adapters import LOOPBACK
from disk_contract import data, decode
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for


class InvitationLifecycleTests(DaemonTestCase):
    @requires_version("v3", feature="advanced")
    def test_advanced_invitation_expiry_and_revocation_survive_restart(self):
        owner = self.start_node("lifecycle-owner")
        fid = owner.http("POST", "advanced", {"path": str(owner.share)})["id"]
        route = f"advanced/{fid}/invites"
        for invalid_ttl in (0, 7 * 24 * 60 * 60 + 1):
            with self.assertRaises(RuntimeError):
                owner.http("POST", route, {"ttl": invalid_ttl})
        retained = owner.http("POST", route, {"ttl": 120})
        revoked = owner.http("POST", route, {"ttl": 120})
        expiring = owner.http("POST", route, {"ttl": 3})

        def active():
            records = owner.http("GET", route)["invites"]
            self.assertTrue(all(set(record) == {"id", "expires_at"} for record in records))
            return {entry["id"]: entry["expires_at"] for entry in records}

        self.assertLess(expiring["expires_at"], retained["expires_at"])
        self.assertEqual(active()[retained["id"]], retained["expires_at"])
        self.assertEqual(owner.http("DELETE", f"{route}/{revoked['id']}"), {"id": revoked["id"]})
        self.assertNotIn(revoked["id"], active())
        wait_for("short-lived invitation to expire", 8, lambda: expiring["id"] not in active())
        owner.stop()
        [(raw,)] = data(owner, "SELECT data FROM advanced_shares WHERE folder = ?", (fid,))
        persisted = decode(raw)
        public_id = bytes.fromhex(retained["id"])
        [wire_route] = [
            key for key, value in persisted[b"invite_ids"].items() if value == public_id
        ]
        self.assertIn(wire_route, persisted[b"invites"])
        self.assertEqual(len(public_id), 20)
        self.assertEqual(persisted[b"invite_expiry"][wire_route], retained["expires_at"])
        self.assertNotEqual(public_id, wire_route)
        self.assertNotEqual(public_id, persisted[b"invites"][wire_route])
        owner.start(10)
        self.assertEqual(active(), {retained["id"]: retained["expires_at"]})

        applicant = self.start_node("lifecycle-applicant", command=self.peer_command)
        applicant.control("advanced_join", invite=retained["invite"],
                          peer_host=LOOPBACK, remote_port=owner.peer_port)
        requests_route = f"advanced/{fid}/requests"
        wait_for("ordinary request using the active invitation", 20,
                 lambda: owner.http("GET", requests_route)["requests"])
        request, = owner.http("GET", requests_route)["requests"]
        owner.http("POST", f"advanced/{fid}/members", {
            "member": request["id"], "action": "approve", "role": "read",
        })

        def publish(name, payload):
            (owner.share / name).write_bytes(payload)
            received = applicant.share / name
            wait_for(f"owner serves approved member: {name}", 20,
                     lambda: received.is_file() and received.read_bytes() == payload)

        publish("before-revocation.dat", b"approved member before invitation revocation")
        owner.http("DELETE", f"{route}/{retained['id']}")
        self.assertEqual(active(), {})
        publish("after-revocation.dat", b"approved member after invitation revocation")
        owner.stop()
        [(raw,)] = data(owner, "SELECT data FROM advanced_shares WHERE folder = ?", (fid,))
        persisted = decode(raw)
        for field in (b"invites", b"invite_expiry", b"invite_ids"):
            with self.subTest(field=field):
                self.assertNotIn(wire_route, persisted.get(field, {}))

    @requires_version("v3", feature="advanced", peer_fixture="legacy invitation applicant")
    def test_owner_redelivers_denial_on_new_substream(self):
        self.check_denial_retry(verify_signature=False)

    @requires_version("rustle", feature="advanced", peer_fixture="signed denial verifier")
    def test_owner_redelivers_signed_denial_on_new_substream(self):
        self.check_denial_retry(verify_signature=True)

    def check_denial_retry(self, *, verify_signature):
        from ipaddress import ip_address
        import socket

        from cryptography.exceptions import InvalidSignature
        from rustle_sync.advanced import Identity, Invitation, verify_denial
        from rustle_sync.codec import sha
        from rustle_sync.protocol import SocketWire, Tunnel

        owner = self.start_node("retry-owner")
        folder = owner.control("advanced_create")["id"]
        token = owner.control("advanced_invite", id=folder, role="read", require_approval=True)["invite"]
        invite = Invitation.parse(token)
        first = Identity.generate(b"applicant")
        barrier = Identity.generate(b"other applicant")

        with socket.create_connection((LOOPBACK, owner.peer_port), timeout=5) as sock:
            tunnel = Tunnel(SocketWire(sock, timeout=5), ip_address(LOOPBACK), owner.peer_port,
                            invite.secret, bytes(range(1, 21)), share=sha(invite.secret), verbose=False)

            def request(identity, tunnel=tunnel):
                channel = tunnel.open()
                tunnel.message(channel, {b"m": b"get_access", b"version": 0x03010003,
                                         b"identity": {b"name": identity.name,
                                                       b"public_keys": identity.public_keys()}})
                return channel, tunnel.record(channel)

            old, reply = request(first)
            self.assertEqual(reply[b"m"], b"pending")
            tunnel.mux(4, old)
            # Another pending reply proves the owner has processed the first
            # close, before we change the decision for that first applicant.
            other, reply = request(barrier)
            self.assertEqual(reply[b"m"], b"pending")
            owner.control("advanced_set_member", id=folder, member=first.user.hex(), action="deny")
            tunnel.mux(4, other)
            latest, reply = request(first)
            self.assertNotIn(latest, (old, other))
            self.assertEqual((reply[b"m"], reply[b"status"]), (b"access", b"rejected"))
            if verify_signature:
                verify_denial(reply, invite, first)
                with self.assertRaises(InvalidSignature):
                    verify_denial(reply, invite, barrier)
                with self.assertRaises(InvalidSignature):
                    verify_denial(reply, Invitation(invite.share, bytes(len(invite.secret))), first)
            self.assertEqual([r["id"] for r in owner.control("advanced_pending", id=folder)["requests"]],
                             [barrier.user.hex()])

        other_token = owner.control("advanced_invite", id=folder, role="read",
                                    require_approval=True)["invite"]
        other_invite = Invitation.parse(other_token)
        self.assertNotEqual(other_invite.secret, invite.secret)
        with socket.create_connection((LOOPBACK, owner.peer_port), timeout=5) as sock:
            other_tunnel = Tunnel(
                SocketWire(sock, timeout=5), ip_address(LOOPBACK), owner.peer_port,
                other_invite.secret, bytes(range(1, 21)), share=sha(other_invite.secret), verbose=False,
            )
            with self.assertRaises(EOFError):
                request(first, other_tunnel)

    @requires_version("v3", feature="advanced", peer_fixture="legacy invitation owner")
    def test_legacy_unsigned_refusal_survives_offline_restart(self):
        import secrets
        import socket
        from concurrent.futures import ThreadPoolExecutor

        from rustle_sync.advanced import DirectAuthority, Identity, Invitation
        from rustle_sync.codec import sha
        from rustle_sync.encrypted import keccak256
        from rustle_sync.protocol import SocketWire, Tunnel

        peer_id = secrets.token_bytes(20)
        _, authority = DirectAuthority.create(Identity.generate(b"Fixture owner"), peer_id)
        invitation = Invitation(keccak256(authority.root), secrets.token_bytes(20))
        route = sha(invitation.secret)
        target = self.start_node("legacy-denial-applicant")

        with socket.socket() as listener:
            listener.bind((LOOPBACK, 0))
            listener.listen()
            listener.settimeout(10)
            address = f"{LOOPBACK}:{listener.getsockname()[1]}"

            def send_refusal():
                conn, _ = listener.accept()
                with conn:
                    tunnel = Tunnel.accept(SocketWire(conn, timeout=8),
                                           lambda found: invitation.secret if found == route else None,
                                           peer_id)
                    operation, channel, payload = tunnel.read_frame()
                    self.assertEqual((operation, payload), (1, b""))
                    tunnel.mux(2, channel)
                    self.assertEqual(tunnel.record(channel, strict=True)[b"m"], b"get_access")
                    tunnel.message(channel, {b"m": b"access", b"status": b"rejected"})
                    tunnel.flush_compressed()

            with ThreadPoolExecutor(max_workers=1) as workers:
                reply = workers.submit(send_refusal)
                fid = target.http("POST", "advanced", {
                    "path": str(target.share), "invite": invitation.link("Fixture"), "address": address,
                })["id"]
                reply.result(timeout=15)
                wait_for("legacy refusal consumed by the target", 20,
                         lambda: target.http("GET", f"advanced/{fid}")["role"] == "denied")

        target.stop()
        [(raw,)] = data(target, "SELECT data FROM advanced_shares WHERE folder = ?", (fid,))
        persisted = decode(raw)
        self.assertEqual(persisted[b"denied"], 1)
        self.assertEqual(persisted[b"invite"], b"")
        self.assertNotIn(b"access", persisted)
        target.start(10)
        self.assertEqual(target.http("GET", f"advanced/{fid}")["role"], "denied")
        self.assertFalse(list(target.share.iterdir()))
