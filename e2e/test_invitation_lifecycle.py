# SPDX-License-Identifier: MPL-2.0

"""Exercise the owner-facing lifecycle of ordinary advanced invitations."""

from contextlib import contextmanager
import json
from pathlib import Path
from select import select
import subprocess
import sys

from client_adapters import LOOPBACK
from disk_contract import data, decode
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for


@contextmanager
def invitation_peer(role):
    # Keep the wire implementation in a separate process. Exchange fixture
    # tokens only on private pipes, never on the command line or in reports.
    script = Path(__file__).with_name("invitation_peer.py")
    with subprocess.Popen([sys.executable, "-u", str(script), role],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as peer:
        def exchange(message):
            print(json.dumps(message), file=peer.stdin, flush=True)
            if not select([peer.stdout], [], [], 15)[0]:
                raise TimeoutError("No reply from invitation fixture")
            line = peer.stdout.readline()
            if not line:
                raise RuntimeError("Invitation fixture exited before its reply")
            return json.loads(line)

        try:
            yield exchange
            peer.stdin.close()
            if peer.wait(timeout=15):
                raise AssertionError("Invitation fixture failed")
        finally:
            if peer.poll() is None:
                peer.kill()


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
        owner = self.start_node("retry-owner")
        folder = owner.control("advanced_create")["id"]

        def invite():
            return owner.control("advanced_invite", id=folder, role="read", require_approval=True)["invite"]

        with invitation_peer("applicant") as exchange:
            first, barrier = exchange([owner.peer_port, invite(), verify_signature])
            owner.control("advanced_set_member", id=folder, member=first, action="deny")
            self.assertEqual(exchange("retry"), "rejected")
            self.assertEqual([r["id"] for r in owner.control("advanced_pending", id=folder)["requests"]],
                             [barrier])
            self.assertEqual(exchange(invite()), "closed")

    @requires_version("v3", feature="advanced", peer_fixture="legacy invitation owner")
    def test_legacy_unsigned_refusal_survives_offline_restart(self):
        target = self.start_node("legacy-denial-applicant")
        with invitation_peer("owner") as exchange:
            invitation, address = exchange("listen")
            fid = target.http("POST", "advanced", {
                "path": str(target.share), "invite": invitation, "address": address,
            })["id"]
            self.assertEqual(exchange("confirm"), "rejected")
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

    @requires_version("v3", feature="advanced")
    def test_single_use_invitation_admits_only_the_first_applicant(self):
        owner = self.start_node("single-use-owner")
        first = self.start_node("single-use-first", command=self.peer_command)
        second = self.start_node("single-use-second", command=self.peer_command)
        fid = owner.http("POST", "advanced", {"path": str(owner.share)})["id"]
        created = owner.http("POST", f"advanced/{fid}/invites", {"ttl": 120, "max_uses": 1})
        self.assertEqual(created["max_uses"], 1)
        self.assertEqual(created["remaining_uses"], 1)
        first_id = first.control("advanced_join", invite=created["invite"],
                                 peer_host=LOOPBACK, remote_port=owner.peer_port)["id"]
        wait_for("first applicant to become pending", 20,
                 lambda: owner.http("GET", f"advanced/{fid}/requests")["requests"])
        listed = owner.http("GET", f"advanced/{fid}/invites")["invites"]
        self.assertEqual(listed[0]["remaining_uses"], 0)
        second_id = second.control("advanced_join", invite=created["invite"],
                                   peer_host=LOOPBACK, remote_port=owner.peer_port)["id"]
        wait_for("second applicant stays unapproved", 8,
                 lambda: second.control("advanced_state", id=second_id)["role"] == "pending")
        self.assertEqual(first.control("advanced_state", id=first_id)["role"], "pending")
        self.assertEqual(len(owner.http("GET", f"advanced/{fid}/requests")["requests"]), 1)

    @requires_version("v3", feature="advanced")
    def test_non_owner_propagates_revocation_while_the_owner_is_offline(self):
        owner = self.start_node("acl-owner")
        carrier = self.start_node("acl-carrier", command=self.peer_command)
        stale = self.start_node("acl-stale", command=self.peer_command)
        owner_id = owner.http("POST", "advanced", {"path": str(owner.share)})["id"]

        def enroll(node):
            invite = owner.http("POST", f"advanced/{owner_id}/invites", {})["invite"]
            joined = node.control("advanced_join", invite=invite,
                                  peer_host=LOOPBACK, remote_port=owner.peer_port)["id"]
            wait_for("owner to see the pending membership", 20,
                     lambda: owner.http("GET", f"advanced/{owner_id}/requests")["requests"])
            request, = owner.http("GET", f"advanced/{owner_id}/requests")["requests"]
            approved = owner.http("POST", f"advanced/{owner_id}/members", {
                "member": request["id"], "action": "approve", "role": "read",
            })
            wait_for("member to become read-only", 20,
                     lambda: node.control("advanced_state", id=joined)["role"] == "read")
            return joined, approved["member"]

        carrier_id, _ = enroll(carrier)
        stale_id, stale_member = enroll(stale)
        stale.stop()
        owner.http("POST", f"advanced/{owner_id}/members", {
            "member": stale_member, "action": "revoke",
        })
        wait_for("owner to record the offline member as revoked", 10,
                 lambda: any(member["id"] == stale_member and member["role"] == "revoked"
                             for member in owner.http("GET", f"advanced/{owner_id}/members")["members"]))
        wait_for("online carrier to keep read access after the other revocation", 20,
                 lambda: carrier.control("advanced_state", id=carrier_id)["role"] == "read")
        (owner.share / "after-revoke.txt").write_bytes(b"carrier synced after the revocation")
        wait_for("carrier to sync after receiving the newer ACL", 20,
                 lambda: (carrier.share / "after-revoke.txt").is_file())
        owner.stop()
        stale.start(10)
        stale.control("connect", id=stale_id, peer_host=LOOPBACK, remote_port=carrier.peer_port)
        wait_for("stale member to learn revocation from the remaining peer", 30,
                 lambda: stale.control("advanced_state", id=stale_id)["role"] == "revoked")
