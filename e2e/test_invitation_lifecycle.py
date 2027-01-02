# SPDX-License-Identifier: MPL-2.0

"""Exercise the owner-facing lifecycle of ordinary advanced invitations."""

from contextlib import contextmanager
import json
from pathlib import Path
from select import select
import subprocess
import sys

from client_adapters import AdapterHTTPError, LOOPBACK
from disk_contract import data, decode
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import observe_for, wait_for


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


def invitation_exhaustion_observed(log, offset):
    """A fixed owner-side diagnostic, not a client role or a network timeout."""
    with log.open("rb") as stream:
        stream.seek(offset)
        return any(line.rstrip().endswith(b": Advanced invitation exhausted")
                   for line in stream)


def require_unapproved_invitation(*, pending_ids, first_id, remaining, members,
                                  first_role, second_role, first_has_file, second_has_file):
    """Reject observations that could hide a mistakenly admitted applicant."""
    if pending_ids != [first_id]:
        raise AssertionError("Only the original applicant may have a pending request")
    if remaining != 0:
        raise AssertionError("Exhausted invitation remaining count must stay zero")
    if members:
        raise AssertionError("Neither applicant may have been approved")
    if first_role != "pending" or second_role not in {"connecting", "pending", "denied"}:
        raise AssertionError("The first applicant must be pending and the second unapproved")
    if first_has_file or second_has_file:
        raise AssertionError("Unapproved applicants must not receive the file")


class InvitationLifecycleTests(DaemonTestCase):
    @requires_version("v3", feature="advanced")
    def test_advanced_invitation_expiry_and_revocation_survive_restart(self):
        owner = self.start_node("lifecycle-owner")
        fid = owner.http("POST", "advanced", {"path": str(owner.share)})["id"]
        route = f"advanced/{fid}/invites"

        def active():
            records = owner.http("GET", route)["invites"]
            self.assertTrue(all(set(record) == {"id", "expires_at"} for record in records))
            self.assertEqual(len({entry["id"] for entry in records}), len(records))
            return {entry["id"]: entry["expires_at"] for entry in records}

        self.assertEqual(active(), {})
        retained = owner.http("POST", route, {"ttl": 120})
        expected = {retained["id"]: retained["expires_at"]}
        self.assertEqual(active(), expected)
        for invalid_ttl in (0, 7 * 24 * 60 * 60 + 1):
            with self.subTest(ttl=invalid_ttl):
                with self.assertRaises(AdapterHTTPError) as rejected:
                    owner.http("POST", route, {"ttl": invalid_ttl})
                self.assertEqual(rejected.exception.status, 400)
                self.assertEqual(active(), expected)
        # A successful read alone does not establish that an invalid
        # invitation was never persisted. Restart the target before expiry
        # and verify the exact surviving valid invitation.
        owner.stop()
        [(raw,)] = data(owner, "SELECT data FROM advanced_shares WHERE folder = ?", (fid,))
        persisted = decode(raw)
        # GET hides expired entries, so it cannot catch a persisted invalid
        # zero-TTL invite. Inspect only the stopped target's state; never
        # print invitation tokens (including in failed assertions).
        for field in (b"invites", b"invite_expiry", b"invite_ids"):
            self.assertEqual(len(persisted[field]), 1, f"Unexpected stored {field!r} count")
        self.assertTrue(set(persisted[b"invites"]) == set(persisted[b"invite_expiry"])
                        == set(persisted[b"invite_ids"]), "Inconsistent stored invitation keys")
        self.assertTrue(list(persisted[b"invite_ids"].values()) == [bytes.fromhex(retained["id"])],
                        "Wrong invitation retained")
        owner.start(10)
        self.assertEqual(active(), expected)
        revoked = owner.http("POST", route, {"ttl": 120})
        expiring = owner.http("POST", route, {"ttl": 3})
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

    def invitation_capacity_fixture(self, max_uses):
        owner = self.start_node("capacity-owner", serve_args=("--verbose",))
        first = self.start_node("capacity-first", command=self.peer_command)
        second = self.start_node("capacity-second", command=self.peer_command)
        fid = owner.http("POST", "advanced", {"path": str(owner.share)})["id"]
        created = owner.http("POST", f"advanced/{fid}/invites",
                             {"ttl": 120, "max_uses": max_uses})
        self.assertEqual(created["max_uses"], max_uses)
        self.assertEqual(created["remaining_uses"], max_uses)
        return owner, first, second, fid, created

    @requires_version("v3", feature="advanced")
    def test_two_use_invitation_admits_both_applicants(self):
        # Positive control: the same topology with capacity for both requests.
        owner, first, second, fid, created = self.invitation_capacity_fixture(2)
        requests = f"advanced/{fid}/requests"
        invite_route = f"advanced/{fid}/invites"
        request_ids = set()
        for node in (first, second):
            joined = node.control("advanced_join", invite=created["invite"],
                                  peer_host=LOOPBACK, remote_port=owner.peer_port)["id"]
            expected_count = len(request_ids) + 1
            wait_for("valid invitation reaches owner", 20,
                     lambda: len(owner.http("GET", requests)["requests"]) == expected_count)
            rows = owner.http("GET", requests)["requests"]
            current = {row["id"] for row in rows}
            self.assertEqual(len(current), expected_count)
            self.assertTrue(request_ids < current, "Both applicant identities must remain distinct")
            request_ids = current
            wait_for("admitted applicant becomes pending", 20,
                     lambda: node.control("advanced_state", id=joined)["role"] == "pending")
            listed, = owner.http("GET", invite_route)["invites"]
            self.assertEqual(listed["remaining_uses"], 2 - expected_count)

    @requires_version("v3", feature="advanced")
    def test_single_use_invitation_admits_only_the_first_applicant(self):
        owner, first, second, fid, created = self.invitation_capacity_fixture(1)
        requests = f"advanced/{fid}/requests"
        invite_route = f"advanced/{fid}/invites"
        first_id = first.control("advanced_join", invite=created["invite"],
                                 peer_host=LOOPBACK, remote_port=owner.peer_port)["id"]
        wait_for("first applicant to become pending", 20,
                 lambda: owner.http("GET", requests)["requests"])
        first_request, = owner.http("GET", requests)["requests"]
        wait_for("first applicant sees pending state", 20,
                 lambda: first.control("advanced_state", id=first_id)["role"] == "pending")
        listed, = owner.http("GET", invite_route)["invites"]
        self.assertEqual(listed["remaining_uses"], 0)
        marker = "capacity-marker.dat"
        payload = b"Reserved for approved members only"
        (owner.share / marker).write_bytes(payload)

        # Negative connectivity control: the second applicant can register
        # locally while the owner is offline. Its role still cannot count as
        # evidence that an exhausted request reached the owner.
        owner.stop()
        offset = owner.log.stat().st_size
        second_id = second.control("advanced_join", invite=created["invite"],
                                   peer_host=LOOPBACK, remote_port=owner.peer_port)["id"]
        self.assertIn(second.control("advanced_state", id=second_id)["role"],
                      {"connecting", "pending", "denied"})
        self.assertFalse(invitation_exhaustion_observed(owner.log, offset))
        owner.start(10)
        wait_for("first applicant remains pending after owner restart", 20,
                 lambda: first.control("advanced_state", id=first_id)["role"] == "pending")

        def remained_unapproved():
            rows = owner.http("GET", requests)["requests"]
            listed, = owner.http("GET", invite_route)["invites"]
            require_unapproved_invitation(
                pending_ids=[r["id"] for r in rows], first_id=first_request["id"],
                remaining=listed["remaining_uses"],
                members=owner.http("GET", f"advanced/{fid}/members")["members"],
                first_role=first.control("advanced_state", id=first_id)["role"],
                second_role=second.control("advanced_state", id=second_id)["role"],
                first_has_file=(first.share / marker).exists(),
                second_has_file=(second.share / marker).exists(),
            )

        def exhausted_request_reached_owner(after):
            remained_unapproved()
            return invitation_exhaustion_observed(owner.log, after)

        wait_for("second request to reach exhausted invitation", 20,
                 lambda: exhausted_request_reached_owner(offset))
        # Restart the same applicant with its retained invitation. Require
        # another observed owner-side exhausted request, not merely a lack
        # of change in the owner or a client-side connecting status.
        second.stop()
        retry_offset = owner.log.stat().st_size
        second.start(10)
        wait_for("second applicant retry reaches exhausted invitation", 20,
                 lambda: exhausted_request_reached_owner(retry_offset))
        remained_unapproved()

        owner.http("POST", f"advanced/{fid}/members",
                   {"member": first_request["id"], "action": "approve", "role": "read"})
        first.after_approval(20)
        wait_for("approved first applicant receives the marker", 20,
                 lambda: (first.share / marker).is_file()
                 and (first.share / marker).read_bytes() == payload)
        # The file really is available now, but the rejected second identity
        # must neither have a key nor download it.
        def no_second_access():
            self.assertIn(second.control("advanced_state", id=second_id)["role"],
                          {"connecting", "pending", "denied"})
            self.assertFalse((second.share / marker).exists())
            self.assertFalse(owner.http("GET", requests)["requests"])
            [member] = owner.http("GET", f"advanced/{fid}/members")["members"]
            self.assertTrue(member["id"] == first_request["id"] and member["role"] == "read",
                            "Only the first applicant may have access")
            listed, = owner.http("GET", invite_route)["invites"]
            self.assertEqual(listed["remaining_uses"], 0)

        observe_for("second applicant absent while first is served", 2, no_second_access)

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
