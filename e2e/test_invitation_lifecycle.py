# SPDX-License-Identifier: MPL-2.0

"""Exercise the owner-facing lifecycle of ordinary advanced invitations."""

from client_adapters import LOOPBACK
from disk_contract import data, decode
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for


class InvitationLifecycleTests(DaemonTestCase):
    @requires_version("v3", feature="advanced")
    def test_advanced_invitation_expiry_and_revocation_survive_handoff(self):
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
        owner = self.peer_command.make(owner.role, owner.root, owner.peer_port, owner.http_port)
        self.addCleanup(owner.stop)
        owner.start(10)
        self.assertEqual(active(), {retained["id"]: retained["expires_at"]})

        applicant = self.start_node("lifecycle-applicant")
        joined = applicant.http("POST", "advanced", {
            "path": str(applicant.share), "invite": retained["invite"],
            "address": f"{LOOPBACK}:{owner.peer_port}",
        })["id"]
        requests_route = f"advanced/{fid}/requests"
        wait_for("ordinary request using the active invitation", 20,
                 lambda: owner.http("GET", requests_route)["requests"])
        request, = owner.http("GET", requests_route)["requests"]
        owner.http("POST", f"advanced/{fid}/members", {
            "member": request["id"], "action": "approve", "role": "read",
        })
        wait_for("ordinary member approval", 20,
                 lambda: applicant.http("GET", f"advanced/{joined}")["role"] == "read")
        owner.http("DELETE", f"{route}/{retained['id']}")
        self.assertEqual(active(), {})
        self.assertEqual(applicant.http("GET", f"advanced/{joined}")["role"], "read")
        owner.stop()
        [(raw,)] = data(owner, "SELECT data FROM advanced_shares WHERE folder = ?", (fid,))
        persisted = decode(raw)
        for field in (b"invites", b"invite_expiry", b"invite_ids"):
            with self.subTest(field=field):
                self.assertNotIn(wire_route, persisted.get(field, {}))
