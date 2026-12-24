# SPDX-License-Identifier: MPL-2.0

"""Legacy management actions over real advanced enrollment state."""

from client_adapters import LOOPBACK
from fixtures import DaemonTestCase
from http_helpers import legacy_session, wait_until
from profiles import requires_version


class LegacyAdvancedTests(DaemonTestCase):
    @requires_version("v3", feature="advanced")
    def test_legacy_pending_requests_and_decisions(self):
        owner = self.start_node("legacy-advanced-owner")
        denied = self.start_node("legacy-denied", command=self.peer_cli_command, device_name="legacy-denied")
        granted = self.start_node("legacy-granted", command=self.peer_cli_command, device_name="legacy-granted")
        fid = owner.http("POST", "advanced", {"path": str(owner.share)})["id"]
        route = f"advanced/{fid}"
        _, call = legacy_session(owner)

        def legacy(action, **params):
            status, result = call(action, **params)
            self.assertEqual(status, 200)
            return result["value"]

        self.assertEqual(legacy("getpendingrequests"), [])
        def requests():
            return owner.http("GET", route + "/requests")["requests"]

        # Capture each real request as it arrives, independent of whether
        # the peer's identity display name matches its device name.
        for count, applicant in enumerate((denied, granted), start=1):
            invite = owner.http("POST", route + "/invites", {})["invite"]
            applicant.control("advanced_join", invite=invite, peer_host=LOOPBACK,
                              remote_port=owner.peer_port)
            wait_until(lambda: len(requests()) == count, timeout=20)
            if count == 1:
                [first] = requests()
                denied_id = first["id"]

        expected = {item["id"]: item["name"] for item in requests()}
        [granted_id] = expected.keys() - {denied_id}

        def check_pending():
            rows = legacy("getpendingrequests")
            self.assertEqual({row["id"] for row in rows}, {fid})
            self.assertEqual({row["user_identity"]["fingerprint"]: row["user_identity"]["username"]
                              for row in rows}, expected)
            return rows

        check_pending()
        denied.stop()
        granted.stop()
        owner.stop()
        owner.start(10)
        _, call = legacy_session(owner)
        rows = check_pending()
        by_id = {row["user_identity"]["fingerprint"]: row for row in rows}
        denied_row, granted_row = by_id[denied_id], by_id[granted_id]

        def decide(row, status):
            return legacy("setrequeststatus", folderid=row["id"],
                          fingerprint=row["user_identity"]["fingerprint"], status=status)

        # Reject nonexistent folder, invalid access level and unknown request.
        for params in (
            {"folderid": "0", "fingerprint": denied_row["user_identity"]["fingerprint"], "status": 1},
            {"folderid": fid, "fingerprint": denied_row["user_identity"]["fingerprint"], "status": 4},
            {"folderid": fid, "fingerprint": "00" * 32, "status": 3},
        ):
            self.assertIn(call("setrequeststatus", **params)[0], (400, 404))
        check_pending()
        decide(denied_row, 1)
        self.assertEqual(legacy("getpendingrequests"), [granted_row])
        decide(granted_row, 3)
        self.assertEqual(legacy("getpendingrequests"), [])
        self.assertEqual(requests(), [])
        [member] = owner.http("GET", route + "/members")["members"]
        self.assertEqual(member["id"], granted_row["user_identity"]["fingerprint"])
        self.assertEqual(member["role"], "write")
        legacy("setuserpermission", folderid=fid, userid=member["id"], access=2)
        self.assertEqual(owner.http("GET", route + "/members")["members"][0]["role"], "read")
        owner.stop()
        owner.start(10)
        _, call = legacy_session(owner)
        self.assertEqual(legacy("getpendingrequests"), [])
        self.assertEqual(owner.http("GET", route + "/members")["members"][0]["role"], "read")
        self.assertIn(call("setrequeststatus", folderid=fid,
                           fingerprint=denied_row["user_identity"]["fingerprint"], status=2)[0], (400, 404))
