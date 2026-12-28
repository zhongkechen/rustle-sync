# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    import advanced


class AdvancedScenarioTests(unittest.TestCase):
    def test_owner_target_waits_until_peer_can_write(self):
        for receives_permission in (True, False):
            with self.subTest(receives_permission=receives_permission), TemporaryDirectory() as tmp:
                owner = Mock(role="target", share=Path(tmp) / "owner")
                member = Mock(role="peer", share=Path(tmp) / "member", peer_port=40101)
                owner.share.mkdir()
                member.share.mkdir()
                events = []

                def owner_control(action, /, **fields):
                    if action == "advanced_set_member":
                        if fields.get("action") == "approve":
                            self.assertEqual(fields.get("role"), "read")
                            events.append("read-approval-requested")
                        elif fields.get("role") == "write":
                            events.append("grant-requested")
                    return {
                        "advanced_create": {"id": "owner"},
                        "advanced_invite": {"invite": "synthetic"},
                        "advanced_pending": {"requests": [{"id": "member"}]},
                        "advanced_set_member": {"member": "member"},
                    }[action]

                def member_control(action, /, **fields):
                    if action == "advanced_join":
                        return {"id": "member-folder"}
                    self.assertEqual(action, "advanced_state")
                    self.assertEqual(fields, {"id": "member-folder"})
                    # The scenario now checks the initial read-only approval
                    # before requesting the upgrade. That earlier observation
                    # must not consume one of the delayed write-grant polls.
                    if "grant-requested" not in events:
                        self.assertIn("read-approval-requested", events)
                        events.append("read-approval-observed")
                        return {"role": "read"}
                    events.append("write-grant-polled")
                    role = "write" if receives_permission and events.count("write-grant-polled") > 1 else "read"
                    return {"role": role}

                def wait(description, timeout, predicate):
                    if "authorization before publishing" in description:
                        self.assertFalse(predicate())
                        if not predicate():
                            raise RuntimeError(description)
                    else:
                        self.assertTrue(predicate(), description)

                def write(endpoint, name, data, *, mtime=None):
                    if name == "member-wrote.bin":
                        events.append("member-created-file")
                        self.assertEqual(events, [
                            "read-approval-requested", "read-approval-observed",
                            "grant-requested", "write-grant-polled", "write-grant-polled",
                            "member-created-file",
                        ])
                    (endpoint.share / name).write_bytes(data)

                owner.control.side_effect = owner_control
                member.control.side_effect = member_control
                with patch.object(advanced, "wait_for", wait), \
                        patch.object(advanced, "equal_file", return_value=True), \
                        patch.object(advanced, "absent_through"), patch.object(advanced, "write", write):
                    if receives_permission:
                        advanced.run_advanced(owner, member, timeout=1, quiet_time=0.01)
                        self.assertTrue((member.share / "member-wrote.bin").exists())
                    else:
                        with self.assertRaisesRegex(RuntimeError, "authorization before publishing"):
                            advanced.run_advanced(owner, member, timeout=1, quiet_time=0.01)
                        self.assertFalse((member.share / "member-wrote.bin").exists())
                        self.assertEqual(events, [
                            "read-approval-requested", "read-approval-observed",
                            "grant-requested", "write-grant-polled", "write-grant-polled",
                        ])
