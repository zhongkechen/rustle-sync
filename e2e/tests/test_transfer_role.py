# SPDX-License-Identifier: MPL-2.0

"""Harness regression for the zero-byte receiver workflow's role boundary."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    import test_transfer_delivery_failure as scenario


class TransferRoleTests(unittest.TestCase):
    def test_zero_byte_receiver_only_requires_link_from_assisting_sender(self):
        # This is a harness-level test of the scenario's role and assertion
        # placement, not a substitute for running the real E2E transfer.
        for count, size in ((1, 0), (0, 0), (1, 1)):
            with self.subTest(count=count, size=size), TemporaryDirectory() as tmp:
                case = scenario.TransferDeliveryFailureTests(
                    "test_zero_byte_transfer_with_positive_file_count_finishes")
                case.root = Path(tmp)
                case.peer_cli_command = "assisting-adapter"
                sender = Mock(peer_port=12345)
                sender.control.return_value = {"link": "synthetic-job-link"}
                receiver = Mock(share=case.root / "received")
                receiver.share.mkdir()

                def http(method, path, payload=None):
                    if path == "jobs/parse":
                        self.assertEqual((method, payload), (
                            "POST", {"link": "synthetic-job-link"}))
                        return {"files_count": count, "size": size}
                    if path == "jobs/receive":
                        (receiver.share / "empty.txt").touch()
                        return {"id": "receiver-job"}
                    self.assertEqual((method, path), ("GET", "jobs/receiver-job"))
                    return {"state": 10}

                receiver.http.side_effect = http
                with patch.object(case, "start_node", side_effect=[sender, receiver]):
                    if (count, size) == (1, 0):
                        case.test_zero_byte_transfer_with_positive_file_count_finishes()
                    else:
                        with self.assertRaises(AssertionError):
                            case.test_zero_byte_transfer_with_positive_file_count_finishes()
                        self.assertFalse((receiver.share / "empty.txt").exists())
                sender.control.assert_called_once()
                receiver.http.assert_any_call("POST", "jobs/parse",
                                              {"link": "synthetic-job-link"})
