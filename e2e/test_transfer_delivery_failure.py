# SPDX-License-Identifier: MPL-2.0

"""Verify recoverable staging when an ordinary transfer hits a destination conflict."""

from client_adapters import LOOPBACK
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for


class TransferDeliveryFailureTests(DaemonTestCase):
    @requires_version("v3", feature="jobs")
    def test_failed_delivery_preserves_undelivered_stage_and_existing_file(self):
        sender = self.start_node("delivery-sender", command=self.peer_cli_command)
        receiver = self.start_node("delivery-receiver")
        outgoing = self.root / "documents"
        (outgoing / "nested").mkdir(parents=True)
        second = b"second document stays available"
        (outgoing / "a.txt").write_bytes(b"first document")
        (outgoing / "nested" / "b.txt").write_bytes(second)

        destination = self.root / "out"
        (destination / outgoing.name).mkdir(parents=True)
        obstruction = destination / outgoing.name / "nested"
        obstruction.write_bytes(b"existing file in place of a directory")
        job = sender.control("job_send", **{
            "paths": [str(outgoing)], "ttl": 3600, "searchlan": False,
            "advertise_hosts": [f"{LOOPBACK}:{sender.peer_port}"],
        })
        received = receiver.http("POST", "jobs/receive", {
            "link": job["link"], "path": str(destination), "searchlan": False,
        })
        route = f"jobs/{received['id']}"
        wait_for("delivery to report the destination error", 30,
                 lambda: receiver.http("GET", route)["state"] == 12)
        self.assertTrue(receiver.http("GET", route)["error"])
        self.assertEqual(obstruction.read_bytes(), b"existing file in place of a directory")
        self.assertEqual((destination / outgoing.name / "a.txt").read_bytes(), b"first document")
        stage = receiver.state / ".TransferJobs" / received["id"] / "recv" / outgoing.name
        self.assertEqual((stage / "nested" / "b.txt").read_bytes(), second)
        receiver.stop()
        receiver.start(10)
        self.assertEqual(receiver.http("GET", route)["state"], 12)
        self.assertEqual((stage / "nested" / "b.txt").read_bytes(), second)


    @requires_version("v3", feature="jobs")
    def test_zero_byte_transfer_with_positive_file_count_finishes(self):
        sender = self.start_node("empty-sender", command=self.peer_cli_command)
        receiver = self.start_node("empty-receiver")
        empty = self.root / "empty.txt"
        empty.touch()
        sent = sender.control("job_send", **{
            "paths": [str(empty)], "ttl": 3600, "searchlan": False,
            "advertise_hosts": [f"{LOOPBACK}:{sender.peer_port}"],
        })
        # The assisting sender only needs to supply a usable link. Check
        # its advertised count and size through the target parser.
        parsed = receiver.http("POST", "jobs/parse", {"link": sent["link"]})
        self.assertEqual((parsed["files_count"], parsed["size"]), (1, 0))
        received = receiver.http("POST", "jobs/receive", {
            "link": sent["link"], "path": str(receiver.share), "searchlan": False,
        })
        route = f"jobs/{received['id']}"
        wait_for("valid empty-file transfer to finish", 25,
                 lambda: receiver.http("GET", route)["state"] == 10)
        self.assertTrue((receiver.share / empty.name).is_file())
        self.assertEqual((receiver.share / empty.name).read_bytes(), b"")
