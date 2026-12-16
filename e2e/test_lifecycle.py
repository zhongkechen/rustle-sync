# SPDX-License-Identifier: MPL-2.0

"""Long-running daemon workflows observable through management HTTP and files."""

from hashlib import shake_256
import time

from client_adapters import LOOPBACK
from contracts import bad_request
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


class LifecycleTests(DaemonTestCase):
    @requires_version("v3", feature="devices")
    def test_master_link_automatically_syncs_new_shares_to_linked_devices(self):
        owner = self.start_node("master-owner", command=self.peer_command)
        follower = self.start_node("master-follower")
        identity = owner.http("POST", "master", {"name": "Device group", "searchlan": False})
        owner_address = f"{LOOPBACK}:{owner.peer_port}"
        follower.http("POST", "master", {"secret": identity["secret"], "defaultsynclevel": 2,
                                         "known_hosts": [owner_address], "searchlan": False})
        wait_for("target to join the device group", 20,
                 lambda: follower.http("GET", "master")["identity_name"] == "Device group")

        def publish_share(name, folder, format_options):
            folder.mkdir(exist_ok=True)
            payload = f"Contents of {name}\n".encode()
            (folder / "sample.txt").write_bytes(payload)
            owner.http("POST", "folders", {"path": str(folder), "name": name, "force": True,
                                          "searchlan": False, **format_options})
            received = follower.root / name / "sample.txt"
            wait_for(f"linked device to automatically sync {name}", 25,
                     lambda: received.is_file() and received.read_bytes() == payload)

        publish_share("documents", owner.share, {"version": 4})
        follower.stop()
        encrypted = owner.root / "encrypted"
        encrypted.mkdir()
        expected = b"Share added while the linked device was offline\n"
        (encrypted / "sample.txt").write_bytes(expected)
        owner.http("POST", "folders", {"path": str(encrypted), "name": "vault", "force": True,
                                      "searchlan": False, "encrypted": True})
        follower.start(10)
        state = follower.http("GET", "master")
        self.assertTrue(state["active"])
        self.assertEqual(state["defaultsynclevel"], 2)
        received = follower.root / "vault" / "sample.txt"
        wait_for("restarted linked device to catch up", 25,
                 lambda: received.is_file() and received.read_bytes() == expected)

        follower.http("DELETE", "master")
        follower.stop()
        follower.start(10)
        self.assertFalse(follower.http("GET", "master")["active"])
        self.assertEqual(received.read_bytes(), expected)

    @requires_version("v3", feature="devices")
    def test_master_link_disconnected_target_does_not_create_local_directory(self):
        owner = self.start_node("master-owner", command=self.peer_command)
        observer = self.start_node("master-observer")
        identity = owner.http("POST", "master", {"name": "Device group", "searchlan": False})
        observer.http("POST", "master", {"secret": identity["secret"], "defaultsynclevel": 0,
                                         "known_hosts": [f"{LOOPBACK}:{owner.peer_port}"], "searchlan": False})
        owner.http("POST", "folders", {"path": str(owner.share), "name": "documents",
                                      "force": True, "searchlan": False, "version": 4})
        wait_for("target to list documents as disconnected", 20, lambda: any(
            entry["name"] == "documents" and entry["synclevel"] == 0
            for entry in observer.http("GET", "folders")["disconnectedfolders"]
        ))
        self.assertEqual(observer.http("GET", "master")["identity_name"], "Device group")
        self.assertFalse((observer.root / "documents").exists())

    @requires_version("v3", feature="devices")
    def test_master_owner_lists_linked_devices(self):
        owner = self.start_node("master-owner")
        identity = owner.http("POST", "master", {"name": "Device group", "searchlan": False})
        self.assertTrue(identity["secret"].startswith("M"))
        for number in (1, 2):
            follower = self.start_node(f"master-follower-{number}", command=self.peer_command)
            follower.http("POST", "master", {"secret": identity["secret"], "defaultsynclevel": 0,
                                             "known_hosts": [f"{LOOPBACK}:{owner.peer_port}"], "searchlan": False})
        wait_for("target owner to list all three devices", 20,
                 lambda: len(owner.http("GET", "master/devices")["devices"]) == 3)

    @requires_version("v3", feature="jobs")
    def test_one_time_job_can_be_received_after_sender_restart(self):
        sender = self.start_node("job-source", share_file_ttl=120)
        receiver = self.start_node("job-destination", command=self.peer_cli_command)
        payload = shake_256(b"persistent one-time job").digest(2 * 1024 * 1024 + 19)
        source = sender.root / "file.bin"
        source.write_bytes(payload)
        sent = sender.http("POST", "jobs/send", {
            "paths": [str(source)], "searchlan": False,
            "advertise_hosts": [f"{LOOPBACK}:{sender.peer_port}"],
        })
        expected_id = sent["id"]
        self.assertEqual(sent["ttl"], 120)
        updated_ttl = 31 * 86400
        sender.http("PATCH", "client/settings", {"share_file_ttl": updated_ttl})
        sender.stop()
        sender.start(10)
        self.assertEqual(sender.http("GET", "client/settings")["share_file_ttl"], updated_ttl)
        restarted = sender.http("GET", f"jobs/{expected_id}")
        self.assertEqual(restarted["state"], sent["state"])

        receiver.http("POST", "jobs/receive", {
            "link": sent["link"], "path": str(receiver.share), "searchlan": False,
        })
        file = receiver.share / source.name
        wait_for("restarted sender to deliver the original job's file", 25,
                 lambda: file.is_file() and file.read_bytes() == payload)

    @requires_version("v3", feature="jobs")
    def test_expired_one_time_link_is_rejected_without_creating_receive_job(self):
        sender = self.start_node("job-source", command=self.peer_command)
        receiver = self.start_node("job-destination", api_key="fixture-key")
        source = sender.root / "expired.txt"
        source.write_bytes(b"short-lived file")
        sent = sender.http("POST", "jobs/send", {
            "paths": [str(source)], "ttl": 2, "searchlan": False,
            "advertise_hosts": [f"{LOOPBACK}:{sender.peer_port}"],
        })
        wait_for("receive API to recognize TTL expiration", 10,
                 lambda: receiver.http("POST", "jobs/parse", {"link": sent["link"]})["expired"])
        bad_request(receiver, "jobs/receive", 410, {"X-Api-Key": receiver.api_key},
                    method="POST", payload={"link": sent["link"], "path": str(receiver.share), "searchlan": False})
        self.assertEqual(receiver.http("GET", "jobs")["jobs"], [])
        self.assertFalse((receiver.share / source.name).exists())

    @requires_version("v2", feature="recovery")
    def test_rate_limited_transfer_stops_when_paused_and_completes_after_resume(self):
        sender = self.start_node("rate-source", command=self.peer_command)
        receiver = self.start_node("rate-recipient")
        name = "limited.bin"
        payload = shake_256(b"bandwidth and pause").digest(4 * 1024 * 1024)
        limit = 512
        owned = sender.add("ab")
        joined = receiver.add("ab", owned["read_key"])
        fid = joined["id"]
        self.assertEqual(receiver.http("PATCH", "client/settings", {"dlrate": limit})["dlrate"], limit)
        receiver.connect(fid, sender)

        def progress():
            files = receiver.http("GET", f"folders/{fid}/files")["files"]
            return next((entry["progress"] for entry in files if entry["path"] == name), 0)

        start = time.monotonic()
        write(sender, name, payload)
        wait_for("one quarter of the limited transfer", 20, lambda: progress() >= 25)
        self.assertGreaterEqual(time.monotonic() - start, len(payload) / (4 * limit * 1024) - 0.25)
        self.assertTrue(receiver.http("PATCH", "client", {"paused": True})["paused"])
        checkpoint = progress()
        self.assertLess(checkpoint, 100)
        result = receiver.share / name
        deadline = time.monotonic() + 1

        def paused():
            self.assertEqual(progress(), checkpoint)
            self.assertFalse(result.exists())
            return time.monotonic() >= deadline

        wait_for("transfer to remain paused across sync cycles", 3, paused)
        self.assertFalse(receiver.http("PATCH", "client", {"paused": False})["paused"])
        wait_for("limited transfer to resume and deliver the original file", 25,
                 lambda: result.is_file() and result.read_bytes() == payload)
