# SPDX-License-Identifier: MPL-2.0

"""Unit, daemon end-to-end, DHT, expiration, and REST/legacy HTTP API tests for Send Files / TransferJob."""

import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest

from rustle_sync.daemon import ManagementError, Node
from rustle_sync.dht import DhtNode
from rustle_sync.jobs import (
    JOB_STATE_EXPIRED,
    JOB_STATE_FINISHED,
    JOB_STATE_SEEDING,
    JOB_STATE_WAITING_COMMIT,
    JOB_STATE_WORKING,
    encode_job_link,
    parse_job_link,
    source_files_modified,
    stage_source_paths,
    unique_destination_path,
)
from rustle_sync.protocol import StandardKey
from rustle_sync.store import Store


def wait_until(predicate, timeout=15.0, interval=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


class TransferJobCodecAndStageTests(unittest.TestCase):
    def test_link_encode_parse_schemes_and_expiry(self):
        key = StandardKey.generate(version=4)
        exp = int(time.time()) + 3600
        link = encode_job_link(
            name="季度报告.pdf",
            secret=key.read_key,
            job_id="123456",
            size=4096,
            expiration=exp,
            files_count=2,
            hosts=("127.0.0.1:36481", "[::1]:36481"),
        )
        self.assertTrue(link.startswith("rslsync://"))
        parsed = parse_job_link(link)
        self.assertEqual(parsed["name"], "季度报告.pdf")
        self.assertEqual(parsed["secret"], key.read_key)
        self.assertEqual(parsed["key_type"], "H")
        self.assertEqual(parsed["job_id"], "123456")
        self.assertEqual(parsed["size"], 4096)
        self.assertEqual(parsed["files_count"], 2)
        self.assertEqual(parsed["expiration"], exp)
        self.assertFalse(parsed["expired"])
        self.assertEqual(parsed["hosts"], ("127.0.0.1:36481", "[::1]:36481"))

        # Also accept the legacy URI scheme and a web link with a fragment.
        btsync_link = link.replace("rslsync://", "btsync://", 1)
        web_link = "https://link.resilio.com/#" + link.split("://", 1)[1]
        self.assertEqual(parse_job_link(btsync_link)["secret"], key.read_key)
        self.assertEqual(parse_job_link(web_link)["name"], "季度报告.pdf")

        # Expired link detection
        old_link = encode_job_link(name="old.bin", secret=key.read_key, job_id="1", expiration=1000)
        self.assertTrue(parse_job_link(old_link)["expired"])

        # Reject missing/invalid secret
        with self.assertRaises(ValueError):
            parse_job_link("rslsync://f=abc&t=4")
        with self.assertRaises(ValueError):
            parse_job_link("rslsync://f=abc&s=BADKEY")

    def test_unique_destination_and_source_modification_detection(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "downloads"
            dest.mkdir()
            (dest / "report.pdf").write_text("existing", encoding="utf-8")
            p1 = unique_destination_path(dest, ("report.pdf",))
            self.assertEqual(p1.name, "report (1).pdf")
            p1.write_text("first copy", encoding="utf-8")
            p2 = unique_destination_path(dest, ("report.pdf",))
            self.assertEqual(p2.name, "report (2).pdf")

            # Staging colliding filenames & detecting edits
            d1, d2, stage = root / "d1", root / "d2", root / "stage"
            d1.mkdir()
            d2.mkdir()
            f1 = d1 / "note.txt"
            f2 = d2 / "note.txt"
            f1.write_text("alpha", encoding="utf-8")
            f2.write_text("beta!", encoding="utf-8")

            sources, total_size, total_files, tree_hash = stage_source_paths(
                [{"src_path": str(f1)}, {"src_path": str(f2)}],
                stage,
            )
            self.assertEqual(total_files, 2)
            self.assertEqual(total_size, 10)
            self.assertTrue(tree_hash and "=" not in tree_hash)
            self.assertEqual({s["tree_path"] for s in sources}, {"note.txt", "note (1).txt"})
            self.assertIsNone(source_files_modified(sources))

            # Modify source file -> detected immediately
            f1.write_text("alpha-modified", encoding="utf-8")
            self.assertIsNotNone(source_files_modified(sources))


class TransferJobDaemonTests(unittest.TestCase):
    def _base_cfg(self, extra=None):
        cfg = {
            "listening_address": "127.0.0.1",
            "listening_port": 0,
            "lan_discovery": False,
            "folder_rescan_interval": 0.25,
            "enable_file_system_notifications": False,
        }
        if extra:
            cfg.update(extra)
        return cfg

    def test_end_to_end_multifile_and_large_v2_transfer_with_conflict_numbering(self):
        """Send small UTF-8 file, 1.5 MiB v2 file, and nested directory; verify conflict-safe delivery & cleanup."""
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("s1", "s2", "src", "src/bundle", "src/bundle/sub", "dest"):
                (root / name).mkdir(parents=True, exist_ok=True)

            small = root / "src" / "report.txt"
            small.write_text("Confidential report 内容", encoding="utf-8")

            large = root / "src" / "payload.bin"
            large_bytes = os.urandom(1536 * 1024)  # 1.5 MiB -> v2 piece transfer
            large.write_bytes(large_bytes)
            large_sha = hashlib.sha256(large_bytes).hexdigest()

            nested = root / "src" / "bundle" / "sub" / "item.txt"
            nested.write_text("nested bundle content", encoding="utf-8")

            # Pre-populate dest with a conflicting report.txt to test conflict-safe numbering
            (root / "dest" / "report.txt").write_text("pre-existing local file", encoding="utf-8")

            s1, s2 = Store(root / "s1"), Store(root / "s2")
            n1 = Node(s1, self._base_cfg({"device_name": "Sender"}))
            n2 = Node(s2, self._base_cfg({"device_name": "Receiver", "files_default_path": str(root / "dest")}))
            try:
                n1.start()
                n2.start()

                draft = n1.add_master_job(searchlan=False, ttl=3600)
                self.assertEqual(draft["state"], JOB_STATE_WAITING_COMMIT)
                n1.add_path_to_job(draft["id"], str(small))
                n1.add_path_to_job(draft["id"], str(large))
                n1.add_path_to_job(draft["id"], str(root / "src" / "bundle"))

                committed = n1.commit_master_job(draft["id"], hosts=[f"127.0.0.1:{n1.peer_port}"])
                self.assertEqual(committed["state"], JOB_STATE_SEEDING)
                self.assertEqual(committed["files_count"], 3)
                self.assertTrue(committed["link"].startswith("rslsync://"))
                # Transfer job must NOT leak into regular synced folders list
                self.assertEqual(len(n1.folders), 0)

                preview = n2.parse_job_link(committed["link"])
                self.assertEqual(preview["default_path"], str(root / "dest"))
                self.assertEqual(preview["files_count"], 3)
                self.assertFalse(preview["expired"])

                recv_job = n2.add_slave_job(committed["link"], searchlan=False)
                self.assertEqual(recv_job["state"], JOB_STATE_WORKING)

                done = wait_until(lambda: n2.get_job(recv_job["id"])["state"] == JOB_STATE_FINISHED, timeout=20.0)
                self.assertTrue(done, f"Receiver job did not finish: {n2.get_job(recv_job['id'])}")

                final = n2.get_job(recv_job["id"])
                self.assertEqual(final["progress"], 100)
                self.assertEqual(len(final["delivered_files"]), 3)
                self.assertNotIn(recv_job["id"], n2.job_folders)

                # Pre-existing report.txt untouched; received copy saved as "report (1).txt"
                self.assertEqual((root / "dest" / "report.txt").read_text(encoding="utf-8"), "pre-existing local file")
                self.assertEqual((root / "dest" / "report (1).txt").read_text(encoding="utf-8"), "Confidential report 内容")
                self.assertEqual(hashlib.sha256((root / "dest" / "payload.bin").read_bytes()).hexdigest(), large_sha)
                self.assertEqual((root / "dest" / "bundle" / "sub" / "item.txt").read_text(encoding="utf-8"), "nested bundle content")

                # Removing job cleans metadata/staging but preserves delivered files on disk
                n2.remove_job(recv_job["id"])
                self.assertEqual(n2.list_jobs(), [])
                self.assertTrue((root / "dest" / "payload.bin").is_file())
            finally:
                n1.close()
                n2.close()
                s1.close()
                s2.close()

    def test_transfer_job_discovered_purely_via_dht(self):
        """One-time Send Files link with NO hosts, NO LAN, NO Tracker, NO Relay transfers via DHT."""
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("s1", "s2", "dest"):
                (root / name).mkdir()
            src = root / "dht_note.txt"
            src.write_text("One-time file delivered via Kademlia DHT!", encoding="utf-8")

            bootstrap = DhtNode(bind_address=("127.0.0.1", 0), query_timeout=1.0).start()
            extra = {
                "dht_bootstrap_nodes": [f"127.0.0.1:{bootstrap.port}"],
                "dht_refresh_interval": 0.4,
                "dht_query_timeout": 1.0,
            }
            s1, s2 = Store(root / "s1"), Store(root / "s2")
            n1 = Node(s1, self._base_cfg(extra))
            n2 = Node(s2, self._base_cfg(extra))
            try:
                n1.start()
                n2.start()
                draft = n1.add_master_job(searchlan=False, searchdht=True, usetracker=False, relay=False)
                n1.add_path_to_job(draft["id"], str(src))
                committed = n1.commit_master_job(draft["id"], hosts=())

                recv = n2.add_slave_job(committed["link"], dest_path=str(root / "dest"), searchlan=False, searchdht=True)
                self.assertTrue(
                    wait_until(lambda: n2.get_job(recv["id"])["state"] == JOB_STATE_FINISHED, timeout=15.0),
                    "DHT-only transfer job should finish",
                )
                self.assertEqual((root / "dest" / "dht_note.txt").read_text(encoding="utf-8"), "One-time file delivered via Kademlia DHT!")
            finally:
                n1.close()
                n2.close()
                s1.close()
                s2.close()
                bootstrap.stop()

    def test_source_modification_and_ttl_expiration_invalidate_job(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "s1").mkdir()
            (root / "dest").mkdir()
            f1 = root / "mutable.txt"
            f2 = root / "expiring.txt"
            f1.write_text("v1", encoding="utf-8")
            f2.write_text("ephemeral", encoding="utf-8")

            s1 = Store(root / "s1")
            n1 = Node(s1, self._base_cfg())
            try:
                n1.start()

                # 1. Source modification invalidates sender job
                j1 = n1.add_master_job(searchlan=False, ttl=3600)
                n1.add_path_to_job(j1["id"], str(f1))
                c1 = n1.commit_master_job(j1["id"])
                self.assertEqual(c1["state"], JOB_STATE_SEEDING)

                f1.write_text("v2-changed-content", encoding="utf-8")
                # Expiration is persisted first; the daemon then detaches the
                # job folder. Wait for both steps under one unchanged deadline.
                self.assertTrue(wait_until(
                    lambda: n1.get_job(j1["id"])["state"] == JOB_STATE_EXPIRED
                    and j1["id"] not in n1.job_folders,
                    timeout=5.0,
                ), "Expired sender job should no longer have an attached folder")
                # Source list still accessible for re-share
                self.assertEqual(n1.job_files(j1["id"])[0]["path"], str(f1.resolve()))

                # 2. TTL expiration invalidates sender job & receiver rejects expired link
                j2 = n1.add_master_job(searchlan=False, ttl=1)
                n1.add_path_to_job(j2["id"], str(f2))
                c2 = n1.commit_master_job(j2["id"])
                self.assertTrue(wait_until(lambda: n1.get_job(j2["id"])["state"] == JOB_STATE_EXPIRED, timeout=5.0))
                with self.assertRaises(ManagementError) as ctx:
                    n1.add_slave_job(c2["link"], dest_path=str(root / "dest"))
                self.assertEqual(ctx.exception.status, 410)
            finally:
                n1.close()
                s1.close()

    def test_sender_job_persists_across_daemon_restart(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("s1", "s2", "dest"):
                (root / name).mkdir()
            src = root / "persist.txt"
            src.write_text("survives sender restart", encoding="utf-8")

            s1 = Store(root / "s1")
            n1 = Node(s1, self._base_cfg())
            try:
                n1.start()
                draft = n1.add_master_job(searchlan=False, ttl=3600)
                n1.add_path_to_job(draft["id"], str(src))
                committed = n1.commit_master_job(draft["id"])
                jid = committed["id"]
                link = committed["link"]
            finally:
                n1.close()
                s1.close()

            # Restart sender on a new port; receiver connects with new host override
            s1, s2 = Store(root / "s1"), Store(root / "s2")
            n1 = Node(s1, self._base_cfg())
            n2 = Node(s2, self._base_cfg())
            try:
                self.assertIn(jid, n1.job_folders)
                self.assertEqual(n1.get_job(jid)["state"], JOB_STATE_SEEDING)
                n1.start()
                n2.start()
                recv = n2.add_slave_job(link, dest_path=str(root / "dest"), hosts=[f"127.0.0.1:{n1.peer_port}"], searchlan=False)
                self.assertTrue(wait_until(lambda: n2.get_job(recv["id"])["state"] == JOB_STATE_FINISHED, timeout=15.0))
                self.assertEqual((root / "dest" / "persist.txt").read_text(encoding="utf-8"), "survives sender restart")
            finally:
                n1.close()
                n2.close()
                s1.close()
                s2.close()


if __name__ == "__main__":
    unittest.main()
