# SPDX-License-Identifier: MPL-2.0

"""Unit, daemon end-to-end, DHT, expiration, and REST/legacy HTTP API tests for Send Files / TransferJob."""

import errno
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from rustle_sync.daemon import ManagementError, Node
from rustle_sync.dht import DhtNode
from rustle_sync.jobs import (
    TransferJobRecord,
    JOB_STATE_ERROR,
    JOB_STATE_EXPIRED,
    JOB_STATE_FINISHED,
    JOB_STATE_SEEDING,
    JOB_STATE_WAITING_COMMIT,
    JOB_STATE_WORKING,
    deliver_received_files,
    encode_job_link,
    job_folder_id,
    parse_job_link,
    source_files_modified,
    stage_source_paths,
    verify_downloaded_file,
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
    def test_persisted_job_defaults_only_apply_to_missing_fields(self):
        raw = dict(id="j", master=True, job_type=4, state=1, key=StandardKey.generate().key.decode(),
                   name="test", dest_path="", staging_path="/v/.TransferJobs/j/staging", created_at=1,
                   expiration=42)
        self.assertEqual(TransferJobRecord.from_disk(raw, Path("/v")).ttl, 3 * 86400)
        unlimited = TransferJobRecord.from_disk(dict(raw, ttl=0), Path("/v"))
        self.assertEqual((unlimited.ttl, unlimited.expiration), (0, 42))
        for patch in (dict(expiration="123"), dict(ttl=False), dict(total_files=-1), dict(relay=0)):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                TransferJobRecord.from_disk({**raw, **patch}, Path("/v"))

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

    def test_conflict_safe_delivery_and_source_modification_detection(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            dest = root / "downloads"
            dest.mkdir()
            (dest / "report.pdf").write_text("existing", encoding="utf-8")
            (dest / "report (1).pdf").write_bytes(b"previous received file")
            received = root / "received"
            received.mkdir()
            (received / "report.pdf").write_bytes(b"arriving")
            result = deliver_received_files(received, dest, [((b"report.pdf",), 8)])
            self.assertEqual(result, ({
                "tree_path": "report.pdf", "dest_path": str(dest / "report (2).pdf"), "size": 8,
            },))
            self.assertEqual((received / "report.pdf").read_bytes(), b"arriving")
            self.assertEqual((dest / "report.pdf").read_text(encoding="utf-8"), "existing")
            self.assertEqual((dest / "report (1).pdf").read_bytes(), b"previous received file")
            self.assertEqual((dest / "report (2).pdf").read_bytes(), b"arriving")
            self.assertEqual(len(list(dest.iterdir())), 3)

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

    def test_empty_file_matches_only_an_empty_manifest(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = StandardKey.generate(version=4)
            (root / "empty.dat").touch()
            self.assertTrue(verify_downloaded_file(root, (b"empty.dat",), None, key))
            self.assertFalse(verify_downloaded_file(root, (b"empty.dat",), key.hash_fn(b"file data"), key))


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
            root = Path(tmp).resolve()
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

                persisted = []
                saved = s2.put_job

                def observe_commit(job_id, record, **kwargs):
                    saved(job_id, record, **kwargs)
                    if record["state"] == JOB_STATE_FINISHED:
                        # Inspect the first durable terminal snapshot, before
                        # any later cleanup could hide a split registration.
                        persisted.append((
                            next(job["state"] for job in s2.jobs() if job["id"] == job_id),
                            job_folder_id(job_id) in {config.id for config in s2.folders()},
                        ))

                first_publication = []
                original_lock = n2.lock

                class ObserveUnlock:
                    def __enter__(self):
                        return original_lock.__enter__()

                    def __exit__(self, *exc):
                        if not first_publication:
                            for record in n2.transfer_jobs.values():
                                if record.state == JOB_STATE_FINISHED:
                                    first_publication.append(record.id in n2.job_folders)
                        return original_lock.__exit__(*exc)

                with patch.object(s2, "put_job", side_effect=observe_commit), \
                        patch.object(n2, "lock", ObserveUnlock()):
                    recv_job = n2.add_slave_job(committed["link"], searchlan=False)
                    self.assertEqual(recv_job["state"], JOB_STATE_WORKING)

                    done = wait_until(lambda: n2.get_job(recv_job["id"])["state"] == JOB_STATE_FINISHED, timeout=20.0)
                    self.assertTrue(done, f"Receiver job did not finish: {n2.get_job(recv_job['id'])}")
                self.assertEqual(persisted, [(JOB_STATE_FINISHED, False)])
                self.assertEqual(first_publication, [False])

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

    def test_missing_file_count_is_rejected_at_receive(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = Store(root / "state")
            receiver = Node(store, self._base_cfg({"directory_root": str(root)}))
            try:
                key = StandardKey.generate(version=4)
                link = encode_job_link(name="sender files", secret=key.read_key, job_id="1", size=6)
                self.assertEqual(receiver.parse_job_link(link)["files_count"], 0)
                with self.assertRaisesRegex(ManagementError, "positive file count") as error:
                    receiver.add_slave_job(link, dest_path=str(root / "destination"), searchlan=False)
                self.assertEqual(error.exception.status, 400)
                self.assertEqual(receiver.list_jobs(), [])
                self.assertFalse((root / "destination").exists())
            finally:
                receiver.close()
                store.close()

    def test_mid_delivery_io_failure_keeps_staging_and_records_completed_file(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, dest = root / "source", root / "destination"
            source.mkdir()
            dest.mkdir()
            first, second = source / "a.txt", source / "b.txt"
            first.write_bytes(b"one")
            second.write_bytes(b"second")
            (dest / first.name).write_bytes(b"existing file")
            sender_store, receiver_store = Store(root / "sender"), Store(root / "receiver")
            config = self._base_cfg({"directory_root": str(root)})
            sender, receiver = Node(sender_store, config), Node(receiver_store, config)
            try:
                sender.start()
                receiver.start()
                draft = sender.add_master_job(searchlan=False, ttl=3600)
                for file in (first, second):
                    sender.add_path_to_job(draft["id"], str(file))
                invitation = sender.commit_master_job(draft["id"], hosts=[f"127.0.0.1:{sender.peer_port}"])
                from shutil import copyfileobj

                def fill_disk_on_second(src, out):
                    if os.fstat(src.fileno()).st_size == len(second.read_bytes()):
                        out.write(src.read(1))
                        raise OSError(errno.ENOSPC, "injected delivery write failure")
                    copyfileobj(src, out)

                with patch("rustle_sync.jobs.shutil.copyfileobj", side_effect=fill_disk_on_second):
                    receive = receiver.add_slave_job(invitation["link"], str(dest), searchlan=False)
                    jid = receive["id"]
                    self.assertTrue(wait_until(lambda: receiver.get_job(jid)["state"] == JOB_STATE_ERROR))
                final = receiver.get_job(jid)
                self.assertNotIn(jid, receiver.job_folders)
                self.assertNotIn(job_folder_id(jid), {config.id for config in receiver_store.folders()})
                self.assertIn("injected delivery write failure", final["error"])
                self.assertEqual([file["tree_path"] for file in final["delivered_files"]], ["a.txt"])
                self.assertEqual((dest / "a.txt").read_bytes(), b"existing file")
                self.assertEqual((dest / "a (1).txt").read_bytes(), b"one")
                self.assertEqual({file.name for file in dest.iterdir()}, {"a.txt", "a (1).txt"})
                staging = Path(receiver._get_job_record(jid).staging_path)
                self.assertEqual((staging / first.name).read_bytes(), b"one")
                self.assertEqual((staging / second.name).read_bytes(), b"second")
                receiver.close()
                receiver = Node(receiver_store, config)
                self.assertEqual(receiver.get_job(jid)["state"], JOB_STATE_ERROR)
                self.assertEqual(receiver.get_job(jid)["delivered_files"], final["delivered_files"])
                self.assertEqual((staging / second.name).read_bytes(), b"second")
            finally:
                sender.close()
                receiver.close()
                sender_store.close()
                receiver_store.close()

    def test_transfer_job_discovered_purely_via_dht(self):
        """One-time Send Files link with NO hosts, NO LAN, NO Tracker, NO Relay transfers via DHT."""
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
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

    def test_expiry_publishes_terminal_state_and_detaches_registration_together(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source.txt"
            source.write_bytes(b"ordinary transfer content")
            store = Store(root / "state")
            node = Node(store, self._base_cfg())
            try:
                draft = node.add_master_job(searchlan=False, ttl=3600)
                jid = draft["id"]
                node.add_path_to_job(jid, str(source))
                node.commit_master_job(jid)
                jfid = job_folder_id(jid)
                folder = node.job_folders[jid]
                self.assertIn(jfid, {config.id for config in store.folders()})

                saved = store.put_job
                persisted = []

                def observe_commit(*args, **kwargs):
                    saved(*args, **kwargs)
                    # This is the first possible persisted snapshot after
                    # the write, not a poll that may miss the split state.
                    persisted.append((
                        next(job["state"] for job in store.jobs() if job["id"] == jid),
                        jfid in {config.id for config in store.folders()},
                    ))

                first_publication = []
                original_lock = node.lock

                class ObserveUnlock:
                    def __enter__(self):
                        return original_lock.__enter__()

                    def __exit__(self, *exc):
                        result = original_lock.__exit__(*exc)
                        if (not first_publication
                                and node.transfer_jobs[jid].state == JOB_STATE_EXPIRED):
                            first_publication.append(jid in node.job_folders)
                        return result

                with patch.object(store, "put_job", side_effect=observe_commit), \
                        patch.object(node, "lock", ObserveUnlock()):
                    node._expire_job(jid, "Transfer link expired")
                self.assertEqual(persisted, [(JOB_STATE_EXPIRED, False)])
                self.assertEqual(first_publication, [False])
                self.assertEqual(node.get_job(jid)["state"], JOB_STATE_EXPIRED)
                self.assertEqual(node.get_job(jid)["peers_online"], 0)
                self.assertIsNone(folder.config.path)
                self.assertTrue(folder.config.paused)
                self.assertEqual(source.read_bytes(), b"ordinary transfer content")
            finally:
                node.close()
                store.close()

    def test_source_modification_and_ttl_expiration_invalidate_job(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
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
            root = Path(tmp).resolve()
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
