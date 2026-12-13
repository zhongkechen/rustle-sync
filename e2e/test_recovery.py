# SPDX-License-Identifier: MPL-2.0

"""Recovery from an interrupted transfer and from a ciphertext-only replica."""

from contextlib import suppress
from hashlib import sha256, shake_256
from select import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
from stat import S_ISREG
import subprocess
from threading import Thread

from client_adapters import LOOPBACK
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


def count_downstream_from(backup_port):
    chunks = []

    class Forwarder(BaseRequestHandler):
        def handle(self):
            with socket.create_connection((LOOPBACK, backup_port), timeout=3) as backup:
                outlets = {self.request: backup, backup: self.request}
                # A daemon stopping may reset a live tunnel rather than send EOF.
                with suppress(ConnectionResetError, BrokenPipeError):
                    while True:
                        ready, _, _ = select(list(outlets), [], [])
                        for source in ready:
                            data = source.recv(64 * 1024)
                            if not data:
                                return
                            if source is backup:
                                chunks.append(len(data))
                            outlets[source].sendall(data)

    server = ThreadingTCPServer((LOOPBACK, 0), Forwarder)
    server.daemon_threads = True
    return server, chunks


class RecoveryTests(DaemonTestCase):
    @requires_version("rustle", feature="recovery")
    def test_interrupted_download_resumes_from_backup_without_refetching_verified_data(self):
        primary = self.start_node("primary", command=self.peer_command)
        backup = self.start_node("backup", command=self.peer_command)
        receiver = self.start_node("receiver", download_limit=2048)
        name = "payload.bin"
        payload = shake_256(b"interrupted sync").digest(16 * 1024 * 1024)
        expected = sha256(payload).digest()
        write(primary, name, payload)
        owned = primary.add("ab")
        seeded = backup.add("ab", owned["read_key"])
        backup.connect(seeded["id"], primary)
        wait_for("backup to hold the complete signed version", 25,
                 lambda: (backup.share / name).is_file()
                 and sha256((backup.share / name).read_bytes()).digest() == expected)

        joined = receiver.add("ab", owned["read_key"])
        receiver.connect(joined["id"], primary)
        route = f"folders/{joined['id']}"

        def progress():
            files = receiver.http("GET", f"{route}/files")["files"]
            return next((item["progress"] for item in files if item["path"] == name), 0)

        wait_for("receiver to verify at least 40% of the file", 20, lambda: progress() >= 40)
        checkpoint = progress()
        self.assertGreaterEqual(checkpoint, 40)
        self.assertLess(checkpoint, 100)
        self.assertFalse((receiver.share / name).exists())
        primary.stop()
        receiver.stop()
        receiver.start(10)
        retained = progress()
        self.assertGreaterEqual(retained, checkpoint)
        self.assertLess(retained, 100)
        self.assertFalse((receiver.share / name).exists())

        proxy, chunks = count_downstream_from(backup.peer_port)
        with proxy:
            thread = Thread(target=proxy.serve_forever, daemon=True)
            thread.start()
            try:
                receiver.http("POST", f"{route}/knownhosts", {"host": LOOPBACK, "port": proxy.server_address[1]})
                received = receiver.share / name
                wait_for("receiver to complete the file using the backup", 30,
                         lambda: progress() == 100 and received.is_file()
                         and sha256(received.read_bytes()).digest() == expected)
            finally:
                receiver.stop()
                proxy.shutdown()
                thread.join()

        # Progress rounds down to a whole percent. Allow protocol framing and
        # metadata on top of that upper bound for the remaining file data.
        transferred = sum(chunks)
        remaining = len(payload) * (100 - retained) // 100
        self.assertGreater(transferred, 0)
        self.assertLessEqual(transferred, remaining + 512 * 1024)

    @requires_version("rustle", feature="encrypted-replicas")
    def test_ciphertext_replica_recovers_online_and_with_offline_decrypt(self):
        source = self.start_node("writer", command=self.peer_command)
        replica = self.start_node("ciphertext")
        payloads = {"private.txt": b"plaintext marker used in the test\n", "nested/empty.txt": b"",
                    "nested/资料.bin": shake_256(b"encrypted replica").digest(2 * 1024 * 1024 + 19)}
        for name, payload in payloads.items():
            write(source, name, payload)
        owner = source.http("POST", "folders", {"path": str(source.share), "force": True,
                                               "encrypted": True, "searchlan": False})
        replica_folder = replica.http("POST", "folders", {"path": str(replica.share),
                                                         "secret": owner["encryptsecret"], "searchlan": False})
        self.assertEqual(replica_folder["secrettype"], "F")
        self.assertFalse(replica_folder["iswritable"])
        replica.connect(replica_folder["id"], source)
        encrypted_sizes = sorted(len(data) for data in payloads.values())

        def replica_files():
            for path in replica.share.rglob("*"):
                parts = path.relative_to(replica.share).parts
                if parts[0] == ".sync" or any(part.startswith(".rustle-sync-") for part in parts):
                    continue
                status = path.stat(follow_symlinks=False)
                if S_ISREG(status.st_mode):
                    yield path, status.st_size

        ciphertext = {}

        def capture_replica():
            try:
                files = list(replica_files())
                if sorted(size for _, size in files) != encrypted_sizes:
                    return False
                snapshot = {path: path.read_bytes() for path, _ in files}
            except FileNotFoundError:
                # A file can disappear between discovery and stat/read while
                # sync is running. Inspect a new snapshot on the next poll.
                return False
            if sorted(map(len, snapshot.values())) != encrypted_sizes:
                return False
            ciphertext.update(snapshot)
            return True

        wait_for("ciphertext replica to contain all three published files", 25, capture_replica)
        for name in payloads:
            self.assertFalse((replica.share / name).exists())
        for encrypted_file in ciphertext.values():
            self.assertNotIn(payloads["private.txt"], encrypted_file)
        self.assertNotIn(payloads["nested/资料.bin"], ciphertext.values())
        source.stop()

        reader = self.start_node("reader", command=self.peer_command)
        joined = reader.add("def", owner["rosecret"])
        reader.connect(joined["id"], replica)
        for name, payload in payloads.items():
            path = reader.share / name
            wait_for(f"reader to recover {name} using only F", 25,
                     lambda: path.is_file() and path.read_bytes() == payload)
        reader.stop()
        replica.stop()

        key_file = self.root / "recovery.key"
        key_file.write_text(owner["encryptsecret"])
        key_file.chmod(0o600)
        output = self.root / "recovered"
        command = [*self.command, "decrypt", "--key-file", str(key_file),
                   str(replica.state), str(replica.share), str(output)]
        rejected = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertFalse(output.exists())

        key_file.write_text(owner["rosecret"])
        restored = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=20)
        self.assertEqual(restored.returncode, 0, restored.stderr)
        self.assertEqual({path.relative_to(output).as_posix(): path.read_bytes()
                          for path in output.rglob("*") if path.is_file()}, payloads)
        self.assertEqual({path: path.read_bytes() for path, _ in replica_files()}, ciphertext)
