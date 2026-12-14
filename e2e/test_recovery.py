# SPDX-License-Identifier: MPL-2.0

"""Recovery from an interrupted transfer and from a ciphertext-only replica."""

from contextlib import suppress
from hashlib import sha256, shake_256
from select import select
import socket
from stat import S_ISREG
from socketserver import BaseRequestHandler, ThreadingTCPServer
import subprocess
from threading import Thread

from client_adapters import LOOPBACK
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import progress, wait_for, write


def replica_file_sizes(root):
    """Observe published ciphertext, not private replacement files."""
    sizes = {}
    try:
        for path in root.rglob("*"):
            if path.relative_to(root).parts[0] == ".sync" or path.name.startswith(".rustle-sync-"):
                continue
            info = path.stat()
            if S_ISREG(info.st_mode):
                sizes[path] = info.st_size
    except FileNotFoundError:
        # A rename between enumeration and stat is not a complete observation.
        return None
    return sizes


def matching_ciphertext(root, expected_sizes):
    sizes = replica_file_sizes(root)
    if sizes is None or sorted(sizes.values()) != expected_sizes:
        return None
    try:
        files = {path: path.read_bytes() for path in sizes}
    except FileNotFoundError:
        return None
    if sorted(map(len, files.values())) != expected_sizes:
        return None
    return files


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
    def start_primary(self, name, payload):
        primary = self.start_node("primary", command=self.peer_command)
        write(primary, name, payload)
        return primary, primary.add("ab")["read_key"], primary.stop

    @requires_version("rustle", feature="recovery")
    def test_interrupted_download_resumes_from_backup_without_refetching_verified_data(self):
        backup = self.start_node("backup", command=self.peer_command)
        receiver = self.start_node("receiver", download_limit=2048)
        name = "payload.bin"
        payload = shake_256(b"interrupted sync").digest(16 * 1024 * 1024)
        expected = sha256(payload).digest()
        primary, read_key, stop_primary = self.start_primary(name, payload)
        seeded = backup.add("ab", read_key)
        backup.connect(seeded["id"], primary)
        wait_for("backup to hold the complete signed version", 25,
                 lambda: (backup.share / name).is_file()
                 and sha256((backup.share / name).read_bytes()).digest() == expected)

        joined = receiver.add("ab", read_key)
        receiver.connect(joined["id"], primary)
        route = f"folders/{joined['id']}"

        def download_percent():
            files = receiver.http("GET", f"{route}/files")["files"]
            return next((item["progress"] for item in files if item["path"] == name), 0)

        wait_for("receiver to verify at least 40% of the file", 20, lambda: download_percent() >= 40)
        checkpoint = download_percent()
        self.assertGreaterEqual(checkpoint, 40)
        self.assertLess(checkpoint, 100)
        self.assertFalse((receiver.share / name).exists())
        stop_primary()
        receiver.stop()
        receiver.start(10)
        retained = download_percent()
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
                         lambda: download_percent() == 100 and received.is_file()
                         and sha256(received.read_bytes()).digest() == expected)
            finally:
                receiver.stop()
                proxy.shutdown()
                thread.join()

        # Progress rounds down to a whole percent. Allow protocol framing and
        # metadata on top of that upper bound for the remaining file data.
        transferred = sum(chunks)
        remaining = len(payload) * (100 - retained) // 100
        progress(f"Recovery evidence: checkpoint={checkpoint}%, retained={retained}%, "
                 f"backup downstream={transferred} bytes, "
                 f"remaining payload upper bound={remaining} bytes")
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

        ciphertext = None

        def replica_ready():
            nonlocal ciphertext
            ciphertext = matching_ciphertext(replica.share, encrypted_sizes)
            return ciphertext is not None

        wait_for("ciphertext replica to contain all three files", 25, replica_ready)
        # Publish a new file while the ciphertext endpoint is stopped.
        replica.stop()
        delayed = "nested/offline-update.bin"
        payloads[delayed] = shake_256(b"offline replica update").digest(2 * 1024 * 1024 + 29)
        write(source, delayed, payloads[delayed])
        wait_for("writer to advertise the offline update", 20, lambda: any(
            entry["path"] == delayed
            for entry in source.http("GET", f"folders/{owner['id']}/files")["files"]
        ))
        replica.start(10)
        encrypted_sizes = sorted(len(data) for data in payloads.values())
        wait_for("restarted F endpoint to catch up", 25, replica_ready)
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
        progress("Offline decrypt: reject ciphertext-only key (timeout=20s)")
        rejected = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertFalse(output.exists())

        key_file.write_text(owner["rosecret"])
        progress("Offline decrypt: restore with read-only key (timeout=20s)")
        restored = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=20)
        self.assertEqual(restored.returncode, 0, restored.stderr)
        self.assertEqual({path.relative_to(output).as_posix(): path.read_bytes()
                          for path in output.rglob("*") if path.is_file()}, payloads)
        self.assertEqual(matching_ciphertext(replica.share, encrypted_sizes), ciphertext)
