# SPDX-License-Identifier: MPL-2.0

"""Real CLI v2 transfers interrupted by a shared TCP downstream budget."""

from contextlib import closing, contextmanager, suppress
from hashlib import sha1, sha256, shake_256
from select import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import sqlite3
import subprocess
from threading import Lock, Thread

from client_adapters import LOOPBACK, cli_invocation
from cli_helpers import cli_output, wait_for_cli_list
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


class DownstreamBudget:
    """Cap all peer-to-CLI traffic across every connection to one proxy."""

    def __init__(self, limit, before_first=None):
        self.limit = limit
        self.used = 0
        self.before_first = before_first
        self.lock = Lock()

    def forward(self, destination, data):
        with self.lock:
            data = data[:self.limit - self.used]
            if data:
                if self.used == 0 and self.before_first is not None:
                    self.before_first()
                # Reserve before sendall: a reset during a partially
                # completed write must not make those bytes reusable.
                self.used += len(data)
                destination.sendall(data)
            return self.used == self.limit


@contextmanager
def budgeted_peer(peer_port, limit, *, before_first=None):
    budget = DownstreamBudget(limit, before_first)

    class Forwarder(BaseRequestHandler):
        def handle(self):
            with suppress(OSError), socket.create_connection((LOOPBACK, peer_port), timeout=5) as peer:
                self.request.settimeout(10)
                peer.settimeout(10)
                outlets = {self.request: peer, peer: self.request}
                while True:
                    ready, _, _ = select(list(outlets), [], [], 10)
                    if not ready:
                        return
                    for incoming in ready:
                        data = incoming.recv(64 * 1024)
                        if not data:
                            return
                        if incoming is peer:
                            if budget.forward(self.request, data):
                                # Close the connection mid-transfer. Subsequent
                                # connections cannot obtain additional bytes.
                                return
                        else:
                            outlets[incoming].sendall(data)

    with ThreadingTCPServer((LOOPBACK, 0), Forwarder) as server:
        server.daemon_threads = True
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        worker.start()
        try:
            yield server.server_address[1], budget
        finally:
            server.shutdown()
            worker.join()


class CliResumeTests(DaemonTestCase):
    name = "resume.bin"
    payload = shake_256(b"CLI resume traffic fixture").digest(4 * 1024 * 1024)
    piece_length = 32 * 1024  # v2 piece length for this file size.
    first_budget = len(payload) // 2
    second_budget = 3 * len(payload) // 4

    def prepare_sources(self, *, backup=False):
        primary = self.start_node("primary", command=self.peer_command)
        share = primary.add("ab")
        key = share["read_key"]
        write(primary, self.name, self.payload)
        secondary = None
        if backup:
            secondary = self.start_node("backup", command=self.peer_command)
            fid = secondary.add("ab", key)["id"]
            secondary.connect(fid, primary)
            copy = secondary.share / self.name
            # Wait for the assisting peer's genuine replicated bytes. Do
            # not inspect or assume its internal index/cache formats.
            wait_for("backup replicated the primary's signed file", 25,
                     lambda: copy.is_file() and copy.read_bytes() == self.payload)

        def call(port, *args):
            invocation = cli_invocation(
                self.command, "cli", "--peer", f"{LOOPBACK}:{port}", "--key-file", "/dev/stdin",
                *map(str, args))
            result = subprocess.run(invocation, cwd=self.root, input=key, capture_output=True,
                                    text=True, timeout=45)
            for secret in (key, share["key"]):
                self.assertFalse(secret in result.stdout or secret in result.stderr,
                                 "CLI exposed share credentials")
            return result

        for node in (primary, secondary):
            if node is not None:
                wait_for_cli_list("signed fixture visible to CLI", 15, lambda:
                    self.name in cli_output(call(node.peer_port, "list"), polling=True))
        return primary, secondary, call

    def verified_checkpoint(self, output, cache):
        """Read the stopped CLI's durable progress and verify exact piece bytes."""
        databases = list(cache.glob("cli-*.stage.sqlite3"))
        self.assertEqual(len(databases), 1, "expected one CLI progress database")
        with closing(sqlite3.connect(databases[0])) as db:
            rows = db.execute("SELECT path,signature,piece,length FROM partial_stage_progress").fetchall()
        self.assertTrue(rows, "interrupted CLI saved no progress")
        self.assertEqual({path for path, _, _, _ in rows}, {self.name.encode()})
        self.assertEqual(len({signature for _, signature, _, _ in rows}), 1)
        name = sha1(self.name.encode() + b"\0").hexdigest().upper() + ".!sync"
        stage = output / ".sync" / name
        verified = 0
        with stage.open("rb") as file:
            for _, _, piece, length in rows:
                self.assertTrue(0 <= piece < len(self.payload) // self.piece_length)
                if length == self.piece_length:
                    offset = piece * self.piece_length
                    file.seek(offset)
                    self.assertTrue(file.read(length) == self.payload[offset:offset + length],
                                    f"persisted piece {piece} differs from the fixture")
                    verified += length
        self.assertGreaterEqual(verified, len(self.payload) // 3)
        self.assertLess(verified, len(self.payload))
        return verified

    def assert_complete(self, output, cache):
        self.assertEqual(sha256((output / self.name).read_bytes()).digest(),
                         sha256(self.payload).digest())
        self.assertFalse(list((output / ".sync").glob("*.!sync")))
        for database in cache.glob("cli-*.stage.sqlite3"):
            with closing(sqlite3.connect(database)) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM partial_stage_progress").fetchone(), (0,))

    @requires_version("v2", feature="recovery")
    def test_cli_resume_reuses_verified_pieces_across_invocations(self):
        primary, _, call = self.prepare_sources()
        output, cache = self.root / "output", self.root / "cache"
        with budgeted_peer(primary.peer_port, self.first_budget) as (port, first):
            interrupted = call(port, "resume", self.name, output, cache)
            self.assertEqual(interrupted.returncode, 1, "interrupted CLI unexpectedly succeeded")
            self.assertEqual(first.used, first.limit)
        self.assertFalse((output / self.name).exists())
        self.verified_checkpoint(output, cache)
        # The second invocation cannot obtain a whole file even if it
        # reconnects any number of times, so it has to reuse the cache.
        with budgeted_peer(primary.peer_port, self.second_budget) as (port, second):
            cli_output(call(port, "resume", self.name, output, cache))
            self.assertTrue(0 < second.used < len(self.payload))
        self.assert_complete(output, cache)

    @requires_version("v2", feature="recovery")
    def test_cli_resume_fallback_peer_continues_interrupted_transfer(self):
        primary, backup, call = self.prepare_sources(backup=True)
        output, cache = self.root / "output", self.root / "cache"
        observations = []
        with budgeted_peer(primary.peer_port, self.first_budget) as (first_port, first):
            def before_backup():
                observations.append((first.used == first.limit, (output / self.name).exists()))

            with budgeted_peer(backup.peer_port, self.second_budget,
                               before_first=before_backup) as (second_port, second):
                cli_output(call(first_port, "resume", self.name, output, cache,
                                "--fallback-peer", f"{LOOPBACK}:{second_port}"))
                self.assertTrue(0 < second.used < len(self.payload), "backup did not contribute")
            self.assertEqual(first.used, first.limit, "primary was not interrupted by its traffic cap")
        self.assertEqual(observations, [(True, False)],
                         "backup must start after interruption with no live output")
        self.assert_complete(output, cache)
