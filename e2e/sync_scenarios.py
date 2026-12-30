# SPDX-License-Identifier: MPL-2.0

"""Client-independent synchronization assertions; no client-specific API or state."""
from contextlib import suppress
from contextvars import ContextVar
import hashlib
from multiprocessing import current_process
import sys
import os
from pathlib import Path
import tempfile
import time
from typing import Callable, Protocol

from wait_policy import wait_limit


class Endpoint(Protocol):
    role: str
    share: Path

    def alive(self) -> None: ...


test_start = ContextVar("test_start", default=None)


def progress(message):
    start = test_start.get()
    if start is not None:
        process = current_process()
        prefix = "e2e" if process.name == "MainProcess" else process.name
        print(f"[{prefix} +{time.monotonic() - start:.3f}s] {message}", file=sys.stderr, flush=True)


class WaitTimeout(RuntimeError):
    """A readiness predicate did not become true within its deadline."""


def wait_for(description, timeout, check):
    timeout = wait_limit(timeout)
    progress(f"WAIT {description} (timeout={timeout}s)")
    deadline = time.monotonic() + timeout
    while not check():
        if time.monotonic() >= deadline:
            raise WaitTimeout(f"Timed out waiting for {description}")
        time.sleep(0.1)
    progress(f"READY {description}")


def observe_for(description, seconds, check):
    """Check an invariant throughout a quiet window, rather than for readiness."""
    progress(f"OBSERVE {description} (quiet-time={seconds}s)")
    deadline = time.monotonic() + seconds
    while True:
        check()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(remaining, 0.1))


def write(endpoint, name, payload, *, mtime=None):
    destination = endpoint.share / name
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Stage beside the share, so a scanner cannot observe a partial test file.
    with tempfile.NamedTemporaryFile(dir=endpoint.share.parent, delete=False) as output:
        staging = Path(output.name)
        try:
            output.write(payload)
            output.close()
            if mtime is not None:
                os.utime(staging, (mtime, mtime))
            os.replace(staging, destination)
        finally:
            staging.unlink(missing_ok=True)


def _expect_file(receiver, sender, name, payload, timeout):
    expected = hashlib.sha256(payload).digest()

    def received():
        receiver.alive()
        sender.alive()
        with suppress(FileNotFoundError, PermissionError):
            return hashlib.sha256((receiver.share / name).read_bytes()).digest() == expected
        return False

    wait_for(f"{receiver.role} to receive {name} from {sender.role} (SHA-256)", timeout, received)


def _first_delivery(writer, reader, path, payload, timeout, report_initial):
    write(writer, path, payload)
    received = False
    try:
        _expect_file(reader, writer, path, payload, timeout)
        received = True
    finally:
        if report_initial is not None:
            report_initial(received)


def run_read_write(target: Endpoint, peer: Endpoint, *, creator: str, timeout: float,
                   while_offline: Callable[[Endpoint, Callable[[], None]], None] | None = None,
                   report_initial: Callable[[bool], None] | None = None):
    """Both directions: new file, replacement and deletion; optional restart."""
    if creator not in {"target", "peer"}:
        raise ValueError("Unknown creator role")
    writer, reader = (target, peer) if creator == "target" else (peer, target)
    forward, reverse = "nested/跨端.bin", "reverse.txt"
    payload = hashlib.shake_256(b"sync-e2e-multipiece").digest(2 * 1024 * 1024 + 19)
    _first_delivery(writer, reader, forward, payload, timeout, report_initial)
    reverse_payload = hashlib.shake_256(b"sync-e2e-reverse-multipiece").digest(len(payload))
    write(reader, reverse, reverse_payload)
    _expect_file(writer, reader, reverse, reverse_payload, timeout)
    for sender, receiver, path in ((writer, reader, forward), (reader, writer, reverse)):
        new = f"replacement from {sender.role}\n".encode()
        write(sender, path, new)
        _expect_file(receiver, sender, path, new, timeout)
    if while_offline is not None:
        new = b"update while the receiving endpoint was offline\n"
        while_offline(reader, lambda: write(writer, forward, new))
        _expect_file(reader, writer, forward, new, timeout)
    for sender, receiver, path in ((writer, reader, forward), (reader, writer, reverse)):
        (sender.share / path).unlink()

        def deleted():
            sender.alive()
            receiver.alive()
            return not (receiver.share / path).exists()

        wait_for(f"deletion by {sender.role} to reach {receiver.role}", timeout, deleted)


def run_read_only(target: Endpoint, peer: Endpoint, *, reader: str, timeout: float, quiet_time: float = 5,
                  report_initial: Callable[[bool], None] | None = None,
                  rescan_reader: Callable[[], None] | None = None):
    """Check the selected target as either the owner or the read-only client."""
    if reader not in {"target", "peer"}:
        raise ValueError("Unknown reader role")
    receiver, owner = (target, peer) if reader == "target" else (peer, target)
    path = "nested/只读.bin"
    payload = bytes(range(256)) * 8193
    _first_delivery(owner, receiver, path, payload, timeout, report_initial)

    if reader == "peer":
        # With a compliant read-only peer no write is necessarily sent. Check
        # the owner's outbound behavior, not server-side rejection of a write.
        replacement = b"replacement from the target owner\n"
        write(owner, path, replacement)
        _expect_file(receiver, owner, path, replacement, timeout)
        (owner.share / path).unlink()

        def deleted_at_peer():
            owner.alive()
            receiver.alive()
            return not (receiver.share / path).exists()

        wait_for("owner deletion to reach the read-only peer", timeout, deleted_at_peer)
        return

    deleted = "nested/read-only-delete.txt"
    control = "owner-control.txt"
    added = "reader-local-only.txt"
    original_delete = b"owner version that must survive a reader deletion\n"
    original_control = b"owner control before edits\n"
    updated_control = b"owner control after edits\n"
    write(owner, deleted, original_delete)
    write(owner, control, original_control)
    _expect_file(receiver, owner, deleted, original_delete, timeout)
    _expect_file(receiver, owner, control, original_control, timeout)

    write(receiver, added, b"reader-local addition\n")
    write(receiver, path, b"reader-local replacement\n")
    (receiver.share / deleted).unlink()
    if rescan_reader is not None:
        rescan_reader()
    write(owner, control, updated_control)

    def owner_unchanged():
        owner.alive()
        receiver.alive()
        if (owner.share / added).exists():
            raise AssertionError("Read-only addition appeared on the owner")
        for name, expected in ((path, payload), (deleted, original_delete)):
            try:
                actual = (owner.share / name).read_bytes()
            except FileNotFoundError as exc:
                raise AssertionError(f"Read-only deletion reached the owner: {name}") from exc
            if actual != expected:
                raise AssertionError(f"Read-only overwrite reached the owner: {name}")

    def control_arrived():
        owner_unchanged()
        with suppress(FileNotFoundError, PermissionError):
            return (receiver.share / control).read_bytes() == updated_control
        return False

    wait_for("legitimate owner update after read-only edits", timeout, control_arrived)
    deadline = time.monotonic() + quiet_time
    while True:
        owner_unchanged()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(remaining, 0.1))
