# SPDX-License-Identifier: MPL-2.0

"""Client-independent synchronization assertions; no client-specific API or state."""
from contextlib import suppress
from contextvars import ContextVar
import hashlib
import sys
import os
from pathlib import Path
import tempfile
import time
from typing import Callable, Protocol


class Endpoint(Protocol):
    role: str
    share: Path

    def alive(self) -> None: ...


test_start = ContextVar("test_start", default=None)


def progress(message):
    start = test_start.get()
    if start is not None:
        print(f"[e2e +{time.monotonic() - start:.3f}s] {message}", file=sys.stderr, flush=True)


def wait_for(description, timeout, check):
    progress(f"WAIT {description} (timeout={timeout}s)")
    deadline = time.monotonic() + timeout
    while not check():
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Timed out waiting for {description}")
        time.sleep(0.1)
    progress(f"READY {description}")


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
    write(reader, reverse, b"reverse direction\n")
    _expect_file(writer, reader, reverse, b"reverse direction\n", timeout)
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


def run_read_only(target: Endpoint, peer: Endpoint, *, reader: str, timeout: float,
                  report_initial: Callable[[bool], None] | None = None):
    """Check that a read-only recipient materializes the owner's exact file."""
    if reader not in {"target", "peer"}:
        raise ValueError("Unknown reader role")
    receiver, owner = (target, peer) if reader == "target" else (peer, target)
    path = "nested/只读.bin"
    payload = bytes(range(256)) * 8193
    _first_delivery(owner, receiver, path, payload, timeout, report_initial)
