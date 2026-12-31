# SPDX-License-Identifier: MPL-2.0

"""Private full-duplex socket transport for a child with piped stdio."""

from contextlib import contextmanager, suppress
import socket
import subprocess
import threading
import time


_CLEANUP_TIMEOUT = 3
_BUFFER_SIZE = 16 * 1024
_CANCEL_POLL = 0.25


def _shutdown(sock, direction):
    with suppress(OSError):
        sock.shutdown(direction)


def _to_child(sock, destination, cancelled):
    with destination:
        try:
            while not cancelled.is_set():
                try:
                    data = sock.recv(_BUFFER_SIZE)
                except socket.timeout:
                    continue
                if not data:
                    break
                pending = memoryview(data)
                while pending and not cancelled.is_set():
                    size = destination.write(pending)
                    if not size:
                        raise BrokenPipeError("Bridge child closed stdin")
                    pending = pending[size:]
        except OSError:
            cancelled.set()
            _shutdown(sock, socket.SHUT_RDWR)


def _from_child(source, sock, cancelled):
    with source:
        try:
            while not cancelled.is_set() and (data := source.read(_BUFFER_SIZE)):
                # A timed sendall can consume an unknown prefix. Keep the
                # exact unsent suffix across idle intervals instead.
                pending = memoryview(data)
                while pending and not cancelled.is_set():
                    try:
                        size = sock.send(pending)
                    except socket.timeout:
                        continue
                    if not size:
                        raise BrokenPipeError("Bridge socket closed")
                    pending = pending[size:]
        except OSError:
            cancelled.set()
            _shutdown(sock, socket.SHUT_RDWR)
        else:
            _shutdown(sock, socket.SHUT_WR)


@contextmanager
def process_bridge(argv):
    # Windows select() accepts sockets, but not child stdio pipe handles.
    # Use the same socket-backed deadline behavior as ordinary transports.
    local, outgoing = socket.socketpair()
    # The context owns the single worker socket until both forwarding
    # threads finish. A short timeout is an idle cancellation poll, not
    # a transfer deadline. It also works when a shutdown on another
    # endpoint or duplicated handle does not wake blocked socket I/O.
    with local, outgoing:
        outgoing.settimeout(_CANCEL_POLL)
        cancelled = threading.Event()
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        workers = []
        try:
            for target, args in (
                (_to_child, (outgoing, child.stdin, cancelled)),
                (_from_child, (child.stdout, outgoing, cancelled)),
            ):
                worker = threading.Thread(target=target, args=args, daemon=True)
                worker.start()
                workers.append(worker)
            yield local
        finally:
            cancelled.set()
            _shutdown(local, socket.SHUT_RDWR)
            _shutdown(outgoing, socket.SHUT_RDWR)
            # Terminating the direct child wakes its pipe I/O before the
            # forwarding threads join. Inherited pipe handles stay bounded.
            deadline = time.monotonic() + _CLEANUP_TIMEOUT
            if child.poll() is None:
                with suppress(ProcessLookupError):
                    child.kill()
            try:
                child.wait(timeout=max(0, deadline - time.monotonic()))
            finally:
                for worker in workers:
                    worker.join(max(0, deadline - time.monotonic()))
                # If worker startup failed, it never acquired these pipes.
                # Do not close a pipe concurrently with a blocked worker.
                if len(workers) < 1:
                    child.stdin.close()
                if len(workers) < 2:
                    child.stdout.close()
            if any(worker.is_alive() for worker in workers):
                raise TimeoutError("Bridge pipe did not close")
