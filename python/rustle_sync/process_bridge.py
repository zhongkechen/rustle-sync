# SPDX-License-Identifier: MPL-2.0

"""Private full-duplex socket transport for a child with piped stdio."""

from contextlib import contextmanager, suppress
import socket
import subprocess
import threading
import time


_CLEANUP_TIMEOUT = 3
_BUFFER_SIZE = 16 * 1024


def _shutdown(sock, direction):
    with suppress(OSError):
        sock.shutdown(direction)


def _to_child(sock, destination):
    with sock, destination:
        try:
            while data := sock.recv(_BUFFER_SIZE):
                pending = memoryview(data)
                while pending:
                    size = destination.write(pending)
                    if not size:
                        raise BrokenPipeError("Bridge child closed stdin")
                    pending = pending[size:]
        except OSError:
            _shutdown(sock, socket.SHUT_RDWR)


def _from_child(source, sock):
    with source, sock:
        try:
            while data := source.read(_BUFFER_SIZE):
                sock.sendall(data)
        except OSError:
            _shutdown(sock, socket.SHUT_RDWR)
        else:
            _shutdown(sock, socket.SHUT_WR)


@contextmanager
def process_bridge(argv):
    # Windows select() accepts sockets, but not child stdio pipe handles.
    # Use the same socket-backed deadline behavior as ordinary transports.
    local, outgoing = socket.socketpair()
    # Retain a separate control handle to the worker endpoint. Workers may
    # close their own duplicates independently, including on early child EOF.
    with local, outgoing, outgoing.dup() as incoming, outgoing.dup() as control:
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        workers = []
        try:
            for target, args in (
                (_to_child, (outgoing, child.stdin)),
                (_from_child, (child.stdout, incoming)),
            ):
                worker = threading.Thread(target=target, args=args, daemon=True)
                worker.start()
                workers.append(worker)
            yield local
        finally:
            _shutdown(local, socket.SHUT_RDWR)
            # Shut down the worker endpoint itself as well as the application
            # endpoint. Do not rely on a peer-side shutdown to interrupt a
            # recv/send already blocked on a duplicated socket (notably on
            # macOS). The control handle stays open until the workers join.
            _shutdown(control, socket.SHUT_RDWR)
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
