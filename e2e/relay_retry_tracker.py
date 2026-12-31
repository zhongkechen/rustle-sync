# SPDX-License-Identifier: MPL-2.0

"""Asymmetric, loopback-only Tracker fixture for the relay retry workflow."""

import socket
import socketserver
import struct
from threading import Event, Lock

from client_adapters import LOOPBACK
from disk_contract import decode, encode


def _peer(peer_id, ports):
    def compact(port):
        return socket.inet_aton(LOOPBACK) + struct.pack("!H", port)

    return {b"p": peer_id, b"a": compact(ports[0]),
            b"la_list": encode([compact(port) for port in ports[1:]])}


class _TrackerHandler(socketserver.StreamRequestHandler):
    def handle(self):
        # The assisting peer may wait for an unsolicited peer announcement
        # instead of polling the Tracker. Keep that stream open.
        try:
            while header := self.rfile.read(4):
                if len(header) != 4:
                    return
                size = struct.unpack("!I", header)[0]
                if size == 0:
                    continue
                if size > 8192:
                    return
                request = decode(self.rfile.read(size))
                if request.get(b"m") == b"get_peers":
                    self.server.reply(self.request, request)
        except (OSError, EOFError):
            return
        finally:
            self.server.forget(self.request)


class RelayRetryTracker(socketserver.ThreadingTCPServer):
    """Tell the source about the target without exposing a usable direct route."""

    daemon_threads = True

    def __init__(self, share, target_reject_port):
        super().__init__((LOOPBACK, 0), _TrackerHandler)
        self._share = share
        self._target_reject_port = target_reject_port
        self._lock = Lock()
        self._source_id = self._source_stream = self._target_id = None
        self._target_seen = False
        self._failed_ports = self._recovered_port = None
        self.registered = Event()
        self.recover = Event()

    def set_target(self, peer_id, failed_ports, recovered_port):
        with self._lock:
            self._target_id = peer_id
            self._failed_ports = tuple(failed_ports)
            self._recovered_port = recovered_port

    @staticmethod
    def _send(stream, share, peers):
        body = encode({b"m": b"peers", b"share": share, b"peers": peers})
        stream.sendall(struct.pack("!I", len(body)) + body)

    def reply(self, stream, request):
        share = request[b"share"]
        peer_id = request[b"peer"]
        with self._lock:
            peers = []
            if share == self._share:
                if self._source_id is None and self._target_id is None:
                    self._source_id = peer_id
                if peer_id == self._source_id:
                    self._source_stream = stream
                    if self._target_seen:
                        peers = [_peer(self._target_id, [self._target_reject_port])]
                elif peer_id == self._target_id and self._source_id:
                    routes = list(self._failed_ports)
                    if self.recover.is_set():
                        routes.insert(0, self._recovered_port)
                    peers = [_peer(self._source_id, routes)]
                    if not self._target_seen:
                        self._target_seen = True
                        if self._source_stream is not None:
                            # A real Tracker pushes new peers to existing
                            # connections. A source that does not poll can now
                            # discover the target and independently use Relay.
                            try:
                                self._send(self._source_stream, share,
                                           [_peer(peer_id, [self._target_reject_port])])
                            except OSError:
                                self._source_stream = None
            self._send(stream, share, peers)
            if share == self._share and peer_id == self._source_id:
                self.registered.set()

    def forget(self, stream):
        with self._lock:
            if stream is self._source_stream:
                self._source_stream = None
