# SPDX-License-Identifier: MPL-2.0

"""Verify passive assisting-peer discovery and the asymmetric route fixture."""

from pathlib import Path
import socket
import struct
import sys
from threading import Thread
from unittest import TestCase
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from client_adapters import LOOPBACK
    from disk_contract import decode, encode
    from relay_retry_tracker import RelayRetryTracker


class RelayRetryTrackerTests(TestCase):
    def receive(self, reader):
        size = struct.unpack("!I", reader.read(4))[0]
        return decode(reader.read(size))

    def request(self, stream, reader, peer, share):
        body = encode({b"m": b"get_peers", b"peer": peer, b"share": share})
        stream.sendall(struct.pack("!I", len(body)) + body)
        return self.receive(reader)

    def connect(self, server):
        stream = socket.create_connection(server.server_address, timeout=2)
        self.addCleanup(stream.close)
        reader = stream.makefile("rb")
        self.addCleanup(reader.close)
        return stream, reader

    def check_routes(self, reply, peer, ports, share):
        self.assertEqual(reply[b"m"], b"peers")
        self.assertEqual(reply[b"share"], share)
        self.assertEqual(len(reply[b"peers"]), 1)
        record = reply[b"peers"][0]
        self.assertEqual(record[b"p"], peer)
        compact = [record[b"a"], *decode(record[b"la_list"])]
        endpoints = [(socket.inet_ntoa(value[:4]), struct.unpack("!H", value[4:])[0])
                     for value in compact]
        self.assertEqual(endpoints, [(LOOPBACK, port) for port in ports])

    def test_passive_source_discovery_does_not_expose_a_direct_target_route(self):
        share, source_id, target_id = b"s" * 20, b"a" * 20, b"b" * 20
        rejected_target, failed, recovered = 23001, (23002, 23003), 23004
        tracker = RelayRetryTracker(share, rejected_target)
        self.addCleanup(tracker.server_close)
        Thread(target=tracker.serve_forever, daemon=True).start()
        self.addCleanup(tracker.shutdown)
        source, source_reader = self.connect(tracker)
        self.assertEqual(self.request(source, source_reader, source_id, share)[b"peers"], [])
        self.assertTrue(tracker.registered.wait(2))

        tracker.set_target(target_id, failed, recovered)
        target, target_reader = self.connect(tracker)
        self.check_routes(self.request(target, target_reader, target_id, share),
                          source_id, failed, share)
        # A passive source never makes a second request to trigger this reply.
        self.check_routes(self.receive(source_reader), target_id, [rejected_target], share)

        self.check_routes(self.request(target, target_reader, target_id, share),
                          source_id, failed, share)
        self.check_routes(self.request(source, source_reader, source_id, share),
                          target_id, [rejected_target], share)

        tracker.recover.set()
        self.check_routes(self.request(target, target_reader, target_id, share),
                          source_id, [recovered, *failed], share)
        self.check_routes(self.request(source, source_reader, source_id, share),
                          target_id, [rejected_target], share)
