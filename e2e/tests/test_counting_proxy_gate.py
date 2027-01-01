# SPDX-License-Identifier: MPL-2.0

from contextlib import closing
from pathlib import Path
import socket
from threading import Event, Thread
import sys
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from test_recovery import count_downstream_from


class CountingProxyGateTests(unittest.TestCase):
    def test_holds_both_directions_until_release_and_counts_only_downstream(self):
        release = Event()
        with closing(socket.socket()) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(3)
            proxy, chunks = count_downstream_from(listener.getsockname()[1], release=release)
            thread = Thread(target=proxy.serve_forever, daemon=True)
            thread.start()
            try:
                with socket.create_connection(proxy.server_address, timeout=3) as client:
                    upstream, _ = listener.accept()
                    with upstream:
                        client.settimeout(0.2)
                        upstream.settimeout(0.2)
                        client.sendall(b"request")
                        upstream.sendall(b"response")
                        with self.assertRaises(socket.timeout):
                            upstream.recv(1)
                        with self.assertRaises(socket.timeout):
                            client.recv(1)
                        self.assertEqual(chunks, [])
                        release.set()
                        upstream.settimeout(3)
                        client.settimeout(3)
                        self.assertEqual(upstream.makefile("rb").read(7), b"request")
                        self.assertEqual(client.makefile("rb").read(8), b"response")
                        self.assertEqual(sum(chunks), 8)
            finally:
                release.set()
                proxy.shutdown()
                thread.join()
                proxy.server_close()
