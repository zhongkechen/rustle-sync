# SPDX-License-Identifier: MPL-2.0

"""Management worker slot accounting using synthetic request objects."""

from http.server import ThreadingHTTPServer
from threading import BoundedSemaphore
import unittest
from unittest.mock import Mock, patch

from rustle_sync.http_api import ManagementServer


class ManagementWorkerTests(unittest.TestCase):
    def test_management_workers_are_bounded_and_reusable(self):
        server = object.__new__(ManagementServer)
        server._incoming = BoundedSemaphore(2)
        server._tls = None
        server.shutdown_request = Mock()
        requests = [object() for _ in range(4)]
        with (patch.object(ThreadingHTTPServer, "process_request") as dispatch,
              patch.object(ThreadingHTTPServer, "process_request_thread") as worker):
            for request in requests[:3]:
                server.process_request(request, None)
            self.assertEqual(dispatch.call_count, 2)
            server.shutdown_request.assert_called_once_with(requests[2])
            server.process_request_thread(requests[0], None)
            worker.assert_called_once_with(requests[0], None)
            server.process_request(requests[3], None)
            self.assertEqual(dispatch.call_count, 3)
