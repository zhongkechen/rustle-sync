# SPDX-License-Identifier: MPL-2.0

"""Actual signed file transfers of raw Linux basenames (no display conversions)."""

import errno
import os
from tempfile import TemporaryDirectory

from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import observe_for, wait_for
from wait_policy import quiet_window


FILES = {
    b"name-\xfe.bin": b"distinct invalid UTF-8 basename FE",
    b"name-\xff.bin": b"distinct invalid UTF-8 basename FF",
    "name-\ufffd.bin".encode("utf-8"): b"literal Unicode replacement-character control",
}


def write_raw(directory, name, payload):
    with open(os.path.join(os.fsencode(directory), name), "xb") as output:
        output.write(payload)


def exact_files(directory, expected):
    root = os.fsencode(directory)
    names = set(os.listdir(root)) - {b".sync"}
    if names != set(expected):
        return False
    for name, payload in expected.items():
        try:
            with open(os.path.join(root, name), "rb") as source:
                if source.read() != payload:
                    return False
        except FileNotFoundError:
            return False
    return True


class BytePathTransferTests(DaemonTestCase):
    @requires_version("v2", feature="metadata", platforms=("linux",))
    def test_non_utf8_filename_target_sends_and_deletes(self):
        self.check_byte_path_transfer(target_sends=True)

    @requires_version("rustle", feature="metadata", platforms=("linux",))
    def test_non_utf8_filename_target_receives_deletion(self):
        self.check_byte_path_transfer(target_sends=False)

    def check_byte_path_transfer(self, *, target_sends):
        # Probe the actual fixture filesystem with exclusive creation, not a
        # UTF-8 substitute. Unsupported Linux filesystems fail the case.
        with TemporaryDirectory(dir=self.root) as probe:
            try:
                for name, payload in FILES.items():
                    write_raw(probe, name, payload)
            except OSError as error:
                if error.errno not in (errno.EILSEQ, errno.EINVAL, errno.EEXIST):
                    raise
                self.fail("Fixture filesystem cannot represent distinct invalid UTF-8 basenames")
            self.assertTrue(exact_files(probe, FILES),
                            "Fixture filesystem cannot preserve exact basename bytes")

        target = self.start_node("target")
        peer = self.start_node("peer", command=self.peer_command)
        sender, receiver = (target, peer) if target_sends else (peer, target)
        share = sender.add("ab")
        joined = receiver.add("ab", share["read_key"])
        receiver.connect(joined["id"], sender)
        sender.connect(share["id"], receiver)

        for name, payload in FILES.items():
            write_raw(sender.share, name, payload)
        wait_for("all byte-distinct names and contents materialized", 20,
                 lambda: exact_files(receiver.share, FILES))

        remaining = dict(FILES)
        for name in (b"name-\xfe.bin", b"name-\xff.bin"):
            os.unlink(os.path.join(os.fsencode(sender.share), name))
            del remaining[name]
            wait_for("deletion propagates without losing a sibling basename", 20,
                     lambda: exact_files(receiver.share, remaining))

            def unchanged():
                sender.alive()
                receiver.alive()
                self.assertTrue(exact_files(sender.share, remaining))
                self.assertTrue(exact_files(receiver.share, remaining))

            observe_for("deleted name stays absent and distinct sibling contents survive",
                        quiet_window(1), unchanged)
