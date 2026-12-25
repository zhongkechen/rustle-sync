# SPDX-License-Identifier: MPL-2.0

"""Case, Unicode and reserved-name behavior against the destination volume."""

import os
from pathlib import Path
import unicodedata

from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


def listed_names(directory):
    return {os.fsencode(entry.name) for entry in os.scandir(directory)}


def destination_behavior(directory):
    probe = Path(directory) / ".rustle-sync-e2e-volume"
    probe.mkdir()
    try:
        (probe / "Aa").write_bytes(b"case")
        listed = listed_names(probe)
        case_insensitive = (probe / "aa").exists() and b"aa" not in listed
        nfc = unicodedata.normalize("NFC", "café")
        nfd = unicodedata.normalize("NFD", "café")
        unicode_normalizing = False
        if nfc != nfd:
            (probe / nfc).write_bytes(b"unicode")
            listed = listed_names(probe)
            unicode_normalizing = (probe / nfd).exists() and os.fsencode(nfd) not in listed
        return case_insensitive, unicode_normalizing
    finally:
        for entry in os.scandir(probe):
            Path(entry.path).unlink()
        probe.rmdir()


class VolumeNameWorkflowTests(DaemonTestCase):
    @requires_version("v2", feature="sync")
    def test_case_only_rename_converges_after_rescan_and_restart(self):
        owner = self.start_node("rename-owner")
        peer = self.start_node("rename-peer", command=self.peer_command)
        share = owner.add("ab")
        peer.add("ab", share["key"])
        owner.connect(share["id"], peer)
        write(owner, "foo.txt", b"rename-payload")
        wait_for("peer receives original name", 20, lambda: (peer.share / "foo.txt").is_file())
        (owner.share / "foo.txt").rename(owner.share / "Foo.txt")
        owner.http("POST", f"folders/{share['id']}/rescan")
        wait_for("peer converges to renamed spelling", 25, lambda: (
            (peer.share / "Foo.txt").is_file()
            and (peer.share / "Foo.txt").read_bytes() == b"rename-payload"
            and listed_names(peer.share) & {b"foo.txt", b"Foo.txt"} == {b"Foo.txt"}
        ))
        peer.stop()
        peer.start(10)
        wait_for("renamed file survives peer restart", 20, lambda: (
            (peer.share / "Foo.txt").is_file()
            and (peer.share / "Foo.txt").read_bytes() == b"rename-payload"
        ))
        (owner.share / "Foo.txt").rename(owner.share / "foo.txt")
        owner.http("POST", f"folders/{share['id']}/rescan")
        wait_for("reverse case-only rename converges", 25, lambda: (
            (peer.share / "foo.txt").is_file()
            and (peer.share / "foo.txt").read_bytes() == b"rename-payload"
            and listed_names(peer.share) & {b"foo.txt", b"Foo.txt"} == {b"foo.txt"}
        ))

    @requires_version("v2", feature="sync")
    def test_volume_equivalent_names_follow_destination_behavior(self):
        owner = self.start_node("equiv-owner")
        peer = self.start_node("equiv-peer", command=self.peer_command)
        share = owner.add("ab")
        peer.add("ab", share["key"])
        owner.connect(share["id"], peer)
        case_insensitive, unicode_normalizing = destination_behavior(owner.share)
        if case_insensitive:
            (owner.share / ".sync").mkdir(exist_ok=True)
            (owner.share / ".sync" / "IgnoreList").write_bytes(b"# keep\n")
            write(owner, "Readme.md", b"only-one-spelling")
            wait_for("single equivalent name reaches peer", 20, lambda: (
                (peer.share / "Readme.md").is_file()
                and (peer.share / "Readme.md").read_bytes() == b"only-one-spelling"
            ))
            self.assertEqual(listed_names(owner.share) & {b"README.md", b"Readme.md"}, {b"Readme.md"})
            self.assertTrue((owner.share / ".sync").is_dir())
            self.assertEqual((owner.share / ".sync" / "IgnoreList").read_bytes(), b"# keep\n")
            return
        write(owner, "README.md", b"upper-bytes")
        write(owner, "Readme.md", b"mixed-bytes")
        wait_for("distinct case-sensitive names reach peer", 20, lambda: (
            (peer.share / "README.md").is_file()
            and (peer.share / "Readme.md").is_file()
            and (peer.share / "README.md").read_bytes() == b"upper-bytes"
            and (peer.share / "Readme.md").read_bytes() == b"mixed-bytes"
        ))
        nfc = unicodedata.normalize("NFC", "café.txt")
        nfd = unicodedata.normalize("NFD", "café.txt")
        if nfc != nfd and not unicode_normalizing:
            (owner.share / nfc).write_bytes(b"nfc-bytes")
            (owner.share / nfd).write_bytes(b"nfd-bytes")
            wait_for("distinct Unicode spellings reach peer", 20, lambda: (
                (peer.share / nfc).is_file()
                and (peer.share / nfd).is_file()
                and (peer.share / nfc).read_bytes() == b"nfc-bytes"
                and (peer.share / nfd).read_bytes() == b"nfd-bytes"
            ))
