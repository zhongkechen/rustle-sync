# SPDX-License-Identifier: MPL-2.0

"""F replicas retain verified history for names they cannot materialize."""

import os
import subprocess
import time

from client_adapters import cli_invocation
from disk_contract import data, decode
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


class EncryptedNameLimitTests(DaemonTestCase):
    @requires_version("v2", feature="encrypted-replicas")
    def test_f_replica_isolates_overlong_encrypted_components(self):
        source = self.start_node("name-writer", command=self.peer_command)
        replica = self.start_node("name-replica")
        if os.pathconf(replica.share, "PC_NAME_MAX") != 255:
            self.skipTest("This case exercises the common 255-byte component boundary")
        owner = source.control("share_create", path=str(source.share), force=True,
                               encrypted=True, searchlan=False)
        fid = replica.http("POST", "folders", {"path": str(replica.share),
                           "secret": owner["encryptsecret"], "searchlan": False})["id"]
        route = f"folders/{fid}"
        replica.connect(fid, source)

        # 143 plaintext bytes fit at both levels; 144 do not. The multibyte
        # child has only 48 Unicode characters but exactly 144 UTF-8 bytes.
        good = {"a" * 143: b"root boundary", "nested/" + "b" * 143: b"child boundary"}
        bad = {"c" * 144: b"too long", "nested/" + "界" * 48: b"",
               "d" * 144 + "/small.txt": b"nested under a long parent"}
        for path, payload in {**good, **bad}.items():
            write(source, path, payload)

        def records():
            return [(path, decode(raw), stamp) for path, raw, stamp in
                    data(replica, "SELECT path,entry,stamp FROM files WHERE folder=?", (fid,))]

        def oversized(path):
            return any(len(part) > 255 for part in path.split(b"/"))

        def indexed():
            entries = records()
            errors = [(path, entry, stamp) for path, entry, stamp in entries if oversized(path)]
            healthy = [stamp for path, entry, stamp in entries
                       if not oversized(path) and entry[b"main"][b"type"] == 1
                       and entry[b"main"][b"state"] == 1]
            return (len(errors) == 4 and all(stamp is None and entry[b"main"][b"state"] == 1
                                            for _, entry, stamp in errors)
                    and len(healthy) == 2 and all(stamp is not None for stamp in healthy)
                    and "NAME_MAX=255" in str(replica.http("GET", route)["error"]))

        wait_for("oversized entries retained and boundary files committed", 30, indexed)
        before = {path: entry[b"sig"] for path, entry, stamp in records() if oversized(path)}
        # The impossible live name still receives newer signed history.
        changed = "c" * 144
        time.sleep(1.1)  # Signed versions use whole-second timestamps.
        bad[changed] = b"new version still cannot be stored"
        write(source, changed, bad[changed])
        wait_for("new signed version retained without materialization", 20,
                 lambda: any(oversized(path) and path in before and entry[b"sig"] != before[path]
                             and stamp is None for path, entry, stamp in records()))
        before = {path: entry[b"sig"] for path, entry, stamp in records() if oversized(path)}
        source.stop()
        replica.stop()
        replica.start(10)
        wait_for("incomplete F warning restored without writer", 20,
                 lambda: "NAME_MAX=255" in str(replica.http("GET", route)["error"]))
        self.assertEqual(before, {path: entry[b"sig"] for path, entry, stamp in records() if oversized(path)})
        replica.stop()

        # Recovery must fail atomically while signed live entries are missing.
        # Pipe the disposable recovery key to the CLI rather than storing it
        # in a plaintext test artifact or putting it in the command line.
        output = self.root / "recovered"
        command = cli_invocation(self.command, "decrypt", "--key-file", "/dev/stdin",
                                 str(replica.state), str(replica.share), str(output))
        rejected = subprocess.run(command, input=owner["rosecret"], cwd=self.root,
                                  capture_output=True, text=True, timeout=20)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertFalse(output.exists(), rejected.stderr)

        # Rename the incompatible paths at the source, leaving their signed
        # tombstones in history. An F peer can recover the renamed entries.
        for index, (path, payload) in enumerate(bad.items()):
            old = source.share / path
            new = source.share / f"renamed-{index}.txt"
            old.rename(new)
            good[new.name] = payload
        (source.share / ("d" * 144)).rmdir()
        source.start(10)
        replica.start(10)

        def resolved():
            entries = records()
            return (all(entry[b"main"][b"state"] == 2 for path, entry, _ in entries if oversized(path))
                    and sum(stamp is not None and entry[b"main"][b"state"] == 1
                            and entry[b"main"][b"type"] == 1 for _, entry, stamp in entries) == len(good)
                    and "NAME_MAX" not in str(replica.http("GET", route)["error"]))

        wait_for("renamed entries replicated and oversized tombstones clear conflict", 30, resolved)
        source.stop()
        replica.stop()
        restored = subprocess.run(command, input=owner["rosecret"], cwd=self.root,
                                  capture_output=True, text=True, timeout=20)
        self.assertEqual(restored.returncode, 0, restored.stderr)
        self.assertEqual(good, {path.relative_to(output).as_posix(): path.read_bytes()
                                for path in output.rglob("*") if path.is_file()})
