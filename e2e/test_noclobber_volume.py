# SPDX-License-Identifier: MPL-2.0

"""Exercise safe sync commits on ordinary and hard-link-free volumes."""

import ctypes
import errno
import os
import subprocess
import sys

from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import WaitTimeout, wait_for, write


class NoClobberVolumeTests(DaemonTestCase):
    port_pairs = 4

    def _mount_exfat(self, name):
        image = self.root / f"{name}.dmg"
        mount = self.root / name / "share"
        mount.mkdir(parents=True)
        # Blank writable images use -type UDIF; -format requires an image source.
        subprocess.run(["hdiutil", "create", "-size", "96m", "-fs", "ExFAT",
                        "-volname", "RustleTest", "-type", "UDIF", str(image)],
                       check=True, stdout=subprocess.DEVNULL, timeout=45)
        subprocess.run(["hdiutil", "attach", "-nobrowse", "-mountpoint", str(mount), str(image)],
                       check=True, stdout=subprocess.DEVNULL, timeout=45)
        # Registered before starting the daemon: LIFO cleanup stops the target
        # before detaching the image, including failed test cases.
        self.addCleanup(subprocess.run, ["hdiutil", "detach", str(mount)],
                        check=True, stdout=subprocess.DEVNULL, timeout=45)
        probe = mount / "hardlink-probe"
        probe.write_bytes(b"probe")
        try:
            with self.assertRaises(OSError) as caught:
                os.link(probe, mount / "hardlink-copy")
            self.assertIn(caught.exception.errno, (errno.EPERM, errno.ENOTSUP,
                                                   errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL))
        finally:
            probe.unlink()
        # Check the native volume primitive independently of either daemon.
        # Some filesystem drivers may support neither safe operation.
        probe.write_bytes(b"probe")
        destination = mount / "rename-copy"
        libc = ctypes.CDLL(None, use_errno=True)
        rename = libc.renameatx_np
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rename.restype = ctypes.c_int
        fd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
        try:
            def exclusive_rename():
                return rename(fd, os.fsencode(probe.name), fd, os.fsencode(destination.name), 4)

            supports_exclusive_rename = exclusive_rename() == 0
            if supports_exclusive_rename:
                self.assertEqual(destination.read_bytes(), b"probe")
                probe.write_bytes(b"local edit")
                self.assertNotEqual(exclusive_rename(), 0)
                self.assertEqual(ctypes.get_errno(), errno.EEXIST)
                self.assertEqual(destination.read_bytes(), b"probe")
                self.assertEqual(probe.read_bytes(), b"local edit")
                probe.unlink()
                destination.unlink()
            else:
                self.assertIn(ctypes.get_errno(), (errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP,
                                                    errno.ENOSYS, errno.EPERM))
                self.assertFalse(destination.exists())
                self.assertEqual(probe.read_bytes(), b"probe")
                probe.unlink()
        finally:
            os.close(fd)
        return mount, supports_exclusive_rename

    def _check_volume(self, label, *, exfat=False):
        target_name = f"{label}-target"
        supports_exclusive_rename = True
        if exfat:
            mount, supports_exclusive_rename = self._mount_exfat(target_name)
        target = self.start_node(target_name)
        if exfat:
            self.assertEqual(target.share, mount)
        peer = self.start_node(f"{label}-peer", command=self.peer_command)
        source = peer.add("ab")
        fid = target.add("ab", source["read_key"])["id"]
        route = f"folders/{fid}"
        target.http("PATCH", route + "/prefs", {"deletetotrash": True})
        target.connect(fid, peer)

        expected = {"new.bin": b"new payload" * 4096,
                    "empty.bin": b"",
                    "nested/file.bin": b"nested file"}
        for name, payload in expected.items():
            write(peer, name, payload)
        if not supports_exclusive_rename:
            # Refuse rather than copy partial contents or overwrite a local
            # file if the driver provides neither atomic primitive.
            try:
                wait_for(f"{label}: clear unsupported-volume error", 25, lambda:
                         "cannot safely install a file without overwriting" in
                         str(target.http("GET", route)["error"]).lower())
            except WaitTimeout:
                # Report the actual API error and deferred file failures, not
                # the complete daemon log (which can include unrelated data).
                deferred = [line for line in target.log.read_text(errors="replace").splitlines()
                            if "File update deferred:" in line][-5:]
                self.fail(f"{label}: expected unsupported-volume error; "
                          f"folder error={target.http('GET', route)['error']!r}; "
                          f"deferred failures={deferred!r}")
            target.stop()
            self.assertFalse((target.share / "new.bin").exists())
            self.assertFalse((target.share / "empty.bin").exists())
            self.assertFalse((target.share / "nested" / "file.bin").exists())
            self.assertEqual(list(target.share.rglob(".rustle-sync-*.tmp")), [])
            self.assertEqual((peer.share / "new.bin").read_bytes(), expected["new.bin"])
            peer.stop()
            return

        def present(name, payload):
            path = target.share / name
            return path.is_file() and path.read_bytes() == payload
        wait_for(f"{label}: new, empty and nested files", 30,
                 lambda: all(present(name, payload) for name, payload in expected.items()))
        # Replacement also exercises archive publication without hard links.
        previous = expected["new.bin"]
        expected["new.bin"] = b"replacement" * 1000
        write(peer, "new.bin", expected["new.bin"])
        wait_for(f"{label}: replacement", 30,
                 lambda: present("new.bin", expected["new.bin"]))
        wait_for(f"{label}: version archived", 20,
                 lambda: bool(target.http("GET", route + "/archive")["versions"]))
        self.assertTrue(any(path.is_file() and path.read_bytes() == previous
                            for path in (target.share / ".sync" / "Archive").rglob("*")
                            if path.name == "new.bin"))

        target.stop()
        target.start(10)
        target.http("POST", route + "/rescan")
        wait_for(f"{label}: contents persist after restart", 20,
                 lambda: all(present(name, payload) for name, payload in expected.items()))
        # Enable selective sync for new data. Complete placeholders must also
        # use the same no-clobber primitive on volumes without hard links.
        target.http("PATCH", route, {"synclevel": 1})
        target.http("PATCH", route + "/prefs", {"placeholders": True})
        self.assertTrue(target.http("GET", route)["selectivesync"])
        payload = b"only download on selection"
        write(peer, "selected.bin", payload)
        marker = target.share / "selected.bin.rsls"
        wait_for(f"{label}: placeholder", 25, marker.is_file)
        self.assertFalse((target.share / "selected.bin").exists())
        files_route = route + "/files"
        row = next(row for row in target.http("GET", files_route)["files"]
                   if row["path"] == "selected.bin")
        target.http("PATCH", f"{files_route}/{row['id']}", {"download": True})
        wait_for(f"{label}: selected download", 25,
                 lambda: present("selected.bin", payload))
        wait_for(f"{label}: downloaded marker removed", 15, lambda: not marker.exists())
        target.stop()
        self.assertEqual(list(target.share.glob(".rustle-sync-*")), [])
        self.assertEqual(list((target.share / "nested").glob(".rustle-sync-*")), [])
        peer.stop()

    @requires_version("rustle", feature="sync")
    def test_no_clobber_on_local_and_exfat_volumes(self):
        self._check_volume("local")
        if sys.platform == "darwin":
            self._check_volume("exfat", exfat=True)
