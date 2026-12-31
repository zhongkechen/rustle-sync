# SPDX-License-Identifier: MPL-2.0

"""Unit, integration, HTTP API, Hub tests for G/H (SHA-256) shares."""

import base64
import hashlib
import json
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from rustle_sync import Client
from rustle_sync.codec import encode, sha, sha256
from rustle_sync.daemon import Node
from rustle_sync.filedata import piece_metadata
from rustle_sync.http_api import ManagementServer
from rustle_sync.hub import HubServer
from rustle_sync.lan import build_ping, parse_ping
from rustle_sync.pieces import validate_metadata
from rustle_sync.protocol import StandardKey
from rustle_sync.store import Store
from rustle_sync.tree import Tree


def wait_until(predicate, timeout=15.0, interval=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class GHKeyAndCryptoTests(unittest.TestCase):
    def test_gh_key_generation_derivation_and_signing(self):
        g_key = StandardKey.generate(version=4)
        self.assertEqual(g_key.kind, "G")
        self.assertEqual(len(g_key.key), 53)
        self.assertTrue(g_key.v4)
        self.assertEqual(g_key.version, 4)
        self.assertFalse(g_key.encrypted)
        self.assertFalse(g_key.is_ciphertext_only)
        self.assertEqual(g_key.digest_size, 32)
        self.assertTrue(g_key.sign_raw)
        self.assertIsNotNone(g_key.signer)
        self.assertEqual(len(g_key.public), 32)
        self.assertEqual(len(g_key.password), 32)
        self.assertEqual(len(g_key.share), 32)
        self.assertEqual(g_key.password, sha256(g_key.public))
        self.assertEqual(g_key.share, sha256(g_key.password))
        self.assertIsNone(g_key.encrypt_key)

        h_str = g_key.read_key
        self.assertEqual(len(h_str), 53)
        self.assertTrue(h_str.startswith("H"))
        h_key = StandardKey(h_str)
        self.assertEqual(h_key.kind, "H")
        self.assertTrue(h_key.v4)
        self.assertEqual(h_key.version, 4)
        self.assertIsNone(h_key.signer)
        self.assertEqual(h_key.password, g_key.password)
        self.assertEqual(h_key.share, g_key.share)
        self.assertEqual(h_key.read_key, h_str)
        self.assertTrue(h_key.verify_public(g_key.public))
        self.assertFalse(h_key.verify_public(bytes(32)))

        # Raw-byte Ed25519 manifest signing (NOT SHA-256 digest signing)
        main = {
            b"path": [b"note.txt"], b"type": 1, b"state": 1, b"size": 0,
            b"perm": 0o644, b"mtime": 1700000000, b"time": 1700000000, b"otime": 1,
            b"owner": bytes(20), b"write_times": 1,
        }
        sig = g_key.sign_manifest(main)
        self.assertEqual(sig, g_key.signer.sign(encode(main)))
        verifier = Ed25519PublicKey.from_public_bytes(g_key.public)
        h_key.verify_manifest(verifier, sig, main)
        with self.assertRaises(InvalidSignature):
            verifier.verify(sig, sha256(encode(main)))

    def test_invalid_gh_keys_and_generate_args(self):
        with self.assertRaises(ValueError):
            StandardKey("G" + "A" * 32)
        with self.assertRaises(ValueError):
            StandardKey("H" + "A" * 53)
        with self.assertRaises(ValueError):
            StandardKey.generate(encrypted=True, version=4)
        with self.assertRaises(ValueError):
            StandardKey.generate(version=99)

    def test_gh_tree_availability_metadata_and_lan_ping(self):
        g_key = StandardKey.generate(version=4)
        verifier = Ed25519PublicKey.from_public_bytes(g_key.public)

        empty = Tree({}, hash_fn=sha256, digest_size=32)
        self.assertEqual(empty.root, bytes(32))
        self.assertEqual(empty.availability(), (sha256(b""), b""))

        data = b"rustle-sync-sha256-payload-" * 3000
        info = piece_metadata(lambda o, s: data[o:o + s], len(data), 32768, hash_fn=sha256)
        count = (len(data) + 32767) // 32768
        self.assertEqual(len(info[b"pieces"]), 32 * count)
        self.assertEqual(len(info[b"rp"]), 4 * count)
        main = {
            b"path": [b"sub", b"blob.bin"], b"type": 1, b"state": 1, b"size": len(data),
            b"hash": sha256(info[b"pieces"]), b"npieces": count,
            b"perm": 0o644, b"mtime": 1700000001, b"time": 1700000001, b"otime": 1,
            b"owner": b"\x11" * 20, b"write_times": 1,
        }
        validate_metadata(main, info, hash_fn=sha256, digest_size=32)
        with self.assertRaises(ValueError):
            validate_metadata(main, info, hash_fn=sha, digest_size=20)

        entry = {b"main": main, b"sig": g_key.sign_manifest(main), b"have": count}
        tree = Tree({(b"sub", b"blob.bin"): entry}, hash_fn=sha256, digest_size=32)
        self.assertEqual(len(tree.root), 32)
        tree.verify(verifier, tree.root, sign_raw=True)
        with self.assertRaises(InvalidSignature):
            tree.verify(verifier, tree.root, sign_raw=False)

        avail_hash, bits = tree.availability()
        self.assertEqual(len(avail_hash), 32)
        self.assertEqual(bits, b"\x01")

        # LAN ping accepts both 20-byte A/B and 32-byte G/H share IDs together
        a_key = StandardKey.generate(version=2)
        packet = build_ping(b"\x22" * 20, 44444, [a_key.share, g_key.share])
        parsed = parse_ping(packet, b"\x33" * 20)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed, (b"\x22" * 20, 44444, [a_key.share, g_key.share]))


class GHShareIntegrationTests(unittest.TestCase):
    def _start_node(self, root, name, **extra):
        store = Store(root / f"{name}.store")
        cfg = {
            "device_name": name,
            "listening_address": "127.0.0.1",
            "listening_port": 0,
            "folder_rescan_interval": 0.2,
            "enable_utp": False,
            **extra,
        }
        node = Node(store, cfg)
        node.start()
        return store, node

    def test_client_list_pull_resume_publish_delete_with_g_and_h(self):
        key_g = StandardKey.generate(version=4)
        key_h = StandardKey(key_g.read_key)
        large_v2 = os.urandom(1150 * 1024)

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv_dir = root / "server"
            srv_dir.mkdir()
            (srv_dir / "small.txt").write_bytes(b"v3 small sha256")
            (srv_dir / "zero.txt").write_bytes(b"")
            (srv_dir / "sub").mkdir()
            (srv_dir / "sub" / "large.bin").write_bytes(large_v2)
            os.symlink("../small.txt", srv_dir / "sub" / "ptr.txt")

            store, node = self._start_node(root, "cli-srv")
            try:
                node.add_folder(str(srv_dir), key_g, searchlan=False, force=True)
                self.assertTrue(wait_until(
                    lambda: len(next(iter(node.folders.values())).records) >= 5,
                    timeout=10,
                ))

                ro = Client("127.0.0.1", node.peer_port, key_h.key)
                files = ro.list_files()
                self.assertEqual([f.path for f in files], ["small.txt", "sub/large.bin", "zero.txt"])
                entries = ro.list_entries(include_deleted=True)
                self.assertIn("sub/ptr.txt", [e.path for e in entries])

                # Pull with H key (small v3 + >1 MiB v2 + empty + symlink)
                pull_out = root / "pulled"
                self.assertEqual(ro.pull(pull_out), 3)
                self.assertEqual((pull_out / "small.txt").read_bytes(), b"v3 small sha256")
                self.assertEqual((pull_out / "zero.txt").read_bytes(), b"")
                self.assertEqual((pull_out / "sub" / "large.bin").read_bytes(), large_v2)
                self.assertEqual(os.readlink(pull_out / "sub" / "ptr.txt"), "../small.txt")

                # Resume streaming v2 with H key
                res_out, res_cache = root / "resumed", root / "cache"
                resumed = ro.resume("sub/large.bin", res_out, res_cache)
                self.assertEqual(resumed.read_bytes(), large_v2)

                # H key rejects publish and delete
                src_file = root / "pub.txt"
                src_file.write_bytes(b"published via G")
                with self.assertRaises(ValueError):
                    ro.publish(src_file)
                with self.assertRaises(ValueError):
                    ro.delete("small.txt")

                # G key publishes small file, >1 MiB file, directory, replace, and recursive delete
                rw = Client("127.0.0.1", node.peer_port, key_g.key)
                self.assertTrue(rw.publish(src_file, remote_path="added/pub.txt"))
                self.assertTrue(wait_until(
                    lambda: (srv_dir / "added" / "pub.txt").is_file()
                    and (srv_dir / "added" / "pub.txt").read_bytes() == b"published via G",
                    timeout=10,
                ))

                src_file.write_bytes(b"replaced via G")
                self.assertTrue(rw.publish(src_file, remote_path="added/pub.txt", replace=True))
                self.assertTrue(wait_until(
                    lambda: (srv_dir / "added" / "pub.txt").read_bytes() == b"replaced via G",
                    timeout=10,
                ))

                pub_dir = root / "pkg"
                pub_dir.mkdir()
                (pub_dir / "a.txt").write_bytes(b"dir file a")
                (pub_dir / "big2.bin").write_bytes(b"Z" * (1100 * 1024))
                self.assertGreaterEqual(rw.publish(pub_dir), 3)
                self.assertTrue(wait_until(
                    lambda: (srv_dir / "pkg" / "big2.bin").is_file()
                    and (srv_dir / "pkg" / "big2.bin").read_bytes() == b"Z" * (1100 * 1024),
                    timeout=15,
                ))

                self.assertGreaterEqual(rw.delete("pkg", recursive=True), 3)
                self.assertTrue(wait_until(lambda: not (srv_dir / "pkg").exists(), timeout=10))
            finally:
                node.close()
                store.close()

    def test_gh_hub_tracker_relay_and_compressed_tunnel(self):
        key_g = StandardKey.generate(version=4)
        key_h = StandardKey(key_g.read_key)
        compressible = b"SHA256-G-H-COMPRESSED-TUNNEL-BLOCK-" * 4000  # ~140 KiB

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            dir_g, dir_h = root / "hub_g", root / "hub_h"
            dir_g.mkdir()
            dir_h.mkdir()
            (dir_g / "report.txt").write_bytes(compressible)

            hub = HubServer(
                tracker_address=("127.0.0.1", 0),
                relay_address=("127.0.0.1", 0),
                conf_address=("127.0.0.1", 0),
                public_host="127.0.0.1",
            )
            hub.start()
            s1 = s2 = n1 = n2 = None
            try:
                conf_url = f"http://127.0.0.1:{hub.conf.port}/sync.conf"
                common = {
                    "sync_conf_url": conf_url,
                    "tunnel_protocols": "tcp;relay",
                    "tunnel_compress_stream": True,
                    "tunnel_compress_delay_size": 1024,
                    "tunnel_compress_delay_time": 1000,
                }
                s1, n1 = self._start_node(root, "hub-g", **common)
                s2, n2 = self._start_node(root, "hub-h", **common)
                n1.add_folder(str(dir_g), key_g, searchlan=False, usetracker=True, relay=True, force=True)
                n2.add_folder(str(dir_h), key_h, searchlan=False, usetracker=True, relay=True)

                self.assertTrue(wait_until(
                    lambda: (dir_h / "report.txt").is_file()
                    and (dir_h / "report.txt").read_bytes() == compressible,
                    timeout=15,
                ))
                # Verify Tracker received the full 32-byte U_v4 share ID and 0x06 compression ran
                shares_seen = {req.get(b"share") for req in hub.tracker.received_requests}
                self.assertIn(key_g.share, shares_seen)
                self.assertTrue(wait_until(
                    lambda: (
                        n1.compression_stats["tx_frames"] + n1.compression_stats["rx_frames"]
                        + n2.compression_stats["tx_frames"] + n2.compression_stats["rx_frames"]
                    ) > 0,
                    timeout=5,
                ))
            finally:
                if n2 is not None:
                    n2.close()
                if s2 is not None:
                    s2.close()
                if n1 is not None:
                    n1.close()
                if s1 is not None:
                    s1.close()
                hub.close()

    def test_gh_http_api_secret_folders_archive_and_selective(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            dir_g1, dir_g2, dir_h = root / "api_g1", root / "api_g2", root / "api_h"
            for d in (dir_g1, dir_g2, dir_h):
                d.mkdir()
            (dir_g1 / "alpha.txt").write_bytes(b"v1-alpha-sha256")
            (dir_g1 / "beta.txt").write_bytes(b"v1-beta-sha256")

            s1, n1 = self._start_node(root, "api-g1")
            s2, n2 = self._start_node(root, "api-g2")
            s3, n3 = self._start_node(root, "api-h")
            http_port = free_port()
            server = ManagementServer(("127.0.0.1", http_port), n2, {
                "api_key": "tok-gh", "login": "fixture", "password": "local-gh-password",
            })
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{http_port}"

            def api(method, path, payload=None):
                body = json.dumps(payload).encode() if payload is not None else None
                headers = {"X-Api-Key": "tok-gh"}
                if body is not None:
                    headers["Content-Type"] = "application/json"
                req = Request(base + path, data=body, headers=headers, method=method)
                with urlopen(req, timeout=5) as resp:
                    return json.loads(resp.read().decode())

            try:
                # 1. REST POST /api/v2/secret with version=4 and type=G
                sec_v4 = api("POST", "/api/v2/secret", {"version": 4})["data"]
                self.assertEqual(sec_v4["type"], "G")
                self.assertEqual(len(sec_v4["secret"]), 53)
                self.assertTrue(sec_v4["secret"].startswith("G"))
                self.assertEqual(len(sec_v4["rosecret"]), 53)
                self.assertTrue(sec_v4["rosecret"].startswith("H"))
                self.assertNotIn("encryptsecret", sec_v4)

                sec_by_type = api("POST", "/api/v2/secret", {"type": "G"})["data"]
                self.assertEqual(sec_by_type["type"], "G")

                # Derive H from G via /api/v2/secret
                derived = api("POST", "/api/v2/secret", {"secret": sec_v4["secret"]})["data"]
                self.assertEqual(derived["rosecret"], sec_v4["rosecret"])

                # Legacy /gui/ token + action=secret&type=4
                basic = "Basic " + base64.b64encode(b"fixture:local-gh-password").decode("ascii")
                request = Request(base + "/gui/token.html", headers={"Authorization": basic})
                with urlopen(request, timeout=5) as resp:
                    cookie = resp.headers.get("Set-Cookie", "").split(";", 1)[0]
                    html = resp.read().decode()
                token = html.split(">")[2].split("<")[0]
                with urlopen(
                    Request(base + "/gui/?" + urlencode({"token": token, "action": "secret", "type": "4"}),
                            headers={"Cookie": cookie, "Authorization": basic}),
                    timeout=5,
                ) as resp:
                    legacy_sec = json.loads(resp.read().decode())["value"]
                self.assertEqual(legacy_sec["type"], "G")
                self.assertTrue(legacy_sec["secret"].startswith("G"))
                self.assertTrue(legacy_sec["rosecret"].startswith("H"))

                # 2. Add G folder on G1, G folder on G2 via REST API, selective H folder on H
                key_g = StandardKey(sec_v4["secret"])
                key_h = StandardKey(sec_v4["rosecret"])
                n1.add_folder(str(dir_g1), key_g, searchlan=False, force=True)

                created_g2 = api("POST", "/api/v2/folders", {
                    "path": str(dir_g2), "secret": sec_v4["secret"],
                    "known_hosts": [f"127.0.0.1:{n1.peer_port}"], "searchlan": False,
                })["data"]
                self.assertEqual(created_g2["secrettype"], "G")
                self.assertTrue(created_g2["iswritable"])
                self.assertFalse(created_g2["encrypted"])
                fid_g2 = created_g2["id"]

                f_h = n3.add_folder(
                    str(dir_h), key_h, hosts=[f"127.0.0.1:{n1.peer_port}"],
                    searchlan=False, selective=True,
                )
                self.assertTrue(wait_until(
                    lambda: (dir_g2 / "alpha.txt").is_file()
                    and (dir_g2 / "alpha.txt").read_bytes() == b"v1-alpha-sha256"
                    and (dir_g2 / "beta.txt").is_file()
                    and (dir_g2 / "beta.txt").read_bytes() == b"v1-beta-sha256",
                    timeout=10,
                ))
                self.assertTrue(wait_until(lambda: len(f_h.records) >= 2, timeout=10))
                self.assertFalse((dir_h / "alpha.txt").exists())

                # Selective download alpha.txt on H
                n3.select_file(f_h.config.id, "alpha.txt", True)
                self.assertTrue(wait_until(
                    lambda: (dir_h / "alpha.txt").is_file()
                    and (dir_h / "alpha.txt").read_bytes() == b"v1-alpha-sha256",
                    timeout=10,
                ))
                self.assertFalse((dir_h / "beta.txt").exists())

                # 3. Publish exactly one replacement on G1. Stage outside the
                # watched share: writing in place can expose an empty file
                # between truncate and write, a legitimate additional version.
                archive_url = f"/api/v2/folders/{fid_g2}/archive?path=alpha.txt"
                self.assertEqual(api("GET", archive_url)["data"]["versions"], [])
                staged = root / "alpha-v2.staged"
                staged.write_bytes(b"v2-alpha-sha256")
                staged.replace(dir_g1 / "alpha.txt")
                n1.rescan()
                self.assertTrue(wait_until(
                    lambda: (dir_g2 / "alpha.txt").read_bytes() == b"v2-alpha-sha256",
                    timeout=10,
                ))
                arch = api("GET", archive_url)["data"]["versions"]
                self.assertEqual(len(arch), 1)
                expected_hash = sha256(sha256(b"v1-alpha-sha256"))
                self.assertEqual(base64.b64decode(arch[0]["hash"]), expected_hash)

                # Legacy /gui/?action=getarchivefilepath with 32-byte SHA-256 hash
                with urlopen(
                    Request(
                        base + "/gui/?" + urlencode({
                            "token": token, "action": "getarchivefilepath",
                            "folderid": fid_g2, "hash": arch[0]["hash"],
                        }),
                        headers={"Cookie": cookie, "Authorization": basic},
                    ),
                    timeout=5,
                ) as resp:
                    arch_path = json.loads(resp.read().decode())["value"]
                self.assertTrue(arch_path and Path(arch_path).is_file())

                # Restore via REST API -> propagates back to G1 and H
                api("POST", f"/api/v2/folders/{fid_g2}/archive/{arch[0]['id']}/restore", {"replace": True})
                self.assertTrue(wait_until(
                    lambda: (dir_g1 / "alpha.txt").read_bytes() == b"v1-alpha-sha256"
                    and (dir_h / "alpha.txt").read_bytes() == b"v1-alpha-sha256",
                    timeout=10,
                ))

                # Invalid encrypted=true + version=4 rejected with HTTP 400
                with self.assertRaises(HTTPError) as ctx:
                    api("POST", "/api/v2/secret", {"encrypted": True, "version": 4})
                self.assertEqual(ctx.exception.code, 400)
            finally:
                server.shutdown()
                server.server_close()
                for node, store in ((n3, s3), (n2, s2), (n1, s1)):
                    node.close()
                    store.close()

if __name__ == "__main__":
    unittest.main()
