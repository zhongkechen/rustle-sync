# SPDX-License-Identifier: MPL-2.0

"""Unit, multi-device linking, HTTP API tests for M keys."""

import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives import serialization

from rustle_sync import Client
from rustle_sync.daemon import Node
from rustle_sync.http_api import ManagementServer
from rustle_sync.master import (
    build_device_info, generate_identity, peer_id_base32, peer_id_from_base32,
    read_master_directory, write_bencode_atomic,
)
from rustle_sync.protocol import StandardKey
from rustle_sync.store import Store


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


class MKeyCryptoAndSchemaTests(unittest.TestCase):
    def test_m_key_derivation_matches_sync_secret_v3(self):
        m_key = StandardKey.generate(master=True)
        self.assertEqual(m_key.kind, "M")
        self.assertEqual(len(m_key.key), 33)
        self.assertTrue(m_key.is_master)
        self.assertTrue(m_key.encrypted)
        self.assertFalse(m_key.is_ciphertext_only)
        self.assertEqual(m_key.version, 3)
        self.assertEqual(m_key.digest_size, 20)
        self.assertIsNotNone(m_key.signer)
        self.assertEqual(len(m_key.enc_key), 16)
        self.assertEqual(len(m_key.password), 20)
        self.assertEqual(len(m_key.share), 20)

        # Identical SyncSecret_v3 cryptography to D with the same 20-byte body
        d_equiv = StandardKey(b"D" + m_key.key[1:])
        self.assertEqual(m_key.public, d_equiv.public)
        self.assertEqual(m_key.password, d_equiv.password)
        self.assertEqual(m_key.enc_key, d_equiv.enc_key)
        self.assertEqual(m_key.share, d_equiv.share)
        self.assertEqual(m_key.read_key, d_equiv.read_key)
        self.assertEqual(m_key.encrypt_key, d_equiv.encrypt_key)
        self.assertTrue(m_key.read_key.startswith("E"))
        self.assertTrue(m_key.encrypt_key.startswith("F"))

        with self.assertRaises(ValueError):
            StandardKey("M" + "A" * 20)
        with self.assertRaises(ValueError):
            StandardKey.generate(master=True, version=4)

    def test_identity_rsa_public_keys_use_pkcs1(self):
        identity = generate_identity("DER fixture")
        for field in (b"access", b"authority"):
            with self.subTest(field=field):
                private = serialization.load_der_private_key(identity[b"private_keys"][field], None)
                public = private.public_key()
                observed = identity[b"public_keys"][field]
                self.assertEqual(observed, public.public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.PKCS1))
                self.assertNotEqual(observed, public.public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))

    def test_legacy_identity_is_read_without_rewriting(self):
        identity = generate_identity("Legacy DER fixture")
        for field in (b"access", b"authority"):
            private = serialization.load_der_private_key(identity[b"private_keys"][field], None)
            identity[b"public_keys"][field] = private.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "identity.dat"
            write_bencode_atomic(path, identity)
            before = path.read_bytes()
            decoded, _, _ = read_master_directory(root)
            self.assertEqual(decoded, identity)
            self.assertEqual(path.read_bytes(), before)

    def test_identity_and_device_info_schema(self):
        pid = bytes(range(20))
        b32 = peer_id_base32(pid)
        self.assertEqual(len(b32), 32)
        self.assertEqual(peer_id_from_base32(b32), pid)

        ident = generate_identity("Alice Sync")
        self.assertEqual(ident[b"name"], b"Alice Sync")
        self.assertEqual(set(ident[b"public_keys"].keys()), {b"access", b"authority", b"file"})
        self.assertEqual(set(ident[b"private_keys"].keys()), {b"access", b"authority", b"file"})
        self.assertEqual(len(ident[b"public_keys"][b"file"]), 32)
        self.assertEqual(len(ident[b"private_keys"][b"file"]), 32)

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_bencode_atomic(root / "identity.dat", ident)
            info = build_device_info(pid, "Workstation", def_mode=2, storage_path=root)
            write_bencode_atomic(root / "devices" / b32 / "info.dat", info)
            read_ident, devices, ads = read_master_directory(root)
            self.assertEqual(read_ident[b"name"], b"Alice Sync")
            self.assertIn(b32, devices)
            self.assertEqual(devices[b32][b"name"], b"Workstation")
            self.assertEqual(devices[b32][b"def_mode"], 2)
            self.assertEqual(ads, {})


class MKeyIntegrationTests(unittest.TestCase):
    def _start_node(self, root, name, **extra):
        store_dir = root / f"{name}.store"
        default_dir = root / f"{name}.default"
        default_dir.mkdir(exist_ok=True)
        store = Store(store_dir)
        node = Node(store, {
            "device_name": name,
            "listening_address": "127.0.0.1",
            "listening_port": 0,
            "folders_storage_path": str(default_dir),
            "folder_rescan_interval": 0.2,
            "enable_utp": False,
            **extra,
        })
        node.start()
        return store, node, default_dir

    def test_direct_client_operations_with_m_key(self):
        key_m = StandardKey.generate(master=True)
        key_e = StandardKey(key_m.read_key)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv_dir = root / "m_srv"
            srv_dir.mkdir()
            (srv_dir / "note.txt").write_bytes(b"secret master payload")
            store, node, _ = self._start_node(root, "m-direct")
            try:
                node.add_folder(str(srv_dir), key_m, searchlan=False, force=True)
                self.assertTrue(wait_until(
                    lambda: len(next(iter(node.folders.values())).records) >= 1,
                    timeout=10,
                ))

                ro = Client("127.0.0.1", node.peer_port, key_e.key)
                self.assertEqual([f.path for f in ro.list_files()], ["note.txt"])
                out = root / "pulled"
                self.assertEqual(ro.pull(out), 1)
                self.assertEqual((out / "note.txt").read_bytes(), b"secret master payload")

                rw = Client("127.0.0.1", node.peer_port, key_m.key)
                up = root / "up.txt"
                up.write_bytes(b"uploaded via M key")
                self.assertTrue(rw.publish(up, remote_path="added.txt"))
                self.assertTrue(wait_until(
                    lambda: (srv_dir / "added.txt").is_file()
                    and (srv_dir / "added.txt").read_bytes() == b"uploaded via M key",
                    timeout=10,
                ))
                self.assertEqual(rw.delete("added.txt"), 1)
                self.assertTrue(wait_until(lambda: not (srv_dir / "added.txt").exists(), timeout=10))
            finally:
                node.close()
                store.close()

    def test_multi_device_master_linking_and_folder_propagation(self):
        """Device A creates an M identity; Device B (mode=2) auto-syncs shares; Device C (mode=0) sees disconnected."""
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            s_a, n_a, _ = self._start_node(root, "dev-a")
            s_b, n_b, def_b = self._start_node(root, "dev-b")
            s_c, n_c, _ = self._start_node(root, "dev-c")
            try:
                # 1. Device A initializes new identity (M key)
                st_a = n_a.init_master_folder(identity_name="Team Identity", searchlan=False, defaultsynclevel=2)
                self.assertTrue(st_a["active"])
                self.assertEqual(st_a["status"], 2)
                self.assertEqual(st_a["identity_name"], "Team Identity")
                m_secret = st_a["secret"]
                self.assertTrue(m_secret.startswith("M"))
                # Master folder is a hidden service folder (not in user folders)
                self.assertEqual(len(n_a.folders), 0)

                # 2. Device B joins with mode=2 (full sync) and Device C joins with mode=0 (disconnected)
                n_b.init_master_folder(
                    secret=m_secret, hosts=[f"127.0.0.1:{n_a.peer_port}"],
                    searchlan=False, defaultsynclevel=2,
                )
                n_c.init_master_folder(
                    secret=m_secret, hosts=[f"127.0.0.1:{n_a.peer_port}"],
                    searchlan=False, defaultsynclevel=0,
                )

                # Wait until identity.dat & all 3 devices converge
                self.assertTrue(wait_until(
                    lambda: (
                        n_b.master_status()["status"] == 2
                        and n_b.master_status()["identity_name"] == "Team Identity"
                        and n_c.master_status()["status"] == 2
                        and n_c.master_status()["identity_name"] == "Team Identity"
                        and len(n_a.master_devices()) == 3
                        and len(n_b.master_devices()) == 3
                    ),
                    timeout=15,
                ))

                # 3. Device A adds a G/H share and a D/E/F encrypted share
                dir_g = root / "a_docs_gh"
                dir_d = root / "a_vault_def"
                dir_g.mkdir()
                dir_d.mkdir()
                (dir_g / "plan.txt").write_bytes(b"propagated G/H share content")
                (dir_d / "cipher.txt").write_bytes(b"propagated D/E/F encrypted content")

                n_a.add_folder(str(dir_g), StandardKey.generate(version=4), name="docs-gh", searchlan=False, force=True)
                n_a.add_folder(str(dir_d), StandardKey.generate(encrypted=True), name="vault-def", searchlan=False, force=True)

                # Device B (defaultsynclevel=2) automatically creates & syncs BOTH shares and their contents!
                self.assertTrue(wait_until(
                    lambda: (
                        (def_b / "docs-gh" / "plan.txt").is_file()
                        and (def_b / "docs-gh" / "plan.txt").read_bytes() == b"propagated G/H share content"
                        and (def_b / "vault-def" / "cipher.txt").is_file()
                        and (def_b / "vault-def" / "cipher.txt").read_bytes() == b"propagated D/E/F encrypted content"
                    ),
                    timeout=20,
                ))

                # Device C (defaultsynclevel=0) automatically sees BOTH shares as disconnected (path=None)
                self.assertTrue(wait_until(
                    lambda: {f.config.name for f in n_c.folders.values() if f.config.path is None} == {"docs-gh", "vault-def"},
                    timeout=15,
                ))

                owner_ids = {f.config.name: f.config.native_id for f in n_a.folders.values()}
                self.assertTrue(all(value is not None for value in owner_ids.values()))
                self.assertEqual({f.config.name: f.config.native_id for f in n_b.folders.values()}, owner_ids)
                self.assertEqual({f.config.name: f.config.native_id for f in n_c.folders.values()}, owner_ids)
                self.assertTrue(all(f.config.id != str(f.config.native_id) for f in n_b.folders.values()))

                # 4. Rename Device B -> propagates to Device A
                b_id = peer_id_base32(n_b.peer_id)
                n_b.rename_master_device(b_id, "DevB-Laptop")
                self.assertTrue(wait_until(
                    lambda: any(d["id"] == b_id and d["name"] == "DevB-Laptop" for d in n_a.master_devices()),
                    timeout=15,
                ))

                # 5. Restart Device B -> master folder & default_sync_level persist across restart
                n_b.close()
                s_b.close()
                s_b = Store(root / "dev-b.store")
                n_b = Node(s_b, {
                    "listening_address": "127.0.0.1", "listening_port": 0,
                    "folder_rescan_interval": 0.2, "enable_utp": False,
                })
                n_b.start()
                st_b2 = n_b.master_status()
                self.assertTrue(st_b2["active"])
                self.assertEqual(st_b2["secret"], m_secret)
                self.assertEqual(st_b2["defaultsynclevel"], 2)
                self.assertEqual(st_b2["identity_name"], "Team Identity")
                self.assertEqual({f.config.name: f.config.native_id for f in n_b.folders.values()}, owner_ids)

                from rustle_sync.native_master_records import read_native_inventory
                b_folder = next(f for f in n_b.folders.values() if f.config.name == "docs-gh")
                n_b.update_folder(b_folder.config.id, path=None)
                inventory = read_native_inventory(Path(n_b.master_folder.config.path), peer_id_base32(n_b.peer_id))
                global_record, local_record = inventory[owner_ids["docs-gh"]]
                self.assertFalse(global_record.removed)
                self.assertFalse(local_record.added)
                self.assertTrue(any(f.config.name == "docs-gh" for f in n_a.folders.values()))
                a_folder = next(f for f in n_a.folders.values() if f.config.name == "docs-gh")
                n_a.remove_folder_from_master(a_folder.config.id)
                self.assertTrue(wait_until(lambda: all(
                    {f.config.name for f in node.folders.values()} == {"vault-def"}
                    for node in (n_a, n_b, n_c)), timeout=15))
                self.assertEqual((dir_g / "plan.txt").read_bytes(), b"propagated G/H share content")
                self.assertEqual((def_b / "docs-gh" / "plan.txt").read_bytes(), b"propagated G/H share content")

                # 6. Disconnect Device C from master identity
                disc = n_c.disconnect_master_folder()
                self.assertFalse(disc["active"])
                self.assertEqual(n_c.master_devices(), [])
            finally:
                for node, store in ((n_c, s_c), (n_b, s_b), (n_a, s_a)):
                    node.close()
                    store.close()


class FolderApiMasterRejectionTests(unittest.TestCase):
    def test_post_folders_rejects_master_flag_and_supplied_m_keys(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            share = root / "share"
            share.mkdir()
            store = Store(root / "store")
            node = Node(store, {
                "device_name": "folder-api",
                "listening_address": "127.0.0.1",
                "listening_port": 0,
                "directory_root": str(root),
                "folder_rescan_interval": 0.2,
                "enable_utp": False,
            })
            node.start()
            server = ManagementServer(("127.0.0.1", 0), node, {"api_key": "tok-m-folder"})
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"

            def api(method, path, payload=None):
                body = json.dumps(payload).encode() if payload is not None else None
                headers = {"X-Api-Key": "tok-m-folder"}
                if body is not None:
                    headers["Content-Type"] = "application/json"
                request = Request(base + path, data=body, headers=headers, method=method)
                with urlopen(request, timeout=5) as response:
                    return json.loads(response.read().decode())

            def reject(payload):
                try:
                    api("POST", "/api/v2/folders", payload)
                except HTTPError as error:
                    self.assertEqual(error.code, 400)
                    body = json.loads(error.read().decode())
                    self.assertEqual(body["status"], 400)
                    self.assertIn("master endpoint", body["error"])
                    error.close()
                    return
                self.fail("POST /api/v2/folders accepted an identity-key request")

            try:
                reject({"path": str(share), "master": True, "force": True, "searchlan": False})
                m_secret = StandardKey.generate(master=True).key.decode("ascii")
                reject({"path": str(share), "secret": m_secret, "force": True, "searchlan": False})
                m_link = "https://links.example.invalid/sharing/open/#r=folder&s=" + m_secret
                reject({"path": str(share), "link": m_link, "force": True, "searchlan": False})
                reject({"path": str(share), "secret": m_link, "force": True, "searchlan": False})
                listing = api("GET", "/api/v2/folders")["data"]
                self.assertEqual(listing["folders"], [])
                self.assertEqual(listing["disconnectedfolders"], [])
                self.assertFalse(api("GET", "/api/v2/master")["data"]["active"])
                self.assertEqual(len(node.folders), 0)
            finally:
                server.shutdown()
                thread.join()
                server.server_close()
                node.close()
                store.close()

    def test_legacy_getmasterfolder_matches_unlinked_shape(self):
        import base64
        from urllib.parse import urlencode

        with TemporaryDirectory() as temp:
            root = Path(temp)
            store = Store(root / "state")
            node = Node(store, {
                "device_name": "legacy-api",
                "listening_address": "127.0.0.1",
                "listening_port": 0,
                "directory_root": str(root),
                "folder_rescan_interval": 0.2,
                "enable_utp": False,
            })
            node.start()
            server = ManagementServer(("127.0.0.1", 0), node, {"login": "admin", "password": "pw"})
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            basic = "Basic " + base64.b64encode(b"admin:pw").decode("ascii")
            try:
                token_req = Request(base + "/gui/token.html", headers={"Authorization": basic})
                with urlopen(token_req, timeout=5) as resp:
                    cookie = resp.headers.get("Set-Cookie", "").split(";", 1)[0]
                    raw_token = resp.read().decode()
                token = raw_token.split("</div>", 1)[0].rsplit(">", 1)[-1]

                def legacy(action, **params):
                    query = urlencode({"token": token, "action": action, **params})
                    req = Request(
                        f"{base}/gui/?{query}",
                        headers={"Authorization": basic, "Cookie": cookie},
                    )
                    with urlopen(req, timeout=5) as resp:
                        return json.loads(resp.read().decode())

                self.assertEqual(legacy("getmasterfolder"), {"status": 200, "value": {"secret": ""}})
                legacy("setmfsecret", username="LegacyTest", searchlan="false")
                active = legacy("getmasterfolder")
                self.assertEqual(active["status"], 200)
                self.assertEqual(active["value"]["identity_name"], "LegacyTest")
                self.assertEqual(active["value"]["status"], 2)
                legacy("disconnectmf")
                self.assertEqual(legacy("getmasterfolder"), {"status": 200, "value": {"secret": ""}})
            finally:
                server.shutdown()
                thread.join()
                server.server_close()
                node.close()
                store.close()


class LocalFolderLabelTests(unittest.TestCase):
    def test_local_folder_labels_are_safe_components(self):
        from rustle_sync.master import local_folder_label

        for invalid in ("", ".", "..", "a/b", "a\\b", "a\0b", "a\nb", ".sync", "a" * 241):
            with self.subTest(label=invalid):
                self.assertIsNone(local_folder_label(invalid))
        self.assertEqual(local_folder_label(" Résumés "), "Résumés")


class MShareV3DirectTorrentTests(unittest.TestCase):
    def test_m_key_tunnel_negotiates_36_byte_or_ciphertext_only(self):
        import ipaddress
        from rustle_sync.protocol import Tunnel, Wire

        m_key = StandardKey.generate(master=True)
        f_key = StandardKey(m_key.encrypt_key)

        for label, client_key, expected_full in (
            ("M-to-M", m_key, True),
            ("F-to-M", f_key, False),
        ):
            with self.subTest(case=label):
                left, right = socket.socketpair()
                results = {}

                def run_server():
                    with right.makefile("rb") as inc, right.makefile("wb") as out:
                        accepted = Tunnel.accept(
                            Wire(inc, out),
                            lambda share: m_key if share == m_key.share else None,
                            bytes([2]) * 20,
                        )
                        results["server"] = accepted.full_encryption_auth

                thread = Thread(target=run_server, daemon=True)
                thread.start()
                try:
                    with left.makefile("rb") as inc, left.makefile("wb") as out:
                        opened = Tunnel(
                            Wire(inc, out),
                            ipaddress.ip_address("127.0.0.1"),
                            1234,
                            client_key,
                            peer_id=bytes([1]) * 20,
                            verbose=False,
                        )
                        results["client"] = opened.full_encryption_auth
                finally:
                    thread.join(timeout=5)
                    left.close()
                    right.close()

                self.assertEqual(results, {"client": expected_full, "server": expected_full})

    def test_download_file_plain_encrypted_verifies_ciphertext_metadata(self):
        from rustle_sync.codec import encode, sha
        from rustle_sync.download import download_file
        from rustle_sync.encrypted import (
            encrypt_manifest_main, encrypt_path, encrypt_piece_metadata, encrypted_meta_hash,
        )

        m_key = StandardKey.generate(master=True)
        plaintext = b"d4:name9:TestSharee"
        logical_path = (b"folders", b"1", b"info.dat")
        wire_path = encrypt_path(logical_path, m_key.enc_key)
        info = encrypt_piece_metadata(
            lambda off, amt: plaintext[off:off + amt], len(plaintext), 32768, m_key.enc_key,
        )
        plain_main = {
            b"path": list(logical_path),
            b"type": 1,
            b"state": 1,
            b"size": len(plaintext),
            b"npieces": 1,
            b"hash": encrypted_meta_hash(info),
            b"owner": bytes([1]) * 20,
            b"otime": 1,
            b"time": 1,
            b"mtime": 1,
            b"perm": 0o644,
            b"write_times": 1,
        }
        wire_main = encrypt_manifest_main(plain_main, m_key.enc_key)
        entry = {b"main": wire_main, b"sig": m_key.sign_manifest(wire_main)}
        digest = sha(encode(wire_main))
        verifier = m_key.signer.public_key()

        class FakeTunnel:
            share = m_key.share
            peer = bytes([9]) * 20
            wire = type("W", (), {"content_limit": lambda *a, **kw: None})()

            def __init__(self, payload):
                self.payload = payload
                self.sent = []
                self.closed = False

            def open(self):
                return b"\x00\x00\x00\x01"

            def mux(self, op, ch, data=b""):
                if op == 3:
                    self.sent.append(data)
                elif op == 4:
                    self.closed = True

            def record(self, ch):
                return {b"data": self.payload, b"meta": encode({b"info": info})}

        fake = FakeTunnel(plaintext)
        got = download_file(
            fake, verifier, digest, entry,
            encrypted=True, enc_key=m_key.enc_key,
            plain_encrypted=True, login_path=logical_path,
        )
        self.assertEqual(got, plaintext)
        self.assertTrue(fake.closed)
        from rustle_sync.codec import decode
        prefix = b"\x13BitTorrent proto v3"
        self.assertTrue(fake.sent[0].startswith(prefix))
        login = decode(fake.sent[0][len(prefix) + 4:])
        self.assertEqual(login[b"f"], b"folders/1/info.dat")
        self.assertEqual(login[b"i"], sha(m_key.share + b"\0".join(wire_path) + wire_main[b"hash"]))

        tampered = FakeTunnel(b"d4:name9:Tamperede!")
        with self.assertRaises(ValueError):
            download_file(
                tampered, verifier, digest, entry,
                encrypted=True, enc_key=m_key.enc_key,
                plain_encrypted=True, login_path=logical_path,
            )


if __name__ == "__main__":
    unittest.main()
