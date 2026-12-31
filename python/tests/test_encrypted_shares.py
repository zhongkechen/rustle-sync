# SPDX-License-Identifier: MPL-2.0

"""Unit, integration, HTTP API tests for D/E/F encrypted shares."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import ipaddress
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from rustle_sync import Client
from rustle_sync.codec import encode, frame, sha
from rustle_sync.daemon import Node
from rustle_sync.encrypted import (
    EncryptedFileSource, decrypt_epart, decrypt_epieces, decrypt_file_data,
    decrypt_manifest_main, decrypt_path, encrypt_epart, encrypt_file_data,
    encrypt_manifest_main, encrypt_path, encrypt_piece_metadata,
    encrypted_meta_hash, keccak256,
)
from rustle_sync.filedata import FileSource
from rustle_sync.hub import HubServer
from rustle_sync.manifest import node_children, snapshot_entries
from rustle_sync.protocol import SocketWire, StandardKey, Tunnel, authenticate, authenticate_responder, open_share
from rustle_sync.publish import V2, V3, serve_file, serve_files
from rustle_sync.resume import download_v2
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


class EncryptedCryptoAndKeyTests(unittest.TestCase):
    def test_key_generation_defaults_to_d_but_preserves_explicit_choices(self):
        default = StandardKey.generate()
        self.assertEqual((default.kind, default.read_key[0], default.encrypt_key[0]), ("D", "E", "F"))
        self.assertEqual(StandardKey.generate(encrypted=False).kind, "A")
        for version, kind in ((2, "A"), (3, "D"), (4, "G")):
            with self.subTest(version=version):
                self.assertEqual(StandardKey.generate(version=version).kind, kind)
        self.assertEqual(StandardKey.generate(master=True).kind, "M")

    def test_srp_uses_full_e_body_and_advertises_only_local_f_keys(self):
        writer = StandardKey("DAAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT")
        reader = StandardKey(writer.read_key)
        replica = StandardKey(writer.encrypt_key)
        e_body = bytes.fromhex(
            "bc1482b545fcd0fd9e53c30f2e127c3f6b07031f27de39f50eaf89fe36fa279026a22605"
        )
        for initiator, responder, expected_types in (
            (reader, e_body, (None, None)),
            (e_body, writer, (None, None)),
            (replica, writer, (4, None)),
            (writer, replica, (None, 4)),
        ):
            with self.subTest(types=expected_types):
                client, server = socket.socketpair()
                with client, server, ThreadPoolExecutor(max_workers=1) as executor:
                    with patch("rustle_sync.protocol.frame", wraps=frame) as framed:
                        accepted = executor.submit(
                            authenticate_responder, SocketWire(server, timeout=5),
                            lambda share: responder if share == writer.share else None,
                        )
                        share, _, _, _ = authenticate(
                            SocketWire(client, timeout=5), initiator,
                            share=writer.share if isinstance(initiator, bytes) else None,
                        )
                        self.assertEqual(accepted.result(timeout=5)[0], share)
                        opening, offer = [call.args[0] for call in framed.call_args_list[:2]]
                        self.assertEqual(opening[b"share"], writer.share)
                        self.assertEqual((opening.get(b"type"), offer.get(b"type")), expected_types)

    def test_tunnel_negotiates_full_encryption_auth_or_ciphertext_only(self):
        import ipaddress
        from rustle_sync.protocol import Tunnel

        writer = StandardKey("DAAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT")
        reader = StandardKey(writer.read_key)
        replica = StandardKey(writer.encrypt_key)

        def run(initiator, responder):
            client, server = socket.socketpair()
            with client, server, ThreadPoolExecutor(max_workers=1) as executor:
                def accept_side():
                    try:
                        return Tunnel.accept(
                            SocketWire(server, timeout=5),
                            lambda share: responder if share == writer.share else None,
                            b"\x02" * 20,
                        )
                    except BaseException:
                        server.close()
                        raise

                accepted = executor.submit(accept_side)
                outbound = Tunnel(
                    SocketWire(client, timeout=5),
                    ipaddress.IPv4Address("127.0.0.1"),
                    1234,
                    initiator,
                    peer_id=b"\x01" * 20,
                )
                inbound = accepted.result(timeout=5)
                return outbound.full_encryption_auth, inbound.full_encryption_auth

        self.assertEqual(run(writer, reader), (True, True))
        self.assertEqual(run(reader, writer), (True, True))
        self.assertEqual(run(writer, replica), (False, False))
        self.assertEqual(run(replica, writer), (False, False))
        self.assertEqual(run(reader, replica), (False, False))
        self.assertEqual(run(replica, replica), (False, False))

        # A peer that drops type=4 without proving enc_key must fail SRP authentication.
        fake_plain = StandardKey(writer.read_key)
        fake_plain.enc_key = None
        with self.assertRaises((ValueError, EOFError)):
            run(writer, fake_plain)

    def test_keccak256_and_known_def_key_vectors(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        # Fixed W = 00 01 .. 13 vector verified against reference client 3.1.3 (build 1080).
        d_key = StandardKey("DAAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT")
        self.assertTrue(d_key.encrypted)
        self.assertFalse(d_key.is_ciphertext_only)
        self.assertEqual(d_key.kind, "D")
        self.assertEqual(d_key.read_key, "EXQKIFNKF7TIP3HSTYMHS4ET4H5VQOAY7E7PDT5IOV6E74NX2E6ICNIRGAU")
        self.assertEqual(d_key.encrypt_key, "FXQKIFNKF7TIP3HSTYMHS4ET4H5VQOAY7")
        self.assertEqual(d_key.share.hex().upper(), "35148C956879556541829E84E9BACF27ACE7EE3B")

        e_key = StandardKey(d_key.read_key)
        f_key = StandardKey(d_key.encrypt_key)
        self.assertEqual(e_key.kind, "E")
        self.assertTrue(e_key.encrypted)
        self.assertFalse(e_key.is_ciphertext_only)
        self.assertIsNone(e_key.signer)
        self.assertEqual(e_key.enc_key, d_key.enc_key)
        self.assertEqual(e_key.password, d_key.password)
        self.assertEqual(e_key.share, d_key.share)
        self.assertEqual(e_key.read_key, d_key.read_key)
        self.assertEqual(e_key.encrypt_key, d_key.encrypt_key)

        self.assertEqual(f_key.kind, "F")
        self.assertTrue(f_key.encrypted)
        self.assertTrue(f_key.is_ciphertext_only)
        self.assertIsNone(f_key.signer)
        self.assertIsNone(f_key.enc_key)
        self.assertEqual(f_key.password, d_key.password)
        self.assertEqual(f_key.share, d_key.share)
        self.assertEqual(f_key.read_key, f_key.key.decode("ascii"))
        self.assertEqual(f_key.encrypt_key, f_key.key.decode("ascii"))

        self.assertTrue(d_key.verify_public(d_key.public))
        self.assertTrue(e_key.verify_public(d_key.public))
        self.assertTrue(f_key.verify_public(d_key.public))
        self.assertFalse(e_key.verify_public(bytes(32)))

        for bad in ("E1234", "D1234", "Z" + "A" * 32, "F" + "A" * 31):
            with self.assertRaises(ValueError):
                StandardKey(bad)

    def test_path_epart_and_piece_encryption_roundtrip_and_tamper_checks(self):
        key = StandardKey.generate(encrypted=True)
        enc_key = key.enc_key

        for parts in (
            (b"hello.txt",),
            (b"0123456789abcdef",),  # exact 16-byte block boundary
            (b"sub", b"deep", "中文文件名.txt".encode("utf-8")),
        ):
            enc = encrypt_path(parts, enc_key)
            self.assertEqual(len(enc), len(parts))
            for plain_comp, enc_comp in zip(parts, enc):
                self.assertNotEqual(plain_comp, enc_comp)
                self.assertTrue(enc_comp.isascii())
            self.assertEqual(decrypt_path(enc, enc_key), parts)

        # Flipping a character in encrypted root path must fail verification
        enc = encrypt_path((b"secret.txt",), enc_key)
        tampered = (bytes([enc[0][0] ^ 1]) + enc[0][1:],)
        with self.assertRaises(ValueError):
            decrypt_path(tampered, enc_key)

        # Path traversal smuggled inside encrypted component must be rejected
        bad_enc = encrypt_path((b"..",), enc_key)
        with self.assertRaises(ValueError):
            decrypt_path(bad_enc, enc_key)

        # epart roundtrip and entry.time binding
        inner = {b"type": 1, b"mtime": 1700000000, b"perm": 0o644, b"write_times": 1}
        epart = encrypt_epart(inner, 1700000005, enc_key)
        self.assertEqual(decrypt_epart(epart, 1700000005, enc_key), inner)
        with self.assertRaises(ValueError):
            decrypt_epart(epart, 1700000006, enc_key)

        # Multi-piece AES-128-CTR + epieces + streaming EncryptedFileSource cross-piece slices
        raw = os.urandom(70000)
        info = encrypt_piece_metadata(lambda o, s: raw[o:o + s], len(raw), 32768, enc_key)
        self.assertNotIn(b"rp", info)
        self.assertIn(b"epieces", info)
        self.assertEqual(len(info[b"pieces"]), 60)
        self.assertEqual(len(decrypt_epieces(info, enc_key)), 60)

        ct = encrypt_file_data(raw, info, enc_key)
        self.assertEqual(len(ct), len(raw))
        self.assertNotEqual(ct, raw)
        self.assertEqual(decrypt_file_data(ct, info, enc_key), raw)

        # Streaming partial slice across piece boundary matches full ciphertext
        stream = EncryptedFileSource(raw, enc_key, info)
        self.assertEqual(stream.read_at(32750, 100), ct[32750:32850])
        self.assertEqual(stream.read_at(65536, 4464), ct[65536:70000])

        # Tampered ciphertext fails plaintext hash check
        bad_ct = bytes([ct[0] ^ 0xFF]) + ct[1:]
        with self.assertRaises(ValueError):
            decrypt_file_data(bad_ct, info, enc_key)

        # Manifest encrypt/decrypt roundtrip for file, dir, symlink, xattr
        owner = os.urandom(20)
        for sample in (
            {b"path": [b"a", b"f.bin"], b"type": 1, b"state": 1, b"size": len(raw),
             b"hash": encrypted_meta_hash(info), b"npieces": 3, b"mtime": 100, b"perm": 0o755,
             b"time": 101, b"otime": 1, b"owner": owner, b"write_times": 1},
            {b"path": [b"a"], b"type": 2, b"state": 1, b"perm": 0o755,
             b"time": 102, b"otime": 1, b"owner": owner, b"write_times": 1},
            {b"path": [b"a", b"ln"], b"type": 3, b"state": 1, b"link": b"../x",
             b"time": 103, b"otime": 1, b"owner": owner, b"write_times": 1},
            {b"path": [b"a", b"f.bin", b"user.tag"], b"type": 5, b"state": 1, b"size": 5,
             b"hash": sha(b"meta"), b"npieces": 1, b"time": 104, b"otime": 1, b"owner": owner},
        ):
            wire = encrypt_manifest_main(sample, enc_key)
            self.assertIn(b"epart", wire)
            if sample[b"type"] == 3:
                self.assertEqual(wire[b"type"], 1)
                self.assertEqual(wire[b"size"], 0)
            self.assertEqual(decrypt_manifest_main(wire, enc_key), sample)


class EncryptedShareIntegrationTests(unittest.TestCase):
    def _start_node(self, root, name, **extra):
        store = Store(root / f"{name}.store")
        cfg = {
            "device_name": name,
            "listening_address": "127.0.0.1",
            "listening_port": 0,
            "folder_rescan_interval": 0.25,
            "enable_utp": False,
            **extra,
        }
        node = Node(store, cfg)
        node.start()
        return store, node

    def test_zero_knowledge_d_f_e_d2_sync_and_offline_d_recovery(self):
        """D1 -> F (ciphertext-only) -> stop D1 -> E (RO) and D2 (RW) sync solely from F, then D2 updates back."""
        key_d = StandardKey.generate(encrypted=True)
        key_e = StandardKey(key_d.read_key)
        key_f = StandardKey(key_d.encrypt_key)

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            dir_d1, dir_f, dir_e, dir_d2 = (root / n for n in ("d1", "f", "e", "d2"))
            for d in (dir_d1, dir_f, dir_e, dir_d2):
                d.mkdir()

            small_data = b"top-secret small payload\n"
            large_data = os.urandom(1_250_000)  # > 1 MiB -> v2 multi-piece streaming
            utf8_data = b"unicode-secret-0123456789"
            (dir_d1 / "secret.txt").write_bytes(small_data)
            (dir_d1 / "empty.txt").write_bytes(b"")
            (dir_d1 / "nested").mkdir()
            (dir_d1 / "nested" / "big.bin").write_bytes(large_data)
            (dir_d1 / "nested" / "机密.txt").write_bytes(utf8_data)
            os.symlink("../secret.txt", dir_d1 / "nested" / "alias.txt")

            s_f, n_f = self._start_node(root, "node-f")
            s_d1, n_d1 = self._start_node(root, "node-d1")
            try:
                n_f.add_folder(str(dir_f), key_f, searchlan=False)
                n_d1.add_folder(
                    str(dir_d1), key_d,
                    hosts=[f"127.0.0.1:{n_f.peer_port}"], searchlan=False, force=True,
                )

                # Wait until F has synced all encrypted entries on disk
                enc_secret = encrypt_path((b"secret.txt",), key_d.enc_key)
                enc_big = encrypt_path((b"nested", b"big.bin"), key_d.enc_key)
                enc_utf8 = encrypt_path((b"nested", "机密.txt".encode("utf-8")), key_d.enc_key)
                enc_sym = encrypt_path((b"nested", b"alias.txt"), key_d.enc_key)
                enc_empty = encrypt_path((b"empty.txt",), key_d.enc_key)

                f_secret = dir_f.joinpath(*(p.decode("ascii") for p in enc_secret))
                f_big = dir_f.joinpath(*(p.decode("ascii") for p in enc_big))
                f_utf8 = dir_f.joinpath(*(p.decode("ascii") for p in enc_utf8))
                f_sym = dir_f.joinpath(*(p.decode("ascii") for p in enc_sym))
                f_empty = dir_f.joinpath(*(p.decode("ascii") for p in enc_empty))

                self.assertTrue(wait_until(
                    lambda: (
                        f_secret.is_file() and f_big.is_file() and f_utf8.is_file()
                        and f_sym.is_file() and f_empty.is_file()
                        and f_big.stat().st_size == len(large_data)
                    ),
                    timeout=15,
                ))

                # Zero-knowledge verification on untrusted F server:
                # 1. No plaintext filenames exist on F
                self.assertFalse((dir_f / "secret.txt").exists())
                self.assertFalse((dir_f / "nested").exists())
                # 2. Ciphertext length matches plaintext, bytes differ, no plaintext leaked
                self.assertEqual(f_secret.stat().st_size, len(small_data))
                self.assertNotEqual(f_secret.read_bytes(), small_data)
                self.assertNotIn(b"top-secret", f_secret.read_bytes())
                self.assertNotEqual(f_big.read_bytes()[:64], large_data[:64])
                # 3. Symlink appears as a regular 0-byte file on F (not a symlink)
                self.assertFalse(f_sym.is_symlink())
                self.assertEqual(f_sym.stat().st_size, 0)
            finally:
                # Shut down D1 completely so E and D2 can ONLY get data from F!
                n_d1.close()
                s_d1.close()

            s_e, n_e = self._start_node(root, "node-e")
            s_d2, n_d2 = self._start_node(root, "node-d2")
            try:
                n_e.add_folder(
                    str(dir_e), key_e, hosts=[f"127.0.0.1:{n_f.peer_port}"], searchlan=False,
                )
                n_d2.add_folder(
                    str(dir_d2), key_d, hosts=[f"127.0.0.1:{n_f.peer_port}"], searchlan=False,
                )

                for target in (dir_e, dir_d2):
                    self.assertTrue(wait_until(
                        lambda t=target: (
                            (t / "secret.txt").is_file()
                            and (t / "empty.txt").is_file()
                            and (t / "nested" / "big.bin").is_file()
                            and (t / "nested" / "机密.txt").is_file()
                            and (t / "nested" / "alias.txt").is_symlink()
                        ),
                        timeout=15,
                    ))
                    self.assertEqual((target / "secret.txt").read_bytes(), small_data)
                    self.assertEqual((target / "empty.txt").read_bytes(), b"")
                    self.assertEqual((target / "nested" / "big.bin").read_bytes(), large_data)
                    self.assertEqual((target / "nested" / "机密.txt").read_bytes(), utf8_data)
                    self.assertEqual(os.readlink(target / "nested" / "alias.txt"), "../secret.txt")

                # Now D2 modifies a file, adds a new file, and deletes empty.txt -> syncs via F -> E!
                updated_secret = b"updated by D2 via ciphertext F node!"
                (dir_d2 / "secret.txt").write_bytes(updated_secret)
                (dir_d2 / "from_d2.txt").write_bytes(b"hello from D2")
                (dir_d2 / "empty.txt").unlink()
                n_d2.rescan()

                self.assertTrue(wait_until(
                    lambda: (
                        (dir_e / "secret.txt").is_file()
                        and (dir_e / "secret.txt").read_bytes() == updated_secret
                        and (dir_e / "from_d2.txt").is_file()
                        and (dir_e / "from_d2.txt").read_bytes() == b"hello from D2"
                        and not (dir_e / "empty.txt").exists()
                    ),
                    timeout=15,
                ))
                # F also removed deleted ciphertext file
                self.assertTrue(wait_until(lambda: not f_empty.exists(), timeout=10))
            finally:
                n_d2.close()
                s_d2.close()
                n_e.close()
                s_e.close()
                n_f.close()
                s_f.close()

            # All peers are stopped; recover directly from the on-disk F snapshot.
            from rustle_sync.decrypt import decrypt_replica

            recovered = root / "recovered"
            report = decrypt_replica(key_e.key, s_f.directory / "rustle-sync.sqlite3", dir_f, recovered)
            self.assertEqual(report[:3], (4, 1, 1))
            self.assertEqual((recovered / "secret.txt").read_bytes(), updated_secret)
            self.assertEqual((recovered / "nested/big.bin").read_bytes(), large_data)
            self.assertEqual((recovered / "nested/机密.txt").read_bytes(), utf8_data)
            self.assertEqual(os.readlink(recovered / "nested/alias.txt"), "../secret.txt")
            self.assertFalse((recovered / "empty.txt").exists())

    def test_encrypted_read_write_overwrite_uses_piece_transfer(self):
        key = StandardKey.generate(encrypted=True)
        original = b"a" * (2 * 1024 * 1024 + 19)
        replacement = b"replacement from peer\n"
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "source" / "nested").mkdir(parents=True)
            (root / "target").mkdir()
            source = root / "source" / "nested" / "跨端.bin"
            target = root / "target" / "nested" / "跨端.bin"
            source.write_bytes(original)
            source_store, source_node = self._start_node(root, "source-node")
            target_store, target_node = self._start_node(root, "target-node")
            try:
                source_node.add_folder(str(root / "source"), key, searchlan=False, force=True)
                target_node.add_folder(
                    str(root / "target"), key,
                    hosts=[f"127.0.0.1:{source_node.peer_port}"], searchlan=False,
                )
                self.assertTrue(wait_until(lambda: target.is_file() and target.read_bytes() == original))
                # Emulate a peer that refuses direct torrents on an encrypted session.
                with patch("rustle_sync.peer.download_file", side_effect=EOFError("Direct torrent refused")) as direct:
                    staged = root / "replacement"
                    staged.write_bytes(replacement)
                    staged.replace(source)
                    source_node.rescan()
                    self.assertTrue(wait_until(lambda: target.is_file() and target.read_bytes() == replacement),
                                    "The recipient did not install the encrypted replacement")
                    direct.assert_not_called()
            finally:
                target_node.close()
                target_store.close()
                source_node.close()
                source_store.close()

    def test_client_cli_operations_with_d_e_f_keys(self):
        """Test Client list/pull/resume/publish/delete against an encrypted D daemon using D, E, and F keys."""
        key_d = StandardKey.generate(encrypted=True)
        key_e = StandardKey(key_d.read_key)
        key_f = StandardKey(key_d.encrypt_key)

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv_dir = root / "srv"
            srv_dir.mkdir()
            payload_small = b"client small secret"
            payload_large = os.urandom(1_100_000)
            (srv_dir / "doc.txt").write_bytes(payload_small)
            (srv_dir / "sub").mkdir()
            (srv_dir / "sub" / "stream.bin").write_bytes(payload_large)
            os.symlink("../doc.txt", srv_dir / "sub" / "ref.txt")

            store, node = self._start_node(root, "srv-d")
            try:
                folder = node.add_folder(str(srv_dir), key_d, searchlan=False, force=True)
                self.assertTrue(wait_until(lambda: len(folder.records) >= 4, timeout=10))

                cli_d = Client("127.0.0.1", node.peer_port, key_d.key)
                cli_e = Client("127.0.0.1", node.peer_port, key_e.key)
                cli_f = Client("127.0.0.1", node.peer_port, key_f.key)

                # list_files & list_entries decrypt for D/E, stay encrypted for F
                e_files = {f.path: f.size for f in cli_e.list_files()}
                self.assertEqual(e_files, {"doc.txt": len(payload_small), "sub/stream.bin": len(payload_large)})
                e_entries = {e.path: e for e in cli_e.list_entries()}
                self.assertEqual(e_entries["sub/ref.txt"].entry_type, 3)
                self.assertEqual(e_entries["sub/ref.txt"].link, "../doc.txt")

                f_files = {f.path: f.size for f in cli_f.list_files()}
                self.assertNotIn("doc.txt", f_files)
                enc_doc = b"/".join(encrypt_path((b"doc.txt",), key_d.enc_key)).decode("ascii")
                self.assertIn(enc_doc, f_files)

                # Both small and large encrypted pulls must avoid direct torrents.
                out_e = root / "pull_e"
                with patch("rustle_sync.download.download_file", side_effect=EOFError("Direct torrent refused")):
                    self.assertEqual(cli_e.pull(out_e), 2)
                self.assertEqual((out_e / "doc.txt").read_bytes(), payload_small)
                self.assertEqual((out_e / "sub" / "stream.bin").read_bytes(), payload_large)
                self.assertEqual(os.readlink(out_e / "sub" / "ref.txt"), "../doc.txt")

                # pull with F key writes raw ciphertext under encrypted paths
                out_f = root / "pull_f"
                self.assertGreaterEqual(cli_f.pull(out_f), 2)
                self.assertFalse((out_f / "doc.txt").exists())
                self.assertEqual((out_f / enc_doc).stat().st_size, len(payload_small))
                self.assertNotEqual((out_f / enc_doc).read_bytes(), payload_small)

                # resume with E key decrypts streaming v2 file
                out_res = root / "resume_e"
                cache_res = root / "cache_e"
                resumed = cli_e.resume("sub/stream.bin", out_res, cache_res)
                self.assertEqual(resumed.read_bytes(), payload_large)

                # E and F cannot publish or delete
                new_src = root / "upload.txt"
                new_src.write_bytes(b"published via D key")
                for ro_cli in (cli_e, cli_f):
                    with self.assertRaises(ValueError):
                        ro_cli.publish(new_src)
                    with self.assertRaises(ValueError):
                        ro_cli.delete("doc.txt")

                # D can publish, replace, and delete
                self.assertTrue(cli_d.publish(new_src, remote_path="added/upload.txt"))
                self.assertTrue(wait_until(
                    lambda: (srv_dir / "added" / "upload.txt").is_file()
                    and (srv_dir / "added" / "upload.txt").read_bytes() == b"published via D key",
                    timeout=10,
                ))
                new_src.write_bytes(b"replaced via D key")
                self.assertTrue(cli_d.publish(new_src, remote_path="added/upload.txt", replace=True))
                self.assertTrue(wait_until(
                    lambda: (srv_dir / "added" / "upload.txt").read_bytes() == b"replaced via D key",
                    timeout=10,
                ))
                self.assertGreaterEqual(cli_d.delete("added", recursive=True), 2)
                self.assertTrue(wait_until(lambda: not (srv_dir / "added").exists(), timeout=10))
            finally:
                node.close()
                store.close()

    def test_encrypted_share_over_hub_relay_and_tunnel_compression(self):
        """D -> F -> E works end-to-end via self-hosted Tracker/Relay hub with 0x06 stream compression."""
        key_d = StandardKey.generate(encrypted=True)
        key_e = StandardKey(key_d.read_key)
        key_f = StandardKey(key_d.encrypt_key)

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            dir_d, dir_f, dir_e = root / "d", root / "f", root / "e"
            for d in (dir_d, dir_f, dir_e):
                d.mkdir()
            payload = (b"compressible-encrypted-block-" * 4000)
            (dir_d / "report.txt").write_bytes(payload)

            hub = HubServer(
                tracker_address=("127.0.0.1", 0),
                relay_address=("127.0.0.1", 0),
                conf_address=("127.0.0.1", 0),
                public_host="127.0.0.1",
            )
            hub.start()
            s_d = s_f = s_e = None
            n_d = n_f = n_e = None
            try:
                conf_url = f"http://127.0.0.1:{hub.conf.port}/sync.conf"
                common = {
                    "sync_conf_url": conf_url,
                    "tunnel_protocols": "tcp;relay",
                    "tunnel_compress_stream": True,
                    "tunnel_compress_delay_size": 1024,
                    "tunnel_compress_delay_time": 1000,
                }
                s_f, n_f = self._start_node(root, "hub-f", **common)
                s_d, n_d = self._start_node(root, "hub-d", **common)
                s_e, n_e = self._start_node(root, "hub-e", **common)
                n_f.add_folder(str(dir_f), key_f, searchlan=False, usetracker=True, relay=True)
                n_d.add_folder(str(dir_d), key_d, searchlan=False, usetracker=True, relay=True, force=True)
                n_e.add_folder(str(dir_e), key_e, searchlan=False, usetracker=True, relay=True)

                self.assertTrue(wait_until(
                    lambda: (dir_e / "report.txt").is_file() and (dir_e / "report.txt").read_bytes() == payload,
                    timeout=15,
                ))
                enc_rel = encrypt_path((b"report.txt",), key_d.enc_key)
                f_file = dir_f / enc_rel[0].decode("ascii")
                self.assertTrue(wait_until(lambda: f_file.is_file() and f_file.stat().st_size == len(payload), timeout=10))
                self.assertNotEqual(f_file.read_bytes(), payload)
            finally:
                for node, store in ((n_e, s_e), (n_d, s_d), (n_f, s_f)):
                    if node is not None:
                        node.close()
                    if store is not None:
                        store.close()
                hub.close()

    def test_encrypted_archive_restore_and_selective_sync_on_d_e(self):
        """D-node archives and restores plaintext versions; E-node selective sync fetches only selected plaintext files."""
        key_d = StandardKey.generate(encrypted=True)
        key_e = StandardKey(key_d.read_key)

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            dir_d1, dir_d2, dir_e = root / "d1", root / "d2", root / "e"
            for d in (dir_d1, dir_d2, dir_e):
                d.mkdir()
            (dir_d1 / "alpha.txt").write_bytes(b"v1-alpha")
            (dir_d1 / "beta.txt").write_bytes(b"v1-beta")

            s_d1, n_d1 = self._start_node(root, "arch-d1")
            s_d2, n_d2 = self._start_node(root, "arch-d2")
            s_e, n_e = self._start_node(root, "arch-e")
            try:
                f_d1 = n_d1.add_folder(str(dir_d1), key_d, searchlan=False, force=True)
                f_d2 = n_d2.add_folder(
                    str(dir_d2), key_d, hosts=[f"127.0.0.1:{n_d1.peer_port}"], searchlan=False,
                )
                f_e = n_e.add_folder(
                    str(dir_e), key_e, hosts=[f"127.0.0.1:{n_d1.peer_port}"],
                    searchlan=False, selective=True,
                )

                # Wait for D2 to receive both files, while selective E downloads neither yet
                self.assertTrue(wait_until(
                    lambda: (dir_d2 / "alpha.txt").is_file() and (dir_d2 / "beta.txt").is_file(),
                    timeout=10,
                ))
                self.assertTrue(wait_until(lambda: len(f_e.records) >= 2, timeout=10))
                self.assertFalse((dir_e / "alpha.txt").exists())
                self.assertFalse((dir_e / "beta.txt").exists())

                # Select only alpha.txt on E-node
                n_e.select_file(f_e.config.id, "alpha.txt", True)
                self.assertTrue(wait_until(
                    lambda: (dir_e / "alpha.txt").is_file() and (dir_e / "alpha.txt").read_bytes() == b"v1-alpha",
                    timeout=10,
                ))
                self.assertFalse((dir_e / "beta.txt").exists())

                # Replace alpha.txt on D1 -> D2 archives v1-alpha -> restore v1-alpha on D2 -> D1/E converge back!
                (dir_d1 / "alpha.txt").write_bytes(b"v2-alpha")
                n_d1.rescan()
                self.assertTrue(wait_until(
                    lambda: (dir_d2 / "alpha.txt").read_bytes() == b"v2-alpha",
                    timeout=10,
                ))
                _, items = n_d2.archives(f_d2, path=(b"alpha.txt",))
                self.assertEqual(len(items), 1)
                n_d2.restore_archive(f_d2, items[0].id, replace=True)
                self.assertTrue(wait_until(
                    lambda: (dir_d1 / "alpha.txt").read_bytes() == b"v1-alpha"
                    and (dir_e / "alpha.txt").read_bytes() == b"v1-alpha",
                    timeout=10,
                ))
            finally:
                for node, store in ((n_e, s_e), (n_d2, s_d2), (n_d1, s_d1)):
                    node.close()
                    store.close()

    def test_encrypted_daemon_ignores_pushed_have_pieces_and_refuses_v3(self):
        """Incoming have_pieces keeps the tunnel open; encrypted v3 uploads close only the substream."""
        key_d = StandardKey.generate(encrypted=True)
        key_e = StandardKey(key_d.read_key)
        payload = b"small encrypted payload for v3 refusal check"

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv_dir = root / "srv"
            out_dir = root / "out"
            cache_dir = root / "cache"
            for directory in (srv_dir, out_dir, cache_dir):
                directory.mkdir()
            (srv_dir / "small.txt").write_bytes(payload)

            store, node = self._start_node(root, "v3-refuse-d")
            try:
                folder = node.add_folder(str(srv_dir), key_d, searchlan=False, force=True)
                self.assertTrue(wait_until(lambda: len(folder.records) == 1, timeout=10))

                with socket.create_connection(("127.0.0.1", node.peer_port), timeout=5) as conn:
                    wire = SocketWire(conn, timeout=5)
                    tunnel, state_ch, verifier, tree_hash = open_share(
                        wire, ipaddress.ip_address("127.0.0.1"), node.peer_port, key_e.key,
                    )
                    # Push our own have_pieces on the active state substream as peers do during outgoing sync.
                    tunnel.message(state_ch, {
                        b"m": b"have_pieces", b"hash": bytes([1] * 20), b"prev_hash": bytes(20),
                    })
                    tunnel.message(state_ch, {b"m": b"get_root", b"time": int(time.time()), b"extra": {}})
                    self.assertEqual(tunnel.expect(state_ch, b"root")[b"hash"], tree_hash)

                    children = node_children(tunnel, state_ch, (), tree_hash)
                    entries = list(snapshot_entries(tunnel, state_ch, children))
                    self.assertEqual(len(entries), 1)
                    plain_path, entry, _ = entries[0]
                    main = entry[b"main"]
                    wire_path = encrypt_path(plain_path, key_e.enc_key) if tunnel.full_encryption_auth else plain_path
                    info_hash = sha(tunnel.share + b"\0".join(wire_path) + main[b"hash"])
                    self.assertTrue(tunnel.full_encryption_auth)
                    self.assertNotIn(b"epart", main)

                    # On a verified 36-byte D/E session, encrypted-path v3 is rejected,
                    # while plaintext-path v3 (with ciphertext info_hash) returns plaintext data.
                    cipher_v3_ch = tunnel.open()
                    cipher_v3_login = {
                        b"f": b"/".join(wire_path), b"i": info_hash,
                        b"p": tunnel.peer, b"s": tunnel.share, b"sig": entry[b"sig"],
                    }
                    tunnel.mux(3, cipher_v3_ch, V3 + frame(cipher_v3_login))
                    op, ch, _ = tunnel.read_frame()
                    self.assertEqual((op, ch), (4, cipher_v3_ch))

                    plain_v3_ch = tunnel.open()
                    plain_v3_login = {
                        b"f": b"small.txt", b"i": info_hash,
                        b"p": tunnel.peer, b"s": tunnel.share, b"sig": entry[b"sig"],
                    }
                    tunnel.mux(3, plain_v3_ch, V3 + frame(plain_v3_login))
                    op, ch, raw = tunnel.read_frame()
                    self.assertEqual((op, ch), (3, plain_v3_ch))
                    from rustle_sync.codec import decode
                    reply = decode(raw[4:])
                    self.assertEqual(reply[b"data"], payload)
                    reply_info = decode(reply[b"meta"])[b"info"]
                    self.assertEqual(reply_info[b"length"], len(payload))

                    # The same tunnel remains usable for v2 fallback.
                    wire_entry = {**entry, b"main": encrypt_manifest_main(main, key_e.enc_key)}
                    downloaded = download_v2(
                        tunnel, wire_entry, out_dir, cache_dir,
                        enc_key=key_e.enc_key, disk_path=plain_path, logical_main=main,
                    )
                    self.assertIsNotNone(downloaded)
                    self.assertEqual((out_dir / "small.txt").read_bytes(), payload)

                # On a type=4 ciphertext-only (F) session, BOTH encrypted-path and plaintext-path v3 must be refused.
                key_f = StandardKey(key_d.encrypt_key)
                with socket.create_connection(("127.0.0.1", node.peer_port), timeout=5) as conn:
                    wire = SocketWire(conn, timeout=5)
                    tunnel, state_ch, _, tree_hash = open_share(
                        wire, ipaddress.ip_address("127.0.0.1"), node.peer_port, key_f.key,
                    )
                    self.assertFalse(tunnel.full_encryption_auth)
                    tunnel.message(state_ch, {b"m": b"get_root", b"time": int(time.time()), b"extra": {}})
                    self.assertEqual(tunnel.expect(state_ch, b"root")[b"hash"], tree_hash)
                    children = node_children(tunnel, state_ch, (), tree_hash)
                    wire_path, entry, _ = next(snapshot_entries(tunnel, state_ch, children))
                    info_hash = sha(tunnel.share + b"\0".join(wire_path) + entry[b"main"][b"hash"])
                    for requested_f in (b"/".join(wire_path), b"small.txt"):
                        v3_ch = tunnel.open()
                        v3_login = {
                            b"f": requested_f, b"i": info_hash,
                            b"p": tunnel.peer, b"s": tunnel.share, b"sig": entry[b"sig"],
                        }
                        tunnel.mux(3, v3_ch, V3 + frame(v3_login))
                        op, ch, _ = tunnel.read_frame()
                        self.assertEqual((op, ch), (4, v3_ch))
            finally:
                node.close()
                store.close()

    def test_publish_servers_refuse_encrypted_v3_and_allow_v2_fallback(self):
        """serve_file and serve_files close encrypted v3 substreams instead of failing the tunnel."""
        key_d = StandardKey.generate(encrypted=True)
        payload = b"publish encrypted v3 refusal payload"
        wire_path = encrypt_path((b"small.txt",), key_d.enc_key)
        wire_name = b"/".join(wire_path)
        info = encrypt_piece_metadata(lambda off, sz: payload[off:off + sz], len(payload), 32768, key_d.enc_key)
        plain_main = {
            b"path": [b"small.txt"], b"type": 1, b"state": 1,
            b"size": len(payload), b"npieces": 1, b"hash": encrypted_meta_hash(info),
            b"time": 1700000100, b"otime": 1700000100, b"mtime": 1700000100,
            b"perm": 0o644, b"owner": b"O" * 20, b"write_times": [1700000100],
        }
        wire_main = encrypt_manifest_main(plain_main, key_d.enc_key)
        manifest = {b"main": wire_main, b"sig": key_d.sign_manifest(wire_main)}
        info_hash = sha(key_d.share + b"\0".join(wire_path) + wire_main[b"hash"])
        ct_data = encrypt_file_data(payload, info, key_d.enc_key)

        class _FakeTunnel:
            def __init__(self, frames):
                self.share = key_d.share
                self.remote_peer = b"R" * 20
                self.verbose = False
                self._frames = iter(frames)
                self.sent = []

            def read_frame(self):
                return next(self._frames)

            def mux(self, op, channel, payload=b""):
                self.sent.append((op, channel, payload))

            def message(self, channel, record):
                self.sent.append((3, channel, frame(record)))

        v3_ch = b"\x00\x00\x00\x01"
        v2_ch = b"\x00\x00\x00\x02"
        v3_login = {b"f": b"small.txt", b"i": info_hash, b"p": b"R" * 20, b"s": key_d.share, b"sig": manifest[b"sig"]}
        v2_login = {b"f": wire_name, b"i": info_hash, b"sig": manifest[b"sig"]}

        # serve_file: refuses v3 (mux op=4), then serves v2 on the next substream.
        v2_called = []
        tunnel = _FakeTunnel([
            (1, v3_ch, b""),
            (3, v3_ch, V3 + frame(v3_login)),
            (1, v2_ch, b""),
            (3, v2_ch, V2 + frame(v2_login)),
        ])
        mode = serve_file(
            tunnel, wire_name, manifest, ct_data, info,
            v2_server=lambda _t, ch, login, *_a: v2_called.append((ch, login)),
        )
        self.assertEqual(mode, 2)
        self.assertIn((4, v3_ch, b""), tunnel.sent)
        self.assertEqual(v2_called, [(v2_ch, v2_login)])

        # serve_files: refuses v3 (mux op=4) without aborting, then completes v2 upload.
        ext_hello = b"\x14\x00" + encode({b"m": {b"ut_metadata": 2}})
        piece_req = b"\x06" + (0).to_bytes(4, "big") + (0).to_bytes(4, "big") + len(ct_data).to_bytes(4, "big")
        tunnel2 = _FakeTunnel([
            (1, v3_ch, b""),
            (3, v3_ch, V3 + frame(v3_login)),
            (1, v2_ch, b""),
            (3, v2_ch, V2 + frame(v2_login)),
            (3, v2_ch, len(ext_hello).to_bytes(4, "big") + ext_hello),
            (3, v2_ch, len(piece_req).to_bytes(4, "big") + piece_req),
            (4, v2_ch, b""),
        ])
        serve_files(tunnel2, [(wire_name, manifest, ct_data, info)])
        self.assertIn((4, v3_ch, b""), tunnel2.sent)


if __name__ == "__main__":
    unittest.main()
