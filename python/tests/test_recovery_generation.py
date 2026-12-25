# SPDX-License-Identifier: MPL-2.0

import json
import os
from io import BytesIO
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from rustle_sync import recovery_generation
from rustle_sync.recovery_generation import (
    open_selected_piece,
    prepare_recovery_layout,
    publish_recovery_generation,
    selected_index,
    stage_ciphertext_block,
    stage_selected_content,
    stage_recovery_index,
    validate_recovery_paths,
    verify_ciphertext_block,
    verify_selected_generation,
)


class RecoveryGenerationTests(unittest.TestCase):
    def test_decrypted_path_preflight_matches_shared_vectors(self):
        vector_path = Path(__file__).resolve().parents[2] / "rust/src/recovery_path_vectors.json"
        vectors = json.loads(vector_path.read_text())
        for vector in vectors:
            with self.subTest(case=vector["name"]):
                entries = tuple((tuple(bytes.fromhex(s) for s in parts), directory)
                                for parts, directory in vector["entries"])
                args = dict(max_entries=vector["max_entries"],
                            max_path_bytes=vector["max_path_bytes"])
                if vector["valid"]:
                    validate_recovery_paths(entries, **args)
                else:
                    with self.assertRaises(ValueError):
                        validate_recovery_paths(entries, **args)

        # The decoded component API accepts immutable bytes and explicit kinds.
        for entries in ([((b"a",), True)], (((b"a",), 1),),
                        (((bytearray(b"a"),), True),), (((b"a",), None),)):
            with self.assertRaises(ValueError):
                validate_recovery_paths(entries, max_entries=32, max_path_bytes=4096)
        for budget in (-1, True, 1.0):
            with self.assertRaises(ValueError):
                validate_recovery_paths((), max_entries=budget, max_path_bytes=0)

    def test_prepare_empty_layout_preserves_existing_selection_and_refuses_links(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "share"
            root.mkdir()
            prepare_recovery_layout(root)
            recovery = root / ".sync/Recovery"
            blocks = recovery / "blocks"
            self.assertTrue(blocks.is_dir())
            self.assertFalse((recovery / "CURRENT").exists())
            (recovery / "CURRENT").write_bytes(b"0" * 64 + b"\n")
            (blocks / "sentinel").write_bytes(b"x")
            prepare_recovery_layout(root)
            self.assertEqual((recovery / "CURRENT").read_bytes(), b"0" * 64 + b"\n")
            self.assertEqual((blocks / "sentinel").read_bytes(), b"x")
            outside = Path(tmp) / "outside"
            outside.mkdir()
            for path in (blocks, recovery, root / ".sync", root):
                saved = path.with_name(path.name + "-saved")
                path.rename(saved)
                path.symlink_to(outside, target_is_directory=True)
                with self.assertRaises(OSError):
                    prepare_recovery_layout(root)
                self.assertEqual(list(outside.iterdir()), [])
                path.unlink()
                saved.rename(path)

    def test_selected_piece_authenticates_actual_bytes(self):
        from rustle_sync.encrypted_objects import ObjectKind, ObjectSealer, MAX_PIECE, replica_membership
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            recovery = root / ".sync" / "Recovery"
            blocks = recovery / "blocks"
            blocks.mkdir(parents=True)
            generation = b"g" * 32
            current = recovery / "CURRENT"
            selector = generation.hex().encode("ascii") + b"\n"
            current.write_bytes(selector)
            key, share = b"k" * 32, b"s" * 32
            sealer = ObjectSealer(key, share, ObjectKind.CONTENT)
            ciphertext = sealer.seal_next(b"fixture")
            digest = sha256(ciphertext).digest()
            block = blocks / digest.hex()
            block.write_bytes(ciphertext)

            def read(secret=key, index=0, length=7, expected=digest):
                return open_selected_piece(root, generation, secret, share,
                                           ObjectKind.CONTENT, sealer.version, index, length, expected)

            self.assertEqual(read(), b"fixture")
            for options in ({"secret": replica_membership(key, share)}, {"index": 1}, {"length": 6},
                            {"length": MAX_PIECE + 1}):
                with self.assertRaises(ValueError):
                    read(**options)
            tamper = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
            block.write_bytes(tamper)
            with self.assertRaises(ValueError):
                read()
            bad_digest = sha256(tamper).digest()
            (blocks / bad_digest.hex()).write_bytes(tamper)
            with self.assertRaises(ValueError):
                read(expected=bad_digest)
            block.write_bytes(ciphertext + b"x")
            with self.assertRaises(ValueError):
                read()
            block.unlink()
            with self.assertRaises(FileNotFoundError):
                read()
            block.symlink_to(blocks / bad_digest.hex())
            with self.assertRaises(OSError):
                read()
            block.unlink()
            block.write_bytes(ciphertext)
            decrypt = recovery_generation.open_piece

            def drift(*args):
                result = decrypt(*args)
                current.write_bytes(b"0" * 64 + b"\n")
                return result

            with patch.object(recovery_generation, "open_piece", side_effect=drift):
                with self.assertRaisesRegex(ValueError, "selector changed"):
                    read()
            self.assertEqual(block.read_bytes(), ciphertext)
            with self.assertRaises(ValueError):
                read()

    def test_stage_selected_content_requires_all_authenticated_pieces(self):
        from rustle_sync.encrypted_objects import ObjectKind, ObjectSealer, MAX_PIECE, replica_membership
        with TemporaryDirectory() as tmp:
            root, staging = Path(tmp) / "replica", Path(tmp) / "staging"
            blocks = root / ".sync/Recovery/blocks"
            blocks.mkdir(parents=True)
            staging.mkdir()
            sentinel = staging / "existing.txt"
            sentinel.write_bytes(b"keep")
            generation, secret, share = b"g" * 32, b"k" * 32, b"s" * 32
            selector = blocks.parent / "CURRENT"
            original_selector = generation.hex().encode("ascii") + b"\n"
            selector.write_bytes(original_selector)
            index = blocks.parent / generation.hex() / "index"
            index.parent.mkdir()
            index_bytes = b"authenticated inventory fixture"
            index.write_bytes(index_bytes)

            def fixture(values):
                sealer = ObjectSealer(secret, share, ObjectKind.CONTENT)
                refs = []
                for index, value in enumerate(values):
                    ciphertext = sealer.seal_next(value)
                    digest = sha256(ciphertext).digest()
                    (blocks / digest.hex()).write_bytes(ciphertext)
                    refs.append((index, len(value), digest))
                return sealer.version, refs

            payload = [b"a" * MAX_PIECE, b"last"]
            version, refs = fixture(payload)
            total = sum(map(len, payload))

            def stage(pieces=refs, length=total, maximum=total, key=secret, out=staging, object_version=version):
                return stage_selected_content(root, out, generation, index_bytes, key, share, object_version,
                                              pieces, length, maximum)

            with stage() as recovered:
                self.assertEqual(recovered.read(), b"".join(payload))
                self.assertEqual(list(staging.iterdir()), [sentinel])
            # Replica secret must not open a plaintext output at all.
            with patch.object(recovery_generation, "TemporaryFile") as temporary:
                with self.assertRaises(ValueError):
                    stage(key=replica_membership(secret, share))
                temporary.assert_not_called()
            reindexed = [(index, length, digest)
                         for index, (_, length, digest) in enumerate(refs[::-1])]
            for options in ({"pieces": refs[::-1]}, {"pieces": reindexed},
                            {"pieces": refs[:1]}, {"pieces": []},
                            {"maximum": total - 1}, {"length": total + 1, "maximum": total + 1},
                            {"out": root}):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    stage(**options)
            late = blocks / refs[-1][2].hex()
            contents = late.read_bytes()
            late.unlink()
            with self.assertRaises(FileNotFoundError):
                stage()
            late.write_bytes(b"x" + contents[1:])
            with self.assertRaises(ValueError):
                stage()
            late.write_bytes(contents)
            index.unlink()
            with self.assertRaises(FileNotFoundError):
                stage()
            index.write_bytes(b"changed index")
            with self.assertRaises(ValueError):
                stage()
            index.write_bytes(index_bytes)
            decrypt = recovery_generation.open_piece

            def drift_index(*args):
                result = decrypt(*args)
                if args[4] == 1:
                    index.write_bytes(b"changed during reconstruction")
                return result

            with patch.object(recovery_generation, "open_piece", side_effect=drift_index):
                with self.assertRaises(ValueError):
                    stage()
            index.write_bytes(index_bytes)

            def drift(*args):
                result = decrypt(*args)
                if args[4] == 1:
                    selector.write_bytes(b"0" * 64 + b"\n")
                return result

            with patch.object(recovery_generation, "open_piece", side_effect=drift):
                with self.assertRaisesRegex(ValueError, "selector changed"):
                    stage()
            self.assertEqual(selector.read_bytes(), b"0" * 64 + b"\n")
            selector.write_bytes(original_selector)

            empty_version, empty_refs = fixture([b""])
            with stage(pieces=empty_refs, length=0, maximum=0, object_version=empty_version) as recovered:
                self.assertEqual(recovered.read(), b"")
            with patch.object(recovery_generation, "TemporaryFile") as temporary:
                with self.assertRaises(ValueError):
                    stage(pieces=empty_refs, length=0, maximum=0, object_version=empty_version,
                          key=replica_membership(secret, share))
                temporary.assert_not_called()
            self.assertEqual(list(staging.iterdir()), [sentinel])
            self.assertEqual(sentinel.read_bytes(), b"keep")

    def test_stage_index_keeps_current_and_refuses_replacement(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            recovery = root / ".sync" / "Recovery"
            old, new = bytes(32), bytes([1]) * 32
            old_path = recovery / old.hex() / "index"
            old_path.parent.mkdir(parents=True)
            old_path.write_bytes(b"old")
            current = recovery / "CURRENT"
            current.write_bytes(old.hex().encode("ascii") + b"\n")
            index = recovery / new.hex() / "index"
            payload = b"synthetic authenticated index"
            digest = sha256(payload).digest()

            def stage(raw, expected=old, generation=new):
                stage_recovery_index(root, generation, expected, BytesIO(raw), len(payload), digest)

            with self.assertRaises(ValueError):
                stage(payload, expected=None)
            self.assertFalse(index.parent.exists())
            for raw in (payload[:-1], payload + b"x", b"x" + payload[1:]):
                with self.assertRaises(ValueError):
                    stage(raw)
                self.assertEqual(list(index.parent.iterdir()), [])
            stage(payload)
            inode = index.stat().st_ino
            stage(payload)
            self.assertEqual(index.stat().st_ino, inode)
            self.assertEqual(index.read_bytes(), payload)
            self.assertEqual(selected_index(root, 3), (old.hex(), b"old"))
            index.write_bytes(b"corrupt")
            with self.assertRaises(ValueError):
                stage(payload)
            self.assertEqual(index.read_bytes(), b"corrupt")
            with self.assertRaises(ValueError):
                stage(payload, generation=old)
            self.assertEqual(old_path.read_bytes(), b"old")
            index.unlink()
            index.symlink_to(old_path)
            with self.assertRaises(OSError):
                stage(payload)
            self.assertEqual(old_path.read_bytes(), b"old")
            self.assertEqual(list(index.parent.iterdir()), [index])

    def test_stage_index_rechecks_selector_after_streaming(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            recovery = root / ".sync" / "Recovery"
            old, new = bytes(32), bytes([1]) * 32
            old_path = recovery / old.hex() / "index"
            old_path.parent.mkdir(parents=True)
            old_path.write_bytes(b"old")
            current = recovery / "CURRENT"
            current.write_bytes(old.hex().encode("ascii") + b"\n")
            payload = b"synthetic authenticated index"
            competing = new.hex().encode("ascii") + b"\n"

            class ChangedSelector(BytesIO):
                def read(self, count=-1):
                    current.write_bytes(competing)
                    return super().read(count)

            with self.assertRaisesRegex(ValueError, "selector changed"):
                stage_recovery_index(root, new, old, ChangedSelector(payload),
                                     len(payload), sha256(payload).digest())
            self.assertEqual(current.read_bytes(), competing)
            self.assertEqual(list((recovery / new.hex()).iterdir()), [])
            self.assertEqual(old_path.read_bytes(), b"old")

    def test_stage_ciphertext_without_overwriting_existing_block(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            recovery = root / ".sync" / "Recovery"
            blocks = recovery / "blocks"
            blocks.mkdir(parents=True)
            current = recovery / "CURRENT"
            current.write_bytes(b"a" * 64 + b"\n")
            payload = b"x" * (2 * 65536 + 3)
            digest = sha256(payload).digest()
            target = blocks / digest.hex()

            def stage(data):
                stage_ciphertext_block(root, BytesIO(data), len(payload), digest)

            for bad in (payload[:-1], payload + b"x", b"y" + payload[1:]):
                with self.assertRaises(ValueError):
                    stage(bad)
                self.assertEqual(list(blocks.iterdir()), [])
            stage(payload)
            inode = target.stat().st_ino
            verify_ciphertext_block(root, len(payload), digest)
            stage(payload)
            self.assertEqual(target.stat().st_ino, inode)
            target.write_bytes(b"corrupt")
            with self.assertRaises(ValueError):
                stage(payload)
            self.assertEqual(target.read_bytes(), b"corrupt")
            self.assertEqual(list(blocks.iterdir()), [target])
            self.assertEqual(current.read_bytes(), b"a" * 64 + b"\n")

    def test_read_only_selected_generation_no_fallback(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            recovery = root / ".sync" / "Recovery"
            old, new = "a" * 64, "b" * 64
            old_index, new_index = recovery / old / "index", recovery / new / "index"
            for path, content in ((old_index, b"old"), (new_index, b"new")):
                path.parent.mkdir(parents=True)
                path.write_bytes(content)
            current = recovery / "CURRENT"
            current.write_bytes(f"{old}\n".encode("ascii"))
            self.assertEqual(selected_index(root, 3), (old, b"old"))
            with self.assertRaises(ValueError):
                selected_index(root, 2)
            current.write_bytes(f"{new}\n".encode("ascii"))
            self.assertEqual(selected_index(root, 3), (new, b"new"))
            new_index.unlink()
            with self.assertRaises(OSError):
                selected_index(root, 3)
            new_index.symlink_to(old_index)
            with self.assertRaises(OSError):
                selected_index(root, 3)
            for bad in (new, f"{new.upper()}\n", f"{new}\n\n"):
                current.write_bytes(bad.encode("ascii"))
                with self.assertRaises(ValueError):
                    selected_index(root, 3)
            self.assertEqual(old_index.read_bytes(), b"old")

    def test_immutable_block_must_match_authenticated_reference(self):
        from hashlib import sha256
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            blocks = root / ".sync" / "Recovery" / "blocks"
            blocks.mkdir(parents=True)
            payload = b"x" * (2 * 65_536 + 3)
            digest = sha256(payload).digest()
            target = blocks / digest.hex()
            with self.assertRaises(OSError):
                verify_ciphertext_block(root, len(payload), digest)

            target.write_bytes(payload)
            verify_ciphertext_block(root, len(payload), digest)
            for length in (len(payload) + 1, len(payload) - 1):
                with self.assertRaisesRegex(ValueError, "length mismatch"):
                    verify_ciphertext_block(root, length, digest)

            target.write_bytes(b"y" * len(payload))
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                verify_ciphertext_block(root, len(payload), digest)
            target.unlink()
            unrelated = root / "other"
            unrelated.write_bytes(payload)
            target.symlink_to(unrelated)
            with self.assertRaises(OSError):
                verify_ciphertext_block(root, len(payload), digest)
            self.assertEqual(unrelated.read_bytes(), payload)


    def test_selected_recovery_generation_matches_shared_disk_contract(self):
        vectors = Path(__file__).resolve().parents[2] / "rust/src/recovery_generation_vectors.json"
        old, new = json.loads(vectors.read_text(encoding="utf-8"))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            recovery = root / ".sync" / "Recovery"
            blocks = recovery / "blocks"
            blocks.mkdir(parents=True)
            for item in (old, new):
                raw = item["index"].encode("ascii")
                stage_recovery_index(root, bytes.fromhex(item["id"]), None,
                                     BytesIO(raw), len(raw), sha256(raw).digest())
            current = recovery / "CURRENT"
            def publish(item, expected, *, known_index=None):
                raw = item["index"].encode("ascii") if known_index is None else known_index
                publish_recovery_generation(
                    root, bytes.fromhex(item["id"]), bytes.fromhex(expected) if expected else None,
                    (len(raw), sha256(raw).digest()),
                    ((len(item["block"]), bytes.fromhex(item["digest"])),),
                    max_references=1, max_declared_bytes=64,
                )

            (blocks / old["digest"]).write_bytes(old["block"].encode("ascii"))
            publish(old, None)

            def check_selected(item, *, authenticated_index=None):
                raw = item["index"].encode("ascii") if authenticated_index is None else authenticated_index
                verify_selected_generation(
                    root, bytes.fromhex(item["id"]), raw,
                    ((len(item["block"]), bytes.fromhex(item["digest"])),),
                    max_references=1, max_declared_bytes=64,
                )

            check_selected(old)
            budgets = json.loads(vectors.with_name("recovery_budget_vectors.json").read_text())
            for budget in budgets:
                with self.subTest(budget=budget):
                    refs = ((budget.get("length", len(old["block"])), bytes.fromhex(old["digest"])),) * budget["count"]
                    def verify(path):
                        verify_selected_generation(path, bytes.fromhex(old["id"]),
                                                   old["index"].encode("ascii"), refs,
                                                   max_references=budget["references"],
                                                   max_declared_bytes=budget["bytes"])
                    def publish_with_budget(path, candidate=old["id"]):
                        raw = old["index"].encode("ascii")
                        ident = bytes.fromhex(old["id"])
                        publish_recovery_generation(path, bytes.fromhex(candidate), ident, (len(raw), sha256(raw).digest()), refs,
                            max_references=budget["references"], max_declared_bytes=budget["bytes"])
                    if budget["valid"]:
                        verify(root)
                        publish_with_budget(root)
                    else:
                        # Rejection must occur before touching even a missing root.
                        with self.assertRaisesRegex(ValueError, "budget|excessive|length"):
                            verify(root / "missing")
                        with self.assertRaisesRegex(ValueError, "budget|excessive|length"):
                            publish_with_budget(root / "missing")
                        with self.assertRaisesRegex(ValueError, "budget|excessive|length"):
                            publish_with_budget(root, new["id"])
                        self.assertEqual(current.read_bytes(), (old["id"] + "\n").encode("ascii"))
            with self.assertRaisesRegex(ValueError, "selector changed"):
                check_selected(new)
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                check_selected(old, authenticated_index=b"x" * len(old["index"]))
            with self.assertRaisesRegex(ValueError, "length mismatch"):
                check_selected(old, authenticated_index=b"x")

            # A subsequent trusted read must not follow another generation or
            # an attacker-substituted index or block. No recovery write is made.
            old_index = recovery / old["id"] / "index"
            old_path = blocks / old["digest"]
            raw = old_index.read_bytes()
            old_index.write_bytes(b"x" * len(raw))
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                check_selected(old)
            old_index.write_bytes(raw)
            raw_block = old_path.read_bytes()
            old_path.unlink()
            with self.assertRaises(FileNotFoundError):
                check_selected(old)
            old_path.symlink_to(old_index)
            with self.assertRaises(OSError):
                check_selected(old)
            old_path.unlink()
            old_path.write_bytes(raw_block)

            # Change CURRENT after successful block verification, using the
            # actual on-disk selector; the read-only preflight must refuse.
            verify_stream = recovery_generation._verify_ciphertext_stream

            def change_after_block(stream, length, digest):
                verify_stream(stream, length, digest)
                if digest.hex() == old["digest"]:
                    competing = recovery / ".competing"
                    competing.write_bytes((new["id"] + "\n").encode("ascii"))
                    competing.replace(current)

            with patch.object(recovery_generation, "_verify_ciphertext_stream", side_effect=change_after_block):
                with self.assertRaisesRegex(ValueError, "selector changed"):
                    check_selected(old)
            self.assertEqual(current.read_bytes(), (new["id"] + "\n").encode("ascii"))
            self.assertEqual(old_index.read_bytes(), raw)
            self.assertEqual(old_path.read_bytes(), raw_block)
            current.write_bytes((old["id"] + "\n").encode("ascii"))

            def verify_selected():
                # These synthetic references are trusted test inputs. This is
                # not a signed index or an end-to-end v5 restore.
                generation, index = selected_index(root, 64)
                item = {case["id"]: case for case in (old, new)}[generation]
                self.assertEqual(index, item["index"].encode("ascii"))
                verify_ciphertext_block(root, len(item["block"]), bytes.fromhex(item["digest"]))
                return generation

            # A staged but incomplete replacement never becomes selected.
            with self.assertRaises(FileNotFoundError):
                publish(new, old["id"])
            self.assertEqual(verify_selected(), old["id"])
            # A full-length but corrupted staged block must also leave CURRENT alone.
            (blocks / new["digest"]).write_bytes(b"X" * len(new["block"]))
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                publish(new, old["id"])
            self.assertEqual(verify_selected(), old["id"])
            (blocks / new["digest"]).write_bytes(new["block"].encode("ascii"))
            with self.assertRaisesRegex(ValueError, "selector changed"):
                publish(new, None)
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                publish(new, old["id"], known_index=b"x" * len(new["index"]))
            self.assertEqual(verify_selected(), old["id"])
            third = b"c" * 64 + b"\n"
            fsync = os.fsync

            def change_current_after_pointer_sync(fd):
                fsync(fd)
                if list(recovery.glob(".CURRENT-*")):
                    competing = recovery / ".competing"
                    competing.write_bytes(third)
                    competing.replace(current)

            with patch("rustle_sync.recovery_generation.os.fsync", side_effect=change_current_after_pointer_sync):
                with self.assertRaisesRegex(ValueError, "selector changed"):
                    publish(new, old["id"])
            self.assertEqual(current.read_bytes(), third)
            self.assertFalse(list(recovery.glob(".CURRENT-*")))
            current.write_bytes((old["id"] + "\n").encode("ascii"))
            publish(new, old["id"])
            self.assertEqual(verify_selected(), new["id"])
            check_selected(new)
            with self.assertRaisesRegex(ValueError, "selector changed"):
                check_selected(old)
            self.assertFalse(list(recovery.glob(".CURRENT-*")))

            # A corrupt committed block is an error, not a reason to prefer
            # the still complete preceding generation.
            (blocks / new["digest"]).write_bytes(b"HELLO")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                verify_selected()
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                check_selected(new)
            self.assertEqual(current.read_bytes(), (new["id"] + "\n").encode("ascii"))
            self.assertEqual((blocks / old["digest"]).read_bytes(), old["block"].encode("ascii"))
