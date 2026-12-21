# SPDX-License-Identifier: MPL-2.0
from io import BytesIO
import unittest

from rustle_sync.protected_object import CHUNK, HEADER_SIZE, Purpose, open_object, seal
from rustle_sync.volume_key import VolumeKey


class ProtectedObjectTests(unittest.TestCase):
    def test_empty_is_authenticated(self):
        key = VolumeKey.generate()
        sealed = BytesIO()
        obj = b"i" * 32
        generation = seal(BytesIO(), sealed, key, Purpose.DEVICE_LINK, obj, 0)
        valid = sealed.getvalue()
        self.assertEqual(len(valid), HEADER_SIZE + 16)
        open_object(BytesIO(valid), BytesIO(), key, Purpose.DEVICE_LINK, obj, generation, 0)
        for bad in (valid[:-1], valid + b"x", valid[:-1] + bytes([valid[-1] ^ 1])):
            with self.assertRaises(ValueError):
                open_object(BytesIO(bad), BytesIO(), key, Purpose.DEVICE_LINK, obj, generation, 0)

    def test_reject_reordered_chunks_and_use_new_generation(self):
        key = VolumeKey.generate()
        clear = b"a" * CHUNK + b"b" * CHUNK
        obj = b"i" * 32
        a, b = BytesIO(), BytesIO()
        ga = seal(BytesIO(clear), a, key, Purpose.PARTIAL, obj, len(clear))
        gb = seal(BytesIO(clear), b, key, Purpose.PARTIAL, obj, len(clear))
        self.assertNotEqual(ga, gb)
        self.assertNotEqual(a.getvalue(), b.getvalue())
        offset = HEADER_SIZE + 16
        between = offset + CHUNK + 16
        bad = a.getvalue()[:offset] + a.getvalue()[between:] + a.getvalue()[offset:between]
        with self.assertRaises(ValueError):
            open_object(BytesIO(bad), BytesIO(), key, Purpose.PARTIAL, obj, ga, len(clear))
        with self.assertRaises(ValueError):
            open_object(BytesIO(a.getvalue()), BytesIO(), key, Purpose.PARTIAL, obj, gb, len(clear))

    def test_durable_publish_keeps_prior_generation_on_short_read(self):
        from pathlib import Path
        import tempfile
        from rustle_sync.protected_object import seal_durable

        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            key = VolumeKey.generate()
            obj = b"i" * 32
            p = Purpose.ARCHIVE
            gen = seal_durable(BytesIO(b"first"), root, key, p, obj, 5)
            expected = root / obj.hex() / gen.hex()
            with self.assertRaises(ValueError):
                seal_durable(BytesIO(b"x"), root, key, p, obj, 2)
            self.assertEqual(list(root.iterdir()), [expected.parent])
            self.assertEqual(list(expected.parent.iterdir()), [expected])
            output = BytesIO()
            with expected.open("rb") as src:
                open_object(src, output, key, p, obj, gen, 5)
            self.assertEqual(output.getvalue(), b"first")


    def test_durable_publish_rejects_symlink_for_object_directory(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from rustle_sync.protected_object import seal_durable

        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            root, other = base / "objects", base / "unrelated"
            root.mkdir()
            other.mkdir()
            obj = b"i" * 32
            (root / obj.hex()).symlink_to(other, target_is_directory=True)
            with self.assertRaises(OSError):
                seal_durable(BytesIO(b"first"), root, VolumeKey.generate(), Purpose.PARTIAL, obj, 5)
            self.assertEqual(list(other.iterdir()), [])

    def test_durable_publish_rejects_symlink_for_store_root(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from rustle_sync.protected_object import seal_durable

        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside"
            outside.mkdir()
            root = base / "objects"
            root.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(OSError):
                seal_durable(BytesIO(b"first"), root, VolumeKey.generate(),
                             Purpose.PARTIAL, b"i" * 32, 5)
            self.assertEqual(list(outside.iterdir()), [])
