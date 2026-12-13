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
        open_object(BytesIO(valid), BytesIO(), key, Purpose.DEVICE_LINK, obj, generation)
        for bad in (valid[:-1], valid + b"x", valid[:-1] + bytes([valid[-1] ^ 1])):
            with self.assertRaises(ValueError):
                open_object(BytesIO(bad), BytesIO(), key, Purpose.DEVICE_LINK, obj, generation)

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
            open_object(BytesIO(bad), BytesIO(), key, Purpose.PARTIAL, obj, ga)
        with self.assertRaises(ValueError):
            open_object(BytesIO(a.getvalue()), BytesIO(), key, Purpose.PARTIAL, obj, gb)
