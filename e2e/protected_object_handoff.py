# SPDX-License-Identifier: MPL-2.0
"""Cross-language protected-object codec fixture, not daemon handoff."""

import sys
from io import BytesIO
from pathlib import Path
from rustle_sync.protected_object import (
    decode_reference_record, encode_reference_record, open_object, seal_durable, stage_referenced, verify_referenced, Purpose,
)
from rustle_sync.volume_key import VolumeKey

key = VolumeKey.unlock(Path(sys.argv[1]).read_bytes(), bytes(range(32)))
obj = b"x" * 32
base = Path(sys.argv[2])
objects = base / "objects"
rust_generation = (base / "rust-generation").read_bytes()
length = int(sys.argv[3])
ciphertext = objects / obj.hex() / rust_generation.hex()
for incorrect in (length - 1, length + 1):
    with ciphertext.open("rb") as src:
        output = BytesIO()
        try:
            open_object(src, output, key, Purpose.ARCHIVE, obj, rust_generation, incorrect)
        except ValueError as exc:
            assert "extent differs from its reference" in str(exc)
        else:
            raise AssertionError("accepted ciphertext with a mismatched reference extent")
        assert output.getvalue() == b""
with ciphertext.open("rb") as src, (base / "python-verified").open("wb") as dst:
    open_object(src, dst, key, Purpose.ARCHIVE, obj, rust_generation, length)
with (base / "python-verified").open("rb") as src:
    generation = seal_durable(src, objects, key, Purpose.TRANSFER, obj, (base / "python-verified").stat().st_size)
(base / "python-generation").write_bytes(generation)

stage = base / "stage"
ordered = (base / "rust-parts").read_bytes()
verify_referenced(objects, key, Purpose.ARCHIVE, ordered, max_parts=2, max_bytes=length)
for purpose, limit in ((Purpose.TRANSFER, length), (Purpose.ARCHIVE, length - 1)):
    try:
        verify_referenced(objects, key, purpose, ordered, max_parts=2, max_bytes=limit)
    except ValueError:
        pass
    else:
        raise AssertionError("verified wrong purpose or byte budget")

with stage_referenced(objects, stage, key, Purpose.ARCHIVE, ordered, max_parts=2, max_bytes=length) as reconstructed:
    assert reconstructed.read() == (base / "python-verified").read_bytes()
try:
    stage_referenced(objects, stage, key, Purpose.ARCHIVE, ordered, max_parts=2, max_bytes=length - 1)
except ValueError as exc:
    assert "total exceeds its limit" in str(exc)
else:
    raise AssertionError("accepted a payload beyond the byte budget")

tail_id, tail_generation, _ = decode_reference_record(ordered, 2)[-1]
tail = objects / tail_id.hex() / tail_generation.hex()
preserved = tail.with_suffix(".saved")
original = tail.read_bytes()
corrupt = original[:-1] + bytes([original[-1] ^ 1])
tail.write_bytes(corrupt)
try:
    verify_referenced(objects, key, Purpose.ARCHIVE, ordered, max_parts=2, max_bytes=length)
except ValueError:
    pass
else:
    raise AssertionError("verified corrupted final extent")
assert tail.read_bytes() == corrupt
tail.write_bytes(original)

tail.rename(preserved)
try:
    verify_referenced(objects, key, Purpose.ARCHIVE, ordered, max_parts=2, max_bytes=length)
except OSError:
    pass
else:
    raise AssertionError("verified missing final extent")

tail.symlink_to(preserved)
try:
    verify_referenced(objects, key, Purpose.ARCHIVE, ordered, max_parts=2, max_bytes=length)
except OSError:
    pass
else:
    raise AssertionError("verified symlink replacing final extent")

try:
    stage_referenced(objects, stage, key, Purpose.ARCHIVE, ordered, max_parts=2, max_bytes=length)
except OSError:
    pass
else:
    raise AssertionError("followed a symlink replacing a protected extent")
assert preserved.read_bytes() == original
assert list(stage.iterdir()) == []

parts = []
with (base / "python-verified").open("rb") as src:
    for ident, part_length in ((b"y" * 32, 19), (b"z" * 32, length - 19)):
        part = src.read(part_length)
        version = seal_durable(BytesIO(part), objects, key, Purpose.TRANSFER, ident, part_length)
        parts.append((ident, version, part_length))
(base / "python-parts").write_bytes(encode_reference_record(parts, 2))
assert list(stage.iterdir()) == []
