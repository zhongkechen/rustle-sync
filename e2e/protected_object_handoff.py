# SPDX-License-Identifier: MPL-2.0
"""Cross-language protected-object codec fixture, not daemon handoff."""

import sys
from pathlib import Path
from rustle_sync.protected_object import open_object, seal_durable, Purpose
from rustle_sync.volume_key import VolumeKey

key = VolumeKey.unlock(Path(sys.argv[1]).read_bytes(), bytes(range(32)))
obj = b"x" * 32
base = Path(sys.argv[2])
objects = base / "objects"
rust_generation = (base / "rust-generation").read_bytes()
with (objects / obj.hex() / rust_generation.hex()).open("rb") as src, (base / "python-verified").open("wb") as dst:
    open_object(src, dst, key, Purpose.ARCHIVE, obj, rust_generation)
with (base / "python-verified").open("rb") as src:
    generation = seal_durable(src, objects, key, Purpose.TRANSFER, obj, (base / "python-verified").stat().st_size)
(base / "python-generation").write_bytes(generation)
