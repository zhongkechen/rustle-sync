# SPDX-License-Identifier: MPL-2.0
"""Cross-language protected-object codec fixture, not daemon handoff."""

import sys
from pathlib import Path
from rustle_sync.protected_object import open_object, seal, Purpose
from rustle_sync.volume_key import VolumeKey

key = VolumeKey.unlock(Path(sys.argv[1]).read_bytes(), bytes(range(32)))
obj = b"x" * 32
base = Path(sys.argv[2])
with (base / "rust-object").open("rb") as src, (base / "python-verified").open("wb") as dst:
    open_object(src, dst, key, Purpose.ARCHIVE, obj, (base / "rust-generation").read_bytes())
with (base / "python-verified").open("rb") as src, (base / "python-object").open("wb") as dst:
    generation = seal(src, dst, key, Purpose.TRANSFER, obj, (base / "python-verified").stat().st_size)
(base / "python-generation").write_bytes(generation)
