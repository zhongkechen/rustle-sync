# Tombstone-heavy manifest serving (issue #106)

[简体中文](tombstone_manifest.zh-CN.md)

This evaluates a narrow, protocol-compatible improvement: `get_files` and
`get_files_next` serve page cursors over the already verified snapshot, not
a fresh full-index scan and queue of all matching entries. The Rust cursor
owns the immutable tree and clones at most one page (256 entries); the Python
cursor stores ranges over the tree's existing sorted path tuple. Duplicate
and covered prefixes collapse in component order, retaining exact signed
entries, including tombstones. Each response has the same exact remaining
count. A fresh `get_root` on the same channel discards its previous cursor;
other channels keep their independent snapshots. Existing signature checks,
authorization, manifest budgets, visibility and version comparison are
unchanged. No cache or SQLite format is added or changed.

## Reproduction

Use the same Python runner environment with the package installed, filesystem
and build profile for each daemon binary:

```sh
python3 benchmarks/measure_tombstone_manifest.py --target /path/to/baseline \
  --entries 1000 20000 200000 --live-entries 66 --idle-seconds 1
python3 benchmarks/measure_tombstone_manifest.py --target /path/to/candidate \
  --entries 1000 20000 200000 --live-entries 66 --idle-seconds 1
# Optional actual stopped-volume handoff (same disposable volume, no overlap)
python3 benchmarks/measure_tombstone_manifest.py --target /path/to/python-cli \
  --restart-target /path/to/rust-cli --entries 1000
```

The script uses a deterministic fixture-only signing key and seeds canonical
A/B records via the v1 Store **only after the target stops**. The target runs
as a read-only selective share with no discovery and no remote peers except
the local wire client. The 66 live records represent undownloaded files.
It measures cold readiness, time to advertised root, short idle RSS while
the state channel holds that root, median of ten narrow two-record queries,
first-page delay and RSS with the cursor active, and total full-inventory
time including client decoding and verifying every signature. The cursor
includes exact signed main and signature bytes (and unchanged availability).
It commits a newer signed recreation of one tombstone while stopped, reopens
the volume, and verifies every paginated entry and the new advertised root
again. Expected roots and ordered byte digests are streamed independently
from SQLite. The optional restart executable validates an actual volume
handoff. Reported SQLite storage includes the database, WAL and SHM if
present. Linux RSS and high-water RSS are read from `/proc/<pid>/status`.

## Observed development-host results

One run per configuration, Linux x86-64/glibc 2.41, CPython 3.13.5,
cryptography 51.0.1, Rust 1.101.0 debug builds with the repository's existing
curve-optimizing dev profile. Baseline Rust was built from the implementation
at `325742e` (master `78fcc9d` only changed docs); baseline Python's tree and
peer modules matched that master. Candidate used the same toolchain. Other
compilations and tests ran on the shared host, so the timings are indicative,
not controlled release throughput measurements. Each case had 66 live records
and one second of idle sampling.

| Implementation | Tombstones | Idle RSS (MiB) | First-page RSS (MiB) | Peak RSS (MiB) | Narrow median (ms) | First page (ms) | Full inventory (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Python baseline | 1,000 | 40.4 | 41.2 | 41.4 | 8.02 | 134.2 | 1.43 |
| Python cursor | 1,000 | 42.0 | 42.7 | 42.5 | 0.38 | 41.5 | 0.32 |
| Python baseline | 20,000 | 103.8 | 107.5 | 107.6 | 39.46 | 80.5 | 8.41 |
| Python cursor | 20,000 | 105.8 | 108.2 | 107.9 | 1.65 | 60.3 | 11.81 |
| Rust baseline | 1,000 | 27.5 | 29.6 | 29.4 | 1.03 | 31.9 | 0.35 |
| Rust cursor | 1,000 | 27.5 | 28.1 | 28.1 | 0.76 | 28.9 | 0.31 |
| Rust baseline | 20,000 | 117.5 | 155.3 | 155.3 | 21.90 | 314.2 | 11.20 |
| Rust cursor | 20,000 | 119.3 | 119.6 | 119.1 | 0.59 | 27.4 | 7.89 |

RSS/HWM values are Linux process counters, not allocator accounting;
sampled RSS can differ slightly from the reported high-water value.

| Implementation | Tombstones | Cold start (s) | Root (s) | Stopped SQL recreation (ms) | Restart (s) | Recreated full inventory (s) | Stopped DB (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Python baseline | 1,000 | 1.91 | 0.43 | 44.8 | 1.09 | 0.42 | 0.49 |
| Python cursor | 1,000 | 0.53 | 0.06 | 6.4 | 0.78 | 0.30 | 0.49 |
| Python baseline | 20,000 | 1.40 | 1.58 | 12.1 | 0.89 | 7.27 | 7.61 |
| Python cursor | 20,000 | 1.10 | 1.90 | 9.0 | 1.03 | 8.09 | 7.61 |
| Rust baseline | 1,000 | 0.18 | 0.21 | 12.1 | 0.18 | 0.28 | 0.49 |
| Rust cursor | 1,000 | 0.28 | 0.10 | 17.8 | 0.18 | 0.42 | 0.49 |
| Rust baseline | 20,000 | 2.72 | 1.04 | 14.1 | 4.73 | 8.20 | 7.61 |
| Rust cursor | 20,000 | 3.22 | 1.10 | 63.5 | 2.83 | 11.66 | 7.61 |

For each size, the initial and recreated full bencoded manifest digests
matched across both implementations and both revisions. The 1,000-tombstone
fixture additionally passed both real stopped-volume switch directions with
the candidate. The 20,000-row Rust test shows the important memory change:
idle RSS was essentially unchanged, but active first-page extra RSS went from
about 38 MiB to about 0.3 MiB. In this workload narrow query latency fell in
both implementations; Python's memory was essentially unchanged and
full-inventory timing was not uniformly faster. Startup, update and
restart times remain sensitive to storage and host load; the patch does not
optimize those operations.

## Remaining work

This does not complete #106. The full signed index and snapshot tree still
remain in memory, Rust still counts matched paths for an exact non-root
continuation count, and the full inventory still traverses every requested
record. The optimization neither garbage-collects nor compresses
tombstones. It does not change canonical SQLite, incremental import or
Merkle hashing. It is not a benchmark of the initial import, write-path
crash recovery, a corrupted disk cache (none added), returning offline peers,
long-running multi-peer memory retention, or actual third-party
interoperability. The 200,000-row run is supported by the script but was not
run under the shared host's concurrent memory pressure. Measure on an
isolated host using release builds, including the existing
[initial import benchmark](measure_tombstone_import.py), before making
larger memory-layout changes.
