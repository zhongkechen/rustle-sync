# Compare Linux allocator retention

English | [简体中文](allocator.zh-CN.md)

Issue [#517](https://github.com/zhongkechen/rustle-sync/issues/517) concerns memory
retained after a large selective-share reconciliation, even when glibc's
`MALLOC_ARENA_MAX=2` limits the number of arenas. The number of arenas is not
a bound on their combined size. This optional development benchmark compares
glibc with an externally supplied jemalloc shared library. It does not make
jemalloc a Rustle dependency or a default allocator.

## Run the experiment

Build the same **dynamically linked Linux glibc x86-64 or aarch64 release
executable** for both arms. Obtain jemalloc from your distribution's trusted
package repository, find the actual shared-library path (e.g.
`/usr/lib/x86_64-linux-gnu/libjemalloc.so.2`), and supply it explicitly.
Do not preload libraries of unknown provenance. No downloads, privileged
operations or installed-service changes are performed by the benchmark.

```sh
cargo build --release --locked --manifest-path rust/Cargo.toml
python3 benchmarks/measure_allocator.py \
  --binary "$PWD/rust/target/release/rustle-sync" \
  --jemalloc-library /usr/lib/x86_64-linux-gnu/libjemalloc.so.2 \
  --entries 20000 --live-entries 66 --peers 10 \
  --idle-seconds 0 600 3600 --repeats 2 \
  --work-dir /absolute/path/on/test-disk > allocator-results.jsonl
```

The command defaults to 20,000 signed tombstones, 66 live files, ten distinct
TCP peer identities, and idle checkpoints at 0, 600 and 3,600 seconds. The idle
checkpoints share the same start; the last one is one hour total, not an
additional hour after the ten-minute sample. Two repetitions reverse the
order of the paired runs to help reduce warming bias; each receiver starts
from a newly created disposable volume. A full run can take several hours.
For a quick functional smoke check, use `--entries 32 --live-entries 3
--peers 2 --idle-seconds 0 3`. Small or short trials must not be treated as
production-scale conclusions. A 100,000-tombstone run with many peers can
consume substantial memory, disk space and time; choose a test host that can
support it. The benchmark never reads your real share or service state.

Both arms use the exact same executable and the same independently seeded
peer instances (all running glibc with two arenas). The receiver-only child
environment explicitly removes inherited allocator knobs and sets
`MALLOC_ARENA_MAX=2`. The candidate additionally sets `LD_PRELOAD` to the
trusted library and, unless overridden using `--jemalloc-conf`, sets:

```text
background_thread:true,dirty_decay_ms:1000,muzzy_decay_ms:1000,abort_conf:true
```

Dynamic linker binding diagnostics must confirm that `malloc`, `calloc`,
`realloc`, `free` and `posix_memalign` actually bind to the chosen library
when executing the Rust binary. During each actual daemon trial the process
maps are also checked. A static musl build or an executable with incompatible
allocator bindings is not a valid input for this experiment. The candidate's
version is queried with jemalloc's `mallctl` interface. An invalid candidate
or a failed readiness, transfer, process-counter or integrity check fails the
run; a missing measurement is not reported as zero.

## Workload and measurements

1. Create files in a disposable owner share and delete all but the retained
   live set; verify the expected number of signed deletion records.
2. Seed each assisting peer through a real isolated loopback sync. The
   helpers have independent device IDs and their signed index and selective
   placeholders must match the owner. No database cloning or synthetic
   allocator microbenchmark is involved.
3. Join a fresh read-only selective receiver initially paused, assign the
   owner and all helper addresses, then release the pause. Only direct TCP
   is enabled; LAN discovery, DHT, uTP, Tracker and Relay are disabled. Set
   the maximum outgoing peers to the requested count (up to 16).
4. Record per-receiver time to first indexed row, time to complete import,
   CPU time, process storage writes and RSS. Wait for all requested peer
   identities to be observed using matching TCP roster rows before starting
   the idle clock. Sample the number of actual established outbound sockets
   owned by the receiver to the known peer ports; the sampled simultaneous
   peak is a **lower bound**, and is reported separately from the distinct
   authenticated peer count. Configuring ten peers is not evidence that ten
   sockets were simultaneously established.
5. Keep the peers up, with no file changes and no management file-list
   polling during idle. Ongoing normal reconciliation is allowed; the
   default 600-second rescan interval remains in effect. Sample CPU and
   memory at the requested idle checkpoints in the **same process**.
   Verify the exact signed history and placeholder set again, then request
   one retained file and check the byte digest, verify signed history
   unchanged, and require graceful receiver shutdown.

Every successful pair emits one environment JSON record and one result JSON
record per receiver. The environment records both bound libraries,
architecture, kernel, glibc/jemalloc versions, CPU count, candidate settings,
executable/library SHA-256 and byte sizes. The results contain process
`/proc/<pid>/status` `VmHWM`, RSS and anonymous RSS from
`/proc/<pid>/smaps_rollup` at checkpoints, CPU seconds (user + system) from
`/proc/<pid>/stat`, and `/proc/<pid>/io` storage write bytes. CPU at each
checkpoint is cumulative; `import_cpu_seconds` and `idle_cpu_seconds` are
phase deltas. Peak RSS is the kernel process high-water mark, not a sampled
maximum or the entire container's memory. Storage write bytes include
process-level writes; they are not SQLite transaction counts. Both receiver
arms use the same unmodified binary; the size of the preloaded shared object
is separately reported, not a hypothetical statically linked package size.

Compare bytes in MiB (1 MiB = 1,048,576 bytes), absolute CPU seconds and import
times across paired iterations. Idle resident memory depends on live index
size, kernel, purge policy, peer traffic, filesystem and other processes.
Merely retaining less RSS at one short checkpoint does not establish lower
steady-state memory or CPU overhead in production.

Jemalloc 5.3.0's [upstream COPYING](https://github.com/jemalloc/jemalloc/blob/5.3.0/COPYING)
permits source and binary redistribution subject to retaining notices and
disclaimers (BSD-style terms; individual files may specify exceptions). This
experiment neither bundles nor redistributes the library. A future packaged
allocator choice would need an explicit third-party notices and compatibility
review for the actual dependency build and cross-platform release tests;
Linux musl, macOS and Windows builds are untouched.

## Measured pilot results

The following is **one observed paired run** on 2026-12-30 using release
Rustle Sync 0.6.1 at commit
`78fcc9da59edda1dc76a015110e3f7ccd5cd98ab`, Rust 1.101.0, Linux x86-64
(kernel 6.18.64, glibc 2.41), jemalloc 5.3.0 (configuration above) and nine
logical CPUs. The machine was shared with other development work, and
glibc ran first. The two arms both observed ten distinct authenticated TCP
peer identities **and a sampled peak of ten simultaneous established
outbound TCP sockets**. Each imported 20,000 signed tombstones and 66 live
entries, with exact signed-record and placeholder verification before and
after idle, and a verified on-demand download and clean exit.

Run with `--entries 20000 --live-entries 66 --peers 10 --idle-seconds 0 30
60 --repeats 1 --timeout 180`. The [raw measured JSON lines](results/allocator-pilot-2026-12-30.jsonl)
also record the binary and library SHA-256 and unrounded observations.

| Receiver observation | glibc (2 arenas) | jemalloc (1 s decay, background purge) |
| --- | ---: | ---: |
| Pre-import RSS (MiB) | 11.3 | 18.9 |
| Process peak RSS (MiB) | 2,045.0 | 1,986.6 |
| RSS at completed import (MiB) | 2,042.0 | 1,341.0 |
| RSS at idle start (MiB) | 2,042.0 | 1,044.8 |
| RSS after 30 s idle (MiB) | 2,026.9 | 183.5 |
| RSS after 60 s idle (MiB) | 2,026.9 | 183.6 |
| Anonymous RSS after 60 s (MiB) | 2,019.0 | 172.8 |
| Observed time to first row (s) | 5.867 | 3.602 |
| Observed time to completed import (s) | 20.185 | 13.180 |
| Process CPU during import (s) | 34.97 | 27.87 |
| Process CPU during 60 s idle (s) | 8.87 | 7.90 |
| Import storage writes (MiB) | 20.73 | 20.42 |

Both experiments used the same 12,696,776-byte executable; the separately
installed jemalloc library was 843,416 bytes. The 60-second RSS difference
was approximately 90.9% in this run, while peak RSS was similar. This is
evidence of substantially less short-term retention under this workload,
not evidence that peak allocations were eliminated. The initial RSS cost
was higher with jemalloc. Since the system was shared and there was only
one iteration per arm, import time and CPU differences are descriptive,
not a demonstrated performance advantage or an overhead guarantee.

A decision about the default allocator is deferred: repeat with alternating
order on a quiet host, measure at the requested 10-minute and one-hour
checkpoints using the issue's glibc 2.36 environment, test 100k tombstones,
and compare an actual production-like peer topology and cross-platform
builds. This pilot cannot establish the issue's requested steady-state
working-set guarantee or third-party peer performance.
