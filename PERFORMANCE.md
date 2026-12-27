# Performance

## Validation cost on macOS

On Apple silicon with Rust 1.100, the same release harness and 83 hidden
paths gave the following medians before and after adding validation.
Each result is one run of 51 batches. Small differences can reflect host noise.

| Operation | Before | After |
| --- | ---: | ---: |
| Policy construction, existing tmp | 78.528 µs | 79.345 µs |
| Seatbelt profile | 37.970 µs | 38.500 µs |
| Command construction | 0.369 µs | 0.391 µs |
| Standalone policy validation | — | 16.552 µs |

### Following links in the hidden list

Policy construction now looks up each hidden path so that a credential behind
a link is hidden under its real name too. Three interleaved runs of
`make bench` on an Apple M1 Pro, 2026-12-23, against `fbfd341`:

| Operation | Before | After |
| --- | --- | --- |
| Policy construction, existing tmp | 62.0, 61.4, 59.2 µs | 130.7, 131.1, 130.9 µs |
| Seatbelt profile | 40.2, 39.3, 39.3 µs | 39.7, 39.1, 41.2 µs |

The fixture home is nearly empty. Each hidden path that exists costs one more
path resolution. On Linux (aarch64 VM, kernel 6.17, Bubblewrap 0.11.0), 250
interleaved launches of `/usr/bin/true` with one granted port had medians of
19.26 ms before and 20.68 ms after for `spawn_contained`, and 20.98 ms and
21.15 ms for `contain`. The p95 was 42 to 48 ms for every build, so these runs
do not resolve a difference of this size. A send and receive pair on a local
socket took 801 ns before and 808 ns after the added send rules.

### Links at launch and the Apple tool cache

Measured on 2026-12-24 against `ba1dd15`, two interleaved runs each. macOS is
version 27.2 on Apple silicon. Linux is an aarch64 VM with kernel 6.17 and
Bubblewrap 0.12.0.

| Operation | Before | After |
| --- | --- | --- |
| macOS `contain` preparation | 68.5, 72.0 µs | 184.0, 194.7 µs |
| Linux Bubblewrap arguments | 383.2, 368.9 µs | 114.7, 113.8 µs |
| Loopback relay, 1 GiB one way | 1.75, 1.96 GiB/s | 2.09, 2.32 GiB/s |

macOS now follows links in the policy at every launch. Linux no longer compares
hidden paths with toolchain folders that do not exist. Linux launch times did not
change measurably.

Inside the macOS sandbox, `/usr/bin/git --version` took 1.8 s and
`/usr/bin/python3 -c 0` took 2.2 s (medians of five) because the shims could not
read their lookup cache. With that file readable they take 36 ms and 69 ms once
the host has run each tool with the workload's `HOME`, and 158 ms and 229 ms
before that. Calling the tools by
their real path was never affected.

A search, a parse of 4,007 files and a file listing over Home Assistant (11,333
Python files) gave the same results inside and outside the sandbox on both systems.

The native example separately reports wall time from launch preparation
through parent and child exit. This includes the verification workload and
any intentional timeout. A single run does not establish launch overhead.

## Windows release measurements

Windows x86-64, Rust 1.100.1, default features, standalone lockfile, 2026-12-12.
These are local measurements. Timing depends on filesystem activity and host load.

| Preparation operation | Calls per sample | Median | p95 |
| --- | ---: | ---: | ---: |
| Restricted policy, 63 hidden paths, existing tmp directory | 50 | 206.102 µs | 297.648 µs |
| Same policy, creating the tmp directory | 1 | 263.400 µs | 719.400 µs |
| Serialize the policy to JSON | 1,000 | 3.703 µs | 5.515 µs |
| Build a command with two arguments and two environment variables | 5,000 | 0.476 µs | 0.804 µs |

## Protected path construction

On Windows, joining each fixed protected name to a verbatim home path repeatedly
normalizes the same prefix. Runward now prepares the prefix once per policy.
Ordinary paths still use the standard join operation. No policy, host path or
authorization decision is cached across runs.

The same benchmark ran against the original (A) and updated (B) implementations
in order A B B A A B. Each number below is a run median in microseconds.
The percentage uses the median of each set of three medians.

| Case | Original | Updated | Reduction |
| --- | --- | --- | ---: |
| Existing tmp | 227.348, 226.032, 223.610 | 198.310, 207.540, 202.508 | 10.4% |
| Create tmp | 291.8, 296.1, 284.1 | 272.5, 254.2, 264.9 | 9.2% |

The table at the top is a separate final run. First-use samples have a long
tail. A separate experiment checking for an existing directory before creation
made first use slower and was discarded.

## Native Windows check

PowerShell measured 11 fresh processes per build. Each run includes disposable
files, probing, one offline MXC container, parent and child checks and cleanup.
The median changed from **245 ms to 242 ms**. The difference is small compared
with run-to-run variation. These data establish no reliable improvement in
overall launch latency. The native example omits the home path, so it does
not exercise construction of the 62 home exclusions.

| Build | Elapsed milliseconds in execution order |
| --- | --- |
| Original | 730, 226, 251, 231, 216, 247, 245, 246, 246, 191, 219 |
| Updated | 747, 242, 226, 242, 277, 205, 233, 251, 231, 236, 244 |

On 2026-12-16 (Windows x86-64, Rust 1.100.1, release build), `examples/native.rs`
was expanded to exercise both `contain` and `spawn_contained`, 63 hidden paths
(with a synthetic `.netrc`), temporary directory overrides and offline loopback
TCP denial (four 250 ms connect timeouts dropped by Windows Filtering Platform).
Across 11 fresh processes the expanded check took **1,544 ms median**
(`1742, 1544, 1538, 1550, 1527, 1563, 1537, 1553, 1537, 1543, 1547`), of which
1,000 ms is the four 250 ms offline TCP timeout probes (~272 ms per container
outside the timeouts).

## Repeat the Windows measurement

Run from the repository root in PowerShell on a compatible host. Each sample
starts a fresh process. Keep the first sample visible when comparing runs.

```powershell
cargo build --locked --release --example native --example worker
if ($LASTEXITCODE) { throw "Build failed" }
$times = 1..11 | ForEach-Object {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $output = & .\target\release\examples\native.exe
    if ($LASTEXITCODE) { throw "Native check failed" }
    $watch.ElapsedMilliseconds
}
$times -join ', '
($times | Sort-Object)[5]
```

## Reproduce the preparation benchmark

```sh
rustc -Vv
cargo run --release --locked --example measure
```

[The benchmark](examples/measure.rs) uses a monotonic clock. For the first-use
row it times 51 individual calls, removing the empty tmp directory before each
timer starts. All other rows warm up for one batch and measure 51 batches.
Each batch duration is divided by the iteration count and truncated to
nanoseconds. Median and p95 are the 26th and 49th sorted samples. Batch means
can hide individual slow calls.

Repeated construction resolves paths on the same existing tree. Serialization
uses the resulting policy. Command setup uses a separate fixed launch. The
rows measure independent operations, so do not sum them to predict latency.

The preparation benchmark starts no processes. The Linux launch benchmark
below includes sandbox setup and process startup. Proxying, memory,
cancellation and agent throughput remain unmeasured. Record the OS, architecture,
toolchain, revision and raw output alongside future measurements.

## Linux with home closure

On the [Linux validation host](CONTRIBUTING.md#linux-validation-on-2026-12-20),
each default-feature release run measured 51 warm launches through exit
after one cold launch with a synthetic home and a TCP grant. The baseline
used `contain` followed by spawning the command. Order was A, B, B, A, A, B.

| Launch path | Run medians (ms) | Run p95s (ms) |
| --- | --- | --- |
| A · `linux_launch 1` | 23.657, 19.093, 18.567 | 32.847, 22.695, 20.634 |
| B · `linux_launch 1 --direct` | 13.863, 16.007, 14.359 | 22.736, 17.806, 17.750 |

The separate all-features release test `measure_bubblewrap_args` measured
944 µs median and 984 µs p95 per call across 51 batches of 50. Its fixture
uses one directory for all roots. Differences in fixtures and builds prevent
isolating the cost of home closure from the historical results below.

## Linux wrapper preparation

Ubuntu 26.04.1 x86-64, kernel 7.0.0-48-generic, Rust 1.98.1, default features,
release build. A used revision `4ea3bb8` with the benchmark added. B used the
updated Linux wrapper. Both built arguments for a synthetic policy with one
existing hidden directory and 62 absent home exclusions. The fixture reuses
one directory for all roots and never executes the resulting arguments.

| Build | Run medians (µs) | Run p95s (µs) | statx calls in separate trace |
| --- | --- | --- | ---: |
| A | 343.766, 382.328, 387.089 | 429.474, 476.806, 443.001 | 327,623 |
| B | 193.827, 192.828, 175.040 | 226.417, 234.807, 224.685 | 166,423 |

Run order was A B B A A B. After 50 warmups each run timed 51 batches of
50 calls. The median of run medians fell 49.6%. One metadata lookup per
hidden path removed 62 redundant calls per preparation across 2,600 calls.
The wrapper also stopped preparing an unused environment. Results depend on
filesystem, path depth and load. This excludes namespace setup, kernel policy
installation, process startup and workload execution.

Run on Linux with the release test executable printed by Cargo.

```sh
cargo test --locked --release --lib --no-run
# Set BIN to the printed target/release/deps/runward-... path.
"$BIN" measure_bubblewrap_args --ignored --nocapture
strace -f -c -e trace=%file "$BIN" measure_bubblewrap_args --ignored
perf stat -e duration_time "$BIN" measure_bubblewrap_args --ignored
```

A separate B run took 0.455 s under perf including the test harness. The host
denied hardware counters. Timing samples above were collected without tracing.

## Linux end-to-end launch

Ubuntu 26.04.1 x86-64, kernel 7.0.0-48-generic, Bubblewrap 0.11.1, Rust
1.98.1 release, default features, working tree based on `4ea3bb8`. Each call
builds a restricted policy with TCP 443, a hidden state directory, a synthetic
hidden file and 61 absent exclusions. It prepares the wrapper, starts a fresh
sandbox and waits for a minimal Rust workload to print a marker and exit.
The host process and fixture persist. Fixture creation and cleanup are outside
the timer. The first call includes the namespace probe and scratch tmp creation.

| Phase in ms | First call | Next 51 median | Next 51 p95 |
| --- | ---: | ---: | ---: |
| Policy | 0.099 | 0.124 | 0.189 |
| Containment and command | 8.664 | 0.126 | 0.193 |
| Spawn to marker received | 18.675 | 22.904 | 25.746 |
| Marker to exit observed | 0.608 | 0.866 | 1.318 |
| Total | 28.049 | 23.897 | 26.850 |

These are untraced wall times. Each column's percentiles are computed
independently (26th and 49th sorted observations). A separate perf run took
1.075 s overall with a 21.418 ms warm median and 32.854 ms p95. Hardware
counters were unavailable. This measures launch overhead on one machine,
excluding application work, external network requests and concurrent load.

**Where time goes.** Spawn to readiness dominates. In a separate exec trace
the median intervals between successive exec calls were 4.516 ms from outer
helper to Bubblewrap, 25.499 ms from Bubblewrap to inner helper and 3.846 ms
from inner helper to workload. Tracing raised the warm total median to
40.350 ms. Use these intervals to locate costs, not predict untraced times.
A separate syscall summary counted 4,007 mounts and 211 exec calls across the
benchmark including the initial probe. Bubblewrap namespace and mount setup
is the first place to investigate further. The trace does not isolate the cost
of individual mounts. For repeated launches, keeping the trusted host process
alive also reuses the successful namespace probe.

Run on a host meeting the [Linux prerequisites](CONTRIBUTING.md#linux).
Keep the executable and fixture outside directories masked by Bubblewrap.

```sh
cargo build --locked --release --example linux_launch
export HOME="$PWD/target"
BIN=target/release/examples/linux_launch
"$BIN"
perf stat -e duration_time "$BIN"
strace -qq -f -ttt -s 0 -e trace=execve -o target/linux-launch-exec.trace "$BIN"
strace -qq -f -c -e trace=mount,umount2,clone,clone3,execve,unshare,statx,openat,seccomp,landlock_create_ruleset,landlock_add_rule,landlock_restrict_self "$BIN"
```

For the exec intervals, discard the benchmark entry, two probe execs and
four first-launch execs. Group the remaining successful execs in fours and
take the median of each adjacent timestamp difference within each group.

## Linux namespace and mount comparison

Same host and release settings as above. Both builds used the concurrent
[benchmark](examples/linux_launch.rs). The baseline includes the earlier
wrapper optimizations. The update shares a successful namespace probe across
concurrent calls and sets mode 0111 when mounting each hidden directory.
Each workload still creates its own namespaces, device view, masks and
read-only remounts. A failed probe is retried on the next call. Callers
waiting on an unsuccessful probe can therefore experience extra delay.

Each worker uses a separate fixture. Workers synchronize before timing.
Batch latency runs from the earliest policy preparation to the last observed
exit, excluding fixture and thread creation. Cold means a fresh host process,
with ordinary filesystem caches. Warm batches reuse only host-side state,
including the successful prerequisite check. They still start new sandboxes.

| Batch | Before median | Updated median | Before p95 | Updated p95 |
| --- | ---: | ---: | ---: | ---: |
| Cold, one launch | 35.338 ms | 34.703 ms | 64.782 ms | 51.536 ms |
| Cold, four concurrent | 73.808 ms | 67.097 ms | 114.255 ms | 92.903 ms |
| Warm, one launch | 19.570 ms | 22.250 ms | 30.872 ms | 39.395 ms |
| Warm, four concurrent | 41.501 ms | 43.578 ms | 71.371 ms | 68.340 ms |

[Raw results](docs/linux-launch-results.txt) include 21 alternating cold pairs
per worker count (11th and 20th sorted observations). Warm rows report the
median of three run medians and three run p95s, 51 batches each, in order
A B B A A B. Each run also prints its first batch, excluded from warm results.

Four-way cold median fell 9.1%. A separate cold trace showed 524 to 359 mount
calls and 25 to 19 exec calls, consistent with removing three duplicate probes.
One cold launch still required 131 mounts. The separate chmod call disappeared
for each hidden directory. Timings varied substantially. Warm median latency
rose 13.7% for one worker and 5.0% for four in this sample. The ranges overlap
and these measurements establish no steady-state improvement. Namespace and
mount setup on each real launch remains the main cost.

Use the same release binary path and HOME setup as above. Run the cold
command in a fresh process for each observation. For comparisons build each
revision in its own Cargo target directory with the same benchmark source.

```sh
for workers in 1 4; do
    "$BIN" "$workers" --cold
    "$BIN" "$workers"
    strace -f -qq -c -e trace=mount,chmod,execve,clone,clone3 "$BIN" "$workers" --cold
done
```

## Interleaved Linux launch comparison

The earlier warm slowdown did not repeat consistently when builds took turns
after each batch. The original comparison grouped 51 batches of the same
build together. On this host the original single-worker warm median moved
from 25.69 ms to 19.51 ms between two runs of the same binary. Changes in
host conditions can be larger than the differences between builds.

All three release builds used identical benchmark source and the Linux setup
above. **Original** predates probe sharing and mount-time permissions.
**Shared** is the preceding implementation with a mutex on every check.
**Fast path** is the current implementation. After the first successful probe
it reads one atomic flag. Cold callers still coordinate on a mutex and retry
after failure. No sandbox, policy or mount is reused. The four-worker cold
trace retained 359 mount and 19 exec calls, down from 524 and 25 originally.

Each entry is median / p95 batch wall time in milliseconds. A batch finishes
when the last worker exits. Percentiles use the nearest rank for p95 and
average the middle two observations for the median.

| Batch | Original | Shared | Fast path |
| --- | ---: | ---: | ---: |
| Cold, one | 30.57 / 39.72 | 31.50 / 43.42 | 30.85 / 37.82 |
| Cold, four | 59.63 / 99.91 | 50.05 / 93.42 | 50.45 / 97.89 |
| Warm, one | 23.01 / 33.33 | 21.41 / 34.65 | 23.01 / 33.09 |
| Warm, four | 33.25 / 55.68 | 32.88 / 54.55 | 33.13 / 56.43 |

Four-worker cold median improved 15.4% over the original. Both warm medians
were close to the original, while four-worker warm p95 increased 0.75 ms.
The fast path did not reliably outperform the shared build. In particular,
the first run's four-worker warm p95 was 64.87 ms versus 55.75 ms shared,
and the second run's was 47.56 ms versus 46.88 ms. The typical slowest
worker's containment and command preparation took just 0.09 ms. Removing the
lock eliminates a wait by construction, but the data do not establish that
the lock caused the previous end-to-end regression.

[Raw samples](docs/linux-launch-interleaved.csv) record both runs. The
[driver](scripts/compare-linux-launch.py) rotates through all six build
orders. Each run measures 30 fresh hosts and 120 warm batches per build
and worker count. Warm hosts first complete one discarded launch batch.
Only one build runs at a time. The tables pool 60 cold and 240 warm batches
per configuration. For a closer comparison, subtract the other build's time
from the fast path within each run, worker count, phase and round. The median
paired warm differences versus original were −0.14 ms and −0.06 ms for one
and four workers. Versus shared they were +0.19 ms and +0.66 ms.

To repeat, build the same version of `examples/linux_launch.rs` against each
library in separate target directories. Copy the release binaries to the
paths below. Use a host with working Bubblewrap and keep fixtures and binaries
outside masked directories.

```sh
export HOME="$PWD/target"
python3 scripts/compare-linux-launch.py target/original target/shared target/fastpath > target/forward.csv
python3 scripts/compare-linux-launch.py target/fastpath target/shared target/original > target/reverse.csv
```

## Linux startup tail latency

This comparison uses the same release executable, host and synthetic policy
for both paths. Deferred uses `contain` and `Launch::command`. Direct uses
`spawn_contained`, which prepares Bubblewrap at spawn time and omits one
outer helper execution. Use the deferred path when the host must customize
the command or schedule it for later. The immediate API returns a running
child. Both paths keep the inner helper, fresh namespaces, mount masks,
the shared cold probe and its lock-free success check.

A separate strace run with three batches of four workloads counted 51 exec
calls for deferred and 39 for direct. Both recorded 967 mounts, 24 seccomp
calls and 12 Landlock restrictions. The trace includes the benchmark process
and the initial prerequisite check. These counts complement the native tests
and do not prove containment for arbitrary workloads.

The [driver](scripts/linux-launch-tails.py) alternated launch order and
worker counts across 500 rounds. Each fresh process ran one cold batch
and two warm batches. The clock starts at the first policy preparation and
stops at the last child exit. Thread and fixture creation are excluded.
Warm batches use new sandboxes. One worker measures a single launch and
four workers measure the whole concurrent batch. Results are milliseconds
on one host, with 500 cold or 1,000 warm observations per row and path.
Percentiles use nearest rank, so only five cold observations per path and
worker count fall above p99. Host load and scheduling affect these tails.

| Batch | Deferred median | Direct median | Deferred p95 | Direct p95 | Deferred p99 | Direct p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cold, one | 18.671 | 17.576 | 31.566 | 29.357 | 34.648 | 33.678 |
| Warm, one | 12.797 | 11.686 | 22.058 | 20.346 | 25.267 | 24.539 |
| Cold, four | 25.622 | 24.883 | 46.845 | 45.077 | 52.253 | 50.833 |
| Warm, four | 20.375 | 19.310 | 36.995 | 36.166 | 44.484 | 44.107 |

All four medians fell in this run. The observed p95 reductions ranged from
2.2% to 7.8%. The p99 reductions were smaller, from 0.8% to 2.9%. The
four-worker warm p99 difference was only 0.377 ms. Treat that difference as
inconclusive. Compare paths within this experiment because the host load and
sampling method differ from the preceding experiments.

The [raw data](docs/linux-launch-tails.csv) give elapsed microseconds and
phase times for the last worker to exit. Batch 0 is cold. Batches 1 and 2
are warm. The spawn phase now includes the spawn call itself. For the slowest
5% of direct warm batches, the median interval from spawn return to observing
the ready marker was 19.99 ms for one worker and 36.69 ms for four. This
interval includes Bubblewrap, inner helper and workload startup, scheduling
and pipe notification. It remains the largest measured phase.

Run on a configured host with the executable and fixtures visible inside
Bubblewrap. The driver starts 15,000 workloads at its default round count.

```sh
cargo build --release --locked --example linux_launch
BIN=target/release/examples/linux_launch
HOME="$PWD/target" python3 scripts/linux-launch-tails.py "$BIN" > target/tails.csv
python3 scripts/linux-launch-tails.py --summary target/tails.csv
```

## macOS release measurements

macOS aarch64, Rust 1.100.0, default features, standalone lockfile, 2026-12-19.
These are local measurements. Timing depends on filesystem activity and host load.

| Preparation operation | Calls per sample | Median | p95 |
| --- | ---: | ---: | ---: |
| Restricted policy, 83 hidden paths, existing tmp directory | 50 | 67.360 µs | 109.017 µs |
| Same policy, creating the tmp directory | 1 | 128.125 µs | 164.041 µs |
| Serialize the policy to JSON | 1,000 | 7.224 µs | 7.742 µs |
| Generate Seatbelt profile (83 hidden paths) | 1,000 | 38.481 µs | 44.164 µs |
| Build a command with two arguments and two environment variables | 5,000 | 0.289 µs | 0.329 µs |

### Scratch validation comparison

On 2026-12-19 the release example ran in order A B B A on the same macOS
aarch64 host with Rust 1.100.0. A is the working tree before this review.
B checks the existing temporary directory without following links, validates
the temporary grant and reserves space for the hidden paths. Each cell shows
the median / p95 in microseconds across 51 samples. The policy and profile
samples average 50 and 1,000 calls respectively. Creation uses one call.

| Operation | A1 | B1 | B2 | A2 |
| --- | ---: | ---: | ---: | ---: |
| Existing tmp | 82.355 / 86.418 | 81.680 / 99.444 | 82.911 / 90.502 | 85.864 / 90.945 |
| Create tmp | 132.958 / 175.750 | 133.916 / 160.250 | 132.667 / 169.958 | 130.917 / 162.375 |
| Seatbelt profile | 37.645 / 37.939 | 38.552 / 39.138 | 37.849 / 38.467 | 37.589 / 38.056 |

The existing-directory medians overlap. One updated run had a higher p95.
These short runs cannot establish a speedup or rule out a tail regression.
They measure preparation only. Native launch measurements below predate this change.

### Historical macOS native checks

Earlier (2026-12-15, revision `2024616`), eleven fresh release runs of the minimal
`examples/native` (single mode, tempdir setup, policy construction, `sandbox-exec`
parent and child filesystem checks, and cleanup) recorded:

`704.70, 31.36, 23.37, 21.68, 19.46, 20.29, 19.15, 20.37, 19.53, 20.15, 20.18` ms (median **20.29 ms**).

On 2026-12-19, eleven fresh release runs of the expanded `examples/native` (both
`direct=false` and `direct=true`, home closure, credential hiding, symlink denial,
Unix sockets, offline TCP/UDP/localhost denial, host signal denial, LaunchServices
escape check, and terminal read denial, including 1,400 ms of fixed sleeps across
the two `script` terminal waits and two 500 ms async app-launch checks) recorded:

`2366.44, 1980.30, 1997.56, 2016.78, 1983.14, 1979.19, 1977.04, 2002.18, 1975.74, 1990.30, 2007.62` ms (median **1,990.30 ms**).

Reproduce on macOS with:

```sh
rustc -Vv
cargo run --release --locked --example measure
cargo build --locked --release --example native --example worker
python3 -c '
import subprocess, time
times = []
for _ in range(11):
    t0 = time.perf_counter()
    subprocess.run(["target/release/examples/native"], check=True, capture_output=True)
    times.append((time.perf_counter() - t0) * 1000)
s = sorted(times)
print(", ".join(f"{t:.2f}" for t in times))
print(f"median={s[5]:.2f} ms")
'
```

## More credential places

On 2026-12-26 the hidden list grew from 87 to 116 paths in the benchmark. The
same benchmark was built with and without the new entries and run five times
each, alternating, on macOS (`aarch64`). Other builds kept the machine busy, so
the table gives the lowest of the five medians, and small differences mean little.

| Operation | 87 paths | 116 paths |
| --- | ---: | ---: |
| Build a policy | 142 µs | 185 µs |
| Generate the Seatbelt profile | 57 µs | 81 µs |
| `contain` | 214 µs | 345 µs |

Instructions retired for the whole benchmark, which load affects less, rose 18%.
Together that is under 0.2 ms per launch, against about 20 ms for a minimal
`sandbox-exec` launch measured earlier.

## Isolated runs from an empty root on Linux

`Policy::isolated` used to mount the whole disk and close each folder at the top by name. It now
mounts only the named places into an empty root. Release builds of the `runward` command from before
and after ran `/bin/true` 200 times each, alternating after 10 warm-up pairs, in a Debian 13 arm64
container on kernel 6.17 with Bubblewrap 0.12.0.

| Build | Median | p95 |
|---|---:|---:|
| Before | 53.91 ms | 94.29 ms |
| After | 46.26 ms | 97.18 ms |

The virtual machine was shared with other work, so this shows only that the launch did not get
measurably slower.
