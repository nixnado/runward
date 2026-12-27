# Contributing to Runward

Use Rust 1.98 or newer with rustfmt and Clippy. The lockfile belongs in version
control. No sibling repositories are required. GNU Make is optional. Each
target in the [Makefile](Makefile) invokes Cargo directly.

Participation is covered by the [code of conduct](CODE_OF_CONDUCT.md). Report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in
public issues.

## Local checks

| Command | Scope |
| --- | --- |
| `make check` | Format check, strict Clippy, tests with default and all features, API docs and optimized build |
| `make security` | Portable refusal, policy round-trip, argument and environment tests |
| `make native` | Execute the real filesystem and descendant check on this host |
| `make bench` | Release measurements with no sandbox prerequisite |
| `make package` | Package a clean tree and rebuild the archive locally |

For the first macOS check, run `make check`, `make native` and `make bench`.
Record `sw_vers`, `uname -m`, `rustc -Vv` and the result of each command.
The native test should print a success message for both parent and child
checks. If the backend is unavailable, report the failure and platform. Do
not substitute a direct launch.

## macOS

Requires the system's `/usr/bin/sandbox-exec`. Profile generation tests also
run on other platforms. Only executing the native example checks Seatbelt
enforcement. Test against the macOS versions your application supports.

## Linux

Use Bubblewrap 0.8 or newer with permission to create user namespaces. Restricted
networking needs Linux 6.7 or newer with Landlock TCP support (ABI 4) and seccomp.
The example creates its fixture under HOME. Keep the executable and HOME on
paths visible to the sandbox. Local AppArmor policy may prohibit unprivileged
namespaces. Test with a permitted configuration on a disposable host.

For Linux changes run `make check` for mount construction and error handling,
then `make native` for filesystem checks, UDP denial and TCP port enforcement
in the parent and child through both launch paths. The host must be able to bind loopback UDP and TCP
sockets and connect to its own listeners. No external service is used.
A missing backend fails this check. See the [launch benchmark](PERFORMANCE.md#linux-end-to-end-launch)
for release timings and tracing commands and the [tail comparison](PERFORMANCE.md#linux-startup-tail-latency) for p95 and p99.

## Windows

Use Rust MSVC with Visual Studio C++ Build Tools and a Windows SDK. Windows
requires native ProcessContainer (PSEC) with denied paths. Model-host mode
also requires loopback proxy enforcement. Run `make native` in a normal
terminal. The example uses a separate console worker because the SDK host
loads Windows UI libraries that the sandbox blocks. To run without Make,
build `cargo build --locked --example worker` first, then run
`cargo run --locked --example native`. No machine provisioning is needed.

For a report from the same revision as the Linux and macOS runs, use a
normal PowerShell session in the repository root.

```powershell
.\scripts\verify-windows.ps1
```

To include external HTTPS, run `.\scripts\verify-windows.ps1 -ExternalHttps`.
This requires internet access and System32 curl with variable expansion
(curl 8.3 or later). Each launch path runs curl with its default certificate
checks. The proxy must reject CONNECT to `example.org` with 403 and accept
CONNECT to `example.com` with 200. The HTTPS HEAD request must return 200 and
curl must write its headers to `%TEMP%\headers.txt` inside scratch. An outage,
certificate error or unexpected HTTP status fails this optional check.

The script prints a unique log path under `$env:TEMP` even on failure.
Review paths and diagnostics before sharing it. Both `direct=false` and
`direct=true` must pass for offline and proxied parent and child runs.
The native checks also exercise quoted and Unicode arguments, binary stdin
and stdout, separate stderr, a nonzero workload exit code, and launcher
cleanup. They remove the temporary directory before launch to check
recreation, then replace it with a file and require exit 125 with the file
unchanged.

The Windows script starts four offline sandboxes with one child per worker.
After all eight processes show progress, it kills one wrapper per launch
method and checks that both workers in each cancelled run release their file
handles. The two survivors continue writing to their own workspace and temp
directories while checking that reads from a peer workspace and writes
outside their workspace fail. The host removes each disposable fixture,
including any launcher left by a forced stop.

The default observation period after cancellation is five seconds. To run
for three minutes and include the external checks, use
`.\scripts\verify-windows.ps1 -LifecycleSeconds 180 -ExternalHttps`.
The supported interval is 2 to 86400 seconds. Keep the machine awake.

The local HTTP fixture allows `127.0.0.1`, requires HTTP 403 for `localhost`
and checks that direct TCP connections fail. Exit 125 during the
probe indicates that native enforcement could not be checked.

Microsoft's SDK emits required diagnostic events on eligible Windows builds.
See [Security](SECURITY.md) before exercising the backend.

## Linux validation on 2026-12-20

Native debug and release checks passed on Ubuntu 26.04.1 LTS x86-64,
kernel 7.0.0-48-generic, Bubblewrap 0.11.1 and Rust 1.100.1 with library
code from `25a64e3`. Run as an unprivileged user with writable `/dev/shm`
for the disposable host marker.

Both launch paths ran a parent and child offline and with a TCP grant.

- Workspace and scratch writes succeeded. Outside writes and private reads
  including the workspace symlink failed. Reopened toolchain data was
  readable and read-only. Masked credentials yielded no secret bytes.
- The child read the parent's private shared-memory file. The host marker
  was absent inside and remained the only file in its host directory.
- Restricted UDP and offline TCP were denied. Only the granted test listener
  received both connections. Separate IPv4 and IPv6 relay checks passed.

Pre-launch tests rejected empty, NUL and newline mount paths and returned
an I/O error for a symlink loop. These checks exercise policy construction.
The native results above cover the listed cases on this host.

Repeat `make check` and `make native`, then run the release checks.

```sh
cargo test --locked --release --all-features -- --include-ignored
cargo build --locked --release --example worker --example native
target/release/examples/native
```

### Linux concurrency soak

After building both release examples above, run from a private copy.
A concurrent Cargo rebuild can unlink the running helper. On Linux this
can leave `current_exe()` pointing to a deleted file and stop new launches.

```sh
soak_dir=$(mktemp -d target/soak.XXXXXXXX)
cp target/release/examples/{native,worker} "$soak_dir/"
timeout 240s "$soak_dir/native" --soak=180
```

The argument accepts 1 through 86400 seconds. Adjust the outer timeout
for longer runs. Eight threads start together in one host process. Each
combination of launch path and TCP policy gets a long-lived parent and
child plus a loop launching fresh pairs with independent fixtures.
The long-lived child writes a workspace heartbeat and rechecks private
file, denied TCP and UDP restrictions about once per second. Host checks
verify the heartbeat, elapsed time, fixture contents and TCP listener
queues after exit. The short loops repeat the same startup and exit
checks as the normal native suite. The relay and launch from `/tmp`
remain separate checks in `make native`.

On the validation host the isolated release run passed in 180.268 seconds.
All four long runs exceeded 180 seconds. The loops completed 14,719 fresh
parent-child pairs. No native, worker or Bubblewrap processes remained
after exit. The initial run from Cargo's build directory lost its helper
during a rebuild. The harness reported launch errors and failed that run.

### 30-minute Linux endurance check

Repeat the isolated run above with `timeout 1920s "$soak_dir/native" --soak=1800`.
On the same host the run passed in 1,801.072 seconds with four long-lived
pairs and 134,647 short pairs. No zombies appeared in the samples. Ten
seconds after exit no new native, worker or Bubblewrap processes remained
relative to the pre-run inventory.

A separate Python psutil monitor sampled the harness and its recursive
children about every five seconds. Excluding startup and shutdown left
357 samples. The medians compare the first and last 60 samples.

| Metric | Range | First median | Last median |
| --- | ---: | ---: | ---: |
| Harness RSS (KiB) | 3,728–3,900 | 3,880 | 3,772 |
| Harness open descriptors | 15–21 | 19 | 19 |
| Descendants | 16–24 | 19 | 19 |
| Descendant RSS sum (KiB) | 33,240–50,020 | 41,060 | 39,372 |
| Descendant open descriptors | 60–102 | 74 | 74 |

No sustained growth was evident. Summed RSS counts shared pages more than
once. Snapshots can miss short-lived processes and peaks between samples.

### 15-minute Linux endurance check

On 2026-12-27, revision `7fde459` passed on Ubuntu 26.04.1 x86-64 with
Bubblewrap 0.11.1. Using the private release binaries above, run
`timeout 1020s "$soak_dir/native" --soak=900`. Four long-lived parent-child
pairs and 44,232 short pairs completed in 900.585 seconds.

A Python psutil monitor sampled every five seconds. The 179 samples before
shutdown gave these ranges and medians for the first and last three minutes.

| Metric | Range | First median | Last median |
| --- | ---: | ---: | ---: |
| Harness RSS (KiB) | 3,804–3,972 | 3,896 | 3,956 |
| Harness open descriptors | 13–19 | 19 | 19 |
| Descendant RSS sum (KiB) | 33,676–49,400 | 41,044 | 37,484 |
| Descendant open descriptors | 60–106 | 77 | 69 |

Harness RSS stayed within 3,940–3,972 KiB over the final five minutes.
No zombies were observed. No sampled descendants or new test processes
remained at exit or ten seconds later. In 14 samples the monitor lacked
access to some descendants, so their totals are partial. Summed RSS can
count shared pages repeatedly. This run showed no clear leak.

### 30-minute Windows endurance check

Run `.\scripts\verify-windows.ps1 -LifecycleSeconds 1800 -ExternalHttps`
on a Windows host with the prerequisites [listed above](#windows).
The offline soak passed on revision `33dbc58`. The separate external HTTPS
checks also passed on both launch paths.

Four MXC sandboxes started with one parent and one child each. The host
cancelled one wrapper per launch method and verified that each parent and
child released its open files. The remaining two pairs continued for
1,800 seconds, writing to their own workspace and temporary directory
while checking that peer reads and outside writes were denied.

A PowerShell monitor took 30 samples at one-minute intervals. By the last
sample, each surviving worker had completed at least 8,669 iterations.

| Workers | Handles per process across samples | First private memory (KiB) | Last private memory (KiB) |
| --- | ---: | ---: | ---: |
| Two workers | 65 | 700 each | 616 each |
| Other two workers | 61 | 648 and 656 | 572 and 576 |

Each cancelled run left one launcher executable in scratch. Both normal
exits removed their launchers. After host cleanup, no test processes or
fixture directories remained. These samples can miss brief resource peaks.

## Review and release

Keep platform decisions and tests together. Preserve existing containment on
unsupported configurations by returning an error. Never put a credential or
a real user's private files in a fixture. Include native evidence for a
change to enforcement and distinguish it from profile-generation results.

CI uses a pinned checkout action and Rust 1.98.1 on Windows, macOS and Linux.
The macOS and Linux jobs run the native example. Windows requires a separately
configured host with MXC PSEC denied-path support for native evidence. CI also
rebuilds the package on Linux.
Before publishing, review dependency and lockfile changes, inspect
`cargo package --locked --list`, run `make package` from a clean checkout and
review the archive contents. This project has no automatic publish job.


## 30-minute macOS endurance check

Run from a regular Mac terminal with Python 3, Rust, ps and lsof available.
The host must allow Unix socket creation and Seatbelt activation.

```sh
caffeinate -i python3 scripts/soak-macos.py
```

The monitor builds the current working tree. Four lanes hold parent-child
pairs open while four repeatedly launch new pairs. Each group exercises both
launch paths. The printed directory contains native.log, samples.tsv (process
RSS in KiB and state) and metrics.tsv (driver descriptors and fixture counts).
Check for sustained growth and review any remaining processes or fixtures.
The process group check cannot detect all detached descendants.

On Apple Silicon the integrated harness completed four long runs and 6,693
short runs in 1,801.54 seconds. Driver descriptors ranged from 27 to 35 under
load and driver RSS peaked at 3,456 KiB across 119 active samples. No zombies
were sampled and the final process and fixture checks were clear. Sampling
every 15 seconds can miss transient failures. Repeat after changing the harness.
