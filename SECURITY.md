# Security model

Runward is pre-1.0 (`0.1.0` beta). Use a disposable environment for native evaluation.
The goal is to restrict a process tree that runs untrusted commands inside a
private copy controlled by a trusted host.

## Trust assumptions

- The host supplies the executable, sandbox helper, command, paths, environment
  and policy. These must come from trusted application logic. Never deserialize
  a policy supplied by an agent or repository directly into a launch.
- Use a fresh private workspace and scratch area. Protect their parents and
  the helper binary from replacement. Keep tool directories narrow and trusted.
  Passing the original checkout as writable grants access to it.
  Policy construction refuses a file, symlink or Windows reparse point at
  `scratch/tmp`. Keep the scratch parent private throughout setup and launch.
  Path checks cannot protect a directory concurrently replaced by another process.
  Temporary paths must be inside a writable grant. Unix policy paths must use
  absolute UTF-8 paths without quotes, backslashes, control characters, empty
  components or dot segments.
- Keep secrets out of arguments, environment, logs and policy fields. The
  wrapper transports policy and command arguments on the command line.
- On Linux, variables that steer the dynamic loader or libc (`LD_*`,
  `GCONV_PATH`, `GLIBC_TUNABLES`, `LOCPATH` and `NLSPATH`) are carried to the
  workload under a `RUNWARD_ENV_` prefix and restored only after restrictions
  apply. Bubblewrap and the helper would otherwise load a workspace library
  outside the sandbox. Do not add such variables to the returned launch or command.
- Use `spawn_contained` or run only the command returned by `contain`. Check prerequisites and verify enforcement for
  the actual policy. A successful build, availability check or child exit
  alone does not establish containment.
- Apply host-side timeouts, descendant cleanup, output limits and human
  approval. Runward does not supply a virtual machine, resource quotas,
  credential broker or change review.

## Scope and limits

On both macOS and Linux, the sandbox closes the home directory, reopens
selected toolchain and cache locations, and hides known credential paths
inside them (plus the host state directory). Because `~/.cargo/config.toml`
and `~/.cargo/config` can hold registry tokens, they are hidden too; pass
custom Cargo linker, mirror, or registry settings via `CARGO_*` environment
variables or a workspace-local `.cargo/config.toml`. macOS also closes
`/private/var/folders` (per-user temp and cache directories outside `$HOME`)
and starts from `(deny default)`: only process execution, file reads outside
the closed and hidden places, writes to the run's own folders, POSIX and System
V IPC, sysctl reads, a fixed set of Mach services and the network rules below
are allowed again. Preferences, IOKit, launchd job creation, LaunchServices,
AppleEvents and file system control stay refused, as does any operation a
future macOS adds. The Mach services are logging, user and group lookup, TLS
certificate trust and network configuration (see `ALLOWED_SERVICES` in
[`src/seatbelt.rs`](src/seatbelt.rs)), so `open`, Terminal, the pasteboard,
Keychain, Spotlight and FSEvents are out of reach. Signals and process
information are limited to processes in the same sandbox, so a workload cannot
signal or inspect host processes or other runs. Other terminal devices cannot
be opened, which would capture what the user types into another window; a
terminal passed to the run as an inherited descriptor, and `/dev/tty`, keep
working.

On macOS and Linux, policy construction follows links in the hidden list and
also hides the real path, so a toolchain folder or credential kept outside the
home directory and linked into it stays covered. This happens when the policy
is built. On Linux, masks are applied when the run starts: a credential file
created or replaced inside a reopened toolchain folder during a run can become
visible to it. Do not log in to a registry while a run is active.

These limits are visible to some tools on macOS:

- GUI applications, GPU and Metal work (IOKit), and file watchers that rely on
  FSEvents do not work. Watchers usually fall back to polling.
- No new pseudo-terminal can be allocated, so `script`, `expect` and
  `node-pty` fail inside the sandbox. Allocate the terminal on the host.
- `mktemp` without a template, and `mktemp -t`, use the per-user temporary
  folder under `/private/var/folders` instead of `TMPDIR` and fail. Use
  `mktemp "$TMPDIR/name.XXXXXX"`.
- SwiftPM sandboxes its own manifest builds, and Seatbelt cannot nest. Use
  `swift build --disable-sandbox`, with its caches pointed inside the scratch
  folder.
- Package managers that write caches inside the closed home folder, such as
  `uv` (`~/.cache/uv`), need a cache directory in the scratch folder, for
  example `UV_CACHE_DIR`.
- `ps` cannot run inside the sandbox.
- POSIX and System V IPC objects (semaphores, shared memory, message queues) are
  not namespaced on macOS, so a contained process can still access IPC objects
  owned by the same user on the host.

Apple's Command Line Tools shims under `/usr/bin`
(`git`, `python3`, `cc`, `xcrun`) may still emit a harmless `xcrun_db` cache
write warning on stderr because `xcrun` ignores `TMPDIR`.
Linux mounts a private `/dev/shm` tmpfs (isolated from the host and discarded
on exit) so POSIX shared memory and tools like Python `multiprocessing` work.
Neither guarantees that every sensitive file outside the home directory is
hidden: on macOS, `/Users/Shared`, `/Volumes` and `/private/tmp` remain readable; on Linux,
`/mnt`, `/media`, and other users' world-readable home directories remain
readable. Provide the real home path when building a policy. Windows
(experimental, not yet verified in CI) restricts reads to the runtime, the
selected executable and granted work paths. Keep credentials outside all grants.

A permitted port can reach many hosts. When `ports` is empty in `Contained`
mode, both macOS and Linux run offline: macOS omits all IP and `mDNSResponder`
rules, and Linux unshares the network namespace with no Landlock TCP port
grants. When `ports` is non-empty, macOS permits the selected TCP ports,
localhost, and `mDNSResponder`, while Linux allows the selected TCP ports plus
TCP 53 on any host and sets `RES_OPTIONS=use-vc` so glibc uses TCP for DNS
while seccomp blocks UDP. Static binaries or runtimes that ignore `RES_OPTIONS`
(such as Go's pure-Go resolver, musl binaries, or Node `c-ares` calls) will
fail DNS resolution in Linux `Contained` mode unless routed via
`contain_loopback` or run in `ContainedOnline`.
The Linux filter also refuses TCP Fast Open sends, which connect without the
check Landlock relies on, and `listen`, which would otherwise open a port on
an unbound socket (`contain_loopback` runs may still listen inside their own
network). [Landlock TCP rules](https://docs.kernel.org/userspace-api/landlock.html)
filter by port. They do not verify DNS traffic or destination identity. On Linux,
`contain_loopback` isolates the workload in a fresh network namespace (`lo` only)
and relays a single loopback TCP port (bound on `127.0.0.1` and, when available,
`[::1]`) through a host-supplied Unix domain socket. Only the inner supervisor can
open `AF_UNIX` sockets; the worker is restricted by seccomp and Landlock to
ephemeral TCP binds and TCP streams inside that namespace. Keep the host Unix
socket in a private directory outside all writable grants. Windows restricts by
host through a proxy and allows any port on a permitted host. Online mode
intentionally opens the network. Consider local services and external build
daemons separately.

## Failure handling

Reject an unavailable backend, a malformed policy or a failed helper launch.
A helper may exit with code 125. A workload can also return 125, so use
disposable controls to check enforcement before trusting a run. Verify a
permitted write as well as the denied operations. Check the resulting files
from the host, and treat missing evidence or unexpected errors as a failure.

## Verification and reporting

`make security` exercises portable contracts. `make check` includes backend
policy tests (including Windows loopback proxy allowlist and header-stripping
tests). `make native` uses synthetic files to check workspace writes,
outside write denial and protected reads in a parent and child across both
`contain` and `spawn_contained`. On macOS it also checks that a host process
cannot be signalled while the workload's own child can, that an
application bundle written into the workspace cannot be started through
LaunchServices, and that another terminal of the user cannot be opened. On Windows it also checks home credential
hiding, temporary directory environment overrides into `scratch/tmp` and
direct loopback TCP denial. In proxy mode the local HTTP server receives
only the allowed requests to `127.0.0.1`. Requests to `localhost` must return
403. The optional external HTTPS run verifies CONNECT decisions and a
certificate-validated HEAD request. On Linux both immediate
and deferred launches check hidden directory mode 0111, denied listing and writes, a masked
home file, UDP denial and TCP destination ports on IPv4
loopback. With no explicit grants, both live test ports must return EACCES.
With one grant, only the selected listener may receive connections. The host
checks the accept queues after both processes exit. These tests exclude TCP
53, IPv6, remote routing, resource limits and host services. The Windows
verification script also checks forced wrapper termination during concurrent
offline workloads. It verifies that live parent and child file handles are
released and that the other workloads continue. A forced stop can leave a
launcher in scratch. The host remains responsible for cleanup and for
testing its own cancellation strategy.

On macOS and Linux the native checks also launch a linked program from a home
folder whose toolchain and credentials are links, and read each credential by
every name. On Linux they confirm that only the workload honours `LD_PRELOAD`.
Unit tests apply the Landlock and seccomp rules to a thread and check Fast Open
and `listen` against real listeners.

Supply only intended descriptors and streams to the child. Socket
creation rules do not revoke existing connections.

Report suspected security issues privately using GitHub private vulnerability
reporting on this repository. Include the revision, OS, backend, expected
result and a minimal synthetic fixture. Omit credentials and private project
contents, and avoid posting public issues with sensitive reproduction details.


## Windows dependency review

The locked Windows SDK (`mxc-sdk` 1.2.0) depends on `chrono` 0.4.45.
The local audit reported [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543)
as an unmaintained dependency. Recheck with `cargo audit` and
`cargo tree --locked --target x86_64-pc-windows-msvc -i chrono` before
release. MXC SDK 1.3.0 also requires chrono 0.4 unconditionally.
The advisory covers all chrono versions. Recheck upstream for a release
that removes the dependency or makes it optional. Repeat Windows native
verification and the endurance check before adopting a replacement.

## Windows diagnostics and proxy

MXC 1.2.0 emits [required diagnostic events](https://github.com/microsoft/mxc/blob/main/docs/telemetry.md)
through Windows tracing on eligible builds. SDK consent preferences cannot
disable them. Review Windows diagnostic settings before deployment.

Windows path validation rejects alternate data streams, wildcard characters
and components ending in a period or space. Use absolute drive paths.

The initial MXC process can receive a package-specific temporary path that
does not exist. Runward writes a per-launch console executable to the
private temporary directory and starts it inside ProcessContainer. It
sets `TEMP`, `TMP`, `TMPDIR` and `LOCALAPPDATA` to the prepared policy
directory before spawning the workload. Keep scratch private to the run.
Windows application control must permit execution from that location.
The helper attempts to remove the executable on return. Clean up the
scratch directory after termination, including interrupted runs.

The SDK runs ProcessContainer with UI disabled. UI-dependent executables may
fail during initialization. Offline requests use default-deny networking.
Host mode starts one HTTP proxy per wrapper on an ephemeral loopback port.
Explicit ports must be decimal values from 1 through 65535. HTTP defaults to
port 80 when omitted. CONNECT requires an explicit port. The proxy accepts
exact authorized hosts, supports HTTPS via CONNECT, blocks hostnames
that resolve to loopback, private, link-local, CGNAT (`100.64.0.0/10`), or
other reserved addresses (unless explicitly allowlisted as IP literals), and
enforces request and tunnel timeouts. MXC must
support restricting egress to that endpoint. The unpackaged proxy lacks an
AppContainer peer identity. It has no client authentication and other local
processes may reach the listener while it runs. Do not treat a host grant as a
port limit. Tools must honor HTTP proxy settings. No SOCKS or unrestricted
fallback is used.
