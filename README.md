# Runward

A Rust library for preparing sandboxed commands on macOS, Linux and Windows.
Give Runward a private workspace, scratch directory and policy. It returns a
launch description that your application can supervise using its own process
management, cancellation and approval logic.

**Status** • Beta (0.1.1, pre-1.0) • Rust 1.98+ • [Apache-2.0](LICENSE)

[Changelog](CHANGELOG.md) · [Architecture](docs/architecture.md) · [Use cases](USECASES.md) · [Comparisons](TECHNOLOGY_COMPARISONS.md) · [Security model](SECURITY.md) · [Benchmarks](PERFORMANCE.md) · [Build and test](CONTRIBUTING.md)

## Platforms

| Host | Enforcement | Filesystem & restricted networking |
| --- | --- | --- |
| macOS | Seatbelt via `sandbox-exec` | Home closed (toolchains reopened, credentials hidden), deny-by-default profile: no preferences, IOKit, `open`, AppleEvents, Keychain, Spotlight or other terminals; Mach services allowlisted; signals limited to the run's own processes. Empty `ports` disables IP networking and DNS; non-empty `ports` permits selected TCP ports on any host, localhost, and system DNS resolver. |
| Linux | Bubblewrap (filesystem & namespaces), Landlock (TCP ports), seccomp (syscalls) | Home closed (toolchains reopened, credentials hidden), private `/dev/shm`, systemd-resolved DNS preserved. Empty `ports` unshares the network namespace with no TCP grants; non-empty `ports` permits selected TCP ports plus TCP 53 on any host, or isolated loopback relay via `contain_loopback`. |
| Windows *(experimental)* | MXC 1.2.0 ProcessContainer | Workspace/runtime reads and denied paths. Selected hosts on any port via an enforced proxy. Empty host list disables networking. Not yet verified in CI. |

Choose `Contained` for macOS and Linux, or `ContainedHosts` for Windows.
`ContainedOnline` opens networking while retaining filesystem restrictions.
Pass an empty port list for host-based and online modes. Only `Contained`
accepts TCP port grants (1 through 65535). Conflicting grants return
`Error::InvalidNetwork`. Malformed arguments and environment entries return
`Error::InvalidCommand`.

`Backend::current().supports(mode)` describes compiled support.
`policy.validate()` checks edited or decoded settings without accessing the
filesystem. Use `available` for prerequisites and the native example to
test enforcement on the intended host.

A refused launch is an error. Never retry the original command without containment.
Read the [platform prerequisites](CONTRIBUTING.md) before running an agent.

## Security

Runward wraps a command in an OS-specific sandbox. The host chooses the policy,
keeps secrets out of the launch and supervises the process tree. Use a private
copy and scratch folder. Refuse a run if enforcement cannot be verified.

On Windows, Runward sets `TEMP`, `TMP`, `TMPDIR` and `LOCALAPPDATA` to the
prepared `scratch\tmp` directory before starting the application. The
[Windows verification guide](CONTRIBUTING.md#windows) includes an optional
external HTTPS test.

MXC emits required diagnostics. A host grant allows any port on that
host, and the local proxy has no client authentication. Review the
[security model and reporting guide](SECURITY.md) before granting network access.

## Performance

End-to-end launch overhead is the main cost most users notice:

- **macOS (`aarch64`, Rust 1.100, release build)**: policy construction took **82-83 µs** median and Seatbelt profile generation took **38-39 µs** median in two earlier runs (83 hidden paths). Following links in the hidden list has since added [about 70 µs](PERFORMANCE.md#following-links-in-the-hidden-list) to policy construction, and following them again at launch adds [about 120 µs](PERFORMANCE.md#links-at-launch-and-the-apple-tool-cache). Earlier minimal `sandbox-exec` verification took **~20.3 ms** median end to end (`sandbox-exec` adds ~12-13 ms per launch over an unsandboxed process), and the expanded two-mode native verification suite (which includes 1,400 ms of async escape/terminal waits) takes **~1.99 s** median.
- **Linux (`x86-64`)**: With home closure enabled, warm single-worker p95 through exit was 17.8–22.7 ms for `spawn_contained` and 20.6–32.8 ms for `contain` across [three runs each](PERFORMANCE.md#linux-with-home-closure).
- **Windows (`x86-64`, experimental, one local machine)**: offline MXC parent-and-child verification took **242 ms** median; policy build took 206 µs median.

See [PERFORMANCE.md](PERFORMANCE.md) for raw timings, measurement limits, and reproduction steps.

## Concurrent soak tests

The [15-minute Linux rerun](CONTRIBUTING.md#15-minute-linux-endurance-check) on `7fde459` completed 44,236 sandbox runs with no leftover test processes.

### Earlier 30-minute runs

All three native checks passed on their respective validation hosts.

- [Linux](CONTRIBUTING.md#30-minute-linux-endurance-check) kept four parent-child pairs running while completing 134,647 short-lived pairs. No new test processes remained ten seconds after exit.
- [macOS](CONTRIBUTING.md#30-minute-macos-endurance-check) completed 6,697 sandbox runs across eight lanes. No leftover fixtures or monitored processes were found after exit.
- [Windows](CONTRIBUTING.md#30-minute-windows-endurance-check) started four sandboxes and cancelled two. The other two parent-child pairs continued for 30 minutes with stable worker handle counts. Host cleanup removed all test directories.

## Try it

With Rust and GNU Make installed, run these commands from the repository root.

```sh
make help
make build
make release
make tests
make native
```

The last command builds a separate console worker and requires a working sandbox. It checks a parent and child against
disposable files and fails if the backend is unavailable. See the full
[executable example](examples/native.rs) for helper dispatch and result checks.

## Embed it

Add `runward` to your `Cargo.toml` (or use `path = "../runward"` for a sibling checkout). The optional `typescript` feature derives `ts-rs` bindings for `Containment`.

```toml
[dependencies]
runward = "0.1.1"
```

Dispatch the private helper protocol at the very beginning of the trusted
executable. Resolve the same binary by absolute path on Linux and Windows.

```rust
use runward::{Error, Launch, Policy};
use std::{path::PathBuf, process::Command};

fn helper() -> Result<PathBuf, Error> {
    std::env::current_exe().map_err(Error::Io)
}

fn prepare(request: &Launch, policy: &Policy) -> Result<Command, Error> {
    runward::contain(request, policy, helper)?.command()
}

fn main() {
    if let Some(code) = runward::helper_entry() {
        std::process::exit(code);
    }
    // Normal application startup, policy selection and approval follow.
}
```

For immediate launches, `spawn_contained` takes the original request, policy,
trusted helper and three standard streams. On Linux it starts Bubblewrap
directly and keeps the helper inside the sandbox. Use `contain` when you need
to configure a command before starting it. Both paths require the same
`helper_entry` dispatch and host supervision.

```rust
use runward::{Error, Launch, Policy};
use std::{path::PathBuf, process::{Child, Stdio}};

fn start(request: &Launch, policy: &Policy) -> Result<Child, Error> {
    runward::spawn_contained(
        request,
        policy,
        || std::env::current_exe().map_err(Error::Io),
        Stdio::null(),
        Stdio::piped(),
        Stdio::piped(),
    )
}
```

Drain both output streams while supervising a piped child. Handle any setup
or enforcement failure as a refusal.

Build the policy with `Policy::for_run`. Use canonical, private directories that
the host owns. Supply the real home path for credential exclusions. Set the
launch's working directory to the copy and provide only the environment the
workload needs. Call `prepare` after approval and verify the policy with
disposable files before starting real work. Only start the returned command.

## Run a check on unread code

`Policy::for_run` suits an agent that needs a developer's tools. `Policy::isolated` suits one check on code that nobody has read. It closes the whole disk except the operating system's programs, the work and scratch folders, and the paths you name. It has no network.

```rust
let policy = Policy::isolated(&work, &scratch, None, home.as_deref(), &[toolchain])?;
runward::prove(&policy, helper)?; // tries to break out, and fails if that works
```

Set `local_services` when the check starts a server and talks to it. On Linux it gets a loopback network of its own. On macOS that network is shared with the computer, so the check can also reach your local servers. Windows refuses the setting.

The `runward` command does the same for programs in other languages:

```sh
cargo install --locked --path .
runward check --scratch /private/folder
runward --scratch /private/folder --read "$PWD" -- node check.mjs
```

As in a shell, a program named with a slash, such as `./check.sh`, is found from the current folder, and any other in `PATH`. The scratch and work folders cannot be the home folder, contain credentials, or be inside a credential folder such as `~/.ssh`.

The program's exit code is returned. Runward returns 125 itself when the sandbox could not be used or the program was not found. A program can return 125 too, so do not take that code as proof that nothing ran, for example to decide on a retry. A program ended by a signal ends the command by that signal on macOS, and gives 128 plus the signal's number on Linux. If the system's own sandbox tool fails after it has taken over, its code is returned instead: 1 from Bubblewrap, 65 or 71 from `sandbox-exec`. On macOS and Linux the program takes the command's place, so ending the command ends the program. On Windows this has not been tested.

## Fuzzing

A `cargo-fuzz` harness for policy deserialization and containment preparation lives under `fuzz/`:

```sh
cargo +nightly fuzz run policy_and_sbpl
```

## Disclaimer

Runward is provided **"as is"**, without warranties of any kind, express or
implied. You install, configure, and use Runward and run commands, tools, or
coding agents through it at your own risk.

To the fullest extent permitted by law, the authors and contributors disclaim
liability for damages arising from the use of Runward, including data loss,
unintended file changes or command execution, security incidents, credential
exposure, and model or API charges.

OS-level containment and filesystem and network policies are best-effort
safeguards. They cannot guarantee security or correctness. You are responsible
for reviewing commands, permissions, environment variables, configurations,
diffs, and patches before approving or applying them. Test your containment
policy with disposable data before running untrusted workloads. See the
[security model](SECURITY.md) for platform-specific limitations.

## License

Copyright (c) 2026 nixnado. Licensed under the [Apache License, Version 2.0](LICENSE).
