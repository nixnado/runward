# Architecture

Runward sits between a trusted application and the operating system.
It has no model client, project index, UI or persistent service.

```text
Trusted application
  approvals + private directories + minimum environment
                  |
         Policy::for_run + Launch
                  |
           runward::contain
          /       |        \
   Seatbelt   Bubblewrap   MXC
   profile    + helper     + helper
          \       |        /
             wrapped Launch
                  |
        Launch::command + host supervision
                  |
             workload tree
```

## Ownership

| Component | Responsibility |
| --- | --- |
| Host | Approvals, canonical private directories, helper identity, cancellation, output handling and verification |
| [Library](../src/lib.rs) | Policy construction, mode selection, wrapper dispatch, environment replacement |
| [Program discovery](../src/program.rs) | Absolute program resolution and executable checks |
| [Seatbelt](../src/seatbelt.rs) | Deny-by-default profile with ordered read, write, service, process, terminal and network rules |
| [Linux](../src/linux.rs) | Namespace checks, mounts and kernel restrictions before execution |
| [Windows](../src/mxc.rs) | ProcessContainer capability checks, explicit environment, [proxy](../src/proxy.rs) and stream forwarding |

## Launch contract

1. The application chooses a network mode after approval and supplies separate
   work, scratch and protected state paths. It passes the user's home to enable
   platform-specific exclusions. `Containment::None` exists for host records.
   Handle any decision to run without isolation entirely in the application.
2. `Policy::for_run`, or `Policy::isolated` for a check that needs only the
   operating system and named paths, prepares the temporary directory and exclusions. On Windows
   the host adds approved names to `model_hosts`. Never treat a port list as a
   hostname allowlist. Reject incompatible modes.
3. `contain` returns a new launch. macOS passes a generated profile to Seatbelt.
   Linux and Windows serialize the policy for a trusted executable that
   dispatches `helper_entry`. The wire format is internal and version coupled.
4. `Launch::command` uses absolute paths and clears inherited environment
   variables. The host supplies standard streams and starts the process under
   its own timeout and descendant management. Calling this method directly on
   the original launch would omit the sandbox.
5. On Linux the helper runs Bubblewrap, then re-enters the executable to set
   kernel restrictions before replacing itself with the workload. On Windows
   the helper starts an MXC ProcessContainer with a small
   [console launcher](../src/mxc_launcher.rs) compiled by Cargo's build
   script and embedded in Runward. Inside the container it restores the
   temporary environment, starts the workload with inherited streams and
   returns its exit code. The host must treat setup
   errors, helper failure and failed canaries as refusal. A helper can report
   code 125, which can also be an ordinary workload exit code.

## Immediate launch

`spawn_contained` accepts an original launch, policy, helper resolver and
standard streams. It returns a child for the host to supervise. On Linux the
host resolves the physical working directory, checks the trusted executable
and prepares the Bubblewrap arguments immediately before spawning it. The
deferred `contain` path keeps those operations in the outer helper so that
files are inspected when the command runs. Both use the same mount builder,
environment overrides and in-sandbox helper. Each workload gets a fresh sandbox.
Other platforms use the standard containment path followed by `spawn`.

## Verification boundary

`available` checks prerequisites. It cannot certify enforcement for a specific
policy. [Native checks](../examples/native.rs) exercise disposable parent and
child filesystem operations across `contain` and `spawn_contained`, plus
platform-specific controls (macOS home closure, symlink denial, Unix sockets
and outbound TCP denial; Linux loopback TCP, UDP and `contain_loopback`;
Windows home credential hiding, temp overrides, direct TCP denial and HTTP host filtering). The
consuming application should also test its own network rules, toolchain,
cancellation and private state layout. Platform behaviour and limitations are
documented in [SECURITY.md](../SECURITY.md).
