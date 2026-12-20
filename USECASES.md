# Use cases

Runward lets a Rust application launch a tool and its descendants under an OS sandbox. The host chooses the executable and policy, prepares the workspace, and supervises the process tree. Start with offline execution and grant network access only when the task needs it.

## Choosing a mode

| Task | Policy | Launch API |
| --- | --- | --- |
| Run a linter, test, generated script, stdio server or plugin offline | `Contained` with empty `ports` on macOS/Linux, or `ContainedHosts` with empty `model_hosts` on Windows | `spawn_contained` or `contain` |
| Allow outbound TCP on selected ports | `Contained` with nonempty `ports` on macOS/Linux | `spawn_contained` or `contain` |
| Allow selected hosts through a proxy on Windows (experimental) | `ContainedHosts` with explicit `model_hosts` | `spawn_contained` or `contain` |
| Run local TCP services and relay one port to the host on Linux | `Contained` with one nonzero relay port | `contain_loopback` |
| Fetch dependencies with unrestricted IP networking | `ContainedOnline` | `spawn_contained` or `contain` |

A TCP 443 grant on macOS or Linux permits connections to any host on that port. With nonempty port grants, Linux also permits TCP 53 on any host and macOS permits localhost services and DNS. For a single model endpoint, consider keeping the API call and credentials in the trusted host.

**Windows is experimental.** It requires MXC ProcessContainer with denied-path support. Host filtering also requires proxy enforcement and a proxy-aware client. Each allowed host is reachable on any port. The local proxy has no client authentication. Standard Windows CI does not verify native enforcement.

## Host responsibilities

- Create a fresh private workspace copy and scratch directory with trusted parents. Supply the real home path and host state directory to `Policy::for_run`. On macOS and Linux, omitting the home path disables home closure and the associated credential exclusions.
- Supply a trusted executable, arguments, working directory and minimal environment. Keep credentials out of these inputs and readable caches. Pass only intended streams and descriptors. Offline mode cannot revoke an existing connection.
- Follow the [helper setup](README.md#embed-it). Use `spawn_contained` for immediate execution or call `command()` on the launch returned by `contain` to configure it before spawning. Refuse failed launches and verify enforcement on each supported host with [native checks](CONTRIBUTING.md#local-checks).
- Drain output, enforce time and size limits, terminate descendants, review results and clean up. Runward leaves these decisions to the host.

## 1. AI coding agents

Launch an agent harness once so that its shell commands, builds and tests inherit the restrictions. Give the agent a private checkout and review the resulting diff before applying it to the original repository.

For Linux tools that need internal TCP servers, `contain_loopback` creates an isolated network namespace. Workers may bind ephemeral TCP ports. The supervisor forwards one fixed loopback port to a trusted host Unix socket outside writable grants. The host service must authorize requests made through that relay.

## 2. IDE and desktop tools

Run a formatter, linter or repository hook against a private copy. Return diagnostics or a proposed patch to the editor. Prefer stdio for language servers when available. On macOS, check whether the tool depends on GUI services, FSEvents or allocating a new pseudo-terminal. See [platform limits](SECURITY.md#scope-and-limits).

For short, frequent jobs, measure the full launch through process exit on your target host. [Performance measurements](PERFORMANCE.md) distinguish preparation costs from historical native launch timings. Linux launch measurements predate home closure.

## 3. Local CI, pull request checks and code grading

Create a separate workspace for each submission. Run tests offline with `spawn_contained`, cap the output, and collect only expected artifacts. Keep signing keys and deployment credentials in a separate trusted stage. Use stronger isolation for mutually untrusted tenants.

## 4. Two-phase builds and dependency installation

1. **Fetch dependencies.** Prefer a download-only operation with a reviewed lockfile. Some installers execute package scripts during installation. Only use `ContainedOnline` when unrestricted networking is acceptable for everything that can run in this phase. Keep registry credentials in a trusted fetch service when possible.
2. **Build and test offline.** Stage the required packages in a fresh private workspace, set empty network grants, and use the package manager's offline mode. Point writable caches such as `CARGO_HOME`, `NPM_CONFIG_CACHE` or `PIP_CACHE_DIR` into scratch. On macOS and Linux, reopened home caches are read-only and home Cargo configuration files are hidden.

## 5. CLI task runners and workflow engines

Choose a policy per step. A workflow can run a local transformation offline, review its outputs, then let a trusted host step upload approved files. Keep approval and cancellation in the existing process manager.

## 6. Local Model Context Protocol (MCP) servers

Start a local stdio MCP server offline with piped stdin and stdout. Keep stderr separate for diagnostics. Expose only the files required for its task and validate requests before acting on them. A host that automatically carries out privileged requests can undo the benefit of containment.

## 7. AI-generated code evaluation

Use a trusted interpreter to run generated code as a file in a disposable workspace. Start offline, impose resource and output limits externally, and treat generated patches and artifacts as untrusted until reviewed.

## 8. Executable plugins and extensions

Run each plugin as a separate process with its own scratch directory and a narrow input/output protocol. Validate returned paths and payloads before copying results into the host project. Runward cannot isolate plugin code loaded directly inside the host process.

## Limits

- **Read confidentiality.** On macOS and Linux, paths outside closed and hidden locations generally remain readable. Reopened toolchains and caches can also contain private data.
- **Resource isolation.** Runward supplies no CPU, memory, disk or process-count quotas. Apply host controls appropriate to the workload.
- **Multi-tenant execution.** Use dedicated isolated hosts or virtual machines when hostile workloads require a separate kernel or a stronger trust boundary.

See the [security model](SECURITY.md) for trust assumptions, platform differences and failure handling.
