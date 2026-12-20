# Technology comparisons

Runward is a small, pre-1.0 (`0.1.0` beta) Rust library for preparing OS-sandboxed child processes on macOS, Linux, and Windows. This document compares Runward against popular, active projects in the same space so you can choose the right tool for your threat model and architecture.

Comparisons are based on publicly documented behavior as of December 2026. Other projects evolve quickly; check each project's repository for current capabilities:
- Anthropic Sandbox Runtime: <https://github.com/anthropic-experimental/sandbox-runtime>
- nono: <https://github.com/nolabs-ai/nono>
- OpenAI Codex CLI: <https://github.com/openai/codex>
- landrun: <https://github.com/Zouuup/landrun>
- Microsandbox: <https://github.com/microsandbox/microsandbox>
- E2B: <https://github.com/e2b-dev/e2b>

## At a glance

| Project | Form factor | Isolation layer | Platforms | Network restriction model | Best fit |
| --- | --- | --- | --- | --- | --- |
| **Runward** | Embeddable Rust library (Apache-2.0) | Seatbelt (macOS), Bubblewrap mounts/namespaces + Landlock TCP + seccomp (Linux), MXC ProcessContainer (Windows, experimental) | macOS, Linux, Windows *(experimental)* | TCP ports on macOS/Linux (+ optional Linux loopback relay); exact-host proxy or offline on Windows | Rust host apps that want a small, harness-agnostic native sandbox API and own their own supervision |
| **Anthropic Sandbox Runtime (`srt`)** | Node.js CLI & library | Seatbelt (macOS), Bubblewrap + `socat`/proxy (Linux), experimental Windows backend | macOS, Linux (WSL2), experimental Windows | Domain-level allowlist via local proxy on macOS and Linux | Teams using Node/TypeScript or a CLI wrapper who want domain-level egress filtering on macOS and Linux |
| **nono** | Rust CLI & library | Seatbelt (macOS), Landlock (Linux) | macOS, Linux, Windows via WSL2 | Proxy-based network control and credential brokering | Developers who want a full-featured Rust sandbox CLI/library with credential proxies and rollbacks |
| **OpenAI Codex sandbox** | Built into Codex CLI (Rust) | Seatbelt (macOS), Bubblewrap + Landlock + seccomp (Linux), restricted tokens/SIDs (Windows) | macOS, Linux, native Windows | Offline/restricted modes managed by Codex CLI | Users running OpenAI Codex directly (not packaged as a general-purpose standalone library) |
| **agent-safehouse / landrun** | Single-OS CLI tools (Bash / Go) | Seatbelt (`agent-safehouse`), Landlock (`landrun`) | macOS only / Linux only | OS-specific profile or Landlock rules | Single-OS workflows that do not need cross-platform embedding |
| **Microsandbox / Docker Sandboxes** | Local microVM runtimes | Hardware microVMs (`libkrun` / dedicated VM + private Docker engine) | macOS, Linux (Docker Sandboxes also via Docker Desktop) | VM-level network isolation and proxies | Local workflows needing kernel isolation, OCI images, or Docker-inside-sandbox |
| **E2B** | Managed cloud platform (+ open-source infra) | Firecracker microVMs | Cloud / Linux KVM | Cloud VPC and VM-level egress controls | Multi-tenant cloud agents, high concurrency, memory snapshots, and pause/resume |

## Detailed comparison

### 1. Anthropic Sandbox Runtime (`@anthropic-ai/sandbox-runtime` / `srt`)

**Closest peer for OS-level agent sandboxing.**

- **Where `srt` is stronger:**
  - Built-in domain-level network filtering on both macOS and Linux using a local proxy, which prevents reaching arbitrary HTTPS hosts on port 443.
  - Ready-to-use CLI (`srt`) and TypeScript integration with broader real-world adoption through Claude Code.
- **Where Runward is different:**
  - Pure Rust library with no Node.js runtime, npm dependency tree, or external `socat`/`ripgrep` requirement.
  - Includes an experimental native Windows backend via Microsoft MXC ProcessContainer (not yet verified in CI).
  - Keeps a minimal library contract: it prepares a `Launch` / `std::process::Command` (or spawns a `Child`) and leaves supervision, cancellation, and UI approvals to the host application.
  - Enforces `#![forbid(unsafe_code)]` in the crate itself.

### 2. nono (`nolabs-ai/nono`)

**Closest peer in the Rust ecosystem.**

- **Where `nono` is stronger:**
  - Much richer feature set out of the box, including a standalone security shell CLI, credential proxies (keeping API keys out of the sandboxed process), and atomic filesystem rollbacks.
  - Capability-based deny-by-default filesystem model on Linux via Landlock.
- **Where Runward is different:**
  - Includes an experimental native Windows backend (MXC ProcessContainer, not yet verified in CI).
  - On Linux, uses Bubblewrap mount/PID/IPC/UTS/cgroup namespaces for filesystem isolation (with home directory closure) and pairs that with Landlock for TCP port filtering and seccomp for syscall filtering. Landlock is not used for filesystem rules in Runward.
  - Intentionally smaller scope: Runward does not try to be a shell, credential vault, or snapshot manager. It focuses strictly on preparing and verifying an OS-sandboxed process launch.

### 3. OpenAI Codex CLI sandbox

**Closest peer in cross-platform OS primitives.**

- **Where Codex's sandbox is stronger:**
  - Widely tested across many developer machines through Codex CLI.
  - Its Windows backend uses restricted tokens and synthetic SIDs, which works on standard Windows installations without requiring a Windows build that supports MXC native PSEC denied paths.
- **Where Runward is different:**
  - Codex's sandbox is designed for Codex itself. Runward is a standalone, harness-agnostic Apache-2.0 library intended to wrap any agent harness or local tool (OpenCode, Claude Code, custom runners, linters, build steps) once from the outside.

### 4. Single-OS wrappers (`agent-safehouse`, `landrun`, raw `bwrap`)

- **Where they are stronger:**
  - Simpler to audit and customize if you only target one operating system.
  - No cross-platform abstraction compromises.
- **Where Runward is different:**
  - Provides one Rust API (`Policy::for_run`, `contain`, `spawn_contained`) and one fail-closed error model across macOS, Linux, and Windows, while keeping platform-specific realities explicit (for example, separating `Contained` port mode from Windows `ContainedHosts` mode instead of pretending they enforce the same thing).

### 5. Local microVMs and cloud sandboxes (`Microsandbox`, `Docker Sandboxes`, `E2B`)

- **Where microVMs and cloud sandboxes are stronger:**
  - **Stronger security boundary:** Hardware virtualization isolates the guest kernel from the host kernel, defending against kernel-level escapes that OS sandboxes cannot stop.
  - **True filesystem confidentiality:** The guest only sees the VM image and mounted workspace, not host system directories.
  - **Richer runtime features:** OCI container images, Docker-in-sandbox, disk/memory snapshots, pause/resume, and resource quotas (CPU, RAM, disk).
  - **Multi-tenant cloud safety:** Suitable for running untrusted third-party code on shared servers (especially E2B).
- **Where Runward is different:**
  - **No VM, hypervisor, or container daemon:** Works directly with the developer's already-installed compilers, SDKs, and package caches without building or syncing container images.
  - **Launch time:** Minimal macOS launches took about 20 ms. On Linux, [warm single-worker launches](PERFORMANCE.md#linux-with-home-closure) with `spawn_contained` took 13.9–16.0 ms median through exit.
  - **Zero cloud or account requirement:** Runs fully locally as a compiled Rust dependency.

## Summary of Runward's trade-offs

**What Runward offers:**
- A small, readable, Apache-2.0 Rust crate (`forbid(unsafe_code)`) that embeds directly into a host app.
- Native OS enforcement on macOS (Seatbelt) and Linux (Bubblewrap + Landlock TCP + seccomp), plus an experimental Windows backend (MXC ProcessContainer), with fail-closed error handling.
- Fast local execution against host toolchains without Docker, VMs, or a Node.js runtime.
- Explicit platform-specific modes (`Contained` vs `ContainedHosts` vs `contain_loopback`) rather than hiding OS differences behind a single abstraction.

**Current gaps where competitors are ahead:**
- **No built-in domain proxy on macOS/Linux:** Restricted mode on macOS and Linux filters by TCP port (for example, allowing port 443 allows any HTTPS host), whereas `srt` and `nono` provide built-in domain-level egress proxies. On Linux, Runward provides `contain_loopback` so the host can attach its own proxy over a Unix socket, but the host must run that proxy itself.
- **Experimental Windows backend:** Native Windows support is not yet verified in CI, requires a Windows build compatible with MXC ProcessContainer PSEC denied paths, and emits Microsoft SDK diagnostic events (documented in [SECURITY.md](SECURITY.md)).
- **No credential brokering, snapshots, or resource quotas:** The host application must supply timeouts, output limits, workspace copying/cleanup, and secret isolation.
- **Pre-1.0 maturity:** Runward is `0.1.0` beta with a small user base compared to mature container/microVM platforms and widely deployed agent runtimes.
