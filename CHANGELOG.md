# Changelog

## [0.1.1](https://github.com/nixnado/runward/compare/v0.1.0...v0.1.1) – 2026-12-27

### Security fixes

- Linux and macOS protect writable directory roots from replacement and
  resolve links when hiding credentials. Windows also denies access to
  resolved credential paths.
- Linux delays loader environment settings until restrictions apply and
  tightens TCP port enforcement. macOS drops `DYLD_*` variables.
- Windows proxy requests now time out, and tunnels close after five
  minutes without traffic in either direction.

### New features

- Use `Policy::isolated` to run an offline check with explicit filesystem
  grants. Install the new CLI with `cargo install --locked runward`.
- Use `runward check` or `runward::prove` to exercise a policy with
  disposable files and a local listener.
- Set `local_services` to let offline checks use loopback services. Linux
  provides private loopback. macOS shares host loopback. Windows rejects
  this option. Existing serialized policies default to disabled.

### Upgrade notes

Linux and macOS now hide user Gradle init scripts. Pass a trusted script
from the workspace with `--init-script` if needed. Review the
[platform limitations](SECURITY.md) before enabling local services.

## [0.1.0](https://github.com/nixnado/runward/releases/tag/v0.1.0) – 2026-12-20

Initial beta with platform-specific command containment for Linux,
macOS and Windows.
