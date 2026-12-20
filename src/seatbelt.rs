use super::{Error, Policy, policy_path as validate_path};
use std::{fmt::Write, path::PathBuf};

/// The only Mach services a contained process may look up. Every other service is refused.
///
/// The user's session exposes hundreds of services, and many of them start programs outside the
/// sandbox (LaunchServices, AppleEvents, Terminal, login items) or reach private data (Keychain,
/// preferences, pasteboard, Spotlight). A list of refused services always misses some: an earlier
/// denylist left a CoreServices service open, so `open` on an app bundle written into the
/// workspace ran it unsandboxed. These are the logging, user lookup, certificate trust and network
/// configuration services from Apple's `system.sb` that command-line toolchains use, without
/// preferences, analytics, process management or VPN control.
const ALLOWED_SERVICES: &[&str] = &[
    // Unified logging.
    "com.apple.diagnosticd",
    "com.apple.logd",
    "com.apple.logd.events",
    "com.apple.system.logger",
    // notify(3), used by libc for time zone and configuration changes.
    "com.apple.system.notification_center",
    // User and group lookups (getpwuid, id, whoami).
    "com.apple.system.DirectoryService.libinfo_v1",
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.opendirectoryd.membership",
    // TLS certificate trust (Security.framework, system LibreSSL).
    "com.apple.trustd",
    "com.apple.trustd.agent",
    "com.apple.TrustEvaluationAgent",
    "com.apple.ocspd",
    // Network configuration, DNS and proxies (CFNetwork, Network.framework).
    "com.apple.SystemConfiguration.configd",
    "com.apple.SystemConfiguration.DNSConfiguration",
    "com.apple.SystemConfiguration.SCNetworkReachability",
    "com.apple.dnssd.service",
    "com.apple.networkd",
    "com.apple.nehelper",
    "com.apple.nesessionmanager",
    "com.apple.cfnetwork.cfnetworkagent",
];

fn path_starts_with(path: &str, prefix: &str) -> bool {
    let p = path.as_bytes();
    let pre = prefix.as_bytes();
    p.starts_with(pre) && (p.len() == pre.len() || p[pre.len()] == b'/' || pre == b"/")
}

fn push_paths(out: &mut String, rule: &str, list: &[PathBuf]) -> Result<(), Error> {
    if list.is_empty() {
        return Ok(());
    }
    out.push('(');
    out.push_str(rule);
    for path in list {
        let quoted = validate_path(path)?;
        out.push_str(" (subpath \"");
        out.push_str(quoted);
        out.push_str("\")");
    }
    out.push_str(")\n");
    Ok(())
}

/// The folders between a closed place and each place opened inside it, such as the home folder
/// and `~/.local` for `~/.local/bin`. Tools look these up on the way to an opened file: Cargo and
/// rustc read the home folder's metadata and fail without it. Only their metadata is allowed, for
/// exactly these folders, so their contents still cannot be listed or read.
fn push_passage(out: &mut String, places: &[PathBuf], closed: &[&str]) -> Result<(), Error> {
    if closed.is_empty() || places.is_empty() {
        return Ok(());
    }
    let mut folders: Vec<&str> = Vec::new();
    for place in places {
        let place_str = validate_path(place)?;
        if !closed.iter().any(|root| path_starts_with(place_str, root)) {
            continue;
        }
        let mut cursor = place_str;
        while let Some(slash) = cursor.rfind('/') {
            let parent = if slash == 0 { "/" } else { &cursor[..slash] };
            if !closed.iter().any(|root| path_starts_with(parent, root)) {
                break;
            }
            if !folders.contains(&parent) {
                folders.push(parent);
            }
            if slash == 0 {
                break;
            }
            cursor = parent;
        }
    }
    if folders.is_empty() {
        return Ok(());
    }
    out.push_str("(allow file-read-metadata");
    for folder in folders {
        out.push_str(" (literal \"");
        out.push_str(folder);
        out.push_str("\")");
    }
    out.push_str(")\n");
    Ok(())
}

/// Operations every contained process needs. Everything else is refused by `(deny default)`:
/// IOKit, launchd job creation, LaunchServices, AppleEvents, preferences, system and file system
/// control, and any operation a future macOS adds.
const BASE: &str = "\
(version 1)
(deny default)
(allow process-exec process-fork)
(allow file-read* file-map-executable)
(allow sysctl-read)
(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\"))
(allow file-ioctl (literal \"/dev/dtracehelper\") (literal \"/dev/tty\") (regex #\"^/dev/ttys[0-9]+$\"))
(allow ipc-posix-sem* ipc-posix-shm* ipc-sysv*)
(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)) (socket-domain AF_ROUTE))
";

/// Terminal devices other than the controlling terminal. Reading one would capture what the user
/// types into another terminal window. The check happens on open, so a terminal handed to the
/// run as an inherited descriptor keeps working, and so does `/dev/tty`. Terminal ioctls in the
/// base rules therefore only reach a terminal the run was given.
const TERMINALS: &str = "(deny file-read-data (regex #\"^/dev/ttys[0-9]+$\") \
(regex #\"^/dev/tty[a-z0-9]+$\") (regex #\"^/dev/pty[a-z0-9]+$\") (literal \"/dev/ptmx\"))\n";

/// The Seatbelt profile. Everything is refused unless allowed, and later rules win, so the hidden
/// places are denied after the reads they cover and the run's own folders are allowed again after
/// them, since the copy lives inside the host's state.
pub fn profile(policy: &Policy) -> Result<String, Error> {
    validate_path(&policy.temporary)?;
    policy.validate_temporary()?;
    let mut text = String::with_capacity(4096);
    text.push_str(BASE);
    push_paths(&mut text, "allow file-write*", &policy.writable)?;
    push_paths(&mut text, "deny file-read*", &policy.closed)?;
    let closed: Vec<&str> = policy
        .closed
        .iter()
        .map(|p| validate_path(p))
        .collect::<Result<_, _>>()?;
    push_passage(&mut text, &policy.open, &closed)?;
    push_paths(&mut text, "allow file-read*", &policy.open)?;
    push_paths(&mut text, "deny file-read*", &policy.hidden)?;
    // The run's own folders live inside the host's state, itself usually in the home folder. Cargo
    // and rustup resolve their working folder, which looks up each folder above it, so those
    // answer a lookup too, after the hidden places are denied.
    let mut above: Vec<&str> = Vec::with_capacity(policy.closed.len() + policy.hidden.len());
    above.extend_from_slice(&closed);
    for path in &policy.hidden {
        above.push(validate_path(path)?);
    }
    push_passage(&mut text, &policy.writable, &above)?;
    push_paths(&mut text, "allow file-read*", &policy.writable)?;
    text.push_str(TERMINALS);
    // Signals and process information reach only the run's own process tree, which shares this
    // sandbox. `(target others)` does not cover an unsandboxed process, so it is not used.
    text.push_str("(allow signal (target same-sandbox))\n");
    text.push_str("(allow process-info* (target same-sandbox))\n");
    text.push_str("(allow mach-lookup");
    for service in ALLOWED_SERVICES {
        text.push_str(" (global-name \"");
        text.push_str(service);
        text.push_str("\")");
    }
    text.push_str(")\n");
    policy.validate_port_network()?;
    let allow_dns = policy.network_open || !policy.ports.is_empty();
    if policy.network_open {
        text.push_str("(allow network*)\n");
    } else if !policy.ports.is_empty() {
        text.push_str("(allow network* (remote ip \"localhost:*\"))\n");
        text.push_str("(allow network-bind (local ip \"localhost:*\"))\n");
        text.push_str("(allow network-inbound (local ip \"localhost:*\"))\n");
        for port in &policy.ports {
            let _ = writeln!(text, "(allow network-outbound (remote tcp \"*:{port}\"))");
        }
    }
    // Docker, an SSH agent or a password manager listen on Unix sockets, which the network rules
    // above do not cover. Only name resolution (when networking is enabled) and sockets inside
    // the run's own folders stay open.
    text.push_str("(deny network-outbound (remote unix-socket))\n");
    if allow_dns {
        text.push_str("(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))\n");
    }
    for path in &policy.writable {
        let quoted = validate_path(path)?;
        text.push_str("(allow network-outbound (remote unix-socket (subpath \"");
        text.push_str(quoted);
        text.push_str("\")))\n");
    }
    Ok(text)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub(crate) fn policy() -> Policy {
        Policy {
            writable: vec![
                "/private/tmp/run/work".into(),
                "/private/tmp/run/scratch".into(),
            ],
            hidden: vec!["/Users/me/.ssh".into(), "/private/tmp/state".into()],
            ports: vec![11434],
            model_hosts: None,
            network_open: false,
            temporary: "/private/tmp/run/scratch/tmp".into(),
            closed: vec!["/Users/me".into()],
            open: vec!["/Users/me/.cargo".into()],
        }
    }

    /// Every `(allow ...)` rule in a profile, so a test can say exactly what is opened.
    fn allowed_operations(text: &str) -> Vec<&str> {
        text.lines()
            .filter_map(|line| line.strip_prefix("(allow "))
            .flat_map(|rest| {
                let operations = rest.split('(').next().unwrap();
                operations.trim_end_matches(')').split_whitespace()
            })
            .collect()
    }

    #[test]
    fn the_profile_refuses_everything_by_default_then_allows_only_the_run_and_hides_credentials() {
        let text = profile(&policy()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let at = |needle: &str| lines.iter().position(|line| line.contains(needle)).unwrap();
        assert_eq!(lines[..2], ["(version 1)", "(deny default)"]);
        assert!(!text.contains("(allow default)"));
        assert!(
            at("(deny file-read* (subpath \"/Users/me/.ssh\")")
                < at("(allow file-read* (subpath \"/private/tmp/run/work\")"),
            "the run's own folders are allowed again after the state that contains them"
        );
        assert!(text.contains("(remote tcp \"*:11434\")"));
        assert!(!text.contains("(remote ip \"*:11434\")"));
    }

    #[test]
    fn only_known_operations_are_allowed() {
        for network_open in [false, true] {
            let text = profile(&Policy {
                network_open,
                ports: if network_open { vec![] } else { vec![11434] },
                ..policy()
            })
            .unwrap();
            for operation in allowed_operations(&text) {
                assert!(
                    [
                        "process-exec",
                        "process-fork",
                        "file-read*",
                        "file-map-executable",
                        "file-read-metadata",
                        "sysctl-read",
                        "file-write*",
                        "file-ioctl",
                        "ipc-posix-sem*",
                        "ipc-posix-shm*",
                        "ipc-sysv*",
                        "system-socket",
                        "signal",
                        "process-info*",
                        "mach-lookup",
                        "network*",
                        "network-bind",
                        "network-inbound",
                        "network-outbound",
                    ]
                    .contains(&operation),
                    "unexpected allowed operation {operation}: {text}"
                );
            }
            // Operations that start programs outside the sandbox, reach the user's session or
            // drive hardware stay refused by the default rule.
            for refused in [
                "job-creation",
                "lsopen",
                "appleevent-send",
                "iokit",
                "user-preference",
                "system-fsctl",
                "system-privilege",
                "nvram",
                "mach-register",
                "distributed-notification-post",
                "pseudo-tty",
            ] {
                assert!(!text.contains(refused), "{refused}: {text}");
            }
        }
    }

    #[test]
    fn other_terminals_cannot_be_opened_for_reading() {
        let text = profile(&policy()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let terminals = lines
            .iter()
            .position(|line| line.starts_with("(deny file-read-data (regex #\"^/dev/ttys"))
            .expect("terminal rule");
        let last_read = lines
            .iter()
            .rposition(|line| line.starts_with("(allow file-read*"))
            .unwrap();
        assert!(
            last_read < terminals,
            "no later read rule reopens terminals"
        );
        assert!(lines[terminals].contains("(literal \"/dev/ptmx\")"));
        let ioctl = lines
            .iter()
            .position(|line| line.starts_with("(allow file-ioctl"))
            .unwrap();
        assert!(ioctl < terminals, "opening another terminal stays refused");
        assert!(
            !lines[terminals].contains("\"/dev/tty\""),
            "the controlling terminal stays usable"
        );
    }

    #[test]
    fn mach_services_are_refused_by_default_and_only_the_allowlist_is_reopened() {
        let text = profile(&policy()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let mach: Vec<&&str> = lines
            .iter()
            .filter(|line| line.contains("mach-lookup"))
            .collect();
        assert_eq!(mach.len(), 1, "a single allowlist rule: {text}");
        assert!(mach[0].starts_with("(allow mach-lookup (global-name \""));
        assert!(
            !mach[0].contains("global-name-prefix") && !mach[0].contains("regex"),
            "nothing reopens Mach services by prefix or pattern: {text}"
        );
        for service in ALLOWED_SERVICES {
            assert!(
                mach[0].contains(&format!("(global-name \"{service}\")")),
                "{service}"
            );
        }
        // Services that start programs outside the sandbox or reach private user data.
        for refused in [
            "com.apple.coreservices",
            "com.apple.lsd",
            "com.apple.CoreServices",
            "com.apple.Terminal",
            "com.apple.pasteboard",
            "com.apple.SecurityServer",
            "com.apple.securityd",
            "com.apple.security.keychaind",
            "com.apple.cfprefsd",
            "com.apple.metadata.mds",
            "com.apple.FSEvents",
            "com.apple.runningboard",
            "com.apple.SystemConfiguration.PPPController",
            "com.apple.xpc",
        ] {
            assert!(
                !ALLOWED_SERVICES.iter().any(|s| s.starts_with(refused)),
                "{refused} must stay refused"
            );
            assert!(!text.contains(refused), "{refused} appears in the profile");
        }
    }

    #[test]
    fn signals_and_process_information_reach_only_the_run_s_own_processes() {
        let text = profile(&policy()).unwrap();
        assert!(text.contains("(allow signal (target same-sandbox))\n"));
        assert!(text.contains("(allow process-info* (target same-sandbox))\n"));
        assert!(
            !text.contains("(target others)"),
            "(target others) does not cover unsandboxed processes"
        );
        assert_eq!(text.matches("(allow signal").count(), 1);
        assert_eq!(text.matches("(allow process-info").count(), 1);
    }

    #[test]
    fn an_open_network_adds_no_address_rules_and_a_closed_one_has_no_other_ports() {
        let open = Policy {
            network_open: true,
            ports: vec![],
            ..policy()
        };
        let text = profile(&open).unwrap();
        assert!(text.contains("(allow network*)\n") && !text.contains("remote tcp"));
        let closed = profile(&policy()).unwrap();
        assert!(!closed.contains("(allow network*)\n"));
        assert_eq!(closed.matches("remote tcp \"*:").count(), 1);
        assert!(!closed.contains("*:443"));
    }

    #[test]
    fn an_offline_profile_denies_localhost_dns_and_all_remote_ports() {
        let offline = Policy {
            ports: vec![],
            network_open: false,
            ..policy()
        };
        let text = profile(&offline).unwrap();
        assert!(!text.contains("(allow network*"));
        assert!(!text.contains("localhost:*"));
        assert!(!text.contains("remote tcp"));
        assert!(!text.contains("mDNSResponder"));
        assert!(text.contains("(deny network-outbound (remote unix-socket))"));
        assert!(text.contains(
            "(allow network-outbound (remote unix-socket (subpath \"/private/tmp/run/work\")))"
        ));
    }

    #[test]
    fn a_path_that_could_break_out_of_the_profile_is_refused() {
        for bad in [
            "/tmp/a\"b",
            "/tmp/a\\b",
            "/tmp/a\nb",
            "relative/path",
            "/tmp/a\u{7}b",
            "/tmp/a\0b",
            "/tmp/a/../b",
            "/tmp/a/./b",
            "/tmp/trailing/",
            "/tmp//double",
        ] {
            for hostile in [
                Policy {
                    writable: vec![bad.into()],
                    ..policy()
                },
                Policy {
                    hidden: vec![bad.into()],
                    ..policy()
                },
                Policy {
                    closed: vec![bad.into()],
                    ..policy()
                },
                Policy {
                    open: vec![bad.into()],
                    ..policy()
                },
            ] {
                assert!(
                    matches!(profile(&hostile), Err(Error::InvalidPath)),
                    "{bad:?}"
                );
            }
        }
    }

    #[test]
    fn the_profile_closes_the_home_folder_before_reopening_only_what_a_run_needs() {
        let text = profile(&policy()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let at = |needle: &str| lines.iter().position(|line| line.contains(needle)).unwrap();
        assert!(
            at("(deny file-read* (subpath \"/Users/me\")")
                < at("(allow file-read* (subpath \"/Users/me/.cargo\")")
        );
        assert!(
            at("(allow file-read* (subpath \"/Users/me/.cargo\")")
                < at("(deny file-read* (subpath \"/Users/me/.ssh\")"),
            "a credential inside an opened place is closed again"
        );
        assert!(
            at("(deny file-read* (subpath \"/Users/me/.ssh\")")
                < at("(allow file-read* (subpath \"/private/tmp/run/work\")"),
        );
        let passage = lines[at("(allow file-read-metadata")];
        assert!(
            at("(deny file-read* (subpath \"/Users/me\")") < at("(allow file-read-metadata"),
            "the home folder's own metadata is opened after the folder is closed"
        );
        assert!(passage.contains("(literal \"/Users/me\")"), "{passage}");
        assert!(
            !passage.contains("subpath") && !passage.contains(".ssh"),
            "only the folders on the way, never their contents: {passage}"
        );
        assert!(
            at("(allow file-read-metadata") < at("(deny file-read* (subpath \"/Users/me/.ssh\")")
        );
    }

    #[test]
    fn the_folders_above_the_run_s_own_answer_a_lookup_and_nothing_more() {
        let state = "/Users/me/Library/App/state";
        let work = "/Users/me/Library/App/state/runs/r1/work";
        let text = profile(&Policy {
            writable: vec![work.into(), "/private/tmp/run/scratch".into()],
            hidden: vec!["/Users/me/.ssh".into(), state.into()],
            ..policy()
        })
        .unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let rule = |start: &str, path: &str| {
            lines
                .iter()
                .position(|line| {
                    line.starts_with(start) && line.contains(&format!("(subpath \"{path}\")"))
                })
                .unwrap()
        };
        let last = |needle: &str| {
            lines
                .iter()
                .rposition(|line| line.contains(needle))
                .unwrap()
        };
        let above = lines[last("(allow file-read-metadata")];
        for folder in [
            "/Users/me/Library/App/state/runs/r1",
            "/Users/me/Library/App/state/runs",
            state,
            "/Users/me/Library/App",
            "/Users/me/Library",
            "/Users/me",
        ] {
            assert!(
                above.contains(&format!("(literal \"{folder}\")")),
                "{folder}: {above}"
            );
        }
        assert!(
            !above.contains("subpath") && !above.contains(&format!("\"{work}\"")),
            "only the folders on the way, never their contents: {above}"
        );
        assert!(
            !above.contains("\"/Users\""),
            "nothing above the closed home: {above}"
        );
        let above_at = last("(allow file-read-metadata");
        assert!(
            rule("(deny file-read*", state) < above_at,
            "the hidden state is denied first, then only its folders on the way are opened"
        );
        assert!(above_at < rule("(allow file-read*", work));
    }

    #[test]
    fn host_unix_sockets_are_refused_in_every_network_mode_except_resolution_and_the_run_s_own() {
        for network_open in [false, true] {
            let text = profile(&Policy {
                network_open,
                ports: if network_open { vec![] } else { vec![11434] },
                ..policy()
            })
            .unwrap();
            let lines: Vec<&str> = text.lines().collect();
            let first = |needle: &str| lines.iter().position(|line| line.contains(needle)).unwrap();
            let last = |needle: &str| {
                lines
                    .iter()
                    .rposition(|line| line.contains(needle))
                    .unwrap()
            };
            assert!(
                first("(deny network-outbound (remote unix-socket))")
                    < last("(allow network-outbound (remote unix-socket (path-literal"),
                "the resolver is allowed again after the general denial: {network_open}"
            );
            assert!(text.contains(
                "(allow network-outbound (remote unix-socket (subpath \"/private/tmp/run/work\")))"
            ));
        }
    }
}
