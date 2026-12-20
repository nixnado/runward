#![no_main]

use libfuzzer_sys::fuzz_target;
use runward::{Launch, Policy, contain, profile};
use std::{path::PathBuf, sync::OnceLock};

fuzz_target!(|data: &[u8]| {
    // Keep exercising the profile even when a mutation breaks JSON syntax.
    // Only complete policies reach backend preparation.
    let parsed = serde_json::from_slice::<Policy>(data);
    let complete = parsed.is_ok();
    let policy = parsed.unwrap_or_else(|_| {
        static BASE: OnceLock<Policy> = OnceLock::new();
        let mut policy = BASE.get_or_init(|| serde_json::from_str(
            r#"{"writable":["/work"],"temporary":"/work/tmp","hidden":[],"ports":[],"network_open":false}"#
        ).unwrap()).clone();
        policy.hidden.push(format!("/fixture/{}", String::from_utf8_lossy(data)).into());
        policy
    });
    let validation = policy.validate();
    if let Ok(sbpl) = profile(&policy) {
        assert!(policy.model_hosts.is_none());
        assert!(!policy.network_open || policy.ports.is_empty());
        assert!(!policy.ports.contains(&0));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert!(validation.is_ok());
        // The profile without its string literals, so that paths cannot satisfy or trip the
        // structural checks below. Paths never contain a quote or backslash.
        let structure: String = sbpl
            .split('"')
            .enumerate()
            .filter(|(at, _)| at % 2 == 0)
            .map(|(_, part)| part)
            .collect();
        assert!(sbpl.starts_with("(version 1)\n(deny default)\n"));
        assert!(!structure.contains("(allow default)"));
        assert!(!structure.contains("user-preference"));
        assert!(sbpl.contains("(allow signal (target same-sandbox))\n"));
        assert!(!structure.contains("(target others)"));
        assert!(sbpl.contains("(allow mach-lookup (global-name "));
        assert!(!sbpl.contains("(global-name \"com.apple.SecurityServer\")"));
        assert!(!structure.contains("global-name-prefix"));
        assert!(sbpl.contains("(deny file-read-data (regex #\"^/dev/ttys"));
        if !policy.network_open {
            assert!(!structure.contains("(allow network*)\n"));
            if policy.ports.is_empty() {
                assert!(!structure.contains("(remote tcp "));
                assert!(!structure.contains("(remote ip "));
            }
        }
        let mut depth: i64 = 0;
        for ch in structure.chars() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    assert!(depth >= 0, "unbalanced SBPL closing paren");
                }
                _ => {}
            }
        }
        assert_eq!(depth, 0, "unbalanced SBPL parentheses");
    }
    if complete {
        #[cfg(windows)]
        let (program, cwd) = (
            PathBuf::from(r"C:\Windows\System32\cmd.exe"),
            PathBuf::from(r"C:\Windows\Temp"),
        );
        #[cfg(not(windows))]
        let (program, cwd) = (PathBuf::from("/usr/bin/true"), PathBuf::from("/tmp"));
        #[cfg(windows)]
        fn fuzz_helper() -> Result<PathBuf, runward::Error> {
            Ok(PathBuf::from(r"C:\Windows\System32\cmd.exe"))
        }
        #[cfg(not(windows))]
        fn fuzz_helper() -> Result<PathBuf, runward::Error> {
            Ok(PathBuf::from("/usr/bin/true"))
        }
        let launch = Launch {
            program,
            cwd,
            args: vec![],
            env: vec![],
        };
        let result = contain(&launch, &policy, fuzz_helper);
        assert!(validation.is_ok() || result.is_err());
    }
});
