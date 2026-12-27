//! Native MXC checks run by scripts/verify-windows.ps1.
#![cfg(windows)]

use std::{fs, process::Command};

#[test]
#[ignore = "requires ProcessContainer with denied paths"]
fn check_requires_both_a_working_probe_and_enforced_restrictions() {
    let root = tempfile::tempdir().unwrap();
    let scratch = root.path().join("private scratch");
    fs::create_dir(&scratch).unwrap();
    let check = |temp: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_runward"))
            .args(["check", "--scratch"])
            .arg(&scratch)
            .env("TMP", temp)
            .env("TEMP", temp)
            .output()
            .unwrap()
    };
    let isolated = check(root.path());
    assert!(isolated.status.success(), "{isolated:?}");
    // Moving the host canary inside a grant must cause the very same probe to report a leak.
    let exposed = check(&scratch);
    assert_eq!(exposed.status.code(), Some(125));
    assert!(
        String::from_utf8_lossy(&exposed.stderr).contains("not fully enforced"),
        "{exposed:?}"
    );
}
