use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=src/probe.rs");
    println!("cargo:rerun-if-changed=src/mxc_launcher.rs");
    if env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }
    // A standalone console entry point avoids loading the host's SDK/UI dependencies.
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("runward-launch.exe");
    let status = Command::new(env::var_os("RUSTC").unwrap())
        .args([
            "--edition=2024",
            "-Copt-level=s",
            "-Cstrip=symbols",
            "--target",
        ])
        .arg(env::var_os("TARGET").unwrap())
        .arg("src/mxc_launcher.rs")
        .arg("-o")
        .arg(out)
        .status()
        .expect("compile the Windows container launcher");
    assert!(status.success(), "Windows launcher build failed");
}
