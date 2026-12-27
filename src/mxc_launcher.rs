//! Runs inside MXC. Never execute the workload on the host.
#![forbid(unsafe_code)]
use std::{
    env, io,
    path::PathBuf,
    process::{self, Command},
};

fn run() -> io::Result<i32> {
    let mut args = env::args_os().skip(1);
    let root = PathBuf::from(args.next().ok_or(io::ErrorKind::InvalidInput)?);
    let program = PathBuf::from(args.next().ok_or(io::ErrorKind::InvalidInput)?);
    if !root.is_absolute() || !program.is_absolute() || !root.is_dir() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // PSEC rewrites the initial process's TEMP to a nonexistent package path.
    // Restore the policy directory for the workload without touching that path.
    let mut command = Command::new(program);
    for name in ["TEMP", "TMP", "TMPDIR", "LOCALAPPDATA"] {
        command.env(name, &root);
    }
    Ok(command.args(args).status()?.code().unwrap_or(125))
}

mod probe;

fn main() {
    let mut arguments = env::args_os().skip(1);
    if arguments.next().as_deref() == Some(std::ffi::OsStr::new(probe::ARGUMENT)) {
        process::exit(probe::probe(arguments).map_or(125, |()| 0));
    }
    match run() {
        Ok(code) => process::exit(code),
        Err(error) => {
            eprintln!("Runward container launch failed: {error}");
            process::exit(125);
        }
    }
}
