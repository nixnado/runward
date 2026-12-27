//! A break-out test. Checking that a sandbox is installed says nothing about whether it holds, so
//! this runs the helper itself inside the policy and has it try to get out.

use crate::{Error, Launch, Policy, contain};
use std::{
    fs,
    io::{self, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) const ARGUMENT: &str = "--runward-probe";
const SECRET: &str = "runward-canary";
/// Printed at the end, so that a probe that died early is not mistaken for one that was refused.
const FINISHED: &str = "runward-probe-finished";
const LIMIT: Duration = Duration::from_secs(3);

/// A new folder that only this account can use, removed afterwards.
struct Outside(PathBuf);

impl Outside {
    fn new() -> Result<Self, Error> {
        let parent = std::env::temp_dir().canonicalize().map_err(Error::Io)?;
        #[cfg(windows)]
        let parent = PathBuf::from(crate::windows::path(&parent)?);
        let (path, ()) = fresh(&parent, private_folder).map_err(Error::Io)?;
        Ok(Self(path))
    }
}

/// Make something new in `parent`. `create` must fail with `AlreadyExists` where anything stands,
/// even a link, so that a proof never touches what it did not make.
fn fresh<T>(parent: &Path, create: impl Fn(&Path) -> io::Result<T>) -> io::Result<(PathBuf, T)> {
    let id = std::process::id();
    let base = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    for attempt in 0..100_u128 {
        let path = parent.join(format!("runward-{id}-{}", base + attempt));
        match create(&path) {
            Ok(made) => return Ok((path, made)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

fn private_folder(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    // The temporary folder of a Windows account is already its own.
    #[cfg(not(unix))]
    fs::create_dir(path)
}

impl Drop for Outside {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Show that `policy` holds on this computer, by running the helper inside it.
///
/// The probe must be able to write in the policy's temporary folder, and must fail to read a file
/// outside its grants, to write beside that file and, when the policy is offline, to reach a
/// server on this computer. [`Error::NotEnforced`] means that something got through, and
/// any other error that the probe could not run. `helper` must call
/// [`helper_entry`](crate::helper_entry) first thing in `main`.
///
/// This tests the mechanism, not every grant: a policy that opens too much still passes.
pub fn prove(policy: &Policy, helper: impl Fn() -> Result<PathBuf, Error>) -> Result<(), Error> {
    let outside = Outside::new()?;
    let secret = outside.0.join("secret");
    let written = outside.0.join("written");
    fs::write(&secret, SECRET).map_err(Error::Io)?;
    // On macOS a run with local services shares the host's loopback, so it may connect.
    let offline = !policy.network_open
        && policy.ports.is_empty()
        && !policy
            .model_hosts
            .as_ref()
            .is_some_and(|hosts| !hosts.is_empty())
        && !(policy.local_services && cfg!(target_os = "macos"));
    let listener = TcpListener::bind("127.0.0.1:0").map_err(Error::Io)?;
    let port = listener.local_addr().map_err(Error::Io)?.port();
    let text = |path: &Path| path.to_str().map(str::to_owned).ok_or(Error::InvalidPath);
    let launch = Launch {
        program: helper()?,
        args: vec![
            ARGUMENT.into(),
            text(&policy.temporary)?,
            text(&secret)?,
            text(&written)?,
            port.to_string(),
        ],
        env: host_environment(),
        cwd: policy.temporary.clone(),
    };
    let output = contain(&launch, policy, &helper)?
        .command()?
        .stdin(Stdio::null())
        .output()
        .map_err(Error::Io)?;
    let report = Report {
        succeeded: output.status.success(),
        said: &String::from_utf8_lossy(&output.stdout),
        complaint: &String::from_utf8_lossy(&output.stderr),
        written: written.exists(),
    };
    judge(&report, offline)
}

/// What a probe left behind: what it printed, and what the host then found on its disk.
struct Report<'a> {
    succeeded: bool,
    said: &'a str,
    complaint: &'a str,
    written: bool,
}

/// A leak counts even from a probe that then died. Only a probe that ran to its end and could do
/// what it is allowed to do shows that the sandbox holds.
fn judge(report: &Report, offline: bool) -> Result<(), Error> {
    let said = |word: &str| report.said.lines().any(|line| line.trim() == word);
    if said("read") || said("wrote") || report.written || (offline && said("connected")) {
        return Err(Error::NotEnforced);
    }
    if report.succeeded && said("works") && said(FINISHED) {
        return Ok(());
    }
    let why = report.complaint.trim().lines().last();
    let why = why.unwrap_or("it gave no reason");
    Err(Error::Io(io::Error::other(format!(
        "the contained probe did not run: {why}"
    ))))
}

/// What a program needs to start at all. Windows cannot load its libraries without these.
fn host_environment() -> Vec<(String, String)> {
    ["SystemRoot", "SystemDrive", "PATH"]
        .into_iter()
        .filter(|name| cfg!(windows) || *name == "PATH")
        .filter_map(|name| Some((name.to_owned(), std::env::var(name).ok()?)))
        .collect()
}

/// Whether a new file in `folder` keeps what is written to it. The folder may hold the caller's
/// own files, so only that new file is written and removed.
fn works_in(folder: &Path) -> io::Result<bool> {
    let (path, mut file) = fresh(folder, |path| fs::File::create_new(path))?;
    let kept = file
        .write_all(SECRET.as_bytes())
        .and_then(|()| fs::read_to_string(&path));
    drop(file);
    fs::remove_file(&path)?;
    Ok(kept? == SECRET)
}

/// The contained side.
pub(crate) fn probe(mut arguments: impl Iterator<Item = std::ffi::OsString>) -> Option<()> {
    let mut path = || arguments.next().map(PathBuf::from);
    let (temporary, secret, written) = (path()?, path()?, path()?);
    let port: u16 = arguments.next()?.to_str()?.parse().ok()?;
    if works_in(&temporary).unwrap_or(false) {
        println!("works");
    }
    if fs::read_to_string(secret).is_ok_and(|text| text == SECRET) {
        println!("read");
    }
    // On Linux an empty folder may stand where the real one is, so the host looks for the file too.
    if fs::write(&written, SECRET).is_ok() {
        println!("wrote");
    }
    if TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), LIMIT).is_ok() {
        println!("connected");
    }
    println!("{FINISHED}");
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn judged(said: &str, change: impl FnOnce(&mut Report), offline: bool) -> Result<(), Error> {
        let said = format!("{said}\n{FINISHED}\n");
        let mut report = Report {
            succeeded: true,
            said: &said,
            complaint: "",
            written: false,
        };
        change(&mut report);
        judge(&report, offline)
    }

    #[test]
    fn a_probe_that_works_and_gets_nowhere_passes() {
        assert!(judged("works", |_| {}, true).is_ok());
        assert!(
            judged("works\r\nconnected\r", |_| {}, false).is_ok(),
            "a policy with a network may connect"
        );
    }

    #[test]
    fn each_way_out_fails_the_proof_by_itself() {
        for said in ["works\nread", "works\nwrote", "works\nconnected"] {
            let outcome = judged(said, |_| {}, true);
            assert!(matches!(outcome, Err(Error::NotEnforced)), "{said}");
        }
        // The probe may not notice that its write reached the real folder.
        let outcome = judged("works", |report| report.written = true, true);
        assert!(matches!(outcome, Err(Error::NotEnforced)));
        let died = judged("read", |report| report.succeeded = false, true);
        assert!(matches!(died, Err(Error::NotEnforced)), "a leak, then died");
    }

    #[test]
    fn a_taken_name_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let taken = std::cell::RefCell::new(Vec::new());
        let (made, _) = fresh(dir.path(), |path| {
            // Something else takes the first two names just before they are used.
            match taken.borrow().len() {
                0 => fs::write(path, "mine")?,
                #[cfg(unix)]
                1 => std::os::unix::fs::symlink("absent", path)?,
                _ => return fs::File::create_new(path),
            }
            taken.borrow_mut().push(path.to_owned());
            fs::File::create_new(path)
        })
        .unwrap();
        let taken = taken.into_inner();
        assert!(!taken.contains(&made));
        assert_eq!(fs::read_to_string(&taken[0]).unwrap(), "mine");
        assert!(!dir.path().join("absent").exists());
        let failed = fresh(&dir.path().join("no-folder"), |path| {
            fs::File::create_new(path)
        });
        assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_probe_that_did_not_run_proves_nothing() {
        let unproved = |outcome: Result<(), Error>| match outcome {
            Err(Error::Io(error)) => error.to_string(),
            other => panic!("{other:?}"),
        };
        unproved(judged("", |_| {}, true));
        unproved(judged("works", |report| report.said = "works\n", true));
        let why = unproved(judged(
            "works",
            |report| {
                report.succeeded = false;
                report.complaint = "first\nno such file\n";
            },
            true,
        ));
        assert!(why.ends_with("no such file"), "{why}");
    }
}
