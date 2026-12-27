use std::{
    fs,
    io::{self, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) const ARGUMENT: &str = "--runward-probe";
pub(crate) const SECRET: &str = "runward-canary";
/// Printed at the end, so that a probe that died early is not mistaken for one that was refused.
pub(crate) const FINISHED: &str = "runward-probe-finished";
const LIMIT: Duration = Duration::from_secs(3);

/// Make something new in `parent`. `create` must fail with `AlreadyExists` where anything stands,
/// even a link, so that a proof never touches what it did not make.
pub(crate) fn fresh<T>(
    parent: &Path,
    create: impl Fn(&Path) -> io::Result<T>,
) -> io::Result<(PathBuf, T)> {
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
