//! An isolated loopback network for programs that run their own local services.
//! The supervisor alone can open a Unix socket. Its only destination is a
//! read-only socket mount supplied by the host, never a path from the agent.
use crate::{Error, Launch, Policy};
use landlock::{
    AccessNet, CompatLevel, Compatible, NetPort, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus,
};
use std::{
    ffi::{OsStr, OsString},
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, Ipv6Addr, Shutdown, TcpListener, TcpStream},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

pub(super) const SOCKET: &str = "/run/runward-relay";
pub(super) const SUPERVISOR: &str = "--runward-loopback";
const WORKER: &str = "--runward-loopback-worker";
const MAX_STREAMS: usize = 32;
/// How long a stream may stay silent in both directions.
const STREAM_TIMEOUT: Duration = Duration::from_secs(300);
const ACCEPT_RETRY: Duration = Duration::from_millis(10);

struct StreamSlot(Arc<AtomicUsize>);

impl StreamSlot {
    fn try_acquire(active: &Arc<AtomicUsize>) -> Option<Self> {
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_STREAMS).then_some(count + 1)
            })
            .ok()?;
        Some(Self(Arc::clone(active)))
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Prepare a restricted Linux launch with its own loopback interface. The
/// policy's single port is forwarded to a trusted host Unix socket. Bind that
/// socket in a private directory outside every writable grant and keep it
/// alive until the process group exits. Never reuse the launch across runs.
pub fn contain_loopback(
    launch: &Launch,
    policy: &Policy,
    helper: impl FnOnce() -> Result<PathBuf, Error>,
    socket: &Path,
) -> Result<Launch, Error> {
    launch.validate()?;
    port(policy)?;
    if !socket.is_absolute()
        || !socket
            .symlink_metadata()
            .map_err(Error::Io)?
            .file_type()
            .is_socket()
    {
        return Err(Error::InvalidPath);
    }
    super::contain(launch, policy, helper, super::Start::Loopback(socket))
}

fn port(policy: &Policy) -> Result<u16, Error> {
    match policy.ports.as_slice() {
        [port] if *port != 0 && !policy.network_open => Ok(*port),
        _ => Err(Error::Unavailable),
    }
}

pub(super) fn namespace() -> Result<u64, Error> {
    fs::metadata("/proc/self/ns/net")
        .map(|m| m.ino())
        .map_err(|_| Error::Unavailable)
}

/// Whether this network has a loopback interface and nothing else.
pub(super) fn alone() -> Result<bool, Error> {
    let interfaces = fs::read_to_string("/proc/self/net/dev").map_err(|_| Error::Unavailable)?;
    let mut devices = interfaces
        .lines()
        .skip(2)
        .map(|row| row.split_once(':').map(|(name, _)| name.trim()));
    Ok(devices.next() == Some(Some("lo")) && devices.next().is_none())
}

pub(crate) fn dispatch(mode: &OsStr, args: &mut impl Iterator<Item = OsString>) -> Option<i32> {
    if mode != SUPERVISOR && mode != WORKER {
        return None;
    }
    Some(start(mode, args).unwrap_or(125))
}

fn start(mode: &OsStr, args: &mut impl Iterator<Item = OsString>) -> Result<i32, Error> {
    let origin = args
        .next()
        .and_then(|s| s.to_str()?.parse::<u64>().ok())
        .ok_or(Error::Unavailable)?;
    if origin == 0 || namespace()? == origin || !alone()? {
        return Err(Error::Unavailable);
    }
    if mode == WORKER {
        let program = args.next().ok_or(Error::InvalidPath)?;
        if !Path::new(&program).is_absolute() {
            return Err(Error::InvalidPath);
        }
        // The kernel only routes to this fresh namespace's loopback. The
        // internal server chooses an ephemeral port and its client connects
        // there. Fixed-port binds and non-TCP sockets remain unavailable.
        let status = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessNet::BindTcp)
            .and_then(|rules| rules.create())
            .and_then(|rules| rules.add_rule(NetPort::new(0, AccessNet::BindTcp)))
            .and_then(|rules| rules.restrict_self())
            .map_err(|_| Error::Unavailable)?;
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err(Error::NotEnforced);
        }
        super::install_filter(super::Network::Loopback)?;
        return Err(super::exec_workload(&program, args));
    }
    let policy: Policy = serde_json::from_str(
        args.next()
            .and_then(|s| s.into_string().ok())
            .as_deref()
            .ok_or(Error::InvalidPath)?,
    )
    .map_err(|_| Error::InvalidPath)?;
    policy.validate()?;
    let relay_port = port(&policy)?;
    let listener_v4 =
        TcpListener::bind((Ipv4Addr::LOCALHOST, relay_port)).map_err(|_| Error::Unavailable)?;
    let listener_v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, relay_port)).ok();
    if !fs::symlink_metadata(SOCKET).is_ok_and(|m| m.file_type().is_socket()) {
        return Err(Error::Unavailable);
    }
    let active = Arc::new(AtomicUsize::new(0));
    let active_v4 = Arc::clone(&active);
    thread::Builder::new()
        .spawn(move || accept(listener_v4, active_v4))
        .map_err(Error::Io)?;
    if let Some(listener_v6) = listener_v6 {
        let _ = thread::Builder::new().spawn(move || accept(listener_v6, active));
    }
    // No listener or stream descriptors survive exec. Bubblewrap reaps the
    // namespace when the supervised process exits, including on cancellation.
    let status = Command::new(std::env::current_exe().map_err(|_| Error::Unavailable)?)
        .arg(WORKER)
        .arg(origin.to_string())
        .args(args)
        .status()
        .map_err(Error::Io)?;
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .ok_or_else(|| Error::Io(io::Error::other("loopback worker exited without status")))
}

fn accept(listener: TcpListener, active: Arc<AtomicUsize>) {
    for stream in listener.incoming() {
        // A client that gave up or a shortage of descriptors passes. Stopping would strand the run.
        let Ok(stream) = stream else {
            thread::sleep(ACCEPT_RETRY);
            continue;
        };
        let Some(slot) = StreamSlot::try_acquire(&active) else {
            continue;
        };
        let _ = thread::Builder::new().spawn(move || {
            let _slot = slot;
            let _ = forward(stream);
        });
    }
}

fn forward(client: TcpStream) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    relay(client, UnixStream::connect(SOCKET)?, STREAM_TIMEOUT)
}

/// Copy until `from` ends or the whole stream has been silent for `idle`. One quiet direction is
/// normal while the other carries a long upload or response.
fn pump(
    mut from: impl Read,
    mut to: impl Write,
    active: &Mutex<Instant>,
    idle: Duration,
) -> io::Result<()> {
    let last = || active.lock().unwrap_or_else(PoisonError::into_inner);
    let mut buffer = [0; 16 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(count) => {
                *last() = Instant::now();
                to.write_all(&buffer[..count])?;
            }
            Err(error) => match error.kind() {
                io::ErrorKind::Interrupted => {}
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut if last().elapsed() < idle => {}
                _ => return Err(error),
            },
        }
    }
}

fn relay(client: TcpStream, relay: UnixStream, idle: Duration) -> io::Result<()> {
    client.set_read_timeout(Some(idle))?;
    client.set_write_timeout(Some(idle))?;
    relay.set_read_timeout(Some(idle))?;
    relay.set_write_timeout(Some(idle))?;
    let active = Arc::new(Mutex::new(Instant::now()));
    let (read, write, sending) = (client.try_clone()?, relay.try_clone()?, active.clone());
    let sender = thread::Builder::new().spawn(move || {
        let _ = pump(&read, &write, &sending, idle);
        let _ = write.shutdown(Shutdown::Write);
    })?;
    let _ = pump(&relay, &client, &active, idle);
    let _ = client.shutdown(Shutdown::Both);
    let _ = relay.shutdown(Shutdown::Both);
    let _ = sender.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_limit_rejects_overflow_and_releases_capacity() {
        let active = Arc::new(AtomicUsize::new(0));
        let mut slots: Vec<_> = (0..MAX_STREAMS)
            .map(|_| StreamSlot::try_acquire(&active).unwrap())
            .collect();
        assert!(StreamSlot::try_acquire(&active).is_none());
        slots.pop();
        let replacement = StreamSlot::try_acquire(&active).unwrap();
        assert!(StreamSlot::try_acquire(&active).is_none());
        drop(replacement);
        drop(slots);
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    /// The two outer ends of a relayed stream, and a handle that ends with the relay.
    fn relayed(idle: Duration) -> (TcpStream, UnixStream, thread::JoinHandle<io::Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, inner) = UnixStream::pair().unwrap();
        let accepted = listener.accept().unwrap().0;
        let limit = Some(Duration::from_secs(10));
        client.set_read_timeout(limit).unwrap();
        server.set_read_timeout(limit).unwrap();
        let worker = thread::spawn(move || relay(accepted, inner, idle));
        (client, server, worker)
    }

    #[test]
    fn one_quiet_direction_does_not_end_an_active_stream() {
        const IDLE: Duration = Duration::from_millis(200);
        // Traffic for several idle periods, one way at a time.
        fn drip(from: &mut impl Write, to: &mut impl Read) {
            for _ in 0..12 {
                from.write_all(b"x").unwrap();
                to.read_exact(&mut [0]).unwrap();
                thread::sleep(IDLE / 4);
            }
        }
        let (mut client, mut server, worker) = relayed(IDLE);
        drip(&mut server, &mut client);
        drip(&mut client, &mut server);
        // Neither side was told that the other had finished.
        server.write_all(b"end").unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        let mut end = String::new();
        client.read_to_string(&mut end).unwrap();
        assert_eq!(end, "end");
        drop(client);
        worker.join().unwrap().unwrap();
    }

    #[test]
    fn a_silent_stream_is_released() {
        let (mut client, mut server, worker) = relayed(Duration::from_millis(100));
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
        worker.join().unwrap().unwrap();
    }

    #[test]
    fn a_failed_accept_does_not_stop_the_relay() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        // Every accept fails until a client is waiting, as it does while descriptors run out.
        listener.set_nonblocking(true).unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        thread::spawn(move || accept(listener, active));
        thread::sleep(Duration::from_millis(100));
        let mut client = TcpStream::connect(address).expect("the relay stopped listening");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        // There is no relay socket here, so a served client is closed without data.
        let end = client.read(&mut [0]);
        assert!(!matches!(end, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    }

    #[test]
    fn neither_stage_runs_in_the_callers_network() {
        for stage in [SUPERVISOR, WORKER] {
            for origin in [0, namespace().unwrap()] {
                let mut args = [
                    OsString::from(origin.to_string()),
                    OsString::from("unconsumed"),
                ]
                .into_iter();
                assert_eq!(dispatch(OsStr::new(stage), &mut args), Some(125));
                assert_eq!(args.next().unwrap(), "unconsumed");
            }
        }
    }

    #[test]
    fn loopback_rejects_invalid_ports_online_mode_and_bad_sockets() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().canonicalize().unwrap();
        let file = dir.join("not-a-socket");
        fs::write(&file, b"fixture").unwrap();
        let mut policy = Policy::for_run(
            crate::Containment::Contained,
            &dir,
            &dir,
            &dir,
            None,
            vec![],
        )
        .unwrap();
        let launch = Launch {
            program: "/bin/true".into(),
            cwd: dir.clone(),
            args: vec![],
            env: vec![],
        };
        let fail_helper = || panic!("invalid loopback request must fail before helper resolution");

        assert!(matches!(
            contain_loopback(&launch, &policy, fail_helper, &file),
            Err(Error::Unavailable)
        ));
        policy.ports = vec![0];
        assert!(matches!(
            contain_loopback(&launch, &policy, fail_helper, &file),
            Err(Error::Unavailable)
        ));
        policy.ports = vec![8080, 8443];
        assert!(matches!(
            contain_loopback(&launch, &policy, fail_helper, &file),
            Err(Error::Unavailable)
        ));
        policy.ports = vec![8080];
        policy.network_open = true;
        assert!(matches!(
            contain_loopback(&launch, &policy, fail_helper, &file),
            Err(Error::Unavailable)
        ));
        policy.network_open = false;
        assert!(matches!(
            contain_loopback(&launch, &policy, fail_helper, Path::new("relative.sock")),
            Err(Error::InvalidPath)
        ));
        assert!(matches!(
            contain_loopback(&launch, &policy, fail_helper, &file),
            Err(Error::InvalidPath)
        ));
        assert!(matches!(
            contain_loopback(&launch, &policy, fail_helper, &dir.join("missing.sock")),
            Err(Error::Io(_))
        ));
    }
}
