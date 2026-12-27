use std::{
    ffi::{OsStr, OsString},
    os::unix::{fs::FileTypeExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use landlock::{
    AccessNet, CompatLevel, Compatible, NetPort, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

use super::{Error, HELPER_ARGUMENT, Policy, WRAPPER_ARGUMENT};
use crate::Launch;

fn find_bwrap() -> Option<PathBuf> {
    ["/usr/bin/bwrap", "/bin/bwrap"]
        .into_iter()
        .find_map(|path| crate::program::checked_executable(Path::new(path)))
        .or_else(|| crate::program::find_program("bwrap"))
}

/// Check that the running kernel supports Landlock TCP rules (ABI v4, Linux 6.7+).
/// Calling `create()` without `restrict_self()` probes the kernel without restricting the host.
fn landlock_tcp_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessNet::ConnectTcp | AccessNet::BindTcp)
            .and_then(|rules| rules.create())
            .is_ok()
    })
}

pub(super) fn available(helper_program: impl FnOnce() -> Result<PathBuf, Error>) -> bool {
    find_bwrap().is_some_and(|backend| {
        helper_program().is_ok() && namespaces_permitted(&backend) && landlock_tcp_supported()
    })
}

/// Why `available` is false, with what to do about it.
pub(super) fn unavailable_reason(
    helper_program: impl FnOnce() -> Result<PathBuf, Error>,
) -> (String, String) {
    match find_bwrap() {
        None => (
            "Bubblewrap (bwrap) is not installed.".into(),
            "Install Bubblewrap 0.8 or newer from your distribution, for example `sudo apt install bubblewrap`.".into(),
        ),
        Some(_) if helper_program().is_err() => (
            "The sandbox helper is missing.".into(),
            "Install the trusted sandbox helper for this application.".into(),
        ),
        Some(backend) if !namespaces_permitted(&backend) => (
            "The system refuses the user namespaces Bubblewrap needs.".into(),
            "On Ubuntu 24.04 and later, load an AppArmor profile that lets bwrap create user namespaces. See CONTRIBUTING.md, \"Linux\".".into(),
        ),
        Some(_) => (
            "The Linux kernel does not support Landlock TCP filtering (ABI 4).".into(),
            "Use Linux 6.7 or newer with Landlock enabled.".into(),
        ),
    }
}

/// Whether Bubblewrap may create the namespaces every contained launch starts with. A host policy
/// can refuse them while the tool is installed, as Ubuntu 24.04's AppArmor restriction on
/// unprivileged user namespaces does, and the launch would then fail only after it was approved.
///
/// The probe runs Bubblewrap's own `--version` inside the namespaces, so it depends on no other
/// program. Only success is remembered: a refusal is asked again, so a corrected host policy is
/// noticed without restarting.
fn namespaces_permitted(backend: &Path) -> bool {
    static PROBE: NamespaceProbe = NamespaceProbe::new();
    PROBE.check(|| probe_namespaces(backend))
}

// Only the success bit is shared. The mutex serializes first attempts, never
// launches. Failure leaves the next caller free to retry after a host change.
struct NamespaceProbe {
    permitted: AtomicBool,
    checking: Mutex<()>,
}

impl NamespaceProbe {
    const fn new() -> Self {
        Self {
            permitted: AtomicBool::new(false),
            checking: Mutex::new(()),
        }
    }

    fn check(&self, probe: impl FnOnce() -> bool) -> bool {
        if self.permitted.load(Ordering::Relaxed) {
            return true;
        }
        let Ok(_guard) = self.checking.lock() else {
            return false;
        };
        // A concurrent first caller may have finished while we waited.
        if self.permitted.load(Ordering::Relaxed) {
            return true;
        }
        let success = probe();
        if success {
            self.permitted.store(true, Ordering::Relaxed);
        }
        success
    }
}

fn probe_namespaces(backend: &Path) -> bool {
    Command::new(backend)
        .args([
            "--die-with-parent",
            "--unshare-user",
            "--unshare-pid",
            "--ro-bind",
            "/",
            "/",
            "--proc",
            "/proc",
        ])
        .arg(backend)
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[path = "loopback.rs"]
pub(crate) mod loopback;

pub(super) enum Start<'a> {
    Loopback(&'a Path),
    Deferred,
    Immediate,
}

pub(super) fn contain(
    launch: &Launch,
    policy: &Policy,
    helper_program: impl FnOnce() -> Result<PathBuf, Error>,
    start: Start<'_>,
) -> Result<Launch, Error> {
    // A deferred launch returns before mount construction. Reject malformed
    // policies here too, before probing the host or resolving a helper.
    policy.validate()?;
    let backend = find_bwrap().ok_or(Error::Unavailable)?;
    let helper = helper_program().map_err(|_| Error::Unavailable)?;
    if !namespaces_permitted(&backend) {
        return Err(Error::Unavailable);
    }
    let (program, args) = match start {
        Start::Deferred => {
            let mut args = vec![
                WRAPPER_ARGUMENT.into(),
                serde_json::to_string(policy).map_err(|_| Error::InvalidPath)?,
                text(&backend)?,
                text(&launch.program)?,
            ];
            args.extend(launch.args.iter().cloned());
            (helper, args)
        }
        Start::Loopback(socket) => {
            let cwd = std::fs::canonicalize(&launch.cwd).map_err(Error::Io)?;
            (
                backend,
                mount_command(launch, policy, &helper, &cwd, Some(socket))?,
            )
        }
        Start::Immediate => {
            // Resolve the physical cwd just as current_dir() does in the wrapper.
            let cwd = std::fs::canonicalize(&launch.cwd).map_err(Error::Io)?;
            (backend, mount_command(launch, policy, &helper, &cwd, None)?)
        }
    };
    Ok(Launch {
        program,
        args,
        env: sandbox_environment(launch, policy)?,
        cwd: launch.cwd.clone(),
    })
}

/// Marks a variable that only the workload may see under its own name.
const WITHHELD: &str = "RUNWARD_ENV_";

/// Whether the dynamic loader or libc may load code or data named by this variable. Bubblewrap and
/// the outer helper run before the sandbox exists, so a library in the workspace would escape it.
fn steers_loader(name: &str) -> bool {
    name.starts_with("LD_")
        || matches!(
            name,
            "GCONV_PATH" | "GLIBC_TUNABLES" | "LOCPATH" | "NLSPATH"
        )
}

fn sandbox_environment(launch: &Launch, policy: &Policy) -> Result<Vec<(String, String)>, Error> {
    let mut env = launch.env.clone();
    env.retain(|(name, _)| !matches!(name.as_str(), "TMPDIR" | "RES_OPTIONS"));
    for (name, _) in &mut env {
        if steers_loader(name) {
            name.insert_str(0, WITHHELD);
        }
    }
    env.push(("TMPDIR".into(), text(&policy.temporary)?));
    if !policy.network_open {
        env.push(("RES_OPTIONS".into(), "use-vc".into()));
    }
    Ok(env)
}

/// Give withheld variables their own names again, for the workload alone. Any other name under the
/// prefix came from the host and stays as it is.
fn restore_environment(
    command: &mut Command,
    variables: impl Iterator<Item = (OsString, OsString)>,
) {
    for (withheld, value) in variables {
        if let Some(name) = withheld.to_str().and_then(|n| n.strip_prefix(WITHHELD))
            && steers_loader(name)
        {
            command.env(name, value).env_remove(&withheld);
        }
    }
}

/// Replace this process with the workload. Restrictions must already be in place.
fn exec_workload(program: &OsStr, arguments: impl IntoIterator<Item = OsString>) -> Error {
    let mut command = Command::new(program);
    command.args(arguments);
    restore_environment(&mut command, std::env::vars_os());
    Error::Io(command.exec())
}

pub(super) fn wrap(
    policy: &Policy,
    backend: &OsStr,
    arguments: Vec<OsString>,
) -> Result<(), Error> {
    let mut arguments = arguments.into_iter();
    let launch = Launch {
        program: arguments.next().ok_or(Error::InvalidPath)?.into(),
        args: arguments
            .map(|argument| argument.into_string().map_err(|_| Error::InvalidPath))
            .collect::<Result<_, _>>()?,
        env: vec![],
        cwd: std::env::current_dir().map_err(Error::Io)?,
    };
    let args = bubblewrap_args(&launch, policy)?;
    Err(Error::Io(Command::new(backend).args(args).exec()))
}

fn bubblewrap_args(launch: &Launch, policy: &Policy) -> Result<Vec<String>, Error> {
    let helper = std::env::current_exe().map_err(Error::Io)?;
    mount_command(launch, policy, &helper, &launch.cwd, None)
}

/// A file standing where a folder was expected means the path below it is absent too.
fn is_absent(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    matches!(error.kind(), NotFound | NotADirectory)
}

/// A reopened folder that is itself a link, which shows its target under another name.
struct LinkedFolder {
    name: PathBuf,
    real: PathBuf,
}

/// Where a hidden path can be seen inside the sandbox. Bubblewrap cannot mount on a link whose
/// target is absent there, so a link is followed on the host first. Its target may show under its
/// real name, and under the name of every linked folder that contains it or lies inside it.
fn visible_places(path: &Path, linked: &[LinkedFolder]) -> Result<Vec<PathBuf>, Error> {
    let real = match path.metadata() {
        Ok(metadata) if metadata.file_type().is_char_device() => return Ok(vec![]),
        Ok(_) => std::fs::canonicalize(path).map_err(Error::Io)?,
        Err(error) if is_absent(&error) => return Ok(vec![]),
        Err(error) => return Err(Error::Io(error)),
    };
    let mut places = Vec::with_capacity(1 + linked.len());
    for folder in linked {
        if let Ok(tail) = real.strip_prefix(&folder.real) {
            // Joining an empty tail would add a trailing slash.
            places.push(folder.name.components().chain(tail.components()).collect());
        } else if folder.real.starts_with(&real) {
            places.push(folder.name.clone());
        }
    }
    places.push(real);
    Ok(places)
}

fn mask_path(
    path: &Path,
    args: &mut Vec<String>,
    readonly: &mut Vec<PathBuf>,
) -> Result<(), Error> {
    let value = text(path)?;
    let metadata = match path.metadata() {
        Ok(metadata) => metadata,
        Err(error) if is_absent(&error) => return Ok(()),
        Err(error) => return Err(Error::Io(error)),
    };
    if metadata.is_dir() {
        // Set the mode at mount time. Keep the read-only remount after writable binds.
        args.extend(["--perms".into(), "0111".into(), "--tmpfs".into(), value]);
        readonly.push(path.to_path_buf());
    } else {
        args.extend(["--ro-bind".into(), "/dev/null".into(), value]);
    }
    Ok(())
}

fn reopen_path(path: &Path, args: &mut Vec<String>) -> Result<(), Error> {
    let value = text(path)?;
    match path.metadata() {
        Ok(_) => {
            args.extend(["--ro-bind".into(), value.clone(), value]);
            Ok(())
        }
        Err(error) if is_absent(&error) => Ok(()),
        Err(error) => Err(Error::Io(error)),
    }
}

const TMPFS_ROOTS: &[&str] = &["/tmp", "/run", "/var/tmp"];

fn under_tmpfs_root(path: &Path) -> bool {
    TMPFS_ROOTS.iter().any(|root| path.starts_with(root))
}

/// If `path` lives inside an AppImage FUSE mount (`/tmp/.mount_<name>/...`), return the
/// AppImage root (`/tmp/.mount_<name>`) so bundled shared libraries and data files stay readable.
fn appimage_mount_root(path: &Path) -> Option<PathBuf> {
    let mut components = path.components();
    if components.next() != Some(std::path::Component::RootDir) {
        return None;
    }
    if components.next() != Some(std::path::Component::Normal(OsStr::new("tmp"))) {
        return None;
    }
    let std::path::Component::Normal(mount) = components.next()? else {
        return None;
    };
    let name = mount.to_str()?;
    if name.starts_with(".mount_") && name.len() > ".mount_".len() {
        Some(PathBuf::from("/tmp").join(name))
    } else {
        None
    }
}

fn rebind_resolv_conf(resolv_path: &Path, args: &mut Vec<String>) -> Result<(), Error> {
    if let Ok(resolved) = std::fs::canonicalize(resolv_path)
        && under_tmpfs_root(&resolved)
    {
        reopen_path(&resolved, args)?;
    }
    Ok(())
}

/// Links at the top of the disk, such as `/bin` to `usr/bin`. An empty root gets them again, so that
/// programs keep the names they expect. One that leads to a closed place leads nowhere.
fn root_links() -> Result<Vec<(PathBuf, PathBuf)>, Error> {
    let mut links = Vec::new();
    for entry in std::fs::read_dir("/").map_err(Error::Io)? {
        let entry = entry.map_err(Error::Io)?;
        let path = entry.path();
        // The sandbox has folders of its own under these names.
        let own = ["/dev", "/proc", "/run", "/tmp", "/var"].map(Path::new);
        if !own.contains(&path.as_path()) && entry.file_type().map_err(Error::Io)?.is_symlink() {
            links.push((std::fs::read_link(&path).map_err(Error::Io)?, path));
        }
    }
    Ok(links)
}

fn mount_command(
    launch: &Launch,
    policy: &Policy,
    helper: &Path,
    cwd: &Path,
    socket: Option<&Path>,
) -> Result<Vec<String>, Error> {
    crate::policy_path(&policy.temporary)?;
    policy.validate_temporary()?;
    let helper = crate::program::checked_executable(helper).ok_or(Error::Unavailable)?;
    let mut args: Vec<String> = [
        "--die-with-parent",
        "--new-session",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
        "--cap-drop",
        "ALL",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    // Bubblewrap starts from an empty root. A policy that closes the whole disk keeps it, so that
    // only what is mounted by name exists. Any other policy starts from the disk itself.
    let empty = policy.closed.iter().any(|path| path == Path::new("/"));
    let links = if empty { root_links()? } else { vec![] };
    if empty {
        for (target, name) in &links {
            let target = target.to_str().ok_or(Error::InvalidPath)?;
            args.extend(["--symlink".into(), target.into(), text(name)?]);
        }
    } else {
        args.extend(["--ro-bind", "/", "/"].map(str::to_owned));
    }
    args.extend(
        [
            "--dev", "/dev", "--tmpfs", "/dev/shm", "--proc", "/proc", "--tmpfs", "/tmp",
            "--tmpfs", "/run", "--tmpfs", "/var/tmp",
        ]
        .map(str::to_owned),
    );
    let mut readonly = vec![
        PathBuf::from("/tmp"),
        "/run".into(),
        "/var/tmp".into(),
        "/dev".into(),
        "/proc".into(),
    ];
    // Preserve symlinked DNS config under `/run` (e.g. systemd-resolved on Ubuntu/Fedora)
    // and NixOS's `/run/current-system` when present on the host.
    if !empty {
        rebind_resolv_conf(Path::new("/etc/resolv.conf"), &mut args)?;
    }
    reopen_path(Path::new("/run/current-system"), &mut args)?;
    if empty {
        readonly.push("/".into());
    } else {
        for path in &policy.closed {
            mask_path(path, &mut args, &mut readonly)?;
        }
    }
    let mut reopened: Vec<PathBuf> = Vec::with_capacity(policy.open.len() + 2);
    let mut linked = Vec::new();
    for path in &policy.open {
        let value = text(path)?;
        let real = match std::fs::canonicalize(path) {
            Ok(real) => real,
            Err(error) if is_absent(&error) => continue,
            Err(error) => return Err(Error::Io(error)),
        };
        if real != *path {
            if crate::uncovers_closed(&real, &policy.closed) {
                continue;
            }
            // The empty root already has this link, so its target is what must be there.
            if links.iter().any(|(_, name)| name == path) {
                if !policy.open.iter().any(|open| real.starts_with(open)) {
                    let value = text(&real)?;
                    args.extend(["--ro-bind".into(), value.clone(), value]);
                }
                reopened.extend([path.clone(), real]);
                continue;
            }
            linked.push(LinkedFolder {
                name: path.clone(),
                real,
            });
        }
        args.extend(["--ro-bind".into(), value.clone(), value]);
        reopened.push(path.clone());
    }
    // Keep the target executable and the trusted helper readable if they live inside a closed
    // directory or a tmpfs-masked root (`/tmp`, `/run`, `/var/tmp` -- for example AppImages,
    // checkouts under `/tmp`, or NixOS binaries), without exposing sibling files in the parent
    // directory. Track every reopened path so `policy.hidden` still masks anything overlapping.
    let shown = |path: &Path, reopened: &[PathBuf]| {
        let holds = |root: &PathBuf| path.starts_with(root);
        reopened.iter().any(holds) || policy.writable.iter().any(holds)
    };
    if let Ok(program) = std::fs::canonicalize(&launch.program)
        && !shown(&program, &reopened)
        && (policy
            .closed
            .iter()
            .any(|closed| program.starts_with(closed))
            || under_tmpfs_root(&program))
    {
        let target = appimage_mount_root(&program).unwrap_or(program);
        reopen_path(&target, &mut args)?;
        reopened.push(target);
    }
    if !shown(&helper, &reopened)
        && (policy
            .closed
            .iter()
            .any(|closed| helper.starts_with(closed))
            || under_tmpfs_root(&helper))
    {
        let target = appimage_mount_root(&helper).unwrap_or_else(|| helper.clone());
        reopen_path(&target, &mut args)?;
        reopened.push(target);
    }
    // A program named by a link in a closed folder needs the link as well as its target.
    if !shown(&launch.program, &reopened)
        && (policy
            .closed
            .iter()
            .any(|closed| launch.program.starts_with(closed))
            || under_tmpfs_root(&launch.program))
        && let Ok(target) = std::fs::canonicalize(&launch.program)
    {
        args.extend(["--symlink".into(), text(&target)?, text(&launch.program)?]);
    }
    let already_closed = |path: &Path| {
        // A hidden path strictly inside a closed directory and disjoint from every reopened
        // (including program/helper) or writable path is already absent under the closed 0111
        // tmpfs. Skipping it avoids extra stat() calls and avoids leaking host path existence.
        let overlaps = |other: &PathBuf| path.starts_with(other) || other.starts_with(path);
        policy.closed.iter().any(|closed| path.starts_with(closed))
            && !reopened.iter().any(overlaps)
            && !policy.writable.iter().any(overlaps)
    };
    let mut masked: Vec<PathBuf> = Vec::new();
    for path in &policy.hidden {
        crate::policy_path(path)?;
        let closed = already_closed(path);
        // Only a linked folder can show a closed path under another name.
        if closed && linked.is_empty() {
            continue;
        }
        let places = match visible_places(path, &linked) {
            // The workload runs as this user, so it cannot resolve the path either.
            Err(_) if closed => continue,
            places => places?,
        };
        for place in places {
            if already_closed(&place) || masked.iter().any(|mask| place.starts_with(mask)) {
                continue;
            }
            mask_path(&place, &mut args, &mut readonly)?;
            masked.push(place);
        }
    }
    // A mount point cannot be moved or removed. Outer folders come first, so that they do not cover
    // the mounts inside them.
    for path in policy.fixed_folders() {
        args.extend(["--bind".into(), text(path)?, text(path)?]);
    }
    // A closed folder has no entry for the working folder, and Bubblewrap would refuse to start.
    // This adds an empty one that cannot be listed, and leaves an existing folder as it is.
    args.extend(["--perms".into(), "0111".into(), "--dir".into(), text(cwd)?]);
    if socket.is_some() || (!policy.network_open && policy.ports.is_empty()) {
        args.push("--unshare-net".into());
    }
    if let Some(socket) = socket {
        args.extend(["--ro-bind".into(), text(socket)?, loopback::SOCKET.into()]);
    }
    for path in readonly {
        args.extend(["--remount-ro".into(), text(&path)?]);
    }
    args.extend(["--chdir".into(), text(cwd)?, "--".into(), text(&helper)?]);
    if socket.is_some() {
        args.extend([
            loopback::SUPERVISOR.into(),
            loopback::namespace()?.to_string(),
        ]);
    } else {
        args.push(HELPER_ARGUMENT.into());
    }
    args.extend([
        serde_json::to_string(policy).map_err(|_| Error::InvalidPath)?,
        text(&launch.program)?,
    ]);
    args.extend(launch.args.iter().cloned());
    Ok(args)
}

fn text(path: &Path) -> Result<String, Error> {
    if !path.is_absolute() {
        return Err(Error::InvalidPath);
    }
    let s = path.to_str().ok_or(Error::InvalidPath)?;
    if s.chars().any(char::is_control) {
        return Err(Error::InvalidPath);
    }
    let rest = s.strip_prefix('/').ok_or(Error::InvalidPath)?;
    if !rest.is_empty()
        && rest
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(Error::InvalidPath);
    }
    Ok(s.to_owned())
}

pub(super) fn execute(
    policy: &Policy,
    program: &OsStr,
    arguments: Vec<OsString>,
) -> Result<(), Error> {
    if !Path::new(program).is_absolute() {
        return Err(Error::InvalidPath);
    }
    restrict(policy)?;
    Err(exec_workload(program, arguments))
}

/// Apply the policy's Landlock and seccomp restrictions to the calling thread and its descendants.
fn restrict(policy: &Policy) -> Result<(), Error> {
    if policy.local_services {
        // Landlock has nothing to add where no other network exists, and older kernels lack it.
        if !loopback::alone()? {
            return Err(Error::NotEnforced);
        }
        return install_filter(Network::Private);
    }
    if !policy.network_open {
        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessNet::ConnectTcp | AccessNet::BindTcp)
            .map_err(|_| Error::Unavailable)?
            .create()
            .map_err(|_| Error::Unavailable)?;
        if !policy.ports.is_empty() {
            for port in policy.ports.iter().copied().chain([53]) {
                ruleset = ruleset
                    .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
                    .map_err(|_| Error::Unavailable)?;
            }
        }
        if ruleset
            .restrict_self()
            .map_err(|_| Error::Unavailable)?
            .ruleset
            != RulesetStatus::FullyEnforced
        {
            return Err(Error::NotEnforced);
        }
    }
    install_filter(if policy.network_open {
        Network::Open
    } else {
        Network::Ports
    })
}

/// How far the system call filter limits networking.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Network {
    Open,
    /// Outgoing TCP only. Landlock checks the ports.
    Ports,
    /// TCP inside a private network, where the workload may also serve.
    Loopback,
    /// Any traffic inside a private network, and Unix sockets.
    Private,
}

fn install_filter(network: Network) -> Result<(), Error> {
    let seccomp_err = |err: seccompiler::BackendError| {
        Error::Io(std::io::Error::other(format!(
            "seccomp filter error: {err}"
        )))
    };
    let condition = |index, operation, value| {
        SeccompCondition::new(index, SeccompCmpArgLen::Dword, operation, value).map_err(seccomp_err)
    };
    let rule = |conditions| SeccompRule::new(conditions).map_err(seccomp_err);
    // Matches a socket type outside `kinds`, whichever creation flags accompany it.
    let other_type = |kinds: &[i32]| {
        let flags = [
            0,
            libc::SOCK_NONBLOCK,
            libc::SOCK_CLOEXEC,
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        ];
        let known = kinds.iter().flat_map(|kind| flags.map(|flag| kind | flag));
        rule(
            known
                .map(|value| condition(1, SeccompCmpOp::Ne, value as u64))
                .collect::<Result<_, _>>()?,
        )
    };
    let mut families = vec![
        condition(0, SeccompCmpOp::Ne, libc::AF_INET as u64)?,
        condition(0, SeccompCmpOp::Ne, libc::AF_INET6 as u64)?,
    ];
    if network == Network::Private {
        families.push(condition(0, SeccompCmpOp::Ne, libc::AF_UNIX as u64)?);
    }
    let mut sockets = vec![rule(families)?];
    let limited = matches!(network, Network::Ports | Network::Loopback);
    if limited {
        sockets.push(other_type(&[libc::SOCK_STREAM])?);
        sockets.push(rule(vec![
            condition(2, SeccompCmpOp::Ne, 0)?,
            condition(2, SeccompCmpOp::Ne, libc::IPPROTO_TCP as u64)?,
        ])?);
    }
    // A datagram pair can be aimed at any Unix socket on the host, which `socket` refuses to
    // reach. Stream and sequenced pairs stay connected to each other.
    let pairs = vec![other_type(&[libc::SOCK_STREAM, libc::SOCK_SEQPACKET])?];
    let mut rules = std::collections::BTreeMap::from([(libc::SYS_socket, sockets)]);
    if network != Network::Private {
        rules.insert(libc::SYS_socketpair, pairs);
    }
    if limited {
        // TCP Fast Open connects while sending, without the connect(2) check Landlock relies on.
        for (syscall, flags) in [
            (libc::SYS_sendto, 3),
            (libc::SYS_sendmsg, 2),
            (libc::SYS_sendmmsg, 3),
        ] {
            let fast_open = libc::MSG_FASTOPEN as u64;
            let operation = SeccompCmpOp::MaskedEq(fast_open);
            rules.insert(
                syscall,
                vec![rule(vec![condition(flags, operation, fast_open)?])?],
            );
        }
    }
    if network == Network::Ports {
        // Listening on an unbound socket picks a port without the bind(2) check.
        rules.insert(libc::SYS_listen, vec![]);
    }
    rules.insert(
        libc::SYS_clone,
        vec![rule(vec![condition(
            0,
            SeccompCmpOp::MaskedEq(libc::CLONE_NEWUSER as u64),
            libc::CLONE_NEWUSER as u64,
        )?])?],
    );
    for syscall in [
        libc::SYS_io_uring_setup,
        libc::SYS_bpf,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_mount,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_open_by_handle_at,
        libc::SYS_userfaultfd,
        libc::SYS_perf_event_open,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
    ] {
        rules.insert(syscall, vec![]);
    }
    let architecture = std::env::consts::ARCH
        .try_into()
        .map_err(|_| Error::Unavailable)?;
    let program: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        architecture,
    )
    .map_err(seccomp_err)?
    .try_into()
    .map_err(|err: seccompiler::BackendError| {
        Error::Io(std::io::Error::other(format!(
            "seccomp compile error: {err}"
        )))
    })?;
    let fallback: BpfProgram = SeccompFilter::new(
        std::collections::BTreeMap::from([(libc::SYS_clone3, vec![])]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        architecture,
    )
    .map_err(seccomp_err)?
    .try_into()
    .map_err(|err: seccompiler::BackendError| {
        Error::Io(std::io::Error::other(format!(
            "seccomp compile error: {err}"
        )))
    })?;
    seccompiler::apply_filter(&fallback).map_err(|_| Error::Unavailable)?;
    seccompiler::apply_filter(&reject_x32(program, architecture)).map_err(|_| Error::Unavailable)
}

fn reject_x32(program: BpfProgram, architecture: seccompiler::TargetArch) -> BpfProgram {
    if architecture != seccompiler::TargetArch::x86_64 {
        return program;
    }
    let mut guarded = vec![
        seccompiler::sock_filter {
            code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: 0,
        },
        seccompiler::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: 512,
        },
        seccompiler::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: SeccompAction::Errno(libc::ENOSYS as u32).into(),
        },
    ];
    guarded.extend(program);
    guarded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x32_and_legacy_extended_syscalls_do_not_bypass_native_rules() {
        let guarded = reject_x32(vec![], seccompiler::TargetArch::x86_64);
        assert_eq!(guarded.len(), 3);
        assert_eq!(
            guarded[0].code,
            (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16
        );
        assert_eq!(guarded[0].k, 0);
        assert_eq!(
            guarded[1].code,
            (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16
        );
        assert_eq!(guarded[1].k, 512);
        assert_eq!((guarded[1].jt, guarded[1].jf), (0, 1));
        assert_eq!(
            guarded[2].k,
            u32::from(SeccompAction::Errno(libc::ENOSYS as u32))
        );
        assert!(reject_x32(vec![], seccompiler::TargetArch::aarch64).is_empty());
    }

    #[test]
    fn concurrent_probes_retry_failure_and_share_success() {
        use std::sync::{
            Barrier,
            atomic::{AtomicUsize, Ordering},
        };
        let probe = NamespaceProbe::new();
        assert!(!probe.check(|| false));
        let calls = AtomicUsize::new(0);
        let start = Barrier::new(4);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    start.wait();
                    assert!(probe.check(|| {
                        calls.fetch_add(1, Ordering::Relaxed);
                        true
                    }));
                });
            }
        });
        assert_eq!(calls.into_inner(), 1);
    }

    #[test]
    fn warm_probe_does_not_wait_for_the_cold_lock() {
        let probe = NamespaceProbe::new();
        assert!(probe.check(|| true));
        // Hold the lock in another thread with a bounded wait so a regression
        // fails instead of hanging the test suite.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let _guard = probe.checking.lock().unwrap();
            scope.spawn(|| {
                tx.send(probe.check(|| panic!("unexpected retry"))).unwrap();
            });
            assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap());
        });
    }

    fn fixture() -> (tempfile::TempDir, Launch, Policy) {
        let root = tempfile::tempdir().unwrap();
        let home = root.path();
        let policy = Policy::for_run(
            crate::Containment::Contained,
            home,
            home,
            home,
            Some(home),
            vec![],
        )
        .unwrap();
        let launch = Launch {
            program: "/bin/true".into(),
            cwd: home.into(),
            args: vec![],
            env: vec![],
        };
        (root, launch, policy)
    }

    #[test]
    fn immediate_and_deferred_build_the_same_bubblewrap_command() {
        let (root, mut launch, mut policy) = fixture();
        launch.args = vec!["--".into(), "argument with spaces".into()];
        let helper = std::env::current_exe().unwrap();
        let cwd = launch.cwd.canonicalize().unwrap();
        launch.cwd = cwd.clone();
        let path = root.path().join("private");
        policy.hidden = vec![path.clone()];
        let immediate = || mount_command(&launch, &policy, &helper, &cwd, None).unwrap();
        let absent = immediate();
        assert_eq!(absent, bubblewrap_args(&launch, &policy).unwrap());
        // Both paths must inspect the filesystem again at the next launch.
        std::fs::write(&path, b"synthetic").unwrap();
        let present = immediate();
        assert_ne!(present, absent);
        assert_eq!(present, bubblewrap_args(&launch, &policy).unwrap());
        assert!(present.ends_with(&launch.args));
        assert!(matches!(
            mount_command(&launch, &policy, &path, &cwd, None),
            Err(Error::Unavailable)
        ));
    }

    #[test]
    fn removed_helper_is_not_reused_on_the_next_launch() {
        let (root, launch, policy) = fixture();
        let helper = root.path().join("helper");
        std::os::unix::fs::symlink("/bin/true", &helper).unwrap();
        let prepare = || mount_command(&launch, &policy, &helper, &launch.cwd, None);
        prepare().unwrap();
        std::fs::remove_file(&helper).unwrap();
        assert!(matches!(prepare(), Err(Error::Unavailable)));
    }

    #[test]
    fn immediate_spawn_rejects_invalid_inputs_before_resolving_the_helper() {
        let (_root, mut launch, mut policy) = fixture();
        let spawn = |launch: &Launch, policy: &Policy| {
            crate::spawn_contained(
                launch,
                policy,
                || panic!("unexpected helper resolution"),
                Stdio::null(),
                Stdio::null(),
                Stdio::null(),
            )
            .unwrap_err()
        };
        policy.model_hosts = Some(vec![]);
        assert!(matches!(spawn(&launch, &policy), Error::Unavailable));
        policy.model_hosts = None;
        launch.cwd = "relative".into();
        assert!(matches!(spawn(&launch, &policy), Error::InvalidPath));
    }

    #[test]
    fn rejects_invalid_mount_paths_even_when_missing() {
        let (_root, launch, base) = fixture();
        for bad in [
            "relative",
            "/tmp/a/../b",
            "/tmp/a/./b",
            "/tmp/trailing/",
            "/tmp//double",
            "",
            "/tmp/embedded\0nul",
            "/tmp/line\nbreak",
        ] {
            let mut policy = base.clone();
            policy.temporary = bad.into();
            assert!(
                matches!(bubblewrap_args(&launch, &policy), Err(Error::InvalidPath)),
                "temporary {bad:?}"
            );
            let mut policy = base.clone();
            policy.hidden = vec![bad.into()];
            assert!(
                matches!(bubblewrap_args(&launch, &policy), Err(Error::InvalidPath)),
                "hidden {bad:?}"
            );
            let mut policy = base.clone();
            policy.closed = vec![bad.into()];
            assert!(
                matches!(bubblewrap_args(&launch, &policy), Err(Error::InvalidPath)),
                "closed {bad:?}"
            );
            let mut policy = base.clone();
            policy.open = vec![bad.into()];
            assert!(
                matches!(bubblewrap_args(&launch, &policy), Err(Error::InvalidPath)),
                "open {bad:?}"
            );
            let mut policy = base.clone();
            policy.writable = vec![bad.into()];
            assert!(
                matches!(bubblewrap_args(&launch, &policy), Err(Error::InvalidPath)),
                "writable {bad:?}"
            );
        }
    }

    #[test]
    fn refuses_uninspectable_hidden_paths() {
        let (root, launch, mut policy) = fixture();
        let path = root.path().join("loop");
        std::os::unix::fs::symlink("loop", &path).unwrap();
        policy.hidden = vec![path];
        assert!(matches!(
            bubblewrap_args(&launch, &policy),
            Err(Error::Io(_))
        ));
    }

    #[test]
    fn masks_files_and_directories_but_skips_absent_paths() {
        let (root, launch, mut policy) = fixture();
        let file = root.path().join("private");
        let directory = root.path().join("state");
        let missing = root.path().join("absent");
        std::fs::write(&file, b"fixture").unwrap();
        std::fs::create_dir(&directory).unwrap();
        policy.hidden = vec![file.clone(), directory.clone(), missing.clone()];
        let args = bubblewrap_args(&launch, &policy).unwrap();
        let mounts = args.split(|arg| arg == "--").next().unwrap();
        let file = file.to_str().unwrap();
        let directory = directory.to_str().unwrap();
        assert!(
            mounts
                .windows(3)
                .any(|w| w == ["--ro-bind", "/dev/null", file])
        );
        assert!(
            mounts
                .windows(4)
                .any(|w| w == ["--perms", "0111", "--tmpfs", directory])
        );
        assert!(mounts.windows(2).any(|w| w == ["--remount-ro", directory]));
        assert!(!mounts.contains(&text(&missing).unwrap()));
    }

    #[test]
    fn closes_home_reopens_toolchains_and_hides_credentials_inside_them() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().canonicalize().unwrap();
        let work = home.join("work");
        let scratch = home.join("scratch");
        let state = home.join("state");
        let cargo_dir = home.join(".cargo");
        let creds = cargo_dir.join("credentials.toml");
        let ssh = home.join(".ssh");
        for path in [&work, &scratch, &state, &cargo_dir, &ssh] {
            std::fs::create_dir(path).unwrap();
        }
        std::fs::write(&creds, b"token").unwrap();

        let policy = Policy::for_run(
            crate::Containment::Contained,
            &work,
            &scratch,
            &state,
            Some(&home),
            vec![],
        )
        .unwrap();
        let launch = Launch {
            program: "/bin/true".into(),
            cwd: work.clone(),
            args: vec![],
            env: vec![],
        };
        let args = bubblewrap_args(&launch, &policy).unwrap();
        let mounts = args.split(|arg| arg == "--").next().unwrap();

        let pos = |needle: &[&str]| mounts.windows(needle.len()).position(|w| w == needle);
        let home_s = home.to_str().unwrap();
        let cargo_s = cargo_dir.to_str().unwrap();
        let creds_s = creds.to_str().unwrap();
        let ssh_s = ssh.to_str().unwrap();
        let work_s = work.to_str().unwrap();

        let closed_at = pos(&["--perms", "0111", "--tmpfs", home_s]).unwrap();
        let open_at = pos(&["--ro-bind", cargo_s, cargo_s]).unwrap();
        let creds_at = pos(&["--ro-bind", "/dev/null", creds_s]).unwrap();
        let work_at = pos(&["--bind", work_s, work_s]).unwrap();
        let remount_at = pos(&["--remount-ro", home_s]).unwrap();

        assert!(
            closed_at < open_at,
            "home must close before toolchains reopen"
        );
        assert!(
            open_at < creds_at,
            "credentials inside open toolchains must be masked after"
        );
        assert!(
            creds_at < work_at,
            "writable workspace binds come after hidden masks"
        );
        assert!(
            work_at < remount_at,
            "readonly remount comes after writable binds"
        );
        // `.ssh` is strictly inside closed home and outside open/writable, so it should not
        // generate a redundant mount or leak its existence.
        assert!(!mounts.iter().any(|arg| arg == ssh_s));
    }

    #[test]
    fn a_closed_disk_starts_from_an_empty_root() {
        let root = tempfile::tempdir().unwrap();
        let work = root.path().canonicalize().unwrap();
        let policy = Policy::isolated(&work, &work, None, None, &[]).unwrap();
        let launch = Launch {
            program: "/bin/sh".into(),
            cwd: work.clone(),
            args: vec![],
            env: vec![],
        };
        let args = bubblewrap_args(&launch, &policy).unwrap();
        let mounts = args.split(|arg| arg == "--").next().unwrap();
        let has = |needle: &[&str]| mounts.windows(needle.len()).any(|w| w == needle);
        assert!(!has(&["--ro-bind", "/", "/"]), "{mounts:?}");
        assert!(!has(&["--tmpfs", "/"]), "{mounts:?}");
        assert!(has(&["--ro-bind", "/usr", "/usr"]));
        assert!(has(&["--remount-ro", "/"]));
        // A link such as `/bin` stays one, and is not mounted over.
        for (target, name) in root_links().unwrap() {
            let name = name.to_str().unwrap();
            assert!(has(&["--symlink", target.to_str().unwrap(), name]));
            assert!(!has(&["--ro-bind", name, name]), "{name}");
        }

        // Any other policy still starts from the disk.
        let (_root, launch, policy) = fixture();
        let args = bubblewrap_args(&launch, &policy).unwrap();
        assert!(args.windows(3).any(|w| w == ["--ro-bind", "/", "/"]));
    }

    #[test]
    fn program_directly_in_closed_root_does_not_rebind_root() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().canonicalize().unwrap();
        let binary = home.join("tool");
        std::fs::write(&binary, b"fixture").unwrap();
        let work = home.join("work");
        let scratch = home.join("scratch");
        let state = home.join("state");
        for path in [&work, &scratch, &state] {
            std::fs::create_dir(path).unwrap();
        }
        let policy = Policy::for_run(
            crate::Containment::Contained,
            &work,
            &scratch,
            &state,
            Some(&home),
            vec![],
        )
        .unwrap();
        let launch = Launch {
            program: binary.clone(),
            cwd: work,
            args: vec![],
            env: vec![],
        };
        let args = bubblewrap_args(&launch, &policy).unwrap();
        let mounts = args.split(|arg| arg == "--").next().unwrap();
        let home_s = home.to_str().unwrap();
        let binary_s = binary.to_str().unwrap();
        assert!(
            !mounts
                .windows(3)
                .any(|w| w == ["--ro-bind", home_s, home_s])
        );
        assert!(
            mounts
                .windows(3)
                .any(|w| w == ["--ro-bind", binary_s, binary_s])
        );
    }

    #[test]
    fn program_inside_hidden_folder_still_masks_the_hidden_folder() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().canonicalize().unwrap();
        let codex = home.join(".codex");
        let codex_bin = codex.join("bin");
        let work = home.join("work");
        let scratch = home.join("scratch");
        let state = home.join("state");
        for path in [&codex, &codex_bin, &work, &scratch, &state] {
            std::fs::create_dir(path).unwrap();
        }
        let binary = codex.join("codex");
        let nested_binary = codex_bin.join("codex");
        std::fs::write(&binary, b"fixture").unwrap();
        std::fs::write(&nested_binary, b"fixture").unwrap();
        std::fs::write(codex.join("auth.json"), b"secret").unwrap();

        let policy = Policy::for_run(
            crate::Containment::Contained,
            &work,
            &scratch,
            &state,
            Some(&home),
            vec![],
        )
        .unwrap();

        for prog in [&binary, &nested_binary] {
            let launch = Launch {
                program: prog.clone(),
                cwd: work.clone(),
                args: vec![],
                env: vec![],
            };
            let args = bubblewrap_args(&launch, &policy).unwrap();
            let mounts = args.split(|arg| arg == "--").next().unwrap();
            let pos = |needle: &[&str]| mounts.windows(needle.len()).position(|w| w == needle);
            let codex_s = codex.to_str().unwrap();
            let reopen_target = prog.to_str().unwrap();
            let reopen_at = pos(&["--ro-bind", reopen_target, reopen_target]).unwrap();
            let mask_at = pos(&["--perms", "0111", "--tmpfs", codex_s]).unwrap();
            let remount_at = pos(&["--remount-ro", codex_s]).unwrap();
            assert!(
                reopen_at < mask_at && mask_at < remount_at,
                "hidden folder must be masked after program reopen: {prog:?}"
            );
        }
    }

    #[test]
    fn mounts_dev_with_private_shm_and_rebinds_programs_under_tmpfs_roots() {
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let dir = root.path().canonicalize().unwrap();
        let bin_dir = dir.join("bin");
        let work = dir.join("work");
        let scratch = dir.join("scratch");
        let state = dir.join("state");
        for path in [&bin_dir, &work, &scratch, &state] {
            std::fs::create_dir(path).unwrap();
        }
        let prog = bin_dir.join("app");
        std::fs::write(&prog, b"fixture").unwrap();
        let helper_copy = bin_dir.join("helper");
        std::fs::copy(std::env::current_exe().unwrap(), &helper_copy).unwrap();

        let policy = Policy::for_run(
            crate::Containment::Contained,
            &work,
            &scratch,
            &state,
            None,
            vec![],
        )
        .unwrap();
        let launch = Launch {
            program: prog,
            cwd: work.clone(),
            args: vec![],
            env: vec![],
        };
        let args = mount_command(&launch, &policy, &helper_copy, &work, None).unwrap();
        let mounts = args.split(|arg| arg == "--").next().unwrap();
        assert!(mounts.windows(2).any(|w| w == ["--dev", "/dev"]));
        assert!(mounts.windows(2).any(|w| w == ["--tmpfs", "/dev/shm"]));
        assert!(mounts.windows(2).any(|w| w == ["--remount-ro", "/dev"]));
        let prog_s = launch.program.to_str().unwrap();
        let bin_s = bin_dir.to_str().unwrap();
        let helper_s = helper_copy.to_str().unwrap();
        assert!(
            mounts
                .windows(3)
                .any(|w| w == ["--ro-bind", prog_s, prog_s])
        );
        assert!(
            !mounts.windows(3).any(|w| w == ["--ro-bind", bin_s, bin_s]),
            "parent directory of executable under /tmp must not be reopened"
        );
        assert!(
            mounts
                .windows(3)
                .any(|w| w == ["--ro-bind", helper_s, helper_s])
        );
        assert!(
            !mounts
                .windows(3)
                .any(|w| w == ["--ro-bind", "/tmp", "/tmp"])
        );
    }

    #[test]
    fn offline_policy_unshares_network_while_granted_ports_and_online_do_not() {
        let (_root, launch, mut policy) = fixture();
        policy.ports.clear();
        policy.network_open = false;
        let offline = bubblewrap_args(&launch, &policy).unwrap();
        let offline_mounts = offline.split(|arg| arg == "--").next().unwrap();
        assert!(
            offline_mounts.iter().any(|arg| arg == "--unshare-net"),
            "offline policy must isolate the network namespace"
        );

        policy.ports = vec![443];
        let restricted = bubblewrap_args(&launch, &policy).unwrap();
        let restricted_mounts = restricted.split(|arg| arg == "--").next().unwrap();
        assert!(
            !restricted_mounts.iter().any(|arg| arg == "--unshare-net"),
            "port-restricted policy needs host networking for granted ports"
        );

        policy.ports.clear();
        policy.network_open = true;
        let online = bubblewrap_args(&launch, &policy).unwrap();
        let online_mounts = online.split(|arg| arg == "--").next().unwrap();
        assert!(
            !online_mounts.iter().any(|arg| arg == "--unshare-net"),
            "online policy must not unshare networking"
        );
    }

    #[test]
    fn rebind_resolv_conf_binds_symlink_targets_under_tmpfs_roots() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let target = dir.path().join("stub-resolv.conf");
        std::fs::write(&target, b"nameserver 127.0.0.53\n").unwrap();
        let link = dir.path().join("resolv.conf");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut args = Vec::new();
        rebind_resolv_conf(&link, &mut args).unwrap();
        let canonical = target.canonicalize().unwrap();
        let expected = canonical.to_str().unwrap();
        assert_eq!(args, vec!["--ro-bind", expected, expected]);
    }

    #[test]
    fn appimage_helper_or_program_rebinds_its_mount_root_without_exposing_tmp() {
        assert_eq!(
            appimage_mount_root(Path::new("/tmp/.mount_App123/usr/bin/app")),
            Some(PathBuf::from("/tmp/.mount_App123"))
        );
        assert_eq!(
            appimage_mount_root(Path::new("/tmp/.mount_/usr/bin/app")),
            None
        );
        assert_eq!(
            appimage_mount_root(Path::new("/tmp/other/usr/bin/app")),
            None
        );

        let appimage = tempfile::Builder::new()
            .prefix(".mount_runward_")
            .tempdir_in("/tmp")
            .unwrap();
        let app_root = appimage.path().canonicalize().unwrap();
        let usr_bin = app_root.join("usr/bin");
        let work_dir = tempfile::tempdir().unwrap();
        let work = work_dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(&usr_bin).unwrap();
        let prog = usr_bin.join("app");
        std::fs::write(&prog, b"fixture").unwrap();
        let helper_copy = usr_bin.join("helper");
        std::fs::copy(std::env::current_exe().unwrap(), &helper_copy).unwrap();

        let policy = Policy::for_run(
            crate::Containment::Contained,
            &work,
            &work,
            &work,
            None,
            vec![],
        )
        .unwrap();
        let launch = Launch {
            program: prog,
            cwd: work.clone(),
            args: vec![],
            env: vec![],
        };
        let args = mount_command(&launch, &policy, &helper_copy, &work, None).unwrap();
        let mounts = args.split(|arg| arg == "--").next().unwrap();
        let root_s = app_root.to_str().unwrap();
        assert!(
            mounts
                .windows(3)
                .any(|w| w == ["--ro-bind", root_s, root_s])
        );
        assert!(
            !mounts
                .windows(3)
                .any(|w| w == ["--ro-bind", "/tmp", "/tmp"])
        );
    }

    /// Run `probe` on its own thread, since restrictions apply to a thread and cannot be lifted.
    fn restricted(policy: &Policy, probe: impl FnOnce() + Send) {
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                restrict(policy).expect("needs Linux 6.7 with Landlock TCP rules");
                probe();
            });
            worker.join().unwrap();
        });
    }

    fn stream() -> socket2::Socket {
        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap()
    }

    #[test]
    fn fast_open_cannot_reach_a_port_that_was_not_granted() {
        use std::{io::Read, net::TcpListener};
        let (_root, _launch, mut policy) = fixture();
        let granted = TcpListener::bind("127.0.0.1:0").unwrap();
        let denied = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = denied.local_addr().unwrap().into();
        policy.ports = vec![granted.local_addr().unwrap().port()];
        restricted(&policy, || {
            let error = stream().connect(&to).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EACCES));
            // These connect without the connect(2) check that Landlock relies on.
            for flags in [libc::MSG_FASTOPEN, libc::MSG_FASTOPEN | libc::MSG_NOSIGNAL] {
                let error = stream().send_to_with_flags(b"x", &to, flags).unwrap_err();
                assert_eq!(error.raw_os_error(), Some(libc::EPERM), "sendto");
                let data = [std::io::IoSlice::new(b"x")];
                let message = socket2::MsgHdr::new().with_addr(&to).with_buffers(&data);
                let error = stream().sendmsg(&message, flags).unwrap_err();
                assert_eq!(error.raw_os_error(), Some(libc::EPERM), "sendmsg");
            }
            // Ordinary sends on a granted connection still work.
            let client = stream();
            client
                .connect(&granted.local_addr().unwrap().into())
                .unwrap();
            assert_eq!(
                client.send_with_flags(b"ok", libc::MSG_NOSIGNAL).unwrap(),
                2
            );
            let data = [std::io::IoSlice::new(b"ay")];
            let message = socket2::MsgHdr::new().with_buffers(&data);
            assert_eq!(client.sendmsg(&message, 0).unwrap(), 2);
        });
        let mut received = String::new();
        let (mut peer, _) = granted.accept().unwrap();
        peer.read_to_string(&mut received).unwrap();
        assert_eq!(received, "okay");
        denied.set_nonblocking(true).unwrap();
        assert_eq!(
            denied.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "nothing reached the denied listener"
        );
    }

    #[test]
    fn listening_without_a_bind_is_refused_unless_the_network_is_open() {
        let (_root, _launch, mut policy) = fixture();
        for ports in [vec![], vec![443]] {
            policy.ports = ports;
            restricted(&policy, || {
                let error = stream().listen(1).unwrap_err();
                assert_eq!(error.raw_os_error(), Some(libc::EPERM));
            });
        }
        policy.ports.clear();
        policy.network_open = true;
        restricted(&policy, || stream().listen(1).unwrap());
        // A loopback worker has its own network and may serve on an ephemeral port.
        std::thread::spawn(|| {
            install_filter(Network::Loopback).unwrap();
            std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        })
        .join()
        .unwrap();
    }

    #[test]
    fn a_socket_pair_cannot_be_aimed_at_a_host_socket() {
        use socket2::{Domain, SockAddr, Socket, Type};
        let (root, _launch, mut policy) = fixture();
        let path = root.path().join("host.sock");
        let host = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        host.set_nonblocking(true).unwrap();
        let address = SockAddr::unix(&path).unwrap();
        for (ports, network_open) in [(vec![], false), (vec![443], false), (vec![], true)] {
            (policy.ports, policy.network_open) = (ports, network_open);
            restricted(&policy, || {
                // Linux treats a raw Unix socket as a datagram socket.
                for kind in [Type::DGRAM, Type::from(libc::SOCK_RAW)] {
                    // The constructor adds SOCK_CLOEXEC, as most runtimes do.
                    let error = Socket::pair(Domain::UNIX, kind, None).unwrap_err();
                    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
                    let error = Socket::pair_raw(Domain::UNIX, kind, None).unwrap_err();
                    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
                }
                // Connected pairs keep working for child processes and cannot be redirected.
                for kind in [Type::STREAM, Type::SEQPACKET] {
                    for kind in [kind, kind.nonblocking()] {
                        let (one, two) = Socket::pair(Domain::UNIX, kind, None).unwrap();
                        assert!(one.connect(&address).is_err());
                        let _ = one.send_to(b"x", &address);
                        assert_eq!(two.send(b"ok").unwrap(), 2);
                    }
                }
            });
        }
        assert_eq!(
            host.recv(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "nothing reached the host socket"
        );
    }

    #[test]
    fn loader_variables_never_reach_programs_outside_the_sandbox() {
        let (_root, mut launch, policy) = fixture();
        let entry = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        launch.env = vec![
            entry("LD_PRELOAD", "/work/evil.so"),
            entry("LD_LIBRARY_PATH", "/work/lib"),
            entry("LD_AUDIT", "/work/audit.so"),
            entry("GCONV_PATH", "/work/gconv"),
            entry("GLIBC_TUNABLES", "glibc.malloc.check=1"),
            entry("KEEP", "yes"),
            entry("OLD_PATH", "unrelated"),
            // The host's own names under the prefix are not Runward's to change.
            entry("RUNWARD_ENV_", "bare"),
            entry("RUNWARD_ENV_TMPDIR", "unrelated"),
        ];
        let outside = sandbox_environment(&launch, &policy).unwrap();
        for (name, value) in &launch.env {
            let direct = outside.contains(&entry(name, value));
            assert_eq!(direct, !steers_loader(name), "{name}");
        }
        // The workload still gets every variable under its own name.
        let mut command = Command::new("/usr/bin/env");
        restore_environment(
            &mut command,
            outside.iter().map(|(k, v)| (k.into(), v.into())),
        );
        let restored: Vec<_> = command.get_envs().collect();
        for (name, value) in &launch.env[..5] {
            let value = Some(OsStr::new(value));
            assert!(restored.contains(&(OsStr::new(name), value)), "{name}");
        }
        assert_eq!(restored.iter().filter(|(_, v)| v.is_none()).count(), 5);
        assert_eq!(restored.len(), 10, "nothing else is changed");
    }

    #[test]
    fn a_file_where_a_policy_expects_a_folder_counts_as_absent() {
        let (root, launch, mut policy) = fixture();
        let file = root.path().join("file");
        std::fs::write(&file, b"fixture").unwrap();
        let below = file.join("below");
        policy.closed = vec![below.clone()];
        policy.open = vec![below.clone()];
        policy.hidden = vec![below.clone()];
        let args = bubblewrap_args(&launch, &policy).unwrap();
        let mounts = args.split(|arg| arg == "--").next().unwrap();
        assert!(!mounts.contains(&text(&below).unwrap()));
    }

    #[test]
    fn a_hidden_link_is_masked_where_its_target_is_visible() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let (home, outside) = (root.join("home"), root.join("outside"));
        let cargo = home.join(".cargo");
        for path in [&home, &outside, &cargo, &home.join("dotfiles")] {
            std::fs::create_dir(path).unwrap();
        }
        let link = cargo.join("config.toml");
        let policy = |hidden: &Path| Policy {
            writable: vec![root.join("work")],
            temporary: root.join("work/tmp"),
            closed: vec![home.clone()],
            open: vec![cargo.clone()],
            local_services: false,
            hidden: vec![hidden.to_owned()],
            ports: vec![],
            model_hosts: None,
            network_open: false,
        };
        let launch = Launch {
            program: "/bin/true".into(),
            cwd: root.clone(),
            args: vec![],
            env: vec![],
        };
        let masks = |target: &Path, hidden: &Path| {
            std::fs::write(target, b"secret").unwrap();
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(target, &link).unwrap();
            let args = bubblewrap_args(&launch, &policy(hidden)).unwrap();
            args.windows(3)
                .filter(|w| w[..2] == ["--ro-bind", "/dev/null"])
                .map(|w| PathBuf::from(&w[2]))
                .collect::<Vec<_>>()
        };
        // Bubblewrap cannot mount on a link whose target is absent inside the sandbox.
        let closed = home.join("dotfiles/config.toml");
        assert_eq!(masks(&closed, &link), Vec::<PathBuf>::new());
        let visible = outside.join("config.toml");
        assert_eq!(masks(&visible, &link), [visible]);
        let sibling = cargo.join("real.toml");
        assert_eq!(masks(&sibling, &link), [sibling]);
        // A link to a device holds no secret, and masking the device would break the run.
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("/dev/zero", &link).unwrap();
        let args = bubblewrap_args(&launch, &policy(&link)).unwrap();
        assert!(!args.iter().any(|arg| arg == "/dev/zero"));
    }

    #[test]
    fn a_hidden_place_is_masked_under_every_linked_folder_that_shows_it() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().canonicalize().unwrap();
        let (shared, work) = (home.join("dotfiles/shared"), home.join("work"));
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::create_dir(&work).unwrap();
        std::fs::write(shared.join("netrc"), b"secret").unwrap();
        let link = |to: &Path, name: &str| {
            let from = home.join(name);
            std::os::unix::fs::symlink(to, &from).unwrap();
            from
        };
        let volta = link(&shared, ".volta");
        link(&shared.join("netrc"), ".netrc");
        // The whole reopened folder lies inside a hidden place.
        std::fs::create_dir_all(home.join(".ssh/tools")).unwrap();
        let bun = link(&home.join(".ssh/tools"), ".bun");
        let mode = crate::Containment::Contained;
        let state = home.join("state");
        let policy = Policy::for_run(mode, &work, &work, &state, Some(&home), vec![]).unwrap();
        let launch = Launch {
            program: "/bin/true".into(),
            cwd: work,
            args: vec![],
            env: vec![],
        };
        let args = bubblewrap_args(&launch, &policy).unwrap();
        let count = |needle: &[&str]| args.windows(needle.len()).filter(|w| *w == needle).count();
        let netrc = text(&volta.join("netrc")).unwrap();
        assert_eq!(count(&["--ro-bind", "/dev/null", &netrc]), 1, "{args:?}");
        assert_eq!(count(&["--tmpfs", &text(&bun).unwrap()]), 1, "{args:?}");
        let closed = text(&shared.join("netrc")).unwrap();
        assert!(!args.contains(&closed), "the real name stays closed");
    }

    #[test]
    fn a_program_link_in_a_closed_folder_is_recreated() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().canonicalize().unwrap();
        let (bin, work) = (home.join("bin"), home.join("work"));
        for path in [&bin, &work] {
            std::fs::create_dir(path).unwrap();
        }
        let link = bin.join("tool");
        std::os::unix::fs::symlink("/bin/true", &link).unwrap();
        let target = link.canonicalize().unwrap();
        let mode = crate::Containment::Contained;
        let state = home.join("state");
        let policy = Policy::for_run(mode, &work, &work, &state, Some(&home), vec![]).unwrap();
        let mut launch = Launch {
            program: link.clone(),
            cwd: work.clone(),
            args: vec![],
            env: vec![],
        };
        let expected = [
            "--symlink",
            target.to_str().unwrap(),
            link.to_str().unwrap(),
        ];
        let args = bubblewrap_args(&launch, &policy).unwrap();
        assert!(args.windows(3).any(|w| w == expected), "{args:?}");
        assert!(!args.contains(&text(&bin).unwrap()), "siblings stay closed");
        // A link that the sandbox already shows must not be created twice.
        launch.program = work.join("tool");
        std::os::unix::fs::symlink("/bin/true", &launch.program).unwrap();
        let args = bubblewrap_args(&launch, &policy).unwrap();
        assert!(!args.iter().any(|arg| arg == "--symlink"));
    }

    #[test]
    #[ignore = "release microbenchmark, run explicitly with --nocapture"]
    fn measure_bubblewrap_args() {
        use std::{hint::black_box, time::Instant};

        let (_root, launch, policy) = fixture();
        let prepare = || {
            black_box(bubblewrap_args(&launch, &policy).unwrap());
        };
        let mut samples = [0; 51];
        for _ in 0..50 {
            prepare();
        }
        for sample in &mut samples {
            let start = Instant::now();
            for _ in 0..50 {
                prepare();
            }
            *sample = start.elapsed().as_nanos() / 50;
        }
        samples.sort_unstable();
        println!("wrapper median={} ns p95={} ns", samples[25], samples[48]);
    }
}
