//! Containment of a child process and every command it spawns.
//!
//! The target process is started under the operating system's sandbox, so the commands it
//! launches inherit the same limits. Nothing here depends on which tool or agent is being run,
//! and it does not rely on a tool's own sandbox: those differ, and most cannot nest inside
//! another sandbox.
//!
//! macOS uses Seatbelt through `sandbox-exec`; Linux uses Bubblewrap (filesystem and namespaces),
//! Landlock (TCP ports), and seccomp (syscalls):
//! - writes only inside its private copy of the workspace and its own scratch folder;
//! - closes the home folder on both macOS and Linux, reopening only selected toolchain and cache
//!   paths while hiding known credential paths and the host's own state;
//! - restricted networking permits configured TCP ports on any host. macOS also permits all
//!   localhost services. Linux blocks all TCP binds and permits configured TCP ports plus TCP 53
//!   on any host (or isolated loopback relay via `contain_loopback`).
//!   Online mode opens Internet networking while retaining filesystem restrictions.
//!
//! Neither backend restricts a port to one remote host: port 443 leaves much of the web reachable.
//!
//! It is not a virtual machine. System paths outside the closed and hidden sets remain readable so
//! toolchains work, so containment limits damage and known credential exposure rather than
//! guaranteeing full read confidentiality.
//! Windows uses MXC ProcessContainer and requires a compatible native PSEC contract.

use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
/// Resolve executables for a trusted host.
mod isolated;
pub mod program;
mod prove;

pub use prove::prove;
mod seatbelt;
pub use seatbelt::profile;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::loopback::contain_loopback;
#[cfg(windows)]
mod proxy;
#[cfg(windows)]
#[path = "mxc.rs"]
mod windows;

#[cfg(target_os = "macos")]
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

const HELPER_ARGUMENT: &str = "--runward-contained";
const WRAPPER_ARGUMENT: &str = "--runward-wrap";

/// The target process and its explicit environment. Standard streams and
/// other inheritable descriptors remain the host's responsibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: PathBuf,
}

impl Launch {
    /// Build a command with only the supplied environment. Call [`contain`] first for isolation.
    ///
    /// ```
    /// use runward::Launch;
    ///
    /// let launch = Launch {
    ///     program: std::env::current_exe()?,
    ///     args: vec!["--version".into()],
    ///     env: vec![("LANG".into(), "C".into())],
    ///     cwd: std::env::current_dir()?,
    /// };
    /// let command = launch.command()?;
    /// assert_eq!(command.get_envs().count(), 1);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn command(&self) -> Result<std::process::Command, Error> {
        if !self.program.is_absolute() || !self.cwd.is_absolute() {
            return Err(Error::InvalidPath);
        }
        self.validate_arguments()?;
        let mut command = std::process::Command::new(&self.program);
        command
            .args(&self.args)
            .current_dir(&self.cwd)
            .env_clear()
            .envs(self.env.iter().map(|(name, value)| (name, value)));
        Ok(command)
    }

    fn validate(&self) -> Result<(), Error> {
        if !valid_launch_path(&self.program) || !valid_launch_path(&self.cwd) {
            return Err(Error::InvalidPath);
        }
        self.validate_arguments()
    }

    fn validate_arguments(&self) -> Result<(), Error> {
        if self.args.iter().any(|arg| arg.contains('\0'))
            || self.env.iter().any(|(key, value)| {
                key.is_empty() || key.contains(['=', '\0']) || value.contains('\0')
            })
        {
            return Err(Error::InvalidCommand);
        }
        Ok(())
    }
}

/// What a run is allowed to reach. Stored with the run so a review can say how it was limited.
///
/// Intentionally exhaustive: adding a new containment mode is a breaking change so callers must
/// handle every security level explicitly instead of falling into a wildcard arm.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum Containment {
    /// Uncontained execution with the account's normal access. Rejected by [`Policy::for_run`].
    #[default]
    None,
    /// Writes only in the workspace copy and scratch folder, home closure and credential hiding,
    /// and network ports limited by the platform's port, DNS, and localhost rules.
    Contained,
    /// Native Windows containment, with exact destination-host rather than port restrictions.
    ContainedHosts,
    /// The same filesystem containment, with outbound networking open for installs and downloads.
    ContainedOnline,
}

/// Compiled backend. This describes supported policy modes, not runtime enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Backend {
    Seatbelt,
    Bubblewrap,
    ProcessContainer,
    Unsupported,
}

impl Backend {
    /// Identify the target without probing the kernel, helpers or installed tools.
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Seatbelt
        } else if cfg!(target_os = "linux") {
            Self::Bubblewrap
        } else if cfg!(windows) {
            Self::ProcessContainer
        } else {
            Self::Unsupported
        }
    }

    /// Whether this backend implements the requested mode. See [`available`] for prerequisites.
    pub const fn supports(self, mode: Containment) -> bool {
        match mode {
            Containment::None => false,
            Containment::Contained => matches!(self, Self::Seatbelt | Self::Bubblewrap),
            Containment::ContainedHosts => matches!(self, Self::ProcessContainer),
            Containment::ContainedOnline => !matches!(self, Self::Unsupported),
        }
    }
}

#[non_exhaustive]
#[derive(Debug)]
pub enum Error {
    /// No sandbox exists on this platform, or its tool is missing.
    Unavailable,
    /// A path or setting cannot be safely applied to a sandbox policy.
    InvalidPath,
    /// An argument or environment entry cannot be passed to a process.
    InvalidCommand,
    /// Invalid or conflicting host and port grants.
    InvalidNetwork,
    /// A canary or kernel check showed the sandbox did not hold, so the run must not start.
    NotEnforced,
    /// Filesystem or process I/O error while preparing or starting the sandbox.
    Io(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable => {
                f.write_str("sandbox backend is unavailable or unsupported on this host")
            }
            Self::InvalidPath => {
                f.write_str("launch or policy contains an invalid or unsafe path or setting")
            }
            Self::InvalidCommand => f.write_str("invalid command argument or environment entry"),
            Self::InvalidNetwork => f.write_str("invalid or conflicting network grants"),
            Self::NotEnforced => f.write_str("sandbox restrictions were not fully enforced"),
            Self::Io(err) => {
                write!(
                    f,
                    "filesystem or process I/O error while preparing sandbox: {err}"
                )
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Where the sandboxed process and its children may write. Canonical paths.
    pub writable: Vec<PathBuf>,
    /// Paths to hide, except under `writable`. Home exclusions use fixed names
    /// relative to the supplied home directory.
    pub hidden: Vec<PathBuf>,
    /// Nonzero outbound TCP ports. Must be empty for online and host-based policies.
    pub ports: Vec<u16>,
    /// A distinct Windows hostname policy. An empty list means networking is disabled.
    #[serde(default)]
    pub model_hosts: Option<Vec<String>>,
    pub network_open: bool,
    /// Temporary files go here, inside a writable area.
    pub temporary: PathBuf,
    /// Places closed to reads as a whole, such as the home folder, except what `open` and
    /// `writable` list again. Populated on macOS and Linux.
    #[serde(default)]
    pub closed: Vec<PathBuf>,
    /// What stays readable inside `closed`: toolchains and package caches. `hidden` still wins
    /// over it, so credentials inside them stay closed.
    /// On Windows, which refuses every read outside its grants, these are the read-only grants.
    #[serde(default)]
    pub open: Vec<PathBuf>,
    /// Let an offline run use servers of its own, as tests often do. Linux gives it a private
    /// network, where it may also use Unix sockets: `closed` and `hidden` must cover every host
    /// socket. macOS has no private network, so it can also reach servers on this computer.
    /// Windows refuses it.
    #[serde(default)]
    pub local_services: bool,
}

/// Check prerequisites. On Linux a successful namespace probe is cached.
/// This does not verify the policy, Landlock or seccomp enforcement.
pub fn available(helper: impl FnOnce() -> Result<PathBuf, Error>) -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::available(helper)
    }
    #[cfg(windows)]
    {
        let _ = helper;
        windows::available()
    }
    #[cfg(target_os = "macos")]
    {
        let _ = helper;
        Path::new(SANDBOX_EXEC).is_file()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = helper;
        false
    }
}

/// Why a sandbox cannot be used here, and what to do about it, or `None` when it can.
pub fn unavailable_reason(helper: impl Fn() -> Result<PathBuf, Error>) -> Option<(String, String)> {
    if available(&helper) {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        Some(linux::unavailable_reason(helper))
    }
    #[cfg(windows)]
    {
        Some((
            "Windows ProcessContainer is unavailable.".into(),
            "Use a Windows build with native PSEC and denied-path support.".into(),
        ))
    }
    #[cfg(target_os = "macos")]
    {
        Some((
            format!("{SANDBOX_EXEC} is missing."),
            "It ships with macOS. Reinstall or update macOS to restore it.".into(),
        ))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Some((
            "Runward has no sandbox for this operating system.".into(),
            "Use macOS, Linux or Windows for contained runs.".into(),
        ))
    }
}

/// Dispatch only the private wrapper protocol. Exit immediately for a handled invocation.
pub fn helper_entry() -> Option<i32> {
    let mut arguments = std::env::args_os().skip(1);
    let mode = arguments.next()?;
    #[cfg(target_os = "linux")]
    if let Some(code) = linux::loopback::dispatch(&mode, &mut arguments) {
        return Some(code);
    }
    if mode == prove::ARGUMENT {
        return Some(prove::probe(arguments).map_or(125, |()| 0));
    }
    if mode != HELPER_ARGUMENT && mode != WRAPPER_ARGUMENT {
        return None;
    }
    #[cfg(windows)]
    {
        let result = (|| {
            let text = arguments.next().ok_or(Error::InvalidPath)?;
            let policy: Policy = serde_json::from_str(text.to_str().ok_or(Error::InvalidPath)?)
                .map_err(|_| Error::InvalidPath)?;
            let program = arguments.next().ok_or(Error::InvalidPath)?;
            windows::execute(&policy, &program, arguments.collect())
        })();
        Some(match result {
            Ok(code) => code,
            Err(error) => {
                eprintln!("Windows containment unavailable: {error}");
                125
            }
        })
    }
    #[cfg(target_os = "linux")]
    {
        let result = (|| {
            let text = arguments.next().ok_or(Error::InvalidPath)?;
            let policy: Policy = serde_json::from_str(text.to_str().ok_or(Error::InvalidPath)?)
                .map_err(|_| Error::InvalidPath)?;
            policy.validate()?;
            let program = arguments.next().ok_or(Error::InvalidPath)?;
            if mode == WRAPPER_ARGUMENT {
                linux::wrap(&policy, &program, arguments.collect())
            } else {
                linux::execute(&policy, &program, arguments.collect())
            }
        })();
        if let Err(error) = result {
            eprintln!("Containment unavailable: {error}.");
        }
    }
    #[cfg(not(windows))]
    Some(125)
}

/// Credentials and private state that a contained run cannot read, relative to a home folder.
const HIDDEN_IN_HOME: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".azure",
    ".kube",
    ".docker",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".cargo/config",
    ".cargo/config.toml",
    ".dotnet/corefx/cryptography/x509stores",
    ".config/gcloud",
    ".config/gh",
    ".config/anthropic",
    ".config/github-copilot",
    ".config/goose",
    ".codex",
    ".cursor",
    ".claude",
    ".claude.json",
    ".zsh_history",
    ".bash_history",
    ".python_history",
    ".node_repl_history",
    ".psql_history",
    ".mysql_history",
    ".local/share/fish/fish_history",
    "Library/Keychains",
    "Library/Cookies",
    "Library/Mail",
    "Library/Messages",
    "Library/Safari",
    "Library/Application Support/Code",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Firefox",
    "Library/Application Support/Slack",
    "Library/Application Support/1Password",
    "Library/Application Support/Cursor",
    "Library/Application Support/Claude",
    "Library/Application Support/Microsoft Edge",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Arc",
    ".copilot",
    ".config/opencode",
    ".local/share/opencode",
    ".config/op",
    ".config/doctl",
    ".config/hub",
    ".terraform.d",
    ".oci",
    ".ollama",
    ".vault-token",
    ".password-store",
    ".fly/config.yml",
    ".yarnrc.yml",
    ".bundle/config",
    ".gem/credentials",
    ".local/share/gem/credentials",
    ".composer/auth.json",
    ".config/composer/auth.json",
    ".config/containers/auth.json",
    ".config/git/credentials",
    ".config/helm/registry",
    ".config/pip",
    ".config/rclone",
    ".config/sops",
    ".config/stripe",
    ".microsoft/usersecrets",
    ".pgpass",
    ".my.cnf",
    ".s3cfg",
    ".boto",
    ".m2/settings.xml",
    ".m2/settings-security.xml",
    ".gradle/gradle.properties",
    ".gradle/develocity/keys.properties",
    ".gradle/enterprise/keys.properties",
    // Init scripts often hold the login for a private repository.
    ".gradle/init.d",
    ".gradle/init.gradle",
    ".gradle/init.gradle.kts",
    ".mozilla",
    ".config/google-chrome",
    ".config/chromium",
    ".config/Code",
    ".config/Slack",
    ".local/share/keyrings",
    ".local/share/uv/credentials",
    ".local/share/uv/auth.toml",
    ".nuget/NuGet/NuGet.Config",
    ".nuget/NuGet/NuGet.config",
    ".nuget/config",
    ".cache/huggingface/token",
    ".cache/huggingface/stored_tokens",
    ".cache/google-chrome",
    ".cache/chromium",
    ".cache/mozilla",
    ".cache/BraveSoftware",
    ".cache/microsoft-edge",
    "AppData/Roaming/Microsoft/Credentials",
    "AppData/Local/Microsoft/Credentials",
    "AppData/Roaming/Microsoft/Protect",
    "AppData/Roaming/Microsoft/Vault",
    "AppData/Local/Google/Chrome",
    "AppData/Local/Microsoft/Edge",
    "AppData/Roaming/Mozilla",
    "AppData/Roaming/GitHub CLI",
    "AppData/Roaming/gcloud",
    "AppData/Roaming/Microsoft/UserSecrets",
    "AppData/Roaming/NuGet/NuGet.Config",
    "AppData/Roaming/Code",
    "AppData/Roaming/Claude",
];

/// Places in the home folder that stay readable when the rest of it is closed: toolchains and
/// package caches that a build or test needs. Credentials inside them are in `HIDDEN_IN_HOME`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const OPEN_IN_HOME: &[&str] = &[
    ".cargo",
    ".rustup",
    ".nvm",
    ".volta",
    ".fnm",
    ".pyenv",
    ".rbenv",
    ".asdf",
    ".bun",
    ".deno",
    ".npm",
    ".cache/pip",
    ".cache/go-build",
    ".cache/uv",
    ".cache/yarn",
    ".cache/npm",
    ".cache/pnpm",
    ".cache/deno",
    ".cache/bun",
    ".cache/zig",
    ".cache/ccache",
    ".cache/sccache",
    ".nuget",
    ".dotnet",
    ".gradle",
    ".m2/repository",
    ".local/bin",
    ".local/share/uv",
    // Nix profiles hold only links into /nix/store.
    ".nix-profile",
    ".local/state/nix/profiles",
    // Keep ~/go/src closed while keeping installed Go tools and module caches readable.
    "go/bin",
    "go/pkg",
    #[cfg(target_os = "macos")]
    // Only CommandLineTools, not Xcode DerivedData or CoreSimulator device data.
    "Library/Developer/CommandLineTools",
    #[cfg(target_os = "macos")]
    "Library/Caches/Homebrew",
    #[cfg(target_os = "macos")]
    "Library/Caches/pip",
    #[cfg(target_os = "macos")]
    "Library/Caches/go-build",
    #[cfg(target_os = "macos")]
    "Library/Caches/org.swift.swiftpm",
    #[cfg(target_os = "macos")]
    "Library/Caches/CocoaPods",
    #[cfg(target_os = "macos")]
    "Library/Caches/Yarn",
];

/// What is closed to reads in the home folder, and what is opened again inside it. Reads are open
/// by default on macOS and Linux, so a list of secrets always misses some: the home folder is
/// closed there instead, and only toolchains and package caches are opened. On macOS,
/// `/private/var/folders` (per-user temp and cache directories outside `$HOME`) is closed too.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn closed_home(home: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let open = OPEN_IN_HOME.iter().map(|entry| home.join(entry)).collect();
    #[cfg(target_os = "macos")]
    let closed = vec![home.to_owned(), PathBuf::from("/private/var/folders")];
    #[cfg(target_os = "linux")]
    let closed = vec![home.to_owned()];
    (closed, open)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn closed_home(_home: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    (Vec::new(), Vec::new())
}

// The entries are fixed relative names. Joining them to a verbatim Windows path
// would otherwise re-normalize the entire home directory for each entry.
#[cfg(windows)]
fn hidden_in_home(home: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    use std::path::Component;
    let verbatim =
        matches!(home.components().next(), Some(Component::Prefix(p)) if p.kind().is_verbatim());
    let prefix = home.join("");
    HIDDEN_IN_HOME.iter().map(move |name| {
        if !verbatim {
            return home.join(name);
        }
        let name = name.replace('/', "\\");
        let mut path = std::ffi::OsString::with_capacity(prefix.as_os_str().len() + name.len());
        path.push(&prefix);
        path.push(name);
        PathBuf::from(path)
    })
}

/// The real names of hidden places reached through a link, such as `~/.cargo` moved to another
/// disk. A closed home folder does not cover them. Devices are left alone, since a history file is
/// often linked to `/dev/null`. A path that cannot be resolved here has nothing to add.
#[cfg(unix)]
fn link_targets(hidden: &[PathBuf]) -> Vec<PathBuf> {
    use std::os::unix::fs::FileTypeExt;
    hidden
        .iter()
        .filter(|path| fs::metadata(path).is_ok_and(|m| !m.file_type().is_char_device()))
        .filter_map(|path| fs::canonicalize(path).ok().filter(|real| real != path))
        .collect()
}

/// Whether opening `real` would open a closed folder whole, as a toolchain link to the home folder
/// itself would.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn uncovers_closed(real: &Path, closed: &[PathBuf]) -> bool {
    closed.iter().any(|root| root.starts_with(real))
}

/// Seatbelt matches real paths only, so a rule that names a link must name its target too.
/// Bubblewrap follows links when it mounts.
#[cfg(target_os = "macos")]
fn follow_links(policy: &mut Policy) {
    for list in [&mut policy.closed, &mut policy.hidden] {
        for real in link_targets(list) {
            if !list.contains(&real) {
                list.push(real);
            }
        }
    }
    for real in link_targets(&policy.open) {
        if !uncovers_closed(&real, &policy.closed) {
            policy.open.push(real);
        }
    }
}

/// Canonicalize `path`, or canonicalize its deepest existing ancestor and re-attach
/// the non-existent tail so symlinks like `/tmp` -> `/private/tmp` still resolve.
fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        if let Ok(canonical) = fs::canonicalize(ancestor)
            && let Ok(tail) = path.strip_prefix(ancestor)
        {
            return canonical.join(tail);
        }
    }
    path.to_owned()
}

// Unix policies use one portable path syntax across Seatbelt and Bubblewrap.
// Check the original spelling before Path components can normalize it.
pub(crate) fn policy_path(path: &Path) -> Result<&str, Error> {
    let text = path.to_str().ok_or(Error::InvalidPath)?;
    let Some(rest) = text.strip_prefix('/') else {
        return Err(Error::InvalidPath);
    };
    let bad = if text.is_ascii() {
        text.bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b'"' || b == b'\\')
    } else {
        text.chars()
            .any(|c| c.is_control() || c == '"' || c == '\\')
    };
    if bad {
        return Err(Error::InvalidPath);
    }
    if !rest.is_empty()
        && rest
            .as_bytes()
            .split(|&b| b == b'/')
            .any(|seg| seg.is_empty() || seg == b"." || seg == b"..")
    {
        return Err(Error::InvalidPath);
    }
    Ok(text)
}

// Construction joins only fixed, trusted suffixes. Validate each input root once.
// Launches still validate every entry because Policy is editable and deserializable.
fn validate_root(path: &Path) -> Result<(), Error> {
    #[cfg(windows)]
    windows::path(path)?;
    #[cfg(not(windows))]
    policy_path(path)?;
    Ok(())
}

fn prepare_temporary(temporary: &Path) -> Result<(), Error> {
    // The scratch parent is trusted. Never accept a pre-existing link as tmp.
    let metadata = match fs::symlink_metadata(temporary) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(temporary) {
            Ok(()) => return Ok(()),
            // Another preparer created it. Check the winning entry too.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                fs::symlink_metadata(temporary).map_err(Error::Io)?
            }
            Err(e) => return Err(Error::Io(e)),
        },
        Err(e) => return Err(Error::Io(e)),
    };
    if !metadata.is_dir() {
        return Err(Error::InvalidPath);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::InvalidPath);
        }
    }
    Ok(())
}

fn validate_ports(ports: &[u16], restricted_by_port: bool) -> Result<(), Error> {
    if (!restricted_by_port && !ports.is_empty()) || ports.contains(&0) {
        return Err(Error::InvalidNetwork);
    }
    Ok(())
}

impl Policy {
    /// Check the policy for the compiled backend without probing or accessing the filesystem.
    /// This does not establish trust in the grants or verify runtime enforcement.
    pub fn validate(&self) -> Result<(), Error> {
        #[cfg(windows)]
        return windows::validate(self);
        #[cfg(not(windows))]
        {
            if Backend::current() == Backend::Unsupported {
                return Err(Error::Unavailable);
            }
            self.validate_temporary()?;
            for path in self
                .writable
                .iter()
                .chain(&self.closed)
                .chain(&self.open)
                .chain(&self.hidden)
                .chain([&self.temporary])
            {
                policy_path(path)?;
            }
            self.validate_port_network()
        }
    }

    fn validate_port_network(&self) -> Result<(), Error> {
        if self.model_hosts.is_some() {
            return Err(Error::Unavailable);
        }
        if self.local_services && (self.network_open || !self.ports.is_empty()) {
            return Err(Error::InvalidNetwork);
        }
        validate_ports(&self.ports, !self.network_open)
    }

    /// The writable folders, and those between one writable folder and another inside it, outermost
    /// first. A run must not move or remove them: the next launch would follow a link left in
    /// their place and make its target writable.
    fn fixed_folders(&self) -> std::collections::BTreeSet<&Path> {
        let writable = |folder: &&Path| self.writable.iter().any(|root| folder.starts_with(root));
        self.writable
            .iter()
            .flat_map(|root| root.ancestors().filter(writable))
            .collect()
    }

    fn validate_temporary(&self) -> Result<(), Error> {
        if self
            .writable
            .iter()
            .any(|root| self.temporary.starts_with(root))
        {
            Ok(())
        } else {
            Err(Error::InvalidPath)
        }
    }

    /// The policy for a run: its private copy and scratch folder are the only writable places,
    /// and the host's state and the usual credential folders are hidden.
    ///
    /// Returns [`Error::InvalidPath`] if `containment` is [`Containment::None`].
    /// Only [`Containment::Contained`] accepts port grants. Port zero or a
    /// nonempty list in another supported mode returns [`Error::InvalidNetwork`].
    ///
    /// ```
    /// use runward::{Containment, Policy};
    ///
    /// let dir = tempfile::tempdir()?;
    /// let work = dir.path().join("work");
    /// let scratch = dir.path().join("scratch");
    /// let state = dir.path().join("state");
    /// std::fs::create_dir(&work)?;
    /// std::fs::create_dir(&scratch)?;
    /// std::fs::create_dir(&state)?;
    ///
    /// let mode = if cfg!(windows) {
    ///     Containment::ContainedHosts
    /// } else {
    ///     Containment::Contained
    /// };
    /// let policy = Policy::for_run(mode, &work, &scratch, &state, Some(dir.path()), vec![])?;
    /// assert!(!policy.network_open);
    /// assert_eq!(policy.writable.len(), 2);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn for_run(
        containment: Containment,
        copy: &Path,
        scratch: &Path,
        state: &Path,
        home: Option<&Path>,
        ports: Vec<u16>,
    ) -> Result<Self, Error> {
        let policy = Self::build(containment, copy, scratch, Some(state), home, ports)?;
        prepare_temporary(&policy.temporary)?;
        Ok(policy)
    }

    /// The caller must prepare the temporary folder once it accepts the policy.
    fn build(
        containment: Containment,
        copy: &Path,
        scratch: &Path,
        state: Option<&Path>,
        home: Option<&Path>,
        ports: Vec<u16>,
    ) -> Result<Self, Error> {
        if containment == Containment::None {
            return Err(Error::InvalidPath);
        }
        if !Backend::current().supports(containment) {
            return Err(Error::Unavailable);
        }
        validate_ports(&ports, containment == Containment::Contained)?;
        let canonical = |path: &Path| fs::canonicalize(path).map_err(Error::Io);
        let (copy, scratch) = (canonical(copy)?, canonical(scratch)?);
        let state = state.map(canonicalize_best_effort);
        let home = home.map(canonicalize_best_effort);
        for root in [&copy, &scratch].into_iter().chain(&state).chain(&home) {
            validate_root(root)?;
        }
        let temporary = scratch.join("tmp");

        let mut hidden = Vec::with_capacity(1 + home.as_ref().map_or(0, |_| HIDDEN_IN_HOME.len()));
        hidden.extend(state);
        let (closed, open) = match home {
            Some(home) => {
                #[cfg(windows)]
                hidden.extend(hidden_in_home(&home));
                #[cfg(not(windows))]
                hidden.extend(HIDDEN_IN_HOME.iter().map(|entry| home.join(entry)));
                // ProcessContainer refuses reads outside its grants, so Windows needs no more.
                #[cfg(unix)]
                hidden.extend(link_targets(&hidden));
                closed_home(&home)
            }
            None => (Vec::new(), Vec::new()),
        };
        Ok(Self {
            writable: if copy == scratch {
                vec![copy]
            } else {
                vec![copy, scratch]
            },
            hidden,
            ports,
            model_hosts: (containment == Containment::ContainedHosts).then(Vec::new),
            network_open: containment == Containment::ContainedOnline,
            temporary,
            closed,
            open,
            local_services: false,
        })
    }
}

fn valid_launch_path(path: &Path) -> bool {
    path.is_absolute()
        && path.to_str().is_some_and(|text| {
            !text.chars().any(char::is_control)
                && !text
                    .split(['/', '\\'])
                    .any(|segment| segment == "." || segment == "..")
        })
}

/// Start a contained process immediately with the specified standard streams.
/// On Linux this skips the outer helper startup. Mounts are resolved afresh
/// on every call. The trusted helper still installs restrictions inside Bubblewrap.
/// As with `contain`, supervise the child and check its exit and enforcement.
///
/// On Linux the run is killed when the thread that started it ends, not only when the process does.
/// Start it from a thread that outlives it, rather than from a pool that retires idle threads. The
/// same holds for a command from `contain`.
pub fn spawn_contained(
    launch: &Launch,
    policy: &Policy,
    helper: impl FnOnce() -> Result<PathBuf, Error>,
    stdin: std::process::Stdio,
    stdout: std::process::Stdio,
    stderr: std::process::Stdio,
) -> Result<std::process::Child, Error> {
    #[cfg(target_os = "linux")]
    let wrapped = {
        launch.validate()?;
        linux::contain(launch, policy, helper, linux::Start::Immediate)?
    };
    #[cfg(not(target_os = "linux"))]
    let wrapped = contain(launch, policy, helper)?;
    wrapped
        .command()?
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(Error::Io)
}

/// The same launch, run under the sandbox. Everything about it is otherwise unchanged except that
/// temporary files go inside the writable scratch folder.
pub fn contain(
    launch: &Launch,
    policy: &Policy,
    helper: impl FnOnce() -> Result<PathBuf, Error>,
) -> Result<Launch, Error> {
    launch.validate()?;
    #[cfg(target_os = "linux")]
    {
        linux::contain(launch, policy, helper, linux::Start::Deferred)
    }
    #[cfg(windows)]
    {
        windows::contain(launch, policy, helper)
    }
    #[cfg(target_os = "macos")]
    {
        if !available(helper) {
            return Err(Error::Unavailable);
        }
        // A program installed inside a closed folder must stay executable, so the canonical
        // executable itself is opened without exposing sibling files in its parent directory.
        let mut policy = policy.clone();
        follow_links(&mut policy);
        if let Ok(program) = fs::canonicalize(&launch.program)
            && policy
                .closed
                .iter()
                .any(|closed| program.starts_with(closed))
        {
            policy.open.push(program);
        }
        // A link to the program must resolve too, wherever it leads.
        if policy
            .closed
            .iter()
            .any(|closed| launch.program.starts_with(closed))
            && launch.program.is_symlink()
        {
            policy.open.push(launch.program.clone());
        }
        let mut args = vec!["-p".to_owned(), profile(&policy)?];
        args.push(launch.program.display().to_string());
        args.extend(launch.args.iter().cloned());
        let mut env = launch.env.clone();
        // `sandbox-exec` runs before the profile applies, so it must not load a workspace library.
        // System Integrity Protection already drops these variables there when it is on.
        env.retain(|(name, _)| {
            !matches!(name.as_str(), "TMPDIR" | "CLANG_MODULE_CACHE_PATH")
                && !name.starts_with("DYLD_")
        });
        env.push(("TMPDIR".into(), policy.temporary.display().to_string()));
        env.push((
            "CLANG_MODULE_CACHE_PATH".into(),
            policy
                .temporary
                .join("clang-module-cache")
                .display()
                .to_string(),
        ));
        Ok(Launch {
            program: PathBuf::from(SANDBOX_EXEC),
            args,
            env,
            cwd: launch.cwd.clone(),
        })
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (launch, policy, helper);
        Err(Error::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    use crate::seatbelt::tests::policy;

    #[cfg(windows)]
    #[test]
    fn every_protected_path_matches_windows_join() {
        for root in [
            r"\\?\C:\",
            r"\\?\C:\Users\a b",
            r"\\?\C:\Users\試験\",
            r"\\?\UNC\server\share\user",
            r"C:\Users\example",
        ] {
            let home = Path::new(root);
            let names = hidden_in_home(home).collect::<Vec<_>>();
            assert_eq!(names.len(), HIDDEN_IN_HOME.len());
            for (actual, name) in names.iter().zip(HIDDEN_IN_HOME) {
                assert_eq!(actual.as_os_str(), home.join(name).as_os_str());
            }
        }
    }
    #[test]
    #[cfg(target_os = "macos")]
    fn containing_a_launch_wraps_it_and_points_temporary_files_into_the_scratch() {
        let launch = Launch {
            program: "/opt/homebrew/bin/opencode".into(),
            args: vec!["acp".into()],
            env: vec![
                ("TMPDIR".into(), "/elsewhere".into()),
                ("HOME".into(), "/h".into()),
                ("DYLD_INSERT_LIBRARIES".into(), "/work/evil.dylib".into()),
            ],
            cwd: "/private/tmp/run/work".into(),
        };
        if !available(|| Err(Error::Unavailable)) {
            assert!(matches!(
                contain(&launch, &policy(), || Err(Error::Unavailable)),
                Err(Error::Unavailable)
            ));
            return;
        }
        let wrapped = contain(&launch, &policy(), || Err(Error::Unavailable)).unwrap();
        assert_eq!(wrapped.program, Path::new(SANDBOX_EXEC));
        assert_eq!(wrapped.args[0], "-p");
        assert_eq!(&wrapped.args[2..], ["/opt/homebrew/bin/opencode", "acp"]);
        let env: std::collections::HashMap<_, _> = wrapped.env.iter().cloned().collect();
        assert_eq!(env["TMPDIR"], "/private/tmp/run/scratch/tmp");
        assert_eq!(
            env["CLANG_MODULE_CACHE_PATH"],
            "/private/tmp/run/scratch/tmp/clang-module-cache"
        );
        assert_eq!(env["HOME"], "/h");
        assert!(
            !env.keys().any(|name| name.starts_with("DYLD_")),
            "sandbox-exec starts outside the sandbox"
        );
        assert_eq!(wrapped.cwd, launch.cwd);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn a_program_directly_in_a_closed_root_does_not_reopen_the_entire_root() {
        let dir = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(dir.path()).unwrap();
        let binary = home.join("tool");
        fs::write(&binary, b"fixture").unwrap();
        let work = home.join("work");
        let scratch = home.join("scratch");
        let state = home.join("state");
        for path in [&work, &scratch, &state] {
            fs::create_dir(path).unwrap();
        }
        let policy = Policy::for_run(
            Containment::Contained,
            &work,
            &scratch,
            &state,
            Some(&home),
            vec![],
        )
        .unwrap();
        let launch = Launch {
            program: binary.clone(),
            args: vec![],
            env: vec![],
            cwd: work,
        };
        if !available(|| Err(Error::Unavailable)) {
            return;
        }
        let wrapped = contain(&launch, &policy, || Err(Error::Unavailable)).unwrap();
        let profile_text = &wrapped.args[1];
        let home_str = home.display().to_string();
        let binary_str = binary.display().to_string();
        assert!(
            !profile_text.contains(&format!("(allow file-read* (subpath \"{home_str}\")")),
            "closed home root must not be reopened: {profile_text}"
        );
        assert!(
            profile_text.contains(&format!("(subpath \"{binary_str}\")")),
            "the executable itself must stay readable: {profile_text}"
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn a_program_in_a_closed_subfolder_does_not_reopen_sibling_files() {
        let dir = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(dir.path()).unwrap();
        let docs = home.join("Documents");
        fs::create_dir(&docs).unwrap();
        let binary = docs.join("tool");
        fs::write(&binary, b"fixture").unwrap();
        let work = home.join("work");
        let scratch = home.join("scratch");
        let state = home.join("state");
        for path in [&work, &scratch, &state] {
            fs::create_dir(path).unwrap();
        }
        let policy = Policy::for_run(
            Containment::Contained,
            &work,
            &scratch,
            &state,
            Some(&home),
            vec![],
        )
        .unwrap();
        let launch = Launch {
            program: binary.clone(),
            args: vec![],
            env: vec![],
            cwd: work,
        };
        if !available(|| Err(Error::Unavailable)) {
            return;
        }
        let wrapped = contain(&launch, &policy, || Err(Error::Unavailable)).unwrap();
        let profile_text = &wrapped.args[1];
        let docs_str = docs.display().to_string();
        let binary_str = binary.display().to_string();
        assert!(
            !profile_text.contains(&format!("(subpath \"{docs_str}\")")),
            "parent folder of executable must not be reopened: {profile_text}"
        );
        assert!(
            profile_text.contains(&format!("(subpath \"{binary_str}\")")),
            "the executable itself must stay readable: {profile_text}"
        );
    }

    #[test]
    fn canonicalize_best_effort_resolves_symlinked_ancestors_for_absent_state() {
        let dir = tempfile::tempdir().unwrap();
        let real = fs::canonicalize(dir.path()).unwrap();
        let absent = dir.path().join("does-not-exist").join("state");
        assert_eq!(
            canonicalize_best_effort(&absent),
            real.join("does-not-exist").join("state")
        );
    }

    #[test]
    fn default_hidden_places_cover_credentials_and_host_state() {
        let directory = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(directory.path()).unwrap();
        let (copy, scratch, state) = (root.join("copy"), root.join("scratch"), root.join("state"));
        for path in [&copy, &scratch, &state] {
            fs::create_dir(path).unwrap();
        }
        let policy = Policy::for_run(
            if cfg!(windows) {
                Containment::ContainedHosts
            } else {
                Containment::Contained
            },
            &copy,
            &scratch,
            &state,
            Some(&root),
            vec![],
        )
        .unwrap();
        assert!(policy.hidden.contains(&state));
        for entry in [
            ".ssh",
            ".aws",
            ".config/gh",
            "Library/Keychains",
            ".mozilla",
            ".config/google-chrome",
            ".local/share/keyrings",
            ".local/share/uv/credentials",
            ".nuget/NuGet/NuGet.Config",
            ".dotnet/corefx/cryptography/x509stores",
            ".cargo/config.toml",
            ".cache/huggingface/token",
            ".cache/google-chrome",
            ".gradle/develocity/keys.properties",
            ".gradle/enterprise/keys.properties",
            ".gradle/init.d",
            ".config/containers/auth.json",
            ".nuget/config",
        ] {
            assert!(policy.hidden.contains(&root.join(entry)), "{entry}");
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                policy.closed,
                vec![root.clone(), PathBuf::from("/private/var/folders")]
            );
            assert!(policy.open.contains(&root.join(".cargo")));
            assert!(policy.open.contains(&root.join("go/bin")));
            assert!(policy.open.contains(&root.join("go/pkg")));
            assert!(!policy.open.contains(&root.join("go")));
            assert!(
                policy
                    .open
                    .contains(&root.join("Library/Developer/CommandLineTools"))
            );
            assert!(!policy.open.contains(&root.join("Library/Developer")));
        }
        #[cfg(target_os = "linux")]
        {
            assert_eq!(policy.closed, vec![root.clone()]);
            assert!(policy.open.contains(&root.join(".cargo")));
            assert!(policy.open.contains(&root.join("go/bin")));
            assert!(policy.open.contains(&root.join("go/pkg")));
            assert!(!policy.open.contains(&root.join("go")));
        }
        assert_eq!(policy.writable, [copy, scratch.clone()]);
        assert_eq!(policy.temporary, scratch.join("tmp"));
        assert!(!policy.network_open);
        let online = Policy::for_run(
            Containment::ContainedOnline,
            &root,
            &root,
            &state,
            None,
            vec![],
        )
        .unwrap();
        assert!(online.network_open);
    }

    #[test]
    fn containment_defaults_to_none_so_older_runs_read_as_uncontained() {
        assert_eq!(Containment::default(), Containment::None);
        assert_eq!(
            serde_json::to_value(Containment::ContainedOnline).unwrap(),
            "contained_online"
        );
        assert_eq!(
            serde_json::to_value(Containment::ContainedHosts).unwrap(),
            "contained_hosts"
        );
    }

    #[test]
    fn host_and_port_containment_modes_are_not_interchangeable() {
        let directory = tempfile::tempdir().unwrap();
        let unsupported = if cfg!(windows) {
            Containment::Contained
        } else {
            Containment::ContainedHosts
        };
        assert!(matches!(
            Policy::for_run(
                unsupported,
                directory.path(),
                directory.path(),
                directory.path(),
                None,
                vec![],
            ),
            Err(Error::Unavailable)
        ));
    }

    #[test]
    fn containment_none_is_rejected_by_policy_for_run() {
        let directory = tempfile::tempdir().unwrap();
        assert!(matches!(
            Policy::for_run(
                Containment::None,
                directory.path(),
                directory.path(),
                directory.path(),
                None,
                vec![],
            ),
            Err(Error::InvalidPath)
        ));
    }

    #[test]
    fn io_error_preserves_underlying_cause_and_supports_capturing_helper() {
        use std::error::Error as StdError;
        let missing = PathBuf::from("/nonexistent-runward-test-path-should-not-exist");
        let err = Policy::for_run(
            if cfg!(windows) {
                Containment::ContainedHosts
            } else {
                Containment::Contained
            },
            &missing,
            &missing,
            &missing,
            None,
            vec![],
        )
        .unwrap_err();
        assert!(matches!(err, Error::Io(_)));
        assert!(err.source().is_some());
        assert!(!err.to_string().is_empty());

        let captured = PathBuf::from("/bin/true");
        let _ = available(|| Ok(captured.clone()));
        let _ = unavailable_reason(|| Ok(captured.clone()));
    }
}
