//! A policy for running a check on code nobody has read: the operating system's own programs and
//! libraries, the folders the caller names, and nothing else on the disk.

use crate::{Containment, Error, Policy};
use std::path::{Path, PathBuf};

/// The parts of macOS that compilers and interpreters need.
#[cfg(target_os = "macos")]
const SYSTEM: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System/Applications",
    "/System/Cryptexes",
    "/System/Developer",
    "/System/DriverKit",
    "/System/Library",
    // The rest of `/System/Volumes` is the user's data and other volumes under a second name.
    "/System/Volumes/Preboot/Cryptexes",
    "/System/iOSSupport",
    "/opt",
    "/nix",
    "/Library/Apple",
    "/Library/Developer",
    "/Library/Frameworks",
    "/Library/Java",
    "/Library/Preferences",
    "/Applications/Xcode.app",
    "/dev",
    "/etc",
    "/private/var/db/timezone",
    "/private/var/db/dyld",
    "/private/var/db/xcode_select_link",
    "/private/var/select",
    "/private/var/run",
    "/run",
];

/// Where Homebrew's services keep databases and logs, inside the folders above.
#[cfg(target_os = "macos")]
const SERVICE_DATA: &[&str] = &["/opt/homebrew/var", "/usr/local/var"];

/// The parts of Linux that hold programs and libraries.
#[cfg(target_os = "linux")]
const SYSTEM: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/opt", "/nix", "/gnu",
];

/// What programs look up in `/etc`, which is otherwise closed.
#[cfg(target_os = "linux")]
const SETTINGS: &[&str] = &[
    "/etc/alternatives",
    "/etc/ca-certificates",
    // Fedora's TLS libraries include their settings from here.
    "/etc/crypto-policies",
    "/etc/group",
    // `localhost` has no address without it.
    "/etc/hosts",
    "/etc/java",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/pki",
    "/etc/protocols",
    "/etc/services",
    "/etc/ssl",
];

/// Folders where tools keep working copies beside their credentials. A run may write further
/// inside one of these, but never inside a credential place that is not listed.
const TOOL_STATE: &[&str] = &[
    ".claude",
    ".codex",
    ".copilot",
    ".cursor",
    ".config/goose",
    ".config/opencode",
    ".local/share/opencode",
    "Library/Application Support/Claude",
    "Library/Application Support/Cursor",
    "AppData/Roaming/Claude",
];

/// The credential places in `home` that no writable folder may be inside, by their real names.
fn credentials(home: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    crate::HIDDEN_IN_HOME
        .iter()
        .filter(|name| !TOOL_STATE.contains(name))
        .map(|name| crate::canonicalize_best_effort(&home.join(name)))
}

/// What to close, and what to open again inside it.
#[cfg(target_os = "macos")]
fn places() -> (Vec<PathBuf>, Vec<PathBuf>) {
    (vec!["/".into()], SYSTEM.iter().map(PathBuf::from).collect())
}

/// The launch starts from an empty root, so a folder that appears later is closed too.
#[cfg(target_os = "linux")]
fn places() -> (Vec<PathBuf>, Vec<PathBuf>) {
    let open = SYSTEM.iter().chain(SETTINGS).map(PathBuf::from).collect();
    (vec!["/".into()], open)
}

/// ProcessContainer refuses reads outside its grants, so there is nothing to close.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn places() -> (Vec<PathBuf>, Vec<PathBuf>) {
    (Vec::new(), Vec::new())
}

impl Policy {
    /// An offline policy that closes the whole disk except the operating system's programs and
    /// libraries, `reads`, and the run's own `work` and `scratch` folders. Unlike
    /// [`Policy::for_run`], it opens no toolchain or cache in the home folder unless `reads` names
    /// it.
    ///
    /// `state` is the host's private folder, if it has one. It and the usual credential places stay
    /// hidden inside a folder that `reads` opens. An entry of `reads` that does not exist grants
    /// nothing. One that is a hidden place, or that contains the whole home folder, returns
    /// [`Error::InvalidPath`]. So does a `work` or `scratch` folder that contains either, because
    /// nothing inside a writable folder stays hidden, or that is inside a credential place such as
    /// `~/.ssh`. One inside `state`, or inside a tool's own folder such as `~/.codex`, is accepted.
    ///
    /// ```
    /// use runward::Policy;
    ///
    /// let dir = tempfile::tempdir()?;
    /// let folder = |name| {
    ///     let path = dir.path().join(name);
    ///     std::fs::create_dir(&path).map(|()| path)
    /// };
    /// let (work, scratch, library) = (folder("work")?, folder("scratch")?, folder("library")?);
    ///
    /// let policy = Policy::isolated(&work, &scratch, None, None, &[library])?;
    /// assert!(!policy.network_open && policy.ports.is_empty());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn isolated(
        work: &Path,
        scratch: &Path,
        state: Option<&Path>,
        home: Option<&Path>,
        reads: &[PathBuf],
    ) -> Result<Self, Error> {
        let mode = if cfg!(windows) {
            Containment::ContainedHosts
        } else {
            Containment::Contained
        };
        let mut policy = Self::build(mode, work, scratch, state, home, vec![])?;
        #[cfg(target_os = "macos")]
        policy.hidden.extend(SERVICE_DATA.iter().map(PathBuf::from));
        let home = home.map(crate::canonicalize_best_effort);
        let too_wide = |path: &Path| {
            path.parent().is_none() || home.as_ref().is_some_and(|home| home.starts_with(path))
        };
        let uncovers = |path: &PathBuf| {
            too_wide(path) || policy.hidden.iter().any(|hidden| hidden.starts_with(path))
        };
        if policy.writable.iter().any(uncovers) {
            return Err(Error::InvalidPath);
        }
        let holds = |place: PathBuf| policy.writable.iter().any(|path| path.starts_with(&place));
        if home
            .as_deref()
            .is_some_and(|home| credentials(home).any(holds))
        {
            return Err(Error::InvalidPath);
        }
        let refused = |path: &Path| {
            too_wide(path)
                || policy.hidden.iter().any(|hidden| path.starts_with(hidden))
                // This would replace the run's own process list with the host's.
                || (cfg!(target_os = "linux") && path.starts_with("/proc"))
        };
        let mut granted = Vec::with_capacity(reads.len());
        for path in reads {
            crate::validate_root(path)?;
            if refused(path) {
                return Err(Error::InvalidPath);
            }
            // The rules name real places. A place that is not there has nothing to open.
            let Ok(real) = path.canonicalize() else {
                continue;
            };
            if refused(&real) {
                return Err(Error::InvalidPath);
            }
            if !granted.contains(&real) {
                granted.push(real);
            }
        }
        let (closed, mut open) = places();
        open.append(&mut granted);
        policy.closed = closed;
        policy.open = open;
        // Last, so that a refused request changes nothing on the disk.
        crate::prepare_temporary(&policy.temporary)?;
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn rooms() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for name in ["work", "scratch", "state", "home/.ssh", "home/.cargo"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        (dir, root)
    }

    fn isolated(root: &Path, reads: &[PathBuf]) -> Result<Policy, Error> {
        let [work, scratch, state, home] =
            ["work", "scratch", "state", "home"].map(|name| root.join(name));
        Policy::isolated(&work, &scratch, Some(&state), Some(&home), reads)
    }

    #[test]
    fn only_what_is_named_is_opened() {
        let (_dir, root) = rooms();
        let toolchain = root.join("home/.cargo");
        let policy = isolated(&root, &[toolchain.clone(), root.join("absent")]).unwrap();
        policy.validate().unwrap();
        assert!(!policy.network_open && policy.ports.is_empty() && !policy.local_services);
        assert_eq!(policy.open.last(), Some(&toolchain));
        assert!(!policy.open.iter().any(|path| path.ends_with("absent")));
        assert!(!policy.open.iter().any(|path| path.ends_with(".rustup")));
        assert!(policy.hidden.contains(&root.join("state")));
    }

    #[test]
    fn credentials_the_home_folder_and_the_whole_disk_cannot_be_opened() {
        let (_dir, root) = rooms();
        let mut bad = vec![
            root.join("home"),
            root.clone(),
            root.join("home/.ssh"),
            root.join("home/.aws/not-there"),
            root.join("state"),
            PathBuf::from("relative"),
        ];
        if cfg!(unix) {
            bad.push("/".into());
        }
        #[cfg(target_os = "macos")]
        bad.extend(SERVICE_DATA.iter().map(|path| Path::new(path).join("db")));
        #[cfg(unix)]
        {
            // Another name for a hidden place is still that place.
            std::os::unix::fs::symlink(root.join("home/.ssh"), root.join("keys")).unwrap();
            bad.push(root.join("keys"));
        }
        for path in bad {
            let refused = isolated(&root, std::slice::from_ref(&path));
            assert!(matches!(refused, Err(Error::InvalidPath)), "{path:?}");
        }
    }

    #[test]
    fn a_writable_folder_may_not_hold_the_home_folder_or_credentials() {
        let (_dir, root) = rooms();
        let [scratch, home] = ["scratch", "home"].map(|name| root.join(name));
        let attempt = |work: &Path, scratch: &Path| {
            Policy::isolated(work, scratch, Some(&root.join("state")), Some(&home), &[])
        };
        for bad in [&root, &home, &home.join(".ssh"), &root.join("state")] {
            for (work, scratch) in [(bad, &scratch), (&scratch, bad)] {
                let refused = attempt(work, scratch);
                assert!(matches!(refused, Err(Error::InvalidPath)), "{bad:?}");
            }
            assert!(!bad.join("tmp").exists(), "{bad:?} was changed");
        }
        // Hosts keep private copies inside their own state, and projects live in the home folder.
        for good in ["state/run/work", "home/project", "home/.codex/worktrees/a"] {
            let work = root.join(good);
            fs::create_dir_all(&work).unwrap();
            let policy = attempt(&work, &scratch).unwrap();
            assert_eq!(policy.writable[0], work);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_process_list_of_the_host_cannot_be_opened() {
        let (_dir, root) = rooms();
        for path in ["/proc", "/proc/self", "/proc/sys"] {
            let refused = isolated(&root, &[path.into()]);
            assert!(matches!(refused, Err(Error::InvalidPath)), "{path}");
        }
        // A name that only starts the same way is another folder.
        isolated(&root, &["/process".into()]).unwrap();
    }

    #[test]
    fn a_writable_folder_may_not_be_inside_a_credential_place() {
        let (_dir, root) = rooms();
        let [scratch, home] = ["scratch", "home"].map(|name| root.join(name));
        let bad = [".ssh/run", ".aws/a/b", ".config/gh/run"].map(|name| home.join(name));
        for path in &bad {
            fs::create_dir_all(path).unwrap();
        }
        #[cfg(unix)]
        let bad = {
            // A credential folder kept elsewhere is one by its real name too.
            fs::create_dir_all(root.join("vault/run")).unwrap();
            std::os::unix::fs::symlink(root.join("vault"), home.join(".kube")).unwrap();
            let linked = [root.join("vault/run"), home.join(".kube/run")];
            [&bad[..], &linked].concat()
        };
        for path in &bad {
            for (work, scratch) in [(path, &scratch), (&scratch, path)] {
                let refused = Policy::isolated(work, scratch, None, Some(&home), &[]);
                assert!(matches!(refused, Err(Error::InvalidPath)), "{path:?}");
            }
            assert!(!path.join("tmp").exists(), "{path:?} was changed");
        }
        // A name that only starts the same way is another folder.
        let near = home.join(".ssh-tools");
        fs::create_dir(&near).unwrap();
        Policy::isolated(&near, &scratch, None, Some(&home), &[]).unwrap();
    }

    #[test]
    fn every_tool_folder_is_also_hidden() {
        for name in TOOL_STATE {
            assert!(crate::HIDDEN_IN_HOME.contains(name), "{name}");
        }
    }
}
