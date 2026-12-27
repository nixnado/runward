//! Windows execution through native ProcessContainer. No shell or backend fallback.
use super::proxy::{Proxy, valid_host};
use super::{Error, Launch, Policy, WRAPPER_ARGUMENT};
use mxc_sdk::v1::{
    self, ContainerRequest, Containment, FilesystemPolicy, NetworkPolicy, UiPolicy, WaitResult,
};
use mxc_sdk::v1::{NetworkAction, NetworkEgressPolicy, NetworkIngressPolicy, NetworkRuntimeConfig};
use std::{
    ffi::{OsStr, OsString},
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    thread,
};

pub(super) const LAUNCHER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/runward-launch.exe"));

pub(super) fn available() -> bool {
    static AVAILABLE: AtomicBool = AtomicBool::new(false);
    if AVAILABLE.load(Ordering::Relaxed) {
        return true;
    }
    let ok = v1::probe(None)
        .is_ok_and(|p| p.tier.is_some() && p.probes.base_container_supports_deny_paths);
    if ok {
        AVAILABLE.store(true, Ordering::Relaxed);
    }
    ok
}

pub(super) fn validate(policy: &Policy) -> Result<(), Error> {
    policy.validate_temporary()?;
    path(&policy.temporary)?;
    // Every read outside a grant is refused already, so there is nothing to close.
    if !policy.closed.is_empty() || policy.local_services {
        return Err(Error::Unavailable);
    }
    for directory in policy.writable.iter().chain(&policy.open) {
        path(directory)?;
    }
    for hidden in &policy.hidden {
        path(hidden)?;
    }
    crate::validate_ports(&policy.ports, false)?;
    match (&policy.model_hosts, policy.network_open) {
        (None, true) => Ok(()),
        (Some(hosts), false) if hosts.iter().all(|h| valid_host(h)) => Ok(()),
        (Some(_), false) => Err(Error::InvalidNetwork),
        _ => Err(Error::Unavailable),
    }
}

fn network(policy: &Policy) -> Result<(NetworkPolicy, Option<Proxy>), Error> {
    validate(policy)?;
    let mut net = NetworkPolicy::default();
    if policy.network_open {
        net.egress = Some(NetworkEgressPolicy {
            default: Some(NetworkAction::Allow),
            ..Default::default()
        });
        net.ingress = Some(NetworkIngressPolicy {
            default: Some(NetworkAction::Allow),
            host_loopback: Some(NetworkAction::Allow),
        });
        return Ok((net, None));
    }
    let hosts = policy.model_hosts.as_deref().ok_or(Error::Unavailable)?;
    if hosts.is_empty() {
        return Ok((net, None));
    }
    if !v1::probe(None).is_ok_and(|p| p.probes.base_container_supports_identityless_loopback_proxy)
    {
        return Err(Error::Unavailable);
    }
    let proxy = Proxy::start(hosts)?;
    net.ingress = Some(NetworkIngressPolicy {
        default: Some(NetworkAction::Allow),
        host_loopback: Some(NetworkAction::Allow),
    });
    net.runtime_config = Some(NetworkRuntimeConfig {
        network_proxy: Some(proxy.url.clone()),
    });
    Ok((net, Some(proxy)))
}

pub(super) fn contain(
    launch: &Launch,
    policy: &Policy,
    helper: impl FnOnce() -> Result<PathBuf, Error>,
) -> Result<Launch, Error> {
    validate(policy)?;
    let _ = path(&launch.program)?;
    let _ = path(&launch.cwd)?;
    let temp = path(&policy.temporary)?;
    if !available() {
        return Err(Error::Unavailable);
    }
    let mut args = vec![
        WRAPPER_ARGUMENT.into(),
        serde_json::to_string(policy).map_err(|_| Error::InvalidPath)?,
        launch.program.to_str().ok_or(Error::InvalidPath)?.into(),
    ];
    args.extend(launch.args.iter().cloned());
    let mut env = launch.env.clone();
    for key in ["TEMP", "TMP", "TMPDIR", "LOCALAPPDATA"] {
        env.retain(|(name, _)| !name.eq_ignore_ascii_case(key));
        env.push((key.into(), temp.to_owned()));
    }
    Ok(Launch {
        program: helper()?,
        args,
        env,
        cwd: launch.cwd.clone(),
    })
}

pub(super) fn path(value: &Path) -> Result<&str, Error> {
    if !value.is_absolute() {
        return Err(Error::InvalidPath);
    }
    let text = value.to_str().ok_or(Error::InvalidPath)?;
    if text.chars().any(char::is_control) {
        return Err(Error::InvalidPath);
    }
    let drive = text.strip_prefix(r"\\?\").unwrap_or(text);
    let bytes = drive.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphabetic) || bytes.get(1..3) != Some(b":\\") {
        return Err(Error::InvalidPath);
    }
    let rest = &drive[3..];
    if !rest.is_empty()
        && rest.split(['\\', '/']).any(|seg| {
            seg.is_empty()
                || seg.ends_with(['.', ' '])
                || seg.contains([':', '*', '?', '"', '<', '>', '|'])
        })
    {
        return Err(Error::InvalidPath);
    }
    Ok(drive)
}

// CreateProcess takes one string. Double backslashes before quotes and the closing delimiter.
fn quote(value: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in value.chars() {
        if c == '\\' {
            slashes += 1;
            continue;
        }
        let n = if c == '"' { 2 * slashes + 1 } else { slashes };
        out.extend(std::iter::repeat_n('\\', n));
        out.push(c);
        slashes = 0;
    }
    out.extend(std::iter::repeat_n('\\', 2 * slashes));
    out.push('"');
    out
}

// A junction may put a credential inside a writable grant under another name.
fn deny_existing(fs: &mut FilesystemPolicy, hidden: &Path) -> Result<(), Error> {
    let real = match std::fs::canonicalize(hidden) {
        Ok(real) => real,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::Io(e)),
    };
    let original = path(hidden)?;
    let target = path(&real)?;
    fs.denied_paths.push(original.into());
    if target != original {
        fs.denied_paths.push(target.into());
    }
    Ok(())
}

fn request(
    policy: &Policy,
    program: &OsStr,
    args: Vec<OsString>,
    launcher: &Path,
) -> Result<ContainerRequest, Error> {
    validate(policy)?;
    let exe = crate::program::checked_executable(Path::new(program)).ok_or(Error::InvalidPath)?;
    let mut command = format!(
        "{} {} {}",
        quote(path(launcher)?),
        quote(path(&policy.temporary)?),
        quote(path(&exe)?)
    );
    for arg in args {
        command.push(' ');
        command.push_str(&quote(arg.to_str().ok_or(Error::InvalidPath)?));
    }
    let mut fs = FilesystemPolicy::default();
    for directory in &policy.writable {
        fs.readwrite_paths.push(path(directory)?.into());
    }
    for hidden in &policy.hidden {
        deny_existing(&mut fs, hidden)?;
    }
    fs.readonly_paths.push(path(&exe)?.into());
    for open in &policy.open {
        if open.try_exists().map_err(Error::Io)? {
            fs.readonly_paths.push(path(open)?.into());
        }
    }
    let env = std::env::vars_os()
        .map(|(k, v)| {
            Ok((
                k.into_string().map_err(|_| Error::InvalidPath)?,
                v.into_string().map_err(|_| Error::InvalidPath)?,
            ))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let mut req = ContainerRequest::new(command);
    req.containment = Containment::ProcessContainer(Default::default());
    req.filesystem = Some(fs);
    req.ui = Some(UiPolicy::default());
    req.working_directory = Some(path(&std::env::current_dir().map_err(Error::Io)?)?.into());
    req.environment = Some(env);
    req.inherit_default_environment = Some(false);
    Ok(req)
}

pub(super) fn execute(policy: &Policy, program: &OsStr, args: Vec<OsString>) -> Result<i32, Error> {
    use std::io::Write;
    validate(policy)?;
    crate::prepare_temporary(&policy.temporary)?;
    // A fresh file per launch keeps concurrent runs independent. Close the
    // writer before CreateProcess and retain the deletion guard through wait.
    let mut file = tempfile::Builder::new()
        .prefix("runward-")
        .suffix(".exe")
        .tempfile_in(&policy.temporary)
        .map_err(Error::Io)?;
    file.write_all(LAUNCHER).map_err(Error::Io)?;
    let launcher = file.into_temp_path();
    let mut req = request(policy, program, args, &launcher)?;
    let (net, _proxy) = network(policy)?;
    req.network = Some(net);
    let probe = v1::probe(Some(&req)).map_err(|_| Error::Unavailable)?;
    if probe.tier.is_none() || !probe.probes.base_container_supports_deny_paths {
        return Err(Error::Unavailable);
    }
    let mut child = v1::spawn(req, Default::default()).map_err(|_| Error::Unavailable)?;
    let mut input = child
        .take_stdin()
        .ok_or_else(|| Error::Io(io::Error::other("missing container stdin")))?;
    let mut output = child
        .take_stdout()
        .ok_or_else(|| Error::Io(io::Error::other("missing container stdout")))?;
    let mut errors = child
        .take_stderr()
        .ok_or_else(|| Error::Io(io::Error::other("missing container stderr")))?;
    // The wrapper exits with the child even if its caller keeps stdin open.
    thread::spawn(move || io::copy(&mut io::stdin(), &mut input));
    let stdout = thread::spawn(move || io::copy(&mut output, &mut io::stdout()));
    let stderr = thread::spawn(move || io::copy(&mut errors, &mut io::stderr()));
    let result = child
        .wait()
        .map_err(|err| Error::Io(io::Error::other(format!("container wait failed: {err}"))))?;
    for stream in [stdout, stderr] {
        stream
            .join()
            .map_err(|_| Error::Io(io::Error::other("container I/O thread panicked")))?
            .map_err(Error::Io)?;
    }
    match result {
        WaitResult::Exited(code) => Ok(code),
        _ => Err(Error::Unavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deny_paths_cover_junction_targets_and_skip_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let work = root.join("work");
        std::fs::create_dir(&work).unwrap();
        assert!(
            std::process::Command::new("cmd.exe")
                .current_dir(dir.path())
                .args(["/d", "/c", "mklink", "/J", "cargo", "work"])
                .status()
                .unwrap()
                .success()
        );
        let alias = root.join("cargo").join("credentials.toml");
        let real = work.join("credentials.toml");
        let mut fs = FilesystemPolicy::default();
        deny_existing(&mut fs, &alias).unwrap();
        assert!(fs.denied_paths.is_empty());
        std::fs::write(&real, b"fixture").unwrap();
        deny_existing(&mut fs, &alias).unwrap();
        assert_eq!(
            fs.denied_paths,
            [path(&alias).unwrap(), path(&real).unwrap()]
        );
        fs.denied_paths.clear();
        deny_existing(&mut fs, &real).unwrap();
        assert_eq!(fs.denied_paths.len(), 1);
    }

    #[test]
    fn quotes_empty_spaces_quotes_and_trailing_slashes() {
        assert_eq!(quote(""), "\"\"");
        assert_eq!(quote("a b"), "\"a b\"");
        assert_eq!(quote("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote("a\\"), "\"a\\\\\"");
    }

    #[test]
    fn host_access_requires_explicit_valid_hosts() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let mut p = Policy::for_run(
            super::super::Containment::ContainedHosts,
            dir,
            dir,
            dir,
            None,
            vec![],
        )
        .unwrap();
        assert!(network(&p).unwrap().1.is_none());
        p.model_hosts = Some(vec!["*.example.test".into()]);
        assert!(matches!(validate(&p), Err(Error::InvalidNetwork)));
        p.network_open = true;
        p.model_hosts = Some(vec!["model.example".into()]);
        assert!(matches!(validate(&p), Err(Error::Unavailable)));
        p.model_hosts = Some(vec![]);
        assert!(matches!(validate(&p), Err(Error::Unavailable)));
        p.network_open = false;
        p.model_hosts = None;
        assert!(matches!(validate(&p), Err(Error::Unavailable)));
    }

    #[test]
    fn opened_places_are_read_only_grants_and_nothing_can_be_closed() {
        let root = tempfile::tempdir().unwrap();
        let library = root.path().join("library");
        std::fs::create_dir(&library).unwrap();
        let mut policy = Policy::isolated(
            root.path(),
            root.path(),
            None,
            None,
            std::slice::from_ref(&library),
        )
        .unwrap();
        policy.open.push(root.path().join("absent"));
        let program = std::env::current_exe().unwrap();
        let request = request(&policy, program.as_os_str(), vec![], &program).unwrap();
        let files = request.filesystem.unwrap();
        let real = library.canonicalize().unwrap();
        let named = |list: &[String], path: &Path| {
            let name = super::path(path).unwrap();
            list.iter().any(|one| Path::new(one) == Path::new(name))
        };
        assert!(named(&files.readonly_paths, &real));
        assert!(!named(&files.readwrite_paths, &real));
        assert_eq!(files.readonly_paths.len(), 2, "the program and the library");
        for unsupported in [
            Policy {
                closed: vec![r"C:\Users".into()],
                ..policy.clone()
            },
            Policy {
                local_services: true,
                ..policy
            },
        ] {
            assert!(matches!(validate(&unsupported), Err(Error::Unavailable)));
        }
    }

    #[test]
    fn path_validation_accepts_unambiguous_local_paths() {
        assert_eq!(path(Path::new(r"C:\")).unwrap(), r"C:\");
        assert_eq!(path(Path::new(r"C:\work\dir")).unwrap(), r"C:\work\dir");
        assert_eq!(path(Path::new(r"\\?\C:\work\dir")).unwrap(), r"C:\work\dir");
        for valid in [
            r"C:\project files\日本語",
            r"C:\work\.config",
            r"C:\work\a.b",
            r"C:\work\user's files",
        ] {
            assert_eq!(path(Path::new(valid)).unwrap(), valid);
        }
        for bad in [
            r"relative\path",
            r"\root-relative",
            r"\\server\share\dir",
            r"\\?\UNC\server\share\dir",
            r"C:\work\file:stream",
            r"C:\work\alias.",
            r"C:\work\space ",
            r"C:\work\name?",
            r"C:\work\*.exe",
            r"C:\work\..\Windows",
            r"C:\work\.\dir",
            r"C:\work\dir\",
            r"C:\work\\dir",
            "C:\\work\\bad\ndir",
            "C:\\work\\bad\0dir",
            "C:\\work\\bad\rdir",
        ] {
            assert!(
                matches!(path(Path::new(bad)), Err(Error::InvalidPath)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn validate_rejects_unsafe_paths_across_policy_fields() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let base = Policy::for_run(
            super::super::Containment::ContainedHosts,
            dir,
            dir,
            dir,
            None,
            vec![],
        )
        .unwrap();

        for bad in [
            r"C:\work\file:stream",
            r"C:\work\alias.",
            r"C:\work\space ",
            r"relative\path",
            r"\\server\share\dir",
            "C:\\bad\npath",
            "C:\\bad\0path",
        ] {
            let mut p = base.clone();
            p.writable = vec![bad.into()];
            assert!(
                matches!(validate(&p), Err(Error::InvalidPath)),
                "writable {bad:?}"
            );

            let mut p = base.clone();
            p.hidden = vec![bad.into()];
            assert!(
                matches!(validate(&p), Err(Error::InvalidPath)),
                "hidden {bad:?}"
            );

            let mut p = base.clone();
            p.temporary = bad.into();
            assert!(
                matches!(validate(&p), Err(Error::InvalidPath)),
                "temporary {bad:?}"
            );
        }
    }
}
