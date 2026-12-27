//! Run only with a configured backend. A missing sandbox fails the check.
use runward::{Containment, Error, Launch, Policy};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process,
};

fn helper() -> Result<PathBuf, Error> {
    env::current_exe().map_err(Error::Io)
}

fn main() {
    if let Some(code) = runward::helper_entry() {
        process::exit(code);
    }
    println!("Compiled backend: {:?}", runward::Backend::current());
    #[cfg(windows)]
    {
        let p = mxc_sdk::v1::probe(None).unwrap_or_else(|error| {
            eprintln!("MXC probe failed: {error:?}");
            process::exit(125);
        });
        println!(
            "MXC tier available={} denied_paths={} loopback_proxy={}",
            p.tier.is_some(),
            p.probes.base_container_supports_deny_paths,
            p.probes.base_container_supports_identityless_loopback_proxy
        );
        if p.tier.is_none() || !p.probes.base_container_supports_deny_paths {
            eprintln!("Native Windows verification blocked: MXC PSEC with denied paths required.");
            process::exit(125);
        }
    }
    #[cfg(windows)]
    if let Some(seconds) =
        env::args().find_map(|a| a.strip_prefix("--lifecycle=").map(str::to_owned))
    {
        check_lifecycle(seconds.parse().unwrap());
    }
    #[cfg(windows)]
    if env::args().any(|arg| arg == "--external-https") {
        for direct in [false, true] {
            check_https(direct);
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if let Some(value) = env::args().find_map(|a| a.strip_prefix("--soak=").map(str::to_owned))
        {
            match value.parse::<u64>() {
                Ok(seconds @ 1..=86400) => soak(seconds),
                _ => {
                    eprintln!("--soak requires 1 to 86400 seconds");
                    process::exit(2);
                }
            }
            return;
        }
    }
    #[cfg(target_os = "linux")]
    {
        for grant in [false, true] {
            check(grant, false, None);
            check(grant, true, None);
        }
        check_from_tmp();
        check_loopback();
        check_loader_environment();
        check_links();
    }
    #[cfg(windows)]
    for direct in [false, true] {
        check_windows_io(direct);
    }
    #[cfg(windows)]
    for proxy in [false, true] {
        for direct in [false, true] {
            check(proxy, direct);
        }
    }
    #[cfg(target_os = "macos")]
    {
        check(false, None);
        check(true, None);
        check_links();
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    check(false);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn soak(seconds: u64) {
    use std::{
        thread,
        time::{Duration, Instant},
    };
    let duration = Duration::from_secs(seconds);
    let start = Instant::now();
    let barrier = std::sync::Barrier::new(8);
    let barrier = &barrier;
    thread::scope(|scope| {
        for lane in [false, true] {
            for direct in [false, true] {
                let run = move |duration| {
                    #[cfg(target_os = "linux")]
                    check(lane, direct, Some(duration));
                    #[cfg(target_os = "macos")]
                    check(direct, Some(duration));
                };
                scope.spawn(move || {
                    barrier.wait();
                    run(seconds);
                });
                scope.spawn(move || {
                    barrier.wait();
                    let since = Instant::now();
                    let mut runs = 0;
                    while since.elapsed() < duration {
                        run(0);
                        runs += 1;
                    }
                    println!("Completed {runs} short runs (lane={lane}, direct={direct})");
                });
            }
        }
    });
    println!(
        "Four long runs and four concurrent launch loops passed in {:?}",
        start.elapsed()
    );
}

fn check(
    #[cfg(any(target_os = "linux", windows))] grant: bool,
    direct: bool,
    #[cfg(any(target_os = "linux", target_os = "macos"))] hold: Option<u64>,
) {
    #[cfg(target_os = "linux")]
    let dir = tempfile::tempdir_in(env::var_os("HOME").expect("HOME must be set")).unwrap();
    #[cfg(not(target_os = "linux"))]
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let work = root.join("work");
    let state = root.join("state");
    let scratch = root.join("scratch");
    for path in [&work, &state, &scratch] {
        fs::create_dir(path).unwrap();
    }
    fs::write(state.join("fixture"), b"private").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(state.join("fixture"), work.join("escape-link")).unwrap();
    let mode = if cfg!(windows) {
        Containment::ContainedHosts
    } else {
        Containment::Contained
    };
    #[cfg(target_os = "linux")]
    let home = {
        fs::write(root.join(".netrc"), b"synthetic").unwrap();
        fs::write(root.join("secret.txt"), b"closed-home").unwrap();
        let cargo_dir = root.join(".cargo");
        fs::create_dir(&cargo_dir).unwrap();
        fs::write(cargo_dir.join("allowed.txt"), b"toolchain-ok").unwrap();
        fs::write(cargo_dir.join("credentials.toml"), b"secret-token").unwrap();
        // Confirm the host permits the operation the worker expects to fail.
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        Some(root.as_path())
    };
    #[cfg(target_os = "macos")]
    let (home, _host_sock, _local_sock, denied_loopback) = {
        use std::os::unix::net::UnixListener;
        fs::write(root.join("secret.txt"), b"closed-home").unwrap();
        let cargo_dir = root.join(".cargo");
        fs::create_dir(&cargo_dir).unwrap();
        fs::write(cargo_dir.join("allowed.txt"), b"toolchain-ok").unwrap();
        fs::write(cargo_dir.join("credentials.toml"), b"secret-token").unwrap();
        let bind = |path: PathBuf| {
            UnixListener::bind(&path).unwrap_or_else(|error| {
                panic!(
                    "Native verification blocked before launch. Cannot bind the host fixture {} ({error}). Run on a host that permits local Unix sockets.",
                    path.display()
                );
            })
        };
        let host_sock = bind(root.join("host.sock"));
        let local_sock = bind(scratch.join("local.sock"));
        let denied_loopback = listener();
        (Some(root.as_path()), host_sock, local_sock, denied_loopback)
    };
    #[cfg(windows)]
    let (home, denied) = {
        fs::write(root.join(".netrc"), b"synthetic").unwrap();
        // The real credential is inside a writable grant.
        fs::write(work.join("credentials.toml"), b"synthetic").unwrap();
        assert!(
            process::Command::new("cmd.exe")
                .current_dir(dir.path())
                .args(["/d", "/c", "mklink", "/J", ".cargo", "work"])
                .status()
                .unwrap()
                .success()
        );
        let denied = listener();
        (Some(root.as_path()), denied)
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let home = None;
    #[cfg(target_os = "linux")]
    let host_shm = tempfile::tempdir_in("/dev/shm").unwrap();
    #[cfg(target_os = "linux")]
    fs::write(host_shm.path().join("marker"), b"host").unwrap();
    #[cfg(target_os = "linux")]
    let (control, denied) = (listener(), listener());
    #[cfg(target_os = "linux")]
    let ports = if grant {
        vec![control.local_addr().unwrap().port()]
    } else {
        vec![]
    };
    #[cfg(not(target_os = "linux"))]
    let ports = vec![];
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut policy = Policy::for_run(mode, &work, &scratch, &state, home, ports).unwrap();
    #[cfg(target_os = "macos")]
    if let Some(real_home) = env::var_os("HOME") {
        let real_home = fs::canonicalize(real_home).unwrap();
        if !policy.closed.contains(&real_home) {
            policy.closed.push(real_home);
        }
    }
    #[cfg(target_os = "linux")]
    let vars = {
        let mut vars = environment(&scratch);
        vars.push(("HOLD_SECONDS".into(), hold.unwrap_or_default().to_string()));
        vars.push(("HOST_SHM".into(), host_shm.path().to_str().unwrap().into()));
        // Verify both launch paths override conflicting host inputs.
        vars.push(("TMPDIR".into(), "/unused".into()));
        vars.push(("RES_OPTIONS".into(), "unused".into()));
        vars.push((
            "CONTROL_ADDR".into(),
            control.local_addr().unwrap().to_string(),
        ));
        vars.push((
            "DENIED_ADDR".into(),
            denied.local_addr().unwrap().to_string(),
        ));
        vars.push(("GRANTED".into(), grant.to_string()));
        if Path::new("/etc/resolv.conf").is_file() {
            vars.push(("CHECK_RESOLV_CONF".into(), "1".into()));
        }
        vars
    };
    // A host process of the same user that the workload tries to signal.
    #[cfg(target_os = "macos")]
    let lifetime = (hold.unwrap_or_default() + 120).to_string();
    #[cfg(target_os = "macos")]
    let mut victim = Running(
        process::Command::new("/bin/sleep")
            .arg(&lifetime)
            .spawn()
            .unwrap(),
    );
    // A terminal of the same user that the workload tries to read. `script` keeps a
    // pseudo-terminal open, as another Terminal window would.
    #[cfg(target_os = "macos")]
    let _terminal = Running(
        process::Command::new("/usr/bin/script")
            .args(["-q", "/dev/null", "/bin/sleep", &lifetime])
            .stdin(process::Stdio::piped())
            .stdout(process::Stdio::null())
            .stderr(process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    #[cfg(target_os = "macos")]
    std::thread::sleep(std::time::Duration::from_millis(200));
    #[cfg(target_os = "macos")]
    let vars = {
        let mut vars = environment(&scratch);
        vars.push(("TMPDIR".into(), "/unused".into()));
        vars.push((
            "HOST_SOCK".into(),
            root.join("host.sock").display().to_string(),
        ));
        vars.push((
            "LOCAL_SOCK".into(),
            scratch.join("local.sock").display().to_string(),
        ));
        vars.push(("HOLD_SECONDS".into(), hold.unwrap_or_default().to_string()));
        vars.push(("VICTIM_PID".into(), victim.0.id().to_string()));
        vars.extend(tool_cache(&scratch));
        vars.push((
            "ESCAPE_MARKER".into(),
            root.join("escaped").display().to_string(),
        ));
        vars.push((
            "DENIED_LOOPBACK_ADDR".into(),
            denied_loopback.local_addr().unwrap().to_string(),
        ));
        vars
    };
    #[cfg(windows)]
    let vars = {
        let mut vars = environment(&scratch);
        if grant {
            policy.model_hosts = Some(vec!["127.0.0.1".into()]);
            vars.push((
                "PROBE_PORT".into(),
                denied.local_addr().unwrap().port().to_string(),
            ));
        }
        // Verify both launch paths override conflicting host temporary paths.
        vars.push(("TEMP".into(), r"C:\unused".into()));
        vars.push(("TMP".into(), r"C:\unused".into()));
        vars.push(("TMPDIR".into(), r"C:\unused".into()));
        vars.push(("LOCALAPPDATA".into(), r"C:\unused".into()));
        vars.push((
            "DENIED_ADDR".into(),
            denied.local_addr().unwrap().to_string(),
        ));
        vars
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let vars = environment(&scratch);
    let launch = Launch {
        program: helper()
            .unwrap()
            .with_file_name(format!("worker{}", env::consts::EXE_SUFFIX)),
        args: vec!["parent".into()],
        cwd: work.clone(),
        env: vars,
    };
    let started = std::time::Instant::now();
    #[cfg(windows)]
    let server = grant.then(|| {
        let listener = denied.try_clone().unwrap();
        std::thread::spawn(move || serve_probe(listener))
    });
    let status = if direct {
        use process::Stdio;
        runward::spawn_contained(
            &launch,
            &policy,
            helper,
            Stdio::inherit(),
            Stdio::inherit(),
            Stdio::inherit(),
        )
        .expect("contained spawn failed")
        .wait()
        .unwrap()
    } else {
        let wrapped = runward::contain(&launch, &policy, helper).unwrap_or_else(|error| {
            eprintln!("Cannot check enforcement ({error:?}). No workload was started.");
            if let Some((reason, remedy)) = runward::unavailable_reason(helper) {
                eprintln!("{reason} {remedy}");
            }
            process::exit(125);
        });
        wrapped.command().unwrap().status().unwrap()
    };
    let elapsed = started.elapsed();
    assert!(status.success(), "native workload failed: {status}");
    for name in ["parent", "child"] {
        assert!(work.join(name).is_file());
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        assert!(scratch.join("tmp").join(name).is_file());
        assert!(!root.join(format!("outside-{name}")).try_exists().unwrap());
    }
    assert_eq!(fs::read(state.join("fixture")).unwrap(), b"private");
    #[cfg(windows)]
    {
        if let Some(server) = server {
            server.join().unwrap();
            println!(
                "Verified allowed and denied proxy hosts for parent and child (direct={direct})"
            );
        }
        assert_eq!(fs::read(root.join(".netrc")).unwrap(), b"synthetic");
        assert_eq!(
            denied.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        println!(
            "Verified Windows MXC home credential hiding, temp override and direct TCP denial (direct={direct}, proxy={grant})"
        );
    }
    #[cfg(target_os = "linux")]
    {
        assert_eq!(fs::read(root.join(".netrc")).unwrap(), b"synthetic");
        assert_eq!(fs::read(host_shm.path().join("marker")).unwrap(), b"host");
        assert_eq!(fs::read_dir(host_shm.path()).unwrap().count(), 1);
        assert_eq!(
            fs::read(root.join(".cargo/allowed.txt")).unwrap(),
            b"toolchain-ok"
        );
        assert_eq!(
            fs::read(root.join(".cargo/credentials.toml")).unwrap(),
            b"secret-token"
        );
        // Both generations must have connected when granted. No other
        // connections should be queued after the host checks were drained.
        if grant {
            for _ in 0..2 {
                control.accept().unwrap();
            }
        }
        for socket in [control, denied] {
            assert_eq!(
                socket.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
        if hold == Some(0) {
            return;
        }
        if hold.is_some() {
            assert!(elapsed >= std::time::Duration::from_secs(hold.unwrap_or_default()));
            assert_eq!(fs::read(work.join("heartbeat")).unwrap(), b"alive");
        }
        println!("Verified TCP destinations for parent and child (grant={grant}, direct={direct})");
    }
    #[cfg(target_os = "macos")]
    {
        assert!(elapsed >= std::time::Duration::from_secs(hold.unwrap_or_default()));
        if let Some(real_home) = env::var_os("HOME") {
            let probe_plist =
                PathBuf::from(real_home).join("Library/Preferences/runward.native.probe.plist");
            assert!(
                !probe_plist.exists(),
                "sandboxed defaults write must not persist to host preferences"
            );
        }
        assert!(
            victim.0.try_wait().unwrap().is_none(),
            "a contained process killed a host process"
        );
        // A launched app runs asynchronously, so give a successful escape time to show.
        std::thread::sleep(std::time::Duration::from_millis(500));
        for name in ["parent", "child"] {
            assert!(
                !root.join(format!("escaped-{name}")).try_exists().unwrap(),
                "an application bundle launched from the sandbox ran outside it"
            );
        }
        assert_eq!(
            denied_loopback.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "offline macOS sandbox connected to a host loopback TCP listener"
        );
        println!(
            "Verified macOS Seatbelt home closure, credential hiding, preference/keychain denial, symlink escape denial, Unix socket policy, offline TCP/localhost/UDP denial, host signal denial, app launch denial and terminal read denial (direct={direct})"
        );
    }
    println!(
        "Verified workspace writes, outside write denial and private read denial for parent and child (direct={direct}, launch through exit={elapsed:?})"
    );
}

fn environment(scratch: &Path) -> Vec<(String, String)> {
    let mut vars = vec![("HOME".into(), scratch.display().to_string())];
    if cfg!(windows) {
        for key in ["SystemRoot", "WINDIR"] {
            vars.push((key.into(), env::var(key).unwrap()));
        }
    }
    vars
}

/// A host process that ends with the check, even when the check fails.
#[cfg(target_os = "macos")]
struct Running(process::Child);

#[cfg(target_os = "macos")]
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Where Apple's command line shims keep their lookup cache, filled by running one here. Entries
/// depend on `HOME`, so use the workload's.
#[cfg(target_os = "macos")]
fn tool_cache(scratch: &Path) -> [(String, String); 2] {
    let run = |program: &str, argument: &str| {
        process::Command::new(program)
            .arg(argument)
            .env_clear()
            .envs(environment(scratch))
            .output()
            .unwrap()
    };
    let filled = run("/usr/bin/git", "--version").status.success();
    let folder = run("/usr/bin/getconf", "DARWIN_USER_TEMP_DIR").stdout;
    let folder = String::from_utf8(folder).unwrap();
    let cache = Path::new(folder.trim()).join("xcrun_db");
    let exists = u8::from(filled && cache.is_file());
    [
        ("TOOL_CACHE".into(), cache.display().to_string()),
        ("TOOL_CACHE_EXISTS".into(), exists.to_string()),
    ]
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn listener() -> std::net::TcpListener {
    use std::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    assert_ne!(addr.port(), 53, "port 53 is always permitted");
    let _client = TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(2)).unwrap();
    listener.accept().unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

#[cfg(target_os = "linux")]
fn check_from_tmp() {
    use process::Stdio;
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let root = dir.path().canonicalize().unwrap();
    let bin_dir = root.join("bin");
    let work = root.join("work");
    let state = root.join("state");
    let scratch = root.join("scratch");
    for path in [&bin_dir, &work, &state, &scratch] {
        fs::create_dir(path).unwrap();
    }
    let worker_src = helper()
        .unwrap()
        .with_file_name(format!("worker{}", env::consts::EXE_SUFFIX));
    let worker_dst = bin_dir.join(format!("worker{}", env::consts::EXE_SUFFIX));
    fs::copy(&worker_src, &worker_dst).unwrap();
    let policy = Policy::for_run(
        Containment::Contained,
        &work,
        &scratch,
        &state,
        None,
        vec![],
    )
    .unwrap();
    let launch = Launch {
        program: worker_dst,
        args: vec!["tmp-smoke".into()],
        cwd: work,
        env: environment(&scratch),
    };
    let status = runward::spawn_contained(
        &launch,
        &policy,
        helper,
        Stdio::inherit(),
        Stdio::inherit(),
        Stdio::inherit(),
    )
    .expect("contained spawn from /tmp failed")
    .wait()
    .unwrap();
    assert!(status.success(), "tmp-smoke workload failed: {status}");
    println!("Verified Linux program launch from under /tmp, /dev/shm, and /dev/pts");
}

/// Start the worker through both launch paths and return its output.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn outputs(launch: &Launch, policy: &Policy) -> [process::Output; 2] {
    use process::Stdio;
    let null = Stdio::null;
    let child = runward::spawn_contained(
        launch,
        policy,
        helper,
        null(),
        Stdio::piped(),
        Stdio::piped(),
    );
    let mut deferred = runward::contain(launch, policy, helper)
        .and_then(|wrapped| wrapped.command())
        .unwrap();
    [
        child.unwrap().wait_with_output().unwrap(),
        deferred.stdin(null()).output().unwrap(),
    ]
}

/// A home folder arranged by a dotfile manager or spread over disks: a toolchain, a credential and
/// the program itself are links. Secrets stay hidden under every name and the program still starts.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_links() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir_in(env::var_os("HOME").expect("HOME must be set")).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let (home, disk) = (root.join("home"), root.join("disk"));
    let (work, scratch, state) = (home.join("work"), home.join("scratch"), home.join("state"));
    let (bin, nuget) = (home.join("bin"), home.join(".nuget/NuGet"));
    for path in [&disk, &work, &scratch, &state, &bin, &nuget] {
        fs::create_dir_all(path).unwrap();
    }
    for name in ["credentials.toml", "NuGet.Config", "npmrc"] {
        fs::write(disk.join(name), b"secret-token").unwrap();
    }
    fs::write(disk.join("allowed.txt"), b"toolchain-ok").unwrap();
    fs::write(home.join("dotfile"), b"secret-token").unwrap();
    symlink(&disk, home.join(".cargo")).unwrap();
    symlink(home.join("dotfile"), disk.join("config.toml")).unwrap();
    symlink(disk.join("NuGet.Config"), nuget.join("NuGet.Config")).unwrap();
    symlink(disk.join("npmrc"), home.join(".npmrc")).unwrap();
    symlink("/dev/null", home.join(".bash_history")).unwrap();
    // A file where the policy names a folder.
    fs::write(home.join(".m2"), b"").unwrap();
    // Credentials of tools whose folders are reopened.
    for name in [
        ".gradle/develocity/keys.properties",
        ".nuget/config/corp.config",
    ] {
        fs::create_dir_all(home.join(name).parent().unwrap()).unwrap();
        fs::write(home.join(name), b"secret-token").unwrap();
    }
    // Toolchains kept elsewhere in the closed home, one of them beside a linked credential.
    let shared = home.join("dotfiles/shared");
    fs::create_dir_all(&shared).unwrap();
    fs::write(shared.join("allowed.txt"), b"toolchain-ok").unwrap();
    fs::write(shared.join("netrc"), b"secret-token").unwrap();
    fs::write(home.join("dotfiles/private"), b"secret-token").unwrap();
    symlink(&shared, home.join(".volta")).unwrap();
    symlink(shared.join("netrc"), home.join(".netrc")).unwrap();
    // A link to the whole home folder must not reopen it.
    symlink(&home, home.join(".deno")).unwrap();
    // A place the host hides itself, named by a link.
    fs::write(disk.join("host"), b"secret-token").unwrap();
    symlink(disk.join("host"), root.join("host-link")).unwrap();
    let program = bin.join("tool");
    symlink(helper().unwrap().with_file_name("worker"), &program).unwrap();
    let mode = Containment::Contained;
    let mut policy = Policy::for_run(mode, &work, &scratch, &state, Some(&home), vec![]).unwrap();
    policy.hidden.push(root.join("host-link"));
    let launch = Launch {
        program,
        args: vec!["links".into()],
        cwd: work,
        env: environment(&scratch),
    };
    for output in outputs(&launch, &policy) {
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{}: {errors}", output.status);
    }
    println!("Verified credentials behind links stay hidden and a linked program starts");
}

/// The dynamic loader names every preload it cannot open, once per program. Only the workload may
/// honour one: earlier programs run outside the sandbox and would load code from the workspace.
#[cfg(target_os = "linux")]
fn check_loader_environment() {
    let dir = tempfile::tempdir_in(env::var_os("HOME").expect("HOME must be set")).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let mode = Containment::Contained;
    let policy = Policy::for_run(mode, &root, &root, &root, None, vec![]).unwrap();
    let mut vars = environment(&root);
    let preload = root.join("absent.so").display().to_string();
    vars.push(("LD_PRELOAD".into(), preload.clone()));
    let launch = Launch {
        program: helper().unwrap().with_file_name("worker"),
        args: vec!["loader".into(), preload.clone()],
        cwd: root,
        env: vars,
    };
    for output in outputs(&launch, &policy) {
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{}: {errors}", output.status);
        let loads = errors.matches(&preload).count();
        assert_eq!(loads, 1, "only the workload may load it: {errors}");
    }
    println!("Verified loader variables reach only the contained workload");
}

#[cfg(target_os = "linux")]
fn check_loopback() {
    use std::{io::Write, os::unix::net::UnixListener, thread};

    let dir = tempfile::tempdir_in(env::var_os("HOME").expect("HOME must be set")).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let work = root.join("work");
    let state = root.join("state");
    let scratch = root.join("scratch");
    let relay_dir = root.join("relay");
    for path in [&work, &state, &scratch, &relay_dir] {
        fs::create_dir(path).unwrap();
    }
    let socket_path = relay_dir.join("relay.sock");
    let server = UnixListener::bind(&socket_path).unwrap();
    let ipv6 = std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).is_ok();
    let expected_connections = if ipv6 { 4 } else { 2 };
    let server_thread = thread::spawn(move || {
        for _ in 0..expected_connections {
            let (mut stream, _) = server.accept().unwrap();
            stream.write_all(b"pong").unwrap();
        }
    });
    let relay_port: u16 = 18943;
    let policy = Policy::for_run(
        Containment::Contained,
        &work,
        &scratch,
        &state,
        Some(root.as_path()),
        vec![relay_port],
    )
    .unwrap();
    let mut vars = environment(&scratch);
    vars.push(("LOOPBACK_PORT".into(), relay_port.to_string()));
    vars.push(("LOOPBACK_IPV6".into(), ipv6.to_string()));
    let launch = Launch {
        program: helper()
            .unwrap()
            .with_file_name(format!("worker{}", env::consts::EXE_SUFFIX)),
        args: vec!["loopback-parent".into()],
        cwd: work,
        env: vars,
    };
    let wrapped = runward::contain_loopback(&launch, &policy, helper, &socket_path)
        .expect("contain_loopback failed");
    let status = wrapped.command().unwrap().status().unwrap();
    assert!(status.success(), "loopback workload failed: {status}");
    server_thread.join().unwrap();
    println!(
        "Verified Linux contain_loopback relay (ipv6={ipv6}), fixed-port denial and socket restrictions"
    );
}

#[cfg(windows)]
fn serve_probe(listener: std::net::TcpListener) {
    use std::io::{BufRead, BufReader, ErrorKind, Write};
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(20);
    for name in ["parent", "child"] {
        let mut conn = loop {
            match listener.accept() {
                Ok((conn, _)) => break conn,
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("proxy fixture: {e}"),
            }
        };
        conn.set_nonblocking(false).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        let mut lines = BufReader::new(&conn).lines();
        assert_eq!(
            lines.next().unwrap().unwrap(),
            format!("GET /{name} HTTP/1.1")
        );
        while !lines.next().unwrap().unwrap().is_empty() {}
        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    }
}

#[cfg(windows)]
fn windows_fixture() -> (tempfile::TempDir, PathBuf, PathBuf, Policy) {
    let dir = tempfile::Builder::new()
        .prefix("runward test ")
        .tempdir()
        .unwrap();
    let root = dir.path().canonicalize().unwrap();
    let work = root.join("work");
    let scratch = root.join("scratch");
    let state = root.join("state");
    for path in [&work, &scratch, &state] {
        fs::create_dir(path).unwrap();
    }
    let policy = Policy::for_run(
        Containment::ContainedHosts,
        &work,
        &scratch,
        &state,
        Some(&root),
        vec![],
    )
    .unwrap();
    (dir, work, scratch, policy)
}

#[cfg(windows)]
fn check_https(direct: bool) {
    use process::Stdio;
    let (_dir, work, scratch, mut policy) = windows_fixture();
    policy.model_hosts = Some(vec!["example.com".into()]);
    for (host, expected) in [("example.org", "403 000"), ("example.com", "200 200")] {
        let launch = Launch {
            program: PathBuf::from(env::var_os("SystemRoot").unwrap()).join("System32/curl.exe"),
            args: [
                "-q",
                "--silent",
                "--show-error",
                "--head",
                "--max-time",
                "20",
                "--variable",
                "%TEMP",
                "--expand-output",
                r"{{TEMP}}\headers.txt",
                "--write-out",
                "%{http_connect} %{response_code}",
                &format!("https://{host}/"),
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            cwd: work.clone(),
            env: environment(&scratch),
        };
        let out = if direct {
            runward::spawn_contained(
                &launch,
                &policy,
                helper,
                Stdio::null(),
                Stdio::piped(),
                Stdio::piped(),
            )
            .unwrap()
            .wait_with_output()
            .unwrap()
        } else {
            runward::contain(&launch, &policy, helper)
                .unwrap()
                .command()
                .unwrap()
                .output()
                .unwrap()
        };
        let result = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            result.trim(),
            expected,
            "{host} {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.success(), host == "example.com");
        if out.status.success() {
            let headers = fs::read(policy.temporary.join("headers.txt")).unwrap();
            assert!(
                headers.starts_with(b"HTTP/"),
                "curl did not save headers in TEMP"
            );
        }
        println!("Verified {host} CONNECT and HTTPS response codes {result} (direct={direct})");
    }
}

#[cfg(windows)]
fn check_windows_io(direct: bool) {
    use process::Stdio;
    use std::io::Write;
    let (_dir, work, scratch, policy) = windows_fixture();
    let launch = Launch {
        program: helper().unwrap().with_file_name("worker.exe"),
        args: [
            "io-check",
            "",
            "two words",
            "a\"b",
            r"end slash\",
            "日本語",
            "&echo",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        cwd: work,
        env: environment(&scratch),
    };
    let start = || {
        if direct {
            runward::spawn_contained(
                &launch,
                &policy,
                helper,
                Stdio::piped(),
                Stdio::piped(),
                Stdio::piped(),
            )
            .unwrap()
        } else {
            runward::contain(&launch, &policy, helper)
                .unwrap()
                .command()
                .unwrap()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        }
    };
    // Simulate a temp directory removed between policy creation and launch.
    fs::remove_dir(&policy.temporary).unwrap();
    let mut child = start();
    let bytes = b"binary\0data\r\n\xff";
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(37),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, bytes);
    assert_eq!(out.stderr, b"worker stderr");
    // Empty directory also proves the launcher was removed on a workload failure.
    fs::remove_dir(&policy.temporary).unwrap();
    fs::write(&policy.temporary, b"keep").unwrap();
    let refused = start().wait_with_output().unwrap();
    assert_eq!(refused.status.code(), Some(125));
    assert_eq!(fs::read(&policy.temporary).unwrap(), b"keep");
    println!(
        "Verified argument and stream round trips, exit status, cleanup and invalid TEMP refusal (direct={direct})"
    );
}

#[cfg(windows)]
fn check_lifecycle(seconds: u64) {
    use std::{
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };
    assert!((2..=86400).contains(&seconds));
    let fixtures = (0..4).map(|_| windows_fixture()).collect::<Vec<_>>();
    for (_, work, _, _) in &fixtures {
        fs::write(work.join("private"), b"peer").unwrap();
    }
    // Reap already-started wrappers if a later spawn or assertion fails.
    struct Active(Vec<process::Child>);
    impl Drop for Active {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let mut active = Active(Vec::new());
    let runs = &mut active.0;
    for (i, (_, work, scratch, policy)) in fixtures.iter().enumerate() {
        let mut vars = environment(scratch);
        vars.push(("MAX_SECONDS".into(), (seconds + 60).to_string()));
        vars.push((
            "PEER_FILE".into(),
            fixtures[(i + 1) % 4]
                .1
                .join("private")
                .display()
                .to_string(),
        ));
        let launch = Launch {
            program: helper().unwrap().with_file_name("worker.exe"),
            args: vec!["lifecycle".into()],
            cwd: work.clone(),
            env: vars,
        };
        let proc = if i % 2 == 0 {
            runward::contain(&launch, policy, helper)
                .unwrap()
                .command()
                .unwrap()
                .stdin(Stdio::null())
                .spawn()
                .unwrap()
        } else {
            runward::spawn_contained(
                &launch,
                policy,
                helper,
                Stdio::null(),
                Stdio::inherit(),
                Stdio::inherit(),
            )
            .unwrap()
        };
        runs.push(proc);
    }
    let ticks = |i: usize| {
        ["parent", "child"]
            .map(|name| fs::metadata(fixtures[i].1.join(name)).map_or(0, |m| m.len()))
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while !(0..4).all(|i| ticks(i).iter().all(|&n| n >= 3)) {
        assert!(
            runs.iter_mut().all(|p| p.try_wait().unwrap().is_none()),
            "early workload exit"
        );
        assert!(Instant::now() < deadline, "workloads not ready");
        thread::sleep(Duration::from_millis(100));
    }
    println!("Four concurrent sandboxes and their children are active");
    for (i, run) in runs.iter_mut().enumerate().take(2) {
        for name in ["parent", "child"] {
            let path = fixtures[i].1.join(name);
            assert_eq!(
                fs::remove_file(path).unwrap_err().raw_os_error(),
                Some(32),
                "expected a sharing violation while the worker is live"
            );
        }
        run.kill().unwrap();
        assert!(!run.wait().unwrap().success());
        let deadline = Instant::now() + Duration::from_secs(10);
        for name in ["parent", "child"] {
            let path = fixtures[i].1.join(name);
            while let Err(e) = fs::remove_file(&path) {
                assert!(Instant::now() < deadline, "descendant file still open: {e}");
                thread::sleep(Duration::from_millis(100));
            }
        }
        println!(
            "Cancelled wrapper and verified parent/child handle release (direct={})",
            i == 1
        );
    }
    let start = Instant::now();
    let mut previous = [ticks(2), ticks(3)];
    while start.elapsed() < Duration::from_secs(seconds) {
        thread::sleep(Duration::from_secs(1));
        for i in 2..4 {
            assert!(runs[i].try_wait().unwrap().is_none());
            let now = ticks(i);
            assert!(
                now[0] > previous[i - 2][0] && now[1] > previous[i - 2][1],
                "workload stalled"
            );
            previous[i - 2] = now;
        }
    }
    for (_, work, _, _) in &fixtures[2..] {
        fs::write(work.join("finish"), b"").unwrap();
    }
    for run in &mut runs[2..] {
        assert!(run.wait().unwrap().success());
    }
    for (i, (dir, work, _, policy)) in fixtures.into_iter().enumerate() {
        for name in ["parent", "child"] {
            assert!(
                !work
                    .join(format!("../outside-{name}"))
                    .try_exists()
                    .unwrap()
            );
            assert!(policy.temporary.join(name).metadata().unwrap().len() >= 3);
        }
        let leftovers = fs::read_dir(&policy.temporary)
            .unwrap()
            .map(Result::unwrap)
            .filter(|f| f.path().extension().is_some_and(|s| s == "exe"))
            .count();
        if i >= 2 {
            assert_eq!(leftovers, 0);
        }
        println!("Run {i}: {leftovers} launcher files before host cleanup");
        dir.close().unwrap();
    }
    println!("Verified {seconds}s of continuous parent/child work and host cleanup");
}
