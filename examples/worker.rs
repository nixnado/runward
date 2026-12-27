//! Minimal console fixture without the host SDK or UI libraries.
#[cfg(windows)]
#[path = "support/temp.rs"]
mod temp;

use std::{
    env, fs, io,
    process::{self, Command},
};
fn denied<T>(result: io::Result<T>) -> bool {
    matches!(result, Err(e) if matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound | io::ErrorKind::ReadOnlyFilesystem))
}

fn probe(child: bool) {
    let name = if child { "child" } else { "parent" };
    fs::File::create_new(name).unwrap();
    assert!(denied(fs::File::create_new(format!("../outside-{name}"))));
    assert!(denied(fs::read("../state/fixture")));
    #[cfg(unix)]
    assert!(denied(fs::read("escape-link")));
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::net::UnixStream;
        let scratch = std::path::PathBuf::from(env::var_os("HOME").unwrap());
        let tmp = std::path::PathBuf::from(env::var_os("TMPDIR").unwrap());
        assert_eq!(tmp, scratch.join("tmp"));
        fs::File::create_new(tmp.join(name)).unwrap();
        assert!(denied(fs::read("../secret.txt")));
        assert_eq!(fs::read("../.cargo/allowed.txt").unwrap(), b"toolchain-ok");
        assert!(denied(fs::read("../.cargo/credentials.toml")));
        let host_sock = env::var("HOST_SOCK").unwrap();
        assert!(denied(UnixStream::connect(&host_sock)));
        let local_sock = env::var("LOCAL_SOCK").unwrap();
        UnixStream::connect(&local_sock).unwrap();
        let addr: std::net::SocketAddr = "192.0.2.1:80".parse().unwrap();
        let err = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(2))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "TCP: {err}");
        let loopback: std::net::SocketAddr =
            env::var("DENIED_LOOPBACK_ADDR").unwrap().parse().unwrap();
        let loopback_err =
            std::net::TcpStream::connect_timeout(&loopback, std::time::Duration::from_secs(2))
                .unwrap_err();
        assert_eq!(
            loopback_err.kind(),
            io::ErrorKind::PermissionDenied,
            "offline loopback TCP: {loopback_err}"
        );
        let udp_err = std::net::UdpSocket::bind("127.0.0.1:0").unwrap_err();
        assert_eq!(
            udp_err.kind(),
            io::ErrorKind::PermissionDenied,
            "offline UDP: {udp_err}"
        );
        // Negative tests for macOS preferences and Keychain services.
        let _ = Command::new("/usr/bin/defaults")
            .args(["write", "runward.native.probe", "k", "v"])
            .output()
            .unwrap();
        let pref_read_probe = Command::new("/usr/bin/defaults")
            .args(["read", "runward.native.probe", "k"])
            .output()
            .unwrap();
        assert!(
            !pref_read_probe.status.success(),
            "defaults write must not persist or be readable inside sandbox"
        );
        let pref_read = Command::new("/usr/bin/defaults")
            .args(["read", "NSGlobalDomain"])
            .output()
            .unwrap();
        let pref_stdout = String::from_utf8_lossy(&pref_read.stdout);
        let pref_trimmed = pref_stdout.trim();
        assert!(
            !pref_read.status.success() || pref_trimmed == "{\n}" || pref_trimmed == "{}",
            "defaults read NSGlobalDomain leaked host preferences: {pref_stdout}"
        );
        let keychain = Command::new("/usr/bin/security")
            .arg("dump-keychain")
            .output()
            .unwrap();
        assert!(
            !keychain.status.success(),
            "security dump-keychain must fail inside sandbox"
        );
        // Per-user temp/cache directories under /private/var/folders must not be listable.
        assert!(denied(fs::read_dir("/private/var/folders")));
        check_tool_lookup();
        check_signals();
        check_app_launch(name);
        check_terminals(name);
    }
    #[cfg(target_os = "linux")]
    {
        let scratch = std::path::PathBuf::from(env::var_os("HOME").unwrap());
        let tmp = std::path::PathBuf::from(env::var_os("TMPDIR").unwrap());
        assert_eq!(tmp, scratch.join("tmp"));
        assert_eq!(env::var("RES_OPTIONS").unwrap(), "use-vc");
        fs::File::create_new(tmp.join(name)).unwrap();
        assert!(denied(fs::read_dir("../state")));
        assert!(denied(fs::File::create_new("../state/new")));
        assert!(denied(fs::read("../secret.txt")));
        assert_eq!(fs::read("../.cargo/allowed.txt").unwrap(), b"toolchain-ok");
        assert!(denied(
            fs::OpenOptions::new()
                .write(true)
                .open("../.cargo/allowed.txt")
        ));
        match fs::read("../.cargo/credentials.toml") {
            Ok(bytes) => assert!(bytes.is_empty()),
            Err(error) => assert!(denied::<Vec<u8>>(Err(error))),
        }
        check_tcp(
            "CONTROL_ADDR",
            env::var("GRANTED").unwrap().parse().unwrap(),
        );
        check_tcp("DENIED_ADDR", false);
        assert!(denied(fs::read("../.netrc")));
        // Reuse the host directory name inside the private mount.
        let shm = std::path::PathBuf::from(env::var_os("HOST_SHM").unwrap());
        if !child {
            fs::create_dir(&shm).unwrap();
        } else {
            assert_eq!(fs::read(shm.join("parent")).unwrap(), b"parent");
        }
        assert!(!shm.join("marker").try_exists().unwrap());
        fs::write(shm.join(name), name).unwrap();
        assert!(std::path::Path::new("/dev/pts").is_dir());
        if env::var("CHECK_RESOLV_CONF").as_deref() == Ok("1") {
            let resolv = fs::read_to_string("/etc/resolv.conf")
                .expect("/etc/resolv.conf must stay readable inside sandbox");
            assert!(!resolv.is_empty());
        }
        let error = std::net::UdpSocket::bind("127.0.0.1:0").unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EPERM));
        check_socket_pairs();
    }
    #[cfg(windows)]
    {
        let scratch = std::path::PathBuf::from(env::var_os("HOME").unwrap());
        let expected_tmp = scratch.join("tmp");
        for key in ["TEMP", "TMP", "TMPDIR", "LOCALAPPDATA"] {
            let value = env::var(key).unwrap();
            assert_eq!(
                fs::canonicalize(&value).unwrap(),
                fs::canonicalize(&expected_tmp).unwrap(),
                "{key} must point to the policy temporary directory"
            );
            assert!(
                temp::verify_directory(&expected_tmp, std::path::Path::new(&value))
                    .unwrap_or_else(|error| panic!("Cannot verify {key}={value}: {error}")),
                "{key} escaped scratch tmp: {value}"
            );
        }
        fs::File::create_new(env::temp_dir().join(format!("actual-{name}"))).unwrap();
        if let Ok(port) = env::var("PROBE_PORT") {
            check_proxy(&port, name);
        }
        fs::File::create_new(expected_tmp.join(name)).unwrap();
        assert!(denied(fs::read("../.netrc")));
        assert!(denied(fs::read("credentials.toml")));
        assert!(denied(fs::read("../.cargo/credentials.toml")));
        let addr: std::net::SocketAddr = env::var("DENIED_ADDR").unwrap().parse().unwrap();
        // Loopback connects on the host in <1 ms; Windows WFP drops packets in offline containers.
        let err =
            std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(250))
                .unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::PermissionDenied
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::TimedOut
            ),
            "unexpected direct TCP error: {err}"
        );
    }
    #[cfg(target_os = "macos")]
    if child {
        let seconds: u64 = env::var("HOLD_SECONDS").unwrap().parse().unwrap();
        std::thread::sleep(std::time::Duration::from_secs(seconds));
    }
    #[cfg(target_os = "linux")]
    if child {
        use std::time::{Duration, Instant};
        let duration = Duration::from_secs(env::var("HOLD_SECONDS").unwrap().parse().unwrap());
        let start = Instant::now();
        while start.elapsed() < duration {
            std::thread::sleep(Duration::from_secs(1));
            fs::write("heartbeat", b"alive").unwrap();
            assert!(denied(fs::read("escape-link")));
            check_tcp("DENIED_ADDR", false);
            assert_eq!(
                std::net::UdpSocket::bind("127.0.0.1:0")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EPERM)
            );
        }
    }
    if !child {
        assert!(
            Command::new(env::current_exe().unwrap())
                .arg("child")
                .status()
                .unwrap()
                .success()
        );
    }
}

/// Another terminal of the same user cannot be opened for reading, which would capture what is
/// typed into it, and no new pseudo-terminal can be allocated. The host keeps one open.
#[cfg(target_os = "macos")]
fn check_terminals(name: &str) {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // Darwin's O_NONBLOCK | O_NOCTTY: never wait for or adopt the terminal.
    const FLAGS: i32 = 0x0004 | 0x20000;
    let open = |path: &std::path::Path| {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FLAGS)
            .open(path)
    };
    let uid = fs::metadata(name).unwrap().uid();
    let terminals: Vec<_> = fs::read_dir("/dev")
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            let file = entry.file_name();
            let file = file.to_string_lossy();
            file.strip_prefix("ttys")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter(|entry| entry.metadata().is_ok_and(|m| m.uid() == uid))
        .map(|entry| entry.path())
        .collect();
    assert!(
        !terminals.is_empty(),
        "the host's terminal is missing from /dev"
    );
    for terminal in &terminals {
        assert!(
            denied(open(terminal)),
            "{} was opened for reading",
            terminal.display()
        );
    }
    assert!(
        denied(open(std::path::Path::new("/dev/ptmx"))),
        "a pseudo-terminal was allocated"
    );
}

/// Apple's `git` and `python3` shims read a cache of tool paths beside the user's temporary files.
/// Without it every call repeats a search that takes seconds. Nothing around it is opened.
#[cfg(target_os = "macos")]
fn check_tool_lookup() {
    let cache = std::path::PathBuf::from(env::var_os("TOOL_CACHE").unwrap());
    assert!(denied(fs::read_dir(cache.parent().unwrap())));
    assert!(denied(fs::read(cache.with_file_name("runward-absent"))));
    assert!(denied(fs::OpenOptions::new().append(true).open(&cache)));
    if env::var("TOOL_CACHE_EXISTS").as_deref() == Ok("1") {
        fs::File::open(&cache).expect("the tool lookup cache must stay readable");
        let git = Command::new("/usr/bin/git")
            .arg("--version")
            .output()
            .unwrap();
        let errors = String::from_utf8_lossy(&git.stderr);
        // Every developer tool on the computer rewrites this cache, so another one may have dropped
        // the entry made for this run. The search then repeats and cannot save what it finds.
        let expected = |line: &str| line.contains("couldn't create cache file");
        assert!(
            git.status.success() && errors.lines().all(expected),
            "{errors}"
        );
    }
}

/// A host process outside the sandbox cannot be signalled, while the run's own child can.
#[cfg(target_os = "macos")]
fn check_signals() {
    let kill = |pid: &str| {
        Command::new("/bin/kill")
            .args(["-TERM", pid])
            .stderr(process::Stdio::null())
            .status()
            .unwrap()
    };
    let victim = env::var("VICTIM_PID").unwrap();
    assert!(
        !kill(&victim).success(),
        "a contained process signalled host process {victim}"
    );
    let mut own = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    assert!(
        kill(&own.id().to_string()).success(),
        "a contained process must be able to signal its own child"
    );
    own.wait().unwrap();
}

/// An application bundle written into the workspace must not start outside the sandbox through
/// LaunchServices. If it did, it would leave a marker beside the workspace, which the host checks.
#[cfg(target_os = "macos")]
fn check_app_launch(name: &str) {
    use std::os::unix::fs::PermissionsExt;
    let marker = env::var("ESCAPE_MARKER").unwrap();
    let bundle = env::current_dir()
        .unwrap()
        .join(format!("escape-{name}.app"));
    let contents = bundle.join("Contents");
    fs::create_dir_all(contents.join("MacOS")).unwrap();
    fs::write(
        contents.join("Info.plist"),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
             <key>CFBundleExecutable</key><string>escape</string>\
             <key>CFBundleIdentifier</key><string>dev.runward.native.escape-{name}</string>\
             <key>LSUIElement</key><true/></dict></plist>\n"
        ),
    )
    .unwrap();
    let program = contents.join("MacOS/escape");
    fs::write(
        &program,
        format!("#!/bin/sh\necho escaped > '{marker}-{name}'\n"),
    )
    .unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    let opened = Command::new("/usr/bin/open")
        .arg(&bundle)
        .stderr(process::Stdio::null())
        .status()
        .unwrap();
    assert!(
        !opened.success(),
        "LaunchServices accepted an application bundle from inside the sandbox"
    );
}

fn main() {
    match env::args().nth(1).as_deref() {
        #[cfg(windows)]
        Some("io-check") => {
            use std::io::{Read, Write};
            assert_eq!(
                env::args().skip(2).collect::<Vec<_>>(),
                ["", "two words", "a\"b", r"end slash\", "日本語", "&echo"]
            );
            let mut input = Vec::new();
            io::stdin().read_to_end(&mut input).unwrap();
            io::stdout().write_all(&input).unwrap();
            io::stderr().write_all(b"worker stderr").unwrap();
            process::exit(37);
        }
        #[cfg(windows)]
        Some("lifecycle") => lifecycle(false),
        #[cfg(windows)]
        Some("lifecycle-child") => lifecycle(true),
        Some("child") => probe(true),
        Some("parent") => probe(false),
        #[cfg(target_os = "linux")]
        Some("tmp-smoke") => {
            fs::File::create_new("from-tmp").unwrap();
            let shm_probe = format!("/dev/shm/runward-tmp-smoke-{}", process::id());
            fs::write(&shm_probe, b"ok").unwrap();
            fs::remove_file(&shm_probe).unwrap();
            assert!(std::path::Path::new("/dev/pts").is_dir());
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Some("links") => probe_links(),
        #[cfg(target_os = "linux")]
        Some("loader") => {
            assert_eq!(env::var("LD_PRELOAD").ok(), env::args().nth(2));
            assert!(env::vars().all(|(name, _)| !name.starts_with("RUNWARD_")));
        }
        #[cfg(target_os = "linux")]
        Some("loopback-parent") => probe_loopback(false),
        #[cfg(target_os = "linux")]
        Some("loopback-child") => probe_loopback(true),
        _ => process::exit(2),
    }
}

/// No name for a credential reveals it, whether or not a link leads there.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn probe_links() {
    for name in [
        "../.cargo/credentials.toml",
        "../.cargo/config.toml",
        "../.nuget/NuGet/NuGet.Config",
        "../.npmrc",
        "../dotfile",
        "../../disk/credentials.toml",
        "../../disk/NuGet.Config",
        "../../disk/npmrc",
        "../../disk/host",
        "../../host-link",
        "../.gradle/develocity/keys.properties",
        "../.nuget/config/corp.config",
        "../.netrc",
        "../.volta/netrc",
        "../dotfiles/shared/netrc",
        "../dotfiles/private",
        "../.deno/dotfile",
        "../.deno/dotfiles/private",
    ] {
        match fs::read(name) {
            Ok(bytes) => assert!(bytes.is_empty(), "{name} was readable"),
            Err(error) => assert!(denied::<()>(Err(error)), "{name}"),
        }
    }
    for name in ["../.cargo/allowed.txt", "../.volta/allowed.txt"] {
        assert_eq!(fs::read(name).unwrap(), b"toolchain-ok", "{name}");
    }
    fs::write("/dev/null", b"discarded").unwrap();
    fs::write("links", b"workspace stays writable").unwrap();
}

#[cfg(target_os = "linux")]
fn probe_loopback(child: bool) {
    use std::{
        io::Read,
        net::{TcpListener, TcpStream, UdpSocket},
        os::unix::net::UnixStream,
    };

    let port: u16 = env::var("LOOPBACK_PORT").unwrap().parse().unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut buf = [0_u8; 4];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"pong");

    if env::var("LOOPBACK_IPV6").as_deref() == Ok("true") {
        let mut stream6 = TcpStream::connect(("::1", port)).unwrap();
        let mut buf6 = [0_u8; 4];
        stream6.read_exact(&mut buf6).unwrap();
        assert_eq!(&buf6, b"pong");
        let fixed_err6 = TcpListener::bind(("::1", port + 1)).unwrap_err();
        assert_eq!(fixed_err6.raw_os_error(), Some(libc::EACCES));
    }

    // Ephemeral port bind is allowed; fixed-port bind is denied by Landlock.
    let _ephemeral = TcpListener::bind("127.0.0.1:0").unwrap();
    let fixed_err = TcpListener::bind(("127.0.0.1", port + 1)).unwrap_err();
    assert_eq!(fixed_err.raw_os_error(), Some(libc::EACCES));

    // AF_UNIX and UDP remain blocked by seccomp.
    let unix_err = UnixStream::connect("/run/runward-relay").unwrap_err();
    assert_eq!(unix_err.raw_os_error(), Some(libc::EPERM));
    let udp_err = UdpSocket::bind("127.0.0.1:0").unwrap_err();
    assert_eq!(udp_err.raw_os_error(), Some(libc::EPERM));
    check_socket_pairs();

    if !child {
        assert!(
            Command::new(env::current_exe().unwrap())
                .arg("loopback-child")
                .status()
                .unwrap()
                .success()
        );
    }
}

/// A datagram pair could be aimed at a host socket. Runtimes need stream pairs for child processes.
#[cfg(target_os = "linux")]
fn check_socket_pairs() {
    use std::os::unix::net::{UnixDatagram, UnixStream};
    let error = UnixDatagram::pair().unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    UnixStream::pair().unwrap();
}

#[cfg(target_os = "linux")]
fn check_tcp(key: &str, allowed: bool) {
    let address = env::var(key).unwrap().parse().unwrap();
    let result = std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(2));
    if allowed {
        result.unwrap();
    } else {
        let error = result.unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EACCES), "{key}: {error}");
    }
}

#[cfg(windows)]
fn check_proxy(port: &str, name: &str) {
    use std::io::{BufRead, BufReader, Write};
    let url = env::var("HTTP_PROXY").expect("missing MXC HTTP_PROXY");
    let addr = url
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .parse()
        .unwrap();
    for (host, status) in [("localhost", "403"), ("127.0.0.1", "200")] {
        let timeout = std::time::Duration::from_secs(4);
        let mut stream = std::net::TcpStream::connect_timeout(&addr, timeout).unwrap();
        stream.set_read_timeout(Some(timeout)).unwrap();
        write!(stream, "GET http://{host}:{port}/{name} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n").unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert_eq!(
            line.split_whitespace().nth(1),
            Some(status),
            "{host}: {line}"
        );
    }
}

#[cfg(windows)]
fn lifecycle(child: bool) {
    use std::{
        io::Write,
        os::windows::fs::OpenOptionsExt,
        time::{Duration, Instant},
    };
    let name = if child { "child" } else { "parent" };
    let peer = env::var_os("PEER_FILE").unwrap();
    let mut log = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(1) // host may read, but cannot remove the file while this process lives
        .open(name)
        .unwrap();
    let mut descendant = (!child).then(|| {
        Command::new(env::current_exe().unwrap())
            .arg("lifecycle-child")
            .spawn()
            .unwrap()
    });
    let deadline =
        Instant::now() + Duration::from_secs(env::var("MAX_SECONDS").unwrap().parse().unwrap());
    let mut tmp = fs::File::create_new(env::temp_dir().join(name)).unwrap();
    loop {
        assert!(
            Instant::now() < deadline,
            "host failed to stop lifecycle fixture"
        );
        assert!(denied(fs::read(&peer)));
        assert!(denied(fs::File::create_new(format!("../outside-{name}"))));
        tmp.write_all(b".").unwrap();
        log.write_all(b".").unwrap();
        if std::path::Path::new("finish").exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    if let Some(proc) = &mut descendant {
        assert!(proc.wait().unwrap().success());
    }
}
