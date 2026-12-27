//! The `runward` command in this computer's real sandbox. Each refusal is paired with something
//! that must work, because a sandbox that blocks everything proves nothing.
//!
//! Skipped where no sandbox is available, unless `RUNWARD_REQUIRE_NATIVE` is set.
#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

struct Rooms {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Rooms {
    fn new() -> Option<Self> {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for name in ["scratch", "library", "private"] {
            fs::create_dir(root.join(name)).unwrap();
            fs::write(root.join(name).join("file"), name).unwrap();
        }
        let rooms = Self { _dir: dir, root };
        let check = Command::new(env!("CARGO_BIN_EXE_runward"))
            .args(["check", "--scratch"])
            .arg(rooms.root.join("scratch"))
            .output()
            .unwrap();
        if check.status.success() {
            return Some(rooms);
        }
        let said = String::from_utf8_lossy(&check.stderr).into_owned();
        assert!(!said.contains("not fully enforced"), "{said}");
        assert!(
            std::env::var_os("RUNWARD_REQUIRE_NATIVE").is_none(),
            "{said}"
        );
        eprintln!("skipped: {said}");
        None
    }

    fn command(&self, options: &[&str], script: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_runward"));
        command
            .current_dir(self.root.join("scratch"))
            .arg("--scratch")
            .arg(self.root.join("scratch"))
            .arg("--read")
            .arg(self.root.join("library"))
            .args(options)
            .args(["--", "/bin/sh", "-c", script]);
        command
    }

    fn run(&self, options: &[&str], script: &str) -> Output {
        self.command(options, script).output().unwrap()
    }
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn a_program_reaches_its_grants_and_nothing_else() {
    let Some(rooms) = Rooms::new() else { return };
    let root = rooms.root.display();
    let output = rooms.run(
        &[],
        &format!(
            "echo new > made && echo WROTE; cat {root}/library/file && echo; \
             cat {root}/private/file; \
             echo x > {root}/library/new && echo SPOILED; echo x > {root}/private/new && echo ESCAPED; exit 7"
        ),
    );
    let text = said(&output);
    assert_eq!(output.status.code(), Some(7), "{text}");
    assert!(text.contains("WROTE") && text.contains("library"), "{text}");
    for bad in ["private", "SPOILED"] {
        assert!(!text.lines().any(|line| line == bad), "{bad}: {text}");
    }
    assert!(!rooms.root.join("private/new").exists());
    assert!(!rooms.root.join("library/new").exists());
}

/// Linux shows an empty folder on the way to a grant, so what matters is what a listing names.
#[test]
fn a_grant_inside_the_home_folder_shows_nothing_beside_it() {
    let Some(rooms) = Rooms::new() else { return };
    let home = rooms.root.join("home");
    for name in ["tool", "diary"] {
        fs::create_dir_all(home.join(name)).unwrap();
        fs::write(home.join(name).join("file"), format!("{name}-text")).unwrap();
    }
    let path = home.display();
    let output = rooms
        .command(
            &["--read", home.join("tool").to_str().unwrap()],
            &format!("cat {path}/tool/file; echo; ls -a {path}; cat {path}/diary/file; echo END"),
        )
        .env("HOME", &home)
        .output()
        .unwrap();
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(
        shown.contains("tool-text") && shown.contains("END"),
        "{}",
        said(&output)
    );
    assert!(!shown.contains("diary"), "{shown}");
}

/// The next launch follows a link that stands where a writable folder was, so a run that could
/// leave one there would choose what the next run may write.
#[test]
fn a_run_cannot_replace_its_own_folders() {
    let Some(rooms) = Rooms::new() else { return };
    let root = rooms.root.display();
    // Beside the scratch folder, and two levels inside it.
    for work in ["work", "scratch/outer/work"] {
        let work = rooms.root.join(work);
        fs::create_dir_all(&work).unwrap();
        let options = ["--work", work.to_str().unwrap()];
        let work = work.display();
        let text = said(&rooms.run(
            &options,
            &format!(
                "mv {work} {root}/scratch/moved && echo MOVED; \
                 mv {root}/scratch {work}/moved && echo MOVED; \
                 mv {root}/scratch/outer {root}/scratch/moved && echo MOVED; \
                 rmdir {work} && echo REMOVED; \
                 mkdir {work}/made && mv {work}/made {work}/renamed && rmdir {work}/renamed && echo OWN"
            ),
        ));
        assert!(
            !text.contains("MOVED") && !text.contains("REMOVED"),
            "{work}: {text}"
        );
        assert!(text.contains("OWN"), "{work}: {text}");
        let kept = fs::symlink_metadata(rooms.root.join("scratch")).unwrap();
        assert!(kept.is_dir() && fs::symlink_metadata(work.to_string()).unwrap().is_dir());
    }
}

/// Bubblewrap's own process has no system call filter and runs as the same user, so a program that
/// could write its memory would shed the filter.
#[cfg(target_os = "linux")]
#[test]
fn the_unfiltered_process_inside_the_sandbox_cannot_be_changed() {
    let Some(rooms) = Rooms::new() else { return };
    let script = "(exec 3<>/proc/1/mem) && echo OPENED; read name < /proc/1/comm && echo saw $name";
    for options in [&[][..], &["--local-services"]] {
        let text = said(&rooms.run(options, script));
        assert!(
            text.contains("saw bwrap") && !text.contains("OPENED"),
            "{text}"
        );
    }
}

#[test]
fn a_readable_folder_may_be_spelled_as_a_shell_completes_it() {
    let Some(rooms) = Rooms::new() else { return };
    let script = format!("cat {}/library/file", rooms.root.display());
    for spelling in ["../library", "../library/", "./../library/."] {
        let output = Command::new(env!("CARGO_BIN_EXE_runward"))
            .current_dir(rooms.root.join("scratch"))
            .args(["--scratch", ".", "--read", spelling])
            .args(["--", "/bin/sh", "-c", &script])
            .output()
            .unwrap();
        let text = said(&output);
        assert!(
            output.status.success() && text == "library",
            "{spelling}: {text}"
        );
    }
}

#[test]
fn a_program_runs_from_a_folder_it_may_not_read() {
    let Some(rooms) = Rooms::new() else { return };
    let output = rooms
        .command(&[], "echo RAN; cat file; ls; echo x > new && echo SPOILED")
        .current_dir(rooms.root.join("private"))
        .output()
        .unwrap();
    let text = said(&output);
    assert!(text.contains("RAN"), "{:?} {text}", output.status);
    for bad in ["private", "file", "SPOILED"] {
        assert!(!text.lines().any(|line| line == bad), "{bad}: {text}");
    }
}

#[test]
fn a_program_that_cannot_start_gives_the_documented_code() {
    let Some(rooms) = Rooms::new() else { return };
    let plain = rooms.root.join("library/file");
    for program in [
        "/no/such/program",
        plain.to_str().unwrap(),
        "no-such-program",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_runward"))
            .arg("--scratch")
            .arg(rooms.root.join("scratch"))
            .args(["--", program])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(125), "{program}");
        assert!(said(&output).contains(program), "{}", said(&output));
    }
}

/// 125 is also a code of the command itself, and 126 and 127 are a shell's, so none may be changed.
#[test]
fn the_code_of_the_program_is_returned_as_it_is() {
    let Some(rooms) = Rooms::new() else { return };
    for code in [0, 1, 125, 126, 127, 255] {
        let output = rooms.run(&[], &format!("echo RAN; exit {code}"));
        assert_eq!(output.status.code(), Some(code), "{}", said(&output));
        assert_eq!(output.stdout, b"RAN\n", "{code}");
    }
}

#[test]
fn a_program_ended_by_a_signal_does_not_look_successful() {
    use std::os::unix::process::ExitStatusExt;
    let Some(rooms) = Rooms::new() else { return };
    for signal in [9, 15] {
        let output = rooms.run(&[], &format!("echo RAN; kill -{signal} $$; sleep 5"));
        assert_eq!(output.stdout, b"RAN\n", "{}", said(&output));
        // Bubblewrap stays between the program and the caller, and reports it as a shell does.
        let expected = if cfg!(target_os = "linux") {
            (Some(128 + signal), None)
        } else {
            (None, Some(signal))
        };
        let status = output.status;
        assert_eq!((status.code(), status.signal()), expected);
    }
}

/// The scratch folder belongs to the caller, so a check may only remove what it made.
#[test]
fn a_check_leaves_the_files_in_the_scratch_folder_alone() {
    let Some(rooms) = Rooms::new() else { return };
    let scratch = rooms.root.join("scratch");
    let probe = scratch.join("tmp/runward-probe");
    let check = || {
        Command::new(env!("CARGO_BIN_EXE_runward"))
            .args(["check", "--scratch"])
            .arg(&scratch)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let holds = |output: Output| assert!(output.status.success(), "{}", said(&output));
    fs::write(&probe, "mine").unwrap();
    holds(check().wait_with_output().unwrap());
    assert_eq!(fs::read_to_string(&probe).unwrap(), "mine");

    fs::remove_file(&probe).unwrap();
    std::os::unix::fs::symlink("../file", &probe).unwrap();
    // Several at once must not take each other's file for their own.
    let checks: Vec<_> = (0..4).map(|_| check()).collect();
    for check in checks {
        holds(check.wait_with_output().unwrap());
    }
    assert!(probe.is_symlink());
    assert_eq!(fs::read_to_string(scratch.join("file")).unwrap(), "scratch");
    let left = fs::read_dir(scratch.join("tmp")).unwrap().count();
    assert_eq!(left, 1, "a check left a file behind");
}

/// A folder that a list of closed places missed would show here, whenever it was made.
#[cfg(target_os = "linux")]
#[test]
fn the_top_of_the_disk_holds_only_what_is_named() {
    let Some(rooms) = Rooms::new() else { return };
    let output = rooms.run(
        &[],
        "ls -A /; mkdir /made 2>/dev/null && echo SPOILED; echo x 2>/dev/null > /etc/made && echo SPOILED; true",
    );
    assert!(output.status.success(), "{}", said(&output));
    let named = [
        "usr", "bin", "sbin", "lib", "lib32", "lib64", "libx32", "opt", "nix", "gnu", "etc", "dev",
        "proc", "tmp", "run", "var",
    ];
    // The folders that lead to the grants and to the command itself.
    let leads = |name: &str| {
        let top = Path::new("/").join(name);
        rooms.root.starts_with(&top)
            || Path::new(env!("CARGO_BIN_EXE_runward")).starts_with(&top)
            || top.is_symlink()
    };
    for name in String::from_utf8_lossy(&output.stdout).lines() {
        assert!(named.contains(&name) || leads(name), "{name} is shown");
    }
}

/// Homebrew keeps databases and logs under a folder that otherwise holds programs.
#[cfg(target_os = "macos")]
#[test]
fn service_data_beside_homebrew_programs_is_closed() {
    let Some(rooms) = Rooms::new() else { return };
    for prefix in ["/opt/homebrew", "/usr/local"] {
        if fs::read_dir(format!("{prefix}/var")).is_err() {
            continue;
        }
        let text = said(&rooms.run(
            &[],
            &format!("ls {prefix}/var && echo LISTED; ls {prefix}/bin >/dev/null && echo PROGRAMS"),
        ));
        assert!(
            text.contains("PROGRAMS") && !text.contains("LISTED"),
            "{text}"
        );
    }
}

#[test]
fn settings_outside_the_programs_and_libraries_are_closed() {
    let Some(rooms) = Rooms::new() else { return };
    // Present on both systems and readable by everyone, but not something a check needs.
    let folder = if cfg!(target_os = "macos") {
        "/Users"
    } else {
        "/var/lib"
    };
    assert!(fs::read_dir(folder).is_ok());
    let text = said(&rooms.run(
        &[],
        &format!("ls {folder} && echo LISTED; ls /usr/bin >/dev/null && echo SYSTEM"),
    ));
    assert!(
        text.contains("SYSTEM") && !text.contains("LISTED"),
        "{text}"
    );
}

/// The data volume holds every folder at the top of the disk under a second name.
#[cfg(target_os = "macos")]
#[test]
fn the_data_volume_is_not_another_way_into_a_closed_disk() {
    let Some(rooms) = Rooms::new() else { return };
    let root = rooms.root.display();
    let volumes = "/System/Volumes/Data";
    assert!(fs::read_dir(volumes).is_ok());
    let text = said(&rooms.run(
        &[],
        &format!(
            "ls {volumes} && echo LISTED; cat {volumes}{root}/private/file && echo LEAKED; \
             cat {volumes}{root}/library/file && echo GRANTED; \
             ls /System/Library >/dev/null && echo SYSTEM"
        ),
    ));
    assert!(
        text.contains("GRANTED") && text.contains("SYSTEM"),
        "{text}"
    );
    assert!(
        !text.contains("LISTED") && !text.contains("LEAKED"),
        "{text}"
    );
}

/// Another name for a file outside would let a run read it, or change it, through its own folder.
#[test]
fn a_file_outside_cannot_be_given_a_name_inside() {
    let Some(rooms) = Rooms::new() else { return };
    let root = rooms.root.display();
    let text = said(&rooms.run(
        &[],
        &format!(
            "ln {root}/private/file taken && echo LINKED; cat taken; \
             ln {root}/library/file shared && echo LINKED; echo SPOILED >> shared; \
             ln -s {root}/private/file way && echo POINTED; cat way; \
             echo own > own && ln own other && cat other"
        ),
    ));
    assert!(text.contains("POINTED") && text.contains("own"), "{text}");
    assert!(!text.contains("LINKED"), "{text}");
    assert!(!text.lines().any(|line| line == "private"), "{text}");
    let library = fs::read_to_string(rooms.root.join("library/file")).unwrap();
    assert_eq!(library, "library");
}

/// Serves on its own loopback and connects to itself, then tries a server of the host.
const SERVICES: &str = r#"
import os, socket, sys
def attempt(name, work):
    try: work(); print(name, "WORKED")
    except OSError as error: print(name, "refused", error)
def serve(kind, address):
    server = socket.socket(kind); server.bind(address); server.listen()
    client = socket.socket(kind); client.connect(server.getsockname()); server.accept()
attempt("own", lambda: serve(socket.AF_INET, ("127.0.0.1", 0)))
attempt("name", lambda: serve(socket.AF_INET, ("localhost", 0)))
attempt("unix", lambda: serve(socket.AF_UNIX, os.path.join(os.getcwd(), "s")))
attempt("host", lambda: socket.create_connection(("127.0.0.1", int(sys.argv[1])), 2))
attempt("far", lambda: socket.create_connection(("1.1.1.1", 443), 2))
"#;

#[test]
fn local_services_stay_local_and_are_off_by_default() {
    let Some(mut rooms) = Rooms::new() else {
        return;
    };
    if runward::program::find_program("python3").is_none() {
        eprintln!("skipped: python3 is not installed");
        return;
    }
    // A Unix socket's path has to be short.
    let short = tempfile::Builder::new()
        .prefix("rw")
        .tempdir_in("/tmp")
        .unwrap();
    let root = short.path().canonicalize().unwrap();
    for name in ["scratch", "library"] {
        fs::create_dir(root.join(name)).unwrap();
    }
    fs::write(root.join("scratch/services.py"), SERVICES).unwrap();
    rooms.root = root;
    let host = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let script = format!("python3 services.py {}", host.local_addr().unwrap().port());

    let text = said(&rooms.run(&["--local-services"], &script));
    assert!(
        ["own", "name", "unix"]
            .iter()
            .all(|name| text.contains(&format!("{name} WORKED"))),
        "{text}"
    );
    assert!(text.contains("far refused"), "{text}");
    let shared = if cfg!(target_os = "macos") {
        "host WORKED"
    } else {
        "host refused"
    };
    assert!(text.contains(shared), "{text}");

    fs::remove_file(rooms.root.join("scratch/s")).unwrap();
    let text = said(&rooms.run(&[], &script));
    for name in ["own", "name", "host", "far"] {
        assert!(text.contains(&format!("{name} refused")), "{text}");
    }
}

#[test]
fn ending_the_command_ends_the_program() {
    let Some(rooms) = Rooms::new() else { return };
    let beat = rooms.root.join("scratch/beat");
    let mut child = rooms
        .command(&[], "while :; do echo x >> beat; sleep 0.05; done")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let size = |path: &Path| fs::metadata(path).map_or(0, |meta| meta.len());
    let start = Instant::now();
    while size(&beat) == 0 {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "it never started"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let after = size(&beat);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(size(&beat), after, "the program outlived the command");
}

#[test]
fn a_refused_grant_or_program_runs_nothing() {
    let Some(rooms) = Rooms::new() else { return };
    let home = std::env::home_dir().unwrap();
    for bad in [home.clone(), home.join(".ssh"), PathBuf::from("/")] {
        let output = rooms.run(&["--read", bad.to_str().unwrap()], "echo RAN");
        assert_eq!(output.status.code(), Some(125), "{bad:?}");
        assert!(!said(&output).contains("RAN"), "{bad:?}");
    }
}

/// A folder that may be written shows everything in it, so credentials must not be there, and a
/// credential folder is no place for a run's files.
#[test]
fn a_writable_folder_that_holds_credentials_runs_nothing() {
    let Some(rooms) = Rooms::new() else { return };
    let home = rooms.root.join("home");
    let project = home.join("project");
    for folder in [&home.join(".ssh"), &project] {
        fs::create_dir_all(folder).unwrap();
    }
    let key = home.join(".ssh/id");
    fs::write(&key, "KEY").unwrap();
    let scratch = rooms.root.join("scratch");
    let attempt = |scratch: &Path, work: &Path| {
        Command::new(env!("CARGO_BIN_EXE_runward"))
            .env("HOME", &home)
            .arg("--scratch")
            .arg(scratch)
            .arg("--work")
            .arg(work)
            .args(["--", "/bin/sh", "-c", "echo RAN; cat \"$0\""])
            .arg(&key)
            .output()
            .unwrap()
    };
    let inside = home.join(".ssh/run");
    fs::create_dir(&inside).unwrap();
    for bad in [&rooms.root, &home, &home.join(".ssh"), &inside] {
        for output in [attempt(&scratch, bad), attempt(bad, &scratch)] {
            assert_eq!(output.status.code(), Some(125), "{bad:?}");
            assert!(output.stdout.is_empty(), "{bad:?}: {}", said(&output));
        }
        assert!(!bad.join("tmp").exists(), "{bad:?} was changed");
    }
    let text = said(&attempt(&scratch, &project));
    assert!(text.contains("RAN") && !text.contains("KEY"), "{text}");
}

#[test]
fn a_program_may_be_named_by_its_place_as_in_a_shell() {
    use std::os::unix::fs::PermissionsExt;
    let Some(rooms) = Rooms::new() else { return };
    let tool = rooms.root.join("library/tool");
    fs::write(&tool, "#!/bin/sh\necho RAN\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let attempt = |folder: &str, name: &str| {
        Command::new(env!("CARGO_BIN_EXE_runward"))
            .current_dir(rooms.root.join(folder))
            .arg("--scratch")
            .arg(rooms.root.join("scratch"))
            .arg("--read")
            .arg(rooms.root.join("library"))
            .args(["--", name])
            .output()
            .unwrap()
    };
    let dotted = rooms.root.join("scratch/../library/./tool");
    for (folder, name) in [
        ("library", "./tool"),
        ("scratch", "../library/tool"),
        (".", "library/tool"),
        ("scratch", dotted.to_str().unwrap()),
    ] {
        let output = attempt(folder, name);
        // A shell also complains about a current folder that it may not read.
        assert_eq!(output.stdout, b"RAN\n", "{name}: {}", said(&output));
    }
    // A bare name is looked up in PATH only, and a folder or a missing file is no program.
    for (folder, name) in [
        ("library", "tool"),
        ("library", "./file"),
        ("library", "./absent"),
        ("scratch", "../library"),
        ("library", ".."),
        ("library", "./tool/"),
    ] {
        assert_eq!(attempt(folder, name).status.code(), Some(125), "{name}");
    }
}

/// The proof is what callers rely on, so it has to fail where a sandbox is too loose.
#[test]
fn a_sandbox_that_leaks_or_never_starts_is_not_proved() {
    let Some(rooms) = Rooms::new() else { return };
    let scratch = rooms.root.join("scratch");
    let helper = || Ok(PathBuf::from(env!("CARGO_BIN_EXE_runward")));
    let policy = || runward::Policy::isolated(&scratch, &scratch, None, None, &[]).unwrap();
    runward::prove(&policy(), helper).unwrap();

    // The proof puts its canary in the temporary folder.
    let shared = std::env::temp_dir().canonicalize().unwrap();
    let mut readable = policy();
    readable.open.push(shared.clone());
    let mut writable = policy();
    writable.writable.push(shared);
    for (name, loose) in [("readable", readable), ("writable", writable)] {
        let outcome = runward::prove(&loose, helper);
        assert!(
            matches!(outcome, Err(runward::Error::NotEnforced)),
            "{name}: {outcome:?}"
        );
    }

    let outcome = runward::prove(&policy(), || Ok(PathBuf::from("/usr/bin/true")));
    assert!(
        matches!(outcome, Err(runward::Error::Io(_))),
        "a helper that does nothing: {outcome:?}"
    );
}
