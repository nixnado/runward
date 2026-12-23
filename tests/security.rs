use runward::{Containment, Error, Launch, Policy, contain, program};
use std::{fs, path::PathBuf};

fn unexpected_helper() -> Result<PathBuf, Error> {
    panic!("invalid requests must fail before helper resolution")
}

#[test]
fn rejects_non_absolute_executable_before_backend_selection() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    let scratch = dir.path().join("scratch");
    fs::create_dir(&work).unwrap();
    fs::create_dir(&scratch).unwrap();
    let policy = Policy::for_run(
        Containment::ContainedOnline,
        &work,
        &scratch,
        dir.path(),
        None,
        vec![],
    )
    .unwrap();
    let launch = Launch {
        program: "tool".into(),
        cwd: work,
        args: vec![],
        env: vec![],
    };
    assert!(matches!(
        contain(&launch, &policy, unexpected_helper),
        Err(Error::InvalidPath)
    ));
    use std::process::Stdio;
    assert!(matches!(
        runward::spawn_contained(
            &launch,
            &policy,
            unexpected_helper,
            Stdio::null(),
            Stdio::null(),
            Stdio::null()
        ),
        Err(Error::InvalidPath)
    ));
    assert!(program::checked_executable(&launch.program).is_none());
    assert!(program::checked_executable(dir.path()).is_none());
}

#[test]
fn missing_workspace_does_not_create_scratch_or_start_a_run() {
    let root = tempfile::tempdir().unwrap();
    let scratch = root.path().join("scratch");
    let result = Policy::for_run(
        Containment::ContainedOnline,
        &root.path().join("absent"),
        &scratch,
        root.path(),
        None,
        vec![],
    );
    assert!(matches!(result, Err(Error::Io(_))));
    assert!(!scratch.exists());
}

#[test]
fn private_policy_round_trip_preserves_restrictions() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().canonicalize().unwrap();
    let work = home.join("work");
    let scratch = home.join("scratch");
    fs::create_dir(&work).unwrap();
    fs::create_dir(&scratch).unwrap();
    let mode = if cfg!(windows) {
        Containment::ContainedHosts
    } else {
        Containment::Contained
    };
    let policy = Policy::for_run(mode, &work, &scratch, &home, Some(&home), vec![]).unwrap();
    let encoded = serde_json::to_vec(&policy).unwrap();
    let decoded: Policy = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, policy);
    assert!(!decoded.network_open);
    assert!(decoded.ports.is_empty());
    assert_eq!(decoded.model_hosts, cfg!(windows).then(Vec::new));
    assert!(decoded.hidden.contains(&home.join(".ssh")));
    assert_eq!(decoded.writable, [work, scratch]);
    assert!(serde_json::from_str::<Policy>("{}").is_err());
}

#[test]
fn error_implements_display_and_std_error() {
    for error in [
        Error::Unavailable,
        Error::InvalidPath,
        Error::InvalidNetwork,
        Error::InvalidCommand,
        Error::NotEnforced,
        Error::Io(std::io::Error::other("synthetic io error")),
    ] {
        let message = error.to_string();
        assert!(!message.is_empty(), "{error:?}");
        let is_io = matches!(error, Error::Io(_));
        let boxed: Box<dyn std::error::Error> = Box::new(error);
        assert_eq!(boxed.to_string(), message);
        assert_eq!(boxed.source().is_some(), is_io);
    }
}

#[test]
fn seatbelt_profile_rejects_injection_across_all_path_fields() {
    // Use a valid Unix profile even on Windows so a drive prefix cannot
    // make every malformed-field test pass for the wrong reason.
    let base: Policy = serde_json::from_str(
        r#"{"writable":["/work"],"temporary":"/work/tmp","hidden":["/state"],"closed":["/home"],"open":["/home/tools"],"ports":[443],"network_open":false}"#
    ).unwrap();
    runward::profile(&base).unwrap();
    let bad_paths = [
        "/tmp/a\"(allow default)\"",
        "/tmp/a\\b",
        "/tmp/a\n(allow default)",
        "/tmp/a\0b",
        "/tmp/a/../b",
        "/tmp/a/./b",
        "/tmp/trailing/",
        "/tmp//double",
        "relative/path",
    ];
    for bad in bad_paths {
        let mut policy = base.clone();
        policy.writable = vec![bad.into()];
        assert!(
            matches!(runward::profile(&policy), Err(Error::InvalidPath)),
            "{bad:?}"
        );

        let mut policy = base.clone();
        policy.hidden = vec![bad.into()];
        assert!(
            matches!(runward::profile(&policy), Err(Error::InvalidPath)),
            "{bad:?}"
        );

        let mut policy = base.clone();
        policy.closed = vec![bad.into()];
        assert!(
            matches!(runward::profile(&policy), Err(Error::InvalidPath)),
            "{bad:?}"
        );

        let mut policy = base.clone();
        policy.open = vec![bad.into()];
        assert!(
            matches!(runward::profile(&policy), Err(Error::InvalidPath)),
            "{bad:?}"
        );
    }
}

#[test]
fn command_strips_sensitive_host_environment_variables() {
    let launch = Launch {
        program: std::env::current_exe().unwrap(),
        cwd: std::env::current_dir().unwrap(),
        args: vec![],
        env: vec![("SAFE_VAR".into(), "1".into())],
    };
    let command = launch.command().unwrap();
    let envs: Vec<_> = command.get_envs().collect();
    assert_eq!(envs.len(), 1);
    assert_eq!(envs[0].0, "SAFE_VAR");
    assert_eq!(envs[0].1.and_then(|v| v.to_str()), Some("1"));
}

#[cfg(target_os = "macos")]
#[test]
fn contain_overrides_duplicate_conflicting_tmpdir() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let work = root.join("work");
    let scratch = root.join("scratch");
    let state = root.join("state");
    for path in [&work, &scratch, &state] {
        fs::create_dir(path).unwrap();
    }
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
        program: std::env::current_exe().unwrap(),
        cwd: work,
        args: vec![],
        env: vec![
            ("TMPDIR".into(), "/tmp/host-a".into()),
            ("TMPDIR".into(), "/tmp/host-b".into()),
            ("KEEP".into(), "yes".into()),
        ],
    };
    if !runward::available(|| Err(Error::Unavailable)) {
        return;
    }
    let wrapped = contain(&launch, &policy, || Err(Error::Unavailable)).unwrap();
    let tmpdirs: Vec<_> = wrapped
        .env
        .iter()
        .filter(|(k, _)| k == "TMPDIR")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(tmpdirs, vec![policy.temporary.to_str().unwrap()]);
    let clang_caches: Vec<_> = wrapped
        .env
        .iter()
        .filter(|(k, _)| k == "CLANG_MODULE_CACHE_PATH")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(
        clang_caches,
        vec![
            policy
                .temporary
                .join("clang-module-cache")
                .to_str()
                .unwrap()
        ]
    );
}

#[test]
fn containment_enum_is_exhaustive_for_external_callers() {
    let label = |mode: Containment| match mode {
        Containment::None => "none",
        Containment::Contained => "contained",
        Containment::ContainedHosts => "contained_hosts",
        Containment::ContainedOnline => "contained_online",
    };
    assert_eq!(label(Containment::None), "none");
    assert_eq!(label(Containment::Contained), "contained");
    assert_eq!(label(Containment::ContainedHosts), "contained_hosts");
    assert_eq!(label(Containment::ContainedOnline), "contained_online");
}

#[cfg(windows)]
#[test]
fn contain_overrides_duplicate_conflicting_windows_temp_vars() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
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
        None,
        vec![],
    )
    .unwrap();
    let launch = Launch {
        program: std::env::current_exe().unwrap(),
        cwd: work,
        args: vec![],
        env: vec![
            ("temp".into(), r"C:\host-temp-a".into()),
            ("TEMP".into(), r"C:\host-temp-b".into()),
            ("TMP".into(), r"C:\host-tmp".into()),
            ("tmpdir".into(), r"C:\host-tmpdir".into()),
            ("LocalAppData".into(), r"C:\host-localappdata".into()),
            ("KEEP".into(), "yes".into()),
        ],
    };
    if !runward::available(|| Ok(std::env::current_exe().unwrap())) {
        return;
    }
    let wrapped = contain(&launch, &policy, || Ok(std::env::current_exe().unwrap())).unwrap();
    let expected_tmp = policy.temporary.to_str().unwrap();
    let expected_tmp = expected_tmp.strip_prefix(r"\\?\").unwrap_or(expected_tmp);
    for key in ["TEMP", "TMP", "TMPDIR", "LOCALAPPDATA"] {
        let values: Vec<_> = wrapped
            .env
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(values, vec![expected_tmp], "{key}");
    }
    assert!(wrapped.env.iter().any(|(k, v)| k == "KEEP" && v == "yes"));
}

#[test]
fn adversarial_policy_deserialization_and_sbpl_injection_inputs_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().canonicalize().unwrap();
    let work = home.join("work");
    let scratch = home.join("scratch");
    fs::create_dir(&work).unwrap();
    fs::create_dir(&scratch).unwrap();

    let safe_program = std::env::current_exe().unwrap();
    let valid_tmp = serde_json::to_string(&scratch.join("tmp")).unwrap();

    // 1. Malformed or incomplete Policy JSON must fail deserialization.
    for bad_json in [
        "",
        "{}",
        r#"{"writable":["/tmp"],"hidden":[],"ports":[],"network_open":true}"#,
        r#"{"writable":["relative/path"],"hidden":[],"ports":[],"network_open":false}"#,
    ] {
        assert!(
            serde_json::from_str::<Policy>(bad_json).is_err(),
            "malformed policy JSON must not deserialize: {bad_json}"
        );
    }

    // 2. Syntactically valid Policy JSON with adversarial paths must be refused by contain() and profile().
    let bad_relative_policy = format!(
        r#"{{"writable":["relative/path"],"hidden":[],"ports":[],"network_open":true,"temporary":{valid_tmp}}}"#
    );
    let bad_control_policy = format!(
        r#"{{"writable":["C:\\work\\bad\npath"],"hidden":[],"ports":[],"network_open":true,"temporary":{valid_tmp}}}"#
    );
    for hostile_json in [
        bad_relative_policy.as_str(),
        bad_control_policy.as_str(),
        r#"{"writable":["relative/path"],"hidden":[],"ports":[],"network_open":false,"temporary":"/tmp/t"}"#,
        r#"{"writable":["/tmp/w"],"hidden":["relative/hidden"],"ports":[],"network_open":false,"temporary":"/tmp/t"}"#,
        r#"{"writable":["/tmp/w"],"hidden":[],"ports":[],"network_open":false,"temporary":"/tmp/t","closed":["relative/home"]}"#,
        r#"{"writable":["/tmp/w"],"hidden":[],"ports":[],"network_open":false,"temporary":"/tmp/t","open":["relative/open"]}"#,
        r#"{"writable":["/tmp/a\"(allow default)\""],"hidden":[],"ports":[],"network_open":false,"temporary":"/tmp/t"}"#,
        r#"{"writable":["/tmp/a\n(allow default)"],"hidden":[],"ports":[],"network_open":false,"temporary":"/tmp/t"}"#,
    ] {
        let policy: Policy = serde_json::from_str(hostile_json)
            .expect("fixture must match Policy schema so validation is actually exercised");
        assert!(
            matches!(runward::profile(&policy), Err(Error::InvalidPath)),
            "hostile deserialized policy must fail profile validation: {hostile_json}"
        );
        let launch = Launch {
            program: safe_program.clone(),
            cwd: work.clone(),
            args: vec![],
            env: vec![],
        };
        assert!(
            contain(&launch, &policy, unexpected_helper).is_err(),
            "hostile deserialized policy must not produce a launch: {hostile_json}"
        );
    }

    // 3. Paths with control/SBPL metacharacters (quotes, parens, newlines) must never corrupt
    //    profiles or produce a launch on any platform.
    let mode = if cfg!(windows) {
        Containment::ContainedHosts
    } else {
        Containment::Contained
    };
    let policy = Policy::for_run(mode, &work, &scratch, &home, Some(&home), vec![]).unwrap();
    let bad_launch = Launch {
        program: work.join("tool\n(allow default)"),
        cwd: work.clone(),
        args: vec![],
        env: vec![],
    };
    assert!(matches!(
        contain(&bad_launch, &policy, unexpected_helper),
        Err(Error::InvalidPath)
    ));
    // Joining ".." onto a verbatim Windows path can normalize it away.
    let raw_child = |tail: &str| {
        let mut path = work.as_os_str().to_owned();
        path.push(tail);
        PathBuf::from(path)
    };
    let traversal_launch = Launch {
        program: raw_child("/../tool"),
        cwd: work.clone(),
        args: vec![],
        env: vec![],
    };
    assert!(matches!(
        contain(&traversal_launch, &policy, unexpected_helper),
        Err(Error::InvalidPath)
    ));
    let traversal_cwd = Launch {
        program: safe_program,
        cwd: raw_child("/../work"),
        args: vec![],
        env: vec![],
    };
    assert!(matches!(
        contain(&traversal_cwd, &policy, unexpected_helper),
        Err(Error::InvalidPath)
    ));
}

#[test]
fn scratch_tmp_must_be_a_real_directory() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    let scratch = root.path().join("scratch");
    fs::create_dir(&work).unwrap();
    fs::create_dir(&scratch).unwrap();
    let prepare = || {
        Policy::for_run(
            Containment::ContainedOnline,
            &work,
            &scratch,
            root.path(),
            None,
            vec![],
        )
    };
    let tmp = prepare().unwrap().temporary;
    assert!(tmp.is_dir());
    assert_eq!(prepare().unwrap().temporary, tmp);
    fs::remove_dir(&tmp).unwrap();
    fs::write(&tmp, b"fixture").unwrap();
    assert!(matches!(prepare(), Err(Error::InvalidPath)));
    assert_eq!(fs::read(&tmp).unwrap(), b"fixture");
    #[cfg(unix)]
    {
        fs::remove_file(&tmp).unwrap();
        std::os::unix::fs::symlink(root.path(), &tmp).unwrap();
        assert!(matches!(prepare(), Err(Error::InvalidPath)));
        assert!(tmp.is_symlink());
    }
}

#[test]
fn invalid_grants_fail_before_helper_resolution_on_both_launch_paths() {
    use std::process::Stdio;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let work = root.join("work");
    let scratch = root.join("scratch");
    fs::create_dir(&work).unwrap();
    fs::create_dir(&scratch).unwrap();
    let base = Policy::for_run(
        Containment::ContainedOnline,
        &work,
        &scratch,
        &root,
        None,
        vec![],
    )
    .unwrap();
    let launch = Launch {
        program: std::env::current_exe().unwrap(),
        cwd: work,
        args: vec![],
        env: vec![],
    };
    let reject = |p: &Policy| {
        assert!(matches!(
            contain(&launch, p, unexpected_helper),
            Err(Error::InvalidPath)
        ));
        assert!(matches!(
            runward::spawn_contained(
                &launch,
                p,
                unexpected_helper,
                Stdio::null(),
                Stdio::null(),
                Stdio::null()
            ),
            Err(Error::InvalidPath)
        ));
    };
    for bad in [
        root.join("scratch-other").join("tmp"),
        scratch.join("..").join("tmp"),
        scratch.join("bad\nname"),
        PathBuf::from("relative"),
    ] {
        let mut policy = base.clone();
        policy.temporary = bad;
        reject(&policy);
    }
    let mut policy = base.clone();
    policy.hidden.push("relative".into());
    reject(&policy);
    let mut policy = base;
    policy.writable.push("relative".into());
    reject(&policy);
}

#[test]
fn malformed_and_unicode_policies_do_not_panic_or_change_profile_structure() {
    let seed = br#"{"writable":["/work"],"temporary":"/work/tmp","hidden":[],"ports":[],"network_open":false}"#;
    let mut policy: Policy = serde_json::from_slice(seed).unwrap();
    let baseline = runward::profile(&policy).unwrap();
    for end in 0..seed.len() {
        assert!(serde_json::from_slice::<Policy>(&seed[..end]).is_err());
    }
    for ch in (0..=255)
        .filter_map(char::from_u32)
        .chain(['中', '🦀', '\u{10ffff}'])
    {
        policy.hidden = vec![format!("/work/a{ch}b").into()];
        let result = runward::profile(&policy);
        if ch.is_control() || matches!(ch, '"' | '\\') {
            assert!(matches!(result, Err(Error::InvalidPath)), "{ch:?}");
        } else {
            let profile = result.unwrap();
            assert_eq!(profile.lines().count(), baseline.lines().count() + 1);
            let rule = format!("(deny file-read* (subpath \"/work/a{ch}b\"))\n");
            assert_eq!(profile.replacen(&rule, "", 1), baseline);
        }
    }
}

#[test]
fn concurrent_preparation_accepts_only_a_real_shared_tmp() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap();
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                start.wait();
                let policy =
                    Policy::for_run(Containment::ContainedOnline, &dir, &dir, &dir, None, vec![])
                        .unwrap();
                assert_eq!(policy.temporary, dir.join("tmp"));
                assert!(policy.temporary.symlink_metadata().unwrap().is_dir());
            });
        }
    });
}

#[test]
fn backend_modes_match_policy_construction() {
    use Containment::*;
    use runward::Backend;
    for backend in [
        Backend::Seatbelt,
        Backend::Bubblewrap,
        Backend::ProcessContainer,
        Backend::Unsupported,
    ] {
        assert!(!backend.supports(None));
        assert_eq!(
            backend.supports(Contained),
            matches!(backend, Backend::Seatbelt | Backend::Bubblewrap)
        );
        assert_eq!(
            backend.supports(ContainedHosts),
            backend == Backend::ProcessContainer
        );
        assert_eq!(
            backend.supports(ContainedOnline),
            backend != Backend::Unsupported
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for mode in [None, Contained, ContainedHosts, ContainedOnline] {
        let result = Policy::for_run(mode, root, root, root, Some(root), vec![]);
        assert_eq!(result.is_ok(), Backend::current().supports(mode));
        if let Ok(p) = result {
            p.validate().unwrap();
        }
    }
}

#[test]
fn conflicting_network_grants_fail_before_setup_or_launch() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let build = |mode, ports| Policy::for_run(mode, root, root, root, None, ports);
    let mode = if cfg!(windows) {
        Containment::ContainedHosts
    } else {
        Containment::Contained
    };
    for (m, ports) in [(Containment::ContainedOnline, vec![443]), (mode, vec![0])] {
        assert!(matches!(build(m, ports), Err(Error::InvalidNetwork)));
    }
    assert!(!root.join("tmp").exists());
    let launch = Launch {
        program: std::env::current_exe().unwrap(),
        cwd: root.into(),
        args: vec![],
        env: vec![],
    };
    let mut policy = build(mode, vec![]).unwrap();
    policy.ports = vec![1, u16::MAX];
    #[cfg(not(windows))]
    policy.validate().unwrap();
    #[cfg(windows)]
    assert!(matches!(policy.validate(), Err(Error::InvalidNetwork)));
    policy.ports.push(0);
    let decoded: Policy = serde_json::from_slice(&serde_json::to_vec(&policy).unwrap()).unwrap();
    assert!(matches!(decoded.validate(), Err(Error::InvalidNetwork)));
    assert!(matches!(
        contain(&launch, &decoded, unexpected_helper),
        Err(Error::InvalidNetwork)
    ));
    use std::process::Stdio;
    assert!(matches!(
        runward::spawn_contained(
            &launch,
            &decoded,
            unexpected_helper,
            Stdio::null(),
            Stdio::null(),
            Stdio::null()
        ),
        Err(Error::InvalidNetwork)
    ));
    let mut online = build(Containment::ContainedOnline, vec![]).unwrap();
    online.ports.push(443);
    assert!(matches!(online.validate(), Err(Error::InvalidNetwork)));
}

#[test]
fn seatbelt_never_discards_host_restrictions() {
    let mut p: Policy = serde_json::from_str(r#"{"writable":["/work"],"temporary":"/work/tmp","hidden":[],"ports":[],"network_open":false}"#).unwrap();
    runward::profile(&p).unwrap();
    p.model_hosts = Some(vec!["example.test".into()]);
    for open in [false, true] {
        p.network_open = open;
        assert!(matches!(runward::profile(&p), Err(Error::Unavailable)));
    }
    p.model_hosts = None;
    p.ports.push(443);
    assert!(matches!(runward::profile(&p), Err(Error::InvalidNetwork)));
}

#[test]
fn malformed_command_is_rejected_before_helper_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let policy =
        Policy::for_run(Containment::ContainedOnline, root, root, root, None, vec![]).unwrap();
    let mut launch = Launch {
        program: std::env::current_exe().unwrap(),
        cwd: root.into(),
        args: vec!["".into()],
        env: vec![("OK".into(), "a=b".into())],
    };
    launch.command().unwrap();
    let reject = |l: &Launch| {
        assert!(matches!(l.command(), Err(Error::InvalidCommand)));
        assert!(matches!(
            contain(l, &policy, unexpected_helper),
            Err(Error::InvalidCommand)
        ));
    };
    for (key, val) in [("", "x"), ("A=B", "x"), ("A\0B", "x"), ("A", "x\0y")] {
        launch.env = vec![(key.into(), val.into())];
        reject(&launch);
    }
    launch.env.clear();
    launch.args.push("bad\0arg".into());
    reject(&launch);
}

#[test]
fn malformed_state_or_home_does_not_create_tmp() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let bad = root.join("invalid\nname");
    for (state, home) in [(bad.as_path(), root), (root, bad.as_path())] {
        assert!(matches!(
            Policy::for_run(
                Containment::ContainedOnline,
                root,
                root,
                state,
                Some(home),
                vec![]
            ),
            Err(Error::InvalidPath)
        ));
        assert!(!root.join("tmp").exists());
    }
}

#[path = "../examples/support/temp.rs"]
mod temp;

#[test]
fn worker_accepts_mxc_package_temp_and_rejects_escapes() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("scratch").join("tmp");
    let package = root
        .join("Packages")
        .join("sandbox.{5c1bac3f-9fda-4040-b114-d17713d92b15}")
        .join("AC")
        .join("Temp");
    fs::create_dir_all(&root).unwrap();
    let sibling = root.with_file_name("tmp-other");
    fs::create_dir(&sibling).unwrap();
    let file = root.join("file");
    fs::write(&file, b"fixture").unwrap();
    let canonical = root.canonicalize().unwrap();
    assert!(temp::verify_directory(&canonical, &root).unwrap());
    assert!(!package.exists());
    assert!(temp::verify_directory(&canonical, &package).is_err());
    fs::create_dir_all(&package).unwrap();
    assert!(package.is_dir());
    assert!(temp::verify_directory(&canonical, &package).unwrap());
    let outside = sibling.join("missing");
    assert!(temp::verify_directory(&canonical, &outside).is_err());
    assert!(!outside.exists());
    // PathBuf::join can normalize away parent components on Windows.
    let mut traversal = root.join("Packages").into_os_string();
    traversal.push(std::path::MAIN_SEPARATOR_STR);
    traversal.push("..");
    for bad in [
        sibling.clone(),
        file,
        PathBuf::from("tmp"),
        PathBuf::from(traversal),
    ] {
        assert!(!temp::verify_directory(&canonical, &bad).unwrap());
    }
    assert!(temp::verify_directory(&canonical, &root.join("missing")).is_err());
    #[cfg(unix)]
    {
        let link = root.join("redirect");
        std::os::unix::fs::symlink(sibling, &link).unwrap();
        assert!(!temp::verify_directory(&canonical, &link).unwrap());
    }
}

#[test]
fn program_lookup_accepts_names_and_refuses_paths() {
    let known = if cfg!(windows) { "cmd" } else { "sh" };
    let found = program::find_program(known).unwrap();
    assert!(found.is_absolute());
    // The platform's executable suffix may be given or left out.
    let full = format!("{known}{}", std::env::consts::EXE_SUFFIX);
    assert_eq!(program::find_program(&full).unwrap(), found);
    // Joining these to a PATH folder would leave it.
    let absolute = found.to_str().unwrap();
    let parent = found.parent().unwrap();
    let climb = format!(
        "../{}/{full}",
        parent.file_name().unwrap().to_str().unwrap()
    );
    for bad in [
        "", ".", "..", "./sh", "sh/", "sub/sh", "a\0b", absolute, &climb,
    ] {
        assert_eq!(program::find_program(bad), None, "{bad:?}");
    }
    assert_eq!(program::find_program("runward-no-such-program"), None);
}

/// A toolchain folder moved to another disk and linked from the home folder is readable under its
/// real name, which the home folder's closure does not cover.
#[cfg(unix)]
#[test]
fn credentials_behind_links_are_hidden_under_their_real_names() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let (home, disk, work) = (root.join("home"), root.join("disk"), root.join("work"));
    for path in [&home, &disk, &work] {
        fs::create_dir(path).unwrap();
    }
    fs::write(disk.join("credentials.toml"), b"secret").unwrap();
    fs::write(disk.join("npmrc"), b"secret").unwrap();
    symlink(&disk, home.join(".cargo")).unwrap();
    symlink("../disk/npmrc", home.join(".npmrc")).unwrap();
    symlink("/dev/null", home.join(".bash_history")).unwrap();
    symlink("missing", home.join(".netrc")).unwrap();
    symlink(".pypirc", home.join(".pypirc")).unwrap();
    fs::create_dir(home.join(".ssh")).unwrap();
    let mode = Containment::ContainedOnline;
    let policy =
        Policy::for_run(mode, &work, &work, &root.join("state"), Some(&home), vec![]).unwrap();
    policy.validate().unwrap();
    for name in [
        ".cargo/credentials.toml",
        ".npmrc",
        ".bash_history",
        ".netrc",
        ".pypirc",
        ".ssh",
    ] {
        assert!(policy.hidden.contains(&home.join(name)), "{name}");
    }
    let mut outside: Vec<_> = policy
        .hidden
        .iter()
        .filter(|path| !path.starts_with(&home) && **path != root.join("state"))
        .collect();
    outside.sort();
    // The device is not a secret, and hiding it would break every program that uses it.
    assert_eq!(
        outside,
        [&disk.join("credentials.toml"), &disk.join("npmrc")]
    );
    let ssh = home.join(".ssh");
    assert_eq!(policy.hidden.iter().filter(|path| **path == ssh).count(), 1);
}
