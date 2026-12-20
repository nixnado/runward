use runward::{Error, Launch};

fn launch() -> Launch {
    Launch {
        program: std::env::current_exe().unwrap(),
        cwd: std::env::current_dir().unwrap(),
        args: vec!["--exact".into(), "command_uses_explicit_environment".into()],
        env: vec![("RUNWARD_TEST_CHILD".into(), "yes".into())],
    }
}

#[test]
fn command_uses_explicit_environment() {
    if std::env::var_os("RUNWARD_TEST_CHILD").is_some() {
        assert_eq!(std::env::var("RUNWARD_TEST_CHILD").unwrap(), "yes");
        assert!(std::env::var_os("PATH").is_none());
        return;
    }
    let launch = launch();
    let mut command = launch.command().unwrap();
    assert_eq!(command.get_current_dir(), Some(launch.cwd.as_path()));
    assert!(
        command
            .get_args()
            .eq(launch.args.iter().map(std::ffi::OsStr::new))
    );
    assert!(command.status().unwrap().success());
}

#[test]
fn relative_programs_and_working_directories_are_refused() {
    let mut relative = launch();
    relative.program = "tool".into();
    assert!(matches!(relative.command(), Err(Error::InvalidPath)));
    relative = launch();
    relative.cwd = ".".into();
    assert!(matches!(relative.command(), Err(Error::InvalidPath)));
}
