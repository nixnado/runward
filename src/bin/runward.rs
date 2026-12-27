//! Runs one program with the whole disk closed except what is named, and no network.
#![forbid(unsafe_code)]

use runward::{
    Error, Launch, Policy,
    program::{checked_executable, find_program},
};
use std::{
    ffi::OsString,
    io,
    path::{Component, PathBuf},
    process::ExitCode,
};

const HELP: &str = "\
Run a program that can read only the operating system and what you name, and has no network.

  runward --scratch <folder> [options] -- <program> [arguments]
  runward check --scratch <folder>     try to break out, and say whether the sandbox holds

  --scratch <folder>   its temporary files go here, in `tmp`; it may write anywhere inside
  --work <folder>      another folder it may write to
  --read <path>        a file or folder it may read; may be repeated
  --local-services     let it use servers of its own. On macOS that includes this computer's,
                       and on Linux any Unix socket in a folder it may read

A folder it may write to cannot be your home folder, or contain or be inside a credential folder
such as ~/.ssh.
It runs in the current folder with the environment you give, so leave secrets out of it.
Its exit code is returned. Runward returns 125 itself when the sandbox could not be used or the
program was not found, but a program can return 125 too, so that code does not show that nothing
ran.";

#[derive(Default)]
struct Options {
    check: bool,
    scratch: Option<PathBuf>,
    work: Option<PathBuf>,
    reads: Vec<PathBuf>,
    local_services: bool,
    command: Vec<String>,
}

fn parse(arguments: impl Iterator<Item = OsString>) -> Result<Options, String> {
    let mut options = Options::default();
    let mut arguments = arguments.peekable();
    if arguments.peek().is_some_and(|first| first == "check") {
        arguments.next();
        options.check = true;
    }
    while let Some(argument) = arguments.next() {
        let name = argument.to_str().ok_or("an option is not valid text")?;
        let mut path = || {
            let value = arguments.next().ok_or(format!("{name} needs a path"))?;
            std::path::absolute(value).map_err(|error| format!("{name}: {error}"))
        };
        match name {
            "--scratch" => options.scratch = Some(path()?),
            "--work" => options.work = Some(path()?),
            "--read" => options.reads.push(real_place(path()?)),
            "--local-services" => options.local_services = true,
            "--" => {
                options.command = arguments
                    .map(|part| {
                        part.into_string()
                            .map_err(|_| "an argument is not valid text")
                    })
                    .collect::<Result<_, _>>()?;
                break;
            }
            _ => return Err(format!("unknown option {name}; put -- before the program")),
        }
    }
    if options.scratch.is_none() {
        return Err("--scratch is required".into());
    }
    if options.check == options.command.is_empty() {
        return Ok(options);
    }
    Err(if options.check {
        "check takes no program".into()
    } else {
        "name a program after --".into()
    })
}

/// A readable place as the policy names it, without `..` or the slash a shell completes. The policy
/// checks what this leads to, and a place that does not exist grants nothing.
fn real_place(path: PathBuf) -> PathBuf {
    path.canonicalize()
        .unwrap_or_else(|_| path.components().collect())
}

/// The environment for the program. Windows keeps a current folder for each drive in variables such
/// as `=C:`, which every process started from a console has and no process can be given.
fn environment(
    variables: impl Iterator<Item = (OsString, OsString)>,
) -> Result<Vec<(String, String)>, Error> {
    variables
        .map(|(name, value)| {
            let name = name.into_string().map_err(|_| Error::InvalidCommand)?;
            let value = value.into_string().map_err(|_| Error::InvalidCommand)?;
            Ok((name, value))
        })
        .filter(|entry| !entry.as_ref().is_ok_and(|(name, _)| name.starts_with('=')))
        .collect()
}

/// Find the program before the sandbox starts, since the sandbox tools report a missing one with
/// exit codes of their own. As in a shell, a name with a separator is a place, and any other is
/// looked up in `PATH`.
fn program(name: &str) -> Result<PathBuf, Error> {
    let found = if name.contains(std::path::is_separator) {
        program_at(name)
    } else {
        find_program(name)
    };
    found.ok_or_else(|| {
        let problem = format!("{name} is not a program that can be run");
        Error::Io(io::Error::new(io::ErrorKind::NotFound, problem))
    })
}

/// The program at `path`, without `.` or `..`. A link keeps its own name, which tools such as
/// BusyBox and Python environments depend on.
fn program_at(name: &str) -> Option<PathBuf> {
    // This names a folder, but macOS would resolve it to a file.
    if name.ends_with(std::path::is_separator) {
        return None;
    }
    let path = std::path::absolute(name).ok()?;
    checked_executable(&path)?;
    if path.components().any(|part| part == Component::ParentDir) {
        return Some(path.parent()?.canonicalize().ok()?.join(path.file_name()?));
    }
    Some(path.components().collect())
}

fn policy(options: &Options) -> Result<Policy, Error> {
    let scratch = options.scratch.as_ref().ok_or(Error::InvalidPath)?;
    let work = options.work.as_ref().unwrap_or(scratch);
    let home = std::env::home_dir();
    let mut policy = Policy::isolated(work, scratch, None, home.as_deref(), &options.reads)?;
    policy.local_services = options.local_services;
    Ok(policy)
}

fn helper() -> Result<PathBuf, Error> {
    std::env::current_exe().map_err(Error::Io)
}

fn run(options: &Options) -> Result<ExitCode, Error> {
    let policy = policy(options)?;
    if options.check {
        runward::prove(&policy, helper)?;
        println!("The sandbox holds.");
        return Ok(ExitCode::SUCCESS);
    }
    let (name, args) = options.command.split_first().ok_or(Error::InvalidCommand)?;
    let launch = Launch {
        program: program(name)?,
        args: args.to_vec(),
        env: environment(std::env::vars_os())?,
        cwd: std::env::current_dir().map_err(Error::Io)?,
    };
    let mut command = runward::contain(&launch, &policy, helper)?.command()?;
    // Taking this process's place means that ending it ends the program.
    #[cfg(unix)]
    return Err(Error::Io(std::os::unix::process::CommandExt::exec(
        &mut command,
    )));
    #[cfg(not(unix))]
    {
        let code = command.status().map_err(Error::Io)?.code();
        std::process::exit(code.unwrap_or(125));
    }
}

fn main() -> ExitCode {
    if let Some(code) = runward::helper_entry() {
        std::process::exit(code);
    }
    let arguments = std::env::args_os().skip(1);
    if arguments.len() == 0
        || std::env::args_os()
            .nth(1)
            .is_some_and(|one| one == "--help")
    {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let options = match parse(arguments) {
        Ok(options) => options,
        Err(problem) => {
            eprintln!("runward: {problem}");
            return ExitCode::from(125);
        }
    };
    run(&options).unwrap_or_else(|error| {
        eprintln!("runward: {error}");
        if !matches!(error, Error::NotEnforced)
            && let Some((reason, help)) = runward::unavailable_reason(helper)
        {
            eprintln!("{reason} {help}");
        }
        ExitCode::from(125)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(arguments: &[&str]) -> Result<Options, String> {
        parse(arguments.iter().map(OsString::from))
    }

    #[test]
    fn everything_after_the_separator_belongs_to_the_program() {
        let options = parsed(&[
            "--scratch",
            "s",
            "--read",
            "a",
            "--",
            "tool",
            "--read",
            "--",
        ])
        .unwrap();
        assert_eq!(options.command, ["tool", "--read", "--"]);
        assert_eq!(options.reads.len(), 1);
        assert!(options.reads[0].is_absolute());
    }

    #[test]
    fn a_console_s_drive_folders_do_not_stop_the_program() {
        let given = |names: &[&str]| environment(names.iter().map(|n| (n.into(), "x".into())));
        let kept = given(&["=C:", "=ExitCode", "PATH"]).unwrap();
        assert_eq!(kept, [("PATH".to_owned(), "x".to_owned())]);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let broken = OsString::from_vec(vec![0xff]);
            let refused = environment([("A".into(), broken)].into_iter());
            assert!(matches!(refused, Err(Error::InvalidCommand)));
        }
    }

    #[test]
    fn unclear_requests_are_refused() {
        for bad in [
            &["--", "tool"][..],
            &["--scratch", "s"],
            &["--scratch", "s", "--"],
            &["--scratch"],
            &["--scratch", "s", "tool"],
            &["--scratch", "s", "--network", "--", "tool"],
            &["check"],
            &["check", "--scratch", "s", "--", "tool"],
        ] {
            assert!(parsed(bad).is_err(), "{bad:?}");
        }
        assert!(parsed(&["check", "--scratch", "s"]).unwrap().check);
    }
}
