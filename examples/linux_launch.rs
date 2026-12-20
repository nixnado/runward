//! Release benchmark for a restricted Linux launch through workload exit.
//! Pass a worker count and optionally --cold for one batch or --stream for
//! one warm batch per input line. --tails emits one cold and two warm samples
//! for the comparison driver. Append --direct to use spawn_contained.
//! Times are in microseconds.
#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("this benchmark requires Linux");
}

#[cfg(target_os = "linux")]
fn main() {
    use runward::{Containment, Error, Launch, Policy};
    use std::{
        env, fs,
        io::Read,
        path::PathBuf,
        process::{self, Stdio},
        time::Instant,
    };

    fn helper() -> Result<PathBuf, Error> {
        env::current_exe().map_err(Error::Io)
    }

    if let Some(code) = runward::helper_entry() {
        process::exit(code);
    }
    if env::args().nth(1).as_deref() == Some("workload") {
        println!("ready");
        return;
    }
    if cfg!(debug_assertions) {
        panic!("use --release");
    }
    let workers = env::args()
        .nth(1)
        .map_or(1, |s| s.parse::<usize>().unwrap());
    assert!((1..=32).contains(&workers));
    struct Fixture {
        _root: tempfile::TempDir,
        home: PathBuf,
        scratch: PathBuf,
        state: PathBuf,
        launch: Launch,
    }

    impl Fixture {
        fn new() -> Self {
            let fixture = tempfile::tempdir_in(env::var_os("HOME").unwrap()).unwrap();
            let home = fixture.path().canonicalize().unwrap();
            let work = home.join("work");
            let scratch = home.join("scratch");
            let state = home.join("state");
            for path in [&work, &scratch, &state] {
                fs::create_dir(path).unwrap();
            }
            fs::write(home.join(".netrc"), b"synthetic").unwrap();
            let launch = Launch {
                program: helper().unwrap(),
                args: vec!["workload".into()],
                cwd: work,
                env: vec![],
            };
            Self {
                _root: fixture,
                home,
                scratch,
                state,
                launch,
            }
        }

        fn run(&self, direct: bool) -> (Instant, Instant, [u128; 5]) {
            let start = Instant::now();
            let policy = Policy::for_run(
                Containment::Contained,
                &self.launch.cwd,
                &self.scratch,
                &self.state,
                Some(&self.home),
                vec![443],
            )
            .unwrap();
            let prepared = Instant::now();
            let mut child = if direct {
                runward::spawn_contained(
                    &self.launch,
                    &policy,
                    helper,
                    Stdio::null(),
                    Stdio::piped(),
                    Stdio::inherit(),
                )
                .expect("direct spawn failed")
            } else {
                runward::contain(&self.launch, &policy, helper)
                    .expect("sandbox unavailable")
                    .command()
                    .unwrap()
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap()
            };
            let spawned = Instant::now();
            let mut marker = [0; 6];
            let read = child.stdout.take().unwrap().read_exact(&mut marker);
            let ready = Instant::now();
            let status = child.wait().unwrap();
            let end = Instant::now();
            assert!(status.success(), "sandbox failed: {status}");
            read.unwrap();
            assert_eq!(&marker, b"ready\n");
            let phases = [
                prepared - start,
                spawned - prepared,
                ready - spawned,
                end - ready,
                end - start,
            ]
            .map(|d| d.as_micros());
            (start, end, phases)
        }
    }

    let fixtures: Vec<_> = (0..workers).map(|_| Fixture::new()).collect();
    let direct = env::args().skip(2).any(|s| s == "--direct");
    let batch = || {
        let barrier = std::sync::Barrier::new(workers);
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for fixture in &fixtures {
                let barrier = &barrier;
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    fixture.run(direct)
                }));
            }
            let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            let start = results.iter().map(|r| r.0).min().unwrap();
            let end = results.iter().map(|r| r.1).max().unwrap();
            (end.duration_since(start).as_micros(), results)
        })
    };
    let (cold, first) = batch();
    if env::args().nth(2).as_deref() == Some("--tails") {
        for (elapsed, rows) in [(cold, first), batch(), batch()] {
            let last = rows.iter().max_by_key(|row| row.1).unwrap();
            let [policy, spawn, ready, exit, _] = last.2;
            println!("{elapsed} {policy} {spawn} {ready} {exit}");
        }
        return;
    }
    if env::args().nth(2).as_deref() == Some("--cold") {
        println!("{cold}");
        return;
    }
    if env::args().nth(2).as_deref() == Some("--stream") {
        // Let an external driver alternate builds without paying startup
        // costs again. The first line is the cold batch, not a warm sample.
        println!("{cold}");
        for request in std::io::stdin().lines() {
            request.unwrap();
            let (elapsed, rows) = batch();
            let prep = rows.iter().map(|r| r.2[1]).max().unwrap();
            println!("{elapsed} {prep}");
        }
        return;
    }
    let mut batches = Vec::new();
    let mut samples = Vec::new();
    for _ in 0..51 {
        let (elapsed, rows) = batch();
        batches.push(elapsed);
        samples.extend(rows.into_iter().map(|r| r.2));
    }
    batches.sort_unstable();
    println!(
        "workers={workers} batch us first={cold} median={} p95={}",
        batches[25], batches[48]
    );
    println!("phase (us) first-max median p95");
    for (i, name) in [
        "policy",
        "contain-through-spawn",
        "spawn-return-to-ready",
        "ready-to-exit",
        "total",
    ]
    .iter()
    .enumerate()
    {
        let mut times: Vec<_> = samples.iter().map(|row| row[i]).collect();
        times.sort_unstable();
        println!(
            "{name} {} {} {}",
            first.iter().map(|r| r.2[i]).max().unwrap(),
            times[(times.len() - 1) / 2],
            times[(95 * times.len()).div_ceil(100) - 1]
        );
    }
}
