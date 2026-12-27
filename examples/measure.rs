//! Release microbenchmarks. Nothing is spawned or provisioned.
use runward::{Containment, Launch, Policy};
use std::{fs, hint::black_box, time::Instant};

fn sample<T>(name: &str, n: usize, mut operation: impl FnMut() -> T) {
    for _ in 0..n {
        black_box(operation());
    }
    let mut times = [0_u128; 51];
    for elapsed in &mut times {
        let start = Instant::now();
        for _ in 0..n {
            black_box(operation());
        }
        *elapsed = start.elapsed().as_nanos() / n as u128;
    }
    times.sort_unstable();
    println!(
        "{name} ({n}/batch) median={} ns p95={} ns",
        times[25], times[48]
    );
}

fn main() {
    if cfg!(debug_assertions) {
        panic!("use cargo run --release --example measure");
    }
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let work = home.join("work");
    let scratch = home.join("scratch");
    let state = home.join("state");
    for path in [&work, &scratch, &state] {
        fs::create_dir(path).unwrap();
    }
    let mode = if cfg!(windows) {
        Containment::ContainedHosts
    } else {
        Containment::Contained
    };
    let prepare = || Policy::for_run(mode, &work, &scratch, &state, Some(home), vec![]).unwrap();
    let policy = prepare();
    let launch = Launch {
        program: std::env::current_exe().unwrap(),
        cwd: work.clone(),
        args: vec!["check".into(), "--quiet".into()],
        env: vec![
            ("HOME".into(), "private".into()),
            ("LANG".into(), "C".into()),
        ],
    };
    println!(
        "{} {} / {} hidden paths",
        std::env::consts::OS,
        std::env::consts::ARCH,
        policy.hidden.len()
    );
    sample("policy", 50, prepare);
    // Each iteration starts with an existing scratch directory and no tmp child.
    // Keep fixture cleanup outside the timed interval.
    let mut fresh = [0_u128; 51];
    for elapsed in &mut fresh {
        fs::remove_dir(&policy.temporary).unwrap();
        let start = Instant::now();
        let created = black_box(prepare());
        *elapsed = start.elapsed().as_nanos();
        assert!(created.temporary.is_dir());
    }
    fresh.sort_unstable();
    println!("first policy median={} ns p95={} ns", fresh[25], fresh[48]);
    sample("serialize policy", 1000, || {
        serde_json::to_vec(black_box(&policy)).unwrap()
    });
    sample("validate policy", 1000, || {
        black_box(&policy).validate().unwrap()
    });
    #[cfg(not(windows))]
    sample("seatbelt profile", 1000, || {
        runward::profile(black_box(&policy)).unwrap()
    });
    // Linux needs a trusted helper, so `linux_launch` measures it end to end.
    #[cfg(target_os = "macos")]
    sample("contain", 50, || {
        runward::contain(black_box(&launch), &policy, || {
            Err(runward::Error::Unavailable)
        })
        .unwrap()
    });
    sample("command", 5000, || black_box(&launch).command().unwrap());
}
