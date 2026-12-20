"""Monitor the native 30-minute Runward Seatbelt soak."""
import os
import signal
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path


def snapshot():
    output = sp.check_output(
        ["ps", "-axo", "pgid=,pid=,ppid=,rss=,stat=,comm="], text=True, timeout=10
    )
    return [line.split(None, 5) for line in output.splitlines()]


def monitor(proc, fixtures, samples, metrics):
    start = time.monotonic()
    print("seconds", "pgid", "pid", "ppid", "rss_KiB", "state", "command",
          sep="\t", file=samples)
    print("seconds\tprocesses\tdriver_fds\tfixtures", file=metrics)
    while proc.poll() is None:
        elapsed = int(time.monotonic() - start)
        rows = [r for r in snapshot() if r[0] == str(proc.pid)]
        result = sp.run(["lsof", "-nP", "-p", str(proc.pid), "-Ff"],
                        capture_output=True, text=True, timeout=10)
        if proc.poll() is not None:
            break
        result.check_returncode()
        fds = sum(line.startswith("f") and line[1:].isdigit()
                  for line in result.stdout.splitlines())
        if not rows or not fds:
            raise RuntimeError("Incomplete process or descriptor sample")
        for row in rows:
            print(elapsed, *row, sep="\t", file=samples)
        samples.flush()
        count = len(list(fixtures.iterdir()))
        print(elapsed, len(rows), fds, count, sep="\t", file=metrics, flush=True)
        print(f"{elapsed}s processes={len(rows)} driver_fds={fds} fixtures={count}", flush=True)
        if len(rows) > 160 or count > 64 or elapsed > 1950:
            raise RuntimeError("Resource or runtime limit exceeded")
        try:
            proc.wait(timeout=15)
        except sp.TimeoutExpired:
            pass
    if proc.returncode or time.monotonic() - start < 1800:
        raise RuntimeError("Native soak failed or ended early. See native.log")


def main():
    if sys.platform != "darwin":
        sys.exit("Requires macOS")
    snapshot()
    os.chdir(Path(__file__).resolve().parents[1])
    out = Path(tempfile.mkdtemp(prefix="rw-", dir="/private/tmp"))
    print(out, flush=True)
    fixtures = out / "fixtures"
    fixtures.mkdir()
    with tempfile.TemporaryDirectory(dir=out) as build:
        sp.run(["cargo", "build", "--locked", "--release", "--example", "native",
                "--example", "worker", "--target-dir", build], check=True)
        exe = Path(build) / "release/examples/native"
        with (out / "native.log").open("w") as log, (out / "samples.tsv").open("w") as samples, (out / "metrics.tsv").open("w") as metrics:
            proc = sp.Popen([exe, "--soak=1800"], env=dict(os.environ, TMPDIR=str(fixtures)),
                            start_new_session=True, stdout=log, stderr=sp.STDOUT)
            try:
                monitor(proc, fixtures, samples, metrics)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGTERM)
                    try:
                        proc.wait(timeout=10)
                    except sp.TimeoutExpired:
                        os.killpg(proc.pid, signal.SIGKILL)
                        proc.wait()
                time.sleep(3)
                left = [r for r in snapshot() if r[0] == str(proc.pid) or build in r[-1]]
                files = list(fixtures.iterdir())
                print("Remaining processes", left, "fixtures", files)
                if any(r[0] == str(proc.pid) for r in left):
                    os.killpg(proc.pid, signal.SIGTERM)
            if left or files:
                sys.exit("Residual processes or fixtures detected")
    print("Completed. Review RSS and descriptor trends in", out)


if __name__ == "__main__":
    main()
