"""Compare three release builds of the linux_launch example on the same host."""
import csv
import itertools
import select
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path


def read_sample(host):
    if not select.select([host.stdout], [], [], 30)[0]:
        host.kill()
        raise TimeoutError(f"No result from {host.args}")
    line = host.stdout.readline()
    if not line:
        raise RuntimeError(f"Missing benchmark data from {host.args}")
    return line


def compare(binaries, workers, writer):
    # Rotate through every order to balance which build runs first and last.
    orders = list(itertools.permutations(binaries))
    for index in range(30):
        for binary in orders[index % len(orders)]:
            elapsed = subprocess.check_output([binary, workers, "--cold"], timeout=30)
            writer.writerow([workers, "cold", index, binary.name, int(elapsed), ""])

    # Keep one host per build, but time only one batch at a time. Each worker
    # still starts a fresh sandbox. Discard the initial batch from every host.
    with ExitStack() as stack:
        hosts = {}
        for binary in binaries:
            host = stack.enter_context(subprocess.Popen(
                [binary, workers, "--stream"], text=True,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            ))
            int(read_sample(host))
            hosts[binary] = host
        for index in range(120):
            for binary in orders[index % len(orders)]:
                host = hosts[binary]
                print("run", file=host.stdin, flush=True)
                elapsed, prep = map(int, read_sample(host).split())
                writer.writerow([workers, "warm", index, binary.name, elapsed, prep])
        for host in hosts.values():
            host.stdin.close()
            if host.wait(timeout=30):
                raise RuntimeError(f"benchmark failed: {host.args}")


if __name__ == "__main__":
    builds = [Path(arg).resolve(strict=True) for arg in sys.argv[1:]]
    if len({path.name for path in builds}) != 3 or len(builds) != 3:
        sys.exit("Pass three benchmark executables with distinct filenames")
    output = csv.writer(sys.stdout, lineterminator="\n")
    output.writerow(["workers", "phase", "round", "build", "batch_us", "max_through_spawn_us"])
    for count in ("1", "4"):
        compare(builds, count, output)
