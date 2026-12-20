"""Alternate deferred and immediate launches. Each process emits three batches."""
import argparse
import csv
import subprocess
import sys
from collections import defaultdict
from statistics import median
from pathlib import Path


def measure(binary, rounds):
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["round", "workers", "mode", "batch", "elapsed_us",
                     "policy_us", "through_spawn_us", "to_ready_us", "exit_us"])
    for index in range(rounds):
        for workers in ((1, 4) if index % 4 < 2 else (4, 1)):
            for direct in ((False, True) if index % 2 == 0 else (True, False)):
                command = [binary, str(workers), "--tails"]
                if direct:
                    command.append("--direct")
                rows = subprocess.check_output(command, text=True, timeout=30).splitlines()
                if len(rows) != 3:
                    raise ValueError(f"Expected three batches from {command}")
                for batch, row in enumerate(rows):
                    times = [int(value) for value in row.split()]
                    if len(times) != 5 or any(value < 0 for value in times):
                        raise ValueError(f"Invalid timing row: {row}")
                    mode = "direct" if direct else "deferred"
                    writer.writerow([index, workers, mode, batch, *times])
        sys.stdout.flush()


def summarize(path):
    groups = defaultdict(list)
    with path.open(newline="") as data:
        for row in csv.DictReader(data):
            phase = "cold" if row["batch"] == "0" else "warm"
            key = row["workers"], phase, row["mode"]
            groups[key].append(int(row["elapsed_us"]))
    print("workers phase mode samples median_ms p95_ms p99_ms")
    for key, samples in sorted(groups.items()):
        samples.sort()
        count = len(samples)
        p95 = samples[(95 * count - 1) // 100]
        p99 = samples[(99 * count - 1) // 100]
        print(*key, count, *(f"{value / 1000:.3f}" for value in (median(samples), p95, p99)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="release binary or CSV file with --summary")
    parser.add_argument("--summary", action="store_true", help="summarize a completed CSV")
    parser.add_argument("--rounds", type=int, default=500)
    args = parser.parse_args()
    if args.rounds <= 0:
        parser.error("--rounds must be positive")
    if args.summary:
        summarize(args.path)
    else:
        measure(args.path.resolve(strict=True), args.rounds)
