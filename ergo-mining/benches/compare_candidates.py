"""Compare two release builds of the mining 'it' test binary. See README.md."""

import argparse
import math
import os
import re
import statistics
import subprocess
from pathlib import Path


CASES = "minimal tip update refresh saturated size signed rent epoch".split()


def run(binary, case, samples, **environment):
    result = subprocess.run(
        [binary, "benchmark_candidate_workloads", "--ignored", "--nocapture", "--test-threads=1"],
        env={**os.environ, "MINING_CASE": case, "MINING_SAMPLES": str(samples), **environment},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if result.returncode or f"case={case} n={samples} " not in result.stdout:
        raise RuntimeError(f"{binary} failed for {case}\n{result.stdout}")
    return result.stdout


def allocations(binary, case):
    # Subtract fixture setup, warmups and teardown. Both sample counts are
    # odd so the added builds cover the two update variants equally.
    totals = []
    for samples in (1, 11):
        log = run(binary, case, samples, RAYON_NUM_THREADS="1", LD_PRELOAD="libmemusage.so")
        log = re.sub(r"\x1b\[[0-9;]*m", "", log)
        heap = re.search(r"heap total: (\d+)", log)
        calls = re.findall(r"(?:malloc|realloc|calloc)\|\s*(\d+)", log)
        if not heap or len(calls) != 3:
            raise RuntimeError("Allocation measurements need glibc libmemusage.so")
        totals.append((sum(map(int, calls)), int(heap[1])))
    return tuple((b - a) / 10 for a, b in zip(*totals))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--rounds", type=int, default=12)
    parser.add_argument("--samples", type=int, default=21)
    parser.add_argument("--case", choices=CASES)
    parser.add_argument("--allocations", action="store_true", help="Also run glibc libmemusage")
    args = parser.parse_args()
    if min(args.samples, args.rounds) < 1:
        parser.error("samples and rounds must be positive")
    os.environ.setdefault("RAYON_NUM_THREADS", "4")
    cases = [args.case] if args.case else CASES
    binaries = (args.before.resolve(), args.after.resolve())
    times = {case: ([], []) for case in cases}
    expected = {}
    for round_number in range(args.rounds):
        for offset in range(len(cases)):
            # Rotate cases and alternate which binary goes first for each.
            index = (offset + 2 * round_number) % len(cases)
            case = cases[index]
            first = (round_number + index + 1) % 2
            for side in (first, 1 - first):
                log = run(binaries[side], case, args.samples, MINING_RAW="1")
                rows = re.findall(rf"sample_us {case} (\d+) ", log)
                summary = re.search(r"selected=.+", log)
                if len(rows) != args.samples or not summary:
                    raise RuntimeError(f"Incomplete benchmark output\n{log}")
                if summary[0] != expected.setdefault(case, summary[0]):
                    raise RuntimeError(f"Candidate changed for {case}\n{log}")
                times[case][side].extend(int(t) / 1000 for t in rows)

    print(f"{args.rounds * args.samples} samples per binary, milliseconds (before -> after)")
    for case, pair in times.items():
        before, after = map(statistics.median, pair)
        tails = [sorted(t)[math.ceil(0.95 * len(t)) - 1] for t in pair]
        print(f"{case:10} p50 {before:7.3f} -> {after:7.3f}  "
              f"p95 {tails[0]:7.3f} -> {tails[1]:7.3f}", flush=True)
    if args.allocations:
        for case in cases:
            (a, b), (c, d) = [allocations(binary, case) for binary in binaries]
            print(f"{case:10} calls {a:7.0f} -> {c:7.0f}  "
                  f"heap MB {b / 1e6:6.2f} -> {d / 1e6:6.2f}", flush=True)


if __name__ == "__main__":
    main()
