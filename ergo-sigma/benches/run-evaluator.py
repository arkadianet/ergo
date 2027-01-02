#!/usr/bin/env python3
r"""Run the evaluator benchmark against an untraced release build.

Keep the same benchmark files for both builds. Run from the workspace root.

    python3 ergo-sigma/benches/run-evaluator.py --save target/before
    # After changing the evaluator
    python3 ergo-sigma/benches/run-evaluator.py --save target/after
    taskset -c 2 python3 ergo-sigma/benches/run-evaluator.py \
        --compare target/before target/after --rounds 11 --counters

With no options, build and run once. --compare prints one JSON object per
case. Times and instructions are medians per reduction, with the faster run
counted for each alternating pair. --counters needs Linux perf and glibc's
libmemusage.so. Each sample is a separate process. The wall timer in Rust
excludes setup. Subtract a one-batch run from process counters to exclude
fixture parsing, test harness startup and the warmup. Heap counters are
sampled separately and describe cumulative allocation traffic.
"""

import argparse
import json
import os
from pathlib import Path
import re
from statistics import median
import subprocess
import sys

HERE = Path(__file__).resolve().parent
FLAGS = ["--ignored", "--test-threads=1", "--nocapture"]


def artifacts(command, names):
    args = ["cargo", *command, "--locked", "-p", "ergo-sigma", "--message-format=json"]
    libraries = {}
    build = subprocess.run(args, cwd=HERE, text=True, stdout=subprocess.PIPE)
    for line in build.stdout.splitlines():
        msg = json.loads(line)
        if msg["reason"] == "compiler-message":
            print(msg["message"]["rendered"], file=sys.stderr)
        if msg["reason"] != "compiler-artifact" or msg["target"]["name"] not in names:
            continue
        name = msg["target"]["name"]
        if name == "ergo_sigma" and {"cost-trace", "value-trace"}.intersection(msg["features"]):
            raise RuntimeError("release library has tracing enabled")
        for file in msg["filenames"]:
            if file.endswith(".rlib"):
                libraries[name] = Path(file)
    build.check_returncode()
    if libraries.keys() != names:
        raise RuntimeError(f"missing build artifacts {names - libraries.keys()}")
    return libraries


def build(output):
    # The test dependency on ergo-validation enables cost-trace. Only use
    # the test build for the two fixture readers, outside the measured loop.
    libraries = artifacts(["test", "--no-run", "--bench", "evaluator"], {"serde_json", "hex"})
    libraries.update(artifacts(["build", "--release", "--lib"],
                               {"ergo_sigma", "ergo_primitives", "ergo_ser"}))
    args = ["rustc", "--edition=2021", "--test", "-O", "-F", "unsafe_code"]
    for directory in sorted({p.parent for p in libraries.values()}):
        args += ["-L", f"dependency={directory}"]
    for name, path in libraries.items():
        args += ["--extern", f"{name}={path}"]
    output.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([*args, HERE / "evaluator.rs", "-o", output.resolve()], cwd=HERE, check=True)


def sample(binary, case, batches, mode):
    args = [binary, *FLAGS, "--exact", case]
    env = dict(os.environ, LC_ALL="C", EVAL_ITERS=str(batches))
    if mode == "heap":
        env["LD_PRELOAD"] = "libmemusage.so"
    if mode == "perf":
        args = ["perf", "stat", "-x,", "-e", "instructions:u,task-clock:u", "--", *args]
    run = subprocess.run(args, env=env, text=True, capture_output=True)
    if run.returncode:
        raise RuntimeError(run.stdout + run.stderr)
    timing = re.search(r"([\d.]+) ns/eval (\d+) JIT/batch (\d+) evals/batch", run.stdout)
    if not timing:
        raise RuntimeError(f"no timing for {case} in {binary}\n{run.stdout}")
    ns, jit, batch = timing.groups()
    stats = {"wall_ns": float(ns)}
    log = re.sub(r"\x1b\[[0-9;]*m", "", run.stderr)
    if mode == "heap":
        calls = re.findall(r"(?:malloc|realloc|calloc)\|\s+(\d+)", log)
        total = re.search(r"heap total: (\d+)", log)
        if not total or not calls:
            raise RuntimeError(f"no libmemusage counters\n{log}")
        stats.update(calls=sum(map(int, calls)), heap_bytes=int(total[1]))
    if mode == "perf":
        rows = [line.split(",") for line in log.splitlines() if ":u" in line]
        try:
            counters = {row[2]: float(row[0]) for row in rows}
            cpu_ms = counters["task-clock:u"]
            instructions = counters["instructions:u"]
        except (ValueError, KeyError, IndexError) as error:
            raise RuntimeError(f"unavailable perf counters\n{log}") from error
        stats.update(instructions=instructions, cpu_ns=cpu_ms * 1e6)
    return int(jit), int(batch), stats


def compare(options):
    binaries = [p.resolve() for p in options.compare]

    def cases_in(binary):
        tests = subprocess.check_output([binary, "--list"], text=True)
        return re.findall(r"^(\w+): test", tests, re.M)

    cases = cases_in(binaries[0])
    if not cases or cases != cases_in(binaries[1]):
        raise RuntimeError("both binaries must contain the same benchmark cases")
    if options.cases:
        unknown = set(options.cases) - set(cases)
        if unknown:
            raise RuntimeError(f"unknown benchmark cases {sorted(unknown)}")
        cases = options.cases
    mode = "perf" if options.counters else "wall"
    for case in cases:
        jit, batch, _ = sample(binaries[0], case, 1, "wall")
        batches = max(2, (options.evals + batch - 1) // batch)
        samples = [{}, {}]

        def measure(i, count, kind):
            price, size, stats = sample(binaries[i], case, count, kind)
            if (price, size) != (jit, batch):
                raise RuntimeError(f"{case} cost or batch size changed")
            return stats

        if options.counters:
            for i in range(2):
                n = max(3, 300 // batch)
                low, high = measure(i, 1, "heap"), measure(i, n + 1, "heap")
                for key in ("calls", "heap_bytes"):
                    samples[i][key] = [(high[key] - low[key]) / (batch * n)]

        for trial in range(options.rounds):
            for i in (0, 1) if trial % 2 == 0 else (1, 0):
                if options.counters:
                    setup = measure(i, 1, mode)
                stats = measure(i, batches + 1, mode)
                for name, value in stats.items():
                    if name != "wall_ns":
                        value = (value - setup[name]) / (batch * batches)
                    samples[i].setdefault(name, []).append(value)
        clock = "cpu_ns" if options.counters else "wall_ns"
        pairs = zip(samples[0][clock], samples[1][clock])
        print(json.dumps({
            "case": case, "jit": jit, "batch": batch, "batches": batches,
            "rounds": options.rounds, "faster_pairs": sum(b < a for a, b in pairs),
            "before": {k: median(v) for k, v in samples[0].items()},
            "after": {k: median(v) for k, v in samples[1].items()},
        }), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--save", type=Path, help="build the untraced benchmark executable here")
    actions.add_argument("--compare", type=Path, nargs=2, metavar=("BEFORE", "AFTER"))
    parser.add_argument("--cases", nargs="+", metavar="CASE", help="compare selected cases only")
    parser.add_argument("--rounds", type=int, default=7, help="alternating pairs per comparison")
    parser.add_argument("--evals", type=int, default=10000, help="minimum reductions per sample")
    parser.add_argument("--counters", action="store_true", help="include CPU and heap counters")
    options = parser.parse_args()
    if options.rounds < 1 or options.evals < 1:
        parser.error("rounds and evals must be positive")
    if options.cases and not options.compare:
        parser.error("--cases requires --compare")
    if options.compare:
        compare(options)
        return
    binary = options.save or HERE.parents[1] / "target" / "evaluator-bench"
    build(binary)
    if not options.save:
        subprocess.run([binary.resolve(), *FLAGS], check=True)


if __name__ == "__main__":
    main()
