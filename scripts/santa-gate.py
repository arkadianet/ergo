#!/usr/bin/env python3
"""Fail unless every graded SANTA entry passes; print a summary table.

An entry in FOLLOWS has to give the answer of Scala node 6.0.9 noted there instead."""

import argparse
import functools
import json
import os
from pathlib import Path

SCHEMA = "santa-runner-results/v1"
# The runner must not lose a tier unnoticed. Its transaction tier does not exist yet.
TIERS = {"eval", "wire", "block", "chain", "authds", "nipopow"}
# Entries that Scala node 6.0.9 answers in another way than the pinned suite.
FOLLOWS = Path(__file__).resolve().parents[1] / "test-vectors/santa/scala-6.0.9.json"


def follows(listed):
    """{(file, entry): the answer, a cost or "refused"} from the content of FOLLOWS."""
    answers = {}
    for group in listed["entries"]:
        for entry, answer in group["answers"].items():
            if not group["reason"] or (group["file"], entry) in answers:
                raise ValueError(f"{group['file']} {entry}: no reason, or listed twice")
            answers[group["file"], entry] = answer
    return answers


def grade(results, santa, answers, actual):
    """Return (markdown summary, problems). `answers` is that of `follows`, and
    `actual(file)` gives this node's answer to every entry of a file."""
    problems, met = [], set()
    if results.get("schema") != SCHEMA:
        return "", [f"results are not {SCHEMA}"]
    if results["santa"] != santa:
        problems.append(f"graded SANTA {results['santa']}, expected {santa}")
    tiers = set(results["scope"]["tiers"])
    if tiers != TIERS:
        problems.append(f"graded tiers {sorted(tiers)}, expected {sorted(TIERS)}")
    missing = TIERS - {name.split("/")[0] for name in results["slices"]}
    if missing:
        problems.append(f"no results for {sorted(missing)}")
    lines = [f"SANTA `{results['santa'][:7]}`, tiers: {', '.join(sorted(tiers))}", "",
             "| Slice | Files | Follows 6.0.9 | Failed |", "|---|---:|---:|---:|"]
    for name, part in sorted(results["slices"].items()):
        if not part["files"]:
            problems.append(f"{name}: no files graded")
        failed = []
        for red in part["red"]:
            key = red["file"], red["entry"]
            got = actual(red["file"])[red["entry"]]
            # A red `cost` means that everything else is as expected.
            answer = "refused" if got.get("error") == "errored" else got.get("cost") if red["dim"] == "cost" else None
            if answer is not None and answers.get(key) == answer:
                met.add(key)
            else:
                failed.append(red)
        # Unanswered and crashed entries are counted apart from wrong answers.
        for key in ("red", "not_implemented", "panicked", "exceeded"):
            value = failed if key == "red" else part.get(key) or 0
            count = value if isinstance(value, int) else len(value)
            if count:
                problems.append(f"{name}: {count} {key}")
        lines.append(f"| {name} | {len(part['files'])} | {len(part['red']) - len(failed)} | {len(failed)} |")
        problems += [f"  {red['file']} {red['entry']} {red['dim']}: expected {red.get('expected')}, got {red.get('got')}"[:300]
                     for red in failed[:20]]
    problems += [f"{file} {entry}: listed in {FOLLOWS.name}, but the answer is not the one noted there"[:300]
                 for file, entry in sorted(answers.keys() - met)]
    return "\n".join(lines) + "\n", problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    parser.add_argument("--santa", required=True, help="the SANTA commit that had to be graded")
    args = parser.parse_args()
    actuals = args.results.parent / "actuals"

    @functools.cache
    def actual(file):
        return json.loads((actuals / file).read_text(encoding="utf-8"))

    answers = follows(json.loads(FOLLOWS.read_text(encoding="utf-8")))
    summary, problems = grade(json.loads(args.results.read_text(encoding="utf-8")), args.santa, answers, actual)
    print(summary)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(summary)
    if problems:
        raise SystemExit("SANTA conformance failed:\n" + "\n".join(problems))
    print(f"every graded entry passes; {len(answers)} of them follow Scala node 6.0.9")


if __name__ == "__main__":
    main()
