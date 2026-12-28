#!/usr/bin/env python3
"""Fail unless every graded SANTA entry passes; print a summary table."""

import argparse
import json
import os
from pathlib import Path

SCHEMA = "santa-runner-results/v1"
# The runner must not lose a tier unnoticed. Its transaction tier does not exist yet.
TIERS = {"eval", "wire", "block", "chain", "authds", "nipopow"}


def grade(results, santa):
    """Return (markdown summary, problems)."""
    problems = []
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
             "| Slice | Files | Failed |", "|---|---:|---:|"]
    for name, part in sorted(results["slices"].items()):
        if not part["files"]:
            problems.append(f"{name}: no files graded")
        # Unanswered and crashed entries are counted apart from wrong answers.
        for key in ("red", "not_implemented", "panicked", "exceeded"):
            value = part.get(key) or 0
            count = value if isinstance(value, int) else len(value)
            if count:
                problems.append(f"{name}: {count} {key}")
        lines.append(f"| {name} | {len(part['files'])} | {len(part['red'])} |")
        problems += [f"  {red['file']} {red['entry']} {red['dim']}: expected {red.get('expected')}, got {red.get('got')}"[:300]
                     for red in part["red"][:20]]
    return "\n".join(lines) + "\n", problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    parser.add_argument("--santa", required=True, help="the SANTA commit that had to be graded")
    args = parser.parse_args()
    summary, problems = grade(json.loads(args.results.read_text(encoding="utf-8")), args.santa)
    print(summary)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(summary)
    if problems:
        raise SystemExit("SANTA conformance failed:\n" + "\n".join(problems))
    print("every graded entry passes")


if __name__ == "__main__":
    main()
