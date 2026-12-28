#!/usr/bin/env bash
# Grade the current commit against the SANTA conformance suite.
#
#   scripts/santa.sh [WORKDIR]      (default: target/santa)
#
# SANTA (https://github.com/mwaddip/santa) holds the test vectors and Vixen
# (https://github.com/mwaddip/santa-vixen) runs them through this node's code.
# Both are pinned here, so a result changes only when this repository changes.
# Vixen patches its copy of the source; it works on a clone, not on this checkout.
# santa-vixen.patch adapts the pinned Vixen to the types this version of the code uses.
# test-vectors/santa/scala-6.0.9.json names the entries that Scala node 6.0.9 answers
# in another way than the pinned suite; santa-gate.py expects its answers for those.
set -euo pipefail

SANTA_REF=6ee9d4ea5fb4bf16d7b3fe35ff0dc4a5a1031f36
VIXEN_REF=01df0919838602234242c3b0f179d001e11483d1

root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
mkdir -p "${1:-$root/target/santa}"
work="$(cd "${1:-$root/target/santa}" && pwd)"

fetch() { # DIR URL COMMIT
    git init -q "$work/$1"
    git -C "$work/$1" fetch -q --depth 1 "$2" "$3"
    git -C "$work/$1" checkout -q --force --detach "$3"
}
fetch santa https://github.com/mwaddip/santa.git "$SANTA_REF"
fetch vixen https://github.com/mwaddip/santa-vixen.git "$VIXEN_REF"
git -C "$work/vixen" apply "$root/scripts/santa-vixen.patch"

rm -rf "$work/impl" "$work/results"
mkdir "$work/impl"
git clone -q --shared --no-checkout "$root" "$work/impl/ergo"
git -C "$work/impl/ergo" checkout -q --detach "$(git -C "$root" rev-parse HEAD)"

# Use this repository's compiler, and stop Vixen from installing its own.
RUSTUP_TOOLCHAIN="$(python3 -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["toolchain"]["channel"])' "$root/rust-toolchain.toml")"
export RUSTUP_TOOLCHAIN SANTA_MISE_ACTIVE=1
"$work/vixen/santa-run" "$work/impl" "$work/santa" "$work/results"
python3 "$root/scripts/santa-gate.py" "$work/results/results.json" --santa "$SANTA_REF"
