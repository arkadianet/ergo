#!/usr/bin/env bash
# Build and start the container image, the Compose file and the .deb of one
# Linux glibc release archive, on an empty devnet database without peers.
#
#   sudo scripts/smoke-packages.sh ergo-x86_64-unknown-linux-gnu.tar.gz
#
# It installs and purges a system package, so run it only on a disposable
# machine. Needs Docker with Compose, Python 3 and a running systemd.
set -euo pipefail

archive="$(realpath "$1")"
scripts="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
image=ergo-node:smoke
liveness=http://127.0.0.1:9099/api/v1/node/liveness

for path in /etc/ergo-node /var/lib/ergo-node; do
    [ ! -e "$path" ] || { echo "$path exists: this machine is in use"; exit 1; }
done

cleanup() {
    docker rm -f ergo-node-smoke > /dev/null 2>&1 || true
    ERGO_NODE_IMAGE=$image docker compose -p ergo-smoke -f "$work/deploy/compose.yml" down -v > /dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

wait_for() {
    for _ in $(seq 120); do
        if "$@" > /dev/null 2>&1; then return; fi
        sleep 2
    done
    echo "timed out: $*"
    exit 1
}
# Devnet has no seed peers, so name one that never answers.
use_devnet() { sed -i -e 's/^network .*/network = "devnet"/' -e 's/^\[peers\]/&\nknown = ["127.0.0.1:9"]/' "$1"; }
refute() { if "$@"; then echo "should not hold: $*"; exit 1; fi; }
healthy() { [ "$(docker inspect -f '{{.State.Health.Status}}' "$1")" = healthy ]; }

echo "== image, without a network"
tar -xzf "$archive" -C "$work"
docker build -q -f "$work/deploy/Dockerfile.release" -t "$image" "$work"
docker run -d --name ergo-node-smoke --network none --read-only --cap-drop ALL --tmpfs /tmp "$image" \
    --config /etc/ergo/node.toml --data-dir /var/lib/ergo --network devnet --peers 127.0.0.1:9 > /dev/null
wait_for healthy ergo-node-smoke
[ "$(docker exec ergo-node-smoke id -u)" = 10001 ]
docker stop -t 60 ergo-node-smoke > /dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' ergo-node-smoke)" = 0 ]

echo "== Compose file from the archive"
use_devnet "$work/deploy/ergo-node.container.toml"
export ERGO_NODE_IMAGE=$image
compose() { docker compose -p ergo-smoke -f "$work/deploy/compose.yml" "$@"; }
docker rmi -f "$image" > /dev/null
docker rm -f ergo-node-smoke > /dev/null
compose up -d
wait_for healthy "$(compose ps -q node)"
curl -fsS "$liveness" > /dev/null
compose restart node
wait_for healthy "$(compose ps -q node)"
compose down -v

echo "== Debian package"
deb="$(python3 "$scripts/debian_package.py" --archive "$archive" --output "$work/deb")"
dpkg -i "$deb"
refute systemctl is-active --quiet ergo-node
use_devnet /etc/ergo-node/node.toml
systemctl enable --now ergo-node
wait_for curl -fsS "$liveness"
dpkg -i "$deb"
grep -q '^network = "devnet"' /etc/ergo-node/node.toml
systemctl is-active --quiet ergo-node
dpkg -r ergo-node
refute systemctl is-active --quiet ergo-node
[ -d /var/lib/ergo-node/ ]
dpkg -P ergo-node
[ ! -e /etc/ergo-node/node.toml ]
[ -d /var/lib/ergo-node/ ]
rm -rf /var/lib/ergo-node /var/lib/private/ergo-node

echo "all packages started and stopped cleanly"
