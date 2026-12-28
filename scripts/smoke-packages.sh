#!/usr/bin/env bash
# Build and start the container image, the Compose file and the .deb of one
# Linux glibc release archive. The node runs on an empty devnet database without
# peers, and the wallet daemon without a node.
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

for path in /etc/ergo-node /var/lib/ergo-node /etc/systemd/system/ergo-node.service /usr/local/bin/ergo-node \
            /etc/ergo-walletd /var/lib/ergo-walletd; do
    [ ! -e "$path" ] || { echo "$path exists: this machine is in use"; exit 1; }
done

cleanup() {
    docker rm -f ergo-node-smoke > /dev/null 2>&1 || true
    ERGO_NODE_IMAGE=$image docker compose -p ergo-smoke -f "$work/deploy/compose.yml" down -v > /dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
trap 'echo "failed at line $LINENO: $BASH_COMMAND"' ERR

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
docker build -q -t "$image" "$work"
docker run -d --name ergo-node-smoke --network none --read-only --cap-drop ALL --tmpfs /tmp "$image" \
    --config /etc/ergo/node.toml --data-dir /var/lib/ergo --network devnet --peers 127.0.0.1:9 > /dev/null
wait_for healthy ergo-node-smoke
[ "$(docker exec ergo-node-smoke id -u)" = 10001 ]
[ "$(docker exec ergo-node-smoke stat -c %u:%g /var/lib/ergo /var/lib/ergo/state.redb | sort -u)" = 10001:10001 ]
docker stop -t 60 ergo-node-smoke > /dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' ergo-node-smoke)" = 0 ]

echo "== Compose file with an operator's own limits"
override="$work/compose.override.yml"
accepts_override() { docker compose -f "$work/deploy/compose.yml" -f "$override" config -q; }
printf 'services: {node: {deploy: {resources: {limits: {memory: 16g, pids: 2000}}}}}\n' > "$override"
accepts_override
printf 'services: {node: {mem_limit: 16g, pids_limit: 2000}}\n' > "$override"
accepts_override
rm "$override"

echo "== Compose file from the archive"
use_devnet "$work/deploy/ergo-node.container.toml"
export ERGO_NODE_IMAGE=$image
compose() { docker compose -p ergo-smoke -f "$work/deploy/compose.yml" "$@"; }
docker rmi -f "$image" > /dev/null
docker rm -f ergo-node-smoke > /dev/null
compose up -d --build
wait_for healthy "$(compose ps -q node)"
curl -fsS "$liveness" > /dev/null
compose exec -T node touch /var/lib/ergo/marker
compose restart node
wait_for healthy "$(compose ps -q node)"
compose down
compose up -d
wait_for healthy "$(compose ps -q node)"
compose exec -T node test -e /var/lib/ergo/marker
compose down -v

echo "== Debian package over a manual installation"
running() { readlink "/proc/$(systemctl show --property=MainPID --value ergo-node)/exe"; }
install -D -m 0644 "$work/config/ergo-node.toml" /etc/ergo-node/node.toml
use_devnet /etc/ergo-node/node.toml
cp /etc/ergo-node/node.toml "$work/node.toml"
install "$work/ergo-node" /usr/local/bin/ergo-node
install -m 0644 "$work/deploy/ergo-node.service" /etc/systemd/system/ergo-node.service
systemctl daemon-reload
systemctl enable --now ergo-node
wait_for curl -fsS "$liveness"
touch /var/lib/ergo-node/marker
deb="$(python3 "$scripts/debian_package.py" --archive "$archive" --output "$work/deb")"
chmod 0750 /etc/ergo-node
# Without a terminal, dpkg fails if it has to ask something.
dpkg -i "$deb" < /dev/null
dpkg -P ergo-node
cmp "$work/node.toml" /etc/ergo-node/node.toml
[ "$(running)" = /usr/local/bin/ergo-node ]
mv /etc/ergo-node/node.toml "$work/other-name.toml"
dpkg -i "$deb" < /dev/null
[ "$(stat -c %a /etc/ergo-node)" = 750 ]
chmod 0755 /etc/ergo-node
mv "$work/other-name.toml" /etc/ergo-node/node.toml
[ "$(running)" = /usr/local/bin/ergo-node ]
rm /etc/systemd/system/ergo-node.service /usr/local/bin/ergo-node
systemctl daemon-reload
systemctl reenable ergo-node
systemctl restart ergo-node
wait_for curl -fsS "$liveness"
[ "$(running)" = /usr/bin/ergo-node ]
[ "$(systemctl is-enabled ergo-node)" = enabled ]

echo "== Debian package: upgrade, remove, purge"
dpkg -i "$deb" < /dev/null
systemctl is-active --quiet ergo-node
dpkg -r ergo-node
refute systemctl is-active --quiet ergo-node
cmp "$work/node.toml" /etc/ergo-node/node.toml
dpkg -P ergo-node
[ ! -e /etc/ergo-node ]
[ -e /var/lib/ergo-node/marker ]

echo "== Debian package: new installation"
dpkg -i "$deb" < /dev/null
refute systemctl is-active --quiet ergo-node
cmp "$work/config/ergo-node.toml" /etc/ergo-node/node.toml

echo "== Debian package: wallet daemon, without a node"
install -d /etc/ergo-walletd
cp "$work/config/ergo-walletd-seed.toml" /etc/ergo-walletd/walletd.toml
for key in node-api-key wallet-api-key; do
    (umask 077; openssl rand -hex 32 > "/etc/ergo-walletd/$key")
done
systemctl start ergo-walletd
# It accepts the key from its credential file, then misses the node.
wallet_answers() {
    curl -sS --unix-socket /run/ergo-walletd/wallet.sock -H "api_key: $(cat /etc/ergo-walletd/wallet-api-key)" \
        http://localhost/api/v1/wallet/status | grep -q node_unavailable
}
wait_for wallet_answers
systemctl is-active --quiet ergo-walletd
dpkg -r ergo-node
refute systemctl is-active --quiet ergo-walletd
dpkg -P ergo-node
[ -d /var/lib/ergo-walletd/ ]
[ -e /etc/ergo-walletd/wallet-api-key ]
rm -rf /etc/ergo-walletd /var/lib/ergo-node /var/lib/private/ergo-node /var/lib/ergo-walletd /var/lib/private/ergo-walletd

echo "all packages started and stopped cleanly"
