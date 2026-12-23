# Deployment packages

The API of every setup below stays on loopback. To open it to others, see
[the reverse proxy guide](reverse-proxy.md). For monitoring, see
[metrics](metrics.md).

Each platform has one combined `ergo-<target>.tar.gz` archive (`.zip` on
Windows), containing `ergo-node`, `ergo-wallet` and `ergo-walletd` at the root, configuration
examples, operator runbooks, licenses and the `deploy/` directory. Download it
with `SHA256SUMS` and `release.json` from the same release tag and verify the
selected archive and manifest before extracting; see the
[binary quickstart](release-quickstart.md). `release-info.json` inside the archive
records source identity and the hashes of all three executables. Bare binaries and per-file
checksum sidecars are no longer published. Updaters must verify and extract the
combined archive, then install the programs they need.

The release matrix builds native Linux glibc ARM64 and
Apple Silicon binaries alongside the existing x86-64 platforms. Every platform
runs the existing extracted-binary smoke checks before publication. ARM64
Linux uses GitHub's `ubuntu-24.04-arm` runner; Apple Silicon uses `macos-latest`.

## Linux systemd

Install the release's `ergo-node` binary as `/usr/local/bin/ergo-node`, then:

```sh
sudo install -d -m 0755 /etc/ergo-node
sudo install -m 0644 config/ergo-node.toml /etc/ergo-node/node.toml
sudo install -m 0644 deploy/ergo-node.service /etc/systemd/system/ergo-node.service
sudo systemctl daemon-reload
sudo systemctl enable --now ergo-node
sudo journalctl -u ergo-node -f
```

The service uses a dynamic unprivileged user and a persistent private
`/var/lib/ergo-node` state directory. It allows five minutes for graceful
shutdown. Configure networking, API authentication and database cache budgets
in `/etc/ergo-node/node.toml` before starting production service. The shipped
ordinary configuration keeps the API on loopback. The unit drops all
capabilities, filters system calls (`SystemCallFilter=@system-service`), and
raises the open-file limit to 65,536; `MemoryMax=` is there as a comment. A
listen port below 1024 needs a drop-in (`systemctl edit ergo-node`) that gives
the capability back in both sets and leaves the user namespace:

```ini
[Service]
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
PrivateUsers=no
```

Paths for logs and derived
data must stay under the service's writable state directory.

## Debian and Ubuntu package

`ergo-node_<version>_amd64.deb` and `_arm64.deb` hold the same three programs as
the Linux glibc archives, both systemd units and the documentation. They need
glibc 2.34 or newer: Debian 12, Ubuntu 22.04 or later.
[Verify the download](release-quickstart.md) first, then:

```sh
sudo apt install ./ergo-node_VERSION_amd64.deb
sudoedit /etc/ergo-node/node.toml
sudo systemctl enable --now ergo-node
```

The package starts nothing by itself. An upgrade keeps your configuration, and
the old version runs until you restart it. Read the changelog and back up, then
run `sudo systemctl restart ergo-node`. On Ubuntu Server, `needrestart` normally
restarts upgraded services during `apt install`; the package excludes its two
services in `/etc/needrestart/conf.d/ergo-node.conf`. A reboot also starts the
new version, so take the backup soon after the upgrade. If you installed by hand
before, remove `/usr/local/bin/ergo-node` and the two units in
`/etc/systemd/system`, because they take precedence over the package's files.

`sudo apt remove ergo-node` stops the services and removes the programs.
`sudo apt purge ergo-node` also removes `/etc/ergo-node/node.toml`. Neither one
deletes data. The rest is yours to delete:

| Directory | Contents |
|---|---|
| `/var/lib/ergo-node` | Chain data and logs. The node can rebuild the chain data. |
| `/var/lib/ergo-walletd` | **Wallet data, which can hold the only copy of a seed.** |
| `/etc/ergo-walletd` | Wallet configuration and credentials that you created. |

On a systemd service with a dynamic user, the first two are links into
`/var/lib/private`. Delete both the link and its target.

## Container image and Compose

`deploy/compose.yml` works from an extracted Linux release archive. The first
start packages the archive's own programs into a local image. It compiles nothing:

```sh
docker compose -f deploy/compose.yml up -d
docker compose -f deploy/compose.yml logs -f node
```

After you extract a newer archive, run the first command with `--build`.
Set `ERGO_NODE_MEMORY` to change the 8 GB memory limit.

To run a published image instead, name it with its digest:

```sh
export ERGO_NODE_IMAGE=REGISTRY/NAME:VERSION@sha256:DIGEST
docker compose -f deploy/compose.yml up -d --no-build
```

No image has been published for 0.17.0 or earlier.

From a source checkout, build the image from source first. This needs several
gigabytes of memory and takes a while:

```sh
docker build -t ergo-node:local .
docker compose -f deploy/compose.yml up -d
```

Both images contain `ergo-node`, `ergo-wallet` and `ergo-walletd`, and run as the
unprivileged user 10001. The Compose file starts only the node.

Compose keeps data in the `ergo-data` named volume, mounts
`deploy/ergo-node.container.toml` read-only, publishes P2P port 9030, and binds
HTTP port 9099 to **host loopback**. Its container API bind is `0.0.0.0` so host
port forwarding works; requests from other containers on the same network can
reach public HTTP routes. Configure authentication and network isolation for
the intended deployment. No master key or named credential is embedded in the
image. The default credential-free configuration closes privileged routes.

With this port mapping the node normally sees requests from the host as coming
from the Docker network's gateway, not from loopback. They are then not exempt
from the request budgets, and all of them together count as one client: one
budget for `/api/v1/*`, one for the Scala-compatible routes, and
`max_connections_per_ip` (128) open connections. The same holds behind any other
NAT. For an indexer, explorer or pool on the host, configure an API credential
and send it as `api_key` (this lifts the budget of the Scala-compatible routes),
or raise the values in `[api.limits]` and `[api.http]`; see
[configuration](configuration.md#apilimits-and-apireadiness).

The container health check uses **liveness**, allowing initial synchronization
to proceed. Load balancers should call `/api/v1/node/readiness`. The startup, liveness and
readiness GET/HEAD probes accept pod-IP and load-balancer Host headers without
allowlist changes. Other API routes require a Host matching `[api] allowed_hosts`
(the container defaults include `localhost`, `127.0.0.1` and `node`); add the
public API hostname when deploying behind a proxy that forwards it. An overridden
configuration which disables or moves HTTP must override the health check too.
Compose requests a five-minute graceful stop and runs with dropped capabilities,
a read-only root filesystem and a small writable temporary directory.

The image runs on the platform of the archive or machine it was built from.
A bind-mounted data directory must be writable by container
UID/GID 10001; named volumes initialize ownership from the image automatically.
Keep application data outside the build context. The `.dockerignore` excludes
common data/secret artifacts, but a custom secret configuration file should
only be mounted at runtime.

When updating a 0.11 data volume, stop the old container before using the new
image. Run the offline upgrade before the first start (use the configured
indexer filename if different):

```sh
docker compose -f deploy/compose.yml run --rm --no-deps node \
  upgrade-data /var/lib/ergo --indexer-db indexer.redb
```

Check the volume path in your Compose configuration; the command and normal
node must use the same data directory. For Kubernetes, run `ergo-node
upgrade-data DATA_DIR --indexer-db NAME` in an init container with the same
volume, UID and image as the node. Alternatively let startup upgrade
automatically and increase `startupProbe.failureThreshold * periodSeconds`
(and the container health-check start period) to cover copying and verifying a
large database. HTTP is unavailable during the upgrade; the example ten-minute
probe budget below may be too short for a 41 GB state. Do not let a probe/restart
loop repeatedly kill the migration. Check free-space and rollback requirements
in [Operating](operating.md#migrating-legacy-redb-databases).

Kubernetes can use the pod IP directly; no `httpHeaders` Host override is needed:

```yaml
ports:
  - name: http
    containerPort: 9099
startupProbe:
  httpGet:
    path: /api/v1/node/startup
    port: http
  periodSeconds: 10
  failureThreshold: 60
livenessProbe:
  httpGet:
    path: /api/v1/node/liveness
    port: http
  periodSeconds: 10
readinessProbe:
  httpGet:
    path: /api/v1/node/readiness
    port: http
  periodSeconds: 10
```
