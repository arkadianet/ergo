# Ergo binaries

One `ergo-<target>.tar.gz` archive per platform (or `.zip` on Windows) contains
`ergo-node`, `ergo-wallet` and `ergo-walletd` (with `.exe` on Windows), licenses, the
changelog, configuration templates, operating docs and `deploy/` examples.
`release-info.json` records the tag, version, source commit, target and all
executable SHA-256s. For Debian and Ubuntu there is also a `.deb`; see
[deployment](deployment.md#debian-and-ubuntu-package). The Linux glibc files need
glibc 2.34 or newer (Debian 12, Ubuntu 22.04); on older systems use the musl
archive, which needs none. Release downloads also include `release.json` and
`SHA256SUMS`; bare binaries and per-file checksum sidecars are no longer published.

Before extracting, download the archive, `release.json` and `SHA256SUMS` from
the same release tag. On Linux, verify just the downloaded platform and manifest:

```sh
awk '$2 == "ergo-x86_64-unknown-linux-gnu.tar.gz" || $2 == "release.json"' SHA256SUMS | sha256sum --check --strict
```

Require two successful checks. Substitute your exact archive basename for other
platforms. On macOS use `shasum -a 256 -c` in place of `sha256sum --check --strict`;
on Windows compare SHA-256s using PowerShell `Get-FileHash -Algorithm SHA256`.
Check that the selected `release.json` target entry agrees with `SHA256SUMS`
on the archive name and hash; it also gives the byte size and executable hashes.
Checksums detect corruption; they do not independently authenticate a release.

Releases after 0.17.0 also carry build provenance: a signed statement that this
repository's release workflow built the file from a given tag and commit. Check it
with the [GitHub CLI](https://cli.github.com/), version 2.68 or newer, signed in
with any GitHub account (`gh auth login`). The `gh` that Ubuntu 24.04 installs is
too old. Put the release you expect after `refs/tags/`:

```sh
gh attestation verify ergo-x86_64-unknown-linux-gnu.tar.gz --repo arkadianet/ergo \
  --signer-workflow arkadianet/ergo/.github/workflows/release.yml \
  --source-ref refs/tags/vVERSION
```

Without `--signer-workflow` a file from any workflow of the repository passes, and
without `--source-ref` a file from another release does. Provenance shows where a
file came from. It does not show that the code is free of defects.

## Status

This independent Rust node is pre-1.0 alpha software. Read
[compatibility and known limitations](compatibility.md) before deploying.
The [security policy](../SECURITY.md) describes private disclosure.

## Running

Extract the archive into its own directory. Check `--version` and `--help`.
For a new install, run the setup wizard and choose a preset, network and sync
mode. Keep the data directory outside the extracted archive so upgrades do not
replace it:

```sh
./ergo-node init --data-dir ../ergo-data
```

The wizard shows absolute paths, validates the configuration and creates a
protected API credential. Run the exact start command it prints, with explicit
`--config` and `--data-dir`, then open the printed dashboard URL (by default
`http://127.0.0.1:9099/`). Send the contents of the printed key-file path in the
`api_key` header or enter them in the dashboard. Never send the hash.
Press Ctrl-C and wait for graceful shutdown to stop the node.

For unattended setup, supply every choice explicitly. Preview without writing:

```sh
./ergo-node init --preset wallet --sync genesis --network mainnet \
  --data-dir ../ergo-data --non-interactive --dry-run --json
```

Remove `--dry-run` to create the files. Genesis sync takes hours to days.
`wallet` and `mining-fast` also offer `--sync fast`, which requires
`--accept-unanchored-bootstrap`: snapshot trust is provisional, so cross-check
its UTXO root against an independently trusted node. `mining-fast` omits
storage-rent claims; `mining-full` includes them and requires the indexer and
genesis sync. Both mining presets need a reward key: `--reward address
--miner-reward-address 9...` with a P2PK address from any wallet, or
`--reward public-key --miner-public-key HEX`. The node hosts no wallet, so
nothing has to be unlocked before it serves mining work. Connect miners
through [ergo-solo](https://github.com/arkadianet/ergo-stratum-rs) or follow
[the Lithos guide](lithos.md). Explorer and full mining also need time for
historical index catch-up.

For a general-purpose node, choose `archival` with `genesis` in the wizard.
Compressed block files make an archive the recommended default. Starting
with 0.21.0, you can also use [operator profiles](configuration.md#operator-profiles)
at startup. The corresponding profile is `archive`. The wizard writes
explicit settings, which take precedence over profile defaults.

Free-space recommendations are provisional. On mainnet: 100 GiB for fast
wallet/mining, 150 GiB for genesis wallet/mining-fast or archival, and 250 GiB
for explorer or mining-full. On testnet: 20, 30 and 50 GiB respectively. Below the recommendation, the wizard needs `--allow-low-disk` or
interactive confirmation; an unknown free-space reading produces a warning.

The wizard creates new configs only. It refuses an existing config or key,
and fast sync requires a new or empty data directory. For the full option
reference, see [configuration](configuration.md#new-install-setup).

To configure by hand instead, or for an existing install, copy the bundled
config, review it, create an API credential and start with an explicit config
and data directory. The bundled config selects mainnet with the extra-index and
serves the API on loopback at `127.0.0.1:9099`:

```sh
cp config/ergo-node.toml ./ergo-node.toml
./ergo-node api-key generate --secret-file ./api-secret.key
# Paste the printed [api.security] section into ./ergo-node.toml before starting.
./ergo-node --config ./ergo-node.toml --data-dir ../ergo-data
```

Keep `api-secret.key` safe and send its secret (never the printed hash) in the
`api_key` header or enter it in the dashboard. Generation requires a new file
in an existing directory; it does not edit the config. To hash an existing
secret, use `./ergo-node api-key hash --secret-file ./api-secret.key`. See
[API authentication](configuration.md#apisecurity).

On Windows use `ergo-node.exe`; inherited ACLs must restrict access to the
secrets directory and key files. On Unix the wizard creates `secrets/` with
mode `0700`, and both the wizard and `api-key generate` create key files with
mode `0600`. The wizard installs no service.

For modes, monitoring, backups and graceful shutdown, read
[operating the node](operating.md). Use `ergo-wallet --help` for wallet
commands. Review [CHANGELOG.md](../CHANGELOG.md) before upgrades. Source build
and contributor instructions live in the
[repository](https://github.com/arkadianet/ergo).

## Check that it is working

The dashboard's Overview names the step the node is on, with its progress,
speed and time left:

- **First minute:** the node connects to peers and starts on block headers.
- **Genesis sync:** headers come first, then blocks. The header count is shown
  against the height peers report. On one test machine the first 600,000 mainnet
  headers arrived in 9 minutes. Blocks take much longer, hours to days depending
  on the disk and CPU.
- **Fast sync:** a chain proof, the headers after it, the state snapshot counted
  in chunks, then the last blocks. The figures stand still for a minute or more
  while the snapshot is installed. Expect tens of minutes on mainnet.
- **Done:** "Your node is up to date". With the search index enabled, address and
  token searches are complete once it reads "Ready".

Without a browser, repeat this command; the heights should rise until `sync_state`
is `at_tip`:

```sh
curl -s http://127.0.0.1:9099/api/v1/node/sync
```

`peer_count` stays above zero on a connected node. `best_header_height` rises first
and `best_full_block_height` follows. During a fast sync, `bootstrap` shows the
snapshot phase and its chunks.

## Standalone wallet

The wallet runs in its own daemon beside the node. Follow
[wallet setup](wallet-setup.md) to create one or to move a wallet from a node
that hosted it.

Use `./ergo-walletd --help` for the daemon and its offline migration command.
The bundled `config/ergo-walletd.toml` selects public watch-only tracking;
`config/ergo-walletd-seed.toml` enables an encrypted seed with an independent
local credential. See [wallet extraction and cutover](wallet-extraction.md)
for API, migration, external-node ownership and rollback instructions.
