# Operating the node

A runbook for node operators: how to build, boot, monitor, back up,
upgrade, and shut down an Ergo Rust node, and what to check when something
goes wrong.

This is an independent, from-scratch Rust reimplementation of an Ergo full
node. It targets strict consensus compatibility with the
[Scala reference client](https://github.com/ergoplatform/ergo) — it accepts
the blocks the reference node accepts and rejects the ones it rejects — but
it is **not** the reference node, and it is pre-1.0 alpha software. Do not
rely on it for funds custody or production infrastructure; see
[`../SECURITY.md`](../SECURITY.md) and the README
[Status](../README.md#status) section.

Contents:

- [Quick start](#quick-start)
- [State modes and how to choose](#state-modes-and-how-to-choose)
- [Fast clean-DB boot (Mode 2 + NiPoPoW)](#fast-clean-db-boot-mode-2--nipopow)
- [First run vs resume](#first-run-vs-resume)
- [Data directory layout and backup](#data-directory-layout-and-backup)
- [Upgrading the node](#upgrading-the-node)
- [Migrating legacy redb databases](#migrating-legacy-redb-databases)
- [Monitoring](#monitoring)
- [API security posture](#api-security-posture)
- [Graceful shutdown](#graceful-shutdown)
- [Troubleshooting](#troubleshooting)

## Quick start

Build the node binary (the workspace pins Rust 1.99.0 via
[`../rust-toolchain.toml`](../rust-toolchain.toml); `rustup` installs it on
first build). See the overview [Building](overview.md#building) section for
the full set of build commands.

```bash
cargo build --locked --release -p ergo-node
```

Start from the operator config template
([`../ergo-node/ergo-node.toml.example`](../ergo-node/ergo-node.toml.example)).
Copy it, edit it, and point the node at it:

```bash
cp ergo-node/ergo-node.toml.example ./ergo-node.toml
./target/release/ergo-node --config ./ergo-node.toml
```

The config path is optional. If `--config` is omitted, the node looks for
`ergo-node.toml` inside the data directory; a missing file is not an error —
built-in defaults apply. Explicit CLI fields take precedence over TOML
fields. The selected profile fills gaps before built-in defaults apply.

With the bundled defaults the node connects on mainnet (P2P port 9030),
persists state under `./ergo-data/`, and serves the REST API on
`127.0.0.1:9099`. The first run performs an Initial Block Download (IBD)
from genesis; later runs resume from the persisted tip. See
[Running](overview.md#running) in the overview for the cargo one-shot form
and CLI help.

For the authoritative description of every config key, read the source
config module — each field is documented next to its type under
[`../ergo-node/src/config/`](../ergo-node/src/config/). Configuration is
unstable until 1.0; keys and shapes may change between minor versions.

## State modes and how to choose

**Choose an archive for a new node.** Compressed block storage has reduced
the cost of keeping history. A genesis sync takes longer up front, but keeps
the blocks for historical queries, independent replay and future indexing.
Budget separately for the UTXO set, extra-index, merges and backups.

### Tier 1 — common deployments

Set `profile` in `[node]` or use `--profile` when starting the node.

| Choose | When you need | Operational check |
|---|---|---|
| `archive` (default) | A full UTXO node with all transaction and extension history | Allow the initial genesis sync to finish. Compare best full and header heights. |
| `explorer` | Indexed address, box and token reads without running a wallet | Readiness waits for the index by default. Watch `GET /blockchain/indexedHeight`. |
| `miner` | External mining with storage-rent self-claims | Configure a [reward key and API credential](configuration.md#mining). Claims need the index and can be partial during catch-up. |
| `fast-sync` | A short first sync with the current UTXO set | Use a new directory and [check the snapshot](#fast-clean-db-boot-mode-2--nipopow). Earlier blocks, the extra-index and claims are unavailable. |

For mining from a snapshot, select `fast-sync` and enable mining. The
normal readiness and fresh-block gates for mining still apply. A profile
change alone cannot fill missing history. To get a full archive today,
sync from genesis in a fresh directory or restore a verified archive backup.
Automatic historical backfill is a [design proposal](design-fast-to-archive.md).

### Tier 2 — advanced and specialized modes

Use a pruned suffix (Modes 3–4) when disk space is the constraint. Use a
digest verifier (Mode 5) to verify transactions against AD proofs without a
UTXO store. Choose `profile = "light"` for a headers-only node (Mode 6).
Pruning still needs current UTXO state. Neither digest mode can serve
boxes or build mining candidates. See the coverage notes below.

### Resolved modes

The [profile defaults](configuration.md#operator-profiles) can be overridden.
The node validates the final combination of `[node]` fields, bootstrap flags
and subsystem settings. Configurations using just those fields still work.

| Mode | Config | Status | Use when |
|---|---|---|---|
| **Mode 1 — UTXO full archive** | `state_type = "utxo"`, `verify_transactions = true`, `blocks_to_keep = -1` | Supported (default) | You want the full UTXO set on disk, can answer box/UTXO queries, and want to run the extra-index (Mode 1 only) or the external miner (any `state_type = "utxo"` mode — see below). |
| **Mode 2 — UTXO snapshot bootstrap** | Mode 1 plus `[node.utxo] utxo_bootstrap = true` | Supported | Clean-DB boot and you want to skip multi-hour genesis replay by installing a UTXO snapshot, then resume normal sync. See the trust caveat below. |
| **Mode 6 — headers-only** | `state_type = "digest"`, `verify_transactions = false`, `blocks_to_keep = 0`, `utxo_bootstrap = false` | Supported | You only need the validated header chain (PoW + difficulty) and never need block bodies, transaction validation, the mempool, or UTXO queries. |
| **Mode 5 — digest verifier** | `state_type = "digest"`, `verify_transactions = true`, `blocks_to_keep = -1`, `utxo_bootstrap = false`, `nipopow_bootstrap = false` | Partial | External replay covers a mainnet voting boundary and additional mainnet/testnet windows, with rollback/replay and corrupted-proof rejection. Bounded process-death reorg recovery is tested for digest and UTXO backends. Broader historical coverage, complete external-window cold-open recovery campaigns and a history-retention policy remain open. |
| **Mode 3 — pruned** | `state_type = "utxo"`, `blocks_to_keep = N > 0` | Partial | A standard pruned config boots — `blocks_to_keep` at or above the rollback-window floor (`keep_versions + SAFETY_MARGIN`, 250 at the defaults) — with `block_sections` eviction. Fresh UTXO stores replay from genesis before pruning; complete activation and retention campaigns remain open. |
| **Mode 4 — pruned + bootstrap** | Mode 3 plus `utxo_bootstrap = true` | Partial | Install/reopen and both NiPoPoW/UTXO orderings are tested. A three-peer test exercises deferred snapshot installation through real header catch-up, full validation of the next mainnet block and restart. Long-running live multi-peer soak remains outstanding. |

The [operating-mode status](compatibility.md#operating-mode-status) describes
current implementation coverage, bounded regression tests and remaining caveats.

With no profile or mode settings the defaults are `state_type = "utxo"`,
`verify_transactions = true`, `blocks_to_keep = -1` and both bootstrap flags off.

Notes on the modes that boot today:

- **Mode 1** keeps the full UTXO set as an on-disk AVL+ tree plus the undo
  log, chain index, headers, and block sections. The `/blockchain/*`
  extra-index requires this full archive (Mode 1 only). Mining and the
  `/utxo/*` box lookups instead require only the UTXO box store, which every
  `state_type = "utxo"` mode keeps — so **mining runs on Modes 1–4** and is
  rejected, at config-load and at the runtime gate, only on the digest modes
  (5–6), which retain no box store to build candidates from.
- **Mode 2** jumps to a UTXO snapshot at a Scala-aligned snapshot height
  instead of replaying from genesis, then resumes block sync from
  `snapshot_height + 1`. Re-install is suppressed on subsequent boots via a
  persistent marker, so leaving `utxo_bootstrap = true` set across restarts
  is safe. **Trust caveat:** snapshot trust verification against the
  header's state root is provisional pending a Scala-oracle vector — before
  treating the bootstrapped UTXO state as authoritative, cross-check the
  installed root against a known-good reference manifest. To use a
  `[chain] checkpoint` (below), disable NiPoPoW bootstrap.
- **Mode 6** never requests block sections and force-disables the mempool.
  `blocks_to_keep` must be exactly `0`
  for this combo.

Config consistency is enforced at load time, mirroring four of the Scala
reference node's five `consistentSettings` rules (R1, R2, R3, R5), plus one
local rule with no Scala counterpart (R6, below). The ones operators trip
most often:

- `verify_transactions = false` requires `state_type = "digest"` (R1).
- `[indexer] enabled = true` is incompatible with `blocks_to_keep >= 0` and
  with `utxo_bootstrap = true` — the extra-index requires a full archive
  (R2).
- `[node.nipopow] nipopow_bootstrap = true` requires `utxo_bootstrap = true`
  **or** `blocks_to_keep >= 0`; a plain full archive cannot also
  NiPoPoW-bootstrap (R3). Pruning alone does not replace the blocks below the
  proof, so a UTXO node without `utxo_bootstrap` ignores the setting with a
  warning and syncs all headers.
- `state_type = "digest"` rejects `[mining] enabled = true` and
  `[indexer] enabled = true`.
- `[node.nipopow] nipopow_bootstrap = true` is incompatible with a
  `[chain] checkpoint` (R6, local — see
  [Mode 2 trust anchor](#mode-2-trust-anchor-chain-checkpoint) below).

### Mode 2 trust anchor (`[chain] checkpoint`)

A Mode 2 install adopts, wholesale, a UTXO state this node never computed.
Two links make that safe:

1. **Manifest to header.** The manifest id is checked against
   `header.state_root` at the snapshot height, so the installed tree is the
   one the chain committed to at that height.
2. **Header to operator anchor.** The header chain itself is only
   PoW-validated, and PoW is a cost, not an identity. Scala closes this with
   the operator-supplied `ergo.node.checkpoint`, enforced *in header
   validation* — which is the only layer that fires on a Mode 2 bootstrap,
   because no full block below the snapshot height is ever applied, so a
   full-block-level checkpoint never runs at all.

This node implements link 2 as `[chain] checkpoint = { height, block_id }`.
With it set:

- A header at exactly `height` whose id is not `block_id` is invalid and its
  sender is penalised — on the normal header pipeline, on locally mined
  headers, and on the headers carried by a NiPoPoW proof (which are written
  without going through the normal pipeline).
- A UTXO snapshot at or above `height` is **refused** unless this node's own
  header chain materialises that height with the pinned id — i.e. unless the
  anchor was actually passed on the way up. A missing row (a NiPoPoW-sparse
  header chain that skips the checkpoint height) is a refusal, not a pass: an
  anchor never observed proves nothing about the chain that produced the
  manifest. Pick a checkpoint height the proof will carry, or clear the
  checkpoint if you accept an unanchored install.
- A snapshot strictly below `height` installs unconditionally; the anchor is
  still enforced later, on the headers that reach it.

**No mainnet or testnet value is suggested here, on purpose.** The anchor is
worth exactly as much as the trust you place in where the pair came from; a
value shipped in this repository would only re-anchor you to this repository.
Take the `(height, block_id)` from a source you trust — your own
long-running node, an explorer you audit, an operator you know — and pin it
yourself. Absent by default, matching Scala's `checkpoint = null`.

Note the divergence from Scala's shipped `mainnet.conf`, which sets
`ergo.node.checkpoint` to a baked-in pair and therefore enforces the header
checkpoint by default. This node keeps that baked-in pair as the *script*
checkpoint only (`script_validation_checkpoint_*`) and leaves the header
anchor to the operator; setting `[chain] checkpoint` to the same pair
reproduces Scala's mainnet behaviour exactly.

**R6: `[chain] checkpoint` and `nipopow_bootstrap` are mutually exclusive.**
A NiPoPoW-bootstrapped node's header chain is deliberately sparse — it
materialises only the proof's prefix and its dense suffix window, nothing
else. A checkpoint height outside that window is a height this node will
*never* hold a header for, which makes the anchor check above refuse the
Mode 2 install forever: the node boots, syncs, and then silently never
installs. The dense window's start depends on a proof that has not been
fetched yet at config-load time, so it cannot be checked here — the only
honest rule is to reject the combination outright. To use both: bootstrap
without NiPoPoW first (a full header sync materialises every height, so the
anchor is always observable), or drop the checkpoint and accept a PoW-only
anchored install.

**Mode-sentinel safety:** UTXO and digest data directories are not
interconvertible in place. A boot-time check refuses a `state_type` that
disagrees with the value recorded in an existing data directory before any
migration runs — to switch backends, use a fresh `data_dir`.

## Fast clean-DB boot (Mode 2 + NiPoPoW)

For a fast first boot on mainnet, combine the UTXO snapshot bootstrap
(Mode 2) with the NiPoPoW header bootstrap. Start with this minimal config
and an empty data directory.

```toml
[node]
profile = "fast-sync"
```

This selects `[node.utxo] utxo_bootstrap = true` and
`[node.nipopow] nipopow_bootstrap = true` with the usual quorum of two.
NiPoPoW supplies a proof and dense header suffix. Mode 2 downloads and
installs the UTXO chunks. Remove any explicit `[indexer] enabled = true`
or bootstrap flags set to `false` before using this recipe.

End-to-end, this has been observed to take on the order of tens of minutes
from an empty `data_dir` to "bootstrap complete" on mainnet — far shorter
than a multi-hour full IBD, though the exact time depends on peer quality
and bandwidth.

Operator notes:

- `p2p_nipopows` is the number of valid proofs that must confirm a proof, itself
  included, before the node applies it. Each must come from a peer the node
  asked, and from another address. Nodes take the proof they serve at the same
  height, about every 72 days on mainnet; an older proof from a node that was
  offline then does not count for the current one. The default of `2` matches
  the Scala mainnet setting. Raise it to require more confirmation at the cost
  of a longer wait. It must be at least `1`; with `1` nothing confirms the
  proof.
- The node checks the structure of a proof and the work, time and difficulty of
  the headers in it. On mainnet a proof must also lie above height 1,800,000.
- A proof leaves out most headers, and the node never sees those. Fast boot
  therefore relies on the peers that answer more than ordinary header sync does,
  on testnet still more than on mainnet. Compare the best header id with a node
  you trust, or sync all headers if that is not enough for you.
- If 10 minutes after the first request there is no quorum, and a peer sent a
  proof that could not be used or that confirms no other, the node gives up on
  proofs and syncs all headers from genesis. It logs `NiPoPoW: giving up on proofs`.
- Start the combined bootstrap from an empty `data_dir`. After the proof has
  been applied the node can be stopped and started again at any time; a
  snapshot download that was not finished starts over. In a directory that
  holds headers from an ordinary header sync but no proof and no full block,
  the header sync continues and no proof is requested.
- The Mode 2 trust caveat above still applies: cross-check the installed
  UTXO root before trusting the state.
- This recipe cannot be combined with a `[chain] checkpoint` (R6, above) —
  the node rejects that combination at load time. A NiPoPoW-bootstrapped
  header chain is too sparse to guarantee the anchor height is ever
  observed, which would otherwise make the Mode 2 install refuse
  permanently once headers and chunks are already synced.

## First run vs resume

**First run (IBD).** On an empty `data_dir`, a Mode 1 node performs an
Initial Block Download from genesis: it downloads and validates headers
first, then downloads block sections and applies blocks, advancing the best
full-block height behind the best header height. The best header tip and the
best full-block tip are tracked independently, so during IBD you will see
headers run ahead while full blocks catch up. Watch progress via the logs or
`GET /api/v1/node/sync` (see [Monitoring](#monitoring)).

A first run with `utxo_bootstrap` and/or `nipopow_bootstrap` set installs
the snapshot / applies the proof instead of replaying from genesis — see
[Fast clean-DB boot](#fast-clean-db-boot-mode-2--nipopow).

**Resume.** On a populated `data_dir`, the node reads the persisted tip from
the state DB and resumes sync from there. The pending-block queue is
recovered from the store at boot, so an interrupted IBD picks up where it
left off rather than restarting. Because block commits during IBD may use
relaxed durability (see `--ibd-flush-interval` below), a hard crash can
require replaying up to the flush-interval's worth of recent blocks from
peers on the next start — this is automatic. Headers are made durable with
the next block, or after 10 to 15 seconds when no block follows, so a crash
during header sync repeats the last seconds of it.

`--ibd-flush-interval N` (default `500`; `0` = always durable) controls how
often, in blocks, IBD forces a durable flush. A larger interval trades crash
recovery work for IBD throughput. Exiting IBD forces a durable flush of any
pending non-durable commits.

At the tip the node waits for the disk once in 8 blocks, or
after 30 minutes. A crash, a `kill -9` or a power cut therefore takes the node
up to 8 blocks back. It starts as fast as usual, fetches those blocks from its
peers and applies them again. The index seals only history outside the
rollback window of the durable chain. It rebuilds the recent part at startup. A
clean shutdown, a reorganization, and a block mined by this node or handed to
it with `POST /blocks` are on disk at once. With `--ibd-flush-interval 0` every
block of the state is, also at the tip. Events for blocks that are applied again
are sent again, see [events](events.md#sequence--resume-semantics).

## Data directory layout and backup

`data_dir` defaults to `./ergo-data`. Override it with `--data-dir <path>`
or the top-level `data_dir` key. The node creates the following under it:

| Path | Holds | When present |
|---|---|---|
| `state.redb` | Headers, chain index, undo log, parameters, state metadata and references to block files. May include older wallet tables and sections awaiting conversion | Always |
| `blocks-<store id>/` | Transactions and extensions in `b-*.blk`, AD proofs in `p-*.blk` | Once the node stores sections in files |
| `old-blocks-<id>.redb` | Original database the node still reads during conversion | Until the node has checked the sections and retired the source |
| `state.tree/` | The nodes of the UTXO state tree, about 1 GB on mainnet; of no use without `state.redb`, and `state.redb` of none without it ([state tree files](state-tree-files.md)) | UTXO mode only |
| `state-snapshot/` | The state snapshot this node serves to nodes that bootstrap from one, about 1 GB on mainnet | From the first snapshot height (every 52,224 blocks) the node reaches at the tip; UTXO mode only |
| `peers.redb` | Peer address book (known peers + bans); independent of the consensus DB. A damaged one is renamed and started anew | Always |
| `wallet/` | Encrypted wallet secret storage an earlier release left; the node never opens it | Until `ergo-node wallet-legacy-purge --remove-keystore` |
| `wallet-handoff/` | Verified copy of that legacy wallet for `ergo-walletd adopt` ([wallet setup](wallet-setup.md)) | From the first start with a legacy wallet until it is adopted |
| `indexer.redb.files/` | Extra index for boxes, addresses, transactions, templates and tokens | When the index has been started. The base name is configurable |
| `indexer.redb` | Previous table index | Before the upgrade or when retained |
| `webhooks.redb` | Private webhook registrations, signing secrets, delivery history, pending retries and bounded realtime replay | When the API listener is enabled |
| `logs/` (or the configured `[logging.file].dir`) | Rotated log files | Only when `[logging.file]` is configured |
| `ergo-node.toml` | Config file, when you keep it in the data dir | Operator-placed |

The node hosts no wallet: it does not open or create the `wallet/` secret
directory, writes no wallet tables, and returns `410 wallet_moved` with
`[wallet] daemon_address` for wallet-owned routes.

Each redb file is updated under its own transactions; the consensus state DB
applies every block under a single atomic commit (undo log, chain index and
state meta land together or not at all). That commit also names the block sections in the block
files and, for UTXO nodes, the record of changes in `state.tree/`.

**State snapshot.** At a snapshot height the node writes the file in the
background while blocks go on, then removes the previous one, so for about a
minute it needs the space twice. It keeps 2 GiB of the disk free: with less, or
after a write error, it logs that there is no snapshot and goes on without one.
A restart finds a complete file again and removes an unfinished one. The folder
can be deleted while the node is stopped, and a backup does not need it.

**Backup.** Keep the whole data directory together. In particular,
`state.redb` needs its matching block files, any unfinished conversion
and, in UTXO mode, `state.tree/`. Include the optional file index or
allow time for a rebuild. Back up custom paths outside the directory
separately. See [offline backup and restore](operator-recovery.md).
A filesystem snapshot taken while the node runs must capture every volume
in a single consistent snapshot. To copy ordinary files, stop the node first.

**Windows.** Keep regular verified backups on another volume, including
during normal operation after the upgrade. The node flushes new block files,
but power loss could leave a filename missing even if the database recorded
it. The node stops on restart if a referenced file is missing. Follow
[Windows power-loss recovery](operator-recovery.md#windows-power-loss).

```bash
# stop the node (see Graceful shutdown), then:
cp -rp ./ergo-data /backup/ergo-data.$(date +%Y%m%d)
# restart the node
```

On Unix a data directory the node creates has mode `0700`, and its databases
`0600`. Directories and files that exist keep their mode. The node warns at
startup when every user of the host can write to them.

Keep backups private: `webhooks.redb` contains unencrypted HMAC signing secrets,
and `wallet/` contains encrypted wallet secrets. Preserve their permissions.

**Restore.** Stop the node, drop the backed-up directory back into place,
and start. Note that the recorded `state_type` is pinned in the data
directory — restore a UTXO backup only into a UTXO-configured node, and a
digest backup only into a digest-configured node.

## Upgrading the node

For 0.20.0, read [upgrading block storage and the index](storage-upgrade.md)
first. Plan for a state copy before startup and a longer period of HTTP 503
on `/blockchain/` while the index rebuilds.

1. Read the release notes / [`../CHANGELOG.md`](../CHANGELOG.md) for the
   version you are moving to.
2. Stop the node gracefully (see [Graceful shutdown](#graceful-shutdown)) so
   the final state commit and a clean redb close complete.
3. Back up `data_dir` (see above) before any cross-minor upgrade.
4. For a redb 2.6 → 4 upgrade, review the [automatic database upgrade](#migrating-legacy-redb-databases)
   and space requirements below. Other upgrades follow their release notes.
5. Swap in the new binary and restart against the verified config and
   `data_dir`.

Notes:

- Tags with a prerelease suffix (for example `v0.11.0-rc.1`) are marked
  **pre-release** on GitHub. A plain version tag is not marked pre-release;
  pre-1.0 compatibility and readiness limits still apply;
  treat any pre-1.0 deployment as experimental.
- Configuration is unstable until 1.0 — a minor-version upgrade may rename
  or reshape config keys. Check the log for `unknown key in the config file`
  after an upgrade; such a key has no effect.
  Re-check your config against the updated
  [`../ergo-node/ergo-node.toml.example`](../ergo-node/ergo-node.toml.example)
  after a minor upgrade.
- A block an earlier version rejected is validated again by the rules of the new
  one at the first start, so a node that stood on another branch because of such
  a rejection returns to the chain with the most work by itself. See
  [operator recovery](operator-recovery.md#repairing-a-chain-held-back-by-validation-marks)
  for branches it cannot switch to.
- Across a consensus change (a soft/hard fork), the upgrade itself is a
  binary swap, but the node's job is to track the same chain the Scala
  reference node tracks. Because this is an independent reimplementation,
  upgrade to a release whose notes state it covers the activated rules
  **before** the activation height, and keep the
  [Status](../README.md#status) and [`../CHANGELOG.md`](../CHANGELOG.md)
  in view. If in doubt around an activation, cross-check the node's tip and
  verdicts against a Scala reference node.

## Migrating legacy redb databases

Version 0.12 upgrades redb 2.6 file-format v2 databases **automatically on
startup**, before opening node storage or starting networking. Stop 0.11
cleanly, disable its automatic restart, and keep a complete external backup of
the stopped data directory (including `wallet/` and config). Install the new
binary and start with the same configuration. A large archival database can
take a long time to copy and verify; progress reports the path, file size,
elapsed time, copy bytes, verification tables and rows every five seconds.

The inventory is `state.redb` (UTXO/digest and any legacy wallet tables),
`peers.redb`, `webhooks.redb`, and `[indexer] db_filename` (default
`indexer.redb`). Encrypted wallet secrets, the private mining queue, mining
policy/history and maintenance journals are files/JSON, not separate redb
databases. Missing databases are left for normal startup to create; current
files are skipped. A stale 0.11 (redb 2.6) indexer, with schema below current,
is deleted **first** through the crash-safe journal, freeing space for the state
upgrade even when ample space and a registered schema migration path exist.
After the state upgrade it rebuilds from genesis in the background while the
node mines. Rolling back to 0.11 also rebuilds a deleted index. A legacy indexer
already at the current schema is converted and kept.

Indexes already using redb 4 migrate in place in the background when their
schema has a registered path. Schema 2 migrates to schema 3 in one atomic
transaction: token metadata is recomputed from issuing boxes and wrapped-script
template entries are added, preserving indexed height and rollback history.
Node startup returns a `migrating` handle without exposing the store; indexed
data routes return 503 `indexer-migrating` and rent self-claims pause quietly
while API, P2P and mining run. On shutdown, uncommitted schema migration is
aborted and schema 2 remains available for the next boot. Unsupported versions
and failed schema migrations rebuild in the background. Progress logs report
scanned boxes, changed tokens, affected boxes/templates and elapsed time every
ten seconds. The [developer migration guide](../ergo-indexer/docs/indexer-schema-migrations.md#011-upgrade-policy)
explains why stale 0.11 indexes rebuild instead of undergoing synchronous
file-format conversion.

To retain stale derived data explicitly, pass `--keep-stale-indexer` to the
offline command, or set `[store] auto_upgrade_keep_stale_indexer = true` for
startup (default `false`). This retains the legacy file as a rollback backup
and rebuilds the index, including for schema 2. Retention frees no space and
may prevent upgrading on a nearly full disk. `--keep-stale-indexer` conflicts with `--discard-backups`.

To perform the upgrade separately from startup, using the new binary:

```bash
./ergo-node upgrade-data ./ergo-data
# Use exactly your [indexer] db_filename if it differs from the default:
./ergo-node upgrade-data ./ergo-data --indexer-db archive-index.redb
```

This command does not load configuration or start networking. Supply the same
data directory and indexer path that normal startup will use. Names ending in
`.redb2-backup` and directories ending in `.redb-upgrade` are reserved artifacts. Both paths share
the startup implementation and an exclusive `.ergo-node.lock` held throughout
upgrade; startup keeps that lock until shutdown. Never remove the lock file.
Legacy database writer locks also reject a running 0.11 node. A completed
`upgrade-data` run reports a no-op on repetition.

Automatic conversion can be disabled:

```toml
[store]
auto_upgrade_legacy = false
```

It defaults to `true`. With conversion disabled, startup checks the inventory
without writing database files and fails with `ergo-node upgrade-data` guidance
when legacy files or an unfinished upgrade exist.

**Space and backups.** Before each copied database, the upgrader requires free
bytes on that filesystem equal to its file size plus the larger of **10% or
256 MiB**. The query uses the path's filesystem (`statvfs` on Unix,
`GetDiskFreeSpaceExW` on Windows), including container overlay mounts. If free
space cannot be determined, the node warns and proceeds: this check is a
preflight, and an out-of-space copy still fails safely. Conversion may still
fail if other processes consume that space;
originals remain recoverable. Each original becomes `<filename>.redb2-backup`
after its replacement passes both readers' integrity and typed row verification.
The verified file and the rename directories are synced. State, peer and
webhook backups are retained by default; stale indexer backups are retained
only on explicit request. A 41.7 GiB state needs about 45.9 GiB free for its
copy; deleting a stale 42.2 GiB index can make an upgrade fit a drive with
24 GB initially free.

The rebuilt index still needs about as much space as the deleted index. When
the indexer is enabled, startup warns if free space after the upgrade is below
that size. Keeping both state copies can leave too little space for rebuilding.
Every startup, even with automatic conversion disabled, logs a **WARN** for
each `*.redb2-backup` with its path and size. These backups are plain files the
node never opens: deleting them is safe while it runs once you are satisfied
with the upgrade. Alternatively, stop the node and run the command below.

If space is limited, free space or explicitly discard rollback copies:

```bash
./ergo-node upgrade-data ./ergo-data --discard-backups
# Add --indexer-db archive-index.redb if configured.
```

This deletes each legacy backup immediately after the verified replacement
is durable; the stale indexer is already deleted by default. The
command logs that **rollback to 0.11 then requires an external backup**. It also removes retained backups from earlier attempts when their current database
opens read-only, or when the only indexer copy is a stale schema-2 backup. It
refuses to delete the only surviving copy of any other database. The same
per-file space check still applies. Startup keeps backups of migrated
databases; discarding those automatically requires this explicit command.

For another disk, the existing copy-only converter remains available:

```bash
mkdir ./ergo-data-redb4
./ergo-node migrate-redb ./ergo-data/state.redb ./ergo-data-redb4/state.redb
```

Stop the node first; migrate each required legacy database to the other disk,
copy current databases, config and `wallet/` with permissions intact, then
switch `data_dir` only after all files succeed. Omit a stale indexer to let the
new node rebuild it. The destination must not exist. Unknown table types,
multimaps, persistent savepoints, unsupported formats and malformed metadata
fail closed; the converter never replaces the source or an existing destination.

**Interruption and recovery.** SIGINT/SIGTERM cancels copying or verification,
cleans private temporaries and retains originals. If a signal arrives during
the short journaled rename sequence, that sequence finishes before interruption
is reported. Any failure exits non-zero with its reason. A kill or crash can
leave `<filename>.redb-upgrade/`; rerun `upgrade-data` or start with automatic
conversion enabled. The journal discards an unverified copy while retaining
its original, or finishes installing a durably verified copy before handling
its backup. Recovery honors a discard decision already recorded in the journal,
even when the retry uses default startup settings. Existing rollback backups
are never replaced. Do not manually
delete upgrade journals or copies between the two renames. An unclean legacy
indexer whose schema cannot be read without repair is treated as stale with a
warning, and deleted by default (or retained on explicit request), without
repairing the source. Clean legacy indexes below the current schema follow the
same rebuild policy; current-schema legacy indexes are always converted.
State, peers and webhooks still require verified conversion; recovery happens
only in the converter's private copy. Windows shares the converter's portable directory-sync limit;
use an external stopped-directory backup for power-loss recovery there.

**Rollback to 0.11.** Version 0.11 cannot open upgraded files. Blocks and wallet
observations recorded only by 0.12 must be downloaded/scanned again.

1. Stop the new node, disable automatic restart, and keep the new directory
   separately if you want to preserve its later history. Finish any interrupted
   upgrade with `upgrade-data` before following the completed-upgrade commands
   below. Alternatively restore the entire external pre-upgrade backup.
2. Restore **every** retained legacy database over its current file, including
   an explicitly retained stale indexer backup. For the default filenames:

   ```bash
   cd ./ergo-data
   for file in state.redb peers.redb indexer.redb webhooks.redb; do
     if [ -f "$file.redb2-backup" ]; then
       mv -f -- "$file.redb2-backup" "$file"
     fi
   done
   ```

   Replace `indexer.redb` with the configured indexer filename/path. This is an
   offline rollback action; never run it while either binary is running.
3. Remove redb 4 databases that the new binary created where no legacy file
   existed before the upgrade, or the stale indexer was deleted. In particular,
   if the indexer, peer or webhook
   database had no pre-upgrade file/backup, remove that newly created file:
   `rm -- indexer.redb`, `rm -- peers.redb`, or `rm -- webhooks.redb`, as applicable.
   Do not delete `state.redb` if its backup is unavailable: restore the external
   backup instead. With `--discard-backups`, restore the **whole** external
   stopped-directory backup; there are no local originals to roll back to.
4. Restore the 0.11 binary and configuration. Restore the pre-upgrade `wallet/`
   too if its secrets/configuration changed after upgrading. Start 0.11 against
   the restored directory, then confirm the tip and wallet balances. Keep all
   database files from the same stopped-node snapshot.

The indexer now uses `Durability::Immediate` for every apply and repair commit.
This replaces redb 2.6's `Eventual`: commits have a synchronous durability
boundary on every supported OS, which can increase indexer flush latency.
The state store retains its existing IBD policy (`None` between periodic
`Immediate` boundaries); this upgrade does not weaken durable commits.

## Monitoring

All monitoring surfaces are on the operator API port (`[api] bind`,
default `127.0.0.1:9099`). There is no separate metrics listener.

**Prometheus `/metrics`.** `GET /metrics` returns Prometheus text
exposition. Every metric is a projection of the same state the JSON API
serves — no extra node state. `/metrics` is **not** authenticated; keep the
API bound to loopback or front it with an authenticated reverse proxy before
scraping over a network.

```yaml
scrape_configs:
  - job_name: ergo-node
    scrape_interval: 15s
    metrics_path: /metrics
    static_configs:
      - targets: ['127.0.0.1:9099']
```

[Metrics, alerts and dashboard](metrics.md) lists every metric and describes the
alert rules and the Grafana dashboard in `deploy/`.

**Health.** `GET /api/v1/node/readiness` answers `200` when the node is synced
and fresh, and `503` otherwise, with a JSON body either way: `reasons` says what
is missing and `started` whether the runtime runs. Its `health.status` looks at
block progress alone and is `ok`, `stalled`, `disconnected`, `rejecting` or
`wedged`. It stays `ok` during the initial sync, when `ready` is still false;
`health.behind` is the distance from the header tip to the full-block tip. `ok`
does not prove progress: a node whose blocks are within two of its header tip is
not called stalled, however old that tip is. Poll
[`/api/v1/node/readiness`](operator-controls.md) to decide whether to send
traffic to the node and `/api/v1/node/liveness` to decide whether to restart it.
Both also confirm that a shutdown has completed: the connection refuses once the
process exits.

**Sync progress (JSON).** For ad-hoc inspection, `GET /api/v1/node/sync` and
`/api/v1/node/info` return JSON views of the same data the metrics project. During IBD, watch `best_header_height` and
`best_full_block_height` climb and the gap between them close.

**Web UIs.** The node serves a single-page operator dashboard at `/` with
eight sections — Overview, Explorer, Peers, Mempool, Mining, Voting, Wallet
and Activity — Scala API docs at `/swagger`, and RUST API docs for the `/api/v1/*`
and Rust-only `/blockchain/*` surface at `/swagger/native`, explained in [native-api.md](native-api.md). These pages are public; the
dashboard reads the public `/api/v1/*` endpoints. The node hosts no wallet: the wallet UI
is served by `ergo-walletd`. The dashboard's Wallet section links to the
daemon at `[wallet] daemon_address`, which it reads from the public
`/wallet/ui` route's `410 wallet_moved` answer, and lists the steps that set
up a new wallet or move an earlier release's wallet to the daemon.

While the node syncs, the Overview names the step it is on (headers, state
snapshot, blocks or search index) with its progress, speed and time left. The
target of the header step is the median height that peers report, or an estimate
from block times when fewer than three report one. The page reports a stopped
sync after it has itself watched the step's count stand still: for one minute
when the node's `sync_state` is `stalled`, for three minutes otherwise. Three
cases differ:

- A step without a count (the NiPoPoW proof, and the snapshot steps other than
  the chunk download) is reported as soon as `sync_state` is `stalled`.
- The search for a state snapshot is also reported when the headers are complete
  and the bootstrap started more than five minutes ago.
- With 720 or fewer left, or before a target is known, the header and block
  steps are reported only while `sync_state` is `stalled`.

A hidden tab makes no requests, and an untouched one polls less often. An answer
with an error code is named as such, and a `429` as the request limit. Neither
counts as a lost connection. The exceptions are `502` and `504`: a reverse proxy
sends them when it cannot reach the node, so the page shows "API unreachable" and
"Connection lost". The dashboard's reads are compressed when the browser offers gzip, and
its scripts and stylesheets are sent again only after an update. Notable endpoints
the dashboard surfaces and operators can poll directly:
`GET /api/v1/events` (the bounded node event ring, up to 512 buffered
entries), `GET /api/v1/indexer/status` (indexer self-repair progress), and
`GET /api/v1/mining/miner-stats` (per-miner block attribution).

**Logs.** The node logs via `tracing` to stderr by default, plus an optional
rolling file appender when `[logging.file]` is configured. `[logging] format`
selects `"text"` (default, human-readable) or `"json"` (for log shippers
like Loki / Elasticsearch / Datadog). The `RUST_LOG` environment variable
overrides `[logging] default_level` at runtime. Useful filters:

```bash
RUST_LOG=ergo_sync=info,warn     # sync progress without the chatter
RUST_LOG=ergo_mempool=debug,info # mempool admission decisions
RUST_LOG=ergo_p2p=debug,info     # P2P handshake / disconnect events
```

### Storage failure events

Storage diagnostics use stable `event` fields in both text and JSON logs:

| Event | Meaning |
|---|---|
| `storage_io_failure` | The first observed redb I/O failure. This is the initiating fault; preserve this event. |
| `storage_health_transition` | redb returned `PreviousIo`; the open database handle is poisoned and rejects later operations. |
| `storage_operation_failed` | A non-I/O persistence failure, or a first failure after the handle was already poisoned. |
| `storage_error_summary` | Periodic summary of identical suppressed repeats. |
| `api_response_failure` | Safe HTTP boundary classification with request-span correlation; request bodies, query strings, path values, API keys, and headers are not logged. |

The detailed storage events include `subsystem`, `component`, `database_path`,
`operation`, `error`, `error_debug`, `error_chain`, `error_class`,
`io_kind`, `raw_os_error`, and current full-block/header heights when
available. Persist-worker events report worker-owned chain heights from the
last successful batch and expose the final queued block as `attempted_height`.
A `PreviousIo` transition also includes
`initiating_io_observed`, `initiating_io_operation`, and the initiating errno
when the original I/O event was seen by this process.

For incident triage, find the earliest `storage_io_failure` for the database
path and use its `io_kind`/`raw_os_error` to investigate the host or
filesystem. Later `PreviousIo` messages are symptoms: redb deliberately keeps
that handle unusable after an I/O failure. Do not treat a
`storage_health_transition` as the root cause when an earlier
`storage_io_failure` exists. Identical repeats emit once immediately, then at
most one `storage_error_summary` per five minutes while failures continue;
the summary carries the suppressed count and first/last-seen times. Suppression
uses stable component, operation, database, and error-class identity rather
than rendered IDs or heights. The global identity cache is capped at 128
least-recently-used entries.

The regular `node_heartbeat` event includes `storage_health`,
`storage_io_failures_total`, `storage_previous_io_failures_total`, and
`storage_errors_suppressed_total`. Healthy heartbeats remain a single line.

**Storage-error counter and restart recovery (issue #281).** Every reported
storage failure — state store, indexer store, or peer address book — also
increments one of `ergo_node_storage_errors_state_total` /
`_indexer_total` / `_peers_total` and updates `last_storage_error` in
`GET /api/v1/node/sync`. The state/indexer events above (`storage_io_failure`
etc.) carry a `store` field (`state` / `indexer`) and a stable `code` field
(`storage_error:<store>`) so the incident-snapshot trigger dedupes correctly;
the peer address book, which does not share this module, logs its own
`storage_error` ERROR event with `store = "peers"` at the same write-through
sites. This is the counter `block_apply_errors_total`
cannot see: that one only fires on VALIDATION rejections, so a persist-layer
fault — redb returning `Previous I/O error occurred. Please close and
re-open the database.` after a real disk hiccup — used to leave the node
frozen with every apply/rejection counter reading zero.

**A node whose state database fails stops by itself.** redb refuses every write
after an I/O error until the database is opened again. When that happens to
`state.redb` (a full disk, a failing disk, a remount), or the background writer
fails for another reason, the node logs one error with the path, the cause and
the free disk space, shuts down and exits with status 1. No block is marked
invalid because of it, and the next start continues from the last stored block.
Free disk space or check the disk, then start the node again; the systemd unit
and a container restart policy do that on their own and keep trying while the
cause remains.

The index and the peer address book can fail independently of the node.
Use `ergo_node_storage_errors_indexer_total` and
`ergo_node_storage_errors_peers_total` to distinguish them. Both counters
start at zero. The index worker retries after file errors and can count
more than one failed attempt. A planned pause to preserve free space
does not increment the counter. Check the logs for the affected volume.
After a persistent peer database error, fix the disk problem and restart.

**Live vs. snapshot-sourced (why this survives the wedge that motivated
it).** `storage_errors_state_total`, `storage_errors_indexer_total`, and
the state/indexer half of `last_storage_error` are read LIVE — straight
from process-global atomics — on every `/api/v1/node/sync` and
`/metrics` call, the same way the starvation-free telemetry fields
(`rss_kb_live` etc., issue #266) are. This is deliberate, not
incidental: the exact failure this counter exists to catch (a poisoned
redb handle during block apply) is also the one most likely to wedge the
action loop, which is what publishes the periodic snapshot every other
`/status` field is sourced from — a snapshot-sourced counter would freeze
at its pre-wedge value forever, precisely when an operator needs it most.
`storage_errors_peers_total` is the one exception: `ergo-p2p`'s
`PeerManager` is owned single-threaded by the action loop and keeps its
counter on plain (non-`Sync`) `Cell`/`RefCell` fields, so it cannot be
read from the API task the way the state/indexer atomics can — it stays
snapshot-sourced and can lag (or read stale) during a wedge, same as
every other snapshot-fed field.

## Dry-running a transaction (the one recommended path)

To validate a transaction, signed or not, against current state **without
broadcasting**, use `POST /api/v1/transactions/check` — it runs the real
validation (current UTXO + mempool context) and lists everything that is
wrong, down to the false conditions of a contract. See
[checking a transaction](transaction-check.md). `GET /api/v1/mempool/fee-estimate`
and `GET /api/v1/transactions/{tx_id}/status` are the neighbouring reads.

The `/api/v1/script/*` playground (compile / execute / explain) is the CONTRACT-developer surface: single-script reduction with
traces, not whole-transaction validation. If you hold a full unsigned tx,
`transactions/check` is the path; reach for `script/*` when iterating on
a guard script itself. Typed event push for consumers is documented in
[events.md](events.md).

## Shadow validation

Opt-in mode that live cross-checks this node's chain against a Scala
reference node and alerts on divergence. The reference implementation cannot
watch itself; this node can watch it — if either implementation ships a
consensus bug, shadow operators know first, with a machine-readable diff.

```toml
[shadow]
enabled = true
reference_url = "http://127.0.0.1:9053"   # a Scala node you trust
# interval_secs = 30        # compare cadence
# lag_tolerance = 3         # compare this many blocks below min(tips)
# stall_gap_threshold = 10  # reference ahead by more than this AND we
                            # are not advancing => tip_stall
# request_timeout_secs = 5
```

Two signals, both cheap (two reference REST reads per tick, never on the
block-apply path):

| Signal | Meaning | Consensus-bug class |
|---|---|---|
| `header_mismatch` | different canonical header id at a depth-floored height | accept-invalid (we kept a branch the reference refused) |
| `tip_stall` | the reference's full-block tip advances while ours does not | reject-valid (we refused a block the network accepted) |

Surfaces: `ApiStatus.shadow` on `GET /api/v1/node/sync`, `shadow_divergence` on
`GET /api/v1/events` + the WS bus, and four `/metrics` series
(`ergo_node_shadow_divergence_total`, `_last_compared_height`,
`_reference_unreachable`, `_diverged`) — emitted only when the mode is
enabled, so "absent" and "quiet" stay distinguishable. Alert on
`increase(ergo_node_shadow_divergence_total[10m]) > 0` and on prolonged
`_reference_unreachable == 1`.

False-positive discipline is built in: compares run below a lag floor, a
`header_mismatch` must reproduce on two consecutive ticks, an unreachable
reference is a gauge (never an event), a node **catching up** is not a
stall (the stall signal requires no local progress), and a confirmed
divergence fires one event per incident.

### Divergence fired — who is wrong?

Work the list in order; stop at the first decisive answer.

1. **Is it still active?** `curl :9099/api/v1/node/sync | jq .shadow`. If `diverged`
   is null again, it was a transient the latch already cleared (deep
   cross-node reorg race). Note it, don't page.
2. **`tip_stall`: look at OUR apply path first.**
   `curl -s :9099/api/v1/node/sync | jq '.last_block_apply_error, .block_apply_errors_total'` and
   `journalctl | grep block_apply`. A rejection loop on one block = WE are
   probably rejecting something valid (reject-valid). Capture the block id
   + rejection reason — that pair is the bug report. Check
   `sync_wedged` too: a wedge is a different failure (see Troubleshooting)
   that also presents as a stall. The last rejection and session counter are
   retained after processing resumes. Once `best_full_block_height` exceeds
   the rejected block's nonzero height, the dashboard labels it historical
   and `/api/v1/node/readiness` returns to its sync-derived status. Header progress or elapsed
   time alone never clears the rejection alarm. This indicates local chain
   progress, not independent confirmation that the rejected block was invalid.
3. **`header_mismatch`: ask a third node.** The event names `height`,
   `ours`, `theirs`. Query any independent node (public explorer, a second
   Scala node) for the header id at that height:
   - third party agrees with **them** → our node kept a branch the network
     refused: treat as an accept-invalid bug in THIS node. Preserve the
     data dir; file with `ours`/`theirs`/height.
   - third party agrees with **us** → the *reference* is off-chain: either
     it is stalled/isolated (check its `/info`) or — the headline case —
     the reference implementation rejected a valid block. Verify its logs
     before claiming a Scala consensus bug.
4. **Reorg context.** `GET /api/v1/diagnostics/reorgs` shows recent
   tip replacements with depth, orphaned ids, returned txs, and which peer
   delivered the winning tip — useful to distinguish "wild reorg window"
   from a genuine split.
5. **Reference health.** `_reference_unreachable == 1` for more than a few
   intervals means you are NOT being watched — fix connectivity before
   trusting the quiet.

Safe defaults: divergence changes nothing about node behavior (observe and
alert only). Do not wipe the data dir until the evidence (both header ids,
heights, logs) is preserved — a confirmed divergence data dir is the most
valuable debugging artifact this node can produce.

### Runbook: "it looks stuck" — query these first

Symptom → the signals that decide it — Prometheus series on `GET /metrics`
plus the JSON status fields on `GET /api/v1/node/sync` where noted. The
point is that no false "height 0 / stalled" signal exists without a
companion gauge explaining it.

| Symptom | Decisive metrics | Reading |
|---|---|---|
| Height not moving | `ergo_node_apply_in_progress`, `ergo_node_last_apply_duration_ms`, `ergo_node_last_apply_age_ms` | `apply_in_progress 1` with a growing duration = a big block mid-apply, not a stall. Old `last_apply_age_ms` with `apply_in_progress 0` = genuinely not applying → next row. |
| Not applying, headers advancing | `ergo_node_sync_gap`, `ergo_node_block_apply_errors_total`, `/api/v1/node/sync .last_block_apply_error` | Rising errors on one block = rejection loop (capture the block id + reason). Zero errors + growing gap = download starvation → peers row. |
| Frozen, all apply/sync counters flat at zero | `ergo_node_storage_errors_state_total` / `_indexer_total` / `_peers_total`, `/api/v1/node/sync .last_storage_error` | Check which store failed. A state database I/O failure requires a restart after fixing the disk. The file index retries in the background. |
| Suspected network isolation | `ergo_node_peer_count`, peer events on `/api/v1/events` | Low/zero peers or churn = connectivity, not consensus. |
| Chain disagreement suspected | `ergo_node_shadow_diverged`, `ergo_node_shadow_divergence_total`, `_reference_unreachable` | See the Shadow validation triage below — do NOT wipe the data dir first. |
| Tip frozen forever, headers far ahead | `/api/v1/node/sync .sync_wedged` | Deep-fork wedge: below the rollback window only a resync recovers (see Troubleshooting). |
| Mempool looks dead | `ergo_node_mempool_size`, admit/reject counters | Rejections climbing = admission policy at work, not a hang. |

## Optional peer location and network details

The Peers dashboard shows native connection, traffic, sync and handshake details
without external enrichment. Both `[api.peer_details] auto_download` and
`reverse_dns` default to `false`, including in the shipped configs.

For automatic country/city and ASN data, set `auto_download = true` and restart.
The node fetches free DB-IP Lite datasets over HTTPS and checks daily for the next
monthly release. The provider sees the node's outbound IP; peer IPs stay local.
The cached databases under `data_dir/geoip/` remain usable after disabling downloads
and restarting. To remain fully offline for enrichment, install compatible MMDB
files and configure `geoip_db` / `asn_db` instead.

Reverse DNS is a separate choice: `reverse_dns = true` sends public peer IPs to
the OS DNS resolver. It is unnecessary for country/city/ASN details. Neither option
changes peer selection, scoring, or sync behavior. Enrichment is visible through
the existing public peer read API, so it shares that API's exposure.

The drawer identifies database type and build date. A failed automatic update
keeps the last working copy and retries after 24 hours; missing initial data shows
as unavailable. Check the node log for download, validation or filesystem errors.
Manual overrides take precedence and require a restart after replacement. See the
[configuration reference](configuration.md#apipeer_details) for privacy, cache,
limits and attribution details.

## API security posture

The default API bind is loopback (`127.0.0.1:9099`). A non-loopback bind
requires `[api] public_bind = true`; enabling it does not authenticate public
reads or transaction submission. API credentials are optional. Without
`[api.security] api_key_hash`, privileged routes fail closed while the dashboard
and public reads remain available. Supplied hashes must be exactly 64 lowercase
hex characters and are validated even when the API is disabled.

Requests authenticate with the secret in the `api_key` header. The node compares
its Blake2b-256 hash to the configured hash in constant time. Wallet/scan/native
wallet routes, shutdown, peer connect, vote changes, direct block submission,
mining and native operator/admin routes require their configured tier. See the
[route inventory](configuration.md#security-notes-for-the-api) for the complete
list. Read routes and transaction submission remain public. Native script routes
can additionally require a credential with `[api.script] require_api_key = true`;
this setting does not alter Scala-compatible script compilation authentication.

Current Lithos clients omit credentials on solo-candidate reads and solution
submission. `[api.security] allow_unauthenticated_legacy_mining = true` explicitly
opens the four legacy mining routes while supplied-transaction candidates and
v1 operator routes retain authentication. This option still requires a configured
hash. See [Lithos integration](lithos.md) for configuration and wallet-file setup.

Before exposing the API, put public endpoints behind a firewall or reverse proxy
with per-client rate limits and expose only the endpoints you intend. For a
proxy terminating on loopback, set `[api] local_reverse_proxy = true` so proxy
traffic loses the trusted-loopback exemption. Forwarded client-IP headers are
not trusted; clients share the proxy peer IP's limits. The
[reverse proxy guide](reverse-proxy.md) has a tested nginx example. The dashboard is public,
and its wallet calls still require the operator's credential.

Compilation and reduction have bounded running/waiting pools and response
deadlines; accepted blocking jobs retain their slots until completion even if
the client disconnects. Queue pressure returns HTTP 503 and `Retry-After: 1`.
Resource defaults and native script cost policy are documented under
[`[api.script]`](configuration.md#apiscript). A failed index read returns an error. If the worker
cannot open or follow the index, it withholds the view and retries.
Check `/blockchain/indexedHeight` and the logs before considering a rebuild.

## Graceful shutdown

SIGINT / SIGTERM / SIGHUP (Unix), Ctrl+C (Windows), and the API shutdown
route request a graceful drain. Successful completion joins state-owning work,
performs the final durable flush and closes redb. Watch the process exit status
and logs; a failed drain or flush is an error, and an accepted shutdown request
alone does not establish durable completion.

To trigger shutdown over the API:

```bash
curl -s -X POST -H 'api_key: <your-secret>' \
  http://127.0.0.1:9099/api/v1/node/shutdown
```

`POST /node/shutdown` (and `/api/v1/node/shutdown`) is `api_key`-gated. It
returns `202` **immediately** (`{"status": "shutdown_requested"}` from the
native address, the plain text from the other); the actual
drain proceeds asynchronously. Confirm completion by polling
`GET /api/v1/node/readiness` until the connection refuses.

The drain fires the action-loop shutdown signal, stops indexer and anchor work,
drains accepted API compute and tracked service tasks, drains the persistence
pipeline and performs the final durable flush. Realtime, sampler and webhook
services belong to the running node and are joined or aborted on shutdown;
restarting a node creates fresh workers and restores durable webhook
registrations, admitted retries and retained realtime replay. The replay journal
reserves cursors before use, confirms persistence asynchronously and drains
off the API reactor during shutdown. See [Operator events](events.md) for
watermarks, bounded retention and source-gap recovery. A failed persistence batch is terminal for
that worker, and later dependent writes are
refused until recovery against committed state.

Under a process supervisor (systemd, Docker), prefer sending SIGTERM and
allowing a generous stop timeout so the bounded drains and the final flush
complete before the supervisor escalates to SIGKILL.

## Troubleshooting

Work from raw data: the JSON endpoints and the logs are the fastest way to
find the real problem.

**Node refuses to start with a config error.** The whole config is validated
at load. Common causes: a non-loopback `[api] bind` without
`public_bind = true`; a malformed `[api.security] api_key_hash`
(must be 64 lowercase hex chars when provided); an unsupported
mode combination (e.g. `verify_transactions = false` without
`state_type = "digest"`, or `[indexer] enabled = true` alongside
`utxo_bootstrap = true` or `blocks_to_keep >= 0`); an empty resolved peer
list. Read the error string — it names the rule that failed.

**A database is damaged.** The error names the file and the next step.

| File | What to do |
|---|---|
| `blocks-<store id>/` | With the node stopped, keep a copy and follow [block repair](operator-recovery.md). |
| `state.redb` or a file in `state.tree/` | Restore a [backup](operator-recovery.md) into a new directory, or resync in a fresh directory. Keep the old directory intact. If this directory held an embedded wallet that `ergo-walletd` has not adopted, keep the file and the `wallet/` directory; the wallet can also be restored from its seed. |
| `indexer.redb.files/` | After block conversion, with the node stopped and the archive intact, move the entire index directory aside. Restart with the index enabled and let it rebuild. To preserve any old table index, set `[store] auto_upgrade_keep_stale_indexer = true` first. |
| `webhooks.redb` | Restore the file from a backup, or move it away and register the webhooks again. |
| `peers.redb` | Nothing. The node renames it to `peers.redb.corrupt-<unix time>`, starts a new one and learns its peers again. Bans set by an operator have to be set again. |

`ergo-node doctor <data_dir>` checks every page of the databases of a stopped
node. A database that was damaged once can be damaged again: check the disk, the
memory and how the host lost power.

**NiPoPoW bootstrap is skipped or given up.** A proof can only be applied to
an empty store. With headers from an ordinary header sync in the `data_dir`,
or after no usable proof was found, the node syncs all headers instead, which
takes longer. To try a proof again, clear the `data_dir` and restart.

**Sync stuck** (`best_header_height` not increasing during IBD):

```bash
curl -s http://127.0.0.1:9099/api/v1/node/sync | jq .
```

If the connected peer count is `0`, the node is not dialing — check
`[peers] known` and that outbound connections are allowed by your firewall.
The built-in peer ceilings are `target_outbound = 96` (outbound goal),
`max_inbound = 256` (inbound cap), and `max_connections = 384` (hard total);
tune them under `[peers]` if your host cannot sustain that many file
descriptors. If peers are connected but the gap is not shrinking, peers may
be stale or on a fork; inspect `GET /api/v1/network/peers` to see what heights they
advertise.

**Headers ahead of full blocks.** During IBD the node downloads headers
first, then full blocks; the gap closes naturally as full blocks catch up.
A persistent non-zero `ergo_node_sync_gap` while headers are still syncing is
expected behavior, not a fault.

**Transaction submission rejected.** Submission endpoints return a structured
error envelope whose `reason` field names the failure. Channel-side or
feature-disabled failures (`overloaded`, `shutting_down`, `route_disabled`)
return `503`; a per-submission deadline returns `504`; a local storage
failure returns `500`; bad submitter input (deserialize, non-canonical,
invalid PoW, etc.) returns `400`. A pool at capacity surfaces during
admission — raise `[mempool] max_pool_size` or `[mempool] max_pool_bytes` if
the rejection is capacity-driven. Note that during IBD the mempool gates
admission until the node is close to the tip, so submissions may be deferred
until sync catches up.

**Disk usage growing faster than expected.** Enabling the extra-index
(`[indexer] enabled = true`) adds an `indexer.redb.files/` directory.
Allow extra space for merges and for any retained old database. Disabling
the index leaves existing data in place. Pruned Mode 3 is partial, as described above.
A fresh pruned UTXO node downloads and validates the chain from genesis
before discarding old block sections; pruning does not skip initial UTXO
reconstruction or remove the current UTXO set. Its retained window must
cover `[node] keep_versions` plus the safety margin, with the extra index
disabled. Mode 6 (headers-only) avoids full blocks and does not provide UTXO
or transaction validation. See the
[mode table](#state-modes-and-how-to-choose) for boot combinations and
remaining external-validation limits.

**Reorgs.** The node handles reorgs automatically with delta-based rollback
through the undo log. You will see a brief dip in `best_full_block_height`
followed by a climb on the new chain. A reorg approaching the ~200-block
rollback window is unusual — investigate peer quality before assuming a
node-side fault.

**Memory.** The default AVL arena is 16 MiB. The state database cache
defaults to 208 MiB and the budget for recent index layers to 256 MiB.
Both default to 64 MiB when the last block is at most one day old at
startup. `[store] indexer_redb_cache_bytes` sets the layer budget.
Layers that exceed it use temporary files. The indexer can also retain
32 MiB of recent block data from the sync loop. The peer database has its
own cache. The webhook database uses a 2 MiB clean-page cache.

These budgets exclude dirty and pinned nodes, query snapshots, temporary
buffers, queues and mining graphs. Their sum does not bound process RSS.
See the [store settings](configuration.md#store) for tuning and memory
sampling with `ERGO_MEM_CSV`.

Threads that decode or validate transactions (the Tokio workers and blocking
pool, the Rayon pool, startup, mining and indexer threads) get a 32 MiB stack.
This is reserved address space; only the pages a thread actually touches count
toward RSS. Hosts with strict overcommit (`vm.overcommit_memory = 2`) must allow
for the reservation.
