# Offline backup, recovery and current-UTXO wallet discovery

Stop the node cleanly before these commands. All paths are positional and the
commands return JSON on stdout, with a nonzero exit status on failure.

```sh
ergo-node doctor /srv/ergo
ergo-node utxo-stats /srv/ergo
ergo-node backup /srv/ergo /backups/ergo-2026-10-04
ergo-node verify-backup /backups/ergo-2026-10-04
ergo-node restore /backups/ergo-2026-10-04 /srv/ergo-restored
```

Backup copies every regular file beneath the data directory, including the
encrypted wallet, config stored there, peer database, indexer, webhook state,
and credential revocations. It rejects symlinks and special files. It detects
redb databases by extension and file header, and holds read-only locks on them
throughout inspection/copy. A running node therefore prevents the operation.
Config or other files outside the data directory are not included. Copy those
separately; review absolute `data_dir`, indexer and logging paths before booting
a restored directory. Logs in the directory are included and can be large.

The versioned `ergo-backup.json` records file sizes and streaming SHA256 hashes,
node version, committed full-block height/ID, state type/root, stored format
versions, and verified logical UTXO statistics. SHA256 detects accidental
corruption; it is not an authenticity signature. Protect the backup as carefully
as the wallet. On Unix every created backup/restore directory is 0700 and files are 0600.

Backup and restore refuse every existing destination, including empty
directories, and require a destination outside the source directory. They build
and verify a temporary copy before publishing the entire directory with one
rename. Staging names are derived from the destination: `.NAME.ergo-backup-staging`
or `.NAME.ergo-restore-staging` in its parent directory. For backup and restore,
SIGINT (Ctrl-C) and SIGTERM request cancellation; the command closes its files
and removes any staging copy before exiting. UTXO inspection also checks for
cancellation, including verification before staging exists.
A crash, SIGKILL, or power loss can leave a staging copy containing
wallet secrets, or an empty destination reservation. The next run refuses a stale
staging path and reports its location. Confirm no copy is running, remove the
stale copy and any empty reservation, then retry. A partial restore is never
published as a bootable destination. Restore checks the source,
copied checksums, and copied committed metadata/root before publication. Source
databases and existing destinations are never repaired or replaced.

The other commands use the default SIGINT/SIGTERM action and can be interrupted
at any time. `doctor`, `utxo-stats`, and `verify-backup` are read-only.
`wallet-scan-utxo` uses durable checkpoints and atomic wallet publication, so an
interruption preserves the previous visible wallet or the fully published result.
`migrate-redb` preserves its source and publishes only a verified copy; interruption
may leave an unpublished temporary file beside the destination. Confirm no
migration is running before removing that file and retrying.

For block files, `doctor`, backup, verification and restore check the
dictionary in each file, every frame, the independent reference hashes,
continuations, removal intervals and file counts. A failed read on a
running node returns an error. The node tries local parity for sealed
files. For a damaged frame in an unfinished file it asks peers for the
sections needed to reproduce the exact bytes. A response that differs in
a witness or encoding cannot overwrite the original.

If a damaged file prevents startup, keep a copy of the directory and run
`ergo-node repair-blocks /srv/ergo` with the node stopped. This command
can replace a sealed file from its parity, or reconstruct an unfinished
file's dictionary prefix and final padding when every frame is intact.
It needs space for a temporary copy of one file. It verifies the copy
before renaming it, then runs a full inspection. If an exact copy cannot
be recovered, restore a verified backup. Keep the database and its
matching block directory together.

`doctor` traverses storage pages, checks committed metadata, and, on a UTXO
backend, visits only leaves reachable from the committed AVL root. It recomputes
labels/root, verifies child labels, leaf order and links, height/balance, and box
identities. It reports errors without changing validity flags, chain selection,
or state roots. Digest backends report metadata/storage checks without claiming
UTXO verification. This is an offline integrity inspection, not historical block
revalidation. `utxo-stats` reports live box count, serialized bytes, minimum and
maximum box size, internal-node count/tree height, and total nanoERG as a decimal
string. Dead arena nodes and redb page overhead are excluded.

## Windows power loss

When the node creates a new block file it flushes the file before committing
a durable database reference. The Windows implementation cannot confirm
that the parent directory entry has reached stable storage first. This
matters during normal sync and rollover as well as an upgrade or repair.
A sudden power loss could leave the database referring to a missing filename.

* Stop the node regularly, back up the entire data directory to a separate
  volume and run `ergo-node verify-backup`. Include any separately configured
  paths in your backup plan. Retain a previous verified backup until the
  new one passes verification.
* If a referenced file is missing at startup, keep the original directory
  intact. Never create an empty replacement or combine files from different
  backups. Parity inside a missing file cannot recover the file itself.
* Use `ergo-node restore` to restore a verified backup to a new directory.
  Keep `state.redb`, its matching `blocks-<store id>/`, any unfinished
  `old-blocks-<id>.redb` conversion and the UTXO `state.tree/` together.
  Without a usable backup, resync in a fresh directory and preserve the
  original wallet and configuration separately.

## Revalidating stored blocks

```sh
ergo-node revalidate /srv/ergo [--network <name>] [--from <height>] [--to <height>] \
    [--indexer-db <name>] [--check-reemission-rules] [--script-sharing <on|off|verify>]
```

`revalidate` reads every applied block in the range back from the chain store
and validates it with the binary you run: transaction rules, scripts and their
costs, and the block-level checks, under the voted parameters and rule settings
stored for its height. A block that starts a voting epoch also has its
extension validated against the epoch's vote tally. Use it before an upgrade to
confirm that a new binary still accepts the chain the node already holds.

- `--network` selects the voting constants and re-emission inputs and must match
  the data directory's network. It defaults to `mainnet`; the command does not
  detect a mismatch.
- `--check-reemission-rules` applies the re-emission spending rules, which come
  from the chain spec and are off by default. Pass it when the node runs with
  them on, as a mining node always does.
- `--script-sharing` sets how box scripts are read. `on`, the default, shares
  parsed scripts between boxes with identical script bytes, as the node does.
  For eligible version-zero scripts it also reuses a parsed expression when
  only the segregated constant values change. Each box keeps its own values.
  `off` parses every script. `verify` parses every script and compares the
  result with what sharing would have returned. The report then gains a
  `script_sharing` section, and any difference makes the command exit non-zero.

- It needs the file index. Finish the [upgrade](storage-upgrade.md) first.
  Use `--indexer-db` with the same value as `[indexer] db_filename`
  (default `indexer.redb`). The command appends `.files`. A retained
  old table database cannot supply the index. The command reads the
  sealed generation and replays any missing suffix through the requested
  height in a private view.
- Nothing is applied to the node and no index generation is published.
  Stop the node first. Test a newer binary on a copy of the directory.
- State roots are not recomputed. A block whose boxes the index cannot supply
  is listed under `unchecked`, not as a failure.
- A stored block whose transactions this binary cannot read, for example one an
  earlier version applied under other rules, is listed as a failure that says so.
  The extra index of a running node waits below such a block, and the command then
  names it in its error about the end of the range. The node leaves the block when
  a branch without it has more work.
- The command prints a JSON report and exits non-zero when a block fails.

Restore rolls external delivery and credential state back to the backup date.
Webhook consumers should deduplicate event IDs; check revoked credentials and
delivery cursors before restarting a restored node.

Backups also include `private-mining-queue.json`, `mining-policy.json`,
`mining-history.json`, and the wallet mining job journal in `state.redb`. Restoring
an older backup can recover payments or jobs cancelled since that backup. By
default restore reports pending private transaction metadata and wallet job IDs,
moves the private queue to `private-mining-queue.restored-quarantine.json`, and
moves all job records (including signed bytes) into the
`wallet_mining_jobs_quarantined_v1` table in the restored database. The active
queue and job journal are empty, so the restored node cannot execute this work.
Policy and mining history are preserved. Copied checksums are verified before
these deliberate quarantine changes; committed chain metadata and UTXOs stay
unchanged.

To explicitly confirm that the backup's private work may run again, restore it
to a new destination with `--keep-pending-work`. This keeps the original queue and
job records active. Review the pending work in the restore report before starting
mining. The original backup is always preserved, so quarantined jobs can be
recovered by restoring it again to another new destination with this flag. A
stopped operator can also move the quarantined private queue back to its original
filename after reviewing it. Keep job approvals and their signed transactions
together; do not manually merge job journals. Existing quarantine files are preserved; subsequent copies get a numbered
filename suffix. Restore refuses conflicting quarantined job IDs rather than
replacing them.

## Repairing a chain held back by validation marks

At startup the node lifts the marks that another version of the validation
rules made, or that carry no record of who made them, and validates those blocks
again. It logs `validating again the blocks an earlier version rejected`. Each
mark is lifted at most once per version of the rules: a block that fails again is
recorded under the current one. Proof-of-work marks are never lifted, and only
branches within the rollback window (`[node] keep_versions`) are looked at.

`repair` is for what remains: a mark of the current rules, or a branch the node
cannot switch to by itself. Use it if the node stays behind the expected tip.
Stop the node cleanly and take a backup before applying a repair.

```sh
ergo-node repair /srv/ergo
ergo-node repair /srv/ergo --json
ergo-node repair /srv/ergo --apply
ergo-node repair /srv/ergo --apply --header <hex-id> --config /etc/ergo/ergo-node.toml
```

Inspection is read-only. It lists rejection roots whose descendants could
overtake the current best header by cumulative work, even on a shorter branch.
A heavier branch can still be invalid. Upgrade to a binary containing the
relevant fix before applying. Weaker branches and ties are informational.
The `doctor` report includes the same inspection under `repair`.

New rejections include the rejecting binary version, validation rules epoch,
height and reason code in the root's `provenance` field. Descendants that
only inherited a mark have no record of their own. Older marks show
`unknown` in human output and `null` in JSON. The command itself treats all
versions and epochs alike.

After a mark is cleared, the node validates the block again and asks peers for
its transactions where it needs to. Rules epoch 3 contains the rules that are
new in the Scala node 6.0.9, and epoch 4 the correction in 0.18.1.

Use `--apply` only when the finding is understood. There is no prompt. The
command can select a single eligible heavier root automatically. For multiple
eligible roots pass the full rejected root ID with `--header`. Review the
report again after restarting. Missing sections can be downloaded during
normal validation. The same proof, ancestry and rollback checks described
below apply to both commands. Supply `--config <path>` for an external
configuration when rollback is needed.

Exit status is `0` for a clean inspection, informational findings only or a
successful application, `2` for heavier findings still needing action, and
`1` for a command error. JSON separates `heavier` and `weaker` findings and
includes eligibility, refusal reasons, the applied fork height, rollback
depth and missing section count. The `applied` field describes a completed
clear. An inspection covers all stored marks. The startup warning checks only
near the best header, at most 33 heights and 128 IDs. A quiet startup can miss
older forks.

## Expert recovery with clear-invalid

```sh
ergo-node clear-invalid /srv/ergo --header <hex-id> [--dry-run] [--config <path>]
```

When an older binary rejects a block during full-block validation, it durably
marks that header and every stored descendant header as failed full-block
validation (`pow_validity = 3`) and moves the best-header pointer below it.
After upgrading to a binary that fixes the validation failure, the node still
refuses headers built on a durably invalid parent and stays below that block.
`clear-invalid` lifts those durable block-validation marks so the node
evaluates the cleared blocks again on its next start.

- Stop the node cleanly and take a backup (`ergo-node backup`) before running
  this command. It opens `state.redb` exclusively and refuses to run while the
  node holds the store.
- Run with `--dry-run` first to inspect the headers that would be cleared and
  the recomputed best header without writing anything.
- The command clears `pow_validity` from `3` to `1` on the named header and
  every stored descendant marked `3`, and recomputes the best-header pointer
  and header-chain indexes in the same write transaction. It never touches the
  full-block tip, UTXO state, or applied blocks.
- Unknown header IDs, headers whose parent is still invalid, and headers marked
  PoW-invalid (`pow_validity = 2`) are refused with a non-zero exit status and
  no writes. Descendants marked `2` stay marked `2` (and are listed under
  `skipped_pow_invalid`), and their own descendants stay marked.
- The command checks each header it would clear against its stored bytes,
  ID and metadata and verifies proof of work again. A single failure identifies
  the offending header and cancels the entire operation. There is no override.
- Missing chain state, missing parent metadata and ancestry that cannot be
  traced to a valid applied anchor prevent recovery. A genesis header has no
  parent. Headers-only stores and stores without an applied block are
  report-only. Finish bootstrap before applying a change.
- If the new best branch requires rollback, its fork must be reachable through
  dense headers and the first block to undo must be at or above
  `minimal_full_block_height`. A snapshot or sparse history can limit recovery.
  UTXO rollback needs every undo entry and enough `[node] keep_versions`.
  Supply the config used at restart via `--config` if it is outside
  `<data_dir>/ergo-node.toml`. With no readable configuration the command
  cannot authorize a UTXO rollback. Digest verification requires matching
  digest and chain-state history at the fork and uses AD proofs on restart.
  Resync if the required history is unavailable or the fork is too deep.
- Running the command again on a header that is already valid is a no-op that
  reports nothing to clear and writes nothing.
- Clearing a mark does not force the node to accept the block. On next start,
  the node downloads any missing sections and re-validates the cleared blocks
  with the binary you run, so it marks them invalid again if they still fail
  validation.

## Wallet discovery without historical blocks

Seed restore in `ergo-walletd` is available against a pruned node and marks the
wallet incomplete. Status reports scan invalidation; balance and box reads
return the recovery error until verified discovery publishes. Restore/unlock
the wallet and derive every address you want to track, then stop the daemon
and the node:

```sh
ergo-walletd export-unseal-key --config /etc/ergo-walletd/walletd.toml \
  | ergo-node wallet-scan-utxo /srv/ergo --wallet-data-dir /srv/ergo-walletd \
      --wallet-key-stdin
# If the chain tip or tracked key set changed since an interrupted scan, add
# --restart.
```

`export-unseal-key` reads the wallet password from its standard input and
prints the database key, which the node reads from its own. The key opens the
encrypted `wallet.redb` but cannot spend; the node never sees the password.
A wallet whose database is not encrypted yet (adopted but never unlocked)
needs no key: omit the pipe and `--wallet-key-stdin`.

This rebuilds owned P2PK holdings and canonical mainnet mining rewards using
the current UTXO state. It needs no archived blocks and no unlocked secrets;
persisted tracked public keys are sufficient. It works after snapshot bootstrap
and with block pruning enabled. It requires a UTXO backend. Custom scan
registries currently require the existing historical rescan; discovery refuses
to advance their cursor with incomplete coverage. Discovery also refuses while
wallet mining jobs remain scheduler-owned, including mined/conflicted records
with a transaction ID that follow chain reorganizations. Cancel queued private
work before stopping. Retained records can be explicitly quarantined during
[copy cutover](wallet-extraction.md#migration-and-rollback). Their
deadline fallback needs wallet transaction history, which discovery replaces.
Pinned input reservations live in the job journal and are not stored in the box
or transaction rows discovery rebuilds.

The scan saves durable checkpoints every 1,024 boxes or 8 MiB of staged matched
bytes. Interrupting it before publication leaves the visible wallet unchanged.
Rerunning verifies the entire root and resumes staging at the checkpoint;
changed tips/keys require `--restart`. Publication replaces wallet holdings/history
and sets the wallet cursor to the anchor in one transaction only after full
verification.

Current UTXOs cannot reconstruct historical transactions, already-spent boxes,
or their inclusion heights. Discovery records `historyComplete: false`; native
wallet status includes `discovery.anchorHeight` and `anchorHeaderId`, plus the
persisted `coveredPubkeys` and any `uncoveredPubkeys` added later. Adding keys
requires discovery again before balances and boxes are available; older coverage
records without a key set also require discovery again. Native box
summaries expose `inclusionHeightKnown: false`; their `creationHeight` is the
first-observed height. Legacy wallet and reserved scan entries return null inclusion height and
confirmation count for discovered boxes, and skip those filters when inclusion
is unknown.
The original serialized box retains its script creation height; reward maturity
uses that script height plus the canonical 720-block delay. Ordinary live wallet
apply/rollback continues after restart. A reorg below the anchor invalidates the
wallet rather than reporting incomplete balances. Run discovery again at the
new tip. A full historical rescan (`fromHeight=0`) on an archive node replaces
this coverage with normal history; partial historical rescans are rejected for
discovered wallets.

The daemon can also restart an invalidated scan at a height the caller names,
without discovery: `POST /api/v1/wallet/rescan` (or `/wallet/rescan`) with
`{"fromHeight": H, "noActivityBefore": true}` states that the wallet had no
activity before `H`. The stored history is cleared, block following restarts at
`H`, and wallet status reports the same incomplete-history record (`discovery`
with `historyComplete: false`) naming block `H - 1`, so balances are never
presented as covering history the daemon did not read. It applies only to an
invalidated scan, only with `fromHeight` above 0, and not to a wallet with
registered scans; without the flag an invalidated scan keeps refusing a partial
rescan.

These commands change wallet/operator storage only. They do not change
transaction validation, block validity, fork choice, state commitments, or
network consensus rules.
