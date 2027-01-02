# Fast-to-Archive

**Proposed for after the 0.21.0 storage, sync and node branches merge.**
Today [`fast-sync`](configuration.md#operator-profiles) stays in Mode 2.
The proposed worker builds and verifies a second store from genesis while
the snapshot node serves the tip. A short restart activates the verified
archive. Plan for a second UTXO tree and the overlapping suffix until then.

[Store layout](#two-stores-one-live-chain) ·
[Validation](#download-and-validation) ·
[Recovery and limits](#persistence-recovery-and-resource-limits) ·
[Reorgs and serving](#reorgs-and-serving-during-replay) ·
[Promotion](#atomic-promotion) · [Index](#deferred-extra-index) ·
[Implementation plan](#phased-implementation-and-tests)

## Outcome and contract

Get a useful UTXO node at the tip in minutes when peers, snapshots and
hardware permit. Measure time to first usable tip separately from time to
archive. Make the second operation interruptible. Keep the live Mode 2
node in charge until a second, ordinary Mode 1 store has validated the
same branch from genesis and can take over the data directory.

For the first release, propose an opt-in on a **fresh, unpruned Mode 2**
directory. These keys are future work.

```toml
[node]
profile = "fast-sync"

[node.backfill]
enabled = true
index_after_promotion = false
```

* Validate the **resolved** combination. Require UTXO, transaction
  verification, `blocks_to_keep = -1`, UTXO bootstrap and a pinned network
  genesis. Allow NiPoPoW or dense header sync. Keep the existing checkpoint,
  quorum, indexer and mining checks. Reject pruning, missing genesis,
  digest, and an immediately enabled extra-index. Plain `archive` still
  syncs from genesis. A snapshot miner can opt in through the same fields.
* Start serving current state, admitting transactions and building mining
  candidates on the ordinary readiness conditions as soon as the live node
  catches up. Mining still requires a configured reward key or the existing
  fallback. Keep the normal API authentication and wallet daemon boundary.
  New addresses can follow the tip. A restored wallet must still handle the
  missing-history response from `wallet_bridge/chain_client.rs`, scan the
  available UTXOs where supported, or wait to rescan from genesis. Never
  invent historical balances, transactions or notifications.
* A **complete archive** has dense, validated headers with correct cumulative
  work, the full applied branch from height 1, retrievable BlockTransactions
  and Extension at every applied height, and a matching validated UTXO tip.
  Use Mode 1's independent AD-proof retention and undo window. No promise
  of all historical proofs or arbitrary rollback. The optional extra-index
  has its own completion criterion.
* Suspend backfill on operator request or resource pressure. Continue Mode 2
  without losing durable progress. Removing the setting pauses pending work.
  Changing to `archive` alone cannot certify a partial directory. A completed
  transition survives restart with the original TOML.

## What the present code guarantees

Let `H` be the snapshot height, `A` its header ID, `R` the 33-byte state
digest, `D` the start of the dense header suffix, `T` the applied tip and
`B` the best header tip. Capture IDs with heights. `B` can lead `T` or
belong to a competing branch.

| Present path | Consequence for backfill |
|---|---|
| [NiPoPoW bootstrap](../ergo-sync/src/popow_bootstrap.rs) and [proof installation](../ergo-state/src/store/popow_cache.rs) | The proof quorum (default 2) and difficulty context establish a sparse prefix and a parent-linked suffix. `PoPowSparse` records the actual `D`. `HEADER_CHAIN_INDEX` starts there. Isolated prefix rows can have incomplete cumulative work. The full-block tip has not advanced. Proof fallback can give a dense chain instead. |
| [Snapshot reducer](../ergo-sync/src/snapshot_bootstrap/) and [install driver](../ergo-node/src/node/sync_tick.rs) | Separate manifest quorum (at least 3 peers), owned chunk requests, reconstruction and comparison of the root label **and** AVL height, canonical anchor re-read and any configured checkpoint check precede install. `HeightLookup::SparseGap` cannot authorize installation. Keep these checks and the trust caveats in [operating.md](operating.md#fast-clean-db-boot-mode-2--nipopow). |
| [`StateStore::install_snapshot_state`](../ergo-state/src/store/mod.rs) | Publishes the new tree, allocator, tip, `CHAIN_INDEX[H] = A` and bootstrap markers atomically. This row anchors state. Even **block H** still needs its body. The monotone `minimal_full_block_height_v1` floor rises to at least `H + 1`. Normal execution resumes at `H + 1` after coordinator alignment and recovery reset. |
| [Reorg](../ergo-state/src/store/reorg.rs), [section writes](../ergo-state/src/store/sections.rs) and [sync scheduling](../ergo-sync/src/coordinator/scheduling.rs) | The floor gates rollback, section access and downloads. Sending old work through live assembly would collide with these guards. [`store/backfill.rs`](../ergo-state/src/store/backfill.rs) repairs local indexes. It cannot reconstruct missing bodies. |
| [Node boot](../ergo-node/src/node/boot/mod.rs) and [identity](../ergo-node/src/node/identity.rs) | The handshake derives `blocks_to_keep = -2` from UTXO bootstrap **intent** and `nipopow = Some(1)` from persisted sparse availability. Neither proves which blocks exist. Boot and API identity must resolve the promoted state together. |

Keep `utxo_bootstrap_installed_v1` as permanent provenance. The separate
`mode2_trust_first_epoch` permission can be consumed by the first
post-install voting epoch. Never re-arm it. Preserve the old store's
monotone floor throughout. In the new store, derive vote history, active
parameters, emission state and undo data by normal genesis replay.

## Two stores, one live chain

```text
                  proof / dense sync → snapshot (H, A, R)
                                         │
live state.redb                          └── H+1 ───────→ T → …   API, mining, wallet
                                               │ pinned committed reads
                                               ▼
.backfill/<run>/state.redb    1 ───────────→ H ─────────→ T       private replay
                              └─ durable verified prefix ─┘
                                                same branch and state
                                                         ↓
                                   atomic activation at data_dir/state.redb
                                                         ↓
                                        Mode 1 → optional index catch-up
```

Give the worker its own `StateStore`, tree, block-file catalog, caches and
bounded persistence pipeline under the same filesystem. Copy no live UTXO
tree into it. Only the live store drives consensus decisions, peer tip
announcements, mempool, webhooks, wallet and candidate generation. Use
read-only, short-lived committed snapshots to import local headers and
suffix sections. Never share a mutable AVL arena, file writer, delivery
tracker or tip queue. No history download, decode, validation, disk read or
flush runs on the live action loop.

This spends an extra UTXO tree, header metadata and overlapping suffix to
avoid a long transaction that rewrites millions of rows in the live store.
The replay store **becomes** the archive. There is no second copy of all
historical bodies at activation. A live store with a lowered floor and
filled header holes would still have sparse chain scores, missing applied
rows and a trusted first epoch. Section commitments alone also cannot
establish that the historical transactions spent valid boxes.

## Download and validation

### 1. Pin the target and rebuild headers

Persist `(H,A,R)` at installation. After live recovery and tip catch-up,
open a run bound to this tuple. Verify `CHAIN_INDEX[H]` and the header's
digest on every resume. Use the **applied** chain to select the branch.
A best-header announcement alone must never retarget a run.

1. Walk back from `A` by parent ID. Prefer local raw headers in `HEADERS`,
   including the linked suffix and any matching proof headers. For gaps,
   request header type 101 by the exact missing parent ID. Check the hash
   of the received bytes, height decrement, links and bounds before keeping
   a discovery row. Parallelize disjoint gaps using retained proof anchors.
   Join both ends of each segment. A speculative anchor that fails to join
   is discarded and retraced from its authenticated upper endpoint.
2. Avoid a round trip per missing height when possible. A dedicated history
   peer can receive a single-anchor SyncInfo for a known lower endpoint and
   return continuation IDs in an Inv. Treat IDs as fetch hints, validate
   each batch and require the same upper endpoint. Bound speculative work,
   isolate these conversations from normal peer sync status, and fall back
   to parent requests on forks, sparse peers, ambiguity or timeout. No new
   range request, and no reliance on unsolicited peer heights.
3. Replay headers **forward** from the chain spec's height-one genesis in
   the private store. Reuse [`header_proc`](../ergo-sync/src/header_proc.rs)
   and the normal genesis path, canonical ID, parent, height, timestamp,
   PoW, difficulty history, checkpoint and cumulative-work rules. Compare
   retained proof anchors and require the exact `A` and `R`. A persistent
   conflict with the accepted proof or genesis halts promotion for review.
   A dense bootstrap skips network discovery, never forward validation.
4. Let normal header publication build `HEADERS`, `HEADER_META`,
   `HEADERS_BY_HEIGHT`, `HEADER_CHAIN_INDEX` and `SECTION_HEIGHT_INDEX`.
   The last maps expected IDs to heights even if no bytes exist. Recompute
   scores from genesis, including for the live suffix and relevant fork
   candidates. Never copy sparse scores, flip `HeaderAvailability` in place
   or import live fork caches.

### 2. Fetch the exact bodies

Once the header path through `H` is pinned, walk `1..=H` in ascending,
bounded windows. Use the verified header and
[`ExpectedSections`](../ergo-ser/src/modifier_id.rs) to derive the keys.
Prefer local committed copies. Recheck them exactly like network copies.
For `H+1..=T` follow pinned live applied rows, fetching missing copies from
peers on the same terms. Never rely on an undo entry to supply a body.

* Add a pure backfill scheduler beside [`SyncCoordinator`](../ergo-sync/src/coordinator/).
  Give it explicit request, cancel, retry, pause and commit events. Its
  leases include run and branch generation, peer connection, type, ID,
  expected header, byte reservation and deadline. A single dispatcher
  arbitrates ownership with live `DeliveryTracker`. Tip requests win.
  Coalesce identical requests or cancel history ownership before transfer.
  Keep bounded late-reply records so delayed or duplicate traffic cannot
  satisfy a different reservation or count as fresh spam.
* Prefer peers offering dense headers and archive retention for old data.
  Probe other peers conservatively. Advertisements are hints. Diversify
  sources, back off on misses and rotate after timeouts. Retry the earliest
  gap first with jitter and bounded alternatives. Missing history means
  waiting for availability, never accepting an incomplete archive.
* Send ordinary `RequestModifier` (22), grouped by type under existing
  limits. Accept `Modifier` (33) and, **after the compressed-reply branch
  lands**, negotiated Zstd replies (120) for types it supports. Reuse its
  capability checks, framing and bounded decoder. Constrain wire bytes,
  declared and actual inflated bytes, item counts, CPU and concurrent
  decompressions. Reject bad frames, trailing data and unnegotiated codecs.
  Charge both wire and decoded work. Plain peers remain usable. Network
  compression and [disk compression](storage-format.md) are independent.
* Route **each item** at [`handle_modifier_batch`](../ergo-node/src/node/messaging/dispatch.rs)
  by owner after common envelope checks and before the live request/spam
  gate. Validate only requested items. Unowned traffic follows ordinary
  policy. A history result cannot advance live assembly, change peer tip
  estimates, or emit a live `PersistSection`, `ValidateHeader` or
  `AssembleBlock`. Release reservations on cancellation, disconnect,
  malformed input, timeout and shutdown.

### 3. Check every section and execute the blocks

Require the exact type, embedded header ID, full consumption of bounded
wire bytes and the header's expected root. Recompute
`blake2b256(type_byte || header_id || section_digest)` and compare it to
the requested ID. Use [`verify_section_modifier_id`](../ergo-sync/src/coordinator/section_verify.rs)
and `verify_transactions_section_version`. Preserve the validated section
bytes including the transaction version marker.

| Type | Commitment and acceptance |
|---|---|
| 102 BlockTransactions | Match the marker to the header version separately. Version 1 commits to ordered transaction IDs. Later versions add the ordered witness IDs after the transaction IDs, using the existing 31-byte witness recipe. Compare the transactions Merkle root. |
| 108 Extension | Recompute `extension_root` over the ordered key/value fields. Apply extension, interlink and epoch rules in normal block validation. |
| 104 ADProofs | Hash the inner proof bytes, excluding the envelope. On UTXO replay use the ordinary regeneration and declared-root check for non-genesis blocks. When a shipped proof is required, also verify its state transition with the normal verifier. Only store and serve checked proofs within the configured retention and size limits. |

Use the normal height-one special case with embedded genesis boxes, then
[`process_block`](../ergo-sync/src/block_proc/mod.rs) with the network rules,
actual parent state, vote history and **no script-skipping checkpoint**.
Retain operator header anchors. Check every resulting state digest and
compare all 33 bytes at `H`. Use [standard proof handling](../ergo-state/src/store/apply.rs)
and [suffix policy](../ergo-state/src/store/ad_proofs.rs). Lack of old
peer proofs must not stall ordinary UTXO replay. Track retained proof
coverage separately from mandatory 102/108 coverage.

Version 1 transaction IDs omit spending proofs. A matching ID alone cannot
certify the supplied witness bytes. On a suspect copy, use the independent
source and failed-copy tracking in [`section_copies`](../ergo-sync/src/coordinator/section_copies.rs)
before concluding a consensus mismatch. Attribute malformed replies to
their sender. Separate local I/O failures and unavailable copies from
invalid blocks. Never mark a live header invalid from a backfill failure.
A reproducible validation or state-root mismatch quarantines the run,
withdraws its serving view, raises a high-priority operator alert and
prevents promotion. If the live anchor is in doubt, suspend mining and
report unhealthy trust status pending independent recovery.

## Persistence, recovery and resource limits

### Records and checkpoints

Add versioned records to the relevant store's redb metadata. A run ID is
unique to one installation. Validate schema, network, genesis, anchor and
store identities before accepting any cursor. Use checked height arithmetic.

| Owner and proposed record | Durable contents and transaction |
|---|---|
| Live `snapshot_origin_v1` | Network and genesis, install ID, `H,A,R`, manifest ID, header availability at install and proof reference if used. Write with `install_snapshot_state`, including when the process dies before `installed_snapshot` is updated in memory. |
| Live `backfill_run_v1` | Run ID, source install ID, target store IDs, validation policy/schema and desired index action. Reserve exclusively under the directory lock. Use this as a binding, never as the replay cursor. |
| Private discovery table | Per-gap upper and lower endpoints, next parent ID and raw candidates keyed by height and ID. Commit candidates and their cursor together. Untrusted and never served. Retire processed rows in bounded batches. |
| Private `replay_v1` | Run and branch generation, phase, highest dense validated header and ID, contiguous processed height `P`, applied ID and digest, last verified on-disk coverage `V`, retained proof ranges and last classified error. Advance the relevant cursor in the transaction that publishes its rows. |
| Private `archive_ready_v1`, then promoted provenance | Bind the validated targets `(T,idT,rootT)` and `(B,idB,workB)`, run, original snapshot provenance, policy and store IDs to a durable activation record. Only the selected public database can authorize Mode 1. |

State transitions are `discover → headers → replay → follow → ready →
promoted`. A paused run retains its last phase. A quarantined run requires
explicit recovery. In-flight leases, retry timers and downloaded sections
are disposable. A crash between live reservation and private initialization
can recreate an empty matching stage. Foreign, ambiguous or version-skewed
state must fail closed without deleting anything.

For v1, an old installation without a provable origin stays an ordinary
Mode 2 node. Never infer `H` from `floor - 1`, an in-memory manifest, or a
profile string. Pruning and proof installation can also move the floor.
A later importer must prove the anchor, chain continuity and absence of
pruning before creating the record.

### Commit protocol

1. Feed verified bytes through the private store's
   [download buffer](../ergo-state/src/store/downloads.rs) and ordered
   apply path. Bound lookahead by `section_download_limit` and a byte cap.
   Network receipt and successful parsing grant no durable coverage.
2. Extend [`PersistPipeline::execute_batch_inner`](../ergo-state/src/persist.rs)
   for the private run. In the same transaction as `CHAIN_INDEX`, tip,
   tree record, votes, undo and block publication, record the last contiguous
   successful job's `P,idP,rootP`. Respect the existing best-header merge
   and lock order. Use [block-file writes](../ergo-state/src/block_files/write.rs)
   for compressed 102/108 frames and separate 104 frames, catalog, type and
   location indexes, side copies and tombstones. Use the normal tree journal.
   File data and directory entries must be synced before the durable redb
   reference, then acknowledge the file batch. Never append below the live
   floor or enqueue fake live tip jobs.
3. At bounded checkpoints drain to a **job count** and request an actual
   durable barrier (`FlushGate::make_durable` or the store equivalent).
   `flush_persist_pipeline` alone can leave `Durability::None` commits.
   Heights can repeat across reorgs. A worker notification or an in-memory
   cursor cannot prove persistence. Read the durable height `W` and ID
   from `durable_applied_tip` and confirm the ID in a short
   [`CommittedSnapshot`](../ergo-state/src/reader.rs).
4. Read back new durable ranges by applied ID through the file reader,
   checking frame integrity, section IDs and roots, expected types and
   contiguous parent links. Advance `V` only in a durable transaction
   conditional on the same run and branch, with `V ≤ W ≤ P`. Keep the
   expensive scan incremental. At activation recheck the last tail and the
   complete contiguous coverage ledger. Publish only committed views.
5. Reopen through [store recovery](../ergo-state/src/store/open.rs),
   [tree recovery](state-tree-files.md) and
   [file recovery](../ergo-state/src/block_files/recover.rs). Reconcile
   records against the surviving chain, tree and file generations. Resume
   at the first uncommitted header, `P+1` for apply and `V+1` for readback.
   Drop speculative work. A missing promised frame, wrong digest or
   uncertain commit stops publication. Reopen and verify or repair/rebuild
   the private generation. Never advance past an unexplained gap.

### Keep the tip responsive

* Start only after normal snapshot catch-up. Run decoding and validation
  on bounded, low-priority workers with the node's decode stack size, a
  separate CPU pool and small fixed cache budgets. Bound outstanding
  buffers by decoded bytes **and** item count. Reserve tip peer slots,
  network credits, outbound room and memory before granting any history
  work. Apply backpressure before allocating or requesting.
* Initial tuning targets for measurements are one replay writer, one
  validation worker, at most two history peers, 32 MiB total in-flight
  decoded payloads, a 4 MiB/s download bucket and an 8 MiB/s disk-write
  bucket. Charge actual bytes including tree, journal, file sealing and
  readback I/O against separate read/write budgets. Bound bursts and batch
  duration. Reserve capacity for a single legal large item or report a
  budget error. Never bypass protocol limits.
* Sample live header/full lag, queue age, persistence backlog, apply and
  flush p95, peer pressure and free space. Stop issuing leases and yield
  between blocks when a live block arrives, during forks, heavy compaction,
  high queue watermarks or rising tip latency. Halve rates on contention,
  drain bounded work, and increase slowly after several healthy windows.
  Avoid a shared long read transaction or a forced live flush per batch.
* Reserve free space for expected compressed history, both trees and
  catalogs, overlap growth, recovery and temporary merge files. Estimate
  from observed bytes per block and revise continuously. Keep an untouchable
  reserve for live growth and shutdown, plus a separate budget for any
  later index. At low water or ENOSPC suspend downloads and writes, alert
  and resume only above a higher watermark. Never reclaim live files.
* Expose phase, source anchor, missing ranges, `P`, `V`, durable lag,
  verified bytes, per-code bytes, retries, throttle reason, last progress,
  disk estimate and failure class in status and metrics. Keep peer IDs and
  block hashes out of metric labels. Tip readiness and archive completeness
  are separate. Benchmark with backfill on and off on the same workloads.
  Target ≤5% regression in p95 tip-apply and API latency, no missed live
  deadlines and bounded memory. Tune or pause if the target is missed.

## Reorgs and serving during replay

Subscribe to applied-tip changes as wakeups. Re-read the durable branch
on each batch and before publication, including after restart or a dropped
event. Compare IDs at the last common height. Tag delayed results with a
branch generation and reject stale commits or replies.

| Event | Required action |
|---|---|
| Header tip changes while applied chain is unchanged | Recheck anchor membership and fork choice. Stage competing headers with recomputed work. Defer activation until the selected best and applied branches agree through `T`. |
| Common ancestor `C ≥ H`, same `A` | Live rollback remains subject to `C+1 ≥ floor`, `keep_versions` and actual undo availability. `C = H` is legal when those checks pass. Cancel superseded work, revoke affected views, drain the private writer, roll back private state to `C` if ahead and rewind `P,V` atomically with rollback. Replay the new suffix. If private undo is insufficient, restart private replay from a verified checkpoint or genesis. |
| Fork replaces `A`, crosses below `H` or outruns live undo | Stop promotion and withdraw affected serving immediately. Never force a live rollback through missing history. Pause affected services and report the existing deep-reorg recovery condition. Rebootstrap into a fresh generation or sync from genesis. Reuse raw bytes only after new-branch checks. |
| New install ID, changed chain spec, unexpected pruning or mismatched digest | Quarantine the run. A matching height or filename cannot authorize reuse. After promotion use ordinary Mode 1 fork choice and rollback limits. |

Serve the **union** of ordinary live history and the durable verified
prefix `[1, min(V,H)]`. The live suffix starts at `H+1`. A hole between
them remains a hole. The prefix must have a fully linked, validated header
path to the still-selected `A`. Restrict private reads to this stable prefix
even when the private writer is already following the tip.

* Add a generation-pinned read-only history view to
  [section serving](../ergo-node/src/node/section_serving.rs). Route both
  inventory eligibility and `collect_requested_modifiers` through it.
  Keep normal live checks first. On a historical request, require committed
  height, applied ID, canonical header, expected type/ID, retained and
  readable bytes in the same pinned view. Serve historical header 101
  by ID under the same coverage rule. Never serve speculative headers,
  side copies, tombstones, expired proofs or uncommitted downloads.
* Use bounded off-loop reads, recheck generation and anchor before sending,
  and drop stale results. Charge the shared serve throttle, outbound room,
  deduplication, `MAX_REPLY_BYTES` and negotiated reply rules. Omit missing
  items without penalizing the requester. Do not broadcast historical
  blocks as new tips or advertise a contiguous range across gaps.
* Keep the Mode 2 handshake and sparse-header indication where applicable.
  No range extension is required. Peers can request verified IDs directly.
  Only activation unlocks general dense continuation and archive claims.

## Atomic promotion

Use a short controlled node restart under the same
[`DataDirectoryLock`](../ergo-node/src/data_upgrade.rs) for the first
implementation. All bulk work, including readback, stays online. Only the
final barrier, metadata switch and reopen interrupt service. Publish the
pending restart in status, stop new work at a block boundary and allow
deferral to the next clean startup. Measure the interruption separately.
No process may open two writable generations of the public store.

### Prepare online

* Follow a moving `T` using durable snapshots and compare `(T,idT,rootT)`.
  Require `P = W = V = T`, dense validated ancestry from genesis, the exact
  snapshot digest at `H`, and a validated best-header chain through `B`.
  Revalidate the header lead and relevant side branches. If full work
  changes fork choice, resolve the disagreement before activation.
  Compare header IDs across stores. Check `workB` against the full replay
  calculation, since the live sparse score omits work below its suffix.
* Verify current parameters, voting context, emission state, re-emission
  rules, epoch boundary results and retained undo depth. Compare equivalent
  live state at the same ID. Where Mode 2 is still using a trusted epoch,
  require agreement with replay before clearing that dependency. The new
  store uses replay-derived history. Never transplant a synthetic epoch.
* Inventory all redb tables. Rebuild consensus-derived data, including
  header and section indexes. Carry forward required node-local rows
  with explicit schema handlers, especially any read-only legacy wallet
  tables, preserving permissions and checking counts and content. Fence
  changes to that inventory or invalidate preparation on change. Unhandled
  tables, active wallet migration, storage upgrades or repair block the
  switch. Keep `peers.redb`, webhook state, wallet daemon files and operator
  config untouched. Never log secret rows.
* In the private store record the source provenance, dense availability,
  replay evidence and a Mode 1 floor of 1 (the ordinary absent key).
  Preserve the permanent installation record for audit, with explicit
  completion taking priority over bootstrap intent. No first-epoch trust
  permission, sparse layout or active PoPoW recovery state may remain.
  Reopen and check the prepared candidate before requesting a switch.

### Commit and recover

1. Fence incoming work and invalidate outstanding leases, readers and
   candidates. Drain both writers and force durability. Re-read `A,T,B`,
   branch IDs, roots, work, coverage and local metadata under the fence.
   On drift or a drain timeout **before** the switch, resume Mode 2 and
   catch up again. Never replay a backlog with the tip stopped. Close
   readers, file handles and both databases before moving files.
2. Follow the synced-intent and identity checks in
   [`block_files/upgrade/swap.rs`](../ergo-state/src/block_files/upgrade/swap.rs).
   Reserve a unique, checksummed promotion intent under the directory lock
   with run, old/new DB identities, block and tree store IDs, targets and
   relative paths. Sync it and its parent. Refuse symlinks, collisions,
   crossing filesystems and concurrent upgrade intents.
3. Move the closed private `blocks-<new-id>/` and
   `state.tree/<new-tree-id>/` to their unique final names beside the old
   stores. Sync files and both source and destination directories. Stage
   the new redb file under a unique name in the public directory. Verify
   its references read-only against the **final** paths, supplying the
   public `state.tree/` root explicitly since the default is derived from
   the database basename. Sync the new file. Retain a protected recovery link
   to the closed original database and sync the directory. Require local
   filesystem support for durable directory operations, that link and
   atomic replacement. If unsupported, leave Mode 2 active and report
   the unmet precondition before starting the switch.
4. **The single commit point is atomic replacement of `state.redb` by the
   prepared file.** Sync the parent. The selected redb names exactly one
   block store and tree through its own metadata. No multi-file rename
   sequence or external progress flag decides which history is authoritative.
5. Recover under the lock **before** any open/create, migration, backup,
   restore, repair or offline command. Direct store opens refuse a pending
   intent. If the public identity is old, undo only matching preparatory
   moves, unlink the spare recovery link before writing again, and resume
   Mode 2. If new, verify its complete referenced files and finish activation
   idempotently. Unknown identity, absent public DB or missing promised
   bytes require explicit recovery. Never create a blank store or silently
   revert a generation that may have accepted new blocks.
6. Check the reopened state, then retire the intent durably. Clean up only
   identified obsolete files after readers drain and recovery is verified.
   Include any legacy-wallet duplicates in protected cleanup and purge
   accounting. Backups taken before promotion capture the live generation
   alone with pending work suspended on restore, or a separately consistent
   stage. After promotion back up the selected archive as a unit.

On every boot, apply the verified completion record before runtime mode
checks and handshake construction. Derive effective UTXO archive fields,
both bootstrap switches off, `blocks_to_keep = -1`, `nipopow = None` and
a dense coordinator. Do not rewrite TOML. Preserve explicit later mode
changes through normal safety checks. Refuse a claimed archive on an
incomplete backfill directory. Rebuild the reader, executor, pending
header queue, proof caches, identity inputs, API views, wallet cursor
checks and mining templates. Refresh `our_handshake` for new connections.
Old peers reconnect across the restart. Do not replay historical events.

## Deferred extra-index

Keep R2 in config and the runtime gate. `index_after_promotion` expresses
future intent only. No feed, index directory creation, table-index
migration, indexed readiness requirement or storage-rent self-claim runs
against partial history. At promoted boot resolve the deferred request
as an enabled index **after** proving Mode 1. A later ordinary
`[indexer] enabled = true` on an archive works the same way.

1. Use the production [file service](../ergo-indexer/src/files/service.rs)
   wired by [`boot/sync_setup.rs`](../ergo-node/src/node/boot/sync_setup.rs).
   Pass the promoted reader, genesis box IDs, `keep_versions`, memory and
   idle budgets, cancellation and space checks. Gate opening on a valid
   generation and `history_converted`. Handle existing directories only
   after matching chain and sealed anchors. Isolate a mismatched index
   and rebuild without overwriting an unknown database.
2. [`Chain::open`](../ergo-indexer/src/files/source.rs) samples the durable
   anchor and pins a committed snapshot. Retry `WouldBlock` if the branch
   changed. [`Follower`](../ergo-indexer/src/files/follow.rs) reads applied
   IDs from `CHAIN_INDEX` in order, from genesis or a compatible sealed
   anchor, and loads the header and transaction bytes. A missing applied
   row or body stops catch-up. The bounded `Feed` accelerates recent blocks
   and may drop offers. It is never the history source. Throttle reading,
   merging and sealing with the same live-first budgets.
3. Set `replay_through` to the applied tip at index startup. Suppress
   historical observer events. Seal only behind the durable undo window.
   Roll back unsealed layers on forks, invalidate stale views and stop for
   rebuild if the common ancestor predates the sealed base. Recover by
   verifying the persisted anchor against the promoted branch on restart.
4. Keep disabled indexed routes at HTTP 404 until activation. While
   building, return HTTP 503 for unavailable indexed reads and report index
   progress separately. Wait for the first exact tip match before
   publishing. After that use [request-pinned views](../ergo-indexer/src/files/query.rs)
   with the existing lag and branch checks. Honor `require_indexer` when
   configured. An index failure cannot undo promotion. Require explicit
   claim enablement on an eligible archive, a caught-up view and live
   UTXO re-resolution before adding rent claims to a mining candidate.

## Phased implementation and tests

Rebase against the merged code-120, storage and node-efficiency work before
starting. The following paths describe future changes. Keep the feature
off by default until the final acceptance run.

| Phase | Files to touch | Exit tests |
|---|---|---|
| 1. Origin and policy | `ergo-node/src/config/`, `ergo-node/src/node/{sync_tick,boot/sync_setup}.rs`, `ergo-state/src/store/{mod,open}.rs` and new `ergo-state/src/store/archive_progress.rs` | All six existing modes unchanged. Test eligible and conflicting overrides, proof fallback, dense/sparse installs, failure before and after the install transaction, restart before in-memory notification, legacy origin refusal and one-shot epoch trust. |
| 2. Header reconstruction | New `ergo-sync/src/backfill/{mod,headers}.rs`, `ergo-sync/src/{header_proc,popow_bootstrap}.rs`, `ergo-state/src/store/popow_cache.rs` and `ergo-node/src/node/sync_tick.rs` | Deterministic peer simulator with scattered anchors, missing parents, invalid PoW/difficulty, wrong genesis, conflicting checkpoint, stalled hints and forks. Compare every ID and cumulative score to a direct dense sync, including a header lead. |
| 3. Body transport | `ergo-sync/src/backfill/sections.rs`, `ergo-sync/src/coordinator/{section_verify,section_copies}.rs`, `ergo-node/src/node/messaging/dispatch.rs` and the merged `ergo-p2p/src/message/` decoder tests | Mixed 33/120 peers, ordinary 22 requests, disabled compression, corrupt or oversize frames, late or duplicate mixed-owner replies, bounded memory and tip preemption. Test wrong type/header, version substitution, v1 bad proofs, later witnesses, reordered extensions, AD envelope vs payload and absent old proofs. |
| 4. Replay and durability | `ergo-sync/src/block_proc/utxo.rs`, new `ergo-node/src/node/backfill.rs`, `ergo-state/src/persist.rs`, `ergo-state/src/store/{apply,downloads,sections,reorg,archive_progress}.rs` and `ergo-state/src/block_files/tests/` | Run real genesis and epoch fixtures. Kill the process around file sync, redb publication, deferred flush, readback and rollback. Reopen repeatedly, including truncated uncommitted tails, lost notifications, promised-file damage and disk full. Prove no holes, duplicate applies or changes to live state. |
| 5. Partial serving and forks | `ergo-node/src/node/{section_serving,messaging/dispatch,events}.rs`, `ergo-state/src/reader.rs`, `ergo-sync/src/coordinator/{events,scheduling}.rs` | Probe inventory and requests at 1, `V`, `V+1`, `H` and `H+1`. Exercise proof expiry, unknown IDs, concurrent read revocation, reorg at `H+1`, `H` and `H−1`, missing undo, peer limits and tip latency under history load. |
| 6. Activation | `ergo-node/src/{data_upgrade,maintenance}.rs`, new `ergo-state/src/store/promotion.rs`, `ergo-state/src/{tree_files,block_files}/` and `ergo-node/src/node/{boot/mod,boot/sync_setup,identity}.rs` | Inject failure before and after every move, sync and replacement. Test unsupported filesystems, missing or foreign files, local wallet rows, restart with unchanged TOML, backup/restore, fresh handshake and first post-switch block and rollback. Exactly one valid generation can open. |
| 7. Index and release | `ergo-node/src/node/{boot/sync_setup,index_upgrade,index_space}.rs`, `ergo-indexer/src/files/{service,source,follow,query}.rs`, `ergo-node/tests/` and operator docs | Compare indexed transactions, boxes, balances and rent candidates against a clean archive. Restart mid-merge, reorg before publication, test readiness and event suppression. Verify restored wallet rescan and mining continuity. |

**Test harness.** Add `ergo-node/tests/it/fast_to_archive.rs` to the
[integration target](../ergo-node/tests/it/main.rs). Reuse the peers in
[Mode 4 catch-up](../ergo-node/tests/it/mode4_catchup.rs) with pruning
disabled. Exercise a small deterministic chain end to end, then check
wire and consensus behavior against the [mainnet fixtures](../test-vectors/mainnet/FIXTURES.md)
for early blocks, epoch extensions and captured NiPoPoW proofs. Extend
[file recovery tests](../ergo-state/src/block_files/tests/recovery.rs)
and [index lifecycle tests](../ergo-node/tests/it/indexer_lifecycle.rs)
for interruptions at their respective boundaries.

**Release gate.** Run two nodes on the same reproducible chain, one from
genesis and one via snapshot, then repeat with a sparse proof and a dense
fallback. At a common pinned tip compare every applied and header ID,
chain work, mandatory section commitments and readable bytes, state
digest, vote/epoch results, undo behavior and index queries. Account for
valid alternative witness encodings and configured proof retention.
Run `cargo test --locked` for `ergo-p2p`, `ergo-sync`, `ergo-state`,
`ergo-indexer` and `ergo-node` plus process-kill and sustained contention
tests on supported filesystems. Record time to useful tip, archive and
index separately, peak disk and memory, p95/p99 live latencies, restart
duration and actual wire savings. Ship only after recovery and parity
pass and the live latency budget holds.
