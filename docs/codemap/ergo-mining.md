# ergo-mining

**Purpose:** External-miner-side block production for the Ergo Rust node:
assembles consensus-correct block candidates against the committed UTXO tip
(coinbase + emission/reemission, mempool tx selection, optional storage-rent
self-claim, AVL dry-run), serves work messages, and accepts Autolykos v2
solutions back through the block-apply path. Reward keys may be configured or
resolved from the wallet's first EIP-3 address; there is no internal CPU miner.

**Depends on (workspace):** ergo-primitives, ergo-ser, ergo-chain-spec,
ergo-crypto, ergo-validation, ergo-state, ergo-mempool
**Depended on by:** (see codemap index)

## Start here
- `generate_candidate` (`src/candidate.rs:160`) — the orchestrator; read this
  to see the whole assembly flow end to end (pre-header → coinbase → rent →
  mempool selection → fee tx → AVL dry-run → header + work message).
- `MiningHandle` (`src/handle.rs:94`) — the API-task-facing entry point and
  bounded-ring candidate cache; the seam between the off-loop engine and the
  REST handlers.
- `src/engine.rs` — the off-loop build driver (`build_and_publish`, `BestTip`,
  `BuildIntent`, `BuildOutcome`); explains the commit-visibility/CAS-publish
  consensus-safety story.
- `verify_solution` + `prepare_mined_block` / `store_mined_sections`
  (`src/solution.rs:83`, `src/submit.rs:118,223`) — the two-stage solution
  acceptance path (API pre-check, then executor-side authoritative apply).
- `CandidateStateView` (`src/state_view.rs:46`) — the read trait that lets the
  same builder run on-loop (`StateStore`) or off-loop (`CommittedSnapshot`).

## Modules
- `src/lib.rs` — module tree + re-exports (`MiningConfig`, `MiningError`,
  emission helpers, `reward_output_script`).
- `src/candidate.rs` — block-candidate orchestrator (`Candidate`,
  `BuildMode`, `PhaseTimings`, `generate_candidate`); composes every other
  module into a finished candidate; threads `suspects_out` and
  `voting_targets` through the Full build path.
- `src/engine.rs` — off-loop candidate engine core: one committed snapshot,
  commit-visibility gate, `generate_candidate`, CAS-publish; forwards suspect
  tx ids to `MiningHandle` on Full-mode publishes and, after every build that
  uses the kept validation results, the failures that build recorded.
- `src/handle.rs` — `MiningHandle`: bounded template-ring cache, tip CAS,
  serve/verify, longpoll notify, reward-key resolution, voting-targets slot,
  suspect-id slot (`record_suspects` merges / `take_suspects`), candidate
  validation memory (`candidate_failures`, given the mempool's `max_tx_cost`
  by `with_mempool_tx_cost_limit`), eviction queue
  (`CandidateEvictionQueue`: `queue_candidate_evictions`, withdrawn by a pass
  as it happens, drained under its lock by `evict_candidates`) and the count of
  builds that left work for later (`builds_that_left_work`).
- `src/config.rs` — `MiningConfig` (parsed `[mining]` TOML) + `validate`.
- `src/error.rs` — `MiningError` taxonomy.
- `src/state_view.rs` — `CandidateStateView` trait; impls for `StateStore`
  (on-loop) and `CommittedSnapshot` (off-loop).
- `src/coinbase.rs` — pre-EIP-27 emission tx + fee-collecting tx; mainnet
  fee-proposition bytes.
- `src/reemission.rs` — EIP-27 at-activation / post-activation emission txs
  and `reemission_for_height`.
- `src/emission_rules.rs` — per-height emission math (`emission_at_height`,
  `miners_reward_at_height`); re-exports `MonetarySettings` from chain-spec.
- `src/emission_box.rs` — locate the current emission box (tx[0].out[0] of the
  parent block) for the next candidate to consume.
- `src/reward_script.rs` — build the canonical 54-byte reward-output ErgoTree
  (`SigmaAnd(GE(Height, creationHeight+720), proveDlog(pk))`).
- `src/candidate_selection.rs` — `CandidateOverlay` (in-block UTXO overlay) +
  `Selected` (selection outcome: checked txs, fee/cost/size totals, suspect
  ids, work spent on validations that ended without including their
  transaction) + `select_user_txs` (greedy priority-order mempool selection,
  each validation limited to the remaining block cost; failed validations and
  stops the admission cost did not predict share one block cost per
  selection, stops it predicted have another) + `SelectionMemory` (the kept
  results one selection uses).
- `src/candidate_failures.rs` — `CandidateFailures`: results kept across
  builds (per-parent skips; failures, stops the admission cost did not
  predict and oversized stops tried last at the next height; eviction after
  `CANDIDATE_FAILURE_EVICTION_HEIGHTS` failing heights, also counting stops the
  admission cost did not predict when they come at a remaining cost of at least
  the mempool's `max_tx_cost`; whether the latest selection left work for a later
  build), and `CandidateEvictionQueue`, the eviction queue shared with the
  handle.
- `src/tx_selection.rs` — pure budget-tracking selection half
  (`select_by_budget`, `DEFAULT_COST_SAFETY_GAP`).
- `src/extension_builder.rs` — candidate Extension fields: packed NIPoPoW
  interlinks for non-boundary heights; at voting-epoch boundaries
  (`H % voting_length == 0`) appends the caller-supplied recomputed parameter
  map and validation-settings chunks (`epoch_boundary_fields`).
- `src/storage_rent_claim.rs` — miner-side zero-fee storage-rent self-claim
  builder (`build_rent_claim`, `build_budget_bounded_rent_claim`).
- `src/work_message.rs` — typed `WorkMessage` / `MinerSolution` (JSON-free).
- `src/solution.rs` — API-side solution pre-check (`verify_solution`,
  `SolutionOutcome`, `SubmittedBlock`).
- `src/submit.rs` — executor-side authoritative parent recheck and
  block-section persistence (`prepare_mined_block`, `store_mined_sections`,
  `MiningSubmitRequest`).

## Key types, traits & functions
- `generate_candidate` (fn) — assemble the next candidate from a
  `CandidateStateView`; accepts `BuildMode`, `voting_targets`, and
  `suspects_out` — `src/candidate.rs:160`
- `Candidate` (struct) — cached candidate (header w/ placeholder solution,
  validation ctx, txs, AVL proof bytes, extension, `msg`, `target`, parent) —
  `src/candidate.rs:109`
- `BuildMode` (enum) — `Minimal` (emission-only, no mempool selection) or
  `Full` (all phases including rent, mempool, suspects) — `src/candidate.rs:101`
- `PhaseTimings` (struct) — per-phase build durations (emission, rent, select,
  dryrun, roots) carried on `BuildOutcome::Published` — `src/candidate.rs:82`
- `MiningHandle` (struct) — bounded-ring cache + tip CAS + serve/verify +
  voting-targets slot + suspect-id slot — `src/handle.rs:94`
- `RewardKeySource` (enum) — `Pinned([u8;33])` or `Wallet` (lazy EIP-3) —
  `src/handle.rs:59`
- `build_and_publish` (fn) — off-loop build of one intent into the served cache
  — `src/engine.rs:223`
- `BestTip` (struct) — authoritative tip + synced bit (`parent_id`,
  `chain_seq`, `synced`) — `src/engine.rs:61`
- `BuildIntent` (struct) — loop-resolved build request (expected parent,
  mempool snapshot, miner pk) — `src/engine.rs:85`
- `BuildOutcome` / `TemplateIdentity` / `Template` (enum/structs) — engine
  result, template versioning, published template — `src/engine.rs:139,106,130`
- `CandidateStateView` (trait) — committed read surface for the builder —
  `src/state_view.rs:46`
- `MiningConfig` (struct) — parsed `[mining]` section; `validate` —
  `src/config.rs:19`
- `MiningError` (enum) — error taxonomy (InvalidConfig, HexDecode, WrongLength,
  IdComputation, Decode, EmissionInvariant, StateRead, InvalidMinerPublicKey,
  HeaderSerialization) — `src/error.rs:34`
- `WorkMessage` / `MinerSolution` (structs) — typed external-miner I/O;
  `MinerSolution::from_hex` — `src/work_message.rs:15,31`
- `verify_solution` (fn) → `SolutionOutcome` (Accepted/InvalidPow/StaleParent),
  `SubmittedBlock` — `src/solution.rs:83,43,62`
- `prepare_mined_block` (fn) — authoritative parent recheck + serialization,
  no writes; `store_mined_sections` (fn) — persist the sections in one durable
  transaction once the header pipeline has stored the header; `MinedBlock`
  (`sections_stored` for a resubmitted known header), `MiningSubmitRequest`,
  `MiningSubmitError` — `src/submit.rs:118,223,65,31,41`
- `reward_output_script` / `reward_output_script_from_hex` (fns) — canonical
  reward ErgoTree bytes; `REWARD_SCRIPT_LEN = 54` — `src/reward_script.rs:82,93`
- `emission_at_height` / `miners_reward_at_height` (fns) — emission curve;
  `COINS_IN_ONE_ERGO` — `src/emission_rules.rs:33,49`
- `build_pre_eip27_emission_tx` / `build_fee_tx` (fns) — coinbase + fee tx —
  `src/coinbase.rs:66,148`
- `build_post_eip27_emission_tx` / `build_activation_emission_tx` /
  `reemission_for_height` (fns) — EIP-27 emission paths — `src/reemission.rs`
- `CandidateOverlay` / `Selected` / `select_user_txs` (struct/struct/fn) —
  in-block overlay, selection outcome (checked txs + totals + suspect ids),
  greedy mempool selection — `src/candidate_selection.rs:46,139,173`
- `build_rent_claim` / `build_budget_bounded_rent_claim` (fns) — zero-fee
  storage-rent self-claim — `src/storage_rent_claim.rs:90,264`

## Invariants & contracts

- Historical epoch/difficulty height reads use the applied `CHAIN_INDEX`,
  while the separate best-header API retains `HEADER_CHAIN_INDEX`. Below a
  UTXO-snapshot anchor, where `CHAIN_INDEX` starts, they fall back to
  `HEADER_CHAIN_INDEX` only while it still selects the applied tip (Scala's
  `isInBestChain(parent)` in `requiredDifficultyAfter`). Snapshot
  and cached snapshot builds keep those ancestry reads in one held transaction;
  the live-store caller must drain accepted persistence and hold the writer.
- Complete candidate extensions must fit the 32 KiB serialized section cap,
  including the fixed header ID, count prefix, interlinks, epoch and custom
  fields. The genesis generation branch shares that guard.
- Epoch-extension tests compare the miner and Rust validation helper with
  identical synthetic context; they do not establish whole peer acceptance.
- **Applied-tip gate (Scala `CandidateGenerator` parity).** The candidate's
  parent is always the APPLIED full-block tip
  (`CandidateGenerator.scala:530` — `history.bestFullBlockOpt`), and every
  consensus input is read from the applied chain. Building/serving is gated on
  `BestTip::synced`, a **one-way mining-started latch**. The action loop opens it
  when a *freshly applied* block (Scala's `FullBlockApplied` +
  `shouldStartMine = isNew(blockInterval * 2)`, `ErgoMiner.scala:116-117,172-174`)
  leaves the header chain within `MINING_SYNC_TOLERANCE` (6) blocks of the
  applied chain (`isBlockchainNearlySynced`, `ErgoMiner.scala:119-121`), and
  never clears it — mirroring Scala's `starting → started` transition. The
  freshness half is what stops a node restarted after hours offline from mining
  its stale persisted tip; `[mining].offline_generation` waives it for peerless
  devnet chains, exactly as Scala's `offlineGeneration` does
  (`ErgoApp.scala:212-216`), and never waives the height half. Requiring `header == full` instead would let
  anything that runs the header chain ahead of the bodies halt honest block
  production permanently. `offline_generation` bypasses only the fresh-application
  trigger; the nearly-synced height condition still applies everywhere (`config.rs`,
  `engine.rs::should_publish`, `handle.rs::cached_work_if_synced`).
- **Single committed view per build.** Every consensus-bearing read flows
  through `CandidateStateView`; the off-loop engine sources all reads from one
  `CommittedSnapshot` (a single redb read txn) so the build can't splice inputs
  across a commit boundary. The off-loop build is proven byte-identical to the
  on-loop build for the same committed tip (`state_view.rs`).
- **Wrong-parent never served.** The tip lives inside the cache lock; publish
  CAS-checks the live tip under that lock, and serve scans newest-first for a
  template whose parent equals the current tip. A reorg/advance during a build
  wastes the work rather than serving a wrong-parent candidate
  (`handle.rs::publish_if_current` / `cached_work_if_synced`).
- **Two-stage solution acceptance.** `verify_solution` runs the PoW pre-check
  (`hit_for_v2 < target`) and a fast-fail parent-id check off the loop;
  `prepare_mined_block` re-checks parent-id under the action-loop lock as the
  authoritative TOCTOU close; the node stores the header before
  `store_mined_sections` persists the sections durably, ahead of announce and
  apply (`solution.rs`, `submit.rs`).
- **Block order + budget.** Block tx order is `[emission, (rent), ...user txs,
  fee]`. The pinned coinbase+rent prefix and mempool selection are bounded by
  the voted `max_block_cost`/`max_block_size` (the AVL dry-run checks neither);
  selection stops `DEFAULT_COST_SAFETY_GAP` below the cost ceiling, and the
  assembly trims the lowest-priority tail tx until the `BlockTransactions`
  section fits (`candidate.rs`, `tx_selection.rs`).
- **Storage-rent self-claim.** Built ahead of mempool selection; boxes a
  pooled transaction spends are left to it; zero fee; mirrors
  `ErgoInterpreter.checkExpiredBox` (empty proof, var-127 output index,
  `box_age >= storage_period`, recreate-vs-seize on `value` vs `storageFee`,
  with the fee charged on the box's stored bytes, `ErgoBox::bytes`).
  Boxes whose fee wraps negative are consensus-uncollectable and skipped; no
  claim is built without a voted `storageFeeFactor`; the builder only returns
  transactions the validator accepts, and a build error leaves the claim out
  of the candidate (`storage_rent_claim.rs`, `candidate.rs`).
- **Emission / reemission parity.** Per-height emission and reward math, the
  reward-output ErgoTree (pk at byte offset 7..40, 54-byte total), and the
  EIP-27 emission-tx shapes are byte-parity-verified against captured mainnet
  fixtures (`emission_rules.rs`, `reward_script.rs`, `reemission.rs`). At the
  EIP-27 activation height the emission tx also spends the configured
  injection box (`ReemissionParams::injection_box_id`).
- **Emission never blocks a template.** No emission tx is built once the
  per-block reward is zero; an emission tx that cannot be built or does not
  validate is left out (one warning per height) and the candidate is built
  from the remaining transactions. A Minimal build that ends up empty answers
  `BuildOutcome::NothingToMine` and the node follows it with a Full build.
- **Coverage gaps (by design).** An internal CPU miner is not implemented
  (`use_external_miner` must be `true`) (`config.rs`). Epoch/voting boundary
  candidates (`H % voting_length == 0`) ARE fully built: `generate_candidate`
  tallies the finished epoch via `compute_epoch_votes`, runs `compute_next_params`
  (the same call the block validator makes), and serializes the recomputed
  parameter map + validation-settings chunks into the extension via
  `extension_builder.rs`; the genesis-era first boundary is refused (Scala's
  bypass is not reproduced, and a live mainnet node is always past it).
