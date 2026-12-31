//! Off-loop candidate engine core (synchronous; the async task loop that
//! drives it lives in `ergo-node`, where the action loop + tokio runtime
//! are).
//!
//! The action loop publishes a [`BuildIntent`] (everything that needs
//! action-loop state access — the expected parent tip, a frozen mempool
//! snapshot, and the resolved miner reward key) and maintains the
//! authoritative [`BestTip`] on the [`MiningHandle`]. The engine task then
//! calls [`build_and_publish`] off the loop: it opens ONE committed redb
//! snapshot, waits for that snapshot to reflect the intent's expected
//! parent (commit visibility), gates on the mining-started latch
//! ([`BestTip::synced`]), materializes
//! storage-rent-eligible boxes against that snapshot via the injected
//! `resolve_rent` closure (the eligible-id list itself comes from the
//! indexer's eventually-consistent extra-index), runs the unchanged
//! [`crate::candidate::generate_candidate`]
//! against the snapshot, and CAS-publishes the result into the served cache
//! only if the live tip still matches the parent it built against. A reorg
//! or tip advance during the build wastes the work, never serves a
//! wrong-parent candidate.

use std::sync::Arc;

use ergo_mempool::MempoolReadSnapshot;
use ergo_primitives::digest::Digest32;
use ergo_ser::ergo_box::ErgoBox;
use ergo_state::reader::ChainStoreReader;
use ergo_state::store::{BaseDisposition, CommittedSnapshot, DryRunBase};

use crate::candidate::{
    generate_candidate_with_failures_cancellable, BuildMode, Candidate, PhaseTimings,
};
use crate::candidate_failures::CandidateFailures;
use crate::error::MiningError;
use crate::handle::MiningHandle;
use crate::state_view::{
    CachedSnapshotView, CandidateProofCache, CandidateStateView, ProofCachingView,
};
use crate::work_message::WorkMessage;
use ergo_ser::transaction::Transaction;

/// Why a build was requested. Recorded on the template identity for metrics;
/// the pool-facing `clean_jobs` signal derives from `chain_seq`, not this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildReason {
    /// An authenticated external client supplied transactions and/or a reward key.
    Requested,
    /// Best-full tip advanced (extension or reorg).
    Tip,
    /// Same tip, mempool changed (debounced).
    MempoolRefresh,
    /// Reward key became available.
    WalletReady,
    /// First build once `synced(tip)` first holds.
    Startup,
    /// Operator changed the voting targets (auth-gated `POST /api/v1/voting/operator-votes`);
    /// force a same-tip rebuild so the new header votes take effect on the next
    /// mined block instead of waiting for the next tip / mempool change.
    VotesChanged,
    /// A locally mined block that became the best header failed to apply, so
    /// every template on its parent was withdrawn
    /// ([`crate::handle::MiningHandle::withdraw_templates_for_parent`]);
    /// rebuild on the same tip now. Scala's
    /// `CandidateGenerator.onSolvedBlockFailed` drops its cached candidates
    /// the same way (v6.0.6 23aabead8 `CandidateGenerator.scala:94-104`) and
    /// builds again on the next candidate request; the eager rebuild is this
    /// node's choice, so a miner polling for work is not left without it.
    SolvedBlockFailed,
    /// The private mining queue changed on the same tip: an admission, a
    /// cancellation, an expiry, or a confirmation found while catching up.
    PrivateQueue,
}

/// How far the header tip may lead the applied full-block tip while mining
/// still starts. Scala's `ErgoMiner.isBlockchainNearlySynced`
/// (`ergo-scala/src/main/scala/org/ergoplatform/mining/ErgoMiner.scala:119-121`)
/// is `headersHeight < fullBlockHeight + 6`: a node whose bodies trail the
/// header chain by a handful of blocks is "nearly synced" and mines, while a
/// node still doing IBD (headers thousands ahead) does not.
pub const MINING_SYNC_TOLERANCE: u32 = 6;

/// The authoritative current tip, maintained by the action loop on the
/// [`MiningHandle`]. The engine CAS-checks against it at publish; serving
/// gates on `synced`.
///
/// `synced` is the **mining-started latch**, not an instantaneous
/// "headers == bodies" test. The loop sets it once the node is nearly synced
/// (`headers_height < full_height + `[`MINING_SYNC_TOLERANCE`]) and then never
/// clears it, mirroring Scala's one-way `ErgoMiner.starting → started`
/// transition (`ErgoMiner.scala:128-155`, which unsubscribes from
/// `FullBlockApplied` on entry to `started` and never re-checks). The parent
/// stays the applied full-block tip throughout, so a header chain racing ahead
/// of bodies slows candidate *content*, never candidate *production*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BestTip {
    pub parent_id: [u8; 32],
    pub chain_seq: u64,
    pub synced: bool,
}

impl BestTip {
    /// Pre-genesis / not-yet-latched default: zeroed parent, not synced, so
    /// serving refuses until the loop publishes a real synced tip.
    pub fn unsynced() -> Self {
        Self {
            parent_id: [0u8; 32],
            chain_seq: 0,
            synced: false,
        }
    }
}

/// One build request, fully resolved by the action loop. Everything that
/// needs action-loop state or wallet access is frozen here; storage-rent
/// boxes are resolved by the engine driver against the build's committed
/// snapshot. Cheap to clone (the heavy inputs are behind `Arc`), so it
/// rides a `tokio::watch`.
#[derive(Debug, Clone)]
pub struct BuildIntent {
    /// In-memory best-full tip the loop saw when it signalled. The engine
    /// builds against THIS parent, waiting for the committed snapshot to
    /// reflect it (commit visibility).
    pub expected_parent: [u8; 32],
    /// Height of `expected_parent` (the candidate is `expected_height + 1`).
    pub expected_height: u32,
    /// Frozen mempool view (built on the loop, where `&Mempool` lives).
    pub mempool: Arc<MempoolReadSnapshot>,
    /// Trusted transactions excluded from every public mempool/relay view.
    pub private_transactions: Arc<Vec<ergo_mempool::pool::Entry>>,
    /// Captured operator state; stale work must never publish after withdrawal.
    pub operator_generation: u64,
    /// Reward key resolved on the loop (`Ready` only — the loop does not
    /// signal while the wallet key is `Pending`).
    pub miner_pk: [u8; 33],
    /// Frozen ownership; nonce-only submissions never resolve the wallet again.
    pub operator_owned: bool,
    pub reason: BuildReason,
}

/// Identity + versioning stamped onto every published template. The serve path
/// (`GET /mining/candidate`) exposes `template_seq` / `clean_jobs` on the work
/// message so a Stratum proxy can roll jobs; `template_id` is the work message's
/// `msg`. The remaining fields (`parent_id` / `chain_seq` / `built_at_ms` /
/// `reason`) stay internal to the cache/engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateIdentity {
    /// The header-pre-pow identity — `blake2b256(serialize_header_without_pow)`,
    /// i.e. the candidate's `msg`. Reused as the template id; no new hash.
    pub template_id: [u8; 32],
    pub parent_id: [u8; 32],
    /// The live `best_tip` era at publish time (see
    /// [`MiningHandle::publish_if_current`]) — not the building intent's era,
    /// so an ABA reorg that finishes a stale-era build still stamps the
    /// authoritative current era.
    pub chain_seq: u64,
    /// Monotonic publish counter; bumps on every newly published template.
    pub template_seq: u64,
    /// True iff `chain_seq` advanced versus the newest offered template (the
    /// parent changed). True when no template is offered: the first template
    /// ever published, and the rebuild after
    /// [`crate::handle::MiningHandle::withdraw_templates_for_parent`].
    pub clean_jobs: bool,
    /// Wall-clock at publish, passed in by the caller (the cache never reads the
    /// clock itself, so publish is deterministic under test).
    pub built_at_ms: u64,
    pub reason: BuildReason,
}

/// A published template: the work the miner hashes, the full candidate the
/// solution path reassembles, and the [`TemplateIdentity`] versioning.
#[derive(Debug, Clone)]
pub struct Template {
    pub candidate: Candidate,
    pub work: WorkMessage,
    pub identity: TemplateIdentity,
}

impl Template {
    /// Ids of the operator-private transactions this template includes. Only
    /// transactions the build categorized as private are hashed.
    pub fn private_transaction_ids(&self) -> Vec<Digest32> {
        self.candidate
            .transactions
            .iter()
            .zip(&self.candidate.observation.transactions)
            .filter(|(_, observation)| observation.category == "private")
            .filter_map(|(tx, _)| ergo_ser::transaction::transaction_id(tx).ok())
            .map(|id| Digest32::from_bytes(*id.as_bytes()))
            .collect()
    }
}

/// Result of a single [`build_and_publish`] attempt. The async driver uses
/// this to decide whether to retry (commit-visibility), drop, or move on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildOutcome {
    /// Built and published into the served cache. Carries the per-phase build
    /// timings so the driver logs one histogram-friendly line per build.
    Published {
        timings: crate::candidate::PhaseTimings,
        /// `template_seq` of the template this build published, so a caller
        /// can read back exactly that template rather than any on the tip.
        template_seq: u64,
    },
    /// Built, but the live tip moved off the built parent before publish —
    /// discarded (wasted, not wrong).
    DroppedStale,
    /// The committed snapshot's full tip is an ancestor of (behind) the
    /// intent's `expected_parent`: the in-memory block isn't redb-durable yet
    /// (persisted state lags in-memory apply). The driver retries with a fresh
    /// snapshot, bounded, until the committed tip reaches `expected_parent` or
    /// a newer intent supersedes this one.
    TipNotVisible,
    /// The committed full tip is at or past `expected_height` with a different
    /// id — the chain has moved ahead of or forked away from `expected_parent`,
    /// so this intent can never become commit-visible. A newer intent for the
    /// current tip is (or will be) queued; the driver drops this one instead of
    /// spinning. (Spec §6 step 3: "ahead of / forked from ⇒ drop this intent".)
    IntentSuperseded,
    /// The mining-started latch ([`BestTip::synced`]) is not set — the node
    /// is still doing IBD (or has no full block yet). No candidate is built
    /// or served until the loop latches it.
    NotSynced,
    /// The candidate orchestrator returned `None` (its own in-generation
    /// parent guard caught a flip). Retry on the next intent.
    Raced,
    /// The tip still matches, but the block would hold no transactions: no
    /// emission tx (emission ended, or it could not be built or validated)
    /// and nothing else selected. A Minimal build is followed by a Full build,
    /// which may still find requested, rent or mempool transactions.
    NothingToMine,
    /// No committed state to build on (pre-genesis). Nothing to do.
    NoState,
}

/// CAS decision: publish only if the live tip still matches the parent the
/// candidate was built against. Extracted so the decision is unit-testable
/// independent of cache mutation.
pub(crate) fn should_publish(best_tip: &BestTip, built_parent: &[u8; 32]) -> bool {
    best_tip.synced && &best_tip.parent_id == built_parent
}

/// Build one candidate off the loop from a single committed snapshot and
/// CAS-publish it. Synchronous + side-effecting only through
/// `handle` (the served cache); the async driver in `ergo-node` calls this
/// per intent and handles retry/debounce/latest-wins.
///
/// `mode` controls what the build includes: [`BuildMode::Minimal`] produces
/// the emission-only template (no rent claim, no mempool selection, no fee tx)
/// for fast publication the instant a new tip lands; [`BuildMode::Full`] adds
/// the rent self-claim, mempool selection, and the fee tx for the enriched
/// refresh.
///
/// `resolve_rent` is called with the snapshot and the candidate height
/// exactly when `mode == Full` and rent is enabled
/// (`handle.claim_storage_rent()` is true); it returns the
/// storage-rent-eligible boxes to sweep into a self-claim. The closure is
/// injected by the engine driver (which owns the indexer handle), keeping
/// ergo-mining free of any ergo-indexer dependency.
///
/// Consensus-safety: the snapshot is one redb read transaction; the build
/// runs the unchanged [`crate::candidate::generate_candidate`] against it (byte-identical to
/// an on-loop build for the same parent + tx-set, per the `ergo-state`
/// parity tests); and the result is only served if the live tip still
/// matches — so a reorg during the build wastes work rather than serving a
/// wrong-parent candidate. The submitted block is fully re-validated on the
/// action loop regardless.
///
/// `base` is the optional per-tip dry-run base cache slot. `None` ⇒ the
/// uncached path: each build loads authenticated AVL paths on demand.
/// `Some(slot)` ⇒ the AVL dry-run routes through [`CachedSnapshotView`], reusing the memoized
/// pristine tree when the slot already holds one for this committed tip and
/// rehydrating on a miss/tip-change. The slot is `!Send` (it owns an
/// `Rc<RefCell<Node>>` graph), so it must be owned by the single dedicated
/// build worker thread that calls `build_and_publish`; it is never shared.
/// Either path produces byte-identical `(state_root, ad_proof)` — the cached
/// variant is proven against the uncached oracle in `ergo-state`.
///
/// `disposition_out` is set to the [`BaseDisposition`] only when `base` is
/// `Some` and `generate_candidate` actually ran (i.e. the early-return
/// outcomes — `NoState`, `TipNotVisible`, `IntentSuperseded`, `NotSynced` —
/// leave it `None`). Callers that want the wire-string label should map the
/// value after the call:
/// `Hit → "primed"`, `Advanced → "advanced"`,
/// `AdvancedFromAncestor → "advanced_fork"`, `Rehydrated → "cold"`,
/// `RehydratedAfterFailedAdvance → "cold_fallback"`,
/// `None` with a `Some(base)` and a building outcome → treat as `"cold"`.
#[allow(clippy::too_many_arguments)]
pub fn build_and_publish(
    reader: &ChainStoreReader,
    handle: &MiningHandle,
    intent: &BuildIntent,
    mode: BuildMode,
    base: Option<&mut Option<DryRunBase>>,
    now_ms: impl Fn() -> u64,
    resolve_rent: impl FnOnce(&CommittedSnapshot, u32) -> Vec<ErgoBox>,
    disposition_out: &mut Option<BaseDisposition>,
) -> Result<BuildOutcome, MiningError> {
    build_and_publish_inner(
        reader,
        handle,
        intent,
        mode,
        &[],
        &[],
        None,
        base,
        None,
        now_ms,
        resolve_rent,
        disposition_out,
    )
}

/// Build with a worker-owned, single-entry cache of previously verified AVL
/// results. Validation still runs under the freshly frozen candidate context;
/// only an identical ordered transaction list on the same committed parent
/// and state root can reuse the proof. New parents cooperatively stop stale
/// work between stages without interrupting the worker's request/reply.
#[allow(clippy::too_many_arguments)]
pub fn build_and_publish_cached(
    reader: &ChainStoreReader,
    handle: &MiningHandle,
    intent: &BuildIntent,
    mode: BuildMode,
    base: Option<&mut Option<DryRunBase>>,
    proof_cache: &mut CandidateProofCache,
    now_ms: impl Fn() -> u64,
    resolve_rent: impl FnOnce(&CommittedSnapshot, u32) -> Vec<ErgoBox>,
    disposition_out: &mut Option<BaseDisposition>,
) -> Result<BuildOutcome, MiningError> {
    build_and_publish_inner(
        reader,
        handle,
        intent,
        mode,
        &[],
        &[],
        None,
        base,
        Some(proof_cache),
        now_ms,
        resolve_rent,
        disposition_out,
    )
}

/// Build an external client's ordered transaction package on the same serial
/// worker and committed-state boundary used for ordinary mining candidates.
#[allow(clippy::too_many_arguments)]
pub fn build_requested_and_publish_cached(
    reader: &ChainStoreReader,
    handle: &MiningHandle,
    intent: &BuildIntent,
    requested: &[Vec<u8>],
    forbidden_private_ids: &[Digest32],
    caller_cancelled: &dyn Fn() -> bool,
    base: Option<&mut Option<DryRunBase>>,
    proof_cache: &mut CandidateProofCache,
    now_ms: impl Fn() -> u64,
    resolve_rent: impl FnOnce(&CommittedSnapshot, u32) -> Vec<ErgoBox>,
    disposition_out: &mut Option<BaseDisposition>,
) -> Result<BuildOutcome, MiningError> {
    build_and_publish_inner(
        reader,
        handle,
        intent,
        BuildMode::Full,
        requested,
        forbidden_private_ids,
        Some(caller_cancelled),
        base,
        Some(proof_cache),
        now_ms,
        resolve_rent,
        disposition_out,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_and_publish_inner(
    reader: &ChainStoreReader,
    handle: &MiningHandle,
    intent: &BuildIntent,
    mode: BuildMode,
    requested: &[Vec<u8>],
    forbidden_private_ids: &[Digest32],
    caller_cancelled: Option<&dyn Fn() -> bool>,
    base: Option<&mut Option<DryRunBase>>,
    proof_cache: Option<&mut CandidateProofCache>,
    now_ms: impl Fn() -> u64,
    resolve_rent: impl FnOnce(&CommittedSnapshot, u32) -> Vec<ErgoBox>,
    disposition_out: &mut Option<BaseDisposition>,
) -> Result<BuildOutcome, MiningError> {
    let setup_start = std::time::Instant::now();
    // Reset at entry so the documented None-for-non-building contract holds
    // even when a caller reuses one slot across calls — the early-return
    // outcomes below never write it otherwise.
    *disposition_out = None;
    let live_tip = handle.best_tip();
    if live_tip.synced && live_tip.parent_id != intent.expected_parent {
        return Ok(BuildOutcome::DroppedStale);
    }
    let snapshot = match reader
        .committed_snapshot()
        .map_err(|e| MiningError::StateRead {
            op: "engine_open_committed_snapshot",
            reason: format!("{e:?}"),
        })? {
        Some(s) => s,
        None => return Ok(BuildOutcome::NoState),
    };
    let live_tip = handle.best_tip();
    if live_tip.synced && live_tip.parent_id != intent.expected_parent {
        return Ok(BuildOutcome::DroppedStale);
    }

    // Commit-visibility: build against the intent's expected (in-memory)
    // parent, once the committed snapshot reflects it. Persisted state can
    // trail in-memory apply by the persist-pipeline depth, so a snapshot taken
    // right after the loop's signal may not yet contain the new tip. Partition
    // a mismatch by height (spec §6 step 3): a committed tip *behind*
    // `expected_height` is persist-lag → retry; a committed tip at/past
    // `expected_height` with a different id is a superseded/forked intent that
    // can never become visible → drop, so the driver moves to the next intent
    // instead of spinning.
    if snapshot.best_full_block_id() != intent.expected_parent {
        if snapshot.best_full_block_height() < intent.expected_height {
            return Ok(BuildOutcome::TipNotVisible);
        }
        return Ok(BuildOutcome::IntentSuperseded);
    }

    // Mining-started gate. The authority is the loop's one-way latch on the
    // handle (see [`BestTip`]) — Scala's `ErgoMiner.starting → started`. The
    // per-candidate freshness condition Scala applies instead
    // (`CandidateGenerator.generateCandidate`'s `chainSynced`:
    // `h.bestFullBlockOpt.id == stateContext.lastHeaderOpt.id`, i.e. state has
    // applied the best full block) is the commit-visibility check above; a
    // header tip that leads the applied tip is NOT a reason to stop.
    if !handle.best_tip().synced {
        return Ok(BuildOutcome::NotSynced);
    }
    // Same-parent mempool changes deliberately do not cancel the in-flight
    // candidate: allowing it to publish prevents starvation under steady load.
    let (policy_revision, policy) = handle.policy_snapshot();
    let should_cancel = || {
        let tip = handle.best_tip();
        !tip.synced
            || tip.parent_id != intent.expected_parent
            || caller_cancelled.is_some_and(|cancelled| cancelled())
            || handle.policy_revision() != policy_revision
            || (intent.operator_owned && handle.operator_generation() != intent.operator_generation)
    };
    if should_cancel() {
        return Ok(BuildOutcome::DroppedStale);
    }
    let (active, _) = snapshot
        .tip_snapshot_params()
        .map_err(|e| MiningError::StateRead {
            op: "requested_parse_context",
            reason: format!("{e:?}"),
        })?;
    let activated = ergo_validation::derive_activated_script_version(active.block_version);
    let requested = match parse_requested_transactions(
        requested,
        activated,
        forbidden_private_ids,
        &should_cancel,
    ) {
        Err(MiningError::BuildCancelled) => return Ok(BuildOutcome::DroppedStale),
        result => result?,
    };
    let requested = requested.as_slice();
    let guarded_private_ids =
        handle.check_requested_private_work(requested, intent.operator_owned)?;
    if intent.reason == BuildReason::Requested {
        let ids = requested
            .iter()
            .map(|tx| {
                ergo_ser::transaction::transaction_id(tx)
                    .map(|id| Digest32::from_bytes(*id.as_bytes()))
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| MiningError::InvalidRequest(format!("requested ID: {e:?}")))?;
        if let Some((_, identity)) = handle.cached_requested_package_with_ownership(
            Some(intent.miner_pk),
            &ids,
            now_ms(),
            Some(intent.operator_owned),
        ) {
            return Ok(BuildOutcome::Published {
                timings: crate::candidate::PhaseTimings::default(),
                template_seq: identity.template_seq,
            });
        }
    }
    let mut rent_resolve_time = std::time::Duration::ZERO;

    // Minimal builds freeze nothing from the pool and never touch the
    // indexer: the emission-only template needs neither, and skipping both
    // is what makes the minimal publish fast.
    // The intent already owns a frozen snapshot. Borrow it for a full build;
    // cloning it would copy every entry's vectors and materialized output boxes.
    let empty_mempool = MempoolReadSnapshot::empty();
    let (mempool, eligible_rent_boxes) = match mode {
        BuildMode::Minimal => (&empty_mempool, Vec::new()),
        BuildMode::Full => {
            // Storage-rent eligibility, resolved HERE so each box is materialized
            // against THIS committed snapshot — never a newer live view (a box
            // spent in an applied-but-uncommitted block must not be claimed from a
            // template that cannot see that spend, and vice versa). The eligible-id
            // list the resolver pages over comes from the indexer's own
            // eventually-consistent extra-index, so it may name boxes the snapshot
            // no longer holds; those are skipped and backfilled in the resolver,
            // never claimed blind. The resolver is injected by the node driver (it
            // owns the indexer handle); rent disabled ⇒ never called.
            // Operator rent sweeps must never donate proceeds to a lender.
            let eligible = if handle.claim_storage_rent() && intent.operator_owned {
                let started = std::time::Instant::now();
                let eligible = resolve_rent(&snapshot, snapshot.best_full_block_height() + 1);
                rent_resolve_time = started.elapsed();
                eligible
            } else {
                Vec::new()
            };
            (intent.mempool.as_ref(), eligible)
        }
    };

    if should_cancel() {
        return Ok(BuildOutcome::DroppedStale);
    }

    // When a base-cache slot is supplied, route the build through `CachedSnapshotView`
    // so same-tip rebuilds reuse the memoized pristine tree; otherwise build
    // directly against the snapshot (authenticated paths loaded on demand). Both views
    // serve every non-dry-run read from the same one held transaction, so the
    // candidate proof is byte-identical (checked against full hydration in
    // ergo-state's snapshot tests).
    // Snapshot the operator's current voting targets once for this build (read
    // under the shared lock); both build paths pass it by reference.
    let voting_targets = handle.voting_targets();
    // Component B: ids of pooled txs whose consensus re-validation failed during
    // selection (suspected tip-invalid). Populated by `generate_candidate` on
    // the Full path; recorded to the handle on publish so the node loop can
    // re-validate and evict them. Empty for Minimal builds.
    // Resolve the custom extension fields for THIS build: a `value_file`
    // source is re-read here, so a merge-mining commitment tracks a moving aux
    // tip without a restart.
    let custom_extension_fields = handle.resolve_extension_fields()?;
    let mut suspects: Vec<Digest32> = Vec::new();
    // Validation results kept across builds. Only a Full build runs mempool
    // selection; the guard is held for this build and released before publish.
    // A requested build under a reward key that is not this node's leaves the
    // results alone: they count towards evicting transactions from this
    // node's mempool, and they are keyed to this node's candidate context.
    // A pass in this build, in mempool selection or in the requested prefix,
    // withdraws an eviction still waiting in the queue at the moment it
    // passes, so a drain while the build runs skips it.
    let mut failures = (mode == BuildMode::Full
        && (intent.reason != BuildReason::Requested || intent.operator_owned))
        .then(|| {
            let mut failures = handle.candidate_failures();
            failures.watch_eviction_queue(handle.candidate_eviction_queue());
            failures
        });
    let engine_setup_time = setup_start.elapsed().saturating_sub(rent_resolve_time);
    let built = match base {
        Some(slot) => {
            let view = CachedSnapshotView::new(&snapshot, slot);
            let result = generate_from_view(
                &view,
                snapshot.state_root(),
                proof_cache,
                handle,
                intent,
                mode,
                mempool,
                requested,
                &eligible_rent_boxes,
                &voting_targets,
                &custom_extension_fields,
                &policy,
                policy_revision,
                &mut suspects,
                failures.as_deref_mut(),
                &should_cancel,
            );
            *disposition_out = view.last_disposition();
            result
        }
        None => generate_from_view(
            &snapshot,
            snapshot.state_root(),
            proof_cache,
            handle,
            intent,
            mode,
            mempool,
            requested,
            &eligible_rent_boxes,
            &voting_targets,
            &custom_extension_fields,
            &policy,
            policy_revision,
            &mut suspects,
            failures.as_deref_mut(),
            &should_cancel,
        ),
    };
    // Evictions are decided per height, whatever happens to this candidate.
    // This build's failures are reported now for the same reason: later
    // builds on the parent skip them, so a build dropped below would
    // otherwise never report them. The loop re-validates each suspect against
    // the live tip. They are taken out of `suspects`, so a publish below does
    // not report them a second time.
    let mut left_work = false;
    if let Some(mut failures) = failures.take() {
        handle.queue_candidate_evictions(failures.take_evictions());
        let build_failures = failures.take_build_failures();
        if !build_failures.is_empty() {
            let reported: std::collections::HashSet<Digest32> =
                build_failures.iter().copied().collect();
            suspects.retain(|id| !reported.contains(id));
            handle.record_suspects(build_failures);
        }
        left_work = failures.take_left_work();
    }
    let built = match built {
        Err(MiningError::BuildCancelled) => return Ok(BuildOutcome::DroppedStale),
        other => other?,
    };
    // Selection spent a validation budget and left transactions
    // for a later build that another build on this parent can reach: it skips
    // the results remembered so far (see `CandidateFailures::take_left_work`).
    if left_work && handle.best_tip().parent_id == intent.expected_parent {
        handle.note_build_left_work();
    }
    let Some((mut candidate, work, mut timings)) = built else {
        // `None` is either the generator's parent guard (the tip moved) or a
        // block with nothing in it (no coinbase and no transactions).
        return Ok(
            if should_publish(&handle.best_tip(), &intent.expected_parent) {
                BuildOutcome::NothingToMine
            } else {
                BuildOutcome::Raced
            },
        );
    };
    candidate.observation.operator_owned = intent.operator_owned;
    for (tx, observation) in candidate
        .transactions
        .iter()
        .zip(&mut candidate.observation.transactions)
    {
        let id = ergo_ser::transaction::transaction_id(tx).map_err(|error| {
            MiningError::IdComputation {
                op: "requested_private_classification",
                reason: format!("{error:?}"),
            }
        })?;
        if guarded_private_ids.contains(&Digest32::from_bytes(*id.as_bytes())) {
            observation.category = "private";
        }
    }
    timings.setup += engine_setup_time;
    timings.rent_resolve = rent_resolve_time;
    if should_cancel() {
        return Ok(BuildOutcome::DroppedStale);
    }
    handle.check_requested_private_work(requested, intent.operator_owned)?;
    let publish_start = std::time::Instant::now();

    // A pool-refresh rebuild with unchanged block content (same transactions,
    // extension and votes; only the timestamp moved) keeps the served
    // template: republishing it would only push equivalent jobs out of the
    // retained history that late solutions are checked against. Pool churn
    // is the frequent rebuild; tip, startup, key and vote builds still
    // publish.
    if intent.reason == BuildReason::MempoolRefresh {
        if let Some(identity) =
            handle.unchanged_template(&candidate, &work, &intent.expected_parent)
        {
            if mode == BuildMode::Full {
                handle.record_suspects(suspects);
            }
            timings.publish = publish_start.elapsed();
            return Ok(BuildOutcome::Published {
                timings,
                template_seq: identity.template_seq,
            });
        }
    }

    // CAS-publish: serve only if the live tip still matches the parent we
    // built against. The published template's era is stamped from the live
    // tip under the publish lock, not `intent.chain_seq` — see
    // `publish_if_current` for the ABA-reorg rationale. `now_ms` is forwarded
    // and sampled by `publish_if_current` under the publish lock, so the
    // stamped `built_at_ms` is the actual push instant — not when the
    // (possibly retried) build started.
    match handle.publish_if_current(
        candidate,
        work,
        &intent.expected_parent,
        now_ms,
        intent.reason,
    ) {
        Some(identity) => {
            // Record the suspect ids alongside the published candidate so the
            // node loop can re-validate them against the live tip and evict the
            // still-invalid ones. The other suspects (inputs nothing supplies,
            // failures in builds that do not use the kept results) are recorded
            // only on publish: a DroppedStale build's suspects were computed
            // against a parent the chain has moved off, and the next build for
            // the live tip will recompute them. Failures the kept results skip
            // were already recorded after the build and are not sent again.
            //
            // ONLY a Full build (which ran mempool selection) carries meaningful
            // suspect information. A Minimal build (emission-only, no selection)
            // produces an empty `suspects` and leaves the slot untouched. A
            // Full build merges into the slot: a candidate-context failure is
            // reported by the first build on a parent only (later builds skip
            // it through the kept results), so a later build must not replace
            // that report before the loop drains it.
            if mode == BuildMode::Full {
                handle.record_suspects(suspects);
            }
            timings.publish = publish_start.elapsed();
            Ok(BuildOutcome::Published {
                timings,
                template_seq: identity.template_seq,
            })
        }
        None => Ok(BuildOutcome::DroppedStale),
    }
}

fn parse_requested_transactions(
    requested: &[Vec<u8>],
    activated_script_version: u8,
    forbidden_private_ids: &[Digest32],
    should_cancel: &dyn Fn() -> bool,
) -> Result<Vec<Transaction>, MiningError> {
    let forbidden: std::collections::HashSet<_> = forbidden_private_ids.iter().copied().collect();
    requested
        .iter()
        .map(|bytes| {
            crate::error::check_build_cancelled(should_cancel)?;
            let mut reader = ergo_primitives::reader::VlqReader::new(bytes)
                .with_activated_script_version(activated_script_version);
            let transaction = ergo_ser::transaction::read_transaction(&mut reader)
                .map_err(|error| MiningError::InvalidRequest(format!("transaction: {error:?}")))?;
            if !reader.is_empty() {
                return Err(MiningError::InvalidRequest(
                    "trailing bytes after requested transaction".into(),
                ));
            }
            let id = ergo_ser::transaction::transaction_id(&transaction).map_err(|error| {
                MiningError::InvalidRequest(format!("transaction id: {error:?}"))
            })?;
            if forbidden.contains(&Digest32::from_bytes(*id.as_bytes())) {
                return Err(MiningError::InvalidRequest(format!(
                    "private transaction {} requires the operator miner key",
                    hex::encode(id.as_bytes())
                )));
            }
            Ok(transaction)
        })
        .collect()
}

/// Apply the optional proof wrapper to either state-view implementation while
/// keeping all candidate validation and cancellation checkpoints identical.
#[allow(clippy::too_many_arguments)]
fn generate_from_view<V: CandidateStateView>(
    view: &V,
    parent_root: ergo_primitives::digest::ADDigest,
    proof_cache: Option<&mut CandidateProofCache>,
    handle: &MiningHandle,
    intent: &BuildIntent,
    mode: BuildMode,
    mempool: &MempoolReadSnapshot,
    requested: &[Transaction],
    eligible_rent_boxes: &[ErgoBox],
    voting_targets: &std::collections::BTreeMap<u8, i64>,
    custom_extension_fields: &[([u8; 2], Vec<u8>)],
    policy: &crate::policy::BlockPolicy,
    policy_revision: u64,
    suspects: &mut Vec<Digest32>,
    failures: Option<&mut CandidateFailures>,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Option<(Candidate, WorkMessage, PhaseTimings)>, MiningError> {
    macro_rules! generate {
        ($view:expr) => {
            generate_candidate_with_failures_cancellable(
                $view,
                handle.network(),
                mode,
                mempool,
                requested,
                &intent.miner_pk,
                handle.monetary(),
                handle.reemission_ref(),
                handle.reemission_rules_ref(),
                handle.chain_config(),
                eligible_rent_boxes,
                voting_targets,
                handle.voting_settings(),
                custom_extension_fields,
                suspects,
                if mode == BuildMode::Full {
                    intent.private_transactions.as_slice()
                } else {
                    &[]
                },
                policy,
                policy_revision,
                intent.operator_generation,
                failures,
                should_cancel,
            )
        };
    }
    match proof_cache {
        Some(cache) => {
            let cached = ProofCachingView::new(view, parent_root, cache);
            let mut result = generate!(&cached)?;
            if let Some((_, _, timings)) = &mut result {
                timings.proof_reused = cached.cache_hit() == Some(true);
            }
            Ok(result)
        }
        None => generate!(view),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emission_rules::MonetarySettings;
    use crate::reemission::ReemissionSettings;
    use ergo_crypto::difficulty::DifficultyParams;
    use ergo_state::store::StateStore;

    // ----- helpers -----

    fn handle() -> MiningHandle {
        MiningHandle::new(
            [0x02u8; 33],
            MonetarySettings::mainnet(),
            Some(ReemissionSettings::mainnet()),
            DifficultyParams::mainnet(),
            ergo_validation::VotingSettings::mainnet(),
        )
    }

    /// Fixed publish-time wall-clock stamp, returned by the `now_ms` closure
    /// passed to `build_and_publish`. The cache stores it verbatim and no test
    /// asserts on the clock, so a constant keeps publish deterministic.
    const BUILT_AT_MS: u64 = 1_700_000_000_000;

    fn intent(parent: [u8; 32], expected_height: u32) -> BuildIntent {
        BuildIntent {
            private_transactions: Arc::new(Vec::new()),
            operator_generation: 0,
            operator_owned: true,
            expected_parent: parent,
            expected_height,
            mempool: Arc::new(MempoolReadSnapshot::empty()),
            miner_pk: [0x02u8; 33],
            reason: BuildReason::Startup,
        }
    }

    fn genesis_store() -> (tempfile::TempDir, StateStore) {
        let dir = tempfile::tempdir().unwrap();
        let mut store = StateStore::open(dir.path().join("s.redb").as_path()).unwrap();
        let mut id = [0u8; 32];
        id[31] = 1;
        store.initialize_genesis(&[(id, vec![0xAAu8; 32])]).unwrap();
        (dir, store)
    }

    // ----- CAS decision -----

    #[test]
    fn should_publish_only_when_synced_and_parent_matches() {
        let p = [9u8; 32];
        assert!(should_publish(
            &BestTip {
                parent_id: p,
                chain_seq: 3,
                synced: true
            },
            &p
        ));
        // Parent moved.
        assert!(!should_publish(
            &BestTip {
                parent_id: [8u8; 32],
                chain_seq: 4,
                synced: true
            },
            &p
        ));
        // Not synced.
        assert!(!should_publish(
            &BestTip {
                parent_id: p,
                chain_seq: 3,
                synced: false
            },
            &p
        ));
    }

    // ----- non-build outcomes (no chain harness needed) -----

    #[test]
    fn no_state_when_store_has_no_committed_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(dir.path().join("s.redb").as_path()).unwrap();
        let mut disp = None;
        let out = build_and_publish(
            &store.reader_handle(),
            &handle().with_rent_config(true, 4),
            &intent([0u8; 32], 0),
            BuildMode::Full,
            None,
            || BUILT_AT_MS,
            |_, _| unreachable!("rent resolver must not run when the build is gated off"),
            &mut disp,
        )
        .unwrap();
        assert_eq!(out, BuildOutcome::NoState);
        // No build ran (early return), so disposition stays None.
        assert_eq!(disp, None);
    }

    #[test]
    fn disposition_slot_resets_on_early_return_even_when_reused() {
        // A caller reusing one slot across calls must never see a previous
        // call's disposition leak through a non-building outcome — the
        // entry reset, not caller initialization, enforces the contract.
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(dir.path().join("s.redb").as_path()).unwrap();
        let mut disp = Some(ergo_state::store::BaseDisposition::Hit);
        let out = build_and_publish(
            &store.reader_handle(),
            &handle(),
            &intent([0u8; 32], 0),
            BuildMode::Full,
            None,
            || BUILT_AT_MS,
            |_, _| unreachable!("rent resolver must not run when the build is gated off"),
            &mut disp,
        )
        .unwrap();
        assert_eq!(out, BuildOutcome::NoState);
        assert_eq!(disp, None, "stale disposition must be cleared at entry");
    }

    #[test]
    fn tip_not_visible_when_committed_tip_is_behind_expected_height() {
        let (_dir, store) = genesis_store();
        // Genesis committed tip is [0;32] @ height 0; the intent expects a
        // parent at height 5 (in-memory applied, not yet persisted). Committed
        // height (0) < expected (5) ⇒ persist-lag ⇒ retryable.
        let mut disp = None;
        let out = build_and_publish(
            &store.reader_handle(),
            &handle().with_rent_config(true, 4),
            &intent([0x42u8; 32], 5),
            BuildMode::Full,
            None,
            || BUILT_AT_MS,
            |_, _| unreachable!("rent resolver must not run when the build is gated off"),
            &mut disp,
        )
        .unwrap();
        assert_eq!(out, BuildOutcome::TipNotVisible);
        assert_eq!(disp, None);
    }

    #[test]
    fn intent_superseded_when_committed_tip_is_at_expected_height_with_other_id() {
        let (_dir, store) = genesis_store();
        // Committed tip is [0;32] @ height 0; the intent expects a *different*
        // parent also at height 0. Committed height (0) is not behind expected
        // (0), so the expected parent can never become commit-visible — the
        // chain forked away from it. Drop the stale intent rather than spin.
        let mut disp = None;
        let out = build_and_publish(
            &store.reader_handle(),
            &handle().with_rent_config(true, 4),
            &intent([0x42u8; 32], 0),
            BuildMode::Full,
            None,
            || BUILT_AT_MS,
            |_, _| unreachable!("rent resolver must not run when the build is gated off"),
            &mut disp,
        )
        .unwrap();
        assert_eq!(out, BuildOutcome::IntentSuperseded);
        assert_eq!(disp, None);
    }

    #[test]
    fn not_synced_at_genesis_zero_tip() {
        let (_dir, store) = genesis_store();
        // Genesis: best_full == [0;32] @ height 0 → not synced (height 0).
        // The intent's expected parent matches the committed (zeroed) tip, so
        // the visibility check passes and the synced gate is what rejects.
        let mut disp = None;
        let out = build_and_publish(
            &store.reader_handle(),
            &handle().with_rent_config(true, 4),
            &intent([0u8; 32], 0),
            BuildMode::Full,
            None,
            || BUILT_AT_MS,
            |_, _| unreachable!("rent resolver must not run when the build is gated off"),
            &mut disp,
        )
        .unwrap();
        assert_eq!(out, BuildOutcome::NotSynced);
        assert_eq!(disp, None);
    }

    // NOTE: the Published / DroppedStale paths require generate_candidate to
    // succeed, which needs a synced store with stored extension +
    // block-transactions (emission) sections at a non-recalc height — the
    // chain harness landed with the action-loop wiring (Phase 2b-ii-b/3),
    // where the end-to-end loop→engine→cache→serve path is exercised.
    #[test]
    fn requested_wire_parse_scopes_script_version_and_rejects_trailing_bytes() {
        use ergo_ser::{
            ergo_box::ErgoBoxCandidate,
            ergo_tree::ErgoTree,
            input::{ContextExtension, Input, SpendingProof},
            opcode::Expr,
            register::AdditionalRegisters,
            sigma_type::SigmaType,
            sigma_value::{SigmaBoolean, SigmaValue},
        };
        let mut tx = Transaction {
            inputs: vec![Input {
                box_id: Digest32::from_bytes([1; 32]),
                spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![ErgoBoxCandidate::new(
                1_000_000_000,
                ErgoTree {
                    version: 5,
                    has_size: true,
                    constant_segregation: false,
                    reserved_header_bits: 0,
                    has_deserialize: Default::default(),
                    read_types: Default::default(),
                    constants: vec![],
                    body: Expr::Const {
                        tpe: SigmaType::SSigmaProp,
                        val: SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true).into()),
                    },
                },
                15,
                vec![],
                AdditionalRegisters::empty(),
            )
            .unwrap()],
        };
        let bytes = |tx: &Transaction| {
            let mut writer = ergo_primitives::writer::VlqWriter::new();
            ergo_ser::transaction::write_transaction(&mut writer, tx).unwrap();
            writer.result()
        };
        assert!(parse_requested_transactions(&[bytes(&tx)], 1, &[], &|| false).is_ok());
        assert!(matches!(
            parse_requested_transactions(&[bytes(&tx)], 3, &[], &|| false),
            Err(MiningError::InvalidRequest(_))
        ));
        let mut tree = tx.output_candidates[0].ergo_tree().clone();
        tree.version = 3;
        tx.output_candidates[0] = ErgoBoxCandidate::new(
            1_000_000_000,
            tree,
            15,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap();
        let good = bytes(&tx);
        assert!(
            parse_requested_transactions(std::slice::from_ref(&good), 3, &[], &|| false).is_ok()
        );
        let mut trailing = good;
        trailing.push(0);
        assert!(
            matches!(parse_requested_transactions(&[trailing], 3, &[], &|| false), Err(MiningError::InvalidRequest(ref reason)) if reason.contains("trailing bytes"))
        );
    }
}
