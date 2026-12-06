//! The [`Mempool`] handle: the crate's top-level, single-writer entry
//! point that bundles the ordered pool, anti-DoS budgets, invalidation /
//! unresolved caches, and the revalidation queue, and drives them via the
//! admission / reorg / revalidation free functions.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use tracing::{debug, info};

use ergo_primitives::cost::{CostAccumulator, JitCost};
use ergo_primitives::digest::Digest32;
use ergo_ser::ergo_box::ErgoBox;
use ergo_validation::{TxValidationCtx, TxValidationRules};

use crate::admission::{
    self, AdmissionOutcome, CheckOutcome, RejectReason, Validated, ValidationErr, Validator,
};
use crate::budget::{BudgetVerdict, CostBudgets};
use crate::invalidation::InvalidationCache;
use crate::overlay::PoolUtxoOverlay;
use crate::pool::{Entry, FamilyBounds, OrderedPool};
use crate::reorg;
use crate::revalidation::{topological_demote_order, RevalidationQueue};
use crate::staging::StagingPool;
use crate::telemetry::{
    emit_tracing_for_admission, emit_tracing_for_check, emit_tracing_for_pool_actions,
};
use crate::types::{
    EvictionReason, MempoolAction, MempoolConfig, ObservedEvent, PeerId, TipPointer, TxDiff, TxId,
    TxSource,
};
use crate::unresolved::UnresolvedCache;
use crate::weight::WeightFunction;
use crate::weight::WeightInputs;
use crate::MempoolObserver;

/// One member of an assembled package: a fully-validated transaction whose
/// facts (weight, cost, materialized outputs) are known, ready for the atomic
/// multi-insert in [`Mempool::commit_package`]. Held ancestors contribute
/// their retained `HeldFacts`; the arriving child contributes its just-
/// computed `Validated`.
struct PackageMember {
    tx_id: TxId,
    bytes: Arc<[u8]>,
    input_box_ids: Vec<Digest32>,
    /// Boxes the member reads as data inputs; they may be pooled outputs.
    data_input_box_ids: Vec<Digest32>,
    output_box_ids: Vec<Digest32>,
    outputs: Vec<ErgoBox>,
    fee: u64,
    weight: u64,
    size_bytes: u32,
    cost: u64,
    source: TxSource,
}

/// A held ancestor's bytes, source and data inputs, to re-validate at a new tip.
type StaleMember = (Arc<[u8]>, TxSource, Vec<Digest32>);

enum PackageValidationError {
    Budget(RejectReason),
    Validation(ValidationErr),
}

/// Top-level mempool handle. Bundles all the sub-components so callers
/// don't thread six pieces through every call site. Production wiring
/// holds one `Mempool` on `NodeState` and drives it via the three
/// methods below (`process`, `on_tip_change`, `tick_revalidation`).
pub struct Mempool {
    pool: OrderedPool,
    config: MempoolConfig,
    weight_fn: Box<dyn WeightFunction>,
    tip: Option<TipPointer>,
    budgets: CostBudgets,
    invalidation: InvalidationCache,
    unresolved: UnresolvedCache,
    revalidation: RevalidationQueue,
    /// Optional telemetry tap (see [`MempoolObserver`]). `None` by default —
    /// every existing caller and test keeps working unchanged; the node
    /// wires a `Some(_)` after boot once the realtime bus exists.
    observer: Option<Arc<dyn MempoolObserver>>,
    /// Brief holding store for orphans (child-before-parent) and held
    /// parents/singles (parent-before-child) that cannot be admitted yet.
    /// A side effect of `process` alone — `check` (`/check`) never touches
    /// it — and it never gossips. See [`crate::staging`].
    staging: StagingPool,
    /// Staged orphans whose inputs are all present but whose admission was
    /// refused only because a cost budget was spent. Budgets reset every
    /// block, so `tick_revalidation` retries each once its source's budget
    /// has room. Ids that leave staging are dropped on the next retry.
    budget_deferred: HashSet<TxId>,
}

impl Mempool {
    pub fn new(config: MempoolConfig, weight_fn: Box<dyn WeightFunction>) -> Self {
        let budgets = CostBudgets::new(
            config.global_cost_budget,
            config.per_peer_cost_budget,
            config.local_reserved_cost_budget,
        );
        let invalidation = InvalidationCache::new(
            config.invalidation_cache_size,
            std::time::Duration::from_secs(config.invalidation_ttl_seconds),
            std::time::Duration::from_secs(60),
        );
        let unresolved = UnresolvedCache::new(
            config.unresolved_cache_size,
            std::time::Duration::from_secs(config.unresolved_cache_ttl_seconds),
        );
        let revalidation = RevalidationQueue::new(config.revalidation_max_depth);
        let staging = StagingPool::new(config.staging_caps());
        Self {
            pool: OrderedPool::with_capacity(config.max_pool_size),
            config,
            weight_fn,
            tip: None,
            budgets,
            invalidation,
            unresolved,
            revalidation,
            observer: None,
            staging,
            budget_deferred: HashSet::new(),
        }
    }

    /// Number of transactions currently held in the staging pool
    /// (orphans + held). Read-only operator surface.
    pub fn staging_len(&self) -> usize {
        self.staging.len()
    }

    /// Total bytes held in the staging pool.
    pub fn staging_bytes(&self) -> usize {
        self.staging.total_bytes()
    }

    /// Install (or clear, with `None`) the telemetry observer. Cheap — one
    /// `Option<Arc<_>>` swap, no allocation on the hot path this feeds.
    pub fn set_observer(&mut self, observer: Option<Arc<dyn MempoolObserver>>) {
        self.observer = observer;
    }

    pub fn size(&self) -> usize {
        self.pool.len()
    }

    /// Total bytes occupied by pooled tx payloads. Mirrors
    /// `OrderedPool::total_bytes` for read-only operator surfaces.
    pub fn total_bytes(&self) -> usize {
        self.pool.total_bytes()
    }

    /// Monotonic candidate-visible pool revision (bumped on every pool
    /// mutation — admission, eviction, reorg removal, revalidation re-admit,
    /// and CPFP family-weight credits/debits — which route through
    /// `OrderedPool::insert`/`remove`/`rekey_weight`). The off-loop candidate
    /// engine compares this against the revision its last build reflected to
    /// decide whether a same-tip rebuild is due. A family-weight credit
    /// reweights ancestors *during* an admission (same tip), but that
    /// admission already advances the revision and warrants a rebuild, so the
    /// extra per-ancestor bumps coalesce into that one pending rebuild rather
    /// than triggering a spurious extra one.
    pub fn revision(&self) -> u64 {
        self.pool.revision()
    }

    /// Pooled transactions in relay priority order. This is the
    /// production read-only surface for operator snapshots; callers must
    /// not reach through the doc-hidden test pool accessor.
    pub fn iter_transactions(&self) -> impl Iterator<Item = &Entry> {
        self.pool.iter_prioritized()
    }

    /// Register a private mining identity without retaining its bytes. Every
    /// public admission path declines it afterwards (see
    /// [`OrderedPool::register_private_only`]).
    pub fn register_private_transaction(&mut self, id: TxId) {
        self.pool.register_private_only(id);
    }

    /// Release a private identity once the operator's queue no longer holds
    /// the transaction for this miner (cancelled or expired), so it can be
    /// broadcast publicly through this node.
    pub fn unregister_private_transaction(&mut self, id: &TxId) {
        self.pool.unregister_private_only(id);
    }

    pub fn is_private_transaction(&self, id: &TxId) -> bool {
        self.pool.is_private_only(id)
    }

    /// Whether a pooled transaction creates the box `box_id`.
    pub fn creates_output(&self, box_id: &Digest32) -> bool {
        self.pool.parent_for_output(box_id).is_some()
    }

    /// Whether staging holds `tx_id` (an orphan or a held parent). Staged
    /// bytes came through public admission and may later be promoted.
    pub fn is_staged(&self, tx_id: &TxId) -> bool {
        self.staging.contains(tx_id)
    }

    pub fn contains(&self, tx_id: &TxId) -> bool {
        self.pool.contains(tx_id)
    }

    /// Canonical tx bytes for a pooled tx, or `None` if absent. Used
    /// by P2P to respond to a peer's `RequestModifier` for one of our
    /// pool entries.
    pub fn get_bytes(&self, tx_id: &TxId) -> Option<std::sync::Arc<[u8]>> {
        self.pool.get(tx_id).map(|e| e.bytes.clone())
    }

    /// `BoxId → ErgoBox` map over all pool-created outputs, for the
    /// `/utxo/withPool/*` overlay surface. Pool entries that don't
    /// carry materialized output boxes (e.g. in unit tests that seed
    /// the pool directly) contribute nothing. O(N) over pool size;
    /// the publisher calls this once per `sync_tick` and stores the
    /// result in the snapshot.
    pub fn pool_output_overlay(
        &self,
    ) -> std::collections::HashMap<ergo_primitives::digest::Digest32, ergo_ser::ergo_box::ErgoBox>
    {
        self.pool.output_map()
    }

    /// Spent committed-box id → pool tx that spends it, for the
    /// extra-index P5 overlay (`excludeMempoolSpent` filter and
    /// `spending_tx_id` surfacing on byErgoTree/byErgoTreeHash routes).
    /// O(N) clone over the pool's `by_input` index; the publisher
    /// calls this once per `sync_tick` and stores the result in the
    /// snapshot.
    pub fn pool_input_overlay(
        &self,
    ) -> std::collections::HashMap<ergo_primitives::digest::Digest32, TxId> {
        self.pool.input_map()
    }

    /// Is `tx_id` known to be invalid? Checked before requesting a tx
    /// a peer advertised via Inv so we don't re-fetch bytes we
    /// already rejected.
    pub fn is_invalidated(&self, tx_id: &TxId) -> bool {
        self.invalidation.contains(tx_id)
    }

    /// Should an inventory of `tx_id` advertised by `peer` be skipped? True
    /// when the id failed in a way its proofs cannot change, or when bytes
    /// delivered by this same peer failed a proof-dependent check.
    pub fn is_invalidated_from(&self, tx_id: &TxId, peer: crate::types::PeerId) -> bool {
        self.invalidation
            .contains_for_peer(tx_id, peer, std::time::Instant::now())
    }

    /// Would admission refuse a transaction from `peer` before reading it,
    /// because that peer's or the shared budget is spent this block? Checked
    /// before requesting announced transactions, as Scala `processInv` does,
    /// so an exhausted peer's announcements are not fetched only to be refused.
    pub fn peer_budget_spent(&self, peer: crate::types::PeerId) -> bool {
        self.budgets
            .pre_admission_check(crate::budget::BudgetSource::Peer(peer))
            != BudgetVerdict::Ok
    }

    /// Invalidate a transaction named by block validation using the same bounded
    /// descendant removal and revocation semantics as a failed pool recheck.
    pub fn invalidate(&mut self, id: TxId, now: std::time::Instant) -> Vec<MempoolAction> {
        if !self.contains(&id) {
            return Vec::new();
        }
        let bounds = FamilyBounds::new(
            self.config.max_family_depth,
            self.config.max_family_ops,
            self.config.max_family_update_ms,
        );
        let removed = self.remove_invalid_family(&id, self.config.max_family_depth, bounds);
        self.invalidation.insert(
            id,
            crate::invalidation::InvalidationReason::ValidationFailed,
            now,
        );
        let tx_ids: Vec<_> = removed.into_iter().map(|e| e.tx_id).collect();
        let actions = vec![
            MempoolAction::RevokeBroadcast {
                tx_ids: tx_ids.clone(),
            },
            MempoolAction::Observe {
                event: ObservedEvent::Evicted {
                    tx_ids,
                    reason: EvictionReason::TipInvalid,
                },
            },
        ];
        emit_tracing_for_pool_actions(&actions, self.observer.as_deref(), self.tip);
        actions
    }

    /// Evict transactions that failed validation in this node's block
    /// candidates at several heights (decided by the candidate builder). Each
    /// pooled id is removed with its descendants and recorded as an id-wide
    /// invalidation, so relay does not fetch it again while the entry lives;
    /// bytes submitted directly still go through admission. An id waiting in
    /// the revalidation queue (after an epoch-boundary demotion, for example)
    /// is removed from the queue and invalidated the same way, so the drain
    /// does not admit it again; its queued descendants then fail to resolve
    /// their inputs there. Each requested id that is removed, also as a
    /// descendant of another requested id or as more than one queued copy, is
    /// invalidated and reported once as `CandidateInvalid`. Removed
    /// descendants that were not requested are reported as
    /// `DependencyRemoved` and are not invalidated. Other ids are skipped.
    pub fn evict_candidate_failures(
        &mut self,
        ids: &[TxId],
        now: std::time::Instant,
    ) -> Vec<MempoolAction> {
        let bounds = FamilyBounds::new(
            self.config.max_family_depth,
            self.config.max_family_ops,
            self.config.max_family_update_ms,
        );
        let mut roots = Vec::new();
        let mut descendants = Vec::new();
        let requested: HashSet<TxId> = ids.iter().copied().collect();
        // Every removed id, so each is reported once.
        let mut reported: HashSet<TxId> = HashSet::new();
        for id in ids {
            if !self.contains(id) {
                continue;
            }
            let removed = self.remove_invalid_family(id, self.config.max_family_depth, bounds);
            for entry in removed {
                if !reported.insert(entry.tx_id) {
                    continue;
                }
                // A requested id removed with an earlier requested parent is
                // still one of the failures.
                if requested.contains(&entry.tx_id) {
                    self.invalidation.insert(
                        entry.tx_id,
                        crate::invalidation::InvalidationReason::ValidationFailed,
                        now,
                    );
                    roots.push(entry.tx_id);
                } else {
                    descendants.push(entry.tx_id);
                }
            }
        }
        // A queued copy goes too, also of an id just removed from the pool (a
        // direct submission can pool an id still waiting in the queue). The
        // queue can hold more than one copy of an id.
        for id in self.revalidation.remove_ids(&requested) {
            self.invalidation.insert(
                id,
                crate::invalidation::InvalidationReason::ValidationFailed,
                now,
            );
            if reported.insert(id) {
                roots.push(id);
            }
        }
        let mut actions = Vec::new();
        push_evictions(&mut actions, roots, EvictionReason::CandidateInvalid);
        push_evictions(&mut actions, descendants, EvictionReason::DependencyRemoved);
        emit_tracing_for_pool_actions(&actions, self.observer.as_deref(), self.tip);
        actions
    }

    fn remove_invalid_family(
        &mut self,
        id: &TxId,
        max_depth: usize,
        bounds: FamilyBounds,
    ) -> Vec<Entry> {
        self.pool
            .remove_with_descendants_debiting(id, max_depth, bounds)
    }

    pub fn tip(&self) -> Option<&TipPointer> {
        self.tip.as_ref()
    }

    pub fn config(&self) -> &MempoolConfig {
        &self.config
    }

    pub fn revalidation_pending(&self) -> usize {
        self.revalidation.len()
    }

    /// Descendant eviction work left by a bounded removal. Maintenance ticks
    /// must run while this is nonzero even when no transaction is demoted.
    pub fn orphan_eviction_pending(&self) -> usize {
        self.pool.orphan_eviction_pending()
    }

    /// Admit a raw transaction. Returns `(outcome, actions)`.
    ///
    /// `tx_id` on the span is `Empty` until parsing succeeds; `admission::check`
    /// records it via `Span::current().record(...)` once `peek_fee` returns
    /// the canonical id. Pre-parse rejects (size cap, IBD gate, budget) thus
    /// have an empty tx_id field — by design, since no parsed id exists.
    #[tracing::instrument(
        name = "admit",
        level = "debug",
        skip_all,
        fields(
            source = ?source,
            bytes = tx_bytes.len(),
            tx_id = tracing::field::Empty,
        ),
    )]
    pub fn process<V: Validator>(
        &mut self,
        tx_bytes: &[u8],
        source: TxSource,
        now: std::time::Instant,
        tip_ctx: &admission::TipContext<'_>,
        validator: &V,
    ) -> (AdmissionOutcome, Vec<MempoolAction>) {
        if !self.config.enabled {
            let outcome = AdmissionOutcome::Rejected {
                reason: RejectReason::Disabled,
            };
            emit_tracing_for_admission(
                &outcome,
                &[],
                &source,
                self.pool.len(),
                self.pool.total_bytes(),
                self.observer.as_deref(),
                self.tip,
            );
            return (outcome, Vec::new());
        }
        // A peer's charge before this admission, so a decline can be raised
        // to the minimum (see `charge_peer_decline_floor`).
        let decline_floor_peer = match source.budget_source() {
            crate::budget::BudgetSource::Peer(peer) => {
                Some((peer, self.budgets.peer_consumed(&peer)))
            }
            _ => None,
        };
        let mut held_out: Option<admission::HeldCandidate> = None;
        let (mut outcome, mut actions) = {
            let mut cx = admission::AdmissionCtx {
                tip_ctx,
                config: &self.config,
                pool: &mut self.pool,
                budgets: &mut self.budgets,
                invalidated: &mut self.invalidation,
                unresolved: &mut self.unresolved,
                weight_fn: &*self.weight_fn,
            };
            admission::process_capturing_held(
                tx_bytes,
                source.clone(),
                now,
                &mut cx,
                validator,
                &mut held_out,
            )
        };
        // Emit the PARENT admission's tracing/observer BEFORE any staging
        // side effect, so resolution's own per-child tracing (emitted inside
        // `resolve_orphans`) is not double-counted against this outcome.
        // A package may turn the initial unresolved-input decision into an
        // admission. Defer that one verdict; successful packages emit once
        // per admitted member inside try_package.
        let defer_verdict = self.config.staging_enabled
            && matches!(
                &outcome,
                AdmissionOutcome::Rejected {
                    reason: RejectReason::UnresolvedInput
                }
            );
        if !defer_verdict {
            emit_tracing_for_admission(
                &outcome,
                &actions,
                &source,
                self.pool.len(),
                self.pool.total_bytes(),
                self.observer.as_deref(),
                self.tip,
            );
        }

        // ── Staging side effects — `process` ONLY (never `check`) ────────
        // Holding never gossips. Orphan promotion and package admission
        // broadcast only after their real pool commit.
        if self.config.staging_enabled {
            match &outcome {
                AdmissionOutcome::Admitted { tx_id, .. } => {
                    // Parent arrived → resolve orphans waiting on its outputs.
                    let trigger_outputs = self
                        .pool
                        .get(tx_id)
                        .map(|e| e.outputs.clone())
                        .unwrap_or_default();
                    if !trigger_outputs.is_empty() {
                        let child_actions =
                            self.resolve_orphans(trigger_outputs, now, tip_ctx, validator);
                        actions.extend(child_actions);
                    }
                }
                AdmissionOutcome::Rejected {
                    reason: RejectReason::UnresolvedInput,
                } => {
                    // The child's input(s) don't resolve against pool/committed
                    // state. First try to complete a PACKAGE: if a missing input
                    // is created by a HELD staged ancestor, assemble
                    // {held ancestors…, child} and run the package decision
                    // (P4). Only if that isn't applicable do we fall back to
                    // holding the child as a plain orphan (P2).
                    match self.try_package(tx_bytes, &source, now, tip_ctx, validator) {
                        Some((package_outcome, pkg_actions)) => {
                            if matches!(
                                &package_outcome,
                                AdmissionOutcome::Rejected {
                                    reason: RejectReason::PeerBudgetExhausted
                                        | RejectReason::GlobalBudgetExhausted
                                }
                            ) {
                                // The package was deferred for resources,
                                // not for genuinely unknown ancestry. Allow
                                // a later budget-reset retry to reach it.
                                self.unresolved.remove(tx_bytes);
                            }
                            outcome = package_outcome;
                            actions.extend(pkg_actions);
                        }
                        None => self.stage_orphan(tx_bytes, &source, now, tip_ctx, validator),
                    }
                }
                AdmissionOutcome::Rejected {
                    reason: RejectReason::DoubleSpendLoser | RejectReason::PoolFull,
                } => {
                    // A fully-validated parent that lost the fee/capacity or
                    // double-spend gate → hold it briefly so a booster child
                    // can complete an admissible package. `held_out` is `Some`
                    // exactly for these two boostable rejections (never for the
                    // oversize `PoolFull`, which a package cannot rescue).
                    if let Some(hc) = held_out.take() {
                        // Data-input box-ids (for block-advance pruning) come
                        // from a cheap structural peek — `Validated` doesn't
                        // carry them.
                        let data_inputs = validator
                            .peek_structure(tx_bytes)
                            .map(|s| s.data_input_box_ids)
                            .unwrap_or_default();
                        self.stage_held_candidate(hc, tx_bytes, data_inputs, &source, now, tip_ctx);
                    }
                }
                _ => {}
            }
        }
        if defer_verdict && matches!(&outcome, AdmissionOutcome::Rejected { .. }) {
            emit_tracing_for_admission(
                &outcome,
                &actions,
                &source,
                self.pool.len(),
                self.pool.total_bytes(),
                self.observer.as_deref(),
                self.tip,
            );
        }
        // Scala v6.0.8 charges a peer at least `MinDeclinedTxCost` per
        // declined transaction, so one peer cannot have the node fetch and
        // decline an unbounded number of transactions in a block. Applied to
        // the final outcome, after staging may have admitted a package.
        if let (Some((peer, before)), AdmissionOutcome::Rejected { reason }) =
            (decline_floor_peer, &outcome)
        {
            if reason.is_decline() {
                let charged = self.budgets.peer_consumed(&peer).saturating_sub(before);
                self.budgets.charge_peer_decline_floor(peer, charged);
            }
        }
        (outcome, actions)
    }

    /// Which regular inputs of `input_box_ids` are NOT yet resolvable — i.e.
    /// neither created by an in-pool tx (`by_output`) nor present in the
    /// committed UTXO view. This uses the pool's `by_output` INDEX (not a
    /// materialized overlay), so it is cheap and needs no `ErgoBox`es.
    fn missing_inputs(
        &self,
        input_box_ids: &[Digest32],
        utxo: &dyn ergo_validation::UtxoView,
    ) -> Vec<Digest32> {
        input_box_ids
            .iter()
            .filter(|b| self.pool.parent_for_output(b).is_none() && utxo.get_box(b).is_none())
            .copied()
            .collect()
    }

    /// Stage an incoming child (that just failed admission with
    /// `UnresolvedInput`) as an orphan, keyed by its still-missing inputs.
    /// Deserialize-only work (a `peek_structure`); no script validation, so
    /// no `CostBudgets` charge is owed here. A stage refusal (cap hit,
    /// duplicate) is non-fatal — the tx is simply not held.
    fn stage_orphan<V: Validator>(
        &mut self,
        tx_bytes: &[u8],
        source: &TxSource,
        now: std::time::Instant,
        tip_ctx: &admission::TipContext<'_>,
        validator: &V,
    ) {
        let Ok(s) = validator.peek_structure(tx_bytes) else {
            return; // unparseable — nothing to stage (admission already handled)
        };
        let missing = self.missing_inputs(&s.input_box_ids, tip_ctx.utxo);
        if missing.is_empty() {
            return; // resolvable now — not actually an orphan
        }
        let _ = self.staging.stage_orphan(
            s.tx_id,
            Arc::from(tx_bytes),
            s.input_box_ids,
            s.data_input_box_ids,
            s.output_box_ids,
            s.fee,
            tx_bytes.len() as u32,
            missing,
            source.clone(),
            now,
            tip_ctx.tip,
        );
    }

    /// Hold a fully-validated tx that lost the fee/capacity or double-spend
    /// gate (a [`HeldCandidate`]) in the staging pool. The tx was already
    /// validated with its cost charged, so this stages deserialize-derived
    /// facts only — no further validation, no `CostBudgets` charge owed. A
    /// stage refusal (cap hit, duplicate) is non-fatal — the tx is simply not
    /// held. Its materialized outputs are retained so a later descendant can
    /// resolve against them when assembling a package.
    fn stage_held_candidate(
        &mut self,
        hc: admission::HeldCandidate,
        tx_bytes: &[u8],
        data_input_box_ids: Vec<Digest32>,
        source: &TxSource,
        now: std::time::Instant,
        tip_ctx: &admission::TipContext<'_>,
    ) {
        let v = hc.validated;
        let _ = self.staging.stage_held(
            v.tx_id,
            Arc::from(tx_bytes),
            v.input_box_ids,
            data_input_box_ids,
            v.output_box_ids,
            v.fee,
            v.size_bytes,
            hc.weight,
            v.consumed_cost,
            v.outputs,
            source.clone(),
            now,
            tip_ctx.tip,
        );
    }

    /// A tx was admitted (or a cascade child was): its `trigger_outputs` are
    /// now spendable, so re-attempt any orphan waiting on them, cascading to
    /// deeper waiters. Bounded by a per-trigger cost budget
    /// (`mempool_cleanup_cost_mult × params.max_block_cost`); over-budget
    /// waiters are DEFERRED (left staged), never dropped. Each attempt is
    /// bounded work: a cheap resolvability pre-check (via the pool's
    /// `by_output` index) gates the full re-validation, and the actual script
    /// cost is charged to `CostBudgets` inside `admission::process` exactly
    /// like any admission (upholding the no-free-oracle invariant). Emits its
    /// OWN per-child tracing/observer and returns the child actions
    /// (`BroadcastInv` etc.) for the caller to route.
    fn resolve_orphans<V: Validator>(
        &mut self,
        trigger_outputs: Vec<Digest32>,
        now: std::time::Instant,
        tip_ctx: &admission::TipContext<'_>,
        validator: &V,
    ) -> Vec<MempoolAction> {
        if self.staging.is_empty() {
            return Vec::new();
        }
        // Seed the work-queue with the orphans waiting on the trigger outputs.
        let mut queued: HashSet<TxId> = HashSet::new();
        let mut work: VecDeque<TxId> = VecDeque::new();
        for out in &trigger_outputs {
            for w in self.staging.waiters_on(out) {
                if queued.insert(*w) {
                    work.push_back(*w);
                }
            }
        }
        self.resolve_staged(work, queued, now, tip_ctx, validator)
    }

    /// Retry the staged orphans a spent budget refused (`budget_deferred`)
    /// whose source budget has room again; budgets reset every block. Ids that
    /// have left staging are forgotten. Called from `tick_revalidation`.
    fn retry_budget_deferred<V: Validator>(
        &mut self,
        now: std::time::Instant,
        tip_ctx: &admission::TipContext<'_>,
        validator: &V,
    ) -> Vec<MempoolAction> {
        let mut queued: HashSet<TxId> = HashSet::new();
        let mut work: VecDeque<TxId> = VecDeque::new();
        let deferred: Vec<TxId> = self.budget_deferred.iter().copied().collect();
        for id in deferred {
            let Some(source) = self.staging.get(&id).map(|staged| staged.source.clone()) else {
                self.budget_deferred.remove(&id);
                continue;
            };
            // Leaves the set when attempted, so ids a cost cap leaves
            // unattempted are retried on a later tick.
            if self.budgets.pre_admission_check(source.budget_source()) == BudgetVerdict::Ok
                && queued.insert(id)
            {
                work.push_back(id);
            }
        }
        if work.is_empty() {
            return Vec::new();
        }
        self.resolve_staged(work, queued, now, tip_ctx, validator)
    }

    /// Admission work loop shared by [`Self::resolve_orphans`] and
    /// [`Self::retry_budget_deferred`]: attempt each queued staged orphan,
    /// cascading to orphans waiting on the outputs of those admitted.
    fn resolve_staged<V: Validator>(
        &mut self,
        mut work: VecDeque<TxId>,
        mut queued: HashSet<TxId>,
        now: std::time::Instant,
        tip_ctx: &admission::TipContext<'_>,
        validator: &V,
    ) -> Vec<MempoolAction> {
        let mut out_actions: Vec<MempoolAction> = Vec::new();
        let cost_cap: u128 = u128::from(self.config.mempool_cleanup_cost_mult)
            .saturating_mul(u128::from(tip_ctx.params.max_block_cost));
        let max_tx_cost = self.config.max_tx_cost;
        let max_reevals = self.config.staging_max_reevals;
        let mut cost_acc: u128 = 0;

        while let Some(child_id) = work.pop_front() {
            if cost_acc >= cost_cap {
                break; // per-trigger budget spent; remainder deferred (still staged)
            }
            let Some(staged) = self.staging.get(&child_id).cloned() else {
                continue; // already promoted/pruned earlier this pass
            };
            // Cheap resolvability pre-check: every regular input must now be a
            // pool output or a committed box, else leave it staged (no attempt,
            // no reeval charge) — another parent has yet to arrive.
            let still_missing = self.missing_inputs(&staged.input_box_ids, tip_ctx.utxo);
            if !still_missing.is_empty() {
                continue;
            }
            // Attempt full admission. Charge the per-trigger budget up front
            // (bounded by max_tx_cost per attempt); the real script cost is
            // charged to CostBudgets inside admission::process.
            cost_acc = cost_acc.saturating_add(u128::from(max_tx_cost));
            let bytes = staged.bytes.clone();
            self.staging.remove(&child_id);
            self.budget_deferred.remove(&child_id);
            // Lift the unresolved-cache suppression so the step-3 gate does
            // not short-circuit this re-validation as RecentlyUnresolved.
            self.unresolved.remove(&bytes);
            let mut held_out: Option<admission::HeldCandidate> = None;
            let (outcome, child_actions) = {
                let mut cx = admission::AdmissionCtx {
                    tip_ctx,
                    config: &self.config,
                    pool: &mut self.pool,
                    budgets: &mut self.budgets,
                    invalidated: &mut self.invalidation,
                    unresolved: &mut self.unresolved,
                    weight_fn: &*self.weight_fn,
                };
                admission::process_capturing_held(
                    &bytes,
                    staged.source.clone(),
                    now,
                    &mut cx,
                    validator,
                    &mut held_out,
                )
            };
            emit_tracing_for_admission(
                &outcome,
                &child_actions,
                &staged.source,
                self.pool.len(),
                self.pool.total_bytes(),
                self.observer.as_deref(),
                self.tip,
            );
            match &outcome {
                AdmissionOutcome::Admitted { tx_id, .. } => {
                    // Cascade: enqueue orphans waiting on this child's outputs.
                    let outs = self
                        .pool
                        .get(tx_id)
                        .map(|e| e.outputs.clone())
                        .unwrap_or_default();
                    for o in &outs {
                        for w in self.staging.waiters_on(o) {
                            if queued.insert(*w) {
                                work.push_back(*w);
                            }
                        }
                    }
                }
                AdmissionOutcome::Rejected { reason } => {
                    let missing = self.missing_inputs(&staged.input_box_ids, tip_ctx.utxo);
                    let next_reeval = staged.reeval_count.saturating_add(1);
                    // A spent budget is temporary: keep the child staged and
                    // retry it once the budget has room again.
                    let budget_refused = matches!(
                        reason,
                        RejectReason::PeerBudgetExhausted | RejectReason::GlobalBudgetExhausted
                    );
                    if (!missing.is_empty() || budget_refused) && next_reeval < max_reevals {
                        let deferred = missing.is_empty();
                        // Still an orphan (a deeper ancestor is missing), or
                        // refused for budget → re-stage, bounded by the reeval
                        // cap. Preserve the original `staged_at`/`staged_height`
                        // so TTL and the block horizon do not renew on retry.
                        let staged_again = self.staging.stage_orphan(
                            staged.tx_id,
                            bytes.clone(),
                            staged.input_box_ids.clone(),
                            staged.data_input_box_ids.clone(),
                            staged.output_box_ids.clone(),
                            staged.fee,
                            staged.size_bytes,
                            missing,
                            staged.source.clone(),
                            staged.staged_at,
                            TipPointer {
                                height: staged.staged_height,
                                header_id: staged.staged_tip_id,
                            },
                        );
                        self.staging.bump_reeval(&staged.tx_id, next_reeval);
                        if deferred && staged_again.is_ok() {
                            self.budget_deferred.insert(staged.tx_id);
                        }
                    } else if let Some(hc) = held_out.take() {
                        // Fully resolvable now, but lost the fee/capacity or
                        // double-spend gate → convert to a HELD entry so its own
                        // future descendant can complete a package. Preserve the
                        // original staging clock/height (no horizon renewal).
                        let v = hc.validated;
                        let _ = self.staging.stage_held(
                            v.tx_id,
                            bytes.clone(),
                            v.input_box_ids,
                            staged.data_input_box_ids.clone(),
                            v.output_box_ids,
                            v.fee,
                            v.size_bytes,
                            hc.weight,
                            v.consumed_cost,
                            v.outputs,
                            staged.source.clone(),
                            staged.staged_at,
                            TipPointer {
                                height: staged.staged_height,
                                header_id: staged.staged_tip_id,
                            },
                        );
                    }
                }
            }
            out_actions.extend(child_actions);
        }
        out_actions
    }

    /// A child failed single-tx admission with `UnresolvedInput`. Try to
    /// complete a PACKAGE around it: if each unresolved input is created by a
    /// HELD staged ancestor, assemble `{held ancestors…, child}`, validate the
    /// child against an overlay that includes those held outputs (cost charged
    /// to `CostBudgets` — no free oracle), score the package as a unit, and run
    /// the package admission / RBF decision.
    ///
    /// Returns:
    /// * `None` — not a package situation (no held ancestor, or a deeper
    ///   non-held ancestor is still missing). The caller falls back to holding
    ///   the child as a plain orphan.
    /// * `Some((outcome, actions))` — the package path handled the child. Either the
    ///   package was admitted (actions carry the members' `BroadcastInv` +
    ///   any incumbent `RevokeBroadcast`, plus cascade promotions), or it was
    ///   rejected and the child was itself held for a future descendant
    ///   (empty broadcast actions). In neither case is the child re-staged as
    ///   an orphan.
    fn try_package<V: Validator>(
        &mut self,
        c_bytes: &[u8],
        source: &TxSource,
        now: std::time::Instant,
        tip_ctx: &admission::TipContext<'_>,
        validator: &V,
    ) -> Option<(AdmissionOutcome, Vec<MempoolAction>)> {
        let rejected = |reason| (AdmissionOutcome::Rejected { reason }, Vec::new());
        let s = validator.peek_structure(c_bytes).ok()?;
        // Walk up to the HELD staged ancestors, ancestors-first. `None` if a
        // missing input has no held creator (a plain orphan) or the walk
        // exceeds `max_package_txs` / `max_family_depth`.
        let held_order = self.collect_held_ancestors(&s.input_box_ids, tip_ctx)?;
        if held_order.is_empty() {
            return None;
        }

        // Build the overlay + the held-ancestor members incrementally,
        // ancestors-first. A held ancestor whose tip has MOVED since it was
        // staged (by header id — see the gate below) is RE-VALIDATED at the
        // current tip before inclusion (M1 / FIX A): a height-, context-, or
        // data-input-dependent parent can go invalid while held, and cached
        // `HeldFacts` must never launder a now-invalid tx into the pool. Each
        // re-validation is charged to `CostBudgets` (no free oracle),
        // and runs against the overlay built from this ancestor's OWN (already
        // re-validated) ancestors. A held ancestor that no longer validates is
        // evicted from staging and the whole package aborted.
        let mut overlay: HashMap<Digest32, ErgoBox> = self.pool.output_map();
        let mut members: Vec<PackageMember> = Vec::with_capacity(held_order.len() + 1);
        for hid in &held_order {
            // Snapshot from staging, then drop the borrow before any `&mut self`
            // (charge / remove). `Ok` = usable cached member; `Err` = the bytes
            // + source to re-validate.
            let cached_or_reval: Result<PackageMember, StaleMember> = {
                let st = self.staging.get(hid)?;
                let facts = st.validated.as_ref()?;
                // Freshness keyed on tip IDENTITY (header id), not height: a
                // same-height reorg changes `header_id` while `height` is
                // unchanged, and a context-sensitive parent (reading
                // CONTEXT.headers / preHeader) could have gone invalid, so ANY
                // tip change forces re-validation.
                if st.staged_tip_id == tip_ctx.tip.header_id {
                    Ok(PackageMember {
                        tx_id: st.tx_id,
                        bytes: st.bytes.clone(),
                        input_box_ids: st.input_box_ids.clone(),
                        data_input_box_ids: st.data_input_box_ids.clone(),
                        output_box_ids: st.output_box_ids.clone(),
                        outputs: facts.outputs.clone(),
                        fee: st.fee,
                        weight: facts.weight,
                        size_bytes: st.size_bytes,
                        cost: facts.cost,
                        source: st.source.clone(),
                    })
                } else {
                    Err((
                        st.bytes.clone(),
                        st.source.clone(),
                        st.data_input_box_ids.clone(),
                    ))
                }
            };
            let member = match cached_or_reval {
                Ok(m) => m,
                Err((bytes, src, data_input_box_ids)) => {
                    match self.validate_package_child(&bytes, &overlay, &src, tip_ctx, validator) {
                        Ok(v) => {
                            let w = self.weight_fn.compute(WeightInputs {
                                tx_id: &v.tx_id,
                                fee: v.fee,
                                size_bytes: v.size_bytes,
                                cost: v.consumed_cost,
                            });
                            PackageMember {
                                tx_id: v.tx_id,
                                bytes,
                                input_box_ids: v.input_box_ids,
                                data_input_box_ids,
                                output_box_ids: v.output_box_ids,
                                outputs: v.outputs,
                                fee: v.fee,
                                weight: w,
                                size_bytes: v.size_bytes,
                                cost: v.consumed_cost,
                                source: src,
                            }
                        }
                        // Stale/invalid at the new tip → evict it and abort: the
                        // child's ancestor chain is broken.
                        Err(PackageValidationError::Budget(_)) => {
                            // Budget exhaustion is temporary, not evidence
                            // that the held ancestor became invalid. Report
                            // the submitter's own budget state: when only the
                            // ancestor's source is exhausted, the child's input
                            // stays unresolved for now, and a retry may reach
                            // the package once that budget resets.
                            let reason = match self
                                .budgets
                                .pre_admission_check(source.budget_source())
                            {
                                BudgetVerdict::PeerExhausted => RejectReason::PeerBudgetExhausted,
                                BudgetVerdict::GlobalExhausted => {
                                    RejectReason::GlobalBudgetExhausted
                                }
                                BudgetVerdict::Ok => {
                                    self.unresolved.remove(c_bytes);
                                    RejectReason::UnresolvedInput
                                }
                            };
                            return Some(rejected(reason));
                        }
                        Err(PackageValidationError::Validation(_)) => {
                            self.staging.remove(hid);
                            return Some(rejected(RejectReason::UnresolvedInput));
                        }
                    }
                }
            };
            // Publish this member's outputs so the next ancestor / the child can
            // resolve against them.
            for (i, oid) in member.output_box_ids.iter().enumerate() {
                if let Some(b) = member.outputs.get(i) {
                    overlay.insert(*oid, b.clone());
                }
            }
            members.push(member);
        }

        // Validate the child against the fully-built overlay. Script eval —
        // charged to CostBudgets regardless of verdict (no free oracle).
        let c_validated =
            match self.validate_package_child(c_bytes, &overlay, source, tip_ctx, validator) {
                Ok(v) => v,
                // A deeper ancestor is still genuinely missing → let the caller
                // hold the child as a plain orphan instead.
                Err(PackageValidationError::Validation(
                    ValidationErr::UnresolvedInput | ValidationErr::UnresolvedDataInput,
                )) => return None,
                // Hard-invalid (or other) → drop the child; the held ancestors
                // stay. The package pass is where the child's failure surfaced,
                // so it gets single-tx admission's penalty and cache routing.
                Err(PackageValidationError::Validation(error)) => {
                    let (reason, penalty) = admission::classify(&error, tip_ctx);
                    let mut actions = Vec::new();
                    if let (Some(peer), Some(kind)) = (source.peer(), penalty) {
                        actions.push(MempoolAction::Penalize { peer, kind });
                    }
                    admission::record_failed_tx(
                        &mut self.invalidation,
                        &mut self.unresolved,
                        s.tx_id,
                        admission::FailureOrigin::Delivered(source.peer()),
                        c_bytes,
                        &error,
                        now,
                    );
                    return Some((AdmissionOutcome::Rejected { reason }, actions));
                }
                Err(PackageValidationError::Budget(reason)) => return Some(rejected(reason)),
            };
        let c_weight = self.weight_fn.compute(WeightInputs {
            tx_id: &c_validated.tx_id,
            fee: c_validated.fee,
            size_bytes: c_validated.size_bytes,
            cost: c_validated.consumed_cost,
        });

        members.push(PackageMember {
            tx_id: c_validated.tx_id,
            bytes: Arc::from(c_bytes),
            input_box_ids: c_validated.input_box_ids.clone(),
            data_input_box_ids: s.data_input_box_ids.clone(),
            output_box_ids: c_validated.output_box_ids.clone(),
            outputs: c_validated.outputs.clone(),
            fee: c_validated.fee,
            weight: c_weight,
            size_bytes: c_validated.size_bytes,
            cost: c_validated.consumed_cost,
            source: source.clone(),
        });

        // Per-member observability data captured before the vec is consumed.
        let member_meta: Vec<(TxId, u64, u32, u64, TxSource)> = members
            .iter()
            .map(|m| (m.tx_id, m.fee, m.size_bytes, m.weight, m.source.clone()))
            .collect();

        match self.commit_package(members, tip_ctx) {
            Some(evicted) => {
                // Package admitted: the held ancestors are now pooled — drop
                // them from staging.
                for hid in &held_order {
                    self.staging.remove(hid);
                }
                // Lift the child's unresolved-cache suppression (it was recorded
                // when the child first failed `UnresolvedInput`), so a later
                // re-arrival of the same bytes is not spuriously declined.
                self.unresolved.remove(c_bytes);
                let mut actions: Vec<MempoolAction> = Vec::new();
                if !evicted.is_empty() {
                    actions.push(MempoolAction::RevokeBroadcast {
                        tx_ids: evicted.clone(),
                    });
                    actions.push(MempoolAction::Observe {
                        event: ObservedEvent::Evicted {
                            tx_ids: evicted,
                            reason: EvictionReason::DoubleSpendWinner,
                        },
                    });
                }
                // Advertise every newly-pooled member and fire the admitted
                // observer/journal per member (staging itself never gossips —
                // these go out only because the package really entered the
                // pool via the atomic commit).
                for (tx_id, fee, size, weight, member_source) in &member_meta {
                    let member_action_start = actions.len();
                    actions.push(MempoolAction::BroadcastInv {
                        tx_id: *tx_id,
                        // Exclude the peer that sent the child (which triggered
                        // this package), matching the single-tx `except: peer`
                        // so members aren't re-advertised back to that peer.
                        except: source.peer(),
                    });
                    actions.push(MempoolAction::Observe {
                        event: ObservedEvent::Admitted {
                            tx_id: *tx_id,
                            weight: *weight,
                            fee: *fee,
                            size: *size,
                        },
                    });
                    emit_tracing_for_admission(
                        &AdmissionOutcome::Admitted {
                            tx_id: *tx_id,
                            fee: *fee,
                            size: *size,
                        },
                        &actions[member_action_start..],
                        member_source,
                        self.pool.len(),
                        self.pool.total_bytes(),
                        self.observer.as_deref(),
                        self.tip,
                    );
                }
                emit_tracing_for_pool_actions(&actions, self.observer.as_deref(), self.tip);
                // Cascade: the newly-pooled members' outputs may resolve other
                // waiting orphans.
                let member_outputs: Vec<Digest32> = member_meta
                    .iter()
                    .filter_map(|(id, _, _, _, _)| self.pool.get(id).map(|e| e.outputs.clone()))
                    .flatten()
                    .collect();
                let cascade = self.resolve_orphans(member_outputs, now, tip_ctx, validator);
                actions.extend(cascade);
                Some((
                    AdmissionOutcome::Admitted {
                        tx_id: c_validated.tx_id,
                        fee: c_validated.fee,
                        size: c_validated.size_bytes,
                    },
                    actions,
                ))
            }
            None => {
                // Package rejected. The child validated, so hold IT (so a future
                // descendant can complete a bigger/better package); the held
                // ancestors remain staged untouched.
                let _ = self.staging.stage_held(
                    c_validated.tx_id,
                    Arc::from(c_bytes),
                    c_validated.input_box_ids,
                    s.data_input_box_ids,
                    c_validated.output_box_ids,
                    c_validated.fee,
                    c_validated.size_bytes,
                    c_weight,
                    c_validated.consumed_cost,
                    c_validated.outputs,
                    source.clone(),
                    now,
                    tip_ctx.tip,
                );
                Some(rejected(RejectReason::UnresolvedInput))
            }
        }
    }

    /// Walk up from `inputs` collecting the HELD staged ancestors that create
    /// them, in ancestors-first (post-order) order. Returns `None` if any input
    /// that isn't resolvable against pool/committed state has no held creator
    /// (i.e. the package can't be completed — the child is a plain orphan), or
    /// if the walk exceeds `staging_max_package_txs` / `max_family_depth`.
    fn collect_held_ancestors(
        &self,
        inputs: &[Digest32],
        tip_ctx: &admission::TipContext<'_>,
    ) -> Option<Vec<TxId>> {
        let mut order: Vec<TxId> = Vec::new();
        let mut seen: HashSet<TxId> = HashSet::new();
        for input in inputs {
            self.collect_held_rec(input, tip_ctx, &mut order, &mut seen, 0)?;
        }
        Some(order)
    }

    fn collect_held_rec(
        &self,
        input: &Digest32,
        tip_ctx: &admission::TipContext<'_>,
        order: &mut Vec<TxId>,
        seen: &mut HashSet<TxId>,
        depth: usize,
    ) -> Option<()> {
        // Resolvable against pool/committed → an external input, not part of
        // the package.
        if self.pool.parent_for_output(input).is_some() || tip_ctx.utxo.get_box(input).is_some() {
            return Some(());
        }
        if depth > self.config.max_family_depth {
            return None; // walk too deep
        }
        // Must be created by a HELD staged tx to be part of a package.
        let creator = self.staging.creator_of(input)?;
        let st = self.staging.get(&creator)?;
        if !st.is_held() {
            return None; // created by an orphan → package cannot be completed
        }
        if seen.contains(&creator) {
            return Some(()); // already collected (diamond) — keep first position
        }
        // Recurse into this ancestor's inputs FIRST (post-order → ancestors
        // land before dependents).
        let ancestor_inputs = st.input_box_ids.clone();
        for i in &ancestor_inputs {
            self.collect_held_rec(i, tip_ctx, order, seen, depth + 1)?;
        }
        if seen.insert(creator) {
            // Bound total members (held ancestors + the arriving child).
            if order.len() + 2 > self.config.staging_max_package_txs {
                return None;
            }
            order.push(creator);
        }
        Some(())
    }

    /// Validate a package child against an overlay that includes the held
    /// ancestors' outputs, charging the consumed cost to `CostBudgets` on BOTH
    /// the pass and fail paths (identical metering to normal admission — no
    /// free oracle), with the same `DemotedFromBlock` exemption admission
    /// applies.
    fn validate_package_child<V: Validator>(
        &mut self,
        c_bytes: &[u8],
        overlay: &HashMap<Digest32, ErgoBox>,
        source: &TxSource,
        tip_ctx: &admission::TipContext<'_>,
        validator: &V,
    ) -> Result<Validated, PackageValidationError> {
        // Every new evaluation must pass its own source's remaining budget,
        // including stale held ancestors. Cached same-tip facts spend no work.
        if !matches!(source, TxSource::DemotedFromBlock) {
            match self.budgets.pre_admission_check(source.budget_source()) {
                BudgetVerdict::Ok => {}
                BudgetVerdict::PeerExhausted => {
                    return Err(PackageValidationError::Budget(
                        RejectReason::PeerBudgetExhausted,
                    ))
                }
                BudgetVerdict::GlobalExhausted => {
                    return Err(PackageValidationError::Budget(
                        RejectReason::GlobalBudgetExhausted,
                    ))
                }
            }
        }
        let cap = JitCost::from_block_cost(self.config.max_tx_cost)
            .map_err(|_| PackageValidationError::Validation(ValidationErr::CostExceeded))?;
        let mut cost = CostAccumulator::new(cap);
        let overlay_view = PoolUtxoOverlay::new(tip_ctx.utxo, overlay);
        let mut tx_cx = TxValidationCtx {
            ctx: tip_ctx.tx_context,
            params: tip_ctx.params,
            cost: &mut cost,
            last_headers: tip_ctx.last_headers,
            rules: TxValidationRules {
                reemission: tip_ctx.reemission,
            },
        };
        let res = validator.validate(c_bytes, &overlay_view, &overlay_view, &mut tx_cx);
        // Charge regardless of verdict — the invariant is that no staging
        // operation runs script validation without charging CostBudgets. The one
        // exemption mirrors `admission::check_capturing_held`: a demoted tx is
        // our own re-admission after a rollback, already bounded by
        // `revalidation_per_tick`, and charging it here would let a multi-tick
        // drain exhaust the local budget and strand its own tail. Reachable only
        // with `staging_enabled`.
        if !matches!(source, TxSource::DemotedFromBlock) {
            self.budgets.charge(
                source.budget_source(),
                admission::accounted_cost(cost.consumed()),
            );
        }
        res.map_err(PackageValidationError::Validation)
    }

    /// Decide + atomically commit a package (members ancestors-first, each
    /// fully validated). Runs entirely on a `clone_for_staging` copy so a
    /// rejected package leaves the live pool untouched.
    ///
    /// Admission gate:
    /// * **Package RBF** (any member conflicts with a pooled tx): accept iff
    ///   **R1** the package's aggregate feerate > the conflict closure's AND
    ///   **R2** the package's aggregate absolute fee > the closure's. Both
    ///   required (anti-pinning). On accept the closure is evicted (debiting).
    /// * **Threshold** (no conflict): if the insert would overflow the pool,
    ///   the package's aggregate weight must beat the pool's current lowest.
    ///
    /// Then the members are inserted ancestors-first, each member's weight is
    /// CPFP-credited up its ancestors (descendants-first so a child lifts its
    /// parents), and the post-boost lowest is evicted until the budgets fit —
    /// but NEVER a package member (if a member would be the eviction victim the
    /// whole package is rejected). Returns the evicted incumbent ids on
    /// success, or `None` if the package can't be admitted.
    fn commit_package(
        &mut self,
        members: Vec<PackageMember>,
        _tip_ctx: &admission::TipContext<'_>,
    ) -> Option<Vec<TxId>> {
        let bounds = FamilyBounds::new(
            self.config.max_family_depth,
            self.config.max_family_ops,
            self.config.max_family_update_ms,
        );
        let max_depth = self.config.max_family_depth;

        // ── Intra-package double-spend guard ─────────────────────────────
        // No box may be spent by two members: that would seat a double-spend
        // in the pool (two spenders of one box), corrupt `by_input`, and
        // gossip both. Dedup across EVERY member's inputs (internal +
        // external); reject the whole package all-or-nothing if any box
        // repeats — the live pool is untouched and nothing is emitted.
        // (`OrderedPool::insert` also rejects an input already spent by a
        // POOLED tx; this guard additionally catches two members that share
        // an input neither of which is pooled yet.)
        {
            let mut spent: HashSet<Digest32> = HashSet::new();
            for m in &members {
                for i in &m.input_box_ids {
                    if !spent.insert(*i) {
                        return None; // intra-package double-spend
                    }
                }
            }
        }

        let pkg_fee: u64 = members
            .iter()
            .map(|m| m.fee)
            .fold(0u64, |a, f| a.saturating_add(f));
        let pkg_size: usize = members.iter().map(|m| m.size_bytes as usize).sum();
        let pkg_cost: u64 = members
            .iter()
            .map(|m| m.cost)
            .fold(0u64, |a, c| a.saturating_add(c));
        // Aggregate-cost bound (re-eval DoS bound): a package whose total
        // validation cost exceeds the cap is rejected before any mutation.
        if pkg_cost > self.config.staging_max_package_cost {
            return None;
        }
        let last_id = members.last().map(|m| m.tx_id)?;
        let pkg_weight = self.weight_fn.compute(WeightInputs {
            tx_id: &last_id,
            fee: pkg_fee,
            size_bytes: pkg_size.min(u32::MAX as usize) as u32,
            cost: pkg_cost,
        });

        // Conflict detection over the package's EXTERNAL inputs (inputs not
        // created within the package).
        let internal_outputs: HashSet<Digest32> = members
            .iter()
            .flat_map(|m| m.output_box_ids.iter().copied())
            .collect();
        let external_inputs: Vec<Digest32> = members
            .iter()
            .flat_map(|m| m.input_box_ids.iter().copied())
            .filter(|b| !internal_outputs.contains(b))
            .collect();
        let conflicts = self.pool.conflicts_for_inputs(&external_inputs);

        // ONE `clone_for_staging` for the whole decision — the same O(pool)
        // cost the single-tx eviction path pays. The RBF conflict closure is
        // removed from THIS clone while its aggregates are measured; if the
        // package is rejected the clone is simply discarded (never swapped into
        // the live pool), so no separate probe clone is needed.
        let mut staged = self.pool.clone_for_staging();
        let mut evicted: Vec<TxId> = Vec::new();

        if !conflicts.is_empty() {
            // ── Package RBF (R1 ∧ R2) ────────────────────────────────────
            // Remove the incumbent conflict closure from the (real) clone ONCE,
            // capturing the removed entries to compute the RBF aggregates.
            let mut inc_fee: u64 = 0;
            let mut inc_size: usize = 0;
            let mut inc_cost: u64 = 0;
            let mut inc_seen: HashSet<TxId> = HashSet::new();
            let mut removed_incumbents: Vec<TxId> = Vec::new();
            let mut removed_outputs: HashSet<ergo_primitives::digest::Digest32> = HashSet::new();
            for c in &conflicts {
                for e in staged.remove_with_descendants_debiting(c, max_depth, bounds) {
                    removed_outputs.extend(e.outputs.iter().copied());
                    if inc_seen.insert(e.tx_id) {
                        inc_fee = inc_fee.saturating_add(e.fee);
                        inc_size += e.size_bytes as usize;
                        inc_cost = inc_cost.saturating_add(e.cost);
                        removed_incumbents.push(e.tx_id);
                    }
                }
            }
            let inc_weight = self.weight_fn.compute(WeightInputs {
                tx_id: &conflicts[0],
                fee: inc_fee,
                size_bytes: inc_size.min(u32::MAX as usize) as u32,
                cost: inc_cost,
            });
            // R1: strictly higher aggregate feerate. R2: strictly higher
            // aggregate absolute fee (the anti-pinning teeth). BOTH required.
            if !(pkg_weight > inc_weight && pkg_fee > inc_fee) {
                return None; // clone discarded — live pool untouched
            }
            // No member may spend or read an output of a tx the package
            // removes: that box would exist nowhere after the swap.
            if members.iter().any(|m| {
                m.input_box_ids
                    .iter()
                    .chain(&m.data_input_box_ids)
                    .any(|input| removed_outputs.contains(input))
            }) {
                return None;
            }
            // Accepted: the closure is already removed from `staged`.
            evicted = removed_incumbents;
        } else {
            // ── Threshold case ───────────────────────────────────────────
            let would_overflow = staged.len() + members.len() > self.config.max_pool_size
                || staged.total_bytes() + pkg_size > self.config.max_pool_bytes;
            if would_overflow {
                if let Some(low) = staged.lowest_weight() {
                    if pkg_weight <= low {
                        return None; // package still underpriced as a unit
                    }
                }
            }
        }

        // Insert members ancestors-first, computing each one's in-pool parents
        // from the (already-inserted) earlier members + committed pool state.
        for m in &members {
            let mut parents: Vec<TxId> = Vec::new();
            let mut seen_p = HashSet::new();
            for input in &m.input_box_ids {
                if let Some(p) = staged.parent_for_output(input) {
                    if seen_p.insert(p) {
                        parents.push(p);
                    }
                }
            }
            let entry = Entry::new(
                m.tx_id,
                m.bytes.clone(),
                m.input_box_ids.clone(),
                m.output_box_ids.clone(),
                parents,
                m.fee,
                m.weight,
                m.size_bytes,
                m.cost,
                m.source.clone(),
            )
            .with_output_boxes(m.outputs.clone());
            if staged.insert(entry).is_err() {
                return None; // (unreachable) collision → reject, discard clone
            }
        }

        // CPFP credit: descendants-first so a child's weight lifts its parents,
        // exactly as single-tx admission credits an ancestor family.
        for m in members.iter().rev() {
            staged.update_family(&m.input_box_ids, i128::from(m.weight), bounds);
        }

        // Evict the post-boost lowest until the budgets fit — but a package
        // member must never be the victim (else the package didn't really fit),
        // nor the creator of a box a member reads as a data input (a reader is
        // no family child, so its creator gets no weight credit from it).
        let member_ids: HashSet<TxId> = members.iter().map(|m| m.tx_id).collect();
        let member_reads: HashSet<Digest32> = members
            .iter()
            .flat_map(|m| m.data_input_box_ids.iter().copied())
            .collect();
        while staged.len() > self.config.max_pool_size
            || staged.total_bytes() > self.config.max_pool_bytes
        {
            let Some(low) = staged.lowest_tx_id() else {
                break;
            };
            if member_ids.contains(&low) {
                return None; // a member would be evicted → reject the package
            }
            for e in staged.remove_with_descendants_debiting(&low, max_depth, bounds) {
                if e.outputs.iter().any(|id| member_reads.contains(id)) {
                    return None; // a member's data input would vanish
                }
                evicted.push(e.tx_id);
            }
        }

        // Every member survived → adopt the staged pool atomically.
        self.pool = staged;
        Some(evicted)
    }

    /// Run admission steps 0-14 on `tx_bytes` *without committing*.
    ///
    /// Drives REST `/transactions/check[Bytes]`: tells the caller
    /// whether the tx would be admitted as of now, but never inserts
    /// or evicts. Anti-DoS state (cost budgets, invalidation cache,
    /// unresolved cache) is still updated, otherwise `/check` becomes
    /// a free oracle for unmetered script execution. Returns the same
    /// `RejectReason` set as `process`.
    #[tracing::instrument(
        name = "admit_check",
        level = "debug",
        skip_all,
        fields(
            source = ?source,
            bytes = tx_bytes.len(),
            tx_id = tracing::field::Empty,
        ),
    )]
    pub fn check<V: Validator>(
        &mut self,
        tx_bytes: &[u8],
        source: TxSource,
        now: std::time::Instant,
        tip_ctx: &admission::TipContext<'_>,
        validator: &V,
    ) -> (CheckOutcome, Vec<MempoolAction>) {
        if !self.config.enabled {
            let outcome = CheckOutcome::Rejected {
                reason: RejectReason::Disabled,
            };
            emit_tracing_for_check(
                &outcome,
                &[],
                &source,
                self.pool.len(),
                self.pool.total_bytes(),
            );
            return (outcome, Vec::new());
        }
        let mut cx = admission::AdmissionCtx {
            tip_ctx,
            config: &self.config,
            pool: &mut self.pool,
            budgets: &mut self.budgets,
            invalidated: &mut self.invalidation,
            unresolved: &mut self.unresolved,
            weight_fn: &*self.weight_fn,
        };
        let (outcome, actions) = admission::check(tx_bytes, &source, now, &mut cx, validator);
        emit_tracing_for_check(
            &outcome,
            &actions,
            &source,
            self.pool.len(),
            self.pool.total_bytes(),
        );
        (outcome, actions)
    }

    /// Apply a state-change diff. Advances `tip` and returns emitted
    /// actions.
    pub fn on_tip_change(&mut self, diff: &TxDiff) -> Vec<MempoolAction> {
        let prev_tip = self.tip;
        let t0 = std::time::Instant::now();
        let (new_tip, actions) = reorg::on_tip_change(
            diff,
            &self.config,
            &mut self.pool,
            &mut self.budgets,
            &mut self.revalidation,
        );
        self.tip = Some(new_tip);

        // ── Block-advance staging prune ──────────────────────────────────
        // Drop staged txs whose input was confirmed-and-consumed on-chain
        // (can never be admitted) and any past their TTL / block-count
        // horizon. Staged entries were never gossiped or pooled, so this
        // emits no actions. `/check` never stages, so nothing here leaks.
        let staging_pruned = if self.config.staging_enabled {
            let mut pruned = self
                .staging
                .prune_spent_inputs(&diff.applied_spent_inputs)
                .len();
            pruned += self
                .staging
                .prune_expired(
                    t0,
                    new_tip.height,
                    std::time::Duration::from_secs(self.config.staging_ttl_seconds),
                    self.config.staging_max_blocks,
                )
                .len();
            pruned
        } else {
            0
        };

        // Per-action evictions log first so dashboards show the cause
        // before the summary.
        emit_tracing_for_pool_actions(&actions, self.observer.as_deref(), Some(new_tip));
        let evicted_count: usize = actions
            .iter()
            .filter_map(|a| match a {
                MempoolAction::Observe {
                    event: ObservedEvent::Evicted { tx_ids, .. },
                } => Some(tx_ids.len()),
                _ => None,
            })
            .sum();
        let prev_height = prev_tip.map(|t| t.height).unwrap_or(0);
        info!(
            event = "mempool_tip_change_processed",
            prev_height,
            new_height = new_tip.height,
            applied = diff.applied.len(),
            demoted = diff.demoted.len(),
            evicted_count,
            pool_size = self.pool.len(),
            pool_bytes = self.pool.total_bytes(),
            revalidation_pending = self.revalidation.len(),
            staging_pending = self.staging.len(),
            staging_pruned,
            duration_ms = t0.elapsed().as_millis() as u64,
            "mempool tip change processed",
        );
        actions
    }

    /// Drain bounded orphan eviction work, then up to `revalidation_per_tick`
    /// demoted txs through admission. Eviction continues between tip changes.
    pub fn tick_revalidation<V: Validator>(
        &mut self,
        now: std::time::Instant,
        tip_ctx: &admission::TipContext<'_>,
        validator: &V,
    ) -> Vec<MempoolAction> {
        let pending_before = self.revalidation.len();
        // Quiet fast path when no bounded maintenance queue has work.
        if pending_before == 0
            && self.orphan_eviction_pending() == 0
            && self.budget_deferred.is_empty()
        {
            return Vec::new();
        }
        let deferred_actions = self.retry_budget_deferred(now, tip_ctx, validator);

        let bounds = FamilyBounds::new(
            self.config.max_family_depth,
            self.config.max_family_ops,
            self.config.max_family_update_ms,
        );
        let mut removed = Vec::new();
        let mut cost = 0;
        let cost_cap = u128::from(self.config.mempool_cleanup_cost_mult)
            .saturating_mul(u128::from(tip_ctx.params.max_block_cost));
        self.drain_orphan_evictions(
            self.config.max_family_depth,
            bounds,
            self.config.max_tx_cost,
            &mut HashMap::new(),
            &mut removed,
            &mut cost,
            cost_cap,
        );
        let mut actions = Vec::new();
        push_evictions(&mut actions, removed, EvictionReason::DependencyRemoved);
        if pending_before == 0 {
            emit_tracing_for_pool_actions(&actions, self.observer.as_deref(), self.tip);
            let mut all = deferred_actions;
            all.extend(actions);
            return all;
        }

        let t0 = std::time::Instant::now();
        info!(
            event = "mempool_revalidation_started",
            pending_before, "mempool revalidation started",
        );

        let mut cx = admission::AdmissionCtx {
            tip_ctx,
            config: &self.config,
            pool: &mut self.pool,
            budgets: &mut self.budgets,
            invalidated: &mut self.invalidation,
            unresolved: &mut self.unresolved,
            weight_fn: &*self.weight_fn,
        };
        actions.extend(reorg::tick_revalidation(
            now,
            &mut cx,
            &mut self.revalidation,
            validator,
        ));

        // Per-action evictions (rare during revalidation but possible
        // if a demoted tx wins a double-spend conflict against an
        // already-pooled one).
        emit_tracing_for_pool_actions(&actions, self.observer.as_deref(), self.tip);

        // Counts derived from the action stream: each successful
        // re-admission emits exactly one `BroadcastInv`.
        let admitted_count = actions
            .iter()
            .filter(|a| matches!(a, MempoolAction::BroadcastInv { .. }))
            .count();
        let pending_after = self.revalidation.len();
        let drained = pending_before.saturating_sub(pending_after);
        let rejected_count = drained.saturating_sub(admitted_count);
        info!(
            event = "mempool_revalidation_completed",
            drained,
            admitted_count,
            rejected_count,
            pending_before,
            pending_after,
            duration_ms = t0.elapsed().as_millis() as u64,
            "mempool revalidation completed",
        );
        // Retried staged children traced themselves; they stay out of the
        // revalidation counts above.
        let mut all = deferred_actions;
        all.extend(actions);
        all
    }

    /// Proactive tip-revalidation (recheck-and-evict). Re-validates pooled txs
    /// against the new tip and EVICTS those no longer valid — the Scala
    /// `MempoolAuditor`/`CleanupWorker` end-result, reached via a superior
    /// full-pass Rust path (no 30s throttle). It re-uses the node's OWN
    /// admission validation (`admission::revalidate_pooled`) so the pool stays
    /// consistent with admission (no admit-then-evict flapping).
    ///
    /// Bounding: a full pass by default, bounded only by an anti-DoS per-pass
    /// COST BUDGET (`mempool_cleanup_cost_mult × LIVE params.max_block_cost`).
    /// The budget is checked BEFORE each tx and the actual consumed cost is
    /// charged after — on BOTH the pass and fail paths — so an all-expensive
    /// pool cannot over-run it. It is a soft budget: the tx in flight when the
    /// budget is reached still completes, so a single pass can exceed the budget
    /// by at most one in-flight tx's consumed validation cost (one tx's
    /// accounting, ≈ `max_tx_cost`; a cost-exceeded tx is charged its
    /// post-limit consumed figure, which can edge slightly past the per-tx cap).
    /// Remaining txs are deferred to later blocks, oldest `last_checked_at` first
    /// (tie-break `tx_id`), so the tail is covered within a bounded number of
    /// passes and cannot starve.
    ///
    /// Eviction policy: a tx is evicted when it is PROVABLY invalid at the new
    /// tip — a hard consensus failure (script/monetary/structural/cost) — or its
    /// DATA inputs no longer resolve, per `admission::is_recheck_evictable`. A
    /// regular `UnresolvedInput` while demoted txs are still queued for revalidation
    /// (once the queue is empty it evicts too, see `is_recheck_evictable_now`), a
    /// parse-class failure, or the validator's
    /// catch-all `Other(_)` (an internal/contract error — resolved-inputs
    /// mismatch / internal-invariant violation — not a consensus verdict) does
    /// NOT evict: an unresolved spend input can be a transient reorg-dependency
    /// (a demoted parent pending re-admission via the revalidation-queue drain),
    /// a genuine confirmed double-spend is already evicted by
    /// `on_tip_change`'s input-conflict cascade, and an `Other(_)` is not safe
    /// proof to drop an already-accepted tx — so such txs are left in place
    /// (rotation clock advanced) rather than dropped to the unresolved-bytes
    /// cache (a suppression filter, not a re-admit queue). A DATA input is
    /// different in kind: it resolves against the committed view alone, so no
    /// pooled tx can ever supply it and `on_tip_change` (which indexes spend
    /// inputs) never evicts on it — leaving it pooled leaks it, which is why
    /// Scala's `CleanupWorker` eliminates it. Eviction goes through
    /// the family-weight debiting wrapper and routes the FAILED ROOT
    /// id through the shared `admission::record_failed_tx` classifier (the blacklist for hard failures, unresolved suppression for
    /// a missing data input), so
    /// it stops being relayed. Cascade descendants are dependency-evicted only
    /// (never cached). A descendant BEYOND the `max_family_depth` cascade bound
    /// is not removed in the same op (the cap guards against an O(family) spike),
    /// but it is not abandoned either: the removal returns the truncation
    /// frontier, which is retained by the pool and swept by
    /// `Self::drain_orphan_evictions` under this pass's cost budget, carrying
    /// the deeper frontier forward until the whole invalid subtree is gone. Only
    /// bounded removals (evicting cascades, replacement, capacity and
    /// input-conflict evictions) feed that queue, so a transient
    /// `UnresolvedInput` (demoted-parent) tx is never swept. Swept descendants
    /// are reported as `DependencyRemoved`, whatever queued them.
    ///
    /// `now` is injected and stamps all per-tx bookkeeping (the rotation clock),
    /// so the pass is deterministic and unit-testable; the only wall-clock read
    /// is a single monotonic `Instant::now()` for the completion-log
    /// `duration_ms` metric (as in `tick_revalidation`), which feeds no
    /// bookkeeping or control flow. Returns the emitted `RevokeBroadcast`/
    /// `Evicted` actions for the caller to route.
    pub fn recheck_and_evict<V: Validator>(
        &mut self,
        now: std::time::Instant,
        tip_ctx: &admission::TipContext<'_>,
        validator: &V,
    ) -> Vec<MempoolAction> {
        let mut actions: Vec<MempoolAction> = Vec::new();
        if self.pool.is_empty() {
            return actions;
        }

        // Snapshot config-derived bounds before the mutating loop.
        let max_tx_cost = self.config.max_tx_cost;
        let max_family_depth = self.config.max_family_depth;

        // Misconfiguration guard: if `max_tx_cost` is set above the JitCost
        // bound the per-tx cap cannot be built, so EVERY revalidation would
        // return `CostExceeded` with zero consumed cost — the budget would
        // never trip and the WHOLE pool would be evicted + blacklisted. Refuse
        // to run rather than mass-evict on a bad config; admission already
        // surfaces the same misconfig per-tx.
        if ergo_primitives::cost::JitCost::from_block_cost(max_tx_cost).is_err() {
            debug!(
                max_tx_cost,
                "mempool recheck skipped: max_tx_cost exceeds the JitCost bound (misconfig)",
            );
            return actions;
        }
        let t0 = std::time::Instant::now();

        let bounds = crate::pool::FamilyBounds::new(
            self.config.max_family_depth,
            self.config.max_family_ops,
            self.config.max_family_update_ms,
        );
        // Anti-DoS per-pass budget = mult × LIVE max_block_cost (epoch-votable).
        let cost_cap: u128 = u128::from(self.config.mempool_cleanup_cost_mult)
            .saturating_mul(u128::from(tip_ctx.params.max_block_cost));

        // Build the pool-output overlay map ONCE (output_map is O(pool)); prune
        // it as evictions remove entries so it stays consistent within the pass.
        let mut pool_outputs = self.pool.output_map();

        // Visit oldest-checked first (tie-break tx id) so the per-pass cap
        // rotates coverage across blocks without starving the tail.
        let mut ids: Vec<(std::time::Instant, TxId)> = self
            .pool
            .iter_prioritized()
            .map(|e| (e.last_checked_at, e.tx_id))
            .collect();
        ids.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
        });

        let mut cost_acc: u128 = 0;
        let mut rechecked: usize = 0;
        let mut removed_for_actions: Vec<TxId> = Vec::new();
        // Ids that PASSED recheck this pass (verdict Ok — all inputs in place),
        // in visit (oldest-`last_checked_at` first) order. The re-broadcast
        // candidate set; filtered to those still pooled (not cascade-evicted by
        // a later tx) below.
        let mut passed_ids: Vec<TxId> = Vec::new();

        for (_, id) in ids {
            if cost_acc >= cost_cap {
                break; // per-pass budget spent; remainder deferred to next block
            }
            if !self.pool.contains(&id) {
                continue; // already cascade-evicted earlier this pass
            }
            rechecked += 1;
            cost_acc = cost_acc.saturating_add(u128::from(self.recheck_one(
                id,
                now,
                tip_ctx,
                validator,
                &mut pool_outputs,
                max_tx_cost,
                max_family_depth,
                bounds,
                &mut removed_for_actions,
                &mut passed_ids,
            )));
        }

        // Dependency-evict queued descendants the depth cap left pooled, from
        // this pass's hard-invalid cascades or earlier admission/reorg removals
        // (bounded by the remaining budget; leftovers carry to the next pass).
        // They are dependency removals, reported apart from tip verdicts.
        let mut dependency_removed = Vec::new();
        self.drain_orphan_evictions(
            max_family_depth,
            bounds,
            max_tx_cost,
            &mut pool_outputs,
            &mut dependency_removed,
            &mut cost_acc,
            cost_cap,
        );

        let evicted = removed_for_actions.len() + dependency_removed.len();
        push_evictions(
            &mut actions,
            removed_for_actions,
            EvictionReason::TipInvalid,
        );
        push_evictions(
            &mut actions,
            dependency_removed,
            EvictionReason::DependencyRemoved,
        );

        // Re-broadcast half of Scala `MempoolAuditor.rebroadcastTransactions`:
        // after the eviction pass, re-advertise up to `rebroadcast_count`
        // SURVIVORS — txs that PASSED recheck this pass (verdict Ok, so all
        // inputs resolve: the exact `inputIds.forall(boxById(_).isDefined)`
        // precondition Scala re-broadcasts under) and are still pooled. Scala
        // selects `random(rebroadcastCount)`; we reuse the pass's
        // oldest-`last_checked_at` visit order, which is functionally equivalent
        // for load-spreading and is deterministic/testable: a cost-capped pass
        // refreshes only its rechecked survivors' clocks, so coverage rotates
        // across blocks. Excluded: evicted txs (revoked above), kept-but-failed
        // txs (unresolved/Other — inputs NOT in place), and the budget-deferred
        // tail (never rechecked this pass). Reuses the survivor set the loop
        // already established — no extra validation pass.
        let rebroadcast_count = self.config.rebroadcast_count;
        if rebroadcast_count > 0 {
            let mut rebroadcast = 0usize;
            for id in passed_ids {
                if rebroadcast >= rebroadcast_count {
                    break;
                }
                // A passed id can still be cascade-evicted by a LATER tx's
                // hard-invalid removal; only still-pooled survivors are relayed.
                if self.pool.contains(&id) {
                    actions.push(MempoolAction::BroadcastInv {
                        tx_id: id,
                        except: None,
                    });
                    rebroadcast += 1;
                }
            }
        }

        emit_tracing_for_pool_actions(&actions, self.observer.as_deref(), self.tip);
        info!(
            event = "mempool_recheck_completed",
            rechecked,
            evicted,
            pool_size = self.pool.len(),
            duration_ms = t0.elapsed().as_millis() as u64,
            "mempool tip recheck completed",
        );
        actions
    }

    /// Re-validate ONE pooled tx (`id`) against `tip_ctx` and apply the recheck
    /// eviction policy. The single shared per-id core of both the full-pool pass
    /// (`recheck_and_evict`) and the targeted suspect pass (`recheck_ids`), so
    /// the two have byte-identical validity/eviction/debit/cache semantics.
    ///
    /// * `Ok` (still valid) → keep; refresh only the rotation clock
    ///   (`touch_rechecked`) — deliberately NOT cost/weight, since re-pricing on
    ///   a validity check would desync `Entry.cost` from the `ByCost` weight key.
    /// * `Err` that is NOT evictable (unresolved SPEND input while demoted txs are queued /
    ///   parse-class / validator catch-all `Other(_)`) → keep, only advancing the
    ///   rotation clock. Such a failure is not proof of invalidity: an unresolved
    ///   spend input can be a transient reorg-dependency, dropping it to the
    ///   unresolved-bytes cache (a suppression filter, not a re-admit queue)
    ///   would lose a valid tx; a confirmed double-spend is already evicted by
    ///   `on_tip_change`'s input-conflict cascade; an `Other(_)` is an
    ///   internal/contract error, not a consensus verdict.
    /// * evictable `Err` (script/monetary/structural/cost, or an unresolved
    ///   DATA input — see `is_recheck_evictable`) → evict it + its
    ///   now-orphaned descendants (debiting the surviving ancestor's family
    ///   weight), prune the pass
    ///   overlay so a later tx can't resolve a gone output, and route ONLY the
    ///   failed root through the shared `record_failed_tx` classifier (the
    ///   blacklist arm for a hard invalidity; the re-admittable unresolved-bytes
    ///   cache for an unresolved data input, which a reorg could make valid
    ///   again). Cascade descendants are dependency-evicted, never cached.
    ///
    /// `pool_outputs` is the once-per-pass overlay map, pruned in place on
    /// eviction. Removed tx ids are appended to `removed_for_actions`; ids that
    /// PASSED cleanly (verdict Ok — all inputs in place) are appended to
    /// `passed_ids` for the full pass's re-broadcast selection (a kept-but-FAILED
    /// non-hard-invalid tx is NOT recorded). Returns the validation cost the
    /// caller charges to its per-pass budget. A no-op returning 0 if `id` is no
    /// longer pooled (already cascade-evicted).
    #[allow(clippy::too_many_arguments)]
    fn recheck_one<V: Validator>(
        &mut self,
        id: TxId,
        now: std::time::Instant,
        tip_ctx: &admission::TipContext<'_>,
        validator: &V,
        pool_outputs: &mut std::collections::HashMap<
            ergo_primitives::digest::Digest32,
            ergo_ser::ergo_box::ErgoBox,
        >,
        max_tx_cost: u64,
        max_family_depth: usize,
        bounds: crate::pool::FamilyBounds,
        removed_for_actions: &mut Vec<TxId>,
        passed_ids: &mut Vec<TxId>,
    ) -> u64 {
        let Some(bytes) = self.pool.get(&id).map(|e| e.bytes.clone()) else {
            return 0; // already gone (cascade-evicted, or a stale suspect id)
        };
        let (consumed, verdict) =
            admission::revalidate_pooled(&bytes, tip_ctx, pool_outputs, max_tx_cost, validator);
        match verdict {
            Ok(()) => {
                self.pool.touch_rechecked(&id, now);
                // Passed cleanly (all inputs in place) — a re-broadcast candidate.
                // A kept-but-FAILED tx (non-hard-invalid: unresolved / Other) is
                // deliberately NOT recorded: Scala only re-broadcasts txs whose
                // inputs all resolve, which a non-resolution failure violates.
                passed_ids.push(id);
            }
            Err(ref err) if !self.is_recheck_evictable_now(err) => {
                self.pool.touch_rechecked(&id, now);
            }
            Err(err) => {
                let removed = self.remove_invalid_family(&id, max_family_depth, bounds);
                for e in &removed {
                    for out in &e.outputs {
                        pool_outputs.remove(out);
                    }
                }
                admission::record_failed_tx(
                    &mut self.invalidation,
                    &mut self.unresolved,
                    id,
                    admission::FailureOrigin::Recheck,
                    &bytes,
                    &err,
                    now,
                );
                for e in removed {
                    removed_for_actions.push(e.tx_id);
                }
            }
        }
        consumed
    }

    /// Whether a recheck failure removes the pooled tx. An unresolved regular
    /// input is evictable once no demoted transaction is waiting in the
    /// revalidation queue: the pass overlay already holds every pooled output,
    /// so the box is then in neither the UTXO set nor the pool and nothing
    /// pending can supply it. While demoted transactions are queued, the
    /// input may be one of their outputs, so the tx is kept.
    fn is_recheck_evictable_now(&self, err: &admission::ValidationErr) -> bool {
        admission::is_recheck_evictable(err)
            || (matches!(err, admission::ValidationErr::UnresolvedInput)
                && self.revalidation.is_empty())
    }

    /// Drain queued orphan evictions — descendants an evicting cascade left
    /// pooled past the `max_family_depth` cap — bounded by the pass's remaining
    /// cost budget. Each is dependency-evicted with its own descendants; a
    /// removal that truncates again re-queues the deeper frontier, so a large
    /// orphan subtree is cleared over successive passes rather than in one
    /// O(family) spike. Orphans no longer pooled (confirmed / already swept) are
    /// skipped; those not reached this pass stay queued for the next. Appends
    /// removed ids to `removed_for_actions` and prunes `pool_outputs`; does NOT
    /// blacklist — this is dependency eviction, not a per-tx verdict. Charges
    /// `max_tx_cost` per removal op against `cost_acc` so the same anti-DoS
    /// budget that bounds the validation pass also bounds the sweep.
    #[allow(clippy::too_many_arguments)]
    fn drain_orphan_evictions(
        &mut self,
        max_family_depth: usize,
        bounds: crate::pool::FamilyBounds,
        max_tx_cost: u64,
        pool_outputs: &mut std::collections::HashMap<
            ergo_primitives::digest::Digest32,
            ergo_ser::ergo_box::ErgoBox,
        >,
        removed_for_actions: &mut Vec<TxId>,
        cost_acc: &mut u128,
        cost_cap: u128,
    ) {
        if self.orphan_eviction_pending() == 0 {
            return;
        }
        // Work-queue: process queued orphans and any deeper frontier they
        // surface within this pass, until the queue drains or the budget is
        // hit. Whatever remains on a budget cutoff persists to the next pass.
        while *cost_acc < cost_cap {
            let Some(id) = self.pool.next_orphan_eviction() else {
                break;
            };
            if !self.pool.contains(&id) {
                continue; // already gone (confirmed / swept by another cascade)
            }
            let removed = self
                .pool
                .remove_with_descendants_debiting(&id, max_family_depth, bounds);
            *cost_acc = cost_acc.saturating_add(u128::from(max_tx_cost.max(1)));
            for e in &removed {
                for out in &e.outputs {
                    pool_outputs.remove(out);
                }
                removed_for_actions.push(e.tx_id);
            }
        }
    }

    /// Targeted recheck of a SPECIFIC set of pooled tx ids — Component B's
    /// suspect feed from off-loop mining candidate assembly. The candidate
    /// builder skips a tx whose consensus re-validation fails against the build
    /// snapshot; those ids are forwarded here so a tx that has gone tip-invalid
    /// is evicted THIS block instead of waiting for the next full
    /// `recheck_and_evict` pass — purely a latency win, since the full pass would
    /// catch the same txs on the next tip change.
    ///
    /// Suspects are an ADVISORY hint computed against a possibly-stale build
    /// snapshot, so every id is RE-VALIDATED against the live `tip_ctx` here
    /// (via the shared `Self::recheck_one`): a suspect that is valid at the
    /// current tip is kept; only still-hard-invalid ones are evicted, with the
    /// exact eviction/debit/blacklist semantics of the full pass. Ids no longer
    /// pooled (confirmed/already-evicted) are skipped. Bounded by the same
    /// anti-DoS per-pass cost budget. The caller must gate on fully-synced (as
    /// the `recheck_and_evict` hook does) so a catching-up node doesn't act on a
    /// stale tip. Returns the emitted actions for the caller to route.
    pub fn recheck_ids<V: Validator>(
        &mut self,
        now: std::time::Instant,
        tip_ctx: &admission::TipContext<'_>,
        validator: &V,
        ids: &[TxId],
    ) -> Vec<MempoolAction> {
        let mut actions: Vec<MempoolAction> = Vec::new();
        if ids.is_empty() || self.pool.is_empty() {
            return actions;
        }

        let max_tx_cost = self.config.max_tx_cost;
        let max_family_depth = self.config.max_family_depth;
        // Same misconfig guard as the full pass (see `recheck_and_evict`): a
        // max_tx_cost above the JitCost bound would make every revalidation a
        // zero-cost CostExceeded and mass-evict; refuse to run instead.
        if ergo_primitives::cost::JitCost::from_block_cost(max_tx_cost).is_err() {
            debug!(
                max_tx_cost,
                "mempool suspect recheck skipped: max_tx_cost exceeds the JitCost bound (misconfig)",
            );
            return actions;
        }
        let t0 = std::time::Instant::now();

        let bounds = crate::pool::FamilyBounds::new(
            self.config.max_family_depth,
            self.config.max_family_ops,
            self.config.max_family_update_ms,
        );
        let cost_cap: u128 = u128::from(self.config.mempool_cleanup_cost_mult)
            .saturating_mul(u128::from(tip_ctx.params.max_block_cost));
        let mut pool_outputs = self.pool.output_map();

        let mut cost_acc: u128 = 0;
        let mut rechecked: usize = 0;
        let mut removed_for_actions: Vec<TxId> = Vec::new();
        // The targeted suspect pass (Component B) is eviction-only; it does NOT
        // re-broadcast (that is the full `MempoolAuditor` pass's job), so the
        // passed-id set is collected and discarded.
        let mut passed_ids: Vec<TxId> = Vec::new();

        for id in ids {
            if cost_acc >= cost_cap {
                break; // per-pass budget spent; suspects re-surface on the next build
            }
            if !self.pool.contains(id) {
                continue; // suspect already confirmed / evicted / never pooled
            }
            rechecked += 1;
            cost_acc = cost_acc.saturating_add(u128::from(self.recheck_one(
                *id,
                now,
                tip_ctx,
                validator,
                &mut pool_outputs,
                max_tx_cost,
                max_family_depth,
                bounds,
                &mut removed_for_actions,
                &mut passed_ids,
            )));
        }

        // Same orphan-cascade drain as the full pass (see `recheck_and_evict`).
        let mut dependency_removed = Vec::new();
        self.drain_orphan_evictions(
            max_family_depth,
            bounds,
            max_tx_cost,
            &mut pool_outputs,
            &mut dependency_removed,
            &mut cost_acc,
            cost_cap,
        );

        let evicted = removed_for_actions.len() + dependency_removed.len();
        push_evictions(
            &mut actions,
            removed_for_actions,
            EvictionReason::TipInvalid,
        );
        push_evictions(
            &mut actions,
            dependency_removed,
            EvictionReason::DependencyRemoved,
        );
        emit_tracing_for_pool_actions(&actions, self.observer.as_deref(), self.tip);
        info!(
            event = "mempool_suspect_recheck_completed",
            suspects = ids.len(),
            rechecked,
            evicted,
            pool_size = self.pool.len(),
            duration_ms = t0.elapsed().as_millis() as u64,
            "mempool suspect recheck completed",
        );
        actions
    }

    /// Peer disconnected — drop per-peer budget bookkeeping.
    pub fn on_peer_disconnected(&mut self, peer: &PeerId) {
        self.budgets.forget_peer(peer);
    }

    /// Demote every active tx into the revalidation queue. Used after
    /// a voted-params change at an epoch boundary (or post-reorg)
    /// invalidates prior admission decisions: txs admitted under the
    /// old `(active_params, validation_settings)` may no longer fit
    /// the new limits.
    ///
    /// Drains the active pool, clears cost budgets, and enqueues every
    /// tx with its preserved bytes so the next `tick_revalidation`
    /// re-runs admission against current params. Returns the number of
    /// oldest revalidation entries dropped (pathological case where
    /// the queue can't hold the entire pool).
    pub fn demote_all_for_revalidation(&mut self) -> usize {
        // Snapshot every active tx with its in-pool parent edges, in priority
        // order, then re-emit PARENT-BEFORE-CHILD. The drain
        // (`tick_revalidation`) re-admits in queue order and resolves a child's
        // inputs against its parent's now-pooled output, so the parent must be
        // re-admitted first; the raw weight order can place a high-fee child
        // ahead of its low-fee parent (which would then fail `UnresolvedInput`
        // and be dropped). See `topological_demote_order`.
        let snapshot: Vec<(TxId, Vec<TxId>, std::sync::Arc<[u8]>)> = self
            .pool
            .iter_prioritized()
            .map(|e| (e.tx_id, e.parents_in_pool.clone(), e.bytes.clone()))
            .collect();
        if snapshot.is_empty() {
            return 0;
        }
        let demoted = topological_demote_order(snapshot);
        // Drain the pool. Collect ids first to avoid borrow issues.
        let ids: Vec<TxId> = demoted.iter().map(|d| d.tx_id).collect();
        for id in &ids {
            self.pool.remove(id);
        }
        // Reset cost budgets (mirrors reorg::on_tip_change line 188).
        self.budgets.reset();
        // Enqueue for re-admission, parent-before-child. Truncate from the
        // TAIL when the whole pool exceeds `revalidation_max_depth`: dropping
        // the parent-first prefix (front-drop) would strand orphaned children
        // that then fail `UnresolvedInput` on drain.
        self.revalidation.push_batch_truncating(demoted)
    }

    /// Test-only: access the underlying pool for invariant checks.
    /// `#[doc(hidden)]` hides the symbol from rustdoc; the cfg-gate
    /// removes it from the production crate surface entirely so a
    /// future production caller can't accidentally bypass the
    /// method-level invariants (single-writer admission, anti-DoS
    /// budgeting) by reading raw pool state.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn pool(&self) -> &OrderedPool {
        &self.pool
    }

    /// Test-only: is `bytes` currently suppressed by the unresolved-input
    /// cache? Used to assert the package path lifts that suppression on admit.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn unresolved_contains(&self, bytes: &[u8]) -> bool {
        self.unresolved
            .contains_key(&crate::unresolved::UnresolvedCache::key_of(bytes))
    }

    /// Test-only: mutable pool access. Production code writes through
    /// the method surface above; this is for unit tests that seed
    /// state before exercising a specific transition. The cfg-gate
    /// matches the existing `MockValidator` pattern and forces
    /// non-test callers (e.g., future embedders or `ergo-node`
    /// imports) to either run with `cargo test` or opt into the
    /// `test-support` feature explicitly in `[dev-dependencies]` —
    /// closing the "any caller can skip the 17-step admission
    /// pipeline" hole.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn pool_mut(&mut self) -> &mut OrderedPool {
        &mut self.pool
    }

    pub fn weight_fn(&self) -> &dyn WeightFunction {
        &*self.weight_fn
    }
}

/// Revoke relay of removed txs and report them under `reason`.
fn push_evictions(actions: &mut Vec<MempoolAction>, tx_ids: Vec<TxId>, reason: EvictionReason) {
    if tx_ids.is_empty() {
        return;
    }
    actions.push(MempoolAction::RevokeBroadcast {
        tx_ids: tx_ids.clone(),
    });
    actions.push(MempoolAction::Observe {
        event: ObservedEvent::Evicted { tx_ids, reason },
    });
}

#[cfg(test)]
mod recheck_tests;
#[cfg(test)]
mod staging_tests;

#[cfg(test)]
mod invalidate_tests;
