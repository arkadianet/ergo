//! Candidate validation results remembered across candidate builds.
//!
//! Mempool admission validates scripts against a predicted next-block context
//! (the generator point as miner key, the tip timestamp plus one, no votes). A
//! candidate uses this node's miner key, the wall clock and its own votes. A
//! script that reads those values can pass admission and the node's rechecks
//! while failing every candidate. Without memory each build would validate it
//! again, and the transaction would stay in the pool.
//!
//! [`CandidateFailures`] is owned by the long-lived
//! [`MiningHandle`](crate::handle::MiningHandle) and updated by mempool
//! selection ([`crate::candidate_selection`]). A requested prefix in a build
//! under this node's reward key records only its passes: it validates every
//! requested transaction, and a requested transaction that fails refuses the
//! request. It keeps:
//!
//! - For the current parent and candidate context (everything except the
//!   timestamp): the block cost each transaction is known to need more than.
//!   A transaction that failed validation, or that the local script policy
//!   declined, needs more than any budget; one whose validation was stopped by
//!   the remaining block cost needs more than that remaining cost. Later builds on the same parent skip these without
//!   validating them again. These results do not depend on the candidate
//!   timestamp: a transaction skipped on this parent is validated again at
//!   the next height, under a new timestamp.
//! - Across parents: for each transaction that failed validation, the number
//!   of distinct candidate heights at which it failed since it last passed.
//!   At [`CANDIDATE_FAILURE_EVICTION_HEIGHTS`] the transaction is queued for
//!   eviction from the mempool ([`CandidateFailures::take_evictions`]).
//!
//!   A transaction the local script policy declined counts like a failure:
//!   the node will not include it. It is not reported as a suspect, since it
//!   is valid at the tip.
//!
//!   A transaction stopped by the remaining block cost does not count, with
//!   one exception: a stop the admission cost did not predict, at a remaining
//!   cost of at least the mempool's per-transaction cost limit
//!   ([`CandidateFailures::with_tx_cost_limit`]). That transaction needs more
//!   than the limit under the candidate context, so the mempool would not
//!   admit it if it measured it there. It counts like a failure but is not
//!   reported as a suspect, since it is not invalid at the tip. In production
//!   every cost-limit hit is a stop: the candidate's cost budget is always
//!   below the maximum block cost.
//!
//! Selection tries some remembered transactions after all other work at the
//! next height only (`CandidateFailures::demoted`), so they cannot keep
//! ordinary work out of the first candidate on that parent. Public
//! transactions that depend on one go with it, after it:
//!
//! - A transaction that failed validation, or that the local script policy
//!   declined, at the previous height.
//! - A transaction whose validation stopped at the remaining block cost at the
//!   previous height although its admission cost fit what remained: a stop
//!   the admission cost did not predict. It needs more under the candidate
//!   context than admission measured.
//! - A transaction that did not fit an otherwise empty candidate given the
//!   whole user budget at the previous height (no storage-rent claim or
//!   prioritized transactions took a share): it needs more than any candidate
//!   at that height can give.
//!
//! If the candidate at the next height fills up before reaching it, the
//! height after puts it back in its usual place. A transaction that keeps
//! failing is therefore validated at least every other height and is evicted
//! even when every candidate is full, and one that has become valid is held
//! back for at most one height. A stop the admission cost predicted is
//! remembered for the current parent only.
//!
//! Unavailable inputs and budget exclusions never count towards eviction.
//!
//! Selection also notes when it left transactions for a later build because
//! its budget for failed validations or for predicted cost stops was spent
//! ([`CandidateFailures::take_left_work`]); the engine then asks for
//! another build on the same parent, which skips the remembered results and
//! reaches further down the order. A build that could remember none of its new
//! results (the per-parent memory is full) does not ask: the next build would
//! validate the same transactions again.
//!
//! The engine reports the transactions that failed in a build as suspects
//! whatever happens to the build ([`CandidateFailures::take_build_failures`]),
//! since later builds on the parent skip them. A transaction queued for
//! eviction that passes a later build, in mempool selection or as a requested
//! transaction, is withdrawn from the shared
//! [`CandidateEvictionQueue`] at the moment it passes
//! ([`CandidateFailures::watch_eviction_queue`]). The node evicts under the
//! queue's lock ([`CandidateEvictionQueue::evict_with`]), so a pass either
//! withdraws the id before the eviction or comes after it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use ergo_primitives::digest::Digest32;
use ergo_ser::pre_header::PreHeaderVotes;
use ergo_validation::TransactionContext;

/// Distinct candidate heights at which a transaction must fail validation,
/// with no pass in between, before it is evicted from the mempool. One height
/// is not enough: a retarget or voting-epoch boundary changes `nBits`, the
/// block version and the parameters for a single height.
pub const CANDIDATE_FAILURE_EVICTION_HEIGHTS: u32 = 3;

/// Upper bound on the transactions each part of the memory holds. Beyond it
/// new results are not remembered; those transactions are validated again in
/// later builds, still within the per-build budget for failed validations.
pub const MAX_REMEMBERED_TRANSACTIONS: usize = 4096;

/// A failure count with no new failure for this many heights is dropped, so
/// transactions that left the pool do not stay remembered. It is well above
/// the two heights between failures of a transaction that keeps failing while
/// every candidate is full. A record kept only for a cost stop is dropped once
/// the height after the stop has passed.
const FAILURE_EXPIRY_HEIGHTS: u32 = 2 * CANDIDATE_FAILURE_EVICTION_HEIGHTS;

/// Remembered cost of a transaction that failed validation: no budget fits it.
const FAILED: u64 = u64::MAX;

/// Remembered cost of a transaction the local script policy declined: no
/// budget fits it either. Below [`FAILED`], so a failure still wins; a block
/// cost budget never comes near it.
const DECLINED: u64 = u64::MAX - 1;

/// What a remembered transaction needs on the current parent and context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Remembered {
    /// It failed validation: skip it.
    Failed,
    /// The local script policy declined it: skip it.
    Declined,
    /// Validation stopped at this remaining block cost: skip it while the
    /// remaining cost is no larger.
    NeedsMoreThan(u64),
}

/// The candidate context apart from the timestamp, which moves every build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ContextKey {
    parent_id: [u8; 32],
    height: u32,
    miner_pubkey: [u8; 33],
    pre_header_version: u8,
    activated_script_version: u8,
    n_bits: u64,
    votes: PreHeaderVotes,
}

impl ContextKey {
    fn of(ctx: &TransactionContext) -> Self {
        Self {
            parent_id: ctx.pre_header_parent_id,
            height: ctx.height,
            miner_pubkey: ctx.miner_pubkey,
            pre_header_version: ctx.pre_header_version,
            activated_script_version: ctx.activated_script_version,
            n_bits: ctx.pre_header_n_bits,
            votes: ctx.pre_header_votes,
        }
    }
}

/// How selection's validation of a transaction was stopped by the remaining
/// block cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CostStop {
    /// The admission cost already exceeded the remaining cost, or the
    /// transaction passed and only the collection of its fee did not fit.
    Predicted,
    /// Predicted, in an otherwise empty candidate given the whole user budget:
    /// no candidate at this height can give it more.
    Oversize,
    /// The admission cost fit the remaining cost: a stop the admission cost
    /// did not predict.
    Unpredicted,
}

#[derive(Debug, Clone, Copy)]
struct FailureRecord {
    /// Distinct candidate heights with a counted failure since the last pass.
    failures: u32,
    /// Latest height with a counted failure; 0 when there was none.
    last_failure: u32,
    /// Latest height with a cost stop that puts it after other work at the
    /// next height (see the module docs); 0 when there was none.
    last_stop: u32,
}

impl FailureRecord {
    /// Drop what no longer matters at `height`: a failure count past the
    /// expiry window, and a stop older than the previous height. Each part
    /// expires on its own, so a recent stop does not keep an expired count.
    /// Returns whether anything is left.
    fn expire(&mut self, height: u32) -> bool {
        if self.last_failure != 0
            && self.last_failure.saturating_add(FAILURE_EXPIRY_HEIGHTS) < height
        {
            self.failures = 0;
            self.last_failure = 0;
        }
        if self.last_stop != 0 && self.last_stop.saturating_add(1) < height {
            self.last_stop = 0;
        }
        self.last_failure != 0 || self.last_stop != 0
    }

    /// Whether selection at `height` tries the transaction after all other
    /// work: a counted failure or a demoting stop at the previous height. See
    /// the module docs. Candidate heights start at 1, so 0 never matches.
    fn demoted_at(&self, height: u32) -> bool {
        (self.last_failure != 0 && self.last_failure.saturating_add(1) == height)
            || (self.last_stop != 0 && self.last_stop.saturating_add(1) == height)
    }
}

/// Validation results kept across candidate builds. See the module docs.
#[derive(Debug, Default)]
pub struct CandidateFailures {
    context: Option<ContextKey>,
    /// Candidate height of the latest build.
    height: u32,
    /// Current parent and context only.
    current: HashMap<Digest32, u64>,
    /// Across parents.
    records: HashMap<Digest32, FailureRecord>,
    /// Transactions that reached the eviction count, not yet taken.
    evictions: Vec<Digest32>,
    /// The latest selection left transactions for a later build.
    left_work: bool,
    /// The latest selection had a result the per-parent memory had no room
    /// for.
    unremembered: bool,
    /// The latest selection kept a new result in the per-parent memory.
    remembered_new: bool,
    /// Ids that failed validation in the latest build, not yet taken.
    build_failures: Vec<Digest32>,
    /// Ids waiting in the eviction queue as the latest build began. Only a
    /// build adds to the queue, after selection, so a pass needs the queue's
    /// lock only for these.
    queued_evictions: HashSet<Digest32>,
    /// The handle's eviction queue, for passes to withdraw from.
    eviction_queue: Option<CandidateEvictionQueue>,
    /// The mempool's per-transaction cost limit, when known (see the module
    /// docs). Kept when the memory starts over.
    tx_cost_limit: Option<u64>,
}

impl CandidateFailures {
    /// An empty memory that counts a stop the admission cost did not predict
    /// towards eviction when it comes at a remaining cost of at least
    /// `tx_cost_limit`, the mempool's per-transaction cost limit.
    pub fn with_tx_cost_limit(tx_cost_limit: u64) -> Self {
        Self {
            tx_cost_limit: Some(tx_cost_limit),
            ..Self::default()
        }
    }

    /// The mempool's per-transaction cost limit this memory uses, if any.
    pub fn tx_cost_limit(&self) -> Option<u64> {
        self.tx_cost_limit
    }

    /// Forget every result and queued eviction, keeping the cost limit.
    pub fn reset(&mut self) {
        *self = Self {
            tx_cost_limit: self.tx_cost_limit,
            ..Self::default()
        };
    }

    /// Prepare for a build under `ctx`. A new parent or context forgets the
    /// per-parent results; a new height also drops stale failure counts. A
    /// lower height (a switch to a shorter chain) starts over, keeping only
    /// the queued evictions.
    pub(crate) fn begin(&mut self, ctx: &TransactionContext) {
        self.left_work = false;
        self.unremembered = false;
        self.remembered_new = false;
        self.build_failures.clear();
        if ctx.height < self.height {
            self.current.clear();
            self.records.clear();
            self.context = None;
        }
        if ctx.height != self.height {
            self.height = ctx.height;
            let height = self.height;
            self.records.retain(|_, r| r.expire(height));
        }
        let key = ContextKey::of(ctx);
        if self.context != Some(key) {
            self.current.clear();
            self.context = Some(key);
        }
    }

    /// True when nothing is remembered for the current parent and context.
    pub(crate) fn current_is_empty(&self) -> bool {
        self.current.is_empty()
    }

    /// True when the per-parent memory has no room for another transaction.
    pub(crate) fn current_is_full(&self) -> bool {
        self.current.len() >= MAX_REMEMBERED_TRANSACTIONS
    }

    /// When the per-parent memory is full, forget the results of transactions
    /// `keep` rejects (those no longer in the pool), making room for new ones.
    pub(crate) fn make_room(&mut self, keep: impl Fn(&Digest32) -> bool) {
        if self.current_is_full() {
            self.current.retain(|id, _| keep(id));
        }
    }

    /// What `tx_id` is known to need on the current parent and context.
    pub(crate) fn remembered(&self, tx_id: &Digest32) -> Option<Remembered> {
        self.current.get(tx_id).map(|&cost| match cost {
            FAILED => Remembered::Failed,
            DECLINED => Remembered::Declined,
            cost => Remembered::NeedsMoreThan(cost),
        })
    }

    /// True when some transaction goes after all other work at this height.
    pub(crate) fn has_demoted(&self) -> bool {
        let height = self.height;
        self.records.values().any(|r| r.demoted_at(height))
    }

    /// Whether selection at this height tries `tx_id` after all other work:
    /// it failed validation, or had a cost stop that puts it last, at the
    /// previous height (see the module docs).
    pub(crate) fn demoted(&self, tx_id: &Digest32) -> bool {
        self.records
            .get(tx_id)
            .is_some_and(|r| r.demoted_at(self.height))
    }

    /// `tx_id` failed consensus validation under the current context.
    pub(crate) fn record_failure(&mut self, tx_id: Digest32) {
        self.remember(tx_id, FAILED);
        self.count_failure(tx_id);
        if self.build_failures.len() < MAX_REMEMBERED_TRANSACTIONS {
            self.build_failures.push(tx_id);
        }
    }

    /// The local script policy declined `tx_id` under the current context.
    /// Later builds on this parent skip it. It counts towards eviction like a
    /// failure, since the node will not include it, but is not reported as a
    /// suspect: it is valid at the tip.
    pub(crate) fn record_policy_decline(&mut self, tx_id: Digest32) {
        self.remember(tx_id, DECLINED);
        self.count_failure(tx_id);
    }

    /// Count a failure of `tx_id` at the current height, at most once per
    /// height, and queue its eviction at the eviction count.
    fn count_failure(&mut self, tx_id: Digest32) {
        let height = self.height;
        let room = self.records.len() < MAX_REMEMBERED_TRANSACTIONS;
        let failures = match self.records.get_mut(&tx_id) {
            Some(record) => {
                if record.last_failure < height {
                    record.failures += 1;
                    record.last_failure = height;
                }
                record.failures
            }
            None if room => {
                self.records.insert(
                    tx_id,
                    FailureRecord {
                        failures: 1,
                        last_failure: height,
                        last_stop: 0,
                    },
                );
                1
            }
            None => return,
        };
        if failures >= CANDIDATE_FAILURE_EVICTION_HEIGHTS {
            self.records.remove(&tx_id);
            if !self.evictions.contains(&tx_id)
                && self.evictions.len() < MAX_REMEMBERED_TRANSACTIONS
            {
                self.evictions.push(tx_id);
            }
        }
    }

    /// Validation of `tx_id` was stopped by the `remaining` block cost. Later
    /// builds on this parent skip it while no more cost remains. A stop the
    /// admission cost did not predict, at a remaining cost of at least the
    /// mempool's per-transaction cost limit, counts towards eviction like a
    /// failure; any other such stop, and an oversize one, puts it after other
    /// work at the next height.
    pub(crate) fn record_cost_stop(&mut self, tx_id: Digest32, remaining: u64, stop: CostStop) {
        self.remember(tx_id, remaining);
        if stop == CostStop::Predicted {
            return;
        }
        if stop == CostStop::Unpredicted
            && self.tx_cost_limit.is_some_and(|limit| remaining >= limit)
        {
            self.count_failure(tx_id);
            return;
        }
        let height = self.height;
        if let Some(record) = self.records.get_mut(&tx_id) {
            // A stop at the demoted place, after all other work, does not
            // demote it again: the next height tries it at its usual place.
            if !record.demoted_at(height) {
                record.last_stop = height;
            }
        } else if self.records.len() < MAX_REMEMBERED_TRANSACTIONS {
            self.records.insert(
                tx_id,
                FailureRecord {
                    failures: 0,
                    last_failure: 0,
                    last_stop: height,
                },
            );
        }
    }

    /// The current selection left transactions for a later build because its
    /// budget for failed validations or for predicted cost stops was spent.
    pub(crate) fn note_left_work(&mut self) {
        self.left_work = true;
    }

    /// Whether the latest selection left transactions for a later build that
    /// the next build on the same parent can reach, clearing the note so a
    /// build that does not reach selection does not report it again. The
    /// next build skips the results remembered so far, so it reaches further
    /// down the order. When the per-parent memory had room for none of the
    /// selection's new results, the next build would validate the same
    /// transactions again and spend its budget the same way, so this returns
    /// false. One kept result is enough: the next build skips it and reaches
    /// further.
    pub fn take_left_work(&mut self) -> bool {
        std::mem::take(&mut self.left_work) && (!self.unremembered || self.remembered_new)
    }

    /// `tx_id` passed validation under the current context. A pass withdraws
    /// an eviction still waiting in the watched queue at once (see
    /// [`Self::watch_eviction_queue`]).
    pub(crate) fn record_pass(&mut self, tx_id: &Digest32) {
        if !self.records.is_empty() {
            self.records.remove(tx_id);
        }
        if !self.current.is_empty() {
            self.current.remove(tx_id);
        }
        if !self.queued_evictions.is_empty() && self.queued_evictions.remove(tx_id) {
            if let Some(queue) = &self.eviction_queue {
                queue.withdraw(std::slice::from_ref(tx_id));
            }
        }
    }

    /// Take the transactions that reached [`CANDIDATE_FAILURE_EVICTION_HEIGHTS`].
    pub fn take_evictions(&mut self) -> Vec<Digest32> {
        std::mem::take(&mut self.evictions)
    }

    /// Take the transactions that failed validation in the latest build. Later
    /// builds on the same parent skip them, so the engine reports them as
    /// suspects whatever happens to the build.
    pub fn take_build_failures(&mut self) -> Vec<Digest32> {
        std::mem::take(&mut self.build_failures)
    }

    /// Watch the handle's eviction queue for a build: a pass in the build
    /// removes the id from `queue` at once, so a drain that runs while the
    /// build is still going does not evict it.
    pub fn watch_eviction_queue(&mut self, queue: CandidateEvictionQueue) {
        self.queued_evictions.clear();
        self.queued_evictions.extend(queue.snapshot());
        self.eviction_queue = Some(queue);
    }

    fn remember(&mut self, tx_id: Digest32, cost: u64) {
        if let Some(known) = self.current.get_mut(&tx_id) {
            if cost > *known {
                *known = cost;
                self.remembered_new = true;
            }
        } else if self.current.len() < MAX_REMEMBERED_TRANSACTIONS {
            self.current.insert(tx_id, cost);
            self.remembered_new = true;
        } else {
            self.unremembered = true;
        }
    }
}

/// Ids to evict from the mempool after failing candidate validation at
/// [`CANDIDATE_FAILURE_EVICTION_HEIGHTS`] heights, shared by the build worker
/// and the node's action loop. Bounded and without duplicates. A pass in a
/// build withdraws its id under the same lock the node evicts under
/// ([`Self::evict_with`]), so the node never evicts an id that passed before
/// the eviction. A poisoned lock reads as an empty queue: the queue is an
/// eviction signal, never consensus state.
#[derive(Debug, Clone, Default)]
pub struct CandidateEvictionQueue(Arc<Mutex<Vec<Digest32>>>);

impl CandidateEvictionQueue {
    /// Add `ids`, skipping those already queued, up to
    /// [`MAX_REMEMBERED_TRANSACTIONS`].
    pub fn queue(&self, ids: Vec<Digest32>) {
        if ids.is_empty() {
            return;
        }
        if let Ok(mut slot) = self.0.lock() {
            for id in ids {
                if slot.len() >= MAX_REMEMBERED_TRANSACTIONS {
                    break;
                }
                if !slot.contains(&id) {
                    slot.push(id);
                }
            }
        }
    }

    /// The ids waiting in the queue.
    pub fn snapshot(&self) -> Vec<Digest32> {
        match self.0.lock() {
            Ok(slot) => slot.clone(),
            Err(_) => Vec::new(),
        }
    }

    /// Remove `ids`: they passed candidate validation after their eviction was
    /// queued. Ids already taken are not affected.
    pub fn withdraw(&self, ids: &[Digest32]) {
        // Up to this many ids are looked up by a scan; more go into a set.
        const SCANNED_IDS: usize = 8;
        if ids.is_empty() {
            return;
        }
        let Ok(mut slot) = self.0.lock() else {
            return;
        };
        if ids.len() <= SCANNED_IDS {
            slot.retain(|id| !ids.contains(id));
        } else {
            let ids: HashSet<&Digest32> = ids.iter().collect();
            slot.retain(|id| !ids.contains(id));
        }
    }

    /// Take every queued id.
    pub fn take(&self) -> Vec<Digest32> {
        match self.0.lock() {
            Ok(mut slot) => std::mem::take(&mut *slot),
            Err(_) => Vec::new(),
        }
    }

    /// Take every queued id and run `evict` on them while holding the queue's
    /// lock, so a pass recorded during a build cannot fall between taking an
    /// id and evicting it. `None` when the queue is empty. `evict` must not
    /// use the queue or the handle's validation memory.
    pub fn evict_with<R>(&self, evict: impl FnOnce(&[Digest32]) -> R) -> Option<R> {
        let mut slot = self.0.lock().ok()?;
        if slot.is_empty() {
            return None;
        }
        let ids = std::mem::take(&mut *slot);
        Some(evict(&ids))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(height: u32, parent: u8) -> TransactionContext {
        TransactionContext {
            height,
            miner_pubkey: [2u8; 33],
            pre_header_timestamp: 0,
            activated_script_version: 2,
            pre_header_version: 3,
            pre_header_parent_id: [parent; 32],
            pre_header_n_bits: 0,
            pre_header_votes: [0u8; 3].into(),
        }
    }

    fn id(byte: u8) -> Digest32 {
        Digest32::from_bytes([byte; 32])
    }

    #[test]
    fn failures_on_distinct_heights_queue_one_eviction() {
        let mut memory = CandidateFailures::default();
        for height in 10..10 + CANDIDATE_FAILURE_EVICTION_HEIGHTS {
            assert!(memory.take_evictions().is_empty(), "height {height}");
            memory.begin(&ctx(height, height as u8));
            memory.record_failure(id(1));
            // A second build on the same parent does not count again.
            memory.record_failure(id(1));
        }
        assert_eq!(memory.take_evictions(), vec![id(1)]);
        assert!(memory.take_evictions().is_empty());
        assert!(!memory.demoted(&id(1)));
    }

    #[test]
    fn policy_declines_count_towards_eviction_without_suspects() {
        let mut memory = CandidateFailures::default();
        for height in 10..10 + CANDIDATE_FAILURE_EVICTION_HEIGHTS {
            assert!(memory.take_evictions().is_empty(), "height {height}");
            memory.begin(&ctx(height, height as u8));
            if height > 10 {
                assert!(memory.demoted(&id(1)), "tried last after a decline");
            }
            memory.record_policy_decline(id(1));
            assert_eq!(memory.remembered(&id(1)), Some(Remembered::Declined));
            assert!(memory.take_build_failures().is_empty(), "not a suspect");
        }
        assert_eq!(memory.take_evictions(), vec![id(1)]);

        // A failure on the same parent still wins over a decline.
        memory.begin(&ctx(20, 20));
        memory.record_policy_decline(id(2));
        memory.record_failure(id(2));
        assert_eq!(memory.remembered(&id(2)), Some(Remembered::Failed));
        assert_eq!(memory.take_build_failures(), vec![id(2)]);
    }

    #[test]
    fn a_sibling_parent_at_the_same_height_does_not_count_again() {
        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 1));
        memory.record_failure(id(1));
        memory.begin(&ctx(10, 2));
        assert_eq!(memory.remembered(&id(1)), None, "new parent, new results");
        memory.record_failure(id(1));
        memory.begin(&ctx(11, 3));
        memory.record_failure(id(1));
        assert!(memory.take_evictions().is_empty());
    }

    #[test]
    fn a_pass_resets_the_failure_count() {
        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 1));
        memory.record_failure(id(1));
        memory.begin(&ctx(11, 2));
        memory.record_failure(id(1));
        memory.begin(&ctx(12, 3));
        memory.record_pass(&id(1));
        memory.begin(&ctx(13, 4));
        memory.record_failure(id(1));
        memory.begin(&ctx(14, 5));
        memory.record_failure(id(1));
        assert!(memory.take_evictions().is_empty());
    }

    #[test]
    fn cost_stops_below_the_tx_cost_limit_never_count_towards_eviction() {
        for mut memory in [
            CandidateFailures::default(),
            CandidateFailures::with_tx_cost_limit(1_001),
        ] {
            for height in 10..20 {
                memory.begin(&ctx(height, height as u8));
                memory.record_cost_stop(id(1), 1_000, CostStop::Unpredicted);
                assert_eq!(
                    memory.remembered(&id(1)),
                    Some(Remembered::NeedsMoreThan(1_000))
                );
            }
            assert!(memory.take_evictions().is_empty());
            // The stop at 19 came at the demoted place, so 20 tries it at its
            // usual place; stopped there, it goes last at the next height.
            memory.begin(&ctx(20, 20));
            assert!(!memory.demoted(&id(1)));
            memory.record_cost_stop(id(1), 1_000, CostStop::Unpredicted);
            memory.begin(&ctx(21, 21));
            assert!(memory.demoted(&id(1)), "it goes last at the next height");
        }
    }

    #[test]
    fn an_unpredicted_stop_at_the_tx_cost_limit_counts_towards_eviction() {
        let mut memory = CandidateFailures::with_tx_cost_limit(1_000);
        for height in 10..10 + CANDIDATE_FAILURE_EVICTION_HEIGHTS {
            assert!(memory.take_evictions().is_empty(), "height {height}");
            memory.begin(&ctx(height, height as u8));
            memory.record_cost_stop(id(1), 1_000, CostStop::Unpredicted);
            // A second build on the same parent with more cost left does not
            // count again.
            memory.record_cost_stop(id(1), 2_000, CostStop::Unpredicted);
            assert_eq!(
                memory.remembered(&id(1)),
                Some(Remembered::NeedsMoreThan(2_000)),
                "a cost decision, not a failure"
            );
            // Stops the admission cost predicted never count.
            memory.record_cost_stop(id(2), 5_000, CostStop::Predicted);
            memory.record_cost_stop(id(3), 5_000, CostStop::Oversize);
        }
        assert_eq!(memory.take_evictions(), vec![id(1)]);

        // Starting over keeps the limit.
        memory.record_cost_stop(id(4), 1_000, CostStop::Unpredicted);
        memory.reset();
        assert_eq!(memory.remembered(&id(4)), None);
        for height in 20..20 + CANDIDATE_FAILURE_EVICTION_HEIGHTS {
            memory.begin(&ctx(height, height as u8));
            memory.record_cost_stop(id(4), 1_000, CostStop::Unpredicted);
        }
        assert_eq!(memory.take_evictions(), vec![id(4)]);
    }

    #[test]
    fn another_miner_key_on_the_same_parent_forgets_per_parent_results() {
        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 1));
        memory.record_failure(id(1));
        let mut other = ctx(10, 1);
        other.miner_pubkey = [3u8; 33];
        memory.begin(&other);
        assert_eq!(memory.remembered(&id(1)), None);
    }

    #[test]
    fn stale_failure_counts_expire_and_memory_stays_bounded() {
        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 1));
        memory.record_failure(id(1));
        memory.record_cost_stop(id(2), 1_000, CostStop::Unpredicted);
        memory.begin(&ctx(11, 2));
        assert_eq!(memory.records.len(), 2);
        // A stop matters for the next height only.
        memory.begin(&ctx(12, 3));
        assert_eq!(memory.records.len(), 1);
        assert!(!memory.demoted(&id(2)));
        memory.begin(&ctx(10 + FAILURE_EXPIRY_HEIGHTS, 4));
        assert_eq!(memory.records.len(), 1, "kept through the expiry window");
        memory.begin(&ctx(11 + FAILURE_EXPIRY_HEIGHTS, 5));
        assert!(memory.records.is_empty());

        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 1));
        for n in 0..MAX_REMEMBERED_TRANSACTIONS as u32 + 10 {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&n.to_be_bytes());
            memory.record_failure(Digest32::from_bytes(bytes));
        }
        assert_eq!(memory.current.len(), MAX_REMEMBERED_TRANSACTIONS);
        assert_eq!(memory.records.len(), MAX_REMEMBERED_TRANSACTIONS);
    }

    #[test]
    fn a_failure_goes_last_at_the_next_height_only() {
        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 1));
        memory.record_failure(id(1));
        assert!(!memory.has_demoted(), "not at the height where it failed");
        memory.begin(&ctx(10, 2));
        assert!(!memory.demoted(&id(1)), "nor on a sibling parent");
        memory.begin(&ctx(11, 3));
        assert!(memory.has_demoted());
        assert!(memory.demoted(&id(1)));
        // The candidate filled up before reaching it: back in its usual
        // place at the following height, where it is validated again.
        memory.begin(&ctx(12, 4));
        assert!(!memory.has_demoted());
        assert!(!memory.demoted(&id(1)));
    }

    #[test]
    fn a_stop_at_the_demoted_place_does_not_demote_again() {
        // A stop the admission cost did not predict, below the mempool's
        // per-transaction limit: it goes last at the next height. Stopped
        // there again, after all other work, it is back in its usual place at
        // the height after.
        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 1));
        memory.record_cost_stop(id(1), 1_000, CostStop::Unpredicted);
        memory.begin(&ctx(11, 2));
        assert!(memory.demoted(&id(1)));
        memory.record_cost_stop(id(1), 1_000, CostStop::Unpredicted);
        memory.begin(&ctx(12, 3));
        assert!(!memory.demoted(&id(1)));
        // Stopped again at its usual place: last at the next height once more.
        memory.record_cost_stop(id(1), 1_000, CostStop::Unpredicted);
        memory.begin(&ctx(13, 4));
        assert!(memory.demoted(&id(1)));
        assert!(
            memory.take_evictions().is_empty(),
            "stops below the limit never count"
        );
    }

    #[test]
    fn a_transaction_failing_every_other_height_is_still_evicted() {
        // Every candidate is full: the failure is validated at its usual
        // place, demoted at the next height and not reached there.
        let mut memory = CandidateFailures::default();
        let mut height = 10;
        for _ in 1..CANDIDATE_FAILURE_EVICTION_HEIGHTS {
            memory.begin(&ctx(height, height as u8));
            assert!(!memory.demoted(&id(1)));
            memory.record_failure(id(1));
            memory.begin(&ctx(height + 1, height as u8 + 1));
            assert!(memory.demoted(&id(1)));
            height += 2;
        }
        assert!(memory.take_evictions().is_empty());
        memory.begin(&ctx(height, height as u8));
        assert!(!memory.demoted(&id(1)));
        memory.record_failure(id(1));
        assert_eq!(memory.take_evictions(), vec![id(1)]);
    }

    #[test]
    fn a_stop_goes_last_at_the_next_height_only() {
        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 1));
        memory.record_cost_stop(id(1), 1_000, CostStop::Unpredicted);
        memory.record_cost_stop(id(2), 1_000, CostStop::Oversize);
        // A stop its admission cost predicted is only a per-parent result.
        memory.record_cost_stop(id(3), 1_000, CostStop::Predicted);
        assert!(!memory.demoted(&id(1)), "not at the height of the stop");
        memory.begin(&ctx(11, 2));
        assert!(memory.demoted(&id(1)));
        assert!(memory.demoted(&id(2)));
        assert!(!memory.demoted(&id(3)));
        // Not reached at that height: back in its usual place after it.
        memory.begin(&ctx(12, 3));
        assert!(!memory.has_demoted());
        // Stopped again there: last at the following height.
        memory.record_cost_stop(id(1), 1_000, CostStop::Unpredicted);
        memory.begin(&ctx(13, 4));
        assert!(memory.demoted(&id(1)));
        assert!(memory.take_evictions().is_empty());
    }

    #[test]
    fn a_stop_does_not_keep_an_expired_failure_count() {
        // The failure at 10 is out of the window at 17. The stop at 16 keeps
        // the transaction last at 17, but not the failure count: the
        // failures at 17 and 18 are the only two in the window.
        assert_eq!(FAILURE_EXPIRY_HEIGHTS, 6);
        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 10));
        memory.record_failure(id(1));
        memory.begin(&ctx(16, 16));
        memory.record_cost_stop(id(1), 1_000, CostStop::Unpredicted);
        memory.begin(&ctx(17, 17));
        assert!(memory.demoted(&id(1)), "the stop at 16 still demotes it");
        memory.record_failure(id(1));
        memory.begin(&ctx(18, 18));
        memory.record_failure(id(1));
        assert!(memory.take_evictions().is_empty());
        memory.begin(&ctx(19, 19));
        memory.record_failure(id(1));
        assert_eq!(memory.take_evictions(), vec![id(1)]);
    }

    fn many_ids(count: usize, tag: u8) -> Vec<Digest32> {
        (0..count as u32)
            .map(|n| {
                let mut bytes = [tag; 32];
                bytes[..4].copy_from_slice(&n.to_be_bytes());
                Digest32::from_bytes(bytes)
            })
            .collect()
    }

    #[test]
    fn a_full_per_parent_memory_does_not_note_left_work() {
        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 1));
        let absent = many_ids(MAX_REMEMBERED_TRANSACTIONS, 0xAA);
        for id in &absent {
            memory.record_failure(*id);
        }
        // A later build on the parent has a result the full memory cannot
        // keep, and no other new one: the next build would validate it again,
        // so asking for one makes no progress.
        memory.begin(&ctx(10, 1));
        memory.record_failure(id(1));
        assert_eq!(memory.remembered(&id(1)), None);
        memory.note_left_work();
        assert!(!memory.take_left_work());

        // The next build on this parent drops the results of transactions no
        // longer in the pool, so its results are kept and the note counts.
        memory.begin(&ctx(10, 1));
        memory.make_room(|tx_id| *tx_id == id(1) || *tx_id == id(2));
        assert!(memory.current.is_empty());
        memory.record_failure(id(1));
        memory.record_cost_stop(id(2), 1_000, CostStop::Predicted);
        memory.note_left_work();
        assert!(memory.take_left_work());
        // Below the bound, nothing is dropped.
        memory.make_room(|_| false);
        assert_eq!(memory.current.len(), 2);
    }

    #[test]
    fn a_selection_that_kept_some_new_results_notes_left_work() {
        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 1));
        for id in many_ids(MAX_REMEMBERED_TRANSACTIONS - 2, 0xAA) {
            memory.record_failure(id);
        }
        memory.record_cost_stop(id(3), 1_000, CostStop::Predicted);
        // One place is left. The memory keeps this build's first new result
        // and has no room for the second; the next build skips the first, so
        // it reaches further.
        memory.begin(&ctx(10, 1));
        memory.record_failure(id(1));
        memory.record_failure(id(2));
        assert_eq!(memory.remembered(&id(1)), Some(Remembered::Failed));
        assert_eq!(memory.remembered(&id(2)), None);
        memory.note_left_work();
        assert!(memory.take_left_work());

        // A stop at a larger remaining cost raises a kept result, which the
        // next build at that remaining cost skips.
        memory.begin(&ctx(10, 1));
        memory.record_cost_stop(id(3), 2_000, CostStop::Predicted);
        memory.record_failure(id(2));
        assert_eq!(
            memory.remembered(&id(3)),
            Some(Remembered::NeedsMoreThan(2_000))
        );
        memory.note_left_work();
        assert!(memory.take_left_work());
    }

    #[test]
    fn build_failures_are_taken_per_build() {
        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 1));
        memory.record_failure(id(1));
        memory.record_cost_stop(id(2), 1_000, CostStop::Unpredicted);
        memory.record_failure(id(3));
        assert_eq!(memory.take_build_failures(), vec![id(1), id(3)]);
        assert!(memory.take_build_failures().is_empty());
        memory.record_failure(id(4));
        memory.begin(&ctx(10, 1));
        assert!(memory.take_build_failures().is_empty(), "a new build");
    }

    #[test]
    fn a_pass_withdraws_a_queued_eviction_at_once() {
        let queue = CandidateEvictionQueue::default();
        queue.queue(vec![id(1), id(2)]);
        let mut memory = CandidateFailures::default();
        memory.watch_eviction_queue(queue.clone());
        memory.begin(&ctx(10, 1));
        memory.record_pass(&id(1));
        // Withdrawn while the build is still going: a drain now skips it.
        assert_eq!(queue.snapshot(), vec![id(2)]);
        memory.record_pass(&id(1));
        memory.record_pass(&id(3));
        memory.record_failure(id(2));
        assert_eq!(queue.evict_with(<[Digest32]>::to_vec), Some(vec![id(2)]));
        assert_eq!(queue.evict_with(<[Digest32]>::to_vec), None);
        // The next build starts from the queue as it is then.
        queue.queue(vec![id(3)]);
        memory.watch_eviction_queue(queue.clone());
        memory.record_pass(&id(2));
        memory.record_pass(&id(3));
        assert!(queue.take().is_empty());
    }

    #[test]
    fn a_pass_during_an_eviction_waits_for_it() {
        let queue = CandidateEvictionQueue::default();
        queue.queue(vec![id(1)]);
        let mut memory = CandidateFailures::default();
        memory.watch_eviction_queue(queue.clone());
        let (taken_tx, taken_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let node = {
            let queue = queue.clone();
            std::thread::spawn(move || {
                queue.evict_with(|ids| {
                    taken_tx.send(()).unwrap();
                    go_rx.recv().unwrap();
                    ids.to_vec()
                })
            })
        };
        taken_rx.recv().unwrap();
        let build = std::thread::spawn(move || {
            memory.record_pass(&id(1));
            memory
        });
        // The pass blocks on the queue's lock until the eviction is done.
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(!build.is_finished());
        go_tx.send(()).unwrap();
        assert_eq!(node.join().unwrap(), Some(vec![id(1)]));
        build.join().unwrap();
        assert!(queue.snapshot().is_empty());
    }

    #[test]
    fn left_work_is_noted_per_selection() {
        let mut memory = CandidateFailures::default();
        memory.begin(&ctx(10, 1));
        assert!(!memory.take_left_work());
        memory.note_left_work();
        assert!(memory.take_left_work());
        assert!(!memory.take_left_work(), "taken once");
        // The next build on the same parent starts without it.
        memory.note_left_work();
        memory.begin(&ctx(10, 1));
        assert!(!memory.take_left_work());
    }
}
