//! Node-local limits on script evaluation, applied on top of consensus.
//!
//! Mempool admission, block assembly and signing evaluate scripts inside a
//! [`ScriptPolicyScope::local`] scope, so the node declines to relay, include
//! or sign a transaction over the limits of [`LocalScriptPolicy`]. Ordinary
//! scripts stay far below them. A transaction declined by policy can still be
//! valid in a block, and the node accepts such blocks.
//!
//! Work is counted, not timed, so the same script gets the same answer on
//! every machine: the evaluator reports what it is about to compare, copy or
//! hash, also inside one long operation. Memory is what the evaluator's own
//! collections, tuples and options hold, and what the compound propositions it
//! has built take; the count needs no help from the allocator and is the same
//! with any of them.
//!
//! The scope is per thread. Block validation evaluates every transaction
//! inside [`ScriptPolicyScope::consensus`], so a local policy entered further
//! up the same thread never applies to consensus evaluation.

use std::cell::Cell;

use ergo_ser::sigma_value::MAX_SIGMA_TREE_DEPTH;

use crate::avl::MAX_SCRIPT_AVL_PROOF_HEIGHT;

/// Tallest tree an AVL+ digest can describe: it records the height in one
/// byte.
const MAX_DIGEST_TREE_HEIGHT: usize = u8::MAX as usize;

/// Limits a node applies to its own relay, block assembly and signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalScriptPolicy {
    /// Deepest proposition a script may build while it runs. Consensus fails a
    /// proposition deeper than [`MAX_SIGMA_TREE_DEPTH`] whatever the policy;
    /// at the same bound, the policy only makes it a decline.
    pub max_sigma_tree_depth: usize,
    /// Deepest evaluation: one level for every expression inside another and
    /// for every function body a call runs.
    pub max_eval_depth: usize,
    /// Tallest AVL+ proof tree a script may verify. Values above
    /// [`MAX_SCRIPT_AVL_PROOF_HEIGHT`] have no effect: consensus fails taller
    /// proofs.
    pub max_avl_proof_height: usize,
    /// Largest total size of the types of a script's nodes, each written out
    /// in full at every place it occurs.
    pub max_written_types: u64,
    /// Most work the scripts evaluated in one scope may do, in units of roughly
    /// 10 nanoseconds. Only a rough measure of time: the cost limit applies as
    /// well. A scope covers one transaction.
    pub max_work: u64,
    /// Most bytes the values of the evaluation may hold at one time.
    pub max_live_bytes: usize,
}

impl LocalScriptPolicy {
    /// The node's policy: no proposition deeper than a parsed one can be, no
    /// evaluation deeper than a parsed expression can be, no AVL proof taller
    /// than a digest can describe, about two seconds of work and 256 MiB of
    /// values for one transaction.
    pub const STANDARD: Self = Self {
        max_sigma_tree_depth: MAX_SIGMA_TREE_DEPTH,
        max_eval_depth: crate::evaluator::OWN_STACK_LEVELS,
        max_avl_proof_height: MAX_DIGEST_TREE_HEIGHT,
        max_written_types: ergo_ser::ergo_box::MAX_RELAY_WRITTEN_TYPES,
        max_work: 200_000_000,
        max_live_bytes: 256 * 1024 * 1024,
    };

    fn tightest(self, other: Self) -> Self {
        Self {
            max_sigma_tree_depth: self.max_sigma_tree_depth.min(other.max_sigma_tree_depth),
            max_eval_depth: self.max_eval_depth.min(other.max_eval_depth),
            max_avl_proof_height: self.max_avl_proof_height.min(other.max_avl_proof_height),
            max_written_types: self.max_written_types.min(other.max_written_types),
            max_work: self.max_work.min(other.max_work),
            max_live_bytes: self.max_live_bytes.min(other.max_live_bytes),
        }
    }
}

thread_local! {
    static ACTIVE: Cell<Option<LocalScriptPolicy>> = const { Cell::new(None) };
    static METER: Meter = const {
        Meter {
            limited: Cell::new(false),
            work: Cell::new(0),
            max_work: Cell::new(u64::MAX),
            live: Cell::new(0),
            max_live: Cell::new(i64::MAX),
        }
    };
}

/// Work and memory of the evaluations on a thread. The limits apply while a
/// local scope is active.
struct Meter {
    limited: Cell<bool>,
    /// Work done in the local scope.
    work: Cell<u64>,
    max_work: Cell<u64>,
    /// Bytes held by values built on this thread. Values never leave their
    /// thread, so this is never below zero.
    live: Cell<i64>,
    /// The limit as a total: what was held on entry is not the scope's.
    max_live: Cell<i64>,
}

/// The settings of a [`Meter`] a scope restores.
#[derive(Clone, Copy)]
struct MeterLimits {
    limited: bool,
    work: u64,
    max_work: u64,
    max_live: i64,
}

impl Meter {
    fn limits(&self) -> MeterLimits {
        MeterLimits {
            limited: self.limited.get(),
            work: self.work.get(),
            max_work: self.max_work.get(),
            max_live: self.max_live.get(),
        }
    }

    fn set(&self, limits: MeterLimits) {
        self.limited.set(limits.limited);
        self.work.set(limits.work);
        self.max_work.set(limits.max_work);
        self.max_live.set(limits.max_live);
    }
}

/// A limit of the active local policy an evaluation went over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeterExceeded {
    /// [`LocalScriptPolicy::max_work`].
    Work {
        /// The limit.
        max: u64,
    },
    /// [`LocalScriptPolicy::max_live_bytes`].
    Memory {
        /// The limit, in bytes.
        max: usize,
    },
}

/// Report `units` of work about to be done, and check both limits. Always
/// `Ok` under consensus rules alone.
#[inline]
pub fn spend(units: u64) -> Result<(), MeterExceeded> {
    METER.with(|m| {
        if !m.limited.get() {
            return Ok(());
        }
        let work = m.work.get().saturating_add(units);
        m.work.set(work);
        if work > m.max_work.get() {
            return Err(MeterExceeded::Work {
                max: active().map_or(u64::MAX, |p| p.max_work),
            });
        }
        if m.live.get() > m.max_live.get() {
            return Err(MeterExceeded::Memory {
                max: active().map_or(usize::MAX, |p| p.max_live_bytes),
            });
        }
        Ok(())
    })
}

/// Count `bytes` as held until the local scope ends: for what a script builds
/// whose release is not reported. Checked like [`spend`].
pub(crate) fn hold_in_scope(bytes: usize) -> Result<(), MeterExceeded> {
    METER.with(|m| {
        if m.limited.get() {
            let bytes = i64::try_from(bytes).unwrap_or(i64::MAX);
            m.max_live.set(m.max_live.get().saturating_sub(bytes));
        }
    });
    spend(1 + bytes as u64 / 64)
}

/// Report `units` of work done where no error can be returned; the next
/// [`spend`] checks them.
pub(crate) fn note(units: u64) {
    METER.with(|m| m.work.set(m.work.get().saturating_add(units)));
}

/// Work done so far in the active local scope.
pub fn work_done() -> u64 {
    METER.with(|m| m.work.get())
}

/// Bytes held by the values built on this thread.
pub fn live_bytes() -> i64 {
    METER.with(|m| m.live.get())
}

/// Count `bytes` more held by values, or fewer if negative.
#[inline]
pub(crate) fn hold(bytes: i64) {
    // A value dropped while its thread ends is not counted any more.
    let _ = METER.try_with(|m| m.live.set(m.live.get() + bytes));
}

/// Sets the script policy for evaluation on the current thread while alive.
/// Dropping it restores the previous setting, so scopes nest.
#[must_use = "the scope applies only while it is alive"]
pub struct ScriptPolicyScope {
    previous: Option<LocalScriptPolicy>,
    limits: MeterLimits,
}

impl ScriptPolicyScope {
    /// Apply `policy` until the scope is dropped. Inside another local scope
    /// the tighter limit of the two applies, and work done in the inner one
    /// also counts for the outer.
    pub fn local(policy: LocalScriptPolicy) -> Self {
        let previous = ACTIVE.with(|cell| {
            let previous = cell.get();
            cell.set(Some(previous.map_or(policy, |p| p.tightest(policy))));
            previous
        });
        let limits = METER.with(|m| {
            let before = m.limits();
            let work = if before.limited { before.work } else { 0 };
            let max_live = i64::try_from(policy.max_live_bytes).unwrap_or(i64::MAX);
            let inner = MeterLimits {
                limited: true,
                work,
                max_work: work.saturating_add(policy.max_work),
                max_live: m.live.get().saturating_add(max_live),
            };
            m.set(match before.limited {
                true => MeterLimits {
                    max_work: inner.max_work.min(before.max_work),
                    max_live: inner.max_live.min(before.max_live),
                    ..inner
                },
                false => inner,
            });
            before
        });
        Self { previous, limits }
    }

    /// Evaluate under consensus rules alone until the scope is dropped, even
    /// if a local scope is active on this thread.
    pub fn consensus() -> Self {
        Self {
            previous: ACTIVE.with(|cell| cell.replace(None)),
            limits: METER.with(|m| {
                let before = m.limits();
                m.limited.set(false);
                before
            }),
        }
    }
}

impl Drop for ScriptPolicyScope {
    fn drop(&mut self) {
        let entered = ACTIVE.with(|cell| cell.replace(self.previous));
        METER.with(|m| {
            let work = match (entered, self.previous) {
                // The work of an inner local scope is the outer one's too.
                (Some(_), Some(_)) => m.work.get(),
                _ => self.limits.work,
            };
            m.set(MeterLimits {
                work,
                ..self.limits
            });
        });
    }
}

/// The local policy in force on this thread, if any.
pub fn active() -> Option<LocalScriptPolicy> {
    ACTIVE.with(|cell| cell.get())
}

/// The local policy's depth bound on propositions built during evaluation on
/// this thread: `None` under consensus rules alone, which have their own.
pub fn sigma_tree_depth_bound() -> Option<usize> {
    active().map(|p| p.max_sigma_tree_depth)
}

/// Depth bound on evaluation on this thread: `None` under consensus rules
/// alone.
pub(crate) fn eval_depth_bound() -> Option<usize> {
    active().map(|p| p.max_eval_depth)
}

/// The policy in force on a thread and what is left of its work and memory, to
/// continue an evaluation on another thread.
#[derive(Clone, Copy)]
pub(crate) struct Carried {
    policy: Option<LocalScriptPolicy>,
    limits: MeterLimits,
}

impl Carried {
    /// What is in force on this thread.
    pub(crate) fn here() -> Self {
        let mut limits = METER.with(Meter::limits);
        // Another thread's values are counted from zero.
        limits.max_live = limits.max_live.saturating_sub(live_bytes());
        Self {
            policy: active(),
            limits,
        }
    }

    /// Put it in force on this thread, which has no policy of its own, for as
    /// long as the thread runs.
    pub(crate) fn resume(self) {
        ACTIVE.with(|cell| cell.set(self.policy));
        METER.with(|m| {
            m.set(MeterLimits {
                max_live: self.limits.max_live.saturating_add(m.live.get()),
                ..self.limits
            });
        });
    }
}

/// Take back the work counted since `work` was [`work_done`], or add what
/// another thread did.
pub(crate) fn set_work_done(work: u64) {
    METER.with(|m| m.work.set(work));
}

/// Height bound on the AVL+ proofs a script verifies on this thread: the
/// consensus bound, tightened by an active local policy.
pub fn avl_proof_height_bound() -> usize {
    active().map_or(MAX_SCRIPT_AVL_PROOF_HEIGHT, |p| {
        p.max_avl_proof_height.min(MAX_SCRIPT_AVL_PROOF_HEIGHT)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn depth(max: usize) -> LocalScriptPolicy {
        LocalScriptPolicy {
            max_sigma_tree_depth: max,
            ..LocalScriptPolicy::STANDARD
        }
    }

    fn avl_height(max: usize) -> LocalScriptPolicy {
        LocalScriptPolicy {
            max_avl_proof_height: max,
            ..LocalScriptPolicy::STANDARD
        }
    }

    #[test]
    fn no_bound_without_a_local_scope() {
        assert_eq!(sigma_tree_depth_bound(), None);
    }

    #[test]
    fn local_scopes_tighten_nest_and_restore() {
        {
            let _outer = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
            assert_eq!(sigma_tree_depth_bound(), Some(MAX_SIGMA_TREE_DEPTH));
            {
                let _inner = ScriptPolicyScope::local(depth(5));
                assert_eq!(sigma_tree_depth_bound(), Some(5));
            }
            assert_eq!(sigma_tree_depth_bound(), Some(MAX_SIGMA_TREE_DEPTH));
            // An inner scope never loosens an outer one.
            let _loose = ScriptPolicyScope::local(depth(usize::MAX));
            assert_eq!(sigma_tree_depth_bound(), Some(MAX_SIGMA_TREE_DEPTH));
        }
        assert_eq!(sigma_tree_depth_bound(), None);
    }

    #[test]
    fn avl_height_bound_tightens_and_returns_to_the_consensus_bound() {
        assert_eq!(avl_proof_height_bound(), MAX_SCRIPT_AVL_PROOF_HEIGHT);
        {
            // A local limit never raises the consensus bound.
            let _loose = ScriptPolicyScope::local(avl_height(usize::MAX));
            assert_eq!(avl_proof_height_bound(), MAX_SCRIPT_AVL_PROOF_HEIGHT);
            let _standard = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
            assert_eq!(avl_proof_height_bound(), 255);
            {
                let _tight = ScriptPolicyScope::local(avl_height(10));
                assert_eq!(avl_proof_height_bound(), 10);
                assert_eq!(sigma_tree_depth_bound(), Some(MAX_SIGMA_TREE_DEPTH));
            }
            assert_eq!(avl_proof_height_bound(), 255);
            let _consensus = ScriptPolicyScope::consensus();
            assert_eq!(avl_proof_height_bound(), MAX_SCRIPT_AVL_PROOF_HEIGHT);
        }
        assert_eq!(avl_proof_height_bound(), MAX_SCRIPT_AVL_PROOF_HEIGHT);
    }

    #[test]
    fn consensus_scope_lifts_a_local_policy_until_dropped() {
        let _local = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
        {
            let _consensus = ScriptPolicyScope::consensus();
            assert_eq!(sigma_tree_depth_bound(), None);
            {
                let _nested = ScriptPolicyScope::local(depth(7));
                assert_eq!(sigma_tree_depth_bound(), Some(7));
            }
            assert_eq!(sigma_tree_depth_bound(), None);
        }
        assert_eq!(sigma_tree_depth_bound(), Some(MAX_SIGMA_TREE_DEPTH));
    }

    #[test]
    fn scope_restores_on_unwind() {
        let result = std::panic::catch_unwind(|| {
            let _local = ScriptPolicyScope::local(depth(3));
            panic!("evaluation panicked");
        });
        assert!(result.is_err());
        assert_eq!(sigma_tree_depth_bound(), None);
    }

    fn work(max: u64) -> LocalScriptPolicy {
        LocalScriptPolicy {
            max_work: max,
            ..LocalScriptPolicy::STANDARD
        }
    }

    #[test]
    fn work_is_unlimited_without_a_local_scope() {
        assert_eq!(spend(u64::MAX), Ok(()));
        let _local = ScriptPolicyScope::local(work(10));
        let _consensus = ScriptPolicyScope::consensus();
        assert_eq!(spend(u64::MAX), Ok(()));
    }

    #[test]
    fn a_scope_has_its_own_work_and_counts_the_work_within() {
        let exceeded = |max| Err(MeterExceeded::Work { max });
        for _ in 0..2 {
            let _outer = ScriptPolicyScope::local(work(100));
            assert_eq!(spend(60), Ok(()));
            {
                let _inner = ScriptPolicyScope::local(work(30));
                assert_eq!(spend(30), Ok(()));
                assert_eq!(spend(1), exceeded(30));
            }
            assert_eq!(work_done(), 91);
            {
                // A block checked meanwhile is not the transaction's work.
                let _consensus = ScriptPolicyScope::consensus();
                assert_eq!(spend(1_000), Ok(()));
            }
            assert_eq!(spend(9), Ok(()));
            {
                // An inner scope never adds to what the outer has left.
                let _inner = ScriptPolicyScope::local(work(1_000));
                assert!(spend(1).is_err());
            }
            assert!(spend(1).is_err());
        }
    }

    #[test]
    fn memory_is_counted_from_the_scope_on() {
        let policy = LocalScriptPolicy {
            max_live_bytes: 1_000,
            ..LocalScriptPolicy::STANDARD
        };
        hold(5_000);
        let scope = ScriptPolicyScope::local(policy);
        hold(1_000);
        assert_eq!(spend(0), Ok(()));
        hold(1);
        assert_eq!(spend(0), Err(MeterExceeded::Memory { max: 1_000 }));
        hold(-1);
        assert_eq!(spend(0), Ok(()));
        drop(scope);
        hold(1_000_000);
        assert_eq!(spend(0), Ok(()));
        hold(-1_006_000);
        assert_eq!(live_bytes(), 0);
    }

    #[test]
    fn scope_is_per_thread() {
        let _local = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
        let other = std::thread::spawn(sigma_tree_depth_bound).join().unwrap();
        assert_eq!(other, None);
    }
}
