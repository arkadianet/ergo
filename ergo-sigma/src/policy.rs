//! Node-local limits on script evaluation, applied on top of consensus.
//!
//! Consensus does not bound the depth of a proposition a script builds while
//! it runs: a `Fold` over a long collection can build a `CAND`/`COR` chain as
//! deep as the collection, and block validation accepts it within the cost
//! limit. Only parsed propositions are bounded, by the reader
//! ([`MAX_SIGMA_TREE_DEPTH`]).
//!
//! Mempool admission, block assembly and signing evaluate scripts inside a
//! [`ScriptPolicyScope::local`] scope, so the node declines to relay, include
//! or sign a transaction that builds a deeper proposition than any parsed
//! one. A transaction declined by policy can still be valid in a block, and
//! the node accepts such blocks.
//!
//! The scope is per thread. Block validation evaluates every transaction
//! inside [`ScriptPolicyScope::consensus`], so a local policy entered further
//! up the same thread never applies to consensus evaluation.

use std::cell::Cell;

use ergo_ser::sigma_value::MAX_SIGMA_TREE_DEPTH;

/// Limits a node applies to its own relay, block assembly and signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalScriptPolicy {
    /// Deepest proposition a script may build while it runs.
    pub max_sigma_tree_depth: usize,
}

impl LocalScriptPolicy {
    /// The node's policy: no proposition deeper than a parsed one can be.
    pub const STANDARD: Self = Self {
        max_sigma_tree_depth: MAX_SIGMA_TREE_DEPTH,
    };

    fn tightest(self, other: Self) -> Self {
        Self {
            max_sigma_tree_depth: self.max_sigma_tree_depth.min(other.max_sigma_tree_depth),
        }
    }
}

thread_local! {
    static ACTIVE: Cell<Option<LocalScriptPolicy>> = const { Cell::new(None) };
}

/// Sets the script policy for evaluation on the current thread while alive.
/// Dropping it restores the previous setting, so scopes nest.
#[must_use = "the scope applies only while it is alive"]
pub struct ScriptPolicyScope {
    previous: Option<LocalScriptPolicy>,
}

impl ScriptPolicyScope {
    /// Apply `policy` until the scope is dropped. Inside another local scope
    /// the tighter limit of the two applies.
    pub fn local(policy: LocalScriptPolicy) -> Self {
        let previous = ACTIVE.with(|cell| {
            let previous = cell.get();
            cell.set(Some(previous.map_or(policy, |p| p.tightest(policy))));
            previous
        });
        Self { previous }
    }

    /// Evaluate under consensus rules alone until the scope is dropped, even
    /// if a local scope is active on this thread.
    pub fn consensus() -> Self {
        Self {
            previous: ACTIVE.with(|cell| cell.replace(None)),
        }
    }
}

impl Drop for ScriptPolicyScope {
    fn drop(&mut self) {
        ACTIVE.with(|cell| cell.set(self.previous));
    }
}

/// The local policy in force on this thread, if any.
pub fn active() -> Option<LocalScriptPolicy> {
    ACTIVE.with(|cell| cell.get())
}

/// Depth bound on propositions built during evaluation on this thread:
/// `None` under consensus rules alone.
pub fn sigma_tree_depth_bound() -> Option<usize> {
    active().map(|p| p.max_sigma_tree_depth)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn depth(max: usize) -> LocalScriptPolicy {
        LocalScriptPolicy {
            max_sigma_tree_depth: max,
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

    #[test]
    fn scope_is_per_thread() {
        let _local = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
        let other = std::thread::spawn(sigma_tree_depth_bound).join().unwrap();
        assert_eq!(other, None);
    }
}
