//! Mempool seam for the wallet engine.
//!
//! The engine never talks to a mempool directly; it reads a pool overlay
//! through [`MempoolOverlay`] for the unconfirmed-balance views, the
//! off-chain `/scan/unspentBoxes` overlay, the reward sweep's pool-spend
//! checks, and native input selection/signing. The embedded node adapts its snapshot-backed API
//! mempool view; [`NoopMempoolOverlay`] is the empty-pool implementation.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ergo_primitives::digest::Digest32;
use ergo_ser::ergo_box::ErgoBox;

/// Coherent pool outputs and spend marks used for selection and signing.
#[derive(Clone)]
pub struct MempoolBoxSnapshot {
    pub outputs: Arc<HashMap<Digest32, ErgoBox>>,
    pub spent_box_ids: HashSet<Digest32>,
    /// False when the pool this was taken from lists only part of the node's
    /// pool, so a box absent here may still be a pool output.
    pub complete: bool,
}

/// Id, as hex, and bytes of a pool transaction.
pub type PoolTransaction = (String, Arc<[u8]>);

/// Read-only pool access supplied by the embedding process.
pub trait MempoolOverlay: Send + Sync {
    /// True if any pool tx spends the given committed-box id.
    fn is_spent_by_pool(&self, box_id: &Digest32) -> bool;

    /// Pool tx that spends `box_id`, or `None` if no pool tx does.
    fn pool_spending_tx(&self, box_id: &Digest32) -> Option<Digest32>;

    /// All pool-created output boxes indexed by box id. Returns one shared
    /// snapshot allocation, so a caller iterating it sees one coherent pool
    /// even if the pool is rebuilt mid-iteration.
    fn pool_outputs(&self) -> Arc<HashMap<Digest32, ErgoBox>>;

    /// The bytes of a pool transaction that creates one of
    /// [`Self::pool_outputs`], from the same publication.
    fn pool_transaction(&self, _tx_id: &Digest32) -> Option<Arc<[u8]>> {
        None
    }

    /// The block after which the node listed this pool, when the overlay is such
    /// a listing. `None` when the wallet and the pool are of one process.
    fn listed_at(&self) -> Option<crate::CommittedTip> {
        None
    }

    /// False when this overlay lists only part of the node's pool, so a pool
    /// output or spend absent here may still exist. The default is a
    /// complete pool.
    fn pool_complete(&self) -> bool {
        true
    }

    /// Capture output and spend reads from one publication. Snapshot-backed
    /// embedders override this; the default supports immutable test overlays
    /// and reports [`Self::pool_complete`].
    fn box_snapshot(&self, committed_ids: &[Digest32]) -> MempoolBoxSnapshot {
        let outputs = self.pool_outputs();
        let spent_box_ids = committed_ids
            .iter()
            .chain(outputs.keys())
            .filter(|id| self.is_spent_by_pool(id))
            .copied()
            .collect();
        MempoolBoxSnapshot {
            outputs,
            spent_box_ids,
            complete: self.pool_complete(),
        }
    }
}

/// Empty pool: nothing is spent, no pool outputs exist. An engine built on
/// it behaves exactly like the confirmed-only path.
#[derive(Debug, Default, Clone)]
pub struct NoopMempoolOverlay {
    empty_outputs: Arc<HashMap<Digest32, ErgoBox>>,
}

impl NoopMempoolOverlay {
    pub fn new() -> Self {
        Self::default()
    }
}

impl MempoolOverlay for NoopMempoolOverlay {
    fn is_spent_by_pool(&self, _box_id: &Digest32) -> bool {
        false
    }

    fn pool_spending_tx(&self, _box_id: &Digest32) -> Option<Digest32> {
        None
    }

    fn pool_outputs(&self) -> Arc<HashMap<Digest32, ErgoBox>> {
        self.empty_outputs.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An empty pool read that lists only part of the node's pool.
    struct PartialPool;

    impl MempoolOverlay for PartialPool {
        fn is_spent_by_pool(&self, _box_id: &Digest32) -> bool {
            false
        }
        fn pool_spending_tx(&self, _box_id: &Digest32) -> Option<Digest32> {
            None
        }
        fn pool_outputs(&self) -> Arc<HashMap<Digest32, ErgoBox>> {
            Arc::default()
        }
        fn pool_complete(&self) -> bool {
            false
        }
    }

    /// The default snapshot carries the overlay's completeness, so a partial
    /// pool is not reported as complete; a complete overlay stays complete.
    #[test]
    fn default_snapshot_reports_the_overlay_completeness() {
        assert!(!PartialPool.box_snapshot(&[]).complete);
        assert!(NoopMempoolOverlay::new().box_snapshot(&[]).complete);
    }
}
