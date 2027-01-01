//! UTXO overlays for mempool admission.
//!
//! The overlay does NOT mask pool-spent committed boxes — replacement
//! txs legitimately spend the same committed box that an existing
//! pool tx spends. Conflict detection runs separately via the
//! `by_input` index.
//!
//! Admission and the recheck resolve data inputs through the same
//! overlay, so a data input may read an unconfirmed pool output, as
//! in Scala's mempool. `CommittedOnly` is the committed set alone.

use std::collections::HashMap;
use std::sync::Arc;

use ergo_primitives::digest::Digest32;
use ergo_ser::ergo_box::ErgoBox;
use ergo_validation::UtxoView;

use crate::{pool::OrderedPool, types::TxId};

/// Read a pooled output from the live pool, a recheck index, or a snapshot.
pub trait PoolOutputs {
    fn pool_output(&self, box_id: &Digest32) -> Option<&ErgoBox>;
}

impl PoolOutputs for HashMap<Digest32, ErgoBox> {
    fn pool_output(&self, box_id: &Digest32) -> Option<&ErgoBox> {
        self.get(box_id)
    }
}

impl PoolOutputs for OrderedPool {
    fn pool_output(&self, box_id: &Digest32) -> Option<&ErgoBox> {
        self.output_box(box_id)
    }
}

/// Direct lookup for a batch of rechecks. Each box shares its transaction's
/// immutable output slice. Remove all of a producer's keys on eviction.
pub(crate) struct RecheckOutputs {
    by_id: HashMap<Digest32, (Arc<[ErgoBox]>, usize)>,
}

impl RecheckOutputs {
    pub(crate) fn new(pool: &OrderedPool) -> Self {
        let count = pool
            .iter_prioritized()
            .map(|e| e.outputs.len().min(e.output_boxes.len()))
            .sum();
        let mut by_id = HashMap::with_capacity(count);
        for e in pool.iter_prioritized() {
            for (index, id) in e.outputs.iter().take(e.output_boxes.len()).enumerate() {
                by_id.insert(*id, (Arc::clone(&e.output_boxes), index));
            }
        }
        Self { by_id }
    }

    /// A short list can borrow the live pool directly. Estimate how many
    /// input lookups it could need: each regular or data input occupies
    /// at least one 32-byte box id. For a wider pass pay once for a direct
    /// index instead of repeatedly walking the ordered pool. This choice
    /// affects only lookup cost, never eligibility or the validation budget.
    pub(crate) fn for_suspects(pool: &OrderedPool, ids: &[TxId]) -> Option<Self> {
        // Bound the pre-scan even if many stale ids are supplied.
        if ids.len() > pool.len() {
            return Some(Self::new(pool));
        }
        let mut remaining = pool.len();
        for id in ids {
            let Some(entry) = pool.get(id) else {
                continue;
            };
            let lookups = entry.bytes.len().div_ceil(32);
            let Some(left) = remaining.checked_sub(lookups) else {
                return Some(Self::new(pool));
            };
            remaining = left;
        }
        None
    }

    pub(crate) fn remove(&mut self, outputs: &[Digest32]) {
        for id in outputs {
            self.by_id.remove(id);
        }
    }
}

impl PoolOutputs for RecheckOutputs {
    fn pool_output(&self, box_id: &Digest32) -> Option<&ErgoBox> {
        let (outputs, index) = self.by_id.get(box_id)?;
        outputs.get(*index)
    }
}

/// Overlay over a committed UTXO view, augmented with outputs created by
/// currently-pooled transactions. Used to resolve regular inputs during
/// admission.
pub struct PoolUtxoOverlay<'a> {
    base: &'a dyn UtxoView,
    created_by_pool: &'a dyn PoolOutputs,
}

impl<'a> PoolUtxoOverlay<'a> {
    pub fn new(base: &'a dyn UtxoView, created_by_pool: &'a dyn PoolOutputs) -> Self {
        Self {
            base,
            created_by_pool,
        }
    }
}

impl UtxoView for PoolUtxoOverlay<'_> {
    fn get_box(&self, box_id: &Digest32) -> Option<ErgoBox> {
        // Pool-created outputs shadow `base`. In practice the two
        // never overlap because `box_id = H(tx_id || out_idx)` and
        // tx_ids are unique. Explicit priority keeps the contract
        // unambiguous.
        if let Some(b) = self.created_by_pool.pool_output(box_id) {
            return Some(b.clone());
        }
        self.base.get_box(box_id)
    }
}

/// Committed-UTXO-only view. Used for data-input resolution so a tx
/// cannot observe an unconfirmed pool output via a data input.
pub struct CommittedOnly<'a> {
    base: &'a dyn UtxoView,
}

impl<'a> CommittedOnly<'a> {
    pub fn new(base: &'a dyn UtxoView) -> Self {
        Self { base }
    }
}

impl UtxoView for CommittedOnly<'_> {
    fn get_box(&self, box_id: &Digest32) -> Option<ErgoBox> {
        self.base.get_box(box_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::digest::ModifierId;
    use ergo_primitives::reader::VlqReader;
    use ergo_ser::ergo_box::ErgoBoxCandidate;
    use ergo_ser::ergo_tree::read_ergo_tree;
    use ergo_ser::register::AdditionalRegisters;

    struct FakeUtxo {
        boxes: HashMap<Digest32, ErgoBox>,
    }

    impl FakeUtxo {
        fn empty() -> Self {
            Self {
                boxes: HashMap::new(),
            }
        }

        fn with_box(mut self, id: Digest32, b: ErgoBox) -> Self {
            self.boxes.insert(id, b);
            self
        }
    }

    impl UtxoView for FakeUtxo {
        fn get_box(&self, box_id: &Digest32) -> Option<ErgoBox> {
            self.boxes.get(box_id).cloned()
        }
    }

    fn id(b: u8) -> Digest32 {
        Digest32::from_bytes([b; 32])
    }

    /// Minimal ErgoBox: version 0 tree with body `0x01 0x01` (SBoolean
    /// true). Contents are immaterial to overlay semantics; the tests
    /// only check that `get_box()` returns the right instance.
    fn dummy_box(id_byte: u8) -> ErgoBox {
        let tree_bytes = vec![0x00u8, 0x01, 0x01];
        let mut r = VlqReader::new(&tree_bytes);
        let tree = read_ergo_tree(&mut r).expect("parse tree");
        let candidate =
            ErgoBoxCandidate::new(1_000_000, tree, 0, vec![], AdditionalRegisters::empty())
                .expect("candidate");
        ErgoBox {
            candidate,
            transaction_id: ModifierId::from_bytes([id_byte; 32]),
            index: 0,
        }
    }

    // ----- happy path -----

    #[test]
    fn overlay_passes_through_committed_box() {
        let committed = FakeUtxo::empty().with_box(id(1), dummy_box(1));
        let pool: HashMap<Digest32, ErgoBox> = HashMap::new();
        let view = PoolUtxoOverlay::new(&committed, &pool);
        assert!(view.get_box(&id(1)).is_some());
        assert!(view.get_box(&id(2)).is_none());
    }

    #[test]
    fn overlay_returns_pool_output_when_present() {
        let committed = FakeUtxo::empty();
        let mut pool: HashMap<Digest32, ErgoBox> = HashMap::new();
        pool.insert(id(5), dummy_box(5));
        let view = PoolUtxoOverlay::new(&committed, &pool);
        assert!(view.get_box(&id(5)).is_some());
    }

    #[test]
    fn overlay_does_not_mask_pool_spent_committed() {
        // Replacement-via-double-spend invariant: a committed box that
        // a pool tx already spends must remain visible through the
        // overlay, so a replacement tx can resolve it and admission
        // can then route to double-spend resolution via `by_input`.
        let committed = FakeUtxo::empty().with_box(id(1), dummy_box(1));
        let pool: HashMap<Digest32, ErgoBox> = HashMap::new();
        let view = PoolUtxoOverlay::new(&committed, &pool);
        // Even if the mempool's by_input.contains(id(1)) (simulated by
        // the caller), the overlay still returns the box.
        assert!(view.get_box(&id(1)).is_some());
    }

    #[test]
    fn committed_only_ignores_pool() {
        let committed = FakeUtxo::empty().with_box(id(7), dummy_box(7));
        let view = CommittedOnly::new(&committed);
        assert!(view.get_box(&id(7)).is_some());
        assert!(view.get_box(&id(8)).is_none());
    }

    #[test]
    fn committed_only_is_pool_blind() {
        // Even if a pool map were supplied to overlay, CommittedOnly
        // wouldn't see it.
        let committed = FakeUtxo::empty();
        let view = CommittedOnly::new(&committed);
        assert!(view.get_box(&id(42)).is_none());
    }
}
