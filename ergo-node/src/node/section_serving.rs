//! Shared inventory, section serving and history advertisement policy.
use super::NodeState;
use ergo_p2p::extensions::{DeclineReason, HistoryRange, HistoryRanges};
use ergo_state::chain::HeaderAvailability;
use ergo_state::{ChainStateRead, HeaderSectionStore, SectionLookup, StateBackendKind};
use tracing::warn;

pub(super) fn serving_sentinel(store: &StateBackendKind) -> Option<u32> {
    match store.read_minimal_full_block_height() {
        Ok(sentinel) => Some(sentinel),
        Err(error) => {
            warn!(%error, operation = "read_minimal_full_block_height", "cannot determine section serving eligibility");
            None
        }
    }
}

/// Byte availability decides whether proofs can be advertised: UTXO nodes
/// may retain regenerated/mined proofs. Gate on sentinel > 1, including
/// Mode 2 / NiPoPoW bootstrap; deny unindexed orphan ids so requests cannot
/// resurrect pruned bytes. Legacy requests still get silence on a miss.
/// These reads never consume the apply pipeline's persistence results.
pub(super) fn servable_section(
    store: &StateBackendKind,
    id: &[u8; 32],
    sentinel: u32,
) -> Option<Vec<u8>> {
    servable_section_result(store, id, sentinel).ok()
}

/// Preserve the reason already available from the serving lookup. In
/// particular, a UTXO archive need never have generated a given proof.
/// Do not probe its header index to guess why the bytes are absent.
pub(super) fn servable_section_result(
    store: &StateBackendKind,
    id: &[u8; 32],
    sentinel: u32,
) -> Result<Vec<u8>, DeclineReason> {
    match store.lookup_section_for_serving(id, sentinel) {
        Ok(SectionLookup::Found(bytes)) => Ok(bytes),
        Ok(SectionLookup::NotFound) => Err(DeclineReason::NotFound),
        Ok(SectionLookup::Pruned) => Err(DeclineReason::Pruned),
        Err(error) => {
            warn!(%error, section_id = %hex::encode(id), sentinel, operation = "read_section_for_serving", "cannot read section for serving or inventory");
            Err(DeclineReason::Busy)
        }
    }
}

fn interval(low: u32, high: u32) -> HistoryRange {
    if low > high {
        HistoryRange::Empty
    } else {
        HistoryRange::Inclusive { low, high }
    }
}

/// A bounded projection of the selected chain and current serving floors.
/// Actual lookup decides each hit, including holes and retained extra proofs.
pub(super) fn local_history_ranges(state: &NodeState) -> Option<HistoryRanges> {
    use HistoryRange::{Empty, Unknown};
    let store = &state.store;
    let chain = store.chain_state_meta();
    let anchor_height = chain.best_header_height;
    if !(1..=i32::MAX as u32).contains(&anchor_height) {
        return None;
    }
    let dense_from = match chain.header_availability {
        HeaderAvailability::Dense => 1,
        HeaderAvailability::PoPowSparse {
            dense_from_height, ..
        } => dense_from_height.max(1),
    };
    let headers = interval(dense_from, anchor_height);
    let full = chain.best_full_block_height;
    // A header reorg can leave the applied blocks on a different branch.
    // Until the tips agree, make no claim about bodies on the new branch.
    let aligned = (dense_from..=anchor_height).contains(&full)
        && store.get_header_id_at_height(full).ok().flatten() == Some(chain.best_full_block_id);
    let (blocks, proofs) = if state.coordinator.is_headers_only() || full == 0 {
        (Empty, Empty)
    } else if !aligned {
        (Unknown, Unknown)
    } else if let Some(floor) = serving_sentinel(store) {
        // Snapshot installation sets the floor to the first block *after*
        // the snapshot. In particular, it can initially exceed the full tip.
        let low = floor.max(dense_from);
        let blocks = interval(low, full);
        let proofs = match store {
            StateBackendKind::Digest(_) => blocks,
            StateBackendKind::Utxo(s) => s
                .ad_proof_serving_floor()
                .map_or(Empty, |proof_low| interval(proof_low.max(low), full)),
        };
        (blocks, proofs)
    } else {
        (Unknown, Unknown)
    };

    // SnapshotState serves at most one complete snapshot. A build in
    // progress, a damaged file or a bootstrap vote does not count.
    let snapshots = match state.snapshot_state.available_manifests().first() {
        None => Empty,
        Some(&(h, root))
            if aligned
                && h > 0
                && h as u32 <= full
                && store.as_utxo().is_some_and(|s| {
                    super::sync_tick::snapshot_is_on_chain(s, (h as u32, root))
                }) =>
        {
            interval(h as u32, h as u32)
        }
        Some(_) => Unknown,
    };
    Some(HistoryRanges {
        anchor_height,
        anchor_id: chain.best_header_id,
        ranges: [headers, blocks, proofs, blocks, snapshots],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::tests::{make_digest_state, make_state};
    use ergo_ser::modifier_id::{compute_section_id, TYPE_AD_PROOFS, TYPE_BLOCK_TRANSACTIONS};
    use ergo_state::test_helpers::{nipopow_proof_dense_from_2, recovery_chain, recovery_header};
    use HistoryRange::{Empty, Inclusive, Unknown};

    #[test]
    fn pruning_changes_the_hint_and_the_verdict_even_before_a_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = make_state(&dir.path().join("state.redb"));
        assert!(local_history_ranges(&state).is_none());
        let store = state.store.as_utxo_mut().unwrap();
        let ids = recovery_chain(store); // Five headers, two applied blocks.
        let txs = compute_section_id(TYPE_BLOCK_TRANSACTIONS, &ids[0], &[0; 32]);
        let proof = compute_section_id(TYPE_AD_PROOFS, &ids[0], &[0; 32]);
        store.store_block_section(&txs, &[42]).unwrap();
        store.set_ad_proofs_suffix_length(Some(3), true);
        let ranges = local_history_ranges(&state).unwrap();
        assert_eq!((ranges.anchor_height, ranges.anchor_id), (5, ids[4]));
        let all = Inclusive { low: 1, high: 2 };
        let last = Inclusive { low: 2, high: 2 };
        assert_eq!(ranges.ranges, [interval(1, 5), all, last, all, Empty]);
        assert_eq!(servable_section_result(&state.store, &txs, 1), Ok(vec![42]));
        assert_eq!(
            servable_section_result(&state.store, &proof, 1),
            Err(DeclineReason::NotFound)
        );

        // Header sync alone can move the proof floor ahead of all bodies.
        let store = state.store.as_utxo_mut().unwrap();
        recovery_header(store, ids[4], 6, 300, true, true);
        store.write_minimal_full_block_height(2).unwrap();
        assert!(store.get_block_section(&txs).unwrap().is_some());
        assert_eq!(
            local_history_ranges(&state).unwrap().ranges,
            [interval(1, 6), last, Empty, last, Empty]
        );
        assert_eq!(
            servable_section_result(&state.store, &txs, 2),
            Err(DeclineReason::Pruned)
        );
        assert_eq!(servable_section(&state.store, &txs, 2), None);
        assert_eq!(
            servable_section_result(&state.store, &[9; 32], 2),
            Err(DeclineReason::NotFound)
        );
    }

    #[test]
    fn sparse_headers_and_snapshot_bootstrap_do_not_imply_older_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = make_state(&dir.path().join("state.redb"));
        let store = state.store.as_utxo_mut().unwrap();
        store.initialize_genesis(&[]).unwrap();
        store
            .apply_popow_proof(&nipopow_proof_dense_from_2())
            .unwrap();
        let at = |height| store.get_header_id_at_height(height).unwrap().unwrap();
        let (snapshot, tip) = (at(6), at(8));
        store.set_best_full_block_for_test(snapshot, 6).unwrap();
        store.write_minimal_full_block_height(7).unwrap();
        let dense = Inclusive { low: 2, high: 8 };
        assert_eq!(
            local_history_ranges(&state).unwrap().ranges,
            [dense, Empty, Empty, Empty, Empty]
        );
        let store = state.store.as_utxo_mut().unwrap();
        store.set_best_full_block_for_test(tip, 8).unwrap();
        store.set_ad_proofs_suffix_length(None, true);
        let suffix = Inclusive { low: 7, high: 8 };
        assert_eq!(
            local_history_ranges(&state).unwrap().ranges,
            [dense, suffix, Empty, suffix, Empty]
        );
    }

    #[test]
    fn snapshot_hint_names_only_a_completed_manifest_on_the_selected_chain() {
        use crate::node::snapshot_state::SnapshotState;
        use ergo_state::avl::snapshot_codec::MAINNET_MANIFEST_DEPTH;
        let dir = tempfile::tempdir().unwrap();
        let mut state = make_state(&dir.path().join("state.redb"));
        let store = state.store.as_utxo_mut().unwrap();
        store.initialize_genesis(&[([1; 32], vec![1])]).unwrap();
        let id = recovery_header(store, [0; 32], 1, 257, true, true);
        let root = store.root_digest();
        store
            .apply_block_unchecked_for_test(1, &id, &root, &[])
            .unwrap();
        store
            .committed_snapshot()
            .unwrap()
            .unwrap()
            .write_snapshot_file(
                &dir.path().join("state-snapshot"),
                MAINNET_MANIFEST_DEPTH,
                &mut || Ok(()),
            )
            .unwrap();
        state.snapshot_state = SnapshotState::load(dir.path(), |_| true);
        let one = Inclusive { low: 1, high: 1 };
        assert_eq!(local_history_ranges(&state).unwrap().ranges, [one; 5]);

        state
            .store
            .as_utxo_mut()
            .unwrap()
            .set_best_full_block_for_test([9; 32], 1)
            .unwrap();
        assert_eq!(
            local_history_ranges(&state).unwrap().ranges,
            [one, Unknown, Unknown, Unknown, Unknown]
        );
    }

    #[test]
    fn digest_verifiers_serve_proofs_while_header_only_nodes_offer_no_bodies() {
        use ergo_state::chain::ChainStateMeta;
        let dir = tempfile::tempdir().unwrap();
        let mut state = make_digest_state(&dir.path().join("state.redb"));
        let StateBackendKind::Digest(store) = &mut state.store else {
            unreachable!()
        };
        let tip = [5; 32];
        store.seed_header_chain_index_for_test(5, &tip).unwrap();
        store.seed_tip_for_test(
            [0; 33],
            ChainStateMeta {
                best_header_height: 5,
                best_header_id: tip,
                best_header_score: vec![5],
                best_full_block_height: 5,
                best_full_block_id: tip,
                header_availability: HeaderAvailability::Dense,
            },
        );
        let all = Inclusive { low: 1, high: 5 };
        assert_eq!(
            local_history_ranges(&state).unwrap().ranges,
            [all, all, all, all, Empty]
        );
        state.coordinator =
            ergo_sync::coordinator::SyncCoordinator::new_with_window_and_mode(5, 384, true);
        assert_eq!(
            local_history_ranges(&state).unwrap().ranges,
            [all, Empty, Empty, Empty, Empty]
        );
    }
}
