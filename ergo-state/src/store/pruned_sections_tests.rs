use std::time::Duration;

use super::super::{sections, MINIMAL_FULL_BLOCK_HEIGHT_KEY, STATE_META};
use super::*;
use ergo_primitives::digest::{ADDigest, Digest32, ModifierId};
use ergo_primitives::group_element::GroupElement;
use ergo_ser::autolykos::AutolykosSolution;
use ergo_ser::header::{serialize_header, Header};
use ergo_ser::modifier_id::ExpectedSections;

/// The section ids of the test header at `height`, and its id and bytes.
fn header_at(height: u32) -> ([[u8; 32]; 3], [u8; 32], Vec<u8>) {
    let header = Header {
        version: 2,
        parent_id: ModifierId::from_bytes([0; 32]),
        ad_proofs_root: Digest32::from_bytes([1; 32]),
        transactions_root: Digest32::from_bytes([2; 32]),
        state_root: ADDigest::from_bytes([0; 33]),
        timestamp: u64::from(height),
        extension_root: Digest32::from_bytes([3; 32]),
        n_bits: 0x0101_0000,
        height,
        votes: [0; 3],
        unparsed_bytes: Vec::new(),
        solution: AutolykosSolution::V2 {
            pk: GroupElement::from([2; 33]),
            nonce: [0; 8],
        },
    };
    let (bytes, id) = serialize_header(&header).unwrap();
    let id = *id.as_bytes();
    let expected = ExpectedSections::from_header(&id, &[2; 32], &[3; 32], &[1; 32]);
    (expected.all_section_ids().map(|id| *id), id, bytes)
}

/// A pruned store with headers up to height 15 and the floor at 12 that still
/// holds the sections of the heights in `stored`.
fn store_with_leftovers(
    path: &std::path::Path,
    stored: impl IntoIterator<Item = u32>,
) -> StateStore {
    let mut store = StateStore::open(path).unwrap();
    store.initialize_genesis(&[]).unwrap();
    for height in 1..=15 {
        let (_, id, bytes) = header_at(height);
        store.store_header(&id, &bytes).unwrap();
        store
            .promote_header_to_height_index_for_test(height, &id)
            .unwrap();
    }
    let txn = crate::begin_write_qr(&store.db).unwrap();
    {
        for height in stored {
            for id in header_at(height).0 {
                sections::insert_untagged(&txn, &id, &[7u8; 50]).unwrap();
            }
        }
        let floor = 12u32.to_le_bytes();
        let mut meta = txn.open_table(STATE_META).unwrap();
        meta.insert(MINIMAL_FULL_BLOCK_HEIGHT_KEY, floor.as_slice())
            .unwrap();
    }
    txn.commit().unwrap();
    store.set_blocks_to_keep(4);
    store
}

fn stored_heights(store: &StateStore) -> Vec<u32> {
    (1..=15)
        .filter(|height| {
            let stored = header_at(*height)
                .0
                .map(|id| store.get_block_section(&id).unwrap().is_some());
            assert_eq!(stored, [stored[0]; 3], "all sections of {height} or none");
            stored[0]
        })
        .collect()
}

const ONE_HEIGHT: SectionRemovalLimits = SectionRemovalLimits {
    heights: 1,
    bytes: 8 << 20,
    time: Duration::from_secs(60),
};
const WIDE: SectionRemovalLimits = SectionRemovalLimits {
    heights: 100,
    ..ONE_HEIGHT
};

/// A peer supplied the proof while height one was the best header. The
/// second header is available for selection before or after application.
fn staged_proof(path: &std::path::Path) -> (StateStore, [u8; 32], [u8; 32]) {
    use ergo_ser::modifier_id::{compute_section_id, TYPE_AD_PROOFS};
    let mut store = StateStore::open(path).unwrap();
    store.initialize_genesis(&[]).unwrap();
    store.set_ad_proofs_suffix_length(Some(0), true);
    for height in 1..=2 {
        let (_, id, bytes) = header_at(height);
        store.store_header(&id, &bytes).unwrap();
        store
            .promote_header_to_height_index_for_test(height, &id)
            .unwrap();
    }
    let (_, first, _) = header_at(1);
    store.chain_state.best_header_height = 1;
    store.chain_state.best_header_id = first;
    let proof = compute_section_id(TYPE_AD_PROOFS, &first, &[1; 32]);
    let bytes = [first.as_slice(), &[7; 64]].concat();
    store
        .receive_block_section(proof, bytes.clone(), TYPE_AD_PROOFS)
        .unwrap();
    assert_eq!(store.block_files.pending(&proof), Some(bytes));
    (store, first, proof)
}

#[test]
fn an_expired_download_is_released_without_publishing_it() {
    for pipeline in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, first, proof) = staged_proof(&dir.path().join("db"));
        store.chain_state.best_header_height = 2;
        store.chain_state.best_header_id = header_at(2).1;
        if pipeline {
            store.enable_persist_pipeline(4).unwrap();
        }
        let root = store.root_digest();
        store.apply_block_unchecked(1, &first, &root, &[]).unwrap();
        store.flush_persist_pipeline().unwrap();
        assert!(store.block_files.pending(&proof).is_none());
        assert!(store.get_block_section(&proof).unwrap().is_none());
    }
}

#[test]
fn a_proof_expiring_while_the_worker_is_delayed_is_swept_after_commit() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, first, proof) = staged_proof(&dir.path().join("db"));
    store.enable_persist_pipeline(4).unwrap();
    let root = store.root_digest();
    // Hold the writer to make the interleaving deterministic. The proof
    // still qualifies at apply time but expires before publication.
    let db = store.db_arc();
    let guard = crate::begin_write_qr(&db).unwrap();
    store.apply_block_unchecked(1, &first, &root, &[]).unwrap();
    store.chain_state.best_header_height = 2;
    store.chain_state.best_header_id = header_at(2).1;
    assert_eq!(store.height(), 1);
    assert_eq!(store.persistence_progress().unwrap().committed_jobs, 0);
    assert_eq!(store.remove_expired_ad_proofs(WIDE).unwrap(), 0);
    assert_eq!(store.ad_proof_scan_position(), 1);
    guard.abort().unwrap();
    store.flush_persist_pipeline().unwrap();
    assert!(store.block_files.pending(&proof).is_none());
    assert!(store.get_block_section(&proof).unwrap().is_some());
    assert_eq!(store.remove_expired_ad_proofs(WIDE).unwrap(), 1);
    assert_eq!(store.ad_proof_scan_position(), 2);
    assert!(store.get_block_section(&proof).unwrap().is_none());
}

#[test]
fn ad_proof_serving_floor_survives_reopen_without_sweeping() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let (mut store, first, proof) = staged_proof(&path);
    assert_eq!(store.ad_proof_serving_floor(), Some(1));
    let root = store.root_digest();
    store.apply_block_unchecked(1, &first, &root, &[]).unwrap();
    store.chain_state.best_header_height = 2;
    store.chain_state.best_header_id = header_at(2).1;
    assert_eq!(store.remove_expired_ad_proofs(WIDE).unwrap(), 1);
    drop(store);

    // A wider suffix cannot restore the removed proof. The first range
    // advertisement must respect the saved boundary before any sweep runs.
    let mut store = StateStore::open(&path).unwrap();
    store.set_ad_proofs_suffix_length(Some(100), false);
    assert!(store.get_block_section(&proof).unwrap().is_none());
    assert_eq!(store.ad_proof_serving_floor(), Some(2));
    assert_eq!(store.ad_proof_scan_position(), 2);
    store.set_ad_proofs_apply_policy(super::super::AdProofsApplyPolicy::VerifyShipped);
    assert_eq!(store.ad_proof_serving_floor(), Some(2));
}

#[test]
fn sections_below_the_floor_are_removed_in_steps() {
    let dir = tempfile::tempdir().unwrap();
    // What 0.17.0 left of heights 4 to 11, and the blocks it keeps.
    let leftovers = (4..=10).chain(12..=15);
    let mut store = store_with_leftovers(&dir.path().join("db"), leftovers);
    for removed in [0, 0, 0, 3, 3] {
        assert_eq!(store.remove_pruned_sections(ONE_HEIGHT).unwrap(), removed);
    }
    assert_eq!(stored_heights(&store)[0], 6);

    // A restart continues at the saved position.
    store.pruned_removal = Default::default();
    assert_eq!(store.remove_pruned_sections(ONE_HEIGHT).unwrap(), 3);
    assert_eq!(stored_heights(&store)[0], 7);

    // Up to the floor and no further.
    let few_bytes = SectionRemovalLimits { bytes: 151, ..WIDE };
    assert_eq!(store.remove_pruned_sections(few_bytes).unwrap(), 2 * 3);
    assert_eq!(store.remove_pruned_sections(WIDE).unwrap(), 2 * 3);
    assert_eq!(store.remove_pruned_sections(WIDE).unwrap(), 0);
    assert_eq!(stored_heights(&store), [12, 13, 14, 15]);
}

#[test]
fn an_archive_and_the_blocks_it_held_before_it_was_pruned_stay() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = store_with_leftovers(&dir.path().join("db"), 1..=15);
    assert_eq!(store.remove_pruned_sections(WIDE).unwrap(), 0);
    assert_eq!(store.remove_pruned_sections(WIDE).unwrap(), 0);
    assert_eq!(stored_heights(&store).len(), 15);

    let mut store = store_with_leftovers(&dir.path().join("archive"), 4..=15);
    store.set_blocks_to_keep(-1);
    assert_eq!(store.remove_pruned_sections(WIDE).unwrap(), 0);
    assert_eq!(stored_heights(&store).len(), 12);
}

#[cfg(feature = "test-helpers")]
#[test]
fn a_pruned_store_opens_again_without_the_first_blocks_of_past_epochs() {
    // Those blocks carry the voted parameters. The store keeps its own copy.
    let dir = tempfile::tempdir().unwrap();
    let launch = ergo_validation::scala_launch_for_network(ergo_chain_spec::Network::Mainnet);
    let open = || {
        let voting = ergo_chain_spec::VotingParams {
            voting_length: 4,
            ..ergo_chain_spec::VotingParams::mainnet()
        };
        let path = dir.path().join("db");
        let cache = StateStore::DEFAULT_CACHE_BYTES;
        StateStore::open_with_cache_launch_voting(&path, cache, launch.clone(), voting)
    };
    let mut store = open().unwrap();
    store.initialize_genesis(&[]).unwrap();
    store.set_blocks_to_keep(2);
    for height in 1..=14 {
        let (sections, id, bytes) = header_at(height);
        store.store_header(&id, &bytes).unwrap();
        store
            .promote_header_to_height_index_for_test(height, &id)
            .unwrap();
        for section in sections {
            store.store_block_section(&section, &[7; 50]).unwrap();
        }
        let voted = (height % 4 == 0).then(|| {
            let mut params = launch.clone();
            params.epoch_start_height = height;
            params
        });
        let root = store.root_digest();
        store
            .apply_block_unchecked_with_voted_params(height, &id, &root, &[], voted)
            .unwrap();
    }
    assert_eq!(store.read_minimal_full_block_height().unwrap(), 12);
    assert_eq!(stored_heights(&store), [12, 13, 14]);
    drop(store);

    let store = open().unwrap();
    assert_eq!(store.chain_state().best_full_block_height, 14);
    assert_eq!(store.active_params().epoch_start_height, 12);
}

#[test]
fn a_prune_between_delivery_and_side_assembly_retires_the_section() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_with_leftovers(&dir.path().join("state.redb"), []);
    let (ids, header, _) = header_at(12);
    let id = ids[0];
    let tx = crate::begin_write_qr(&store.db).unwrap();
    tx.open_table(crate::store::SECTION_HEIGHT_INDEX)
        .unwrap()
        .insert(id.as_slice(), 12)
        .unwrap();
    tx.commit().unwrap();
    assert!(store
        .receive_block_section(id, header.to_vec(), 102)
        .unwrap()
        .is_empty());
    assert!(store.get_block_section(&id).unwrap().is_some());
    let reader = store.reader_handle();
    assert_eq!(reader.get_block_section(&id).unwrap(), None);
    assert_eq!(reader.get_modifier_type(&id).unwrap(), None);
    assert_eq!(
        reader.section_for_serving(&id).unwrap(),
        Some(header.to_vec())
    );
    assert_eq!(reader.modifier_type_for_serving(&id).unwrap(), Some(102));
    let tx = crate::begin_write_qr(&store.db).unwrap();
    tx.open_table(STATE_META)
        .unwrap()
        .insert(
            MINIMAL_FULL_BLOCK_HEIGHT_KEY,
            13u32.to_le_bytes().as_slice(),
        )
        .unwrap();
    tx.commit().unwrap();
    assert_eq!(reader.section_for_serving(&id).unwrap(), None);
    assert_eq!(reader.modifier_type_for_serving(&id).unwrap(), None);
    store.preserve_side_block(&header).unwrap();
    assert_eq!(store.get_block_section(&id).unwrap(), None);
    assert!(!store.reader_handle().block_sections_exist(&[id]).unwrap());
}
