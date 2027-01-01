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
