//! Header sync on a store bootstrapped from a NiPoPoW proof, driven by the
//! committed mainnet proof (suffix head 1,821,890) and the 187 mainnet
//! headers from 1,821,899 on. They replace the proof's last header, which
//! mainnet dropped after the capture, and cross two 128-block difficulty
//! boundaries whose windows reach into the proof's sparse prefix.

use std::path::Path;
use std::time::Instant;

use ergo_crypto::difficulty::DifficultyParams;
use ergo_p2p::message::CODE_REQUEST_MODIFIER;
use ergo_primitives::digest::blake2b256;
use ergo_ser::popow_proof::NipopowProof;
use ergo_state::chain::{ChainStateMeta, HeaderAvailability};
use ergo_state::store::StateStore;
use ergo_state::{ChainStateRead, HeaderSectionStore, StateBackendKind};
use ergo_sync::coordinator::{Action, SyncCoordinator};
use ergo_sync::executor::SyncExecutor;
use ergo_sync::header_proc::{find_header_id_at_height, HeaderProcessError};
use ergo_validation::context::ProtocolParams;
use ergo_validation::popow::NipopowProofExt;
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use tempfile::TempDir;

const SUFFIX_HEAD: u32 = 1_821_890;
const PROOF_TIP: u32 = 1_821_899;
/// First height of the following headers.
const FIRST: u32 = PROOF_TIP;
const LAST: u32 = 1_822_085;
/// Heights whose headers the first two recalculations after the proof read
/// from its sparse prefix.
const FIRST_BOUNDARY: u32 = 1_821_952;

// ----- helpers -----

fn vector(name: &str) -> String {
    format!(
        "{}/../test-vectors/mainnet/nipopow/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// The committed proof without two prefix headers just below the suffix head.
/// A served proof often lacks some of these; nothing else in it changes.
fn proof_with_holes() -> NipopowProof {
    let bytes = std::fs::read(vector("proof_m6_k10.scala.bin")).unwrap();
    let mut proof = ergo_ser::popow_proof::deserialize_nipopow_proof(&bytes).unwrap();
    assert!(proof.is_valid(&DifficultyParams::mainnet()));
    assert_eq!(proof.suffix_head.header.height, SUFFIX_HEAD);
    proof
        .prefix
        .retain(|p| !matches!(p.header.height, 1_821_884 | 1_821_886));
    proof
}

fn following_headers() -> Vec<([u8; 32], Vec<u8>)> {
    let text = std::fs::read_to_string(vector("headers_after_proof_1821899_1822085.hex")).unwrap();
    text.lines()
        .map(|line| {
            let bytes = hex::decode(line).unwrap();
            (*blake2b256(&bytes).as_bytes(), bytes)
        })
        .collect()
}

fn open(path: &Path) -> StateBackendKind {
    StateBackendKind::Utxo(StateStore::open(path).unwrap())
}

fn booted(store: &StateBackendKind) -> SyncExecutor {
    let mut executor = SyncExecutor::new(
        ProtocolParams::mainnet_default(),
        DifficultyParams::mainnet(),
    );
    executor.hydrate_from_store(store).unwrap();
    executor.load_header_index(store).unwrap();
    executor
}

fn feed(
    executor: &mut SyncExecutor,
    store: &mut StateBackendKind,
    headers: &[([u8; 32], Vec<u8>)],
) -> Vec<Action> {
    let actions = headers
        .iter()
        .map(|(id, bytes)| Action::ValidateHeader {
            peer: "10.0.0.7:9030".parse().unwrap(),
            modifier_id: *id,
            header_bytes: bytes.clone(),
        })
        .collect();
    executor.execute_all(actions, store, &mut SyncCoordinator::new(0), Instant::now())
}

fn penalizes(actions: &[Action]) -> bool {
    actions.iter().any(|a| matches!(a, Action::Penalize { .. }))
}

fn sparse_bounds(store: &StateBackendKind) -> (u32, u32) {
    match store.chain_state_meta().header_availability {
        HeaderAvailability::PoPowSparse {
            dense_from_height,
            proof_suffix_height,
        } => (dense_from_height, proof_suffix_height),
        HeaderAvailability::Dense => panic!("expected a sparse store"),
    }
}

/// Rewrite the store to what 0.17.0 left after applying the same proof: no
/// recorded proof chain, and a dense range claimed from `suffix_head - 9`
/// with index rows only for the headers the proof carried.
fn downgrade_layout(path: &Path) {
    const CHAIN_STATE: TableDefinition<&str, &[u8]> = TableDefinition::new("chain_state_meta");
    const STATE_META: TableDefinition<&str, &[u8]> = TableDefinition::new("state_meta");
    const INDEX: TableDefinition<u64, &[u8]> = TableDefinition::new("header_chain_index");
    const BY_HEIGHT: TableDefinition<u64, &[u8]> = TableDefinition::new("headers_by_height");
    let db = redb::Database::open(path).unwrap();
    let rows: Vec<(u64, Vec<u8>)> = {
        let txn = db.begin_read().unwrap();
        let table = txn.open_table(BY_HEIGHT).unwrap();
        table
            .range(u64::from(SUFFIX_HEAD - 9)..=u64::from(SUFFIX_HEAD))
            .unwrap()
            .map(|row| row.map(|(k, v)| (k.value(), v.value().to_vec())).unwrap())
            .collect()
    };
    assert_eq!(rows.len(), 8, "two of the ten heights are not in the proof");
    let txn = db.begin_write().unwrap();
    {
        let mut meta = txn.open_table(STATE_META).unwrap();
        assert!(meta.remove("popow_chain").unwrap().is_some());
        let mut index = txn.open_table(INDEX).unwrap();
        for (height, id) in rows {
            index.insert(height, id.as_slice()).unwrap();
        }
        let mut chain = txn.open_table(CHAIN_STATE).unwrap();
        let mut cs =
            ChainStateMeta::deserialize(chain.get("chain_state").unwrap().unwrap().value())
                .unwrap();
        cs.header_availability = HeaderAvailability::PoPowSparse {
            dense_from_height: SUFFIX_HEAD - 9,
            proof_suffix_height: SUFFIX_HEAD,
        };
        chain
            .insert("chain_state", cs.serialize().as_slice())
            .unwrap();
    }
    txn.commit().unwrap();
}

/// Feed every following header in peer-sized batches, restarting once
/// between the two boundaries, and check the resulting chain.
fn sync_past_both_boundaries(path: &Path) {
    let headers = following_headers();
    let split = (FIRST_BOUNDARY + 20 - FIRST) as usize;
    for part in [&headers[..split], &headers[split..]] {
        let mut store = open(path);
        let mut executor = booted(&store);
        for batch in part.chunks(40) {
            assert!(!penalizes(&feed(&mut executor, &mut store, batch)));
        }
        assert_eq!(executor.orphan_headers_len(), 0);
    }
    let store = open(path);
    let tip = store.chain_state_meta();
    assert_eq!(tip.best_header_height, LAST);
    assert_eq!(tip.best_header_id, headers.last().unwrap().0);
}

// ----- happy path -----

#[test]
fn headers_after_a_proof_cross_difficulty_boundaries_and_restarts() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("state.redb");
    StateStore::open(&path)
        .unwrap()
        .apply_popow_proof(&proof_with_holes())
        .unwrap();
    sync_past_both_boundaries(&path);
}

#[test]
fn a_store_left_by_an_older_version_is_repaired_at_open_and_syncs() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("state.redb");
    StateStore::open(&path)
        .unwrap()
        .apply_popow_proof(&proof_with_holes())
        .unwrap();
    let applied = {
        let store = open(&path);
        let heights = SUFFIX_HEAD - 9..=SUFFIX_HEAD;
        (
            sparse_bounds(&store),
            heights
                .map(|h| store.get_header_id_at_height(h).unwrap())
                .collect::<Vec<_>>(),
        )
    };
    downgrade_layout(&path);

    let store = open(&path);
    assert_eq!(sparse_bounds(&store), applied.0);
    let index: Vec<_> = (SUFFIX_HEAD - 9..=SUFFIX_HEAD)
        .map(|h| store.get_header_id_at_height(h).unwrap())
        .collect();
    assert_eq!(index, applied.1);
    drop(store);
    sync_past_both_boundaries(&path);
}

// ----- ancestor lookup -----

#[test]
fn the_dense_range_starts_above_the_headers_the_proof_lacks() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
    store.apply_popow_proof(&proof_with_holes()).unwrap();
    let store = StateBackendKind::Utxo(store);
    assert_eq!(sparse_bounds(&store), (1_821_887, SUFFIX_HEAD));
    assert_eq!(store.read_minimal_full_block_height().unwrap(), 1_821_887);
    assert_eq!(booted(&store).header_index_len(), 13); // 1,821,887..=1,821,899
}

#[test]
fn an_ancestor_below_the_proof_ignores_a_fork_at_the_same_height() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
    let proof = proof_with_holes();
    store.apply_popow_proof(&proof).unwrap();
    let target = FIRST_BOUNDARY - 128;
    let expected = proof
        .prefix
        .iter()
        .find(|p| p.header.height == target)
        .map(|p| ergo_ser::header::serialize_header(&p.header).unwrap().1)
        .unwrap();
    // Another chain now leads the per-height row.
    store
        .promote_header_to_height_index_for_test(target, &[0xAB; 32])
        .unwrap();
    assert_eq!(
        store.header_ids_at_height_all(target).unwrap(),
        vec![[0xAB; 32], *expected.as_bytes()]
    );
    let tip = store.chain_state_meta().best_header_id;
    assert_eq!(
        find_header_id_at_height(&store, &tip, PROOF_TIP, target).unwrap(),
        *expected.as_bytes()
    );
}

// ----- error paths -----

#[test]
fn a_missing_epoch_header_is_requested_and_the_header_is_held() {
    // Drop one header the first recalculation needs. A valid proof always
    // carries it; the store must still not compute with a shorter window.
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
    let mut proof = proof_with_holes();
    let target = FIRST_BOUNDARY - 256;
    proof.prefix.retain(|p| p.header.height != target);
    store.apply_popow_proof(&proof).unwrap();
    let tip = store.chain_state_meta().best_header_id;
    // Parent links end just below 1,821,887, whose parent the proof lacks.
    let lowest_linked = proof
        .prefix
        .iter()
        .find(|p| p.header.height == 1_821_887)
        .unwrap();
    let expected_missing = *lowest_linked.header.parent_id.as_bytes();
    assert!(matches!(
        find_header_id_at_height(&store, &tip, PROOF_TIP, target),
        Err(HeaderProcessError::EpochHeaderMissing { height, missing_id: Some(id) })
            if height == target && id == expected_missing
    ));

    let mut store = StateBackendKind::Utxo(store);
    let mut executor = booted(&store);
    let headers = following_headers();
    let through_boundary = (FIRST_BOUNDARY + 2 - FIRST) as usize;
    let actions = feed(&mut executor, &mut store, &headers[..through_boundary]);
    assert!(!penalizes(&actions));
    assert_eq!(store.chain_state_meta().best_header_height, FIRST_BOUNDARY);
    assert_eq!(executor.orphan_headers_len(), 1);
    let requested = actions.iter().any(|action| {
        matches!(action, Action::SendToPeer { code, payload, .. }
            if *code == CODE_REQUEST_MODIFIER
                && payload.windows(32).any(|w| w == expected_missing))
    });
    assert!(requested, "the missing ancestor is requested by id");

    // The same header again neither grows the buffer nor is penalized.
    let again = feed(
        &mut executor,
        &mut store,
        &headers[through_boundary - 1..through_boundary],
    );
    assert!(!penalizes(&again));
    assert_eq!(executor.orphan_headers_len(), 1);
}
