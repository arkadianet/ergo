//! `CommittedSnapshot::prove_boxes` against the prover of the Scala node, and
//! beside a node that applies blocks.

use std::sync::atomic::{AtomicBool, Ordering};

use ergo_primitives::digest::{blake2b256, ADDigest};
use ergo_sigma::avl::AvlVerifier;
use ergo_state::store::StateStore;

use crate::digest_chain_1_200::{init_genesis, TestFixtures};

type Id = [u8; 32];

const BLOCKS: u32 = 60;

fn key(n: u32) -> Id {
    *blake2b256(&n.to_be_bytes()).as_bytes()
}

/// The tree of `scripts/jvm_box_proof_oracle/BoxProofs.scala`.
fn scala_boxes() -> Vec<(Id, Vec<u8>)> {
    (0..200)
        .map(|n| (key(n), vec![n as u8; 40 + n as usize % 7]))
        .collect()
}

fn store(boxes: &[(Id, Vec<u8>)]) -> (tempfile::TempDir, StateStore) {
    let dir = tempfile::tempdir().unwrap();
    let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
    store.initialize_genesis(boxes).unwrap();
    (dir, store)
}

/// What a client does: look the ids up in the proof, against a root it trusts.
fn verify(root: &ADDigest, proof: &[u8], ids: &[Id]) -> Option<Vec<Option<Vec<u8>>>> {
    let verify = || {
        let mut verifier =
            AvlVerifier::new(root.as_bytes(), proof, 32, None, Some(ids.len()), None).ok()?;
        let found = ids
            .iter()
            .map(|id| verifier.lookup(id).ok())
            .collect::<Option<Vec<_>>>()?;
        (verifier.digest()?.as_slice() == root.as_bytes()).then_some(found)
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(verify)).unwrap_or(None)
}

#[derive(serde::Deserialize)]
struct Vectors {
    root: String,
    cases: Vec<Case>,
}

#[derive(serde::Deserialize)]
struct Case {
    name: String,
    /// Ids the Scala node leaves out of the proof.
    failed: usize,
    ids: Vec<String>,
    proof: String,
}

#[test]
fn proofs_are_the_bytes_of_the_scala_node() {
    let text = std::fs::read_to_string("../test-vectors/scala/box_proofs.json").unwrap();
    let vectors: Vectors = serde_json::from_str(&text).unwrap();
    assert_eq!(vectors.cases.len(), 8);
    let boxes = scala_boxes();
    let (_dir, store) = store(&boxes);
    let state = store.committed_snapshot().unwrap().unwrap();
    let root = state.state_root();
    assert_eq!(hex::encode(root.as_bytes()), vectors.root);

    for case in vectors.cases {
        let ids: Vec<Id> = case
            .ids
            .iter()
            .filter_map(|id| hex::decode(id).unwrap().try_into().ok())
            .collect();
        if case.failed > 0 {
            // Refused here; Scala answers a proof of the other ids.
            assert!(state.prove_boxes(&ids).is_err(), "{}", case.name);
            let proof = state.prove_boxes(&ids[..1]).unwrap();
            assert_eq!(hex::encode(proof), case.proof, "{}", case.name);
            continue;
        }
        let proof = state.prove_boxes(&ids).unwrap();
        assert_eq!(hex::encode(&proof), case.proof, "{}", case.name);
        // The peer service reads the applied tree directly. Its stricter
        // key policy permits these four Scala vectors. The synthetic values
        // here are unrelated to their IDs, so compare the encoding only.
        let peer = store.prove_box_lookups(root.as_bytes(), &ids);
        match case.name.as_str() {
            "present" | "absent" | "mixed" | "mixed reversed" => {
                assert_eq!(peer.unwrap().as_ref(), Some(&proof), "{}", case.name);
            }
            "empty" | "repeated" | "many" => assert!(peer.is_err(), "{}", case.name),
            _ => panic!("unclassified Scala fixture {}", case.name),
        }
        let expected: Vec<_> = ids
            .iter()
            .map(|id| boxes.iter().find(|(k, _)| k == id).map(|(_, v)| v.clone()))
            .collect();
        assert_eq!(verify(&root, &proof, &ids), Some(expected), "{}", case.name);
    }
}

#[test]
fn a_changed_id_proof_or_root_does_not_verify() {
    let (_dir, store) = store(&scala_boxes());
    let state = store.committed_snapshot().unwrap().unwrap();
    let root = state.state_root();
    let ids = [key(7), key(9001), key(42)];
    let proof = state.prove_boxes(&ids).unwrap();
    assert!(verify(&root, &proof, &ids).is_some());

    // Another id, present or not, needs a path the proof does not hold.
    for other in [key(150), key(9002)] {
        assert_eq!(verify(&root, &proof, &[key(7), key(9001), other]), None);
    }
    for at in (0..proof.len() - 4).step_by(11) {
        let mut changed = proof.clone();
        changed[at] ^= 1;
        assert_eq!(verify(&root, &changed, &ids), None, "byte {at}");
    }
    let mut other_root = *root.as_bytes();
    other_root[5] ^= 1;
    assert_eq!(
        verify(&ADDigest::from_bytes(other_root), &proof, &ids),
        None
    );
}

/// Mainnet blocks are applied while proofs are made. Each proof
/// belongs to the block it names, and that block's header has its root.
#[test]
fn a_proof_belongs_to_one_block_while_blocks_are_applied() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
    init_genesis(&mut store);
    let fixtures = TestFixtures::load();
    let reader = store.reader_handle();
    let ids: Vec<Id> = fixtures.output_ids().chain([key(1)]).collect();
    let done = AtomicBool::new(false);

    let heights = std::thread::scope(|scope| {
        let prover = scope.spawn(|| {
            let mut heights = std::collections::BTreeSet::new();
            let mut last = false;
            while !last {
                last = done.load(Ordering::Acquire);
                let state = reader.committed_snapshot().unwrap().unwrap();
                let height = state.best_full_block_height();
                let proof = state.prove_boxes(&ids).unwrap();
                if height == 0 {
                    continue;
                }
                assert_eq!(state.best_full_block_id(), fixtures.header_id(height));
                let root = fixtures.expected_digest(height);
                let found = verify(&root, &proof, &ids).expect("the proof verifies");
                for (id, bytes) in ids.iter().zip(&found) {
                    assert_eq!(*bytes, state.lookup_box(id).unwrap());
                }
                // Every block has made boxes that were not there before it.
                assert!(found.iter().any(Option::is_some));
                assert_eq!(found.last().unwrap(), &None);
                heights.insert(height);
            }
            heights
        });
        for height in 1..=BLOCKS {
            fixtures.apply_block(&mut store, height);
        }
        done.store(true, Ordering::Release);
        prover.join().unwrap()
    });
    assert_eq!(heights.last(), Some(&BLOCKS));
    assert!(heights.len() > 1, "no proof was made between two blocks");
}
