#![allow(clippy::style, clippy::complexity, clippy::perf)]
//! Verifiers started from one unpacked tree behave as verifiers that each
//! unpack the proof themselves, whatever the other ones do.

use std::panic::{catch_unwind, AssertUnwindSafe};

use bytes::Bytes;
use ergo_avltree::authenticated_tree_ops::AuthenticatedTreeOps;
use ergo_avltree::batch_avl_verifier::{BatchAVLVerifier, UnpackedTree};
use ergo_avltree::operation::*;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

mod common;
use common::{generate_prover, generate_tree};

// ----- helpers -----

const KEY: usize = 2;

fn key(rng: &mut StdRng) -> ADKey {
    Bytes::from(vec![rng.random_range(1..255u8), rng.random_range(0..4u8)])
}

fn operation(rng: &mut StdRng) -> Operation {
    let kv = KeyValue {
        key: key(rng),
        value: Bytes::from(vec![rng.random::<u8>(); 3]),
    };
    match rng.random_range(0..6) {
        0 => Operation::Insert(kv),
        1 => Operation::Update(kv),
        2 => Operation::InsertOrUpdate(kv),
        3 => Operation::Remove(kv.key),
        4 => Operation::RemoveIfExists(kv.key),
        _ => Operation::Lookup(kv.key),
    }
}

/// Result and digest after each operation; `None` where there is none, after
/// which the verifier is not used again.
fn replay(
    verifier: Option<BatchAVLVerifier>,
    operations: &[Operation],
) -> Option<Vec<Option<(Option<Option<Bytes>>, Option<Bytes>)>>> {
    let mut verifier = verifier?;
    let mut steps = Vec::new();
    for operation in operations {
        let step = catch_unwind(AssertUnwindSafe(|| {
            let result = verifier.perform_one_operation(operation).ok();
            (result, verifier.digest())
        }))
        .ok();
        let panicked = step.is_none();
        steps.push(step);
        if panicked {
            break;
        }
    }
    Some(steps)
}

fn unpacked_by(f: impl FnOnce() -> Option<BatchAVLVerifier>) -> Option<BatchAVLVerifier> {
    catch_unwind(AssertUnwindSafe(f)).ok().flatten()
}

// ----- round-trips -----

#[test]
fn shared_and_own_trees_give_the_same_results() {
    let mut rng = StdRng::seed_from_u64(7);
    let (mut good, mut damaged_but_unpacked) = (0, 0);
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    for round in 0..400 {
        let mut prover = generate_prover(KEY, None);
        for _ in 0..rng.random_range(1..60) {
            let _ = prover.perform_one_operation(&operation(&mut rng));
        }
        prover.generate_proof();
        let digest = prover.digest().unwrap();
        let operations: Vec<Operation> = (0..rng.random_range(1..20))
            .map(|_| operation(&mut rng))
            .filter(|op| prover.perform_one_operation(op).is_ok())
            .collect();
        let mut proof = prover.generate_proof().to_vec();
        if round % 2 == 1 {
            // Change any byte, or one of the last, which are directions.
            let first = if rng.random() {
                0
            } else {
                proof.len().saturating_sub(4)
            };
            let at = rng.random_range(first..proof.len());
            proof[at] ^= 1 << rng.random_range(0..8);
        }
        let proof = Bytes::from(proof);

        let own = || {
            unpacked_by(|| {
                let tree = generate_tree(KEY, None);
                BatchAVLVerifier::new(&digest, &proof, tree, None, None).ok()
            })
        };
        let shared = catch_unwind(AssertUnwindSafe(|| {
            UnpackedTree::new(&proof, generate_tree(KEY, None)).ok()
        }))
        .ok()
        .flatten();
        let from_shared = || {
            shared
                .as_ref()
                .and_then(|t| t.verifier(&digest, &proof).ok())
        };

        let from_directions = || {
            shared.as_ref().and_then(|tree| {
                tree.verifier_with_directions(&digest, &proof[tree.packed_length()..])
                    .ok()
            })
        };
        let expected = replay(own(), &operations);
        match (&expected, round % 2) {
            (Some(_), 0) => good += 1,
            (Some(_), _) => damaged_but_unpacked += 1,
            _ => {}
        }
        // Other operations in between do not change what the next one sees.
        let others: Vec<Operation> = (0..10).map(|_| operation(&mut rng)).collect();
        assert_eq!(
            replay(from_shared(), &operations),
            expected,
            "round {round}"
        );
        assert_eq!(
            replay(from_directions(), &operations),
            expected,
            "directions round {round}"
        );
        let other_results = replay(own(), &others);
        assert_eq!(replay(from_shared(), &others), other_results);
        assert_eq!(replay(from_directions(), &others), other_results);
        assert_eq!(
            replay(from_shared(), &operations),
            expected,
            "round {round}"
        );
    }
    std::panic::set_hook(hook);
    assert_eq!(good, 200);
    assert!(damaged_but_unpacked > 10, "{damaged_but_unpacked}");
}

// ----- error paths -----

#[test]
fn another_digest_is_refused() {
    let mut prover = generate_prover(KEY, None);
    prover.generate_proof();
    let digest = prover.digest().unwrap();
    let mut rng = StdRng::seed_from_u64(1);
    let _ = prover.perform_one_operation(&Operation::Lookup(key(&mut rng)));
    let proof = prover.generate_proof();
    let tree = UnpackedTree::new(&proof, generate_tree(KEY, None)).unwrap();
    assert!(tree.verifier(&digest, &proof).is_ok());
    let mut other = digest.to_vec();
    other[0] ^= 1;
    assert!(tree.verifier(&Bytes::from(other), &proof).is_err());
    assert!(tree.verifier(&digest.slice(..32), &proof).is_err());
}

#[test]
fn resolving_a_label_reuses_only_unshared_cells() {
    use ergo_avltree::batch_node::{AVLTree, Node, NodeHeader};
    use std::rc::Rc;

    let tree = AVLTree::new(
        |digest| Node::LabelOnly(NodeHeader::new_persisted(Some(*digest), None)),
        KEY,
        None,
    );
    let mut child = Node::new_label(&[7; 32]);
    let original = Rc::as_ptr(&child);
    let resolved = tree.resolve(&mut child);
    assert_eq!(original, Rc::as_ptr(&child));
    assert!(Rc::ptr_eq(&child, &resolved));
    assert!(!child.borrow().is_new());

    let mut child = Node::new_label(&[8; 32]);
    let previous = child.clone();
    tree.resolve(&mut child);
    assert!(!Rc::ptr_eq(&previous, &child));
    assert!(previous.borrow().is_new());
    assert!(!child.borrow().is_new());

    let mut child = Node::new_label(&[9; 32]);
    let observer = Rc::downgrade(&child);
    tree.resolve(&mut child);
    assert!(observer.upgrade().is_none());
}
