//! The authenticated batch proof of one block's changes, taken from the tree
//! that applies them.
//!
//! The proof lists the nodes of the parent tree that the block's operations
//! visited, followed by the path of every operation (`BatchAVLProver` in
//! `ergo-avltree` describes the format). An insert or a removal rewrites every
//! node it visits, so the change log already holds those nodes as they were in
//! the parent tree, each internal one with the labels of its children. What is
//! left to record are the paths and the nodes that lookups visit.
//!
//! [`crate::store::StateStore::regenerate_ad_proofs`] builds the same bytes
//! with a separate prover and stays the reference.

use std::borrow::Cow;

use ergo_primitives::digest::Digest32;

use super::changelog::NodeChange;
use super::node::{AvlNode, NodeId, NodeMap, NodeSet};
use super::tree::AvlTree;
use crate::box_proof::{valid_ids, MAX_BOX_PROOF_BYTES, MAX_BOX_PROOF_HEIGHT};
use crate::store::StateError;

const LEAF: u8 = 2;
const LABEL: u8 = 3;
const END_OF_TREE: u8 = 4;

/// What a proof needs besides the change log.
#[derive(Debug)]
pub(super) struct ProofRecorder {
    root: NodeId,
    root_label: Digest32,
    /// Nodes with this id or a higher one are not in the parent tree.
    first_new: NodeId,
    /// One bit per comparison, set for a step to the left, lowest bit first.
    directions: Vec<u8>,
    steps: usize,
    looked_up: NodeSet,
}

impl ProofRecorder {
    fn new(tree: &AvlTree) -> Self {
        Self {
            root: tree.root_id(),
            root_label: tree.root_label(),
            first_new: tree.next_id(),
            directions: Vec::new(),
            steps: 0,
            looked_up: NodeSet::default(),
        }
    }

    pub(super) fn step(&mut self, left: bool) {
        let bit = self.steps & 7;
        if bit == 0 {
            self.directions.push(u8::from(left));
        } else if left {
            *self.directions.last_mut().expect("a byte was pushed") |= 1 << bit;
        }
        self.steps += 1;
    }

    fn pack(self, tree: &AvlTree, revealed: NodeMap<&AvlNode>) -> Result<Vec<u8>, StateError> {
        let mut packer = Packer {
            tree,
            revealed,
            looked_up: self.looked_up,
            out: Vec::new(),
            previous_leaf: false,
        };
        packer.pack(self.root, &self.root_label)?;
        let mut proof = packer.out;
        proof.push(END_OF_TREE);
        proof.extend_from_slice(&self.directions);
        Ok(proof)
    }
}

struct Packer<'a> {
    tree: &'a AvlTree,
    // Before-images for a block, or just the requested paths for a read.
    revealed: NodeMap<&'a AvlNode>,
    looked_up: NodeSet,
    out: Vec<u8>,
    previous_leaf: bool,
}

impl Packer<'_> {
    fn pack(&mut self, id: NodeId, label: &Digest32) -> Result<(), StateError> {
        let node = match self.revealed.get(&id) {
            Some(before) => Cow::Borrowed(*before),
            // Not changed by the block, so it is still as in the parent tree.
            None if self.looked_up.contains(&id) => Cow::Owned(self.tree.prover_node(id)?),
            None => {
                self.out.push(LABEL);
                self.out.extend_from_slice(label.as_bytes());
                self.previous_leaf = false;
                return Ok(());
            }
        };
        match node.as_ref() {
            AvlNode::Leaf {
                key,
                value,
                next_key,
                ..
            } => {
                self.out.push(LEAF);
                if !self.previous_leaf {
                    self.out.extend_from_slice(key);
                }
                self.out.extend_from_slice(next_key);
                self.out
                    .extend_from_slice(&(value.len() as u32).to_be_bytes());
                self.out.extend_from_slice(value);
                self.previous_leaf = true;
            }
            AvlNode::Internal {
                left,
                right,
                balance,
                left_label,
                right_label,
                ..
            } => {
                let (Some(left_label), Some(right_label)) = (left_label, right_label) else {
                    return Err(StateError::InternalInvariant {
                        what: "block proof: parent node without child labels",
                    });
                };
                self.pack(*left, left_label)?;
                self.pack(*right, right_label)?;
                self.out.push(*balance as u8);
            }
        }
        Ok(())
    }
}

impl AvlTree {
    /// Record the operations that follow, for [`Self::finish_proof`]. The
    /// change log must be empty.
    pub(crate) fn begin_proof(&mut self) {
        debug_assert!(self.change_log.is_empty());
        self.recorder = Some(Box::new(ProofRecorder::new(self)));
    }

    /// Look `key` up as an operation of the proof. The key may be absent.
    pub(crate) fn lookup_for_proof(&mut self, key: &[u8; 32]) -> Result<(), StateError> {
        let Some(mut recorder) = self.recorder.take() else {
            return Err(StateError::InternalInvariant {
                what: "block proof: lookup without a recorder",
            });
        };
        let mut id = self.root_id();
        loop {
            recorder.looked_up.insert(id);
            match self.prover_node(id)? {
                AvlNode::Leaf { .. } => break,
                AvlNode::Internal {
                    key: separator,
                    left,
                    right,
                    ..
                } => {
                    let go_left = *key < separator;
                    recorder.step(go_left);
                    id = if go_left { left } else { right };
                }
            }
        }
        self.recorder = Some(recorder);
        Ok(())
    }

    /// The proof of every operation since [`Self::begin_proof`]. Call it
    /// before the change log is taken.
    pub(crate) fn finish_proof(&mut self) -> Result<Vec<u8>, StateError> {
        let Some(recorder) = self.recorder.take() else {
            return Err(StateError::InternalInvariant {
                what: "block proof: finished without a recorder",
            });
        };
        let changed = self
            .change_log
            .changes()
            .iter()
            .filter_map(|change| match change {
                NodeChange::Modified(id, before) if *id < recorder.first_new => Some((*id, before)),
                _ => None,
            })
            .collect();
        recorder.pack(self, changed)
    }

    /// Collect the union of the lookup paths, without touching the block
    /// recorder or its change log. One arena read per distinct node, at
    /// most 8 * (64 + 1), and no reads when packing the collected nodes.
    pub(crate) fn prove_box_lookups(
        &self,
        expected_root: &[u8; 33],
        ids: &[[u8; 32]],
    ) -> Result<Option<Vec<u8>>, StateError> {
        if !valid_ids(ids) {
            return Err(StateError::InvalidPrecondition {
                what: "invalid box lookup proof keys",
            });
        }
        if self.root_digest().as_bytes() != expected_root
            || self.tree_height() > MAX_BOX_PROOF_HEIGHT
        {
            return Ok(None);
        }
        let _reads = self.begin_read_session();
        let mut recorder = ProofRecorder::new(self);
        let mut paths = NodeMap::default();
        let mut value_budget = MAX_BOX_PROOF_BYTES;
        for key in ids {
            let mut id = recorder.root;
            let end = recorder.steps + usize::from(self.tree_height());
            loop {
                use std::collections::hash_map::Entry;
                let node = match paths.entry(id) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => {
                        // prover_node may rebuild an entire legacy subtree
                        // to recover missing labels. Never do that for a peer.
                        let node = self.get_node(id).ok_or(StateError::InternalInvariant {
                            what: "box lookup proof: node missing from arena",
                        })?;
                        if let AvlNode::Leaf { value, .. } = &node {
                            let Some(left) = value_budget.checked_sub(value.len()) else {
                                return Ok(None);
                            };
                            value_budget = left;
                        }
                        entry.insert(node)
                    }
                };
                match node {
                    AvlNode::Leaf { .. } => break,
                    AvlNode::Internal {
                        key: separator,
                        left,
                        right,
                        left_label: Some(_),
                        right_label: Some(_),
                        ..
                    } if recorder.steps < end => {
                        let go_left = *key < *separator;
                        recorder.step(go_left);
                        id = if go_left { *left } else { *right };
                    }
                    AvlNode::Internal { .. } => return Ok(None),
                }
            }
        }
        let revealed = paths.iter().map(|(&id, node)| (id, node)).collect();
        let proof = recorder.pack(self, revealed)?;
        Ok((proof.len() <= MAX_BOX_PROOF_BYTES).then_some(proof))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::dry_run::{apply_change_set_via_prover, DryRunInsertMap, DryRunRemoveMap};
    use ergo_primitives::digest::blake2b256;

    // ----- helpers -----

    fn key(index: u64) -> [u8; 32] {
        *blake2b256(&index.to_be_bytes()).as_bytes()
    }

    fn empty_tree() -> AvlTree {
        let mut tree = AvlTree::new();
        tree.take_change_log();
        tree
    }

    /// Deterministic numbers, so that a failure can be repeated.
    struct Numbers(u64);

    impl Numbers {
        fn below(&mut self, end: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % end as u64) as usize
        }
    }

    /// Apply one block's operations and return its proof, after comparing it
    /// and the new root with the reference prover's.
    fn apply_and_compare(
        tree: &mut AvlTree,
        lookups: &[[u8; 32]],
        removed: &DryRunRemoveMap,
        inserted: &DryRunInsertMap,
    ) -> Vec<u8> {
        let (root, expected) =
            apply_change_set_via_prover(tree, lookups, removed, inserted).unwrap();
        tree.begin_proof();
        for key in lookups {
            tree.lookup_for_proof(key).unwrap();
        }
        for key in removed.keys() {
            tree.remove(key).unwrap();
        }
        for (key, value) in inserted {
            assert!(tree.insert(*key, value.clone()).is_none());
        }
        let proof = tree.finish_proof().unwrap();
        assert_eq!(tree.root_digest(), root);
        assert_eq!(proof, expected);
        tree.take_change_log();
        proof
    }

    // ----- happy path -----

    #[test]
    fn proofs_of_random_blocks_equal_the_reference_provers() {
        for seed in 1..=40u64 {
            let mut numbers = Numbers(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let mut tree = empty_tree();
            let mut present: Vec<u64> = Vec::new();
            let mut next = seed * 1_000_000;
            for _ in 0..60 {
                let mut removed = DryRunRemoveMap::new();
                let mut inserted = DryRunInsertMap::new();
                // Trees from empty to a few hundred leaves, shrinking and
                // growing, so that every rotation occurs.
                let shrink = numbers.below(3) == 0;
                for _ in 0..numbers.below(if shrink { 40 } else { 8 }) {
                    if !present.is_empty() {
                        let at = numbers.below(present.len());
                        removed.insert(key(present.swap_remove(at)), ());
                    }
                }
                let lookups: Vec<_> = (0..numbers.below(6))
                    .map(|_| match numbers.below(4) {
                        0 => key(next + 5),
                        1 if !removed.is_empty() => {
                            *removed.keys().nth(numbers.below(removed.len())).unwrap()
                        }
                        _ if !present.is_empty() => key(present[numbers.below(present.len())]),
                        _ => key(0),
                    })
                    .collect();
                for _ in 0..numbers.below(if shrink { 4 } else { 24 }) {
                    inserted.insert(key(next), vec![next as u8; numbers.below(90)]);
                    present.push(next);
                    next += 1;
                }
                apply_and_compare(&mut tree, &lookups, &removed, &inserted);
            }
        }
    }

    #[test]
    fn a_tree_can_be_emptied_and_filled_again() {
        let mut tree = empty_tree();
        let boxes = |range: std::ops::Range<u64>| -> DryRunInsertMap {
            range.map(|i| (key(i), vec![i as u8; 40])).collect()
        };
        let none = DryRunRemoveMap::new();
        apply_and_compare(&mut tree, &[], &none, &DryRunInsertMap::new());
        apply_and_compare(&mut tree, &[key(1)], &none, &boxes(0..50));
        let all: DryRunRemoveMap = (0..50).map(|i| (key(i), ())).collect();
        apply_and_compare(&mut tree, &[key(1), key(99)], &all, &DryRunInsertMap::new());
        apply_and_compare(&mut tree, &[key(1)], &none, &boxes(50..60));
        let some = (50..60).map(|i| (key(i), ())).collect();
        apply_and_compare(&mut tree, &[], &some, &boxes(60..100));
    }

    #[test]
    fn nodes_without_stored_child_labels_give_the_same_proof() {
        let mut tree = empty_tree();
        for i in 0..200 {
            tree.insert(key(i), vec![i as u8; 30]);
        }
        tree.take_change_log();
        for (id, mut node) in tree.all_nodes() {
            if let AvlNode::Internal {
                left_label,
                right_label,
                label,
                ..
            } = &mut node
            {
                (*left_label, *right_label, *label) = (None, None, None);
            }
            tree.load_node(id, node);
        }
        let removed = (0..20).map(|i| (key(i), ())).collect();
        let inserted = (300..340).map(|i| (key(i), vec![1; 10])).collect();
        apply_and_compare(
            &mut tree,
            &[key(100), key(5), key(999)],
            &removed,
            &inserted,
        );
    }

    // ----- error paths -----

    #[test]
    fn a_proof_needs_a_recorder_and_ends_with_a_reset() {
        let mut tree = empty_tree();
        assert!(tree.finish_proof().is_err());
        assert!(tree.lookup_for_proof(&key(1)).is_err());
        tree.begin_proof();
        tree.reset(tree.root_id(), 0, tree.next_id(), tree.root_label());
        assert!(tree.finish_proof().is_err());
    }
}
