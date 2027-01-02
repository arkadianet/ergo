use crate::authenticated_tree_ops::*;
use crate::batch_node::*;
use crate::operation::*;
use alloc::vec::Vec;
use anyhow::*;
use byteorder::{BigEndian, ByteOrder};
use bytes::Bytes;

/// Maximum allowed value length for variable-length values read from a proof.
/// Matching the 4 MiB cap in scrypto's BatchAVLVerifier (PR #117).
const MAX_VALUE_LENGTH: usize = 4_194_304;

///
/// Implements the batch AVL verifier from https://eprint.iacr.org/2016/994
///
/// @param keyLength        - length of keys in tree
/// @param valueLengthOpt   - length of values in tree. None if it is not fixed
/// @param maxNumOperations - option the maximum number of operations that this proof
///                         can be for, to limit running time in case of malicious proofs.
///                         If None, running time limits will not be enforced.
/// @param maxDeletes       - at most, how many of maxNumOperations can be deletions;
///                         for a tighter running time bound and better attack protection.
///                         If None, defaults to maxNumOperations.
///
pub struct BatchAVLVerifier {
    proof: SerializedAdProof,
    // Byte offset of proof[0] in the complete proof. Bit cursors stay
    // absolute so zero retains its special meaning for last_right_step.
    proof_offset: usize,
    max_num_operations: Option<usize>,
    max_deletes: Option<usize>,
    base: AuthenticatedTreeOpsBase,
    // Keeps track of where we are in the
    //  "directions" part of the proof
    directions_index: usize,
    // Keeps track of the last time we took a right step
    // when going down the tree; needed for deletions
    last_right_step: usize,
    // Keeps track of where we are when replaying directions a second time; needed for deletions
    replay_index: usize,
}

impl BatchAVLVerifier {
    pub fn new(
        starting_digest: &ADDigest,
        proof: &SerializedAdProof,
        tree: AVLTree,
        max_num_operations: Option<usize>,
        max_deletes: Option<usize>,
    ) -> Result<BatchAVLVerifier> {
        let mut verifier = BatchAVLVerifier {
            proof: proof.clone(),
            proof_offset: 0,
            max_num_operations,
            max_deletes,
            base: AuthenticatedTreeOpsBase::new(tree, false),
            directions_index: 0,
            last_right_step: 0,
            replay_index: 0,
        };
        verifier.reconstruct_tree(starting_digest)?;
        Ok(verifier)
    }

    fn direction_bit(&self, bit: usize) -> bool {
        self.proof[(bit >> 3) - self.proof_offset] & (1 << (bit & 7)) != 0
    }

    /// Check a standalone proof after successful lookups on a fresh
    /// [`Self::new`] verifier. Every revealed node must be on a lookup
    /// path, and only zero padding to the next byte may remain. Do not
    /// use this with shared trees, whose visited flags can span verifiers.
    /// Ordinary batch and script proofs do not require this extra check.
    pub fn lookup_proof_consumed(&self) -> bool {
        if self.directions_index.div_ceil(8) != self.proof_offset + self.proof.len() {
            return false;
        }
        let used = self.directions_index % 8;
        if used != 0 && self.proof.last().is_none_or(|byte| byte >> used != 0) {
            return false;
        }
        let Some(root) = &self.base.tree.root else {
            return false;
        };
        let mut pending = Vec::new();
        pending.push(root.clone());
        while let Some(node) = pending.pop() {
            match &*node.borrow() {
                Node::LabelOnly(_) => {}
                Node::Leaf(leaf) if leaf.hdr.visited => {}
                Node::Internal(inner) if inner.hdr.visited => {
                    pending.push(inner.left.clone());
                    pending.push(inner.right.clone());
                }
                _ => return false,
            }
        }
        true
    }

    // Will be None if the proof is not correct and thus a tree cannot be reconstructed
    fn reconstruct_tree(&mut self, starting_digest: &ADDigest) -> Result<()> {
        ensure!(self.base.tree.key_length > 0);
        ensure!(starting_digest.len() == DIGEST_LENGTH + 1);
        self.base.tree.height = (starting_digest.last().unwrap() & 0xffu8) as usize;
        ensure!(self.base.tree.height < 256);

        let max_nodes = if self.max_num_operations.is_some() {
            // compute the maximum number of nodes the proof can contain according to
            // https://eprint.iacr.org/2016/994 Appendix B last paragraph

            // First compute log (number of operations), rounded up
            let mut log_num_ops = 0;
            let mut temp = 1;
            let real_num_operations = self.max_num_operations.unwrap_or(0);
            while temp < real_num_operations {
                temp = temp * 2;
                log_num_ops += 1
            }

            // compute maximum height that the tree can be before an operation
            temp = 1 + core::cmp::max(self.base.tree.height, log_num_ops);
            let hnew = temp + temp / 2; // this will replace 1.4405 from the paper with 1.5 and will round down, which is safe, because hnew is an integer
            let real_max_deletes = self.max_deletes.unwrap_or(real_num_operations);
            // Note: this is quite likely a lot more than there will really be nodes
            (real_num_operations + real_max_deletes) * (2 * self.base.tree.height + 1)
                + real_max_deletes * hnew
                + 1 // +1 needed in case numOperations == 0
        } else {
            0
        };

        let limit = self.max_num_operations.map(|_| max_nodes);
        let (root, packed_length) = unpack_tree(&self.proof, &self.base.tree, limit)?;
        ensure!(starting_digest.starts_with(&self.base.tree.label(&root)));
        self.base.tree.root = Some(root);
        self.directions_index = packed_length * 8; // Directions start right after the packed tree
        Ok(())
    }

    ///
    /// If operation.key exists in the tree and the operation succeeds,
    /// returns Success(Some(v)), where v is the value associated with operation.key
    /// before the operation. The returned bytes may share the proof's
    /// backing storage. Copy them to retain a value independently.
    /// If operation.key does not exists in the tree and the operation succeeds, returns Success(None).
    /// Returns Failure if the operation fails or the proof does not verify.
    /// After one failure, all subsequent operations will fail and digest
    /// is None.
    ///
    /// @param operation
    /// @return - Success(Some(old value)), Success(None), or Failure
    ///
    pub fn perform_one_operation(&mut self, operation: &Operation) -> Result<Option<ADValue>> {
        self.replay_index = self.directions_index;
        let root = self
            .base
            .tree
            .root
            .as_ref()
            .ok_or_else(|| anyhow!("Empty tree"))?
            .clone();
        let res = self.return_result_of_one_operation(operation, &root);
        if res.is_err() {
            self.base.tree.root = None;
            self.base.tree.height = 0;
        }
        res
    }
}

/// Rebuild the tree a proof starts with, a post order traversal of it. Returns
/// its root and the bytes read, the end marker included.
fn unpack_tree(
    proof: &SerializedAdProof,
    tree: &AVLTree,
    max_nodes: Option<usize>,
) -> Result<(NodeId, usize)> {
    let mut num_nodes = 0;
    let mut i: usize = 0;
    let mut previous_next_key: Option<ADKey> = None;
    let mut stack: Vec<NodeId> = Vec::new();
    let key_length = tree.key_length;
    while proof[i] != END_OF_TREE_IN_PACKAGED_PROOF {
        let n = proof[i];
        i += 1;
        num_nodes += 1;
        ensure!(max_nodes.map_or(true, |max| num_nodes <= max));
        match n {
            LABEL_IN_PACKAGED_PROOF => {
                let mut label: Digest32 = Default::default();
                label.copy_from_slice(&proof[i..i + DIGEST_LENGTH]);
                i += DIGEST_LENGTH;
                stack.push(Node::new_label(&label));
                previous_next_key = None;
            }
            LEAF_IN_PACKAGED_PROOF => {
                // Adjacent leaves share their boundary key. The immutable
                // proof owns all fields until a modification replaces them.
                let key = if let Some(key) = previous_next_key.take() {
                    key
                } else {
                    let start = i;
                    i += key_length;
                    proof.slice(start..i)
                };
                let next_leaf_key = proof.slice(i..i + key_length);
                i += key_length;
                let value_length = tree.value_length.unwrap_or_else(|| {
                    let vl = BigEndian::read_u32(&proof[i..i + 4]) as usize;
                    i += 4;
                    vl
                });
                ensure!(
                    value_length <= MAX_VALUE_LENGTH,
                    "value length {} exceeds maximum",
                    value_length
                );
                let value = proof.slice(i..i + value_length);
                i += value_length;
                previous_next_key = Some(next_leaf_key.clone());
                stack.push(LeafNode::new_owned(key, value, next_leaf_key));
            }
            _ => {
                let right = stack.pop().unwrap();
                let left = stack.pop().unwrap();
                stack.push(InternalNode::new(None, &left, &right, n as Balance));
            }
        }
    }

    ensure!(stack.len() == 1);
    Ok((stack.pop().unwrap(), i + 1))
}

/// The tree packed at the start of a proof, for any number of verifiers.
///
/// Unpacking and labelling the tree is most of the work of a new verifier.
/// The nodes here are marked as not new, so an operation copies the nodes it
/// changes instead of writing to them, and verifiers started from one tree do
/// not see each other's changes.
pub struct UnpackedTree {
    tree: AVLTree,
    label: Digest32,
    /// Bytes of the proof the tree was read from; the directions follow.
    packed_length: usize,
}

impl UnpackedTree {
    /// Unpack the tree of `proof` as [`BatchAVLVerifier::new`] does, without
    /// a bound on its nodes. `tree` gives the key and value lengths.
    /// Leaf fields share the proof's storage. A caller caching only the
    /// tree can pass a buffer ending at the end-of-tree marker.
    pub fn new(proof: &SerializedAdProof, mut tree: AVLTree) -> Result<UnpackedTree> {
        ensure!(tree.key_length > 0);
        let (root, packed_length) = unpack_tree(proof, &tree, None)?;
        let label = tree.label(&root);
        Node::share(&root);
        tree.root = Some(root);
        Ok(UnpackedTree {
            tree,
            label,
            packed_length,
        })
    }

    /// Bytes of the proof the tree was read from. A proof that starts with
    /// the same bytes holds the same tree.
    pub fn packed_length(&self) -> usize {
        self.packed_length
    }

    /// The verifier [`BatchAVLVerifier::new`] builds for `proof`, which must
    /// start with the bytes this tree was unpacked from.
    pub fn verifier(
        &self,
        starting_digest: &ADDigest,
        proof: &SerializedAdProof,
    ) -> Result<BatchAVLVerifier> {
        self.verifier_at(starting_digest, proof.clone(), 0)
    }

    /// Start a verifier with just the direction bytes after this tree's
    /// end marker. This copies the directions once, without duplicating
    /// the packed tree for each verification.
    pub fn verifier_with_directions(
        &self,
        starting_digest: &[u8],
        directions: &[u8],
    ) -> Result<BatchAVLVerifier> {
        self.verifier_at(
            starting_digest,
            Bytes::copy_from_slice(directions),
            self.packed_length,
        )
    }

    fn verifier_at(
        &self,
        starting_digest: &[u8],
        proof: Bytes,
        proof_offset: usize,
    ) -> Result<BatchAVLVerifier> {
        ensure!(starting_digest.len() == DIGEST_LENGTH + 1);
        ensure!(starting_digest.starts_with(&self.label));
        let mut tree = self.tree.clone();
        tree.height = starting_digest[DIGEST_LENGTH] as usize;
        Ok(BatchAVLVerifier {
            proof,
            proof_offset,
            max_num_operations: None,
            max_deletes: None,
            base: AuthenticatedTreeOpsBase::new(tree, false),
            directions_index: self.packed_length * 8,
            last_right_step: 0,
            replay_index: 0,
        })
    }
}

impl AuthenticatedTreeOps for BatchAVLVerifier {
    fn get_state<'a>(&'a self) -> &'a AuthenticatedTreeOpsBase {
        return &self.base;
    }

    fn state<'a>(&'a mut self) -> &'a mut AuthenticatedTreeOpsBase {
        return &mut self.base;
    }

    ///
    /// Figures out whether to go left or right when from node r when searching for the key,
    /// using the appropriate bit in the directions bit string from the proof
    ///
    /// @param key
    /// @param r
    /// @return - true if to go left, false if to go right in the search
    ///
    fn next_direction_is_left(&mut self, _key: &ADKey, _r: &InternalNode) -> bool {
        // Decode bits of the proof as Booleans
        let ret = self.direction_bit(self.directions_index);
        if !ret {
            self.last_right_step = self.directions_index;
        }
        self.directions_index += 1;
        ret
    }

    ///
    /// Determines if the leaf r contains the key or if r.key < r < r.nextLeafKey
    /// If neither of those holds, causes an exception.
    ///
    /// @param key
    /// @param r_node
    /// @return
    ///
    fn key_matches_leaf(&mut self, key: &ADKey, leaf: &LeafNode) -> Result<bool> {
        // keyMatchesLeaf for the verifier is different than for the prover:
        // since the verifier doesn't have keys in internal nodes, keyMatchesLeaf
        // checks that the key is either equal to the leaf's key
        // or is between the leaf's key and its nextLeafKey
        // See https://eprint.iacr.org/2016/994 Appendix B paragraph "Our Algorithms"
        let leaf_key = leaf.hdr.key.as_ref().unwrap();
        if *key == *leaf_key {
            Ok(true)
        } else {
            ensure!(*key > *leaf_key);
            ensure!(*key < leaf.next_node_key);
            Ok(false)
        }
    }

    ///
    /// Deletions go down the tree twice -- once to find the leaf and realize
    /// that it needs to be deleted, and the second time to actually perform the deletion.
    /// This method will re-create comparison results using directions in the proof and lastRightStep
    /// variable. Each time it's called, it will give the next comparison result of
    /// key and node.key, where node starts at the root and progresses down the tree
    /// according to the comparison results.
    ///
    /// @return - result of previous comparison of key and relevant node's key
    ///
    fn replay_comparison(&mut self) -> i32 {
        let ret = if self.replay_index == self.last_right_step {
            0
        } else if !self.direction_bit(self.replay_index) && self.replay_index < self.last_right_step
        {
            1
        } else {
            -1
        };
        self.replay_index += 1;
        ret
    }
}
