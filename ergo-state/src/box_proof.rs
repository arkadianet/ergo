//! Bounded read-only AVL+ proofs anchored to a verified header.

use crate::avl::digest::{NEGATIVE_INFINITY_KEY, POSITIVE_INFINITY_KEY};
use ergo_primitives::digest::blake2b256;
use ergo_sigma::avl::AvlVerifier;

/// Maximum number of distinct keys in one box lookup proof.
pub const MAX_BOX_PROOF_IDS: usize = 8;
/// Maximum encoded size, including the packed tree and all direction bits.
pub const MAX_BOX_PROOF_BYTES: usize = 128 * 1024;
pub(crate) const MAX_BOX_PROOF_HEIGHT: u8 = 64;

pub(crate) fn valid_ids(ids: &[[u8; 32]]) -> bool {
    (1..=MAX_BOX_PROOF_IDS).contains(&ids.len())
        && ids.iter().enumerate().all(|(i, id)| {
            *id != NEGATIVE_INFINITY_KEY && *id != POSITIVE_INFINITY_KEY && !ids[..i].contains(id)
        })
}

/// The requested keys, root or proof failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid box lookup proof")]
pub struct InvalidBoxProof;

/// Verify a minimal AVL+ lookup proof from an untrusted supplier. Supply the
/// state root from the locally authenticated header and the original request
/// IDs in order. Each output is the exact committed box bytes or a proven
/// absence. A malformed response fails the whole batch, including any prefix
/// that would have verified in isolation.
pub fn verify_box_lookups(
    root: &[u8; 33],
    ids: &[[u8; 32]],
    proof: &[u8],
) -> Result<Vec<Option<Vec<u8>>>, InvalidBoxProof> {
    if !valid_ids(ids) || root[32] > MAX_BOX_PROOF_HEIGHT || proof.len() > MAX_BOX_PROOF_BYTES {
        return Err(InvalidBoxProof);
    }
    // Pre-scan the packed tree before recursive verification. Bound the
    // number of reconstructed nodes by the requested paths with no deletes.
    let mut verifier = AvlVerifier::new_with_height_bound(
        root,
        proof,
        32,
        None,
        Some(ids.len()),
        Some(0),
        usize::from(root[32]),
    )
    .map_err(|_| InvalidBoxProof)?;
    let mut boxes = Vec::with_capacity(ids.len());
    for id in ids {
        let value = verifier.lookup(id).map_err(|_| InvalidBoxProof)?;
        if let Some(bytes) = &value {
            if blake2b256(bytes).as_bytes() != id {
                return Err(InvalidBoxProof);
            }
        }
        boxes.push(value);
    }
    if !verifier.lookup_proof_consumed() {
        return Err(InvalidBoxProof);
    }
    Ok(boxes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::avl::node::AvlNode;
    use crate::avl::tree::AvlTree;
    use crate::store::dry_run::{apply_change_set_via_prover, DryRunInsertMap, DryRunRemoveMap};
    use crate::store::StateStore;

    // One 1,000,000 nanoERG box, script HEIGHT > 0, created at height 1.
    const BOX: &str = "c0843d00d191a30400010000\
                      111111111111111111111111111111111111111111111111111111111111111100";
    const ID: &str = "8b96ab118273f5d5177e205985036860492938e0d0023fa0c16d95834a7a55c1";
    const ROOT: &str = "c33e5b3247f1d5607c4662c9ac516ffec20e3818120142f859b936973078289101";
    const MISS: [u8; 32] = [0x22; 32];

    fn fixture() -> ([u8; 33], [[u8; 32]; 2], Vec<u8>) {
        let root = hex::decode(ROOT).unwrap().try_into().unwrap();
        let hit = hex::decode(ID).unwrap().try_into().unwrap();
        let proof = hex::decode(format!(
            "02{}{}0000000002{}0000002d{}000402",
            "00".repeat(32),
            ID,
            "ff".repeat(32),
            BOX,
        ))
        .unwrap();
        (root, [hit, MISS], proof)
    }

    #[test]
    fn stored_box_hit_and_absence_match_wire_vector() {
        let (root, ids, proof) = fixture();
        let value = hex::decode(BOX).unwrap();
        let parsed = ergo_validation::read_state_box(&value).unwrap();
        assert_eq!(parsed.box_id().unwrap().as_bytes(), &ids[0]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let mut store = StateStore::open(&path).unwrap();
        store
            .initialize_genesis(&[(ids[0], value.clone())])
            .unwrap();
        drop(store);

        let mut store = StateStore::open(&path).unwrap();
        assert_eq!(store.root_digest().as_bytes(), &root);
        let mut wrong_height = root;
        wrong_height[32] += 1;
        assert_eq!(store.prove_box_lookups(&wrong_height, &ids).unwrap(), None);
        let from_store = store.prove_box_lookups(&root, &ids).unwrap().unwrap();
        assert_eq!(from_store, proof);
        assert_eq!(
            verify_box_lookups(&root, &ids, &from_store).unwrap(),
            vec![Some(value), None],
        );
        assert_eq!(store.root_digest().as_bytes(), &root);
    }

    #[test]
    fn empty_tree_proves_absence_without_direction_bytes() {
        let tree = AvlTree::new();
        let root = *tree.root_digest().as_bytes();
        assert_eq!(
            hex::encode(root),
            "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e160900",
        );
        let proof = tree.prove_box_lookups(&root, &[MISS]).unwrap().unwrap();
        assert_eq!(
            hex::encode(&proof),
            format!("02{}{}0000000004", "00".repeat(32), "ff".repeat(32))
        );
        assert_eq!(
            verify_box_lookups(&root, &[MISS], &proof).unwrap(),
            vec![None]
        );
    }

    #[test]
    fn exact_union_of_paths_matches_reference_without_disturbing_block_recorder() {
        let mut tree = AvlTree::new();
        let mut ids = Vec::new();
        for i in 0..128u8 {
            let value = vec![i; 50];
            let id = *blake2b256(&value).as_bytes();
            tree.insert(id, value);
            ids.push(id);
        }
        tree.take_change_log();
        let root = *tree.root_digest().as_bytes();
        let batch = [
            ids[5], MISS, ids[8], [7; 32], ids[127], ids[9], [8; 32], ids[1],
        ];
        let reference = |ids: &[[u8; 32]]| {
            apply_change_set_via_prover(
                &tree,
                ids,
                &DryRunRemoveMap::new(),
                &DryRunInsertMap::new(),
            )
            .unwrap()
            .1
        };
        let expected_batch = reference(&batch);
        let expected_block = reference(&ids[1..3]);
        tree.begin_proof();
        tree.lookup_for_proof(&ids[1]).unwrap();
        tree.arena_reset_read_count();
        let proof = tree.prove_box_lookups(&root, &batch).unwrap().unwrap();
        assert!(tree.arena_read_count() <= 1 + batch.len() as u64 * u64::from(tree.tree_height()));
        assert_eq!(proof, expected_batch);
        let expected: Vec<_> = batch.iter().map(|id| tree.lookup(id)).collect();
        assert_eq!(verify_box_lookups(&root, &batch, &proof).unwrap(), expected);
        tree.lookup_for_proof(&ids[2]).unwrap();
        assert_eq!(tree.finish_proof().unwrap(), expected_block);
        assert_eq!(tree.root_digest().as_bytes(), &root);
        tree.remove(&ids[1]).unwrap();
        tree.arena_reset_read_count();
        assert_eq!(tree.prove_box_lookups(&root, &batch).unwrap(), None);
        assert_eq!(tree.arena_read_count(), 0);
    }

    #[test]
    fn verifier_rejects_corrupt_trailing_padded_and_surplus_data() {
        let (root, ids, proof) = fixture();
        for len in 0..proof.len() {
            assert_eq!(
                verify_box_lookups(&root, &ids, &proof[..len]),
                Err(InvalidBoxProof)
            );
        }
        let mut wrong_root = root;
        wrong_root[0] ^= 1;
        assert!(verify_box_lookups(&wrong_root, &ids, &proof).is_err());
        assert!(verify_box_lookups(&root, &[MISS, ids[0]], &proof).is_err());
        let mut corrupted = proof.clone();
        corrupted[120] ^= 1;
        assert!(verify_box_lookups(&root, &ids, &corrupted).is_err());
        let mut trailing = proof.clone();
        trailing.push(0);
        assert!(verify_box_lookups(&root, &ids, &trailing).is_err());
        let mut padded = proof.clone();
        *padded.last_mut().unwrap() |= 0x80;
        assert!(verify_box_lookups(&root, &ids, &padded).is_err());
        // Only the right-hand path is requested. Zero all unused bits,
        // leaving a revealed sentinel instead of its 32-byte label.
        let mut surplus = proof;
        *surplus.last_mut().unwrap() = 0;
        assert!(verify_box_lookups(&root, &ids[..1], &surplus).is_err());

        // Even an authenticated value must hash to the requested box ID.
        let mut tree = AvlTree::new();
        tree.insert(ids[0], vec![1, 2, 3]);
        let root = *tree.root_digest().as_bytes();
        let inconsistent = tree.prove_box_lookups(&root, &ids).unwrap().unwrap();
        assert!(verify_box_lookups(&root, &ids, &inconsistent).is_err());
    }

    #[test]
    fn both_sides_enforce_batch_and_resource_limits() {
        let (root, ids, proof) = fixture();
        let mut tree = AvlTree::new();
        tree.insert(ids[0], hex::decode(BOX).unwrap());
        let too_many: Vec<_> = (1..=9).map(|key| [key; 32]).collect();
        for invalid in [&[][..], &[[0; 32]], &[[0xff; 32]], &[MISS, MISS], &too_many] {
            assert!(tree.prove_box_lookups(&root, invalid).is_err());
            assert!(verify_box_lookups(&root, invalid, &proof).is_err());
        }
        let mut tall = root;
        tall[32] = MAX_BOX_PROOF_HEIGHT + 1;
        assert!(verify_box_lookups(&tall, &ids, &proof).is_err());
        assert!(verify_box_lookups(&root, &ids, &vec![0; MAX_BOX_PROOF_BYTES + 1]).is_err());
        // No legacy label recovery walk on a peer's behalf.
        let mut node = tree.get_node(tree.root_id()).unwrap();
        if let AvlNode::Internal { left_label, .. } = &mut node {
            *left_label = None;
        }
        tree.load_node(tree.root_id(), node);
        tree.arena_reset_read_count();
        assert_eq!(tree.prove_box_lookups(&root, &ids).unwrap(), None);
        assert_eq!(tree.arena_read_count(), 1);
        let mut tree = AvlTree::new();
        tree.insert(ids[0], vec![0; MAX_BOX_PROOF_BYTES + 1]);
        assert_eq!(
            tree.prove_box_lookups(tree.root_digest().as_bytes(), &ids)
                .unwrap(),
            None
        );
    }
}
