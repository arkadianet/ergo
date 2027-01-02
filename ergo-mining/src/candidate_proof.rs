//! Membership evidence for caller-supplied transactions in an unproven block.

use std::ops::Range;

use ergo_crypto::merkle::{merkle_proofs_by_indices, merkle_tree_root, tx_leaf_digest};
use ergo_primitives::digest::{blake2b256, Digest32};
use ergo_primitives::writer::VlqWriter;
use ergo_ser::header::{serialize_header_without_pow, Header};
use ergo_ser::transaction::{transaction_id_with, Transaction};
use ergo_validation::CheckedTransaction;

use crate::error::MiningError;
use crate::work_message::{TransactionMembershipProof, UpcomingTransactionsProof};

/// Commit to the exact checked order. A successful atomic request is a
/// contiguous prefix after the optional emission. No transaction lookup or
/// bytes-to-sign serialization is needed to locate its leaves.
pub(crate) fn candidate_commitment(
    checked: &[CheckedTransaction],
    version: u8,
    requested: Range<usize>,
) -> ([u8; 32], Vec<TransactionMembershipProof>) {
    let witnesses = witness_ids(
        version != 1,
        checked.iter().map(CheckedTransaction::transaction),
    );
    let leaves = leaves(checked.iter().map(CheckedTransaction::tx_id), &witnesses);
    if requested.is_empty() {
        return (merkle_tree_root(&leaves), Vec::new());
    }
    let proofs = membership_proofs(&leaves, &requested.collect::<Vec<_>>());
    // The proof extractor builds the whole tree but returns only the paths.
    // Recover its root with one logarithmic path instead of rebuilding it.
    let root = proof_root(&proofs[0]);
    (root, proofs)
}

fn witness_ids<'a>(commit: bool, txs: impl Iterator<Item = &'a Transaction>) -> Vec<Digest32> {
    if !commit {
        return Vec::new();
    }
    let mut empty = None;
    let mut scratch = Vec::new();
    txs.map(|tx| {
        let mut proofs = tx
            .inputs
            .iter()
            .map(|i| i.spending_proof.proof.as_slice())
            .filter(|bytes| !bytes.is_empty());
        let Some(first) = proofs.next() else {
            return *empty.get_or_insert_with(|| blake2b256(&[]));
        };
        let Some(second) = proofs.next() else {
            return blake2b256(first);
        };
        scratch.clear();
        scratch.extend_from_slice(first);
        scratch.extend_from_slice(second);
        for proof in proofs {
            scratch.extend_from_slice(proof);
        }
        blake2b256(&scratch)
    })
    .collect()
}

fn leaves<'a>(
    ids: impl ExactSizeIterator<Item = &'a [u8; 32]>,
    witnesses: &'a [Digest32],
) -> Vec<&'a [u8]> {
    let mut leaves = Vec::with_capacity(ids.len() + witnesses.len());
    leaves.extend(ids.map(|id| id.as_slice()));
    leaves.extend(witnesses.iter().map(|hash| &hash.as_bytes()[1..]));
    leaves
}

fn membership_proofs(leaves: &[&[u8]], indices: &[usize]) -> Vec<TransactionMembershipProof> {
    merkle_proofs_by_indices(leaves, indices)
        .into_iter()
        .flatten()
        .map(|proof| TransactionMembershipProof {
            leaf: proof
                .leaf_data
                .as_slice()
                .try_into()
                .expect("transaction ID leaf"),
            levels: proof
                .levels
                .into_iter()
                .map(|(digest, side)| {
                    let mut encoded = Vec::with_capacity(1 + digest.len());
                    encoded.push(side);
                    encoded.extend(digest);
                    encoded
                })
                .collect(),
        })
        .collect()
}

/// Scorex internal nodes hash 0x01 || left || right. Side zero places the
/// running hash first. An odd trailing leaf has a zero-byte right sibling.
fn proof_root(proof: &TransactionMembershipProof) -> [u8; 32] {
    let mut hash = tx_leaf_digest(&proof.leaf);
    let mut node = [0u8; 65];
    node[0] = 1;
    for level in &proof.levels {
        let sibling = &level[1..];
        let (left, right) = if level[0] == 0 {
            (hash.as_slice(), sibling)
        } else {
            (sibling, hash.as_slice())
        };
        let middle = 1 + left.len();
        let end = middle + right.len();
        node[1..middle].copy_from_slice(left);
        node[middle..end].copy_from_slice(right);
        hash = *blake2b256(&node[..end]).as_bytes();
    }
    hash
}

/// Construct Scala's `ProofOfUpcomingTransactions` from the final block order.
/// Requested transactions that were not included produce no proof. For v2+
/// the tree commits to transaction IDs followed by witness IDs, exactly as
/// `BlockTransactions.proofFor` does, including empty-sibling padding.
pub fn upcoming_transactions_proof(
    header: &Header,
    transactions: &[Transaction],
    requested: &[Transaction],
) -> Result<Option<UpcomingTransactionsProof>, MiningError> {
    if requested.is_empty() {
        return Ok(None);
    }
    let mut scratch = VlqWriter::new();
    let ids: Vec<_> = transactions
        .iter()
        .map(|tx| transaction_id_with(&mut scratch, tx))
        .collect::<Result<_, _>>()
        .map_err(|error| MiningError::IdComputation {
            op: "candidate_proof_tx_id",
            reason: format!("{error:?}"),
        })?;
    let positions: std::collections::HashMap<_, _> = ids
        .iter()
        .enumerate()
        .map(|(index, id)| (*id.as_bytes(), index))
        .collect();
    let indices: Vec<_> = requested
        .iter()
        .filter_map(|tx| {
            let id = transaction_id_with(&mut scratch, tx).ok()?;
            positions.get(id.as_bytes()).copied()
        })
        .collect();
    let tx_proofs = if indices.is_empty() {
        Vec::new()
    } else {
        let witnesses = witness_ids(header.commits_to_witnesses(), transactions.iter());
        let leaves = leaves(ids.iter().map(|id| id.as_bytes()), &witnesses);
        membership_proofs(&leaves, &indices)
    };
    Ok(Some(UpcomingTransactionsProof {
        msg_preimage: serialize_header_without_pow(header)?,
        tx_proofs,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_crypto::merkle::transactions_root;
    use ergo_ser::input::{ContextExtension, Input, SpendingProof};

    #[test]
    fn every_requested_path_yields_the_consensus_root_with_and_without_witnesses() {
        let ids: Vec<_> = (0..17).map(|n| [n; 32]).collect();
        let witnesses: Vec<_> = ids.iter().map(|id| blake2b256(id)).collect();
        for count in [1, 2, 3, 5, 16, 17] {
            for committed in [false, true] {
                let hashes = if committed { &witnesses[..count] } else { &[] };
                let leaves = leaves(ids[..count].iter(), hashes);
                let expected =
                    transactions_root(&leaves[..count], committed.then_some(&leaves[count..]));
                let indices = (0..count).rev().collect::<Vec<_>>();
                let proofs = membership_proofs(&leaves, &indices);
                assert_eq!(proofs.len(), count);
                for (proof, &index) in proofs.iter().zip(&indices) {
                    assert_eq!(proof.leaf, ids[index]);
                    assert_eq!(proof_root(proof), expected);
                }
            }
        }
    }

    #[test]
    fn witness_ids_hash_concatenated_input_proofs_in_order() {
        let txs: Vec<_> = [
            vec![vec![]],
            vec![vec![1, 2], vec![], vec![3], vec![4, 5]],
            vec![vec![7]],
            vec![vec![], vec![]],
            vec![vec![8], vec![9]],
        ]
        .into_iter()
        .map(|proofs| Transaction {
            inputs: proofs
                .into_iter()
                .map(|proof| Input {
                    box_id: Digest32::from_bytes([0; 32]),
                    spending_proof: SpendingProof::new(proof, ContextExtension::empty()).unwrap(),
                })
                .collect(),
            data_inputs: vec![],
            output_candidates: vec![],
        })
        .collect();
        assert!(witness_ids(false, txs.iter()).is_empty());
        assert_eq!(
            witness_ids(true, txs.iter()),
            [
                blake2b256(&[]),
                blake2b256(&[1, 2, 3, 4, 5]),
                blake2b256(&[7]),
                blake2b256(&[]),
                blake2b256(&[8, 9]),
            ]
        );
    }
}
