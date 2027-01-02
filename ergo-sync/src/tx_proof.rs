//! Bounded transaction inclusion proofs against a locally selected header.

use ergo_crypto::merkle::{merkle_proof_verify, merkle_proofs_by_indices, MerkleProofRaw};
use ergo_p2p::extensions::{
    valid_tx_proof_ids, TxProofBranch, TxProofStep, MAX_HEADER_BYTES, MAX_TX_PROOF_DEPTH,
};
use ergo_primitives::{digest::Blake2b256, reader::VlqReader, writer::VlqWriter};
use ergo_ser::block_transactions::{
    read_block_transactions_count, read_block_transactions_with_version,
};
use ergo_ser::header::{read_header, serialize_header, Header};
use ergo_ser::modifier_id::{compute_section_id, TYPE_BLOCK_TRANSACTIONS};
use ergo_ser::transaction::transaction_id_with;
use ergo_state::{ChainStateRead, HeaderSectionStore, StateBackendKind};

// Local work limits. Even with a witness per transaction the tree fits the
// protocol depth. Check both limits before parsing the transaction bodies.
const MAX_SECTION_BYTES: usize = 2 * 1024 * 1024;
const MAX_TRANSACTIONS: u32 = 1 << (MAX_TX_PROOF_DEPTH - 1);

/// At most one header and one pruning-aware section lookup per batch. The
/// caller must rate-limit requests before invoking this synchronous function.
/// An unavailable section fails the entire request. An absent ID leaves a
/// single empty slot in the reply.
pub fn prove(
    store: &StateBackendKind,
    header_id: &[u8; 32],
    ids: &[[u8; 32]],
) -> Option<Vec<Option<TxProofBranch>>> {
    if !valid_tx_proof_ids(ids) {
        return None;
    }
    let bytes = store.get_header(header_id).ok()??;
    if bytes.len() > MAX_HEADER_BYTES {
        return None;
    }
    let mut reader = VlqReader::new(&bytes);
    let header = read_header(&mut reader).ok()?;
    if !reader.is_empty() || serialize_header(&header).ok()?.1.as_bytes() != header_id {
        return None;
    }
    let floor = store.read_minimal_full_block_height().ok()?;
    if header.height < floor {
        return None;
    }
    let section_id = compute_section_id(
        TYPE_BLOCK_TRANSACTIONS,
        header_id,
        header.transactions_root.as_bytes(),
    );
    let section = store.read_section_for_serving(&section_id, floor).ok()??;
    build(&header, header_id, ids, &section)
}

fn build(
    header: &Header,
    header_id: &[u8; 32],
    ids: &[[u8; 32]],
    section: &[u8],
) -> Option<Vec<Option<TxProofBranch>>> {
    if section.len() > MAX_SECTION_BYTES {
        return None;
    }
    let (anchor, count) = read_block_transactions_count(section).ok()?;
    if anchor.as_bytes() != header_id || !(1..=MAX_TRANSACTIONS).contains(&count) {
        return None;
    }
    // The serving queue can contain downloads awaiting full validation.
    let mut reader = VlqReader::new(section);
    let (block, version) = read_block_transactions_with_version(&mut reader).ok()?;
    if !reader.is_empty() || header.version != version {
        return None;
    }
    let mut writer = VlqWriter::new();
    let tx_ids = block
        .transactions
        .iter()
        .map(|tx| transaction_id_with(&mut writer, tx))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    drop(writer);
    // Match Scala proofByElement's first occurrence. An out-of-range
    // index produces None without changing the order of the other proofs.
    let indices: Vec<_> = ids
        .iter()
        .map(|id| {
            tx_ids
                .iter()
                .position(|tx| tx.as_bytes() == id)
                .unwrap_or(usize::MAX)
        })
        .collect();
    if indices.iter().all(|i| *i == usize::MAX) {
        return Some(vec![None; ids.len()]);
    }
    let mut leaves: Vec<&[u8]> = tx_ids.iter().map(AsRef::as_ref).collect();
    let witnesses: Vec<_>;
    if header.commits_to_witnesses() {
        // v2+ appends all 31-byte witness IDs after all transaction IDs.
        witnesses = block
            .transactions
            .iter()
            .map(|tx| {
                let mut hash = Blake2b256::default();
                for input in &tx.inputs {
                    hash.update(&input.spending_proof.proof);
                }
                hash.finalize()
            })
            .collect();
        leaves.extend(witnesses.iter().map(|hash| &hash.as_bytes()[1..]));
    }
    drop(block);

    let mut branches = Vec::with_capacity(ids.len());
    for proof in merkle_proofs_by_indices(&leaves, &indices) {
        let Some(proof) = proof else {
            branches.push(None);
            continue;
        };
        let mut branch = Vec::with_capacity(proof.levels.len());
        for (sibling, side) in proof.levels {
            branch.push(match side {
                0 if sibling.is_empty() => TxProofStep::EmptyRight,
                0 => TxProofStep::Right(sibling.try_into().ok()?),
                1 => TxProofStep::Left(sibling.try_into().ok()?),
                _ => return None,
            });
        }
        branches.push(Some(branch));
    }
    // Fail closed if a stored section or the wire conversion disagrees
    // with the requested header, even for one member of a mixed batch.
    verify(header, ids, &branches)?;
    Some(branches)
}

/// Verify against the trusted header pinned by the client when it made
/// the request. Reject the whole reply on any invalid branch. A `false`
/// slot is an unproven miss and cannot establish non-inclusion.
pub fn verify(
    header: &Header,
    ids: &[[u8; 32]],
    branches: &[Option<TxProofBranch>],
) -> Option<Vec<bool>> {
    if !valid_tx_proof_ids(ids) || branches.len() != ids.len() {
        return None;
    }
    for (id, branch) in ids.iter().zip(branches) {
        let Some(branch) = branch else { continue };
        if !(1..=MAX_TX_PROOF_DEPTH).contains(&branch.len()) {
            return None;
        }
        let proof = MerkleProofRaw {
            leaf_data: id.to_vec(),
            levels: branch
                .iter()
                .map(|step| match step {
                    TxProofStep::Right(hash) => (hash.to_vec(), 0),
                    TxProofStep::Left(hash) => (hash.to_vec(), 1),
                    TxProofStep::EmptyRight => (Vec::new(), 0),
                })
                .collect(),
        };
        if !merkle_proof_verify(&proof, header.transactions_root.as_bytes()) {
            return None;
        }
    }
    Some(branches.iter().map(Option::is_some).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_p2p::extensions::MAX_PROOF_IDS;
    use ergo_primitives::digest::Digest32;
    use ergo_state::store::StateStore;
    use serde_json::Value;

    struct Fixture {
        header: Header,
        anchor: [u8; 32],
        ids: Vec<[u8; 32]>,
        section: Vec<u8>,
    }

    fn bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap()).unwrap()
    }

    // Captured header roots and transaction IDs, independent of the prover.
    fn fixture(height: u32) -> Fixture {
        let (headers, blocks) = if height == 1 {
            (
                include_str!("../../test-vectors/mainnet/headers_1_10.json"),
                include_str!("../../test-vectors/mainnet/blocks_1_5.json"),
            )
        } else {
            (
                include_str!("../../test-vectors/mainnet/headers_v1v2_parity_curated.json"),
                include_str!("../../test-vectors/mainnet/blocks_417785_417800.json"),
            )
        };
        let at_height = |raw| {
            serde_json::from_str::<Vec<Value>>(raw)
                .unwrap()
                .into_iter()
                .find(|v| v["height"] == height)
                .unwrap()
        };
        let header =
            read_header(&mut VlqReader::new(&bytes(&at_height(headers)["bytes"]))).unwrap();
        let block = at_height(blocks);
        let anchor: [u8; 32] = bytes(&block["headerId"]).try_into().unwrap();
        let txs = block["transactions"].as_array().unwrap();
        let mut writer = VlqWriter::new();
        writer.put_bytes(&anchor);
        if header.version > 1 {
            writer.put_u32(10_000_000 + header.version as u32);
        }
        writer.put_u32(txs.len() as u32);
        let mut ids = Vec::new();
        for tx in txs {
            writer.put_bytes(&bytes(&tx["bytes"]));
            ids.push(bytes(&tx["id"]).try_into().unwrap());
        }
        Fixture {
            header,
            anchor,
            ids,
            section: writer.result(),
        }
    }

    #[test]
    fn mainnet_height_one_vector_and_moving_prune_floor() {
        let Fixture {
            header,
            anchor,
            ids,
            section,
        } = fixture(1);
        let dir = tempfile::tempdir().unwrap();
        let store = StateBackendKind::Utxo(StateStore::open(&dir.path().join("db")).unwrap());
        assert!(prove(&store, &anchor, &ids).is_none());
        let db = store.as_utxo().unwrap();
        db.store_header(&anchor, &serialize_header(&header).unwrap().0)
            .unwrap();
        assert!(prove(&store, &anchor, &ids).is_none());
        let section_id = compute_section_id(
            TYPE_BLOCK_TRANSACTIONS,
            &anchor,
            header.transactions_root.as_bytes(),
        );
        db.store_block_section(&section_id, &section).unwrap();
        let branches = prove(&store, &anchor, &ids).unwrap();
        assert_eq!(branches, [Some(vec![TxProofStep::EmptyRight])]);
        assert_eq!(verify(&header, &ids, &branches), Some(vec![true]));
        assert_eq!(prove(&store, &anchor, &[[7; 32]]), Some(vec![None]));
        db.write_minimal_full_block_height(2).unwrap();
        assert!(db.get_block_section(&section_id).unwrap().is_some());
        assert!(prove(&store, &anchor, &ids).is_none());
    }

    #[test]
    fn first_mainnet_v2_transaction_pairs_with_its_witness() {
        let Fixture {
            header,
            anchor,
            ids,
            section,
        } = fixture(417792);
        // The only transaction has empty input proofs. The sibling is
        // BLAKE2b256(0x00 || BLAKE2b256(empty)[1..]).
        let sibling =
            hex::decode("165acf47053d386366a509a4a6c0ac25d3c2c46da692dc8a22df4e611894dc95")
                .unwrap()
                .try_into()
                .unwrap();
        let branches = build(&header, &anchor, &ids, &section).unwrap();
        assert_eq!(branches, [Some(vec![TxProofStep::Right(sibling)])]);
        assert_eq!(verify(&header, &ids, &branches), Some(vec![true]));
    }

    #[test]
    fn real_odd_v1_and_witness_v2_trees_preserve_request_order() {
        for height in [417791, 417794] {
            let Fixture {
                header,
                anchor,
                mut ids,
                section,
            } = fixture(height);
            ids.reverse();
            ids.insert(1, [0x77; 32]);
            let mut branches = build(&header, &anchor, &ids, &section).unwrap();
            let mut expected = vec![true; ids.len()];
            expected[1] = false;
            assert_eq!(verify(&header, &ids, &branches), Some(expected));
            assert_eq!(branches[1], None);
            if header.version == 1 {
                assert_eq!(branches[0].as_ref().unwrap()[0], TxProofStep::EmptyRight);
            }
            let mut wrong = header.clone();
            wrong.transactions_root = Digest32::from_bytes([0; 32]);
            assert!(verify(&wrong, &ids, &branches).is_none());
            assert!(build(&wrong, &anchor, &ids, &section).is_none());
            branches.swap(0, 2);
            assert!(verify(&header, &ids, &branches).is_none());
            branches.swap(0, 2);
            let step = &mut branches[2].as_mut().unwrap()[0];
            let TxProofStep::Left(hash) = step else {
                panic!("odd-indexed leaf")
            };
            hash[0] ^= 1;
            assert!(verify(&header, &ids, &branches).is_none());
        }
    }

    #[test]
    fn rejects_bad_shapes_and_unbounded_batches() {
        let Fixture { header, ids, .. } = fixture(1);
        let id = ids[0];
        assert!(verify(&header, &[], &[]).is_none());
        assert!(verify(&header, &[id, id], &[None, None]).is_none());
        assert!(verify(&header, &ids, &[]).is_none());
        assert!(verify(&header, &ids, &[Some(vec![])]).is_none());
        let deep = vec![TxProofStep::EmptyRight; MAX_TX_PROOF_DEPTH + 1];
        assert!(verify(&header, &ids, &[Some(deep)]).is_none());
        let ids: Vec<_> = (0..=MAX_PROOF_IDS).map(|i| [i as u8; 32]).collect();
        assert!(verify(&header, &ids, &vec![None; ids.len()]).is_none());
        assert_eq!(verify(&header, &[id], &[None]), Some(vec![false]));
    }

    #[test]
    fn rejects_bad_stored_sections() {
        let Fixture {
            mut header,
            anchor,
            ids,
            mut section,
        } = fixture(1);
        assert!(build(&header, &[1; 32], &ids, &section).is_none());
        header.version = 2;
        assert!(build(&header, &anchor, &ids, &section).is_none());
        header.version = 1;
        section.push(0);
        assert!(build(&header, &anchor, &ids, &section).is_none());
        section.resize(MAX_SECTION_BYTES + 1, 0);
        assert!(build(&header, &anchor, &ids, &section).is_none());
        let mut writer = VlqWriter::new();
        writer.put_bytes(&anchor);
        writer.put_u32(MAX_TRANSACTIONS + 1);
        assert!(build(&header, &anchor, &ids, &writer.result()).is_none());
    }
}
