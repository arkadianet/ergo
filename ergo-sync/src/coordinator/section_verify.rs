//! Receive-time section-id verification.
//!
//! Free function, fully independent of [`SyncCoordinator`]'s state —
//! kept out of the coordinator path so coordinator tests can drive
//! assembly flow with synthetic fixtures without canonical wire bytes.
//!
//! [`SyncCoordinator`]: super::SyncCoordinator

use ergo_primitives::digest::blake2b256;
use ergo_primitives::reader::VlqReader;
use ergo_ser::modifier_id::{
    compute_section_id, TYPE_AD_PROOFS, TYPE_BLOCK_TRANSACTIONS, TYPE_EXTENSION,
};

/// Verify that the bytes received for `modifier_id` actually re-hash to
/// that modifier_id. Mirrors Scala
/// `ErgoNodeViewSynchronizer.parseModifiers:801-813` — the receive-time
/// check that prevents a peer from claiming "here's the bytes for ID X"
/// while sending bytes whose canonical content recomputes a different
/// ID. Correctness at apply time would also catch this; doing it on
/// receive lets us penalize the lying peer immediately instead of
/// after we've persisted bad bytes and walked them through the
/// assembly path.
///
/// Returns `Err` for unknown section types: they have no canonical
/// receive-time recomputation rule, so rather than let a peer escape
/// the check by claiming an arbitrary high `type_id` that clears
/// `is_block_section`'s `>= 50` floor, an unknown type is rejected
/// (see the unknown-type branch below). Callers gate this on the
/// canonical section types {102, 104, 108}.
///
/// Caller is `ergo-node/src/node/messaging.rs`'s `CODE_MODIFIER` arm,
/// which invokes this before passing bytes to
/// [`crate::coordinator::SyncCoordinator::on_modifier_received`]. Kept out of the
/// coordinator path so coordinator tests can drive assembly flow with
/// synthetic fixtures without canonical wire bytes.
pub fn verify_section_modifier_id(
    type_id: u8,
    modifier_id: &[u8; 32],
    bytes: &[u8],
) -> Result<(), String> {
    let mut r = VlqReader::new(bytes);
    let candidates: Vec<[u8; 32]> = match type_id {
        TYPE_BLOCK_TRANSACTIONS => {
            let (bt, block_version) =
                ergo_ser::block_transactions::read_block_transactions_with_version(&mut r)
                    .map_err(|e| format!("BlockTransactions parse: {e:?}"))?;
            if r.remaining() != 0 {
                return Err(format!(
                    "trailing bytes after BlockTransactions ({} extra)",
                    r.remaining(),
                ));
            }
            let tx_ids: Result<Vec<[u8; 32]>, _> = bt
                .transactions
                .iter()
                .map(|tx| ergo_ser::transaction::transaction_id(tx).map(|id| *id.as_bytes()))
                .collect();
            let tx_ids = tx_ids.map_err(|e| format!("transaction_id: {e:?}"))?;
            let tx_refs: Vec<&[u8]> = tx_ids.iter().map(|id| id.as_slice()).collect();
            // The reference selects the Merkle/proof recipe from the block
            // version carried by the section marker: version one uses tx ids
            // alone; every later version uses tx ids followed by witness ids.
            let root = if block_version == 1 {
                ergo_crypto::merkle::transactions_root(&tx_refs, None)
            } else {
                // Each witness_id is blake2b256(concatenated_input_proofs)
                // with its first byte dropped, matching the block validator.
                let witness_data: Vec<Vec<u8>> = bt
                    .transactions
                    .iter()
                    .map(|tx| {
                        let mut proofs = Vec::new();
                        for input in &tx.inputs {
                            proofs.extend_from_slice(&input.spending_proof.proof);
                        }
                        let h = ergo_crypto::autolykos::common::blake2b256(&proofs);
                        h[1..].to_vec()
                    })
                    .collect();
                let witness_refs: Vec<&[u8]> = witness_data.iter().map(|w| w.as_slice()).collect();
                ergo_crypto::merkle::transactions_root(&tx_refs, Some(&witness_refs))
            };
            vec![compute_section_id(
                TYPE_BLOCK_TRANSACTIONS,
                bt.header_id.as_bytes(),
                &root,
            )]
        }
        TYPE_EXTENSION => {
            let ext = ergo_ser::extension::read_extension(&mut r)
                .map_err(|e| format!("Extension parse: {e:?}"))?;
            if r.remaining() != 0 {
                return Err(format!(
                    "trailing bytes after Extension ({} extra)",
                    r.remaining(),
                ));
            }
            let kv: Vec<(&[u8], &[u8])> = ext
                .fields
                .iter()
                .map(|f| (f.key.as_slice(), f.value.as_slice()))
                .collect();
            let root = ergo_crypto::merkle::extension_root(&kv);
            vec![compute_section_id(
                TYPE_EXTENSION,
                ext.header_id.as_bytes(),
                &root,
            )]
        }
        TYPE_AD_PROOFS => {
            let ap = ergo_ser::ad_proofs::read_ad_proofs(&mut r)
                .map_err(|e| format!("ADProofs parse: {e:?}"))?;
            if r.remaining() != 0 {
                return Err(format!(
                    "trailing bytes after ADProofs ({} extra)",
                    r.remaining(),
                ));
            }
            let digest = *blake2b256(&ap.proof_bytes).as_bytes();
            vec![compute_section_id(
                TYPE_AD_PROOFS,
                ap.header_id.as_bytes(),
                &digest,
            )]
        }
        _ => {
            // Reject unknown section types so a peer can't escape the
            // receive-time check by claiming an arbitrary high
            // `type_id` that happens to pass `is_block_section`'s
            // `>= 50` floor. Caller is expected to gate this function
            // on {102, 104, 108} for canonical traffic.
            return Err(format!("unknown section type {type_id}"));
        }
    };
    if candidates.iter().any(|c| c == modifier_id) {
        Ok(())
    } else {
        Err(format!(
            "section_id mismatch: claimed {} recomputed candidates {:?}",
            hex::encode(modifier_id),
            candidates.iter().map(hex::encode).collect::<Vec<_>>(),
        ))
    }
}

/// Check that a BlockTransactions section's wire marker carries its
/// header's version. The section id does not commit to the marker, so a peer
/// can send other marker bytes under the right id; those bytes change the
/// version context the transactions are parsed in, and a node that keeps
/// them serves them on. Scala binds the two at admission since v6.0.8
/// (`Header.isCorrespondingModifier`, ergo a8cd17be5) and treats a mismatch
/// as a bad copy from that peer: the id stays downloadable from others.
/// <https://github.com/ergoplatform/ergo/blob/v6.0.8/ergo-core/src/main/scala/org/ergoplatform/modifiers/history/header/Header.scala#L101-L108>
pub fn verify_transactions_section_version(bytes: &[u8], header_version: u8) -> Result<(), String> {
    let (_, block_version) = ergo_ser::block_transactions::read_block_transactions_preamble(bytes)
        .map_err(|e| format!("BlockTransactions preamble: {e:?}"))?;
    if block_version == header_version {
        Ok(())
    } else {
        Err(format!(
            "BlockTransactions marker carries block version {} but its header has version {}",
            block_version as i8, header_version as i8,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::digest::ModifierId;
    use ergo_primitives::writer::VlqWriter;
    use ergo_ser::block_transactions::{write_block_transactions_with_version, BlockTransactions};
    use ergo_ser::transaction::Transaction;

    #[test]
    fn block_transactions_root_follows_the_wire_version() {
        let tx = Transaction {
            inputs: Vec::new(),
            data_inputs: Vec::new(),
            output_candidates: Vec::new(),
        };
        let header_id = [0x42; 32];
        let bt = BlockTransactions {
            header_id: ModifierId::from_bytes(header_id),
            transactions: vec![tx],
        };
        let tx_id = *ergo_ser::transaction::transaction_id(&bt.transactions[0])
            .unwrap()
            .as_bytes();
        let tx_refs: [&[u8]; 1] = [tx_id.as_slice()];
        let v1_root = ergo_crypto::merkle::transactions_root(&tx_refs, None);
        let mut proofs = Vec::new();
        for input in &bt.transactions[0].inputs {
            proofs.extend_from_slice(&input.spending_proof.proof);
        }
        let witness_hash = ergo_crypto::autolykos::common::blake2b256(&proofs);
        let witness_id = witness_hash[1..].to_vec();
        let witness_refs: [&[u8]; 1] = [witness_id.as_slice()];
        let v2_root = ergo_crypto::merkle::transactions_root(&tx_refs, Some(&witness_refs));
        let v1_id = compute_section_id(TYPE_BLOCK_TRANSACTIONS, &header_id, &v1_root);
        let v2_id = compute_section_id(TYPE_BLOCK_TRANSACTIONS, &header_id, &v2_root);

        let encode = |version| {
            let mut w = VlqWriter::new();
            write_block_transactions_with_version(&mut w, &bt, version).unwrap();
            w.result()
        };
        let v1_bytes = encode(1);
        let v2_bytes = encode(2);

        assert_eq!(verify_section_modifier_id(102, &v1_id, &v1_bytes), Ok(()));
        assert_eq!(verify_section_modifier_id(102, &v2_id, &v2_bytes), Ok(()));
        assert!(verify_section_modifier_id(102, &v1_id, &v2_bytes).is_err());
        assert!(verify_section_modifier_id(102, &v2_id, &v1_bytes).is_err());
    }

    /// Markers 2, 3, 4 and 5 all give the same section id (the witness root
    /// form); only the marker equal to the header's version is that block's
    /// section.
    #[test]
    fn transactions_section_version_must_equal_the_header_version() {
        let bt = BlockTransactions {
            header_id: ModifierId::from_bytes([0x42; 32]),
            transactions: vec![Transaction {
                inputs: Vec::new(),
                data_inputs: Vec::new(),
                output_candidates: Vec::new(),
            }],
        };
        let encode = |version| {
            let mut w = VlqWriter::new();
            write_block_transactions_with_version(&mut w, &bt, version).unwrap();
            w.result()
        };
        for header_version in [1u8, 2, 3, 4] {
            for marker in [1u8, 2, 3, 4, 5] {
                let verdict = verify_transactions_section_version(&encode(marker), header_version);
                assert_eq!(
                    verdict.is_ok(),
                    marker == header_version,
                    "marker {marker}, header {header_version}: {verdict:?}"
                );
            }
        }
        assert!(verify_transactions_section_version(&[0u8; 10], 4).is_err());
    }
}
