//! `IndexedErgoBox` wire format:
//!
//! ```text
//! inclusionHeight: i32
//! Opt[spendingTxId: 32B raw]
//! Opt[spendingHeight: i32]
//! Opt[spendingProof: ProverResult bytes]
//! box: ErgoBoxSerializer bytes
//! globalIndex: i64
//! ```
//!
//! Source: `IndexedErgoBox.scala:53-60`.

use ergo_primitives::digest::{blake2b256, Digest32};
use ergo_primitives::reader::{ReadError, VlqReader};
use ergo_primitives::writer::VlqWriter;
use ergo_ser::ergo_box::{
    read_box_of_accepted_transaction, read_ergo_box, readings_of_box, write_ergo_box, ErgoBox,
    ErgoBoxCandidate,
};
use ergo_ser::input::{read_spending_proof, write_spending_proof, ContextExtension, SpendingProof};
use ergo_ser::transaction::{transaction_id, Transaction};
use redb::ReadableTable;

use super::{read_opt, write_opt};
use crate::apply::IndexerBlock;
use crate::error::IndexerError;
use ergo_indexer_types::IndexedErgoBox;

pub fn write_indexed_box(w: &mut VlqWriter, b: &IndexedErgoBox) -> Result<(), ReadError> {
    w.put_i32(b.inclusion_height);
    write_opt(w, b.spending_tx_id.as_ref(), |w, id| {
        w.put_bytes(id.as_bytes());
        Ok(())
    })?;
    write_opt(w, b.spending_height.as_ref(), |w, h| {
        w.put_i32(*h);
        Ok(())
    })?;
    write_opt(w, b.spending_proof.as_ref(), write_spending_proof)?;
    match b.box_data.candidate.received_box_identity() {
        // A box that would be written differently from the bytes it was read
        // from keeps those bytes: its id is their hash.
        Some(_) => w.put_bytes(&b.box_data.bytes()?),
        None => write_ergo_box(w, &b.box_data)?,
    }
    w.put_i64(b.global_index);
    Ok(())
}

pub fn read_indexed_box(r: &mut VlqReader) -> Result<IndexedErgoBox, ReadError> {
    let inclusion_height = r.get_i32()?;
    let spending_tx_id = read_opt(r, |r| {
        let bytes = r.get_bytes(32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        Ok(Digest32::from_bytes(arr))
    })?;
    let spending_height = read_opt(r, |r| r.get_i32())?;
    let spending_proof = read_opt(r, read_spending_proof)?;
    // Box read. When `r` is a TRUSTED reader (set by `deserialize_indexed_box`,
    // the only entrypoint for stored rows) the box-script acceptance gates are
    // skipped for the top-level tree AND any tree nested in a register / `SBox`
    // constant / spending-proof extension — because `INDEXED_BOX` rows are boxes
    // the node already validated and stored, and a legacy row can carry a
    // high-version opaque tree the consensus gates hard-reject. Re-validating
    // consensus while reading our own stored data makes the row (and every
    // segment that references it, and the rebuild that scans it) unreadable. The
    // structural parse is unchanged; only the acceptance checks are gated.
    let box_data = read_ergo_box(r)?;
    let global_index = r.get_i64()?;
    Ok(IndexedErgoBox {
        inclusion_height,
        spending_tx_id,
        spending_height,
        spending_proof,
        box_data,
        global_index,
    })
}

pub fn serialize_indexed_box(b: &IndexedErgoBox) -> Result<Vec<u8>, ReadError> {
    let mut w = VlqWriter::new();
    write_indexed_box(&mut w, b)?;
    Ok(w.result())
}

pub fn deserialize_indexed_box(bytes: &[u8]) -> Result<IndexedErgoBox, ReadError> {
    // TRUSTED reader: `INDEXED_BOX` rows are the node's OWN already-validated
    // stored boxes, never untrusted external bytes (every write originates from a
    // typed, consensus-validated block transaction). The trusted flag rides on
    // the reader, so the box-script acceptance gates are skipped for the
    // top-level tree and every nested tree reached through this same reader. This
    // is the single entrypoint that decodes stored box rows.
    let mut r = VlqReader::new(bytes).trusted();
    let b = read_indexed_box(&mut r)?;
    if !r.is_empty() {
        return Err(ReadError::InvalidData(format!(
            "{} leftover bytes after IndexedErgoBox",
            r.remaining()
        )));
    }
    Ok(b)
}

/// Decode the row of `box_id`.
///
/// A row that holds a box with this id is intact, whether or not the box parses:
/// it then comes from [`read_box_of_accepted_transaction`], or from `block` if
/// one of its transactions created it. An extension that does not parse is left
/// empty.
///
/// `listed` says whether other rows of the index list a box of this number the
/// way a reading has it; such a reading comes first. Without it, or with
/// `block`, only the bytes count.
///
/// The script bytes of the result are the ones the box is filed under: those
/// its id commits to, or the recorded ones.
///
/// `txs` is the `INDEXED_TX` table, `scripts` the `RECEIVED_SCRIPTS` table. A
/// row that holds no box with this id is a `DbDecode` error, an intact one
/// without a reading `BoxUnreadable`.
pub(crate) fn decode_box_row(
    context: &'static str,
    box_id: &Digest32,
    row: &[u8],
    txs: &impl ReadableTable<&'static [u8], &'static [u8]>,
    scripts: Option<&impl ReadableTable<&'static [u8], &'static [u8]>>,
    block: Option<&IndexerBlock<'_>>,
    listed: Option<Listed<'_>>,
) -> Result<IndexedErgoBox, IndexerError> {
    let mut indexed = match deserialize_indexed_box(row) {
        Ok(indexed) => indexed,
        Err(source) => read_around(context, box_id, row, txs, block, listed, source)?,
    };
    if let Some(scripts) = scripts {
        if let Some(received) = scripts.get(box_id.as_bytes().as_slice())? {
            let candidate = indexed.box_data.candidate;
            indexed.box_data.candidate = candidate.with_received_script_bytes(received.value());
        }
    }
    Ok(indexed)
}

/// See [`decode_box_row`]: a reading of a box and its number.
pub(crate) type Listed<'a> = &'a dyn Fn(&ErgoBox, i64) -> bool;

/// The number of the box in `row`, which holds the box `box_id`.
pub(crate) fn number_in_row(box_id: &Digest32, row: &[u8]) -> Option<i64> {
    split_row(box_id, row).map(|parts| parts.global_index)
}

/// The box in `row` in the reading that is `listed`, whatever its bytes say.
pub(crate) fn listed_reading(
    box_id: &Digest32,
    row: &[u8],
    txs: &impl ReadableTable<&'static [u8], &'static [u8]>,
    listed: Listed<'_>,
) -> Option<IndexedErgoBox> {
    let parts = split_row(box_id, row)?;
    let is_transaction = |id: &ergo_primitives::digest::ModifierId| {
        txs.get(id.as_bytes().as_slice())
            .is_ok_and(|row| row.is_some())
    };
    let read = readings_of_box(parts.box_bytes, &is_transaction)
        .find(|read| listed(read, parts.global_index))?;
    Some(parts.with_box(read))
}

/// [`decode_box_row`] for a row that does not parse, with the parse error.
fn read_around(
    context: &'static str,
    box_id: &Digest32,
    row: &[u8],
    txs: &impl ReadableTable<&'static [u8], &'static [u8]>,
    block: Option<&IndexerBlock<'_>>,
    listed: Option<Listed<'_>>,
    source: ReadError,
) -> Result<IndexedErgoBox, IndexerError> {
    let Some(parts) = split_row(box_id, row) else {
        return Err(IndexerError::DbDecode { context, source });
    };
    let is_transaction = |id: &ergo_primitives::digest::ModifierId| {
        txs.get(id.as_bytes().as_slice())
            .is_ok_and(|row| row.is_some())
    };
    let recovered = read_box_of_accepted_transaction(parts.box_bytes, &is_transaction).ok();
    let recovered = match (recovered, listed.filter(|_| block.is_none())) {
        (Some(read), Some(listed)) if listed(&read, parts.global_index) => Some(read),
        (read, Some(listed)) => readings_of_box(parts.box_bytes, &is_transaction)
            .find(|read| listed(read, parts.global_index))
            .or(read),
        (read, None) => read,
    };
    let created = || {
        let (_, output) = outputs_of(block?.transactions).find(|(id, _)| id == box_id)?;
        Some(ErgoBox {
            candidate: as_written(output.candidate),
            ..output
        })
    };
    let Some(box_data) = recovered.or_else(created) else {
        return Err(IndexerError::BoxUnreadable {
            box_id: hex::encode(box_id.as_bytes()),
            source,
        });
    };
    tracing::debug!(
        box_id = %hex::encode(box_id.as_bytes()),
        reason = %source,
        "read an indexed box around a part that cannot be read",
    );
    Ok(parts.with_box(box_data))
}

/// The outputs of `transactions` with their box ids. One without an id is left
/// out; no valid block has any.
pub(crate) fn outputs_of(
    transactions: &[Transaction],
) -> impl Iterator<Item = (Digest32, ErgoBox)> + '_ {
    transactions
        .iter()
        .filter_map(|tx| Some((tx, transaction_id(tx).ok()?)))
        .flat_map(|(tx, tx_id)| {
            tx.output_candidates
                .iter()
                .zip(0u16..)
                .filter_map(move |(candidate, index)| {
                    let output = ErgoBox::new(candidate.clone(), tx_id, index);
                    Some((output.box_id().ok()?, output))
                })
        })
}

/// `candidate` with the script bytes its box is written with.
pub(crate) fn as_written(candidate: ErgoBoxCandidate) -> ErgoBoxCandidate {
    let written = candidate.serialized_ergo_tree_bytes();
    if written == candidate.ergo_tree_bytes() {
        return candidate;
    }
    let written = written.to_vec();
    candidate.with_received_script_bytes(&written)
}

/// The fields of a row around its box.
struct RowParts<'a> {
    inclusion_height: i32,
    spending_tx_id: Option<Digest32>,
    spending_height: Option<i32>,
    spending_proof: Option<SpendingProof>,
    box_bytes: &'a [u8],
    global_index: i64,
}

impl RowParts<'_> {
    fn with_box(self, box_data: ErgoBox) -> IndexedErgoBox {
        IndexedErgoBox {
            inclusion_height: self.inclusion_height,
            spending_tx_id: self.spending_tx_id,
            spending_height: self.spending_height,
            spending_proof: self.spending_proof,
            box_data,
            global_index: self.global_index,
        }
    }
}

/// Take a row apart without parsing its box, which is found by its hash.
/// `None` if the row holds no box with this id.
fn split_row<'a>(box_id: &Digest32, row: &'a [u8]) -> Option<RowParts<'a>> {
    // A box holds a 32-byte transaction id and is at most 4,096 bytes.
    const MIN_BOX: usize = 32;
    const MAX_BOX: usize = 4_096;
    let mut r = VlqReader::new(row);
    let inclusion_height = r.get_i32().ok()?;
    let spending_tx_id =
        read_opt(&mut r, |r| r.get_array::<32>().map(Digest32::from_bytes)).ok()?;
    let spending_height = read_opt(&mut r, |r| r.get_i32()).ok()?;
    let proof_start = r.position() + 1;
    let proof = read_opt(&mut r, |r| {
        let len = usize::from(r.get_u16()?);
        r.get_bytes(len).map(<[u8]>::to_vec)
    })
    .ok()?;
    // Without a proof the box starts here, else after the proof's extension.
    let first = r.position();
    // The box ends with a variable-length number, as the row does. All bytes of
    // one but the last have the high bit, so the last number starts after the
    // last byte without it.
    let box_end = 1 + row[..row.len() - 1]
        .iter()
        .rposition(|byte| byte & 0x80 == 0)?;
    let mut tail = VlqReader::new(&row[box_end..]);
    let global_index = tail.get_i64().ok().filter(|_| tail.is_empty())?;
    let latest = box_end.checked_sub(MIN_BOX)?;
    let is_box = |start: usize| start <= latest && blake2b256(&row[start..box_end]) == *box_id;
    let (box_start, spending_proof) = match proof {
        None => (is_box(first).then_some(first)?, None),
        Some(proof) => {
            let mut r = VlqReader::new(row.get(proof_start..box_end)?).trusted();
            let whole = read_spending_proof(&mut r).ok();
            let after = proof_start + r.position();
            match whole.filter(|_| is_box(after)) {
                Some(whole) => (after, Some(whole)),
                // Look for the box behind the extension.
                None => {
                    let earliest = first.max(box_end.saturating_sub(MAX_BOX));
                    let start = (earliest..=latest).find(|&start| is_box(start))?;
                    let bare = SpendingProof::new(proof, ContextExtension::empty()).ok()?;
                    (start, Some(bare))
                }
            }
        }
    };
    Some(RowParts {
        inclusion_height,
        spending_tx_id,
        spending_height,
        spending_proof,
        box_bytes: &row[box_start..box_end],
        global_index,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::digest::ModifierId;
    use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
    use ergo_ser::ergo_tree::ErgoTree;
    use ergo_ser::input::{ContextExtension, SpendingProof};
    use ergo_ser::opcode::{Body, Expr};
    use ergo_ser::register::AdditionalRegisters;
    use ergo_ser::sigma_type::SigmaType;
    use ergo_ser::sigma_value::SigmaValue;

    fn size_delimited_tree() -> ErgoTree {
        // A VALID size-delimited tree: an inline `SSigmaProp` constant
        // (`sigmaProp(true)`). A non-SigmaProp root (e.g. `Const(SBoolean)`)
        // would be soft-fork-wrapped on re-parse into `Expr::Unparsed`
        // (CheckDeserializedScriptIsSigmaProp), so it would not survive a
        // round-trip as a parsed body.
        ErgoTree {
            version: 0,
            has_size: true,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![],
            body: Expr::Const {
                tpe: SigmaType::SSigmaProp,
                val: SigmaValue::SigmaProp(
                    ergo_ser::sigma_value::SigmaBoolean::TrivialProp(true).into(),
                ),
            } as Body,
        }
    }

    fn sample_box(value: u64, idx: u16) -> ErgoBox {
        let candidate = ErgoBoxCandidate::new(
            value,
            size_delimited_tree(),
            100,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap();
        ErgoBox {
            candidate,
            transaction_id: ModifierId::from_bytes([0x42; 32]),
            index: idx,
        }
    }

    #[test]
    fn unspent_box_roundtrip() {
        let b = IndexedErgoBox {
            inclusion_height: 700_000,
            spending_tx_id: None,
            spending_height: None,
            spending_proof: None,
            box_data: sample_box(1_000_000, 0),
            global_index: 12345,
        };
        let bytes = serialize_indexed_box(&b).unwrap();
        let decoded = deserialize_indexed_box(&bytes).unwrap();
        assert_eq!(decoded, b);
    }

    #[test]
    fn spent_box_roundtrip_preserves_proof_and_height() {
        let proof = SpendingProof::new(vec![0xCA, 0xFE], ContextExtension::empty()).unwrap();
        let b = IndexedErgoBox {
            inclusion_height: 1234,
            spending_tx_id: Some(Digest32::from_bytes([0xAA; 32])),
            spending_height: Some(1235),
            spending_proof: Some(proof),
            box_data: sample_box(50_000_000, 3),
            global_index: 999,
        };
        let bytes = serialize_indexed_box(&b).unwrap();
        let decoded = deserialize_indexed_box(&bytes).unwrap();
        assert_eq!(decoded, b);
        assert!(decoded.is_spent());
    }

    #[test]
    fn opt_marker_byte_is_a_single_byte() {
        // Verify the on-wire `Opt[None]` is exactly the byte 0x00 — i.e.
        // we are not VLQ-encoding the marker. This pins the wire layout
        // against accidentally swapping put_u8 → put_i32 etc.
        let b = IndexedErgoBox {
            inclusion_height: 0,
            spending_tx_id: None,
            spending_height: None,
            spending_proof: None,
            box_data: sample_box(1, 0),
            global_index: 0,
        };
        let bytes = serialize_indexed_box(&b).unwrap();
        // Layout: i32(0)=0x00 | u8(0) | u8(0) | u8(0) | <box bytes> | i64(0)=0x00
        // First four bytes pin: i32 zigzag(0) = 0x00, then three Opt markers.
        assert_eq!(&bytes[0..4], &[0x00, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn invalid_opt_marker_rejected() {
        let mut w = VlqWriter::new();
        w.put_i32(1);
        w.put_u8(2); // bogus
        let bytes = w.result();
        let mut r = VlqReader::new(&bytes);
        let err = read_indexed_box(&mut r).expect_err("must reject");
        assert!(matches!(err, ReadError::InvalidData(_)));
    }

    #[test]
    fn reads_legacy_high_version_opaque_tree_box_leniently() {
        // A REAL mainnet `INDEXED_BOX` row (global index 5918565) whose box
        // carries a size-delimited ErgoTree with header version 5 — stored by a
        // legacy node before the consensus version-cap gates existed. A consensus
        // box reader scoped to an activated version >= 2 hard-rejects a tree whose
        // version exceeds it even when opaque (size-delimited), but the indexer
        // must read its own already-validated stored data leniently. Regression: the
        // secondary-index rebuild halted mid-scan ("ErgoTree version 5 exceeds the
        // maximum supported version 3") when it re-read this box through the
        // strict reader.
        let row = hex::decode(
            "a8ce42017483c3811372923234938d227ee5796c13d631965f2ab9d82a0cde19\
             34d9c59f01b4f7c2010100017f0300c0843dcd07021a8e6f59fd4a92a7210000\
             3a8555a63904527a70b4f1896d4c265dff86152db5837820398c5531db143ac2\
             00cabdd205",
        )
        .unwrap();

        // The indexer's lenient deserializer reads it fine.
        let b = deserialize_indexed_box(&row)
            .expect("indexer must read a stored high-version opaque-tree box");
        assert_eq!(b.global_index, 5918565);
        // Header byte 0xcd → version (low 3 bits) = 5, size bit (0x08) set.
        let tree_hdr = b.box_data.candidate.ergo_tree_bytes()[0];
        assert_eq!(tree_hdr & 0x07, 5, "tree header version must be 5");
        assert!(
            tree_hdr & 0x08 != 0,
            "tree must be size-delimited (has_size)"
        );
        assert!(b.is_spent());

        // The consensus box reader keys the version gate to the activated version
        // it is scoped to (#327): a reader scoped to today's activated 3 STILL
        // rejects the same box — the trusted path is additive and never weakens
        // consensus parsing — while the unscoped (Scala default-context) read the
        // UTXO store uses accepts it, as the reference does for its stored boxes.
        let box_bytes = ergo_ser::ergo_box::serialize_ergo_box(&b.box_data).unwrap();
        let mut r = VlqReader::new(&box_bytes).with_activated_script_version(3);
        ergo_ser::ergo_box::read_ergo_box(&mut r)
            .expect_err("a reader scoped to activated 3 must reject the version-5 tree");
        let mut r = VlqReader::new(&box_bytes);
        ergo_ser::ergo_box::read_ergo_box(&mut r)
            .expect("the default-context stored-box read must accept the version-5 tree");
    }
}
