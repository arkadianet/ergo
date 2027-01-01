//! The normal reader supplies the exact byte boundaries. A transaction
//! only gets the direct layout if every isolated input and output gives
//! the same result and all count fields can be reconstructed exactly.

use super::{decode, invalid, Id, Tip};
use ergo_primitives::{digest::ModifierId, reader::VlqReader, writer::VlqWriter};
use ergo_ser::{
    block_transactions::stored::{self, Ranges},
    header::read_header,
    token::TokenId,
    transaction::{transaction_id_with, Transaction},
};
use ergo_storage::{
    hash,
    index::positions::{Block, Input, Transaction as Record},
    wire::var_len,
};
use std::io::Result;
use std::ops::Range;

/// Exact bytes from an applied block, supplied by the follower or a
/// pinned state snapshot. Never pass unvalidated peer data here.
#[derive(Clone, Copy)]
pub struct Applied<'a> {
    pub header: &'a [u8],
    pub transactions: &'a [u8],
}

fn width(n: usize) -> Result<u32> {
    n.try_into().map_err(|_| invalid("wire length overflow"))
}

fn count(bytes: &[u8], span: Range<usize>, n: usize) -> bool {
    let Some(field) = bytes.get(span) else {
        return false;
    };
    if field.len() != var_len(n as u64) {
        return false;
    }
    let mut c = ergo_storage::wire::Cursor::new(field);
    c.var().ok() == Some(n as u64) && c.end().is_ok()
}

fn direct(bytes: &[u8], version: u8, head: &ModifierId, tx: &Transaction, r: &Ranges) -> bool {
    let inputs_at = r.inputs.first().map_or(r.data_inputs.start, |s| s.start);
    let outputs_at = r.outputs.first().map_or(r.transaction.end, |s| s.start);
    let Some(data_ids) = tx.data_inputs.len().checked_mul(32) else {
        return false;
    };
    let Some(data_at) = r.data_inputs.end.checked_sub(data_ids) else {
        return false;
    };
    if !count(bytes, r.transaction.start..inputs_at, tx.inputs.len())
        || !count(bytes, r.data_inputs.start..data_at, tx.data_inputs.len())
        || !count(
            bytes,
            r.data_inputs.end..r.tokens.start,
            r.tokens.len() / 32,
        )
        || !count(bytes, r.tokens.end..outputs_at, tx.output_candidates.len())
    {
        return false;
    }
    let table: Vec<_> = bytes[r.tokens.clone()]
        .as_chunks::<32>()
        .0
        .iter()
        .copied()
        .map(TokenId::from_bytes)
        .collect();
    tx.inputs.iter().zip(&r.inputs).all(|(input, span)| {
        stored::input(&bytes[span.clone()], version, head).is_ok_and(|read| read == *input)
    }) && tx
        .output_candidates
        .iter()
        .zip(&r.outputs)
        .all(|(output, span)| {
            stored::output(&bytes[span.clone()], version, head, &table)
                .is_ok_and(|read| read == *output)
        })
}

fn record(
    bytes: &[u8],
    version: u8,
    head: &ModifierId,
    tx: &Transaction,
    r: &Ranges,
    writer: &mut VlqWriter,
) -> Result<Record> {
    let id = *transaction_id_with(writer, tx).map_err(decode)?.as_bytes();
    // The ID uses bytes to sign. The API reports the full serialized
    // transaction size, including the input proofs.
    writer.clear();
    ergo_ser::transaction::write_transaction(writer, tx).map_err(decode)?;
    let api_len = i32::try_from(writer.len()).map_err(decode)? as u32;
    if tx.inputs.len() != r.inputs.len()
        || tx.output_candidates.len() != r.outputs.len()
        || !r.tokens.len().is_multiple_of(32)
    {
        return Err(invalid("stored transaction ranges disagree with parse"));
    }
    let row = Record {
        wire_len: width(r.transaction.len())?,
        api_len,
        id,
        direct: direct(bytes, version, head, tx, r),
        tokens: width(r.tokens.len() / 32)?,
        outputs: r
            .outputs
            .iter()
            .map(|output| width(output.len()))
            .collect::<Result<_>>()?,
        inputs: r
            .inputs
            .iter()
            .map(|input| {
                Ok(Input {
                    length: width(input.len())?,
                    number: 0,
                })
            })
            .collect::<Result<_>>()?,
    };
    if let Some(p) = row.positions(width(r.transaction.start)?)? {
        if p.token_table != (width(r.tokens.start)?..width(r.tokens.end)?)
            || p.data_inputs != (width(r.data_inputs.start)?..width(r.data_inputs.end)?)
        {
            return Err(invalid("direct layout disagrees with the original table"));
        }
    }
    Ok(row)
}

/// Verify a fallback read or inspect a directory entry. Input numbers
/// come from the applied chain and must be checked against the referenced
/// output separately. They cannot be derived from a transaction alone.
pub fn inspect_transaction(
    bytes: &[u8],
    version: u8,
    head: &Id,
    expected: &Record,
) -> Result<Transaction> {
    let header = ModifierId::from_bytes(*head);
    let (tx, spans) = stored::transaction(bytes, version, &header).map_err(decode)?;
    let mut got = record(bytes, version, &header, &tx, &spans, &mut VlqWriter::new())?;
    for (received, known) in got.inputs.iter_mut().zip(&expected.inputs) {
        received.number = known.number;
    }
    if got != *expected {
        return Err(invalid("transaction disagrees with directory"));
    }
    Ok(tx)
}

impl Applied<'_> {
    pub(super) fn check(self, previous: Tip) -> Result<(Block, Vec<Transaction>)> {
        let header = read_header(&mut VlqReader::new(self.header)).map_err(decode)?;
        if previous.anchor.height.checked_add(1) != Some(header.height)
            || header.parent_id.as_bytes() != &previous.anchor.head
        {
            return Err(invalid(
                "index block does not extend its applied predecessor",
            ));
        }
        let (section, version, ranges) = stored::section(self.transactions).map_err(decode)?;
        let head = hash(self.header);
        if section.header_id.as_bytes() != &head {
            return Err(invalid("transactions belong to a different header"));
        }
        let preamble = width(
            ranges
                .first()
                .ok_or_else(|| invalid("empty transactions section"))?
                .transaction
                .start,
        )?;
        let mut writer = VlqWriter::new();
        let mut records = Vec::with_capacity(section.transactions.len());
        for (tx, r) in section.transactions.iter().zip(&ranges) {
            records.push(record(
                self.transactions,
                version,
                &section.header_id,
                tx,
                r,
                &mut writer,
            )?);
        }
        let ids: Vec<&[u8]> = records.iter().map(|t| t.id.as_slice()).collect();
        // The header decides whether the root includes witnesses. Its
        // version and the section marker serve different purposes.
        let proofs = header.commits_to_witnesses().then(|| {
            section
                .transactions
                .iter()
                .map(|tx| {
                    let mut bytes = Vec::new();
                    for input in &tx.inputs {
                        bytes.extend_from_slice(&input.spending_proof.proof);
                    }
                    hash(&bytes)
                })
                .collect::<Vec<_>>()
        });
        let witnesses = proofs
            .as_ref()
            .map(|p| p.iter().map(|id| &id[1..]).collect::<Vec<_>>());
        let root = ergo_crypto::merkle::transactions_root(&ids, witnesses.as_deref());
        if root != *header.transactions_root.as_bytes() {
            return Err(invalid("transactions root disagrees with applied header"));
        }
        Ok((
            Block {
                head,
                version,
                preamble,
                transactions: records,
            },
            section.transactions,
        ))
    }
}
