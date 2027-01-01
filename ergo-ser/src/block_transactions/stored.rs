//! Random access to transactions in sections already accepted by the node.
//!
//! These readers use the trusted history context. Never use them on a
//! network delivery or a submission. Positions are absolute in the slice
//! passed to the reader. A serialized transaction can differ from that
//! slice even when it has the same transaction ID.

use super::{
    enter_block_scope, read_section, BlockTransactions, ModifierId, ReadError, Transaction,
    VlqReader,
};
use crate::ergo_box::{read_ergo_box_candidate_indexed, ErgoBoxCandidate};
use crate::input::{read_input, Input};
use crate::token::TokenId;
use crate::transaction::{read_with_ranges, with_fresh_binding_store, Part};
use std::ops::Range;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ranges {
    pub transaction: Range<usize>,
    pub inputs: Vec<Range<usize>>,
    /// Includes the encoded count.
    pub data_inputs: Range<usize>,
    /// Just the IDs, without either surrounding count.
    pub tokens: Range<usize>,
    pub outputs: Vec<Range<usize>>,
}

fn record(r: &mut VlqReader) -> Result<(Transaction, Ranges), ReadError> {
    let mut layout = Ranges::default();
    let start = r.position();
    let tx = read_with_ranges(r, |part, span| match part {
        Part::Input => layout.inputs.push(span),
        Part::Data => layout.data_inputs = span,
        Part::Tokens => layout.tokens = span,
        Part::Output => layout.outputs.push(span),
    })?;
    layout.transaction = start..r.position();
    Ok((tx, layout))
}

/// Full accepted section and one range map per transaction. As in
/// `read_stored_block_transactions`, the original section may contain
/// trailing bytes. They never belong to its last transaction.
pub fn section(bytes: &[u8]) -> Result<(BlockTransactions, u8, Vec<Ranges>), ReadError> {
    let mut r = VlqReader::new(bytes).trusted();
    let mut layouts = Vec::new();
    let (block, version, _) = read_section(&mut r, |r| {
        let (tx, layout) = record(r)?;
        layouts.push(layout);
        Ok(tx)
    })?;
    Ok((block, version, layouts))
}

fn exact<T>(
    bytes: &[u8],
    version: u8,
    header: &ModifierId,
    parse: impl FnOnce(&mut VlqReader) -> Result<T, ReadError>,
) -> Result<T, ReadError> {
    let mut r = VlqReader::new(bytes).trusted();
    enter_block_scope(&mut r, version, Some(header));
    let value = parse(&mut r)?;
    if !r.is_empty() {
        return Err(ReadError::InvalidData(
            "trailing bytes in indexed range".into(),
        ));
    }
    Ok(value)
}

/// Decode one full transaction in its original block context.
pub fn transaction(
    bytes: &[u8],
    version: u8,
    header: &ModifierId,
) -> Result<(Transaction, Ranges), ReadError> {
    exact(bytes, version, header, record)
}

/// Decode a single input (including its proof and extension). Only use
/// independent reads after comparing them to a full parse at indexing.
pub fn input(bytes: &[u8], version: u8, header: &ModifierId) -> Result<Input, ReadError> {
    exact(bytes, version, header, |r| {
        with_fresh_binding_store(r, read_input)
    })
}

/// Decode a single output with the original transaction's token table.
pub fn output(
    bytes: &[u8],
    version: u8,
    header: &ModifierId,
    tokens: &[TokenId],
) -> Result<ErgoBoxCandidate, ReadError> {
    exact(bytes, version, header, |r| {
        with_fresh_binding_store(r, |r| read_ergo_box_candidate_indexed(r, tokens))
    })
}
