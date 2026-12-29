//! Reading a stored box for an index or a tool.

use std::sync::Arc;

use ergo_primitives::digest::ModifierId;
use ergo_primitives::reader::{ReadError, VlqReader};

use super::script::{read_box_script, BoxScript};
use super::{read_ergo_box, ErgoBox, ErgoBoxCandidate};
use crate::error::WriteError;
use crate::register::AdditionalRegisters;
use crate::token::{Token, TokenId};

/// Read a box of a valid block from its serialized bytes, for an index or a
/// tool. Inputs are resolved with [`super::read_stored_ergo_box`] instead.
///
/// The box is that of [`read_ergo_box`] on a trusted reader, or else one whose
/// registers stay unread: [`ErgoBoxCandidate::registers_unread`] is true, the
/// register block is kept as raw bytes, and the box keeps the id and bytes it
/// was read from. `is_transaction` tells whether a transaction id is known.
///
/// Fails when `bytes` is not a box.
pub fn read_box_of_accepted_transaction(
    bytes: &[u8],
    is_transaction: &dyn Fn(&ModifierId) -> bool,
) -> Result<ErgoBox, ReadError> {
    let mut r = VlqReader::new(bytes).trusted();
    let error = match read_ergo_box(&mut r) {
        Ok(read) if r.is_empty() => return Ok(read),
        Ok(_) => ReadError::InvalidData("leftover bytes after ErgoBox".into()),
        Err(error) => error,
    };
    recover(bytes, is_transaction).ok_or(error)
}

/// The candidates for the box in `bytes`, shortest script first, for a caller
/// that has records to compare them with. Scripts and registers stay unread.
pub fn readings_of_box<'a>(
    bytes: &'a [u8],
    is_transaction: &'a dyn Fn(&ModifierId) -> bool,
) -> impl Iterator<Item = ErgoBox> + 'a {
    let mut r = VlqReader::new(bytes);
    let start = r.get_u64().map_or(bytes.len(), |_| r.position());
    (start + 1..bytes.len()).filter_map(move |end| {
        let script = unread_script(&bytes[start..end]);
        after_script(bytes, end, script, is_transaction)
    })
}

fn unread_script(bytes: &[u8]) -> BoxScript {
    BoxScript {
        tree: Arc::new(crate::ergo_tree::unread_tree(bytes)),
        bytes: bytes.into(),
        canonical_bytes: Ok(None),
    }
}

fn recover(bytes: &[u8], is_transaction: &dyn Fn(&ModifierId) -> bool) -> Option<ErgoBox> {
    let mut r = VlqReader::new(bytes).trusted();
    r.get_u64().ok()?;
    let script_start = r.position();
    read_box_script(&mut r)
        .ok()
        .and_then(|script| after_script(bytes, r.position(), script, is_transaction))
        .or_else(|| {
            let (end, script) = script_of_declared_size(bytes, script_start)?;
            after_script(bytes, end, script, is_transaction)
        })
}

/// A script delimited by the size in its header, kept unparsed.
fn script_of_declared_size(bytes: &[u8], start: usize) -> Option<(usize, BoxScript)> {
    let mut r = VlqReader::new(bytes);
    r.set_position(start);
    let header = r.get_u8().ok()?;
    if header & crate::ergo_tree::SIZE_FLAG == 0 {
        return None;
    }
    let size = usize::try_from(r.get_u32_exact().ok()?).ok()?;
    r.get_bytes(size).ok()?;
    Some((
        r.position(),
        unread_script(r.data_slice(start, r.position())),
    ))
}

/// The rest of the box, from the end of its script.
fn after_script(
    bytes: &[u8],
    script_end: usize,
    script: BoxScript,
    is_transaction: &dyn Fn(&ModifierId) -> bool,
) -> Option<ErgoBox> {
    let mut r = VlqReader::new(bytes).trusted();
    r.get_u64().ok()?;
    let value = VlqReader::new(bytes).get_u64().ok()?;
    r.set_position(script_end);
    let creation_height = r.get_u32_exact().ok()?;
    let token_count = r.get_u8().ok()?;
    let mut tokens = Vec::with_capacity(usize::from(token_count));
    for _ in 0..token_count {
        let token_id = TokenId::from_bytes(r.get_array::<32>().ok()?);
        let amount = r.get_u64().ok()?;
        tokens.push(Token { token_id, amount });
    }
    let registers_start = r.position();
    let register_count = r.get_u8().ok()?;
    if register_count > 6 {
        return None;
    }
    let mut tails = tails(bytes).filter(|tail| {
        // A register takes at least two bytes: a type and a value.
        tail.start > registers_start
            && (tail.start - registers_start - 1 == 0) == (register_count == 0)
    });
    let first = tails.next()?;
    let tail = match tails.next() {
        None => first,
        Some(second) => std::iter::once(second)
            .chain(tails)
            .find(|tail| is_transaction(&tail.transaction_id))
            .filter(|_| !is_transaction(&first.transaction_id))
            .unwrap_or(first),
    };
    let candidate = ErgoBoxCandidate {
        value,
        ergo_tree: script.tree,
        ergo_tree_bytes: script.bytes,
        canonical_tree_bytes: script.canonical_bytes,
        creation_height,
        tokens,
        additional_registers: Arc::new(AdditionalRegisters::empty()),
        register_bytes: bytes[registers_start..tail.start].into(),
        register_serialization_error: Some(WriteError::InvalidData(
            "the registers cannot be read".into(),
        )),
        // The writers of version 3 write the kept register block, so here they
        // report the error above instead of a box without registers.
        box_serialization_version: 3,
        received_box_identity: None,
        registers_unread: true,
    };
    let mut read = ErgoBox {
        candidate,
        transaction_id: tail.transaction_id,
        index: tail.index,
    };
    read.remember_received_bytes(bytes);
    Some(read)
}

struct Tail {
    start: usize,
    transaction_id: ModifierId,
    index: u16,
}

/// The transaction ids and output indexes `bytes` can end with, shortest index
/// encoding first. An index takes one to three bytes, all but its last with
/// the continuation bit.
fn tails(bytes: &[u8]) -> impl Iterator<Item = Tail> + '_ {
    (1..=3).filter_map(|index_len| {
        let index_start = bytes.len().checked_sub(index_len)?;
        let start = index_start.checked_sub(32)?;
        let mut r = VlqReader::new(bytes);
        r.set_position(start);
        let transaction_id = ModifierId::from_bytes(r.get_array::<32>().ok()?);
        let index = r.get_u16().ok()?;
        let mut canonical = ergo_primitives::writer::VlqWriter::new();
        canonical.put_u16(index);
        (r.is_empty() && canonical.as_slice() == &bytes[index_start..]).then_some(Tail {
            start,
            transaction_id,
            index,
        })
    })
}
