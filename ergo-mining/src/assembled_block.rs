//! Last check of a candidate before its work is published: the block is
//! serialized as it would be stored and served, read back, and judged by the
//! validator that judges blocks from peers.
//!
//! Selection already validated every transaction under the candidate's
//! context, so this finds nothing unless the builder and the validator
//! disagree. Work on such a block would be lost.

use ergo_primitives::digest::ModifierId;
use ergo_primitives::reader::VlqReader;
use ergo_ser::autolykos::AutolykosSolution;
use ergo_ser::block_transactions::{
    read_block_transactions_with_group_elements, BlockTransactions,
};
use ergo_ser::extension::{read_extension, Extension};
use ergo_ser::header::{serialize_header, Header};
use ergo_ser::transaction::Transaction;
use ergo_validation::block::{
    validate_full_block_parallel_with_group_elements, BlockValidationContext, BlockValidationError,
};
use ergo_validation::{CheckedHeader, ProtocolParams, ReemissionRuleInputs, UtxoView};

use crate::submit::{extension_from_fields, serialize_bt, serialize_extension};

/// What the assembled block is judged against: the parent's committed state
/// and the target block's rules, as block processing would supply them.
pub(crate) struct AssembledBlockContext<'a> {
    pub parent: &'a Header,
    pub parent_extension: Option<&'a Extension>,
    /// Ancestors for `CONTEXT.headers`, parent first.
    pub last_headers: &'a [Header],
    pub utxo: &'a dyn UtxoView,
    pub params: &'a ProtocolParams,
    pub max_block_size: u32,
    pub voting_length: u32,
    pub votes_unknown_rule_disabled: bool,
    pub reemission: Option<&'a ReemissionRuleInputs>,
}

/// Why an assembled block would be refused.
#[derive(Debug)]
pub(crate) struct AssembledBlockFault {
    /// Index of the transaction at fault, when the failure names one.
    pub transaction: Option<usize>,
    pub reason: String,
}

impl AssembledBlockFault {
    fn block(reason: impl std::fmt::Display) -> Self {
        Self {
            transaction: None,
            reason: reason.to_string(),
        }
    }
}

/// Judge the block from its own serialized header, transactions and extension.
/// The header's proof of work is a placeholder and is not checked.
pub(crate) fn check_assembled_block(
    header: &Header,
    transactions: &[Transaction],
    extension_fields: &[(Vec<u8>, Vec<u8>)],
    cx: &AssembledBlockContext<'_>,
) -> Result<(), AssembledBlockFault> {
    // A version 1 header has the longer solution, so its placeholder does too.
    let mut header = header.clone();
    if header.version == 1 {
        header.solution = AutolykosSolution::V1 {
            pk: *header.solution.pk(),
            w: *header.solution.pk(),
            nonce: *header.solution.nonce(),
            d: vec![1],
        };
    }
    let checked_header = checked(&header)?;
    let header_id = ModifierId::from_bytes(*checked_header.header_id());
    let section = BlockTransactions {
        header_id,
        transactions: transactions.to_vec(),
    };
    let section_bytes =
        serialize_bt(&section, header.version).map_err(AssembledBlockFault::block)?;
    let mut reader = VlqReader::new(&section_bytes);
    let (section, group_elements) = read_block_transactions_with_group_elements(&mut reader)
        .map_err(AssembledBlockFault::block)?;
    let extension = extension_from_fields(header_id, extension_fields.to_vec())
        .and_then(|extension| serialize_extension(&extension))
        .map_err(AssembledBlockFault::block)?;
    let mut extension_reader = VlqReader::new(&extension);
    let extension = read_extension(&mut extension_reader).map_err(AssembledBlockFault::block)?;
    if !reader.is_empty() || !extension_reader.is_empty() {
        return Err(AssembledBlockFault::block("trailing bytes in a section"));
    }
    let parent = checked(cx.parent)?;
    let last_headers = cx
        .last_headers
        .iter()
        .map(checked)
        .collect::<Result<Vec<_>, _>>()?;
    let context = BlockValidationContext {
        parent: &parent,
        utxo: cx.utxo,
        params: cx.params,
        rule_306_max_block_size: cx.max_block_size,
        voting_length: cx.voting_length,
        votes_unknown_rule_disabled: cx.votes_unknown_rule_disabled,
        parent_extension: cx.parent_extension,
        // Read only for a header that casts a soft-fork vote; the builder
        // casts none.
        soft_fork_state: None,
        last_headers: &last_headers,
        script_validation_checkpoint: None,
        reemission: cx.reemission,
    };
    validate_full_block_parallel_with_group_elements(
        checked_header,
        &section,
        &extension,
        &context,
        &group_elements,
    )
    .map(drop)
    .map_err(|error| AssembledBlockFault {
        transaction: match &error {
            BlockValidationError::Transaction { index, .. }
            | BlockValidationError::DoubleSpendInBlock { second: index, .. } => Some(*index),
            _ => None,
        },
        reason: error.to_string(),
    })
}

fn checked(header: &Header) -> Result<CheckedHeader, AssembledBlockFault> {
    /// The stored flag for a validated header. Ancestors have it; the
    /// candidate's own proof of work does not exist yet.
    const VALIDATED: u8 = 1;
    let (bytes, id) = serialize_header(header).map_err(AssembledBlockFault::block)?;
    CheckedHeader::from_persisted_parts(
        &bytes,
        *id.as_bytes(),
        VALIDATED,
        header.height,
        *header.parent_id.as_bytes(),
        header.timestamp,
    )
    .map_err(AssembledBlockFault::block)
}
