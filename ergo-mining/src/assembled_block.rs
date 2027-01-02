//! Last check of a candidate before its work is published: the block is
//! serialized as it would be stored and served, read back, and judged by the
//! validator that judges blocks from peers.
//!
//! Selection already validated every transaction under the candidate's
//! context, so this finds nothing unless the builder and the validator
//! disagree. Work on such a block would be lost.

use ergo_primitives::digest::ModifierId;
use ergo_primitives::reader::VlqReader;
use ergo_primitives::vlq::encode_vlq_into;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::autolykos::AutolykosSolution;
use ergo_ser::block_transactions::{
    read_block_transactions_with_group_elements, write_block_transactions_with_version,
    BlockTransactions,
};
use ergo_ser::extension::{read_extension, Extension};
use ergo_ser::header::{serialize_header, Header};
use ergo_ser::transaction::Transaction;
use ergo_validation::block::{
    validate_full_block_parallel_with_group_elements, BlockValidationContext, BlockValidationError,
};
use ergo_validation::{CheckedHeader, ProtocolParams, ReemissionRuleInputs, UtxoView};

use crate::error::MiningError;

/// Only bytes from a successfully validated block form go here. They already
/// include the witnesses, independent of any different pool representation.
/// The version-aware writer supplies the fixed header ID and optional marker.
/// Only the count and the bodies change as the fee loop trims the suffix.
pub(crate) struct TransactionSection {
    prefix: Vec<u8>,
    bodies: Vec<Vec<u8>>,
    body_len: usize,
}

impl TransactionSection {
    pub(crate) fn new(version: u8) -> Result<Self, MiningError> {
        let empty = BlockTransactions {
            header_id: ModifierId::from_bytes([0; 32]),
            transactions: Vec::new(),
        };
        let mut writer = VlqWriter::with_capacity(40);
        write_block_transactions_with_version(&mut writer, &empty, version)?;
        let mut prefix = writer.result();
        // An empty section ends in the one-byte VLQ count zero.
        if prefix.pop() != Some(0) {
            return Err(MiningError::IdComputation {
                op: "block_transactions_size",
                reason: "unexpected empty section framing".into(),
            });
        }
        Ok(Self {
            prefix,
            bodies: Vec::new(),
            body_len: 0,
        })
    }

    pub(crate) fn push(&mut self, bytes: Vec<u8>) {
        self.body_len += bytes.len();
        self.bodies.push(bytes);
    }

    pub(crate) fn pop(&mut self) {
        self.body_len -= self
            .bodies
            .pop()
            .expect("trim an accepted transaction")
            .len();
    }

    pub(crate) fn size(&self) -> usize {
        self.prefix.len() + crate::tx_selection::vlq_size(self.bodies.len() as u64) + self.body_len
    }

    /// Retain the transaction boundaries for exact proof-cache comparisons.
    pub(crate) fn finish(mut self) -> SectionBytes {
        let size = self.size();
        self.prefix.reserve_exact(size - self.prefix.len());
        encode_vlq_into(self.bodies.len() as u64, &mut self.prefix);
        let body_offset = self.prefix.len();
        let mut lengths = Vec::with_capacity(self.bodies.len());
        for bytes in self.bodies {
            lengths.push(bytes.len());
            self.prefix.extend_from_slice(&bytes);
        }
        debug_assert_eq!(self.prefix.len(), size);
        SectionBytes {
            wire: self.prefix,
            body_offset,
            lengths,
        }
    }
}

pub(crate) struct SectionBytes {
    pub(crate) wire: Vec<u8>,
    body_offset: usize,
    lengths: Vec<usize>,
}

impl SectionBytes {
    pub(crate) fn prepared<'a>(
        &'a self,
        checked: &'a [ergo_validation::CheckedTransaction],
    ) -> crate::state_view::PreparedTransactions<'a> {
        debug_assert_eq!(checked.len(), self.lengths.len());
        crate::state_view::PreparedTransactions {
            checked,
            bytes: &self.wire[self.body_offset..],
            lengths: &self.lengths,
        }
    }
}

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
    section_bytes: &mut [u8],
    extension_bytes: &mut [u8],
    cx: &AssembledBlockContext<'_>,
) -> Result<Vec<Transaction>, AssembledBlockFault> {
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
    // Both canonical sections start with a fixed-width header ID. The
    // content and the lengths checked during assembly are otherwise final.
    for bytes in [&mut *section_bytes, &mut *extension_bytes] {
        bytes
            .get_mut(..32)
            .ok_or_else(|| AssembledBlockFault::block("missing section header id"))?
            .copy_from_slice(checked_header.header_id());
    }
    let mut reader = VlqReader::new(section_bytes);
    let (section, group_elements) = read_block_transactions_with_group_elements(&mut reader)
        .map_err(AssembledBlockFault::block)?;
    let mut extension_reader = VlqReader::new(extension_bytes);
    let extension = read_extension(&mut extension_reader).map_err(AssembledBlockFault::block)?;
    if !reader.is_empty() || !extension_reader.is_empty() {
        return Err(AssembledBlockFault::block("trailing bytes in a section"));
    }
    let last_headers = cx
        .last_headers
        .iter()
        .map(checked)
        .collect::<Result<Vec<_>, _>>()?;
    let separately_checked;
    let parent = if let Some(first) = last_headers.first().filter(|h| h.header() == cx.parent) {
        first
    } else {
        separately_checked = checked(cx.parent)?;
        &separately_checked
    };
    let context = BlockValidationContext {
        parent,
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
    })?;
    // Publish the exact transactions the receiving-node path just checked.
    Ok(section.transactions)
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

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::digest::Digest32;
    use ergo_ser::input::{ContextExtension, Input, SpendingProof};
    use ergo_ser::transaction::write_transaction;

    #[test]
    fn prepared_sections_match_the_canonical_writer_across_count_changes() {
        let tx = Transaction {
            inputs: vec![Input {
                box_id: Digest32::from_bytes([7; 32]),
                spending_proof: SpendingProof::new(vec![3; 130], ContextExtension::empty())
                    .unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![],
        };
        let mut writer = VlqWriter::new();
        write_transaction(&mut writer, &tx).unwrap();
        let body = writer.result();
        for version in [1, 2, 3, 4, 127, 128, 255] {
            for n in [1, 127, 128, 512] {
                let mut section = TransactionSection::new(version).unwrap();
                for _ in 0..n {
                    section.push(body.clone());
                }
                let canonical = BlockTransactions {
                    header_id: ModifierId::from_bytes([0; 32]),
                    transactions: vec![tx.clone(); n],
                };
                let expected = crate::submit::serialize_bt(&canonical, version).unwrap();
                assert_eq!(section.size(), expected.len());
                section.push(body.clone());
                assert_eq!(
                    section.size(),
                    expected.len() + body.len() + usize::from(n == 127)
                );
                section.pop();
                let actual = section.finish();
                assert_eq!(actual.wire, expected);
                assert_eq!(&actual.wire[actual.body_offset..], body.repeat(n));
                assert_eq!(actual.lengths, vec![body.len(); n]);
            }
        }
    }
}
