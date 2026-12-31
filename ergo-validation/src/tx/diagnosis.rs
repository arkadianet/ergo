//! Everything that is wrong with a transaction, not only the first thing.
//!
//! Validation ends at the first rule a transaction breaks. For the author of
//! the transaction this module goes on and lists the others, with the same
//! constants and the same helpers. It decides nothing: whoever reports the
//! result must take the verdict from validation itself.

use std::collections::HashSet;

use ergo_ser::ergo_box::ErgoBox;
use ergo_ser::transaction::Transaction;

pub use super::script::each_input::{EachInput, InputOutcome};
use super::structural::{
    serialized_box_size, stored_output_bytes, sum_values_i64, MAX_PROPOSITION_BYTES,
    SCALA_SHORT_MAX,
};
use super::{data_inputs, ge, heights, monetary, rent_outputs, stored_outputs, TxValidationRules};
use crate::context::{ProtocolParams, TransactionContext};
use crate::error::ValidationError;
use crate::stored_box::read_state_box;

/// Every rule `tx` breaks, scripts and missing boxes aside. `resolved` holds
/// the input boxes in order, `None` for a missing one; the rules about sums
/// need all of them and are left out otherwise.
pub fn broken_rules(
    tx: &Transaction,
    group_elements: &[[u8; 33]],
    resolved: &[Option<ErgoBox>],
    ctx: &TransactionContext,
    params: &ProtocolParams,
    rules: TxValidationRules<'_>,
) -> Vec<ValidationError> {
    let mut broken = Vec::new();
    broken.extend(ge::validate_group_elements(group_elements).err());
    counts(tx, &mut broken);
    let newest_input = resolved
        .iter()
        .flatten()
        .map(|b| b.candidate.creation_height)
        .max();
    outputs(tx, ctx, params, newest_input, &mut broken);
    if params.is_rule_active(110) {
        broken.extend(data_inputs::validate_data_inputs_unique(tx, ctx.height).err());
    }
    if params.is_rule_active(125) {
        broken.extend(rent_outputs::validate_rent_output_indices(tx, ctx.height).err());
    }
    let known: Option<Vec<&ErgoBox>> = resolved.iter().map(Option::as_ref).collect();
    if let Some(known) = known {
        balance(tx, &known, &mut broken);
        if let Some(reemission) = rules.reemission.filter(|_| params.is_rule_active(123)) {
            let known: Vec<ErgoBox> = known.into_iter().cloned().collect();
            let result =
                super::reemission::verify_reemission_spending(tx, &known, ctx.height, reemission);
            broken.extend(result.err());
        }
    }
    broken
}

fn counts(tx: &Transaction, broken: &mut Vec<ValidationError>) {
    let max = SCALA_SHORT_MAX;
    if tx.inputs.is_empty() {
        broken.push(ValidationError::NoInputs);
    }
    if tx.output_candidates.is_empty() {
        broken.push(ValidationError::NoOutputs);
    }
    let count = tx.inputs.len();
    if count > max {
        broken.push(ValidationError::TooManyInputs { count, max });
    }
    let count = tx.data_inputs.len();
    if count > max {
        broken.push(ValidationError::TooManyDataInputs { count, max });
    }
    let count = tx.output_candidates.len();
    if count > max {
        broken.push(ValidationError::TooManyOutputs { count, max });
    }
    let mut seen = HashSet::new();
    for (index, input) in tx.inputs.iter().enumerate() {
        if !seen.insert(input.box_id) {
            broken.push(ValidationError::DuplicateInput { index });
        }
    }
}

fn outputs(
    tx: &Transaction,
    ctx: &TransactionContext,
    params: &ProtocolParams,
    newest_input: Option<u32>,
    broken: &mut Vec<ValidationError>,
) {
    let monotonic =
        params.is_rule_active(124) && ctx.block_version() as i8 > heights::HARDENING_VERSION as i8;
    let stored = params.is_rule_active(126)
        && ctx.height >= stored_outputs::STORED_OUTPUTS_ACTIVATION_HEIGHT;
    for (index, out) in tx.output_candidates.iter().enumerate() {
        if out.value > i64::MAX as u64 {
            let value = out.value;
            broken.push(ValidationError::OutputValueTooHigh { index, value });
        }
        match serialized_box_size(out, index as u16) {
            Err(error) => broken.push(error),
            Ok(size) => {
                if params.is_rule_active(120) && size > params.max_box_size as usize {
                    let max = params.max_box_size;
                    broken.push(ValidationError::BoxTooLarge { index, size, max });
                }
                let min = (size as u64).saturating_mul(params.min_value_per_byte);
                if params.is_rule_active(111) && out.value < min {
                    let value = out.value;
                    broken.push(ValidationError::OutputValueTooLow { index, value, min });
                }
                if stored {
                    let readable = stored_output_bytes(out, index as u16).is_ok_and(|bytes| {
                        bytes.len() > stored_outputs::MAX_BOX_SIZE
                            || read_state_box(&bytes).is_some()
                    });
                    if !readable {
                        broken.push(ValidationError::UnreadableOutput { index });
                    }
                }
            }
        }
        let size = out.ergo_tree_bytes().len();
        if params.is_rule_active(121) && size > MAX_PROPOSITION_BYTES {
            let max = MAX_PROPOSITION_BYTES;
            broken.push(ValidationError::PropositionTooLarge { index, size, max });
        }
        let count = out.tokens.len();
        if count > params.max_tokens_per_box as usize {
            let max = params.max_tokens_per_box;
            broken.push(ValidationError::TooManyTokens { index, count, max });
        }
        for token in out.tokens.iter().filter(|t| t.amount as i64 <= 0) {
            broken.push(ValidationError::NonPositiveTokenAmount {
                index,
                token_id: hex::encode(token.token_id.as_bytes()),
                amount: token.amount as i64,
            });
        }
        let creation_height = out.creation_height;
        if creation_height > ctx.height {
            broken.push(ValidationError::OutputFromFuture {
                index,
                creation_height,
                block_height: ctx.height,
            });
        }
        if let Some(max_input_height) = newest_input.filter(|h| monotonic && creation_height < *h) {
            broken.push(ValidationError::OutputCreationHeightBelowInputs {
                index,
                creation_height,
                max_input_height,
            });
        }
    }
}

fn balance(tx: &Transaction, inputs: &[&ErgoBox], broken: &mut Vec<ValidationError>) {
    let erg_in = sum_values_i64(inputs.iter().map(|b| b.candidate.value));
    let erg_out = sum_values_i64(tx.output_candidates.iter().map(|c| c.value));
    match (erg_in, erg_out) {
        (Some(inputs), Some(outputs)) if inputs != outputs => {
            broken.push(ValidationError::ErgNotConserved { inputs, outputs });
        }
        (Some(_), Some(_)) => {}
        (None, _) => broken.push(ValidationError::InputSumTooHigh),
        (_, None) => broken.push(ValidationError::OutputSumTooHigh),
    }
    let sums = monetary::token_sums(&tx.output_candidates).and_then(|out| {
        Ok((
            monetary::token_sums(inputs.iter().map(|b| &b.candidate))?,
            out,
        ))
    });
    let (tokens_in, tokens_out) = match sums {
        Ok(sums) => sums,
        Err(id) => {
            let token_id = hex::encode(id.as_bytes());
            return broken.push(ValidationError::TokenSumTooHigh { token_id });
        }
    };
    let new_token = tx.inputs.first().map(|input| *input.box_id.as_bytes());
    let mut unbalanced: Vec<_> = tokens_out
        .iter()
        .filter(|(id, &out)| {
            let minted = out > 0 && new_token.as_ref() == Some(id.as_bytes());
            tokens_in.get(id).copied().unwrap_or(-1) < out && !minted
        })
        .collect();
    unbalanced.sort_by_key(|(id, _)| *id.as_bytes());
    for (id, &output) in unbalanced {
        let token_id = hex::encode(id.as_bytes());
        broken.push(match tokens_in.get(id).copied() {
            Some(input) => ValidationError::TokenNotConserved {
                token_id,
                input,
                output,
            },
            None => ValidationError::InvalidMinting { token_id },
        });
    }
}
