//! Everything that is wrong with a transaction, not only the first thing.
//!
//! Validation ends at the first rule a transaction breaks. For the author of
//! the transaction this module goes on and lists the others, with the same
//! constants and the same helpers. It decides nothing: whoever reports the
//! result must take the verdict from validation itself.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use ergo_primitives::digest::Digest32;
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::transaction::Transaction;

pub use super::script::each_input::{pays_rent, EachInput, InputOutcome};
use super::structural::{
    serialized_box_size, stored_output_bytes, sum_values_i64, MAX_PROPOSITION_BYTES,
    SCALA_SHORT_MAX,
};
use super::{data_inputs, ge, heights, monetary, rent_outputs, stored_outputs, TxValidationRules};
use crate::context::{ProtocolParams, TransactionContext};
use crate::error::ValidationError;
use crate::stored_box::read_state_box;

/// Run the ordinary parsed transaction validator. Also keep the first
/// refused input's actual result, if any, so reporting it costs no second
/// reduction. `group_elements` must come from the same parse as `tx`, as for
/// [`super::validate_transaction_parsed_with_group_elements`].
pub fn validate_for_diagnosis(
    tx: Transaction,
    original_bytes: &[u8],
    group_elements: &[[u8; 33]],
    inputs: Vec<ErgoBox>,
    data: Vec<ErgoBox>,
    skip_scripts: bool,
    cx: &mut super::TxValidationCtx<'_>,
) -> (Result<(), ValidationError>, Option<InputOutcome>) {
    let mut report = ScriptReport::default();
    let result = super::validate_parsed(
        tx,
        original_bytes,
        Some(group_elements),
        inputs,
        data,
        skip_scripts,
        &Default::default(),
        cx,
        Some(&mut report),
    );
    (result.map(drop), report.refused)
}

#[derive(Default)]
pub(crate) struct ScriptReport {
    pub(super) refused: Option<InputOutcome>,
}

/// Findings of one kind that are listed.
const MAX_OF_ONE_KIND: usize = 20;
/// Findings of all kinds that are listed; past it only the first of a kind is.
const MAX_FINDINGS: usize = 100;

/// Which findings have a place in a list of bounded length. A transaction can
/// break one rule 100,000 times. The first finding of a kind always has a
/// place, so none hides another kind, and whether there is any finding at all
/// does not depend on the bound.
#[derive(Debug)]
pub struct Quota<K> {
    listed: HashMap<K, usize>,
    total: usize,
    more: bool,
}

impl<K> Default for Quota<K> {
    fn default() -> Self {
        Self {
            listed: HashMap::new(),
            total: 0,
            more: false,
        }
    }
}

impl<K: Eq + Hash> Quota<K> {
    /// Whether another finding of this kind has a place, which it then takes.
    /// Ask before the finding is built.
    pub fn take(&mut self, kind: K) -> bool {
        let of_kind = self.listed.entry(kind).or_default();
        let room = *of_kind == 0 || (*of_kind < MAX_OF_ONE_KIND && self.total < MAX_FINDINGS);
        if room {
            *of_kind += 1;
            self.total += 1;
        } else {
            self.more = true;
        }
        room
    }

    /// Whether a finding was left out.
    pub fn more(&self) -> bool {
        self.more
    }
}

/// The rules a transaction breaks, as many as a [`Quota`] admits.
#[derive(Debug, Default)]
pub struct BrokenRules {
    pub errors: Vec<ValidationError>,
    /// Some were left out.
    pub more: bool,
}

/// [`BrokenRules`] while they are collected.
#[derive(Default)]
struct Broken {
    errors: Vec<ValidationError>,
    quota: Quota<&'static str>,
}

impl Broken {
    /// Add the error of `rule`; `false` if there is no place for another one.
    fn add(&mut self, rule: &'static str, error: impl FnOnce() -> ValidationError) -> bool {
        let room = self.quota.take(rule);
        if room {
            self.errors.push(error());
        }
        room
    }

    /// Add the one error a rule gives for the whole transaction.
    fn check(&mut self, rule: &'static str, result: Result<(), ValidationError>) {
        if let Err(error) = result {
            self.add(rule, || error);
        }
    }
}

/// The rules `tx` breaks, scripts and missing boxes aside. `inputs` holds the
/// input boxes in order if all are known; the rules about sums need them and are
/// left out otherwise. `newest_input` is the largest creation height of the
/// input boxes that are known.
pub fn broken_rules(
    tx: &Transaction,
    group_elements: &[[u8; 33]],
    inputs: Option<&[ErgoBox]>,
    newest_input: Option<u32>,
    ctx: &TransactionContext,
    params: &ProtocolParams,
    rules: TxValidationRules<'_>,
) -> BrokenRules {
    let mut broken = Broken::default();
    broken.check("points", ge::validate_group_elements(group_elements));
    counts(tx, &mut broken);
    outputs(tx, ctx, params, newest_input, &mut broken);
    if params.is_rule_active(110) {
        let unique = data_inputs::validate_data_inputs_unique(tx, ctx.height);
        broken.check("data_inputs", unique);
    }
    if params.is_rule_active(125) {
        let indices = rent_outputs::validate_rent_output_indices(tx, ctx.height);
        broken.check("rent_outputs", indices);
    }
    let sums = output_sums(tx, &mut broken);
    if let Some(inputs) = inputs {
        balance(tx, inputs, sums, &mut broken);
        if let Some(reemission) = rules.reemission.filter(|_| params.is_rule_active(123)) {
            let spending =
                super::reemission::verify_reemission_spending(tx, inputs, ctx.height, reemission);
            broken.check("reemission", spending);
        }
    }
    BrokenRules {
        more: broken.quota.more(),
        errors: broken.errors,
    }
}

fn counts(tx: &Transaction, broken: &mut Broken) {
    let max = SCALA_SHORT_MAX;
    if tx.inputs.is_empty() {
        broken.add("no_inputs", || ValidationError::NoInputs);
    }
    if tx.output_candidates.is_empty() {
        broken.add("no_outputs", || ValidationError::NoOutputs);
    }
    let count = tx.inputs.len();
    if count > max {
        broken.add("many_inputs", || ValidationError::TooManyInputs {
            count,
            max,
        });
    }
    let count = tx.data_inputs.len();
    if count > max {
        broken.add("many_data_inputs", || ValidationError::TooManyDataInputs {
            count,
            max,
        });
    }
    let count = tx.output_candidates.len();
    if count > max {
        broken.add("many_outputs", || ValidationError::TooManyOutputs {
            count,
            max,
        });
    }
    let mut seen = HashSet::new();
    for (index, input) in tx.inputs.iter().enumerate() {
        if !seen.insert(input.box_id) {
            broken.add("duplicate_input", || ValidationError::DuplicateInput {
                index,
            });
        }
    }
}

fn outputs(
    tx: &Transaction,
    ctx: &TransactionContext,
    params: &ProtocolParams,
    newest_input: Option<u32>,
    broken: &mut Broken,
) {
    let monotonic =
        params.is_rule_active(124) && ctx.block_version() as i8 > heights::HARDENING_VERSION as i8;
    let stored = params.is_rule_active(126)
        && ctx.height >= stored_outputs::STORED_OUTPUTS_ACTIVATION_HEIGHT;
    for (index, out) in tx.output_candidates.iter().enumerate() {
        if out.value > i64::MAX as u64 {
            let value = out.value;
            broken.add("value_high", || ValidationError::OutputValueTooHigh {
                index,
                value,
            });
        }
        match serialized_box_size(out, index as u16) {
            Err(error) => {
                broken.add("serialization", || error);
            }
            Ok(size) => {
                if params.is_rule_active(120) && size > params.max_box_size as usize {
                    let max = params.max_box_size;
                    broken.add("box_size", || ValidationError::BoxTooLarge {
                        index,
                        size,
                        max,
                    });
                }
                let min = (size as u64).saturating_mul(params.min_value_per_byte);
                if params.is_rule_active(111) && out.value < min {
                    let value = out.value;
                    broken.add("value_low", || ValidationError::OutputValueTooLow {
                        index,
                        value,
                        min,
                    });
                }
                if stored {
                    let readable = stored_output_bytes(out, index as u16).is_ok_and(|bytes| {
                        bytes.len() > stored_outputs::MAX_BOX_SIZE
                            || read_state_box(&bytes).is_some()
                    });
                    if !readable {
                        broken.add("unreadable", || ValidationError::UnreadableOutput { index });
                    }
                }
            }
        }
        let size = out.ergo_tree_bytes().len();
        if params.is_rule_active(121) && size > MAX_PROPOSITION_BYTES {
            let max = MAX_PROPOSITION_BYTES;
            broken.add("script_size", || ValidationError::PropositionTooLarge {
                index,
                size,
                max,
            });
        }
        let count = out.tokens.len();
        if count > params.max_tokens_per_box as usize {
            let max = params.max_tokens_per_box;
            broken.add("many_tokens", || ValidationError::TooManyTokens {
                index,
                count,
                max,
            });
        }
        for token in out.tokens.iter().filter(|t| t.amount as i64 <= 0) {
            let room = broken.add("token_amount", || ValidationError::NonPositiveTokenAmount {
                index,
                token_id: hex::encode(token.token_id.as_bytes()),
                amount: token.amount as i64,
            });
            if !room {
                break;
            }
        }
        let creation_height = out.creation_height;
        if creation_height > ctx.height {
            broken.add("height_high", || ValidationError::OutputFromFuture {
                index,
                creation_height,
                block_height: ctx.height,
            });
        }
        if let Some(max_input_height) = newest_input.filter(|h| monotonic && creation_height < *h) {
            broken.add("height_low", || {
                ValidationError::OutputCreationHeightBelowInputs {
                    index,
                    creation_height,
                    max_input_height,
                }
            });
        }
    }
}

/// What the outputs hold, `None` where it is more than there can be.
struct OutputSums {
    erg: Option<i64>,
    tokens: Option<TokenSums>,
}

type TokenSums = HashMap<Digest32, i64>;

/// The rules about the sums of the outputs alone; they need no input box.
fn output_sums(tx: &Transaction, broken: &mut Broken) -> OutputSums {
    let erg = sum_values_i64(tx.output_candidates.iter().map(|c| c.value));
    if erg.is_none() {
        broken.add("output_sum", || ValidationError::OutputSumTooHigh);
    }
    OutputSums {
        erg,
        tokens: token_sums(&tx.output_candidates, broken),
    }
}

fn token_sums<'a>(
    boxes: impl IntoIterator<Item = &'a ErgoBoxCandidate>,
    broken: &mut Broken,
) -> Option<TokenSums> {
    let sums = monetary::token_sums(boxes);
    if let Err(id) = &sums {
        broken.add("token_sum", || ValidationError::TokenSumTooHigh {
            token_id: hex::encode(id.as_bytes()),
        });
    }
    sums.ok()
}

fn balance(tx: &Transaction, inputs: &[ErgoBox], outputs: OutputSums, broken: &mut Broken) {
    match (
        sum_values_i64(inputs.iter().map(|b| b.candidate.value)),
        outputs.erg,
    ) {
        (Some(inputs), Some(outputs)) if inputs != outputs => {
            broken.add("erg", || ValidationError::ErgNotConserved {
                inputs,
                outputs,
            });
        }
        (None, _) => {
            broken.add("input_sum", || ValidationError::InputSumTooHigh);
        }
        _ => {}
    }
    let tokens_in = token_sums(inputs.iter().map(|b| &b.candidate), broken);
    let (Some(tokens_in), Some(tokens_out)) = (tokens_in, outputs.tokens) else {
        return;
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
        let room = broken.add("token_balance", || {
            let token_id = hex::encode(id.as_bytes());
            match tokens_in.get(id).copied() {
                Some(input) => ValidationError::TokenNotConserved {
                    token_id,
                    input,
                    output,
                },
                None => ValidationError::InvalidMinting { token_id },
            }
        });
        if !room {
            break;
        }
    }
}
