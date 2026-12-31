//! Broken rules as problems of a report: a stable code, the place, one
//! sentence and the numbers.

use ergo_api::v1::tx_check::TxCheckProblem;
use ergo_validation::ValidationError;
use serde_json::{json, Value};

/// Where in the transaction a problem is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    Whole,
    Input(usize),
    DataInput(usize),
    Output(usize),
}

pub(super) fn problem(
    code: &'static str,
    place: Place,
    message: impl Into<String>,
    details: Value,
) -> TxCheckProblem {
    let (mut input, mut data_input, mut output) = (None, None, None);
    match place {
        Place::Whole => {}
        Place::Input(i) => input = Some(i),
        Place::DataInput(i) => data_input = Some(i),
        Place::Output(i) => output = Some(i),
    }
    TxCheckProblem {
        code,
        input,
        data_input,
        output,
        message: message.into(),
        details,
        explanation: None,
    }
}

/// The problem behind an error of validation.
pub(super) fn of_rule(error: &ValidationError) -> TxCheckProblem {
    use Place::*;
    use ValidationError as E;
    match error {
        E::NoInputs => problem("no_inputs", Whole, "The transaction has no inputs.", json!({})),
        E::NoOutputs => problem("no_outputs", Whole, "The transaction has no outputs.", json!({})),
        E::DuplicateInput { index } => problem(
            "duplicate_input",
            Input(*index),
            format!("Input {index} spends a box that an input before it spends already."),
            json!({}),
        ),
        E::TooManyInputs { count, max } => too_many("inputs", *count, *max),
        E::TooManyDataInputs { count, max } => too_many("data inputs", *count, *max),
        E::TooManyOutputs { count, max } => too_many("outputs", *count, *max),
        E::OutputValueTooLow { index, value, min } => problem(
            "value_below_minimum",
            Output(*index),
            format!("Output {index} has {value} nanoERG; a box of its size needs at least {min}."),
            json!({"value": value.to_string(), "minimum": min.to_string(), "short_by": (min - value).to_string()}),
        ),
        E::OutputValueTooHigh { index, value } => problem(
            "value_too_high",
            Output(*index),
            format!("The value {value} of output {index} is larger than a box can hold."),
            json!({"value": value.to_string(), "maximum": i64::MAX.to_string()}),
        ),
        E::OutputSumTooHigh | E::InputSumTooHigh => problem(
            "value_too_high",
            Whole,
            "The values of the boxes add up to more than the largest amount there is.",
            json!({"maximum": i64::MAX.to_string()}),
        ),
        E::TooManyTokens { index, count, max } => problem(
            "too_many_tokens",
            Output(*index),
            format!("Output {index} holds {count} kinds of tokens; a box holds at most {max}."),
            json!({"count": count, "maximum": max}),
        ),
        E::OutputRegisterNotSerializable { index, reason } => problem(
            "register_not_writable",
            Output(*index),
            format!("A register of output {index} cannot be written: {reason}."),
            json!({"reason": reason}),
        ),
        E::BoxTooLarge { index, size, max } => problem(
            "box_too_large",
            Output(*index),
            format!("Output {index} has {size} bytes; a box has at most {max}."),
            json!({"size": size, "maximum": max}),
        ),
        E::PropositionTooLarge { index, size, max } => problem(
            "script_too_large",
            Output(*index),
            format!("The script of output {index} has {size} bytes; a script has at most {max}."),
            json!({"size": size, "maximum": max}),
        ),
        E::OutputFromFuture { index, creation_height, block_height } => problem(
            "creation_height_too_high",
            Output(*index),
            format!("Output {index} has the creation height {creation_height}, but the next block has the height {block_height}."),
            json!({"creation_height": creation_height, "maximum": block_height}),
        ),
        E::OutputCreationHeightBelowInputs { index, creation_height, max_input_height } => problem(
            "creation_height_too_low",
            Output(*index),
            format!("Output {index} has the creation height {creation_height}, which is below that of an input ({max_input_height})."),
            json!({"creation_height": creation_height, "minimum": max_input_height}),
        ),
        E::DuplicateStorageRentOutput { index } => problem(
            "duplicate_rent_output",
            Input(*index),
            format!("Input {index} names an output in context variable 127 that another input names already."),
            json!({}),
        ),
        E::DuplicateDataInputs { count, distinct } => problem(
            "duplicate_data_inputs",
            Whole,
            format!("The {count} data inputs name only {distinct} different boxes."),
            json!({"count": count, "different": distinct}),
        ),
        E::UnreadableOutput { index } => problem(
            "output_not_readable",
            Output(*index),
            format!("Output {index} cannot be read back from its own bytes; check its script and registers."),
            json!({}),
        ),
        E::ErgNotConserved { inputs, outputs } => {
            let difference = (i128::from(*outputs) - i128::from(*inputs)).unsigned_abs();
            let (code_word, more) = if outputs > inputs { ("missing", "more") } else { ("unspent", "less") };
            problem(
                "erg_not_balanced",
                Whole,
                format!("The outputs hold {difference} nanoERG {more} than the inputs ({outputs} against {inputs}); the miner's fee is an output too."),
                json!({"in": inputs.to_string(), "out": outputs.to_string(), code_word: difference.to_string()}),
            )
        }
        E::TokenNotConserved { token_id, input, output } => problem(
            "token_not_balanced",
            Whole,
            format!("The outputs hold {output} of token {token_id}, the inputs only {input}."),
            json!({"token_id": token_id, "in": input.to_string(), "out": output.to_string(), "missing": (i128::from(*output) - i128::from(*input)).to_string()}),
        ),
        E::InvalidMinting { token_id } => problem(
            "token_not_balanced",
            Whole,
            format!("No input holds token {token_id}, and a new token must have the box id of the first input as its id."),
            json!({"token_id": token_id, "in": "0"}),
        ),
        E::TokenSumTooHigh { token_id } => problem(
            "token_amount_too_high",
            Whole,
            format!("The amounts of token {token_id} add up to more than the largest amount there is."),
            json!({"token_id": token_id, "maximum": i64::MAX.to_string()}),
        ),
        E::NonPositiveTokenAmount { index, token_id, amount } => problem(
            "token_amount_not_positive",
            Output(*index),
            format!("Output {index} holds {amount} of token {token_id}; it must be at least 1."),
            json!({"token_id": token_id, "amount": amount.to_string()}),
        ),
        E::ReemissionRulesViolated(reason) => problem(
            "reemission_rules",
            Whole,
            format!("The rules for re-emission tokens (EIP-27) are broken: {reason}."),
            json!({"reason": reason.to_string()}),
        ),
        E::CostExceeded { .. } | E::JitCostOverflow(_) => problem(
            "cost_limit",
            Whole,
            "The transaction costs more than a block may cost.",
            json!({"reason": error.to_string()}),
        ),
        E::ScriptError { index, .. } if error.is_cost_limit() => problem(
            "cost_limit",
            Input(*index),
            format!("With the script of input {index} the transaction costs more than a block may cost."),
            json!({"reason": error.to_string()}),
        ),
        E::ScriptError { index, reason } => problem(
            "script_error",
            Input(*index),
            format!("The script of input {index} failed: {reason}."),
            json!({"reason": reason}),
        ),
        E::ScriptPolicy { index, reason } => problem(
            "script_policy",
            Input(*index),
            format!("The script of input {index} is over a limit this node sets for scripts outside blocks: {reason}."),
            json!({"reason": reason}),
        ),
        E::ProofFailed { index } => problem(
            "proof_wrong",
            Input(*index),
            format!("The proof of input {index} does not satisfy its script."),
            json!({}),
        ),
        E::Deserialization(reason) => problem(
            "not_readable",
            Whole,
            format!("A part of the transaction cannot be used: {reason}."),
            json!({"reason": reason}),
        ),
        other => problem(
            "rule_broken",
            Whole,
            format!("The transaction breaks a rule: {other}."),
            json!({"reason": other.to_string()}),
        ),
    }
}

fn too_many(what: &str, count: usize, max: usize) -> TxCheckProblem {
    problem(
        "too_many",
        Place::Whole,
        format!("The transaction has {count} {what}; at most {max} are allowed."),
        json!({"what": what, "count": count, "maximum": max}),
    )
}
