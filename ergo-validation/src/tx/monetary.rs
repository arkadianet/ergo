use std::collections::HashMap;

use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::token::TokenId;
use ergo_ser::transaction::Transaction;

use crate::error::ValidationError;

/// Validate ERG and token conservation for a transaction.
/// Requires resolved input boxes.
pub fn validate_monetary(
    tx: &Transaction,
    resolved_inputs: &[ErgoBox],
) -> Result<(), ValidationError> {
    check_erg_conservation(tx, resolved_inputs)?;
    check_token_conservation(tx, resolved_inputs)?;
    Ok(())
}

/// Scala `txPositiveAssets` (rule 108): every output token amount must be
/// strictly positive — `outputCandidates.forall(_.additionalTokens.forall(_._2 > 0))`
/// (non-disablable). The wire value is taken as a `Long`. Stateless
/// (output-only), so it runs before input resolution / monetary conservation.
/// <https://github.com/ergoplatform/ergo/blob/v6.0.8/ergo-core/src/main/scala/org/ergoplatform/modifiers/mempool/ErgoTransaction.scala#L403-L406>
pub fn check_positive_assets(tx: &Transaction) -> Result<(), ValidationError> {
    for (index, out) in tx.output_candidates.iter().enumerate() {
        for token in &out.tokens {
            let amount = token.amount as i64;
            if amount <= 0 {
                return Err(ValidationError::NonPositiveTokenAmount {
                    index,
                    token_id: hex::encode(token.token_id.as_bytes()),
                    amount,
                });
            }
        }
    }
    Ok(())
}

fn check_erg_conservation(
    tx: &Transaction,
    resolved_inputs: &[ErgoBox],
) -> Result<(), ValidationError> {
    // Scala sums both sides as `Long` with `Math.addExact`: an input sum
    // past `i64::MAX` fails `txInputsSum` (rule 115). The output sum was
    // already bounded statelessly (rule 106); it is re-checked here for
    // callers that reach conservation directly.
    // https://github.com/ergoplatform/ergo/blob/v6.0.7/ergo-core/src/main/scala/org/ergoplatform/modifiers/mempool/ErgoTransaction.scala#L366
    let input_sum =
        super::structural::sum_values_i64(resolved_inputs.iter().map(|b| b.candidate.value))
            .ok_or(ValidationError::InputSumTooHigh)?;

    let output_sum =
        super::structural::sum_values_i64(tx.output_candidates.iter().map(|c| c.value))
            .ok_or(ValidationError::OutputSumTooHigh)?;

    // Scala `txErgPreservation` requires strict equality `inputSum == outputsSum`
    // (the miner fee is itself an output box), so any imbalance — including
    // burning ERG (input > output) — must be rejected.
    if input_sum != output_sum {
        return Err(ValidationError::ErgNotConserved {
            inputs: input_sum,
            outputs: output_sum,
        });
    }
    Ok(())
}

/// The amount of each token over `boxes`, added in box order as `Long` with
/// `Math.addExact`, as Scala's `ErgoBoxAssetExtractor.extractAssets` does. The
/// error is the token whose running sum overflows.
pub(super) fn token_sums<'a>(
    boxes: impl IntoIterator<Item = &'a ErgoBoxCandidate>,
) -> Result<HashMap<TokenId, i64>, TokenId> {
    let mut sums = HashMap::new();
    for token in boxes.into_iter().flat_map(|b| &b.tokens) {
        let sum = sums.entry(token.token_id).or_insert(0i64);
        *sum = sum.checked_add(token.amount as i64).ok_or(token.token_id)?;
    }
    Ok(sums)
}

/// Rules 109 (`txAssetsInOneBox`) and 117 (`txAssetsPreservation`): for each
/// token of the outputs, no more goes out than comes in, unless it is the
/// token this transaction may issue, whose id is the box id its first input
/// names.
/// <https://github.com/ergoplatform/ergo/blob/v6.0.8/ergo-core/src/main/scala/org/ergoplatform/modifiers/mempool/ErgoTransaction.scala#L182-L219>
fn check_token_conservation(
    tx: &Transaction,
    resolved_inputs: &[ErgoBox],
) -> Result<(), ValidationError> {
    let overflow = |id: TokenId| ValidationError::TokenSumTooHigh {
        token_id: hex::encode(id.as_bytes()),
    };
    let output_tokens = token_sums(&tx.output_candidates).map_err(overflow)?;
    let input_tokens =
        token_sums(resolved_inputs.iter().map(|b| &b.candidate)).map_err(overflow)?;
    let new_token = tx.inputs.first().map(|input| *input.box_id.as_bytes());

    for (id, &output) in &output_tokens {
        let input = input_tokens.get(id).copied();
        // An absent token counts as -1.
        if input.unwrap_or(-1) >= output
            || (output > 0 && new_token.as_ref() == Some(id.as_bytes()))
        {
            continue;
        }
        let token_id = hex::encode(id.as_bytes());
        return Err(match input {
            Some(input) => ValidationError::TokenNotConserved {
                token_id,
                input,
                output,
            },
            None => ValidationError::InvalidMinting { token_id },
        });
    }
    Ok(())
}
