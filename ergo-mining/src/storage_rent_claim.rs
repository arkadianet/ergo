//! Miner-side storage-rent self-claim transaction builder.
//!
//! A node mining its own block may sweep storage-rent-eligible boxes
//! (unspent for at least the storage period) directly into a single
//! zero-fee transaction paying the freed rent to the miner's P2PK. This
//! is the privileged path Scala leaves to external bots: the miner needs
//! no transaction fee to incentivize inclusion because it controls the
//! block.
//!
//! The builder is pure (no I/O): callers pass the fully-resolved
//! `ErgoBox`es (enumerated via the indexer, then resolved from state) and
//! receive a [`RentClaim`] holding the transaction plus its resolved
//! inputs in tx-input order, ready for `validate_transaction_parsed`.
//!
//! Consensus contract mirrored from `ErgoInterpreter.checkExpiredBox`
//! (see `ergo-validation/src/tx/script.rs::check_storage_rent`):
//! - input spending proof is empty,
//! - context-extension variable 127 names the recreated-output index,
//! - `box_age >= storage_period`,
//! - if `value > storageFee`: recreate an output preserving
//!   script/tokens/registers with `value >= value - fee` at the current
//!   height (miner keeps the `fee`),
//! - if `value <= storageFee`: the whole box (value + tokens) is seized.
//!
//! `storageFee = storage_fee_factor *(i32 wrapping)* box_bytes_len`. Boxes
//! whose fee wraps negative are consensus-uncollectable and MUST be
//! skipped — including one would fork the block from Scala.
//!
//! Contract: the builder only ever returns transactions the validator
//! will accept. A box is silently skipped when claiming it would produce
//! an output the validator rejects — recreate value below the per-byte
//! min-value (dust) floor, an output past `max_box_size`, a count past
//! `max_claims`, or (EIP-27 networks) a box still carrying re-emission
//! tokens, which is consensus-unclaimable outright (see
//! [`build_rent_claim`]; oracle-pinned by
//! `tests/storage_rent_reemission_oracle.rs`). Excess seized tokens past
//! what fits one P2PK output are deferred by default. Overflow burning
//! requires an explicit operator policy. If the total proceeds cannot
//! clear the dust floor, no claim is produced.

use ergo_primitives::digest::Digest32;
use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::address::build_p2pk_tree_bytes;
use ergo_ser::block_transactions::block_form;
use ergo_ser::ergo_box::{box_id_with, write_ergo_box_candidate, ErgoBox, ErgoBoxCandidate};
use ergo_ser::ergo_tree::{read_ergo_tree, ErgoTree};
use ergo_ser::header::Header;
use ergo_ser::input::{ContextExtension, Input, SpendingProof};
use ergo_ser::register::AdditionalRegisters;
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::SigmaValue;
use ergo_ser::transaction::Transaction;
use ergo_validation::storage_rent::{compute_storage_fee, DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT};
use ergo_validation::{
    reemission_obligation_core, validate_transaction_parsed_with_group_elements,
    CheckedTransaction, CostAccumulator, ProtocolParams, ReemissionRuleInputs, TransactionContext,
    TxValidationCtx, TxValidationRules,
};

use crate::coinbase::merge_tokens;
use crate::error::{check_build_cancelled, MiningError};
use crate::policy::RentTokenPolicy;
use crate::tx_selection::vlq_size;

/// `Constants.StorageIndexVarId` — the context-extension key carrying the
/// recreated-output index on a storage-rent input. Mirrors the private
/// `STORAGE_INDEX_VAR_ID` in `ergo-validation/src/tx/script.rs`.
pub const STORAGE_RENT_OUTPUT_INDEX_VAR_ID: u8 = 127;

/// Per-box token cap (Scala/ergo-ser wire format writes the token count as
/// a single byte). The aggregate P2PK output is further trimmed to fit
/// `max_box_size`; see [`build_rent_claim`].
const MAX_TOKENS_PER_BOX: usize = 255;

/// A built storage-rent claim: the transaction plus the resolved input
/// boxes (in tx-input order) the caller feeds to
/// `validate_transaction_parsed`.
#[derive(Debug, Clone)]
pub struct RentClaim {
    /// The zero-fee rent-claim transaction.
    pub tx: Transaction,
    /// The boxes actually claimed, in `tx.inputs` order. Boxes skipped
    /// because they are too young, fee-overflowed, carry re-emission
    /// tokens (EIP-27), would recreate below the dust floor, would exceed
    /// `max_box_size`, or fell past `max_claims` are absent.
    pub resolved_inputs: Vec<ErgoBox>,
}

/// Build a single zero-fee storage-rent claim sweeping up to `max_claims`
/// of the `eligible` boxes to the miner's P2PK. Returns `None` when no box
/// is claimable.
///
/// `params` supplies the consensus parameters that gate claimability:
/// `storage_period`, `storage_fee_factor`, `min_value_per_byte`, and
/// `max_box_size`. `max_claims` bounds how many boxes (and thus outputs)
/// one claim may carry; it is clamped below `i16::MAX` to reserve a miner
/// output while keeping the output count and var-127 indices within Scala's cap.
/// From height 1,885,000, fully consumed boxes name separate miner outputs.
/// If the pooled proceeds cannot fund those outputs' dust floors, no claim
/// is produced.
///
/// `reemission_rules` (EIP-27 networks) excludes boxes still carrying
/// re-emission tokens: such a box is consensus-unclaimable via storage
/// rent — `checkExpiredBox`'s recreate branch demands the claimed output
/// preserve the box's exact script and tokens, while
/// `verifyReemissionSpending` rejects any output carrying the re-emission
/// token, so no output can satisfy both. (The full-consume branch never
/// applies: post-activation only emission-tx outputs carry the token, and
/// a reward box's value is always far above its storage fee.) `None`
/// disables the exclusion (networks without EIP-27).
pub fn build_rent_claim(
    eligible: &[ErgoBox],
    current_height: u32,
    params: &ProtocolParams,
    max_claims: usize,
    miner_pubkey: &[u8; 33],
    reemission_rules: Option<&ReemissionRuleInputs>,
) -> Result<Option<RentClaim>, MiningError> {
    build_rent_claim_with_policy(
        eligible,
        current_height,
        params,
        max_claims,
        miner_pubkey,
        reemission_rules,
        RentTokenPolicy::Preserve,
        &mut 0,
    )
}

/// Build a rent claim with an explicit token-overflow policy. Preservation
/// defers full-consume inputs rather than burn assets when a payout cannot fit.
#[allow(clippy::too_many_arguments)]
pub fn build_rent_claim_with_policy(
    eligible: &[ErgoBox],
    current_height: u32,
    params: &ProtocolParams,
    max_claims: usize,
    miner_pubkey: &[u8; 33],
    reemission_rules: Option<&ReemissionRuleInputs>,
    token_policy: RentTokenPolicy,
    skipped_preservation_out: &mut usize,
) -> Result<Option<RentClaim>, MiningError> {
    *skipped_preservation_out = 0;
    // Without a voted storageFeeFactor (parameter 1) the validator does not
    // take the rent path at all and runs each box's script instead, which an
    // empty proof cannot satisfy: nothing is claimable.
    if !params.has_parameter(1) {
        return Ok(None);
    }
    let mut scratch = VlqWriter::new();
    let sources = eligible
        .iter()
        .filter(|b| is_rent_eligible(b, current_height, params, reemission_rules))
        .map(|b| RentSource::prepare(b, params, &mut scratch));
    let payout = payout_template(miner_pubkey, current_height)?;
    assemble_claim(
        sources,
        current_height,
        params,
        max_claims,
        &payout,
        token_policy,
        skipped_preservation_out,
    )
}

/// Reuse the same ID and fee across proportional retries. A received
/// non-canonical box is charged on its received bytes, even when the
/// scratch writer produces a shorter canonical encoding.
#[derive(Clone, Copy)]
struct RentSource<'a> {
    b: &'a ErgoBox,
    id: Digest32,
    fee: i32,
}

impl<'a> RentSource<'a> {
    fn prepare(
        b: &'a ErgoBox,
        params: &ProtocolParams,
        scratch: &mut VlqWriter,
    ) -> Result<Self, MiningError> {
        let id = box_id_with(scratch, b).map_err(|e| MiningError::IdComputation {
            op: "rent_box_bytes",
            reason: format!("{e:?}"),
        })?;
        let len = if b.candidate.received_box_identity().is_some() {
            rent_box_len(b)?
        } else {
            scratch.len() as i32
        };
        Ok(Self {
            b,
            id,
            fee: compute_storage_fee(len, params.storage_fee_factor),
        })
    }
}

fn is_rent_eligible(
    b: &ErgoBox,
    current_height: u32,
    params: &ProtocolParams,
    reemission_rules: Option<&ReemissionRuleInputs>,
) -> bool {
    // Eligibility: box must be old enough. The validator enforces
    // `box_age >= storage_period`; skip anything younger so we never
    // build an input the validator would reject.
    let box_age = current_height.saturating_sub(b.candidate.creation_height);
    if box_age < params.storage_period {
        return false;
    }

    // EIP-27: a box still carrying re-emission tokens cannot be claimed
    // (see the function docs). The trigger predicate is the validator's
    // own `reemission_obligation_core`, applied to this box alone, so
    // the builder's skip can never drift from what
    // `verify_reemission_spending` rejects. Checking each box alone is
    // complete because the token cannot exist in a NON-triggering box:
    // post-activation `verifyReemissionSpending` forbids every output
    // from carrying it except the emission tx's own (whose reward box
    // triggers, and whose emission box sits above the 100K-ERG floor
    // but is re-spent every block and thus never rent-eligible).
    if let Some(rules) = reemission_rules {
        let token_amount = b
            .candidate
            .tokens
            .iter()
            .filter(|t| t.token_id.as_bytes() == &rules.reemission_token_id)
            .map(|t| t.amount)
            .fold(0u64, |acc, v| acc.saturating_add(v));
        if reemission_obligation_core(
            [(b.candidate.value, token_amount)],
            current_height,
            rules.activation_height,
        )
        .triggered
        {
            return false;
        }
    }

    true
}

fn assemble_claim<'a>(
    sources: impl Iterator<Item = Result<RentSource<'a>, MiningError>>,
    current_height: u32,
    params: &ProtocolParams,
    max_claims: usize,
    payout: &ErgoBoxCandidate,
    token_policy: RentTokenPolicy,
    skipped_preservation_out: &mut usize,
) -> Result<Option<RentClaim>, MiningError> {
    *skipped_preservation_out = 0;
    // Reserve one output for the miner even when every input is recreated;
    // both the total output count and each index must fit Scala's Short cap.
    if max_claims == 0 {
        return Ok(None);
    }
    let max_claims = max_claims.min(i16::MAX as usize - 1);
    let max_box_size = params.max_box_size as usize;
    let mut scratch = VlqWriter::new();
    // Destination of each claimed box's value, decided in one pass so the
    // aggregate P2PK output index (which full-consume inputs name in var
    // 127) is known before the inputs are built.
    enum Dest {
        /// Recreate branch: var 127 names this recreated-output index.
        Recreate(usize),
        /// Full-consume branch: var 127 names a miner P2PK output.
        FullConsume,
    }

    let capacity = max_claims.min(sources.size_hint().0);
    let mut claimed = Vec::with_capacity(capacity);
    let mut recreated = Vec::with_capacity(capacity + 1);
    let mut p2pk_value = 0u64;
    let mut p2pk_box = payout.clone();
    p2pk_box.value = i64::MAX as u64;
    let mut payout_fits = false;
    let mut prospective = Vec::new();

    for source in sources {
        let RentSource { b, id, fee } = source?;
        // The i32 storage fee wraps. Non-positive fees are uncollectable.
        if fee <= 0 {
            continue;
        }
        let fee = fee as u64;
        if b.candidate.value > fee {
            // Recreate branch: output preserves script/tokens/registers,
            // sits at the current height, carries `value - fee`; the miner
            // keeps `fee`.
            let recreated_value = b.candidate.value - fee;
            let output_idx = recreated.len();
            let recreated_box = recreate(b, recreated_value, current_height);
            // The recreated output must clear the validator's box rules:
            // the per-byte min-value (dust) floor and max-box-size. If
            // `value - fee` is below dust (or it somehow exceeds the box
            // cap), the box is uncollectable via recreate — skip it rather
            // than emit a block the validator (and Scala) would reject.
            let (min_value, box_size) = box_min_value_and_size(
                &mut scratch,
                &recreated_box,
                output_idx,
                params.min_value_per_byte,
            )?;
            if recreated_value < min_value || box_size > max_box_size {
                continue;
            }
            recreated.push(recreated_box);
            p2pk_value = p2pk_value.saturating_add(fee);
            claimed.push((b, id, Dest::Recreate(output_idx)));
        } else {
            // Recovered assets must fit the payout before the input is
            // selected. Merge identical token IDs; summing amounts beyond
            // Ergo's signed-Long bound defers the input under either policy.
            if !b.candidate.tokens.is_empty()
                || (!payout_fits && token_policy == RentTokenPolicy::Preserve)
            {
                if !merge_tokens(&p2pk_box.tokens, &b.candidate.tokens, &mut prospective)
                    || (token_policy == RentTokenPolicy::Preserve
                        && prospective.len() > MAX_TOKENS_PER_BOX)
                {
                    *skipped_preservation_out += 1;
                    continue;
                }
                prospective.truncate(MAX_TOKENS_PER_BOX);
                std::mem::swap(&mut p2pk_box.tokens, &mut prospective);
                if token_policy == RentTokenPolicy::Preserve {
                    // Worst-case value and index. Token-free inputs cannot
                    // change the result of this probe after it succeeds.
                    let (_, size) = box_min_value_and_size(
                        &mut scratch,
                        &p2pk_box,
                        max_claims,
                        params.min_value_per_byte,
                    )?;
                    if size > max_box_size {
                        std::mem::swap(&mut p2pk_box.tokens, &mut prospective);
                        *skipped_preservation_out += 1;
                        continue;
                    }
                    payout_fits = true;
                }
            }
            p2pk_value = p2pk_value.saturating_add(b.candidate.value);
            claimed.push((b, id, Dest::FullConsume));
        }
        if claimed.len() == max_claims {
            break;
        }
    }

    if claimed.is_empty() {
        return Ok(None);
    }

    // The aggregate P2PK output sits right after every recreated box, so
    // recreate inputs' var-127 indices stay valid. Full-consume inputs name
    // this output before activation, and distinct miner outputs afterwards.
    let p2pk_index = recreated.len();
    let full_consume_count = claimed
        .iter()
        .filter(|(_, _, dest)| matches!(dest, Dest::FullConsume))
        .count();
    // Before activation preserve the single aggregate output. Afterwards every
    // full-consume input needs a different existing output, even though the
    // interpreter permits it to point to any output.
    let payout_count = if current_height >= DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT {
        full_consume_count.max(1)
    } else {
        1
    };
    // Trim seized tokens until the P2PK output fits max_box_size; excess
    // tokens are burned (consensus-legal: outputs may carry fewer tokens
    // than inputs).
    p2pk_box.value = p2pk_value;
    loop {
        let (min_value, box_size) = box_min_value_and_size(
            &mut scratch,
            &p2pk_box,
            p2pk_index,
            params.min_value_per_byte,
        )?;
        if box_size <= max_box_size {
            if p2pk_value < min_value {
                return Ok(None);
            }
            break;
        }
        if token_policy == RentTokenPolicy::Preserve || p2pk_box.tokens.pop().is_none() {
            return Ok(None);
        }
    }

    // Fund each additional miner output at its exact dust floor from the
    // pooled proceeds, leaving the remainder (and seized tokens) in the first.
    // This also lets tiny full-consume boxes share the rent freed by recreate
    // inputs without reusing an output index.
    let mut output_candidates = recreated;
    output_candidates.reserve(payout_count);
    output_candidates.push(p2pk_box);
    let mut remaining_value = p2pk_value;
    let mut extra = payout.clone();
    for offset in 1..payout_count {
        // Identical outputs share a dust floor within each VLQ index
        // width. Recompute the fixed point when the index grows a byte.
        let index = p2pk_index + offset;
        if offset == 1 || vlq_size(index as u64) != vlq_size((index - 1) as u64) {
            extra.value = 0;
            loop {
                let (needed, size) =
                    box_min_value_and_size(&mut scratch, &extra, index, params.min_value_per_byte)?;
                if size > max_box_size {
                    return Ok(None);
                }
                if extra.value >= needed {
                    break;
                }
                extra.value = needed;
            }
        }
        let Some(rest) = remaining_value.checked_sub(extra.value) else {
            return Ok(None);
        };
        remaining_value = rest;
        output_candidates.push(extra.clone());
    }
    if payout_count > 1 {
        let first = &mut output_candidates[p2pk_index];
        first.value = remaining_value;
        let (remaining_minimum, _) =
            box_min_value_and_size(&mut scratch, first, p2pk_index, params.min_value_per_byte)?;
        if remaining_value < remaining_minimum {
            return Ok(None);
        }
    }

    let mut inputs: Vec<Input> = Vec::with_capacity(claimed.len());
    let mut resolved_inputs: Vec<ErgoBox> = Vec::with_capacity(claimed.len());
    let mut full_consume_index = p2pk_index;
    for (b, id, dest) in claimed {
        let output_idx = match dest {
            Dest::Recreate(i) => i,
            Dest::FullConsume => {
                let index = full_consume_index;
                if current_height >= DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT {
                    full_consume_index += 1;
                }
                index
            }
        };
        inputs.push(rent_input(id, output_idx)?);
        resolved_inputs.push(b.clone());
    }

    Ok(Some(RentClaim {
        tx: Transaction {
            inputs,
            data_inputs: Vec::new(),
            output_candidates,
        },
        resolved_inputs,
    }))
}

/// Build a storage-rent self-claim sized to FILL the block budget: sweep
/// the oldest `eligible` boxes (up to `max_claims`), then shrink the count
/// until the VALIDATED claim's block cost and serialized size both fall
/// within `cost_ceiling` / `size_ceiling`. Returns the validated claim
/// transaction paired with its exact block cost and serialized size, or
/// `None` when nothing claimable fits.
///
/// The cost/size are measured by validating each attempt through
/// `validate_transaction_parsed` — the same path the block validator uses —
/// so the bound matches what a peer computes. There is no consensus per-tx
/// size limit; only the block caps the caller passes here gate a self-mined
/// tx. The returned claim is GUARANTEED within the ceilings (or `None`), so
/// the pinned `[coinbase, rent]` prefix can never exceed the block budget.
/// The shrink is proportional to the measured per-claim cost/size, so it
/// converges in one or two attempts.
#[allow(clippy::too_many_arguments)]
pub fn build_budget_bounded_rent_claim(
    eligible: &[ErgoBox],
    current_height: u32,
    params: &ProtocolParams,
    max_claims: usize,
    miner_pubkey: &[u8; 33],
    ctx: &TransactionContext,
    last_headers: &[Header],
    cost_ceiling: u64,
    size_ceiling: u64,
    reemission_rules: Option<&ReemissionRuleInputs>,
) -> Result<Option<(CheckedTransaction, u64, u64)>, MiningError> {
    build_budget_bounded_rent_claim_with_policy(
        eligible,
        current_height,
        params,
        max_claims,
        miner_pubkey,
        ctx,
        last_headers,
        cost_ceiling,
        size_ceiling,
        reemission_rules,
        RentTokenPolicy::Preserve,
        &mut 0,
    )
}

/// Budget-bounded rent claim with explicit preservation or overflow burning.
/// The skip count describes the final bounded build, not discarded attempts.
#[allow(clippy::too_many_arguments)]
pub fn build_budget_bounded_rent_claim_with_policy(
    eligible: &[ErgoBox],
    current_height: u32,
    params: &ProtocolParams,
    max_claims: usize,
    miner_pubkey: &[u8; 33],
    ctx: &TransactionContext,
    last_headers: &[Header],
    cost_ceiling: u64,
    size_ceiling: u64,
    reemission_rules: Option<&ReemissionRuleInputs>,
    token_policy: RentTokenPolicy,
    skipped_preservation_out: &mut usize,
) -> Result<Option<(CheckedTransaction, u64, u64)>, MiningError> {
    bounded_rent_claim(
        eligible,
        current_height,
        params,
        Some(max_claims),
        miner_pubkey,
        ctx,
        last_headers,
        cost_ceiling,
        size_ceiling,
        reemission_rules,
        token_policy,
        skipped_preservation_out,
        |_| true,
        &|| false,
    )
    .map(|result| result.map(|(checked, cost, bytes)| (checked, cost, bytes.len() as u64)))
}

/// For candidate generation, apply the spend filter while preparing each
/// box. With no explicit cap, use the original count after that filter as
/// the worst-case payout index, including unclaimable boxes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn bounded_rent_claim(
    eligible: &[ErgoBox],
    current_height: u32,
    params: &ProtocolParams,
    max_claims: Option<usize>,
    miner_pubkey: &[u8; 33],
    ctx: &TransactionContext,
    last_headers: &[Header],
    cost_ceiling: u64,
    size_ceiling: u64,
    reemission_rules: Option<&ReemissionRuleInputs>,
    token_policy: RentTokenPolicy,
    skipped_preservation_out: &mut usize,
    unspent: impl Fn(&Digest32) -> bool,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Option<(CheckedTransaction, u64, Vec<u8>)>, MiningError> {
    *skipped_preservation_out = 0;
    if max_claims == Some(0) || !params.has_parameter(1) {
        return Ok(None);
    }
    let mut scratch = VlqWriter::new();
    let mut sources = Vec::with_capacity(eligible.len());
    let mut unspent_count = 0;
    for b in eligible {
        check_build_cancelled(should_cancel)?;
        let Ok(source) = RentSource::prepare(b, params, &mut scratch) else {
            continue;
        };
        if !unspent(&source.id) {
            continue;
        }
        unspent_count += 1;
        if source.fee <= 0 || !is_rent_eligible(b, current_height, params, reemission_rules) {
            continue;
        }
        // A historical script may no longer parse. Only a recreation
        // emits that script, and it must keep the original script bytes.
        if b.candidate.value > source.fee as u64 {
            let tx = Transaction {
                inputs: vec![],
                data_inputs: vec![],
                output_candidates: vec![b.candidate.clone()],
            };
            if !block_form(&tx, ctx.pre_header_version).is_ok_and(|form| {
                form.transaction.output_candidates[0].ergo_tree_bytes()
                    == b.candidate.ergo_tree_bytes()
            }) {
                continue;
            }
        }
        sources.push(source);
    }
    if max_claims.is_none() && unspent_count == 0 {
        return Ok(None);
    }
    let payout = payout_template(miner_pubkey, current_height)?;
    // Cap on the number of CLAIMABLE boxes. `build_rent_claim` caps on
    // claims (skipping unclaimable boxes), so shrinking this directly drops
    // claims — keeping the proportional step below accurate even when the
    // eligible set interleaves unclaimable (overflow/dust/too-young) boxes.
    let mut cap = max_claims.unwrap_or(unspent_count);
    loop {
        check_build_cancelled(should_cancel)?;
        let Some(claim) = assemble_claim(
            sources.iter().copied().map(Ok),
            current_height,
            params,
            cap,
            &payout,
            token_policy,
            skipped_preservation_out,
        )?
        else {
            return Ok(None);
        };
        let claimed = claim.resolved_inputs.len();

        let form = block_form(&claim.tx, ctx.pre_header_version).map_err(|e| {
            MiningError::IdComputation {
                op: "serialize_rent_tx",
                reason: e.to_string(),
            }
        })?;
        let bytes = form.bytes;
        let size = bytes.len() as u64;

        // Measure the claim's exact block cost with a RECORDING-ONLY
        // accumulator. The first (widest) attempt may deliberately exceed
        // `max_block_cost`; an enforcing accumulator would abort here
        // instead of letting us shrink, breaking the fit-or-None contract.
        // The block caps are enforced by `cost_ceiling`/`size_ceiling`
        // below (both < max_block_cost), so the returned claim always fits.
        let mut cost_acc = CostAccumulator::recording_only();
        let checked = {
            let mut cx = TxValidationCtx {
                ctx,
                params,
                cost: &mut cost_acc,
                last_headers,
                rules: TxValidationRules {
                    reemission: reemission_rules,
                },
            };
            validate_transaction_parsed_with_group_elements(
                form.transaction,
                &bytes,
                &form.group_elements,
                claim.resolved_inputs,
                Vec::new(),
                false,
                &mut cx,
            )
            .map_err(|e| MiningError::IdComputation {
                op: "validate_rent_tx",
                reason: format!("{e:?}"),
            })?
        };
        let cost = cost_acc.total_block_cost();

        if cost <= cost_ceiling && size <= size_ceiling {
            return Ok(Some((checked, cost, bytes)));
        }
        if claimed <= 1 {
            // Even a single claim doesn't fit the (pathologically small)
            // budget — produce no rent rather than an over-budget block.
            return Ok(None);
        }

        // Shrink the claimable cap proportionally toward whichever ceiling is
        // exceeded, keyed off the measured per-CLAIM cost/size (the actual
        // `claimed` count, not the raw prefix) so it never overshrinks past
        // a fitting size.
        let per_cost = (cost / claimed as u64).max(1);
        let per_size = (size / claimed as u64).max(1);
        let drop_cost = cost.saturating_sub(cost_ceiling) / per_cost;
        let drop_size = size.saturating_sub(size_ceiling) / per_size;
        let drop = drop_cost.max(drop_size).max(1) as usize;
        cap = claimed.saturating_sub(drop).max(1);
    }
}

/// Length the storage fee is charged on: Scala `box.bytes.length`, the bytes
/// the box was read from (see `ErgoBox::bytes`), as the validator uses.
pub fn rent_box_len(b: &ErgoBox) -> Result<i32, MiningError> {
    b.bytes()
        .map(|bytes| bytes.len() as i32)
        .map_err(|e| MiningError::IdComputation {
            op: "rent_box_bytes",
            reason: format!("{e:?}"),
        })
}

/// A recreation shares the existing immutable tree and register buffers
/// when their cached encodings already match the original bytes.
fn recreate(b: &ErgoBox, value: u64, height: u32) -> ErgoBoxCandidate {
    let source = &b.candidate;
    if matches!(source.canonical_tree_bytes(), Ok(None))
        && source.received_box_identity().is_none()
        && !source.registers_unread()
        && source.checked_register_bytes().is_ok()
    {
        let mut output = source.clone();
        output.value = value;
        output.creation_height = height;
        return output;
    }
    ErgoBoxCandidate::from_trusted_raw_parts(
        value,
        source.ergo_tree().clone(),
        source.ergo_tree_bytes().to_vec(),
        height,
        source.tokens.clone(),
        source.additional_registers().clone(),
        source.register_bytes().to_vec(),
    )
}

/// Empty proof and variable 127 naming the recreated/destination output.
fn rent_input(box_id: Digest32, output_idx: usize) -> Result<Input, MiningError> {
    // The wire format stores var 127 as a Short; bound the conversion
    // rather than silently wrapping. `max_claims` already keeps indices in
    // range, so this only trips on a programming error.
    let idx = i16::try_from(output_idx).map_err(|_| MiningError::IdComputation {
        op: "rent_output_index",
        reason: format!("output index {output_idx} exceeds i16::MAX"),
    })?;
    let mut ext = ContextExtension::empty();
    ext.values.insert(
        STORAGE_RENT_OUTPUT_INDEX_VAR_ID,
        (SigmaType::SShort, SigmaValue::Short(idx)),
    );
    let spending_proof =
        SpendingProof::new(Vec::new(), ext).map_err(|e| MiningError::IdComputation {
            op: "rent_input_spending_proof",
            reason: format!("{e:?}"),
        })?;
    Ok(Input {
        box_id,
        spending_proof,
    })
}

/// Parse the canonical (non-segregated) P2PK tree for `miner_pubkey`. Rent
/// proceeds go to a plain P2PK — NOT the delayed miner-reward script (the
/// 720-block delay is an emission/fee-proposition rule, not a rent rule).
fn parse_p2pk_tree(miner_pubkey: &[u8; 33]) -> Result<ErgoTree, MiningError> {
    let bytes = build_p2pk_tree_bytes(miner_pubkey).map_err(|e| MiningError::IdComputation {
        op: "rent_p2pk_tree",
        reason: format!("{e:?}"),
    })?;
    let mut r = VlqReader::new(&bytes);
    read_ergo_tree(&mut r).map_err(|e| MiningError::Decode {
        op: "rent_p2pk_tree_parse",
        reason: format!("{e:?}"),
    })
}

fn payout_template(miner_pubkey: &[u8; 33], height: u32) -> Result<ErgoBoxCandidate, MiningError> {
    ErgoBoxCandidate::new(
        0,
        parse_p2pk_tree(miner_pubkey)?,
        height,
        Vec::new(),
        AdditionalRegisters::empty(),
    )
    .map_err(|e| MiningError::IdComputation {
        op: "rent_p2pk_box",
        reason: format!("{e:?}"),
    })
}

/// Mirror of `ergo-validation`'s `serialized_box_size` + min-value rule:
/// the full on-chain box length is the candidate body plus the 32-byte
/// transaction id and the VLQ-`u16` output index, and the min value is
/// that length times `min_value_per_byte`.
fn box_min_value_and_size(
    w: &mut VlqWriter,
    candidate: &ErgoBoxCandidate,
    output_index: usize,
    min_value_per_byte: u64,
) -> Result<(u64, usize), MiningError> {
    w.clear();
    write_ergo_box_candidate(w, candidate).map_err(|e| MiningError::IdComputation {
        op: "rent_box_size",
        reason: format!("{e:?}"),
    })?;
    w.put_u16(output_index as u16);
    let box_size = w.len() + 32;
    let min_value = (box_size as u64).saturating_mul(min_value_per_byte);
    Ok((min_value, box_size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::digest::{Digest32, ModifierId};
    use ergo_ser::ergo_box::ErgoBoxCandidate;
    use ergo_ser::ergo_tree::ErgoTree;
    use ergo_ser::opcode::Expr;
    use ergo_ser::register::AdditionalRegisters;
    use ergo_ser::sigma_type::SigmaType;
    use ergo_ser::sigma_value::SigmaValue;
    use ergo_ser::token::Token;
    use ergo_ser::transaction::write_transaction;
    use ergo_validation::{
        validate_transaction_parsed, CostAccumulator, JitCost, ProtocolParams, TransactionContext,
        TxValidationCtx, ValidationError,
    };

    // ----- helpers -----

    /// secp256k1 generator point, compressed — a valid P2PK pubkey.
    const MINER_PK: [u8; 33] = [
        0x02, 0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87,
        0x0B, 0x07, 0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9, 0x59, 0xF2, 0x81, 0x5B, 0x16,
        0xF8, 0x17, 0x98,
    ];

    /// Generous claim cap for tests that don't exercise the bound.
    const CLAIMS: usize = 64;

    fn trivial_tree() -> ErgoTree {
        ErgoTree {
            version: 0,
            has_size: true,
            constant_segregation: true,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![(SigmaType::SBoolean, SigmaValue::Boolean(true))],
            body: Expr::Const {
                tpe: SigmaType::SBoolean,
                val: SigmaValue::Boolean(true),
            },
        }
    }

    fn aged_box(value: u64, creation_height: u32, seed: u8) -> ErgoBox {
        box_with_tokens(value, creation_height, seed, vec![])
    }

    fn box_with_tokens(value: u64, creation_height: u32, seed: u8, tokens: Vec<Token>) -> ErgoBox {
        let cand = ErgoBoxCandidate::new(
            value,
            trivial_tree(),
            creation_height,
            tokens,
            AdditionalRegisters::empty(),
        )
        .unwrap();
        ErgoBox {
            candidate: cand,
            transaction_id: ModifierId::from_bytes([seed; 32]),
            index: 0,
        }
    }

    fn tokens_from(start: u8, n: u8) -> Vec<Token> {
        (0..n)
            .map(|i| Token {
                token_id: Digest32::from_bytes([start.wrapping_add(i); 32]),
                amount: 1,
            })
            .collect()
    }

    /// Mainnet-default params with the storage period overridden so test
    /// boxes age in at small heights.
    fn rent_params(storage_period: u32, storage_fee_factor: i32) -> ProtocolParams {
        let mut p = ProtocolParams::mainnet_default();
        p.storage_period = storage_period;
        p.storage_fee_factor = storage_fee_factor;
        p
    }

    /// Run a built claim through the real consensus validator's rent path.
    /// `Ok(())` means the block-level validator would accept the tx.
    fn validate_rent(
        claim: &RentClaim,
        height: u32,
        params: &ProtocolParams,
    ) -> Result<(), ValidationError> {
        let mut w = VlqWriter::new();
        write_transaction(&mut w, &claim.tx).unwrap();
        let bytes = w.result();

        let ctx = rent_context(height);
        let mut cost =
            CostAccumulator::new(JitCost::from_block_cost(params.max_block_cost).unwrap());
        let mut cx = TxValidationCtx {
            ctx: &ctx,
            params,
            cost: &mut cost,
            last_headers: &[],
            rules: TxValidationRules::default(),
        };
        validate_transaction_parsed(
            claim.tx.clone(),
            &bytes,
            claim.resolved_inputs.clone(),
            Vec::new(),
            false,
            &mut cx,
        )
        .map(|_| ())
    }

    /// Extract the var-127 (output index) value from a rent input.
    fn var127(input: &Input) -> i16 {
        match input
            .spending_proof
            .extension()
            .values
            .get(&STORAGE_RENT_OUTPUT_INDEX_VAR_ID)
        {
            Some((_, SigmaValue::Short(idx))) => *idx,
            other => panic!("expected a Short var-127, got {other:?}"),
        }
    }

    fn box_size_on_chain(candidate: &ErgoBoxCandidate, index: usize) -> usize {
        box_min_value_and_size(&mut VlqWriter::new(), candidate, index, 0)
            .unwrap()
            .1
    }

    // ----- happy path -----

    #[test]
    fn single_recreate_box_builds_validatable_claim() {
        // 10-ERG box, far above its rent fee → recreate branch. The built
        // claim must pass the real consensus validator.
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let box1 = aged_box(10_000_000_000, 0, 0xAA);

        let claim = build_rent_claim(&[box1], height, &params, CLAIMS, &MINER_PK, None)
            .unwrap()
            .expect("a 10-ERG aged box must produce a claim");

        validate_rent(&claim, height, &params).expect("rent claim must pass consensus validation");
    }

    #[test]
    fn full_consume_box_builds_validatable_claim() {
        // Value above dust but below the rent fee (~56M nanoERG for a small
        // box at the default factor) → the whole box is seized to the miner
        // P2PK; no recreated output.
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let box1 = aged_box(1_000_000, 0, 0xBB);

        let claim = build_rent_claim(&[box1], height, &params, CLAIMS, &MINER_PK, None)
            .unwrap()
            .expect("a sub-fee aged box must be fully consumed into a claim");

        assert_eq!(claim.tx.inputs.len(), 1);
        assert_eq!(claim.tx.output_candidates.len(), 1);
        validate_rent(&claim, height, &params)
            .expect("full-consume claim must pass consensus validation");
    }

    // ----- consensus fork-safety: i32 overflow -----

    #[test]
    fn fee_overflow_box_is_skipped() {
        // A box large enough that `box_bytes_len * factor` wraps i32
        // negative is consensus-uncollectable (check_storage_rent would
        // demand an impossible output value). Including it would fork the
        // block from Scala, so the builder must skip it.
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let big = box_with_tokens(10_000_000_000, 0, 0xC0, tokens_from(0, 70));

        let bytes_len = ergo_ser::ergo_box::serialize_ergo_box(&big).unwrap().len() as i32;
        assert!(
            bytes_len >= 1718,
            "test box must exceed the i32 wrap point, got {bytes_len} bytes"
        );
        assert!(
            compute_storage_fee(bytes_len, params.storage_fee_factor) < 0,
            "test box must overflow the i32 storage fee"
        );

        assert!(
            build_rent_claim(&[big], height, &params, CLAIMS, &MINER_PK, None)
                .unwrap()
                .is_none(),
            "a fee-overflow box must be skipped, not claimed",
        );
    }

    #[test]
    fn second_wrap_positive_fee_box_is_claimed() {
        // A box whose `box_bytes_len * factor` overflows i32 but lands back
        // positive yields the SAME wrapped fee in Scala (Int*Int), so it is
        // collectable and fork-safe. Only `fee <= 0` boxes are skipped.
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let big = box_with_tokens(10_000_000_000, 0, 0xC2, tokens_from(0, 104));

        let bytes_len = ergo_ser::ergo_box::serialize_ergo_box(&big).unwrap().len() as i32;
        assert!(
            (bytes_len as i64) * (params.storage_fee_factor as i64) > i32::MAX as i64,
            "test box must overflow i32 at least once"
        );
        assert!(
            compute_storage_fee(bytes_len, params.storage_fee_factor) > 0,
            "test box must land back positive after wrapping"
        );

        let claim = build_rent_claim(&[big], height, &params, CLAIMS, &MINER_PK, None)
            .unwrap()
            .expect("a second-wrap-positive box is collectable and must be claimed");
        validate_rent(&claim, height, &params)
            .expect("second-wrap-positive claim must pass consensus validation");
    }

    // ----- skip conditions -----

    #[test]
    fn rent_claim_without_storage_fee_factor_parameter_is_none() {
        let mut params = rent_params(10, 1_250_000);
        params.missing_core_parameters = 1; // parameter id 1 absent
        assert!(!params.has_parameter(1));
        let height = 100;
        let boxes = [
            aged_box(10_000_000_000, 0, 0xA1),
            aged_box(1_000_000, 0, 0xA2),
        ];
        assert!(
            build_rent_claim(&boxes, height, &params, CLAIMS, &MINER_PK, None)
                .unwrap()
                .is_none()
        );
        let ctx = rent_context(height);
        assert!(build_budget_bounded_rent_claim(
            &boxes,
            height,
            &params,
            CLAIMS,
            &MINER_PK,
            &ctx,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap()
        .is_none());
    }

    /// The fee is charged on the bytes the box was read from, like the
    /// validator (oracle: ergo 6.0.7 `box.bytes.length` = 42 for this box,
    /// re-serialization 43; see `storage_rent_check.rs`): the recreated
    /// output keeps `value - 42 * factor`, which the validator accepts.
    #[test]
    fn rent_fee_uses_received_box_bytes() {
        let tail = "0100001d823ee9ea823cc80232a19181efad41d66849c33ed5d0d6c5750b8d60f1d66400";
        let bytes = hex::decode(format!("c0843d00d17f{tail}")).unwrap();
        let received = ergo_ser::ergo_box::read_ergo_box(
            &mut VlqReader::new(&bytes).with_activated_script_version(3),
        )
        .unwrap();
        assert_eq!(rent_box_len(&received).unwrap(), 42);
        let params = rent_params(10, 1_000);
        let height = 100;
        let claim = build_rent_claim(
            std::slice::from_ref(&received),
            height,
            &params,
            CLAIMS,
            &MINER_PK,
            None,
        )
        .unwrap()
        .expect("covered fee recreates the box");
        assert_eq!(claim.tx.output_candidates[0].value, 1_000_000 - 42 * 1_000);
        validate_rent(&claim, height, &params).expect("validator agrees on the fee");
    }

    #[test]
    fn too_young_box_is_skipped() {
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let young = aged_box(10_000_000_000, 95, 0xE0); // age 5 < 10

        assert!(
            build_rent_claim(&[young], height, &params, CLAIMS, &MINER_PK, None)
                .unwrap()
                .is_none(),
            "a box younger than the storage period must be skipped",
        );
    }

    #[test]
    fn recreate_below_dust_floor_is_skipped() {
        // A huge min-value-per-byte pushes the recreated output's dust
        // floor above `value - fee`, so the box is uncollectable via
        // recreate and must be skipped (not emitted as an invalid output).
        let mut params = rent_params(10, 1_250_000);
        params.min_value_per_byte = 1_000_000_000; // ~tens of ERG floor
        let height = 100;
        let box1 = aged_box(10_000_000_000, 0, 0xD7);

        assert!(
            build_rent_claim(&[box1], height, &params, CLAIMS, &MINER_PK, None)
                .unwrap()
                .is_none(),
            "a recreate that would fall below the dust floor must be skipped",
        );
    }

    #[test]
    fn all_tiny_full_consume_below_dust_yields_none() {
        // Pure full-consume whose total seized value cannot clear the P2PK
        // dust floor → nothing worth claiming.
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let tiny = aged_box(1, 0, 0xD8); // 1 nanoERG, value < fee, < dust

        assert!(
            build_rent_claim(&[tiny], height, &params, CLAIMS, &MINER_PK, None)
                .unwrap()
                .is_none(),
            "sub-dust total proceeds must yield no claim",
        );
    }

    #[test]
    fn claims_are_capped_at_max_claims() {
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let boxes: Vec<ErgoBox> = (0..10)
            .map(|i| aged_box(10_000_000_000, 0, 0x10 + i as u8))
            .collect();

        let claim = build_rent_claim(&boxes, height, &params, 3, &MINER_PK, None)
            .unwrap()
            .expect("claimable");
        assert_eq!(
            claim.tx.inputs.len(),
            3,
            "claims must be capped at max_claims"
        );
        assert_eq!(claim.resolved_inputs.len(), 3);
        validate_rent(&claim, height, &params).expect("capped claim must validate");
    }

    // ----- mixed branches + invariants -----

    #[test]
    fn mixed_recreate_and_full_consume_validates_and_indexes_correctly() {
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let recreate = aged_box(10_000_000_000, 0, 0xD0); // value ≫ fee
        let consume = aged_box(1_000_000, 0, 0xD1); // value < fee

        let claim = build_rent_claim(
            &[recreate, consume],
            height,
            &params,
            CLAIMS,
            &MINER_PK,
            None,
        )
        .unwrap()
        .expect("both boxes are claimable");

        // outputs = [recreated_box, aggregate_p2pk]; two inputs.
        assert_eq!(claim.tx.inputs.len(), 2);
        assert_eq!(claim.resolved_inputs.len(), 2);
        assert_eq!(claim.tx.output_candidates.len(), 2);

        // var-127 indices: recreate input → output 0; full-consume → P2PK (1).
        assert_eq!(var127(&claim.tx.inputs[0]), 0);
        assert_eq!(var127(&claim.tx.inputs[1]), 1);

        validate_rent(&claim, height, &params)
            .expect("mixed-branch claim must pass consensus validation");
    }

    #[test]
    fn candidate_rent_filter_uses_the_same_eligible_order_and_cap() {
        let params = rent_params(10, 1_250_000);
        let height = DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT;
        let boxes: Vec<_> = (0..130)
            .map(|i| {
                let value = if i % 2 == 0 { 1_000_000 } else { 1_000_000_000 };
                aged_box(value, if i == 15 { height } else { 0 }, i)
            })
            .collect();
        let spent = [
            boxes[0].box_id().unwrap(),
            boxes[64].box_id().unwrap(),
            boxes[129].box_id().unwrap(),
        ];
        let keep = |id: &Digest32| !spent.contains(id);
        let remaining: Vec<_> = boxes
            .iter()
            .filter(|b| keep(&b.box_id().unwrap()))
            .cloned()
            .collect();
        let ctx = rent_context(height);
        let (expected, cost, size) = build_budget_bounded_rent_claim(
            &remaining,
            height,
            &params,
            remaining.len(),
            &MINER_PK,
            &ctx,
            &[],
            100_000,
            50_000,
            None,
        )
        .unwrap()
        .unwrap();
        let (actual, actual_cost, bytes) = bounded_rent_claim(
            &boxes,
            height,
            &params,
            None,
            &MINER_PK,
            &ctx,
            &[],
            100_000,
            50_000,
            None,
            RentTokenPolicy::Preserve,
            &mut 0,
            keep,
            &|| false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(actual.transaction(), expected.transaction());
        assert_eq!(actual.resolved_inputs(), expected.resolved_inputs());
        assert!(
            actual.resolved_inputs().len() < remaining.len() - 1,
            "budget must shrink the claim"
        );
        assert_eq!((actual_cost, bytes.len() as u64), (cost, size));
        let mut writer = VlqWriter::new();
        write_transaction(&mut writer, actual.transaction()).unwrap();
        assert_eq!(bytes, writer.result());
        assert!(matches!(
            bounded_rent_claim(
                &boxes,
                height,
                &params,
                None,
                &MINER_PK,
                &ctx,
                &[],
                100_000,
                50_000,
                None,
                RentTokenPolicy::Preserve,
                &mut 0,
                keep,
                &|| true
            ),
            Err(MiningError::BuildCancelled)
        ));
    }

    #[test]
    fn rent_distinct_full_consume_batch_at_activation() {
        let params = rent_params(10, 1_250_000);
        for height in [
            DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT - 1,
            DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT,
            DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT + 1,
        ] {
            for mixed in [false, true] {
                let mut boxes = vec![aged_box(1_000_000, 0, 0xE1), aged_box(1_000_000, 0, 0xE2)];
                if mixed {
                    boxes.insert(1, aged_box(10_000_000_000, 0, 0xE3));
                }
                let claim = build_rent_claim(&boxes, height, &params, CLAIMS, &MINER_PK, None)
                    .unwrap()
                    .unwrap();
                assert_eq!(claim.tx.inputs.len(), boxes.len());
                let indices: std::collections::HashSet<_> =
                    claim.tx.inputs.iter().map(var127).collect();
                if height >= DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT {
                    assert_eq!(indices.len(), boxes.len());
                    assert_eq!(claim.tx.output_candidates.len(), boxes.len());
                } else {
                    assert_eq!(indices.len(), boxes.len() - 1);
                }
                validate_rent(&claim, height, &params).unwrap();
                validate_rent_raw(&claim, height, &params).unwrap();
                assert_eq!(
                    claim
                        .tx
                        .output_candidates
                        .iter()
                        .map(|b| b.value)
                        .sum::<u64>(),
                    claim
                        .resolved_inputs
                        .iter()
                        .map(|b| b.candidate.value)
                        .sum::<u64>()
                );
            }
        }
    }

    #[test]
    fn rent_distinct_shared_recreation_exploit_rejected_in_both_pipelines() {
        let params = rent_params(10, 1_250_000);
        for height in [
            DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT - 1,
            DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT,
        ] {
            let boxes = [
                aged_box(1_000_000_000, 0, 0xE4),
                aged_box(1_000_000_000, 0, 0xE5),
            ];
            let mut claim = build_rent_claim(&boxes, height, &params, CLAIMS, &MINER_PK, None)
                .unwrap()
                .unwrap();
            // Both otherwise-identical expired inputs point at one recreated
            // output. Move the missing recreation's ERG into the miner payout.
            let removed = claim.tx.output_candidates.remove(1);
            claim.tx.output_candidates[1].value += removed.value;
            claim.tx.inputs[1] = rent_input(claim.resolved_inputs[1].box_id().unwrap(), 0).unwrap();
            for result in [
                validate_rent(&claim, height, &params),
                validate_rent_raw(&claim, height, &params),
            ] {
                if height < DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT {
                    result.unwrap();
                } else {
                    assert!(matches!(
                        result,
                        Err(ValidationError::DuplicateStorageRentOutput { index: 1 })
                    ));
                }
            }
            // Block/checkpoint path must enforce the rule even with scripts skipped.
            let mut w = VlqWriter::new();
            write_transaction(&mut w, &claim.tx).unwrap();
            let ctx = rent_context(height);
            let mut cost =
                CostAccumulator::new(JitCost::from_block_cost(params.max_block_cost).unwrap());
            let mut cx = TxValidationCtx {
                ctx: &ctx,
                params: &params,
                cost: &mut cost,
                last_headers: &[],
                rules: TxValidationRules::default(),
            };
            let result = validate_transaction_parsed(
                claim.tx.clone(),
                &w.result(),
                claim.resolved_inputs.clone(),
                vec![],
                true,
                &mut cx,
            );
            assert_eq!(
                result.is_ok(),
                height < DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT
            );
        }
    }

    #[test]
    fn rent_distinct_full_consume_tokens_stay_in_first_payout() {
        let height = DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT;
        let params = rent_params(10, 1_250_000);
        let boxes = [
            box_with_tokens(1_000_000, 0, 0xEB, tokens_from(0, 2)),
            box_with_tokens(1_000_000, 0, 0xEC, tokens_from(2, 2)),
        ];
        let claim = build_rent_claim(&boxes, height, &params, CLAIMS, &MINER_PK, None)
            .unwrap()
            .unwrap();
        assert_eq!(claim.tx.output_candidates[0].tokens.len(), 4);
        assert!(claim.tx.output_candidates[1].tokens.is_empty());
        assert_eq!(var127(&claim.tx.inputs[0]), 0);
        assert_eq!(var127(&claim.tx.inputs[1]), 1);
        validate_rent(&claim, height, &params).unwrap();
    }

    #[test]
    fn rent_distinct_payouts_cross_vlq_index_boundary() {
        let height = DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT;
        let params = rent_params(10, 1_250_000);
        let boxes: Vec<_> = (0..130).map(|i| aged_box(1_000_000, 0, i)).collect();
        let claim = build_rent_claim(&boxes, height, &params, 130, &MINER_PK, None)
            .unwrap()
            .unwrap();
        assert_eq!(claim.tx.inputs.len(), 130);
        assert_eq!(claim.tx.output_candidates.len(), 130);
        assert_eq!(var127(&claim.tx.inputs[129]), 129);
        for (index, output) in claim.tx.output_candidates.iter().enumerate().skip(1) {
            let size =
                ergo_validation::tx::structural::serialized_box_size(output, index as u16).unwrap();
            assert_eq!(output.value, size as u64 * params.min_value_per_byte);
            assert_eq!(var127(&claim.tx.inputs[index]) as usize, index);
        }
        assert_eq!(
            claim.tx.output_candidates[128].value - claim.tx.output_candidates[127].value,
            params.min_value_per_byte
        );
        validate_rent(&claim, height, &params).unwrap();
    }

    #[test]
    fn rent_distinct_unfundable_payouts_produce_no_claim() {
        let height = DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT;
        let params = rent_params(10, 1_250_000);
        let boxes = [aged_box(20_000, 0, 0xE9), aged_box(20_000, 0, 0xEA)];
        // Enough for one pooled output, but not two separate dust floors.
        assert!(
            build_rent_claim(&boxes, height - 1, &params, CLAIMS, &MINER_PK, None)
                .unwrap()
                .is_some()
        );
        assert!(
            build_rent_claim(&boxes, height, &params, CLAIMS, &MINER_PK, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rent_distinct_tiny_consumes_can_use_pooled_recreation_rent() {
        let height = DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT;
        let params = rent_params(10, 1_250_000);
        let boxes = [
            aged_box(1, 0, 0xE6),
            aged_box(1, 0, 0xE7),
            aged_box(1_000_000_000, 0, 0xE8),
        ];
        let claim = build_rent_claim(&boxes, height, &params, CLAIMS, &MINER_PK, None)
            .unwrap()
            .unwrap();
        assert_eq!(claim.tx.inputs.len(), 3);
        assert_eq!(
            claim
                .tx
                .inputs
                .iter()
                .map(var127)
                .collect::<std::collections::HashSet<_>>()
                .len(),
            3
        );
        validate_rent(&claim, height, &params).unwrap();
    }

    fn rent_context(height: u32) -> TransactionContext {
        TransactionContext {
            height,
            miner_pubkey: MINER_PK,
            pre_header_timestamp: 0,
            activated_script_version: 2,
            pre_header_version: 3,
            pre_header_parent_id: [0; 32],
            pre_header_n_bits: 0,
            pre_header_votes: [0; 3].into(),
        }
    }

    fn validate_rent_raw(
        claim: &RentClaim,
        height: u32,
        params: &ProtocolParams,
    ) -> Result<(), ValidationError> {
        struct View<'a>(&'a [ErgoBox]);
        impl ergo_validation::UtxoView for View<'_> {
            fn get_box(&self, id: &Digest32) -> Option<ErgoBox> {
                self.0.iter().find(|b| b.box_id().unwrap() == *id).cloned()
            }
        }
        let mut w = VlqWriter::new();
        write_transaction(&mut w, &claim.tx).unwrap();
        let ctx = rent_context(height);
        let mut cost =
            CostAccumulator::new(JitCost::from_block_cost(params.max_block_cost).unwrap());
        let mut cx = TxValidationCtx {
            ctx: &ctx,
            params,
            cost: &mut cost,
            last_headers: &[],
            rules: TxValidationRules::default(),
        };
        ergo_validation::validate_transaction(
            &w.result(),
            &View(&claim.resolved_inputs),
            &ergo_validation::LocalPolicy::default_policy(),
            &mut cx,
        )
        .map(|_| ())
    }

    #[test]
    fn claim_is_zero_fee() {
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let claim = build_rent_claim(
            &[
                aged_box(10_000_000_000, 0, 0xF0),
                aged_box(2_000_000, 0, 0xF1),
            ],
            height,
            &params,
            CLAIMS,
            &MINER_PK,
            None,
        )
        .unwrap()
        .expect("claimable");

        let in_sum: u64 = claim
            .resolved_inputs
            .iter()
            .map(|b| b.candidate.value)
            .sum();
        let out_sum: u64 = claim.tx.output_candidates.iter().map(|o| o.value).sum();
        assert_eq!(in_sum, out_sum, "rent claim must have zero transaction fee");
    }

    #[test]
    fn full_consume_seizes_tokens_into_p2pk() {
        let params = rent_params(10, 1_250_000);
        let height = 100;
        // value < fee → full consume; carries two tokens.
        let consume = box_with_tokens(1_000_000, 0, 0xC1, tokens_from(0, 2));

        let claim = build_rent_claim(&[consume], height, &params, CLAIMS, &MINER_PK, None)
            .unwrap()
            .expect("claimable");

        let p2pk = claim.tx.output_candidates.last().unwrap();
        assert_eq!(
            p2pk.tokens.len(),
            2,
            "seized tokens must land in the P2PK box"
        );
        validate_rent(&claim, height, &params)
            .expect("token-seizing claim must pass consensus validation");
    }

    #[test]
    fn seized_tokens_are_trimmed_to_fit_max_box_size() {
        // Four full-consume boxes carrying 180 distinct tokens in total —
        // more than one P2PK output can hold under max_box_size (~120). The
        // aggregate must be trimmed (excess burned) so the output is valid.
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let boxes = vec![
            box_with_tokens(1_000_000, 0, 0xA1, tokens_from(0, 45)),
            box_with_tokens(1_000_000, 0, 0xA2, tokens_from(45, 45)),
            box_with_tokens(1_000_000, 0, 0xA3, tokens_from(90, 45)),
            box_with_tokens(1_000_000, 0, 0xA4, tokens_from(135, 45)),
        ];

        let claim = build_rent_claim_with_policy(
            &boxes,
            height,
            &params,
            CLAIMS,
            &MINER_PK,
            None,
            RentTokenPolicy::BurnOverflow,
            &mut 0,
        )
        .unwrap()
        .expect("claimable");

        let p2pk = claim.tx.output_candidates.last().unwrap();
        assert!(
            p2pk.tokens.len() < 180,
            "excess tokens must be trimmed, got {}",
            p2pk.tokens.len()
        );
        assert!(
            box_size_on_chain(p2pk, claim.tx.output_candidates.len() - 1)
                <= params.max_box_size as usize,
            "the P2PK output must fit max_box_size",
        );
        validate_rent(&claim, height, &params).expect("trimmed claim must validate");
    }

    #[test]
    fn preserve_policy_defers_overflow_boxes_without_burning_tokens() {
        let params = rent_params(10, 1_250_000);
        for height in [100, DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT] {
            let boxes: Vec<_> = (0..4)
                .map(|i| box_with_tokens(10_000_000, 0, 0xA1 + i, tokens_from(i * 45, 45)))
                .collect();
            let mut skipped = 0;
            let claim = build_rent_claim_with_policy(
                &boxes,
                height,
                &params,
                CLAIMS,
                &MINER_PK,
                None,
                RentTokenPolicy::Preserve,
                &mut skipped,
            )
            .unwrap()
            .unwrap();
            assert!(skipped > 0);
            assert!(claim.resolved_inputs.len() < boxes.len());
            let input_tokens: usize = claim
                .resolved_inputs
                .iter()
                .map(|b| b.candidate.tokens.len())
                .sum();
            let output_tokens: usize = claim
                .tx
                .output_candidates
                .iter()
                .map(|b| b.tokens.len())
                .sum();
            assert_eq!(input_tokens, output_tokens);
            validate_rent(&claim, height, &params).unwrap();
            validate_rent_raw(&claim, height, &params).unwrap();
        }
    }

    #[test]
    fn preserve_policy_merges_identical_recovered_tokens() {
        let params = rent_params(10, 1_250_000);
        let boxes = [
            box_with_tokens(1_000_000, 0, 0xB1, tokens_from(0, 2)),
            box_with_tokens(1_000_000, 0, 0xB2, tokens_from(0, 2)),
        ];
        let claim = build_rent_claim(&boxes, 100, &params, CLAIMS, &MINER_PK, None)
            .unwrap()
            .unwrap();
        let tokens = &claim.tx.output_candidates.last().unwrap().tokens;
        assert_eq!(tokens.len(), 2);
        for token in tokens {
            assert_eq!(
                token.amount,
                boxes
                    .iter()
                    .flat_map(|b| &b.candidate.tokens)
                    .filter(|t| t.token_id == token.token_id)
                    .map(|t| t.amount)
                    .sum::<u64>()
            );
        }
        validate_rent(&claim, 100, &params).unwrap();
    }

    #[test]
    fn p2pk_output_targets_the_canonical_miner_address() {
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let claim = build_rent_claim(
            &[aged_box(10_000_000_000, 0, 0xAB)],
            height,
            &params,
            CLAIMS,
            &MINER_PK,
            None,
        )
        .unwrap()
        .expect("claimable");

        let expected = ergo_ser::address::build_p2pk_tree_bytes(&MINER_PK).unwrap();
        let p2pk = claim.tx.output_candidates.last().unwrap();
        assert_eq!(
            p2pk.ergo_tree_bytes(),
            expected.as_slice(),
            "rent proceeds must go to the canonical P2PK tree (not the segregated P2S form)",
        );
    }

    // ----- budget bounding (fill-the-block) -----

    #[test]
    fn budget_bounded_claim_shrinks_to_fit_then_validates() {
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let boxes: Vec<ErgoBox> = (0u8..10)
            .map(|i| aged_box(10_000_000_000, 0, 0x40 + i))
            .collect();
        let ctx = TransactionContext {
            height,
            miner_pubkey: MINER_PK,
            pre_header_timestamp: 0,
            activated_script_version: 2,
            pre_header_version: 3,
            pre_header_parent_id: [0u8; 32],
            pre_header_n_bits: 0,
            pre_header_votes: [0u8; 3].into(),
        };

        // A cost ceiling that fits only a few of the ~2.1k-cost claims must
        // shrink the claim, and the validated result must respect it.
        let (checked, cost, _size) = build_budget_bounded_rent_claim(
            &boxes,
            height,
            &params,
            10,
            &MINER_PK,
            &ctx,
            &[],
            20_000,
            u64::MAX,
            None,
        )
        .unwrap()
        .expect("at least one claim fits");
        assert!(
            cost <= 20_000,
            "validated cost {cost} must be within the ceiling"
        );
        let n = checked.transaction().inputs.len();
        assert!(
            (1..10).contains(&n),
            "claim must shrink below all 10 boxes, got {n}"
        );

        // A generous budget sweeps every eligible box.
        let (full, _, _) = build_budget_bounded_rent_claim(
            &boxes,
            height,
            &params,
            10,
            &MINER_PK,
            &ctx,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap()
        .expect("claimable");
        assert_eq!(
            full.transaction().inputs.len(),
            10,
            "a generous budget claims every eligible box",
        );
    }

    #[test]
    fn oversized_initial_claim_shrinks_instead_of_erroring() {
        // A tiny max_block_cost so the widest initial claim's cost exceeds
        // it. An enforcing accumulator would abort validation here (the
        // fit-or-None contract bug); the recording-only path must instead
        // measure the cost and shrink to a fitting claim.
        let mut params = rent_params(10, 1_250_000);
        params.max_block_cost = 25_000; // a 10-box claim costs ~31k
        let height = 100;
        let boxes: Vec<ErgoBox> = (0u8..10)
            .map(|i| aged_box(10_000_000_000, 0, 0x60 + i))
            .collect();
        let ctx = TransactionContext {
            height,
            miner_pubkey: MINER_PK,
            pre_header_timestamp: 0,
            activated_script_version: 2,
            pre_header_version: 3,
            pre_header_parent_id: [0u8; 32],
            pre_header_n_bits: 0,
            pre_header_votes: [0u8; 3].into(),
        };

        let (checked, cost, _size) = build_budget_bounded_rent_claim(
            &boxes,
            height,
            &params,
            10,
            &MINER_PK,
            &ctx,
            &[],
            25_000,
            u64::MAX,
            None,
        )
        .expect("must not error on an oversized initial claim")
        .expect("a smaller fitting claim exists");
        assert!(
            cost <= 25_000,
            "returned claim cost {cost} must respect the ceiling"
        );
        assert!(
            checked.transaction().inputs.len() < 10,
            "claim must have shrunk below all 10 boxes"
        );
    }

    // ----- EIP-27 re-emission interaction -----

    /// Mainnet-shaped EIP-27 rules (real token id + pay-to-reemission tree)
    /// with a test-friendly activation height.
    fn reemission_rules(activation_height: u32) -> ReemissionRuleInputs {
        let spec = ergo_chain_spec::ChainSpec::mainnet();
        let reem = spec.reemission.as_ref().expect("mainnet has EIP-27");
        let trees = spec
            .emission_script_trees()
            .expect("mainnet has emission trees");
        ReemissionRuleInputs {
            check_rules: true,
            emission: None,
            activation_height,
            reemission_token_id: *reem.reemission_token_id.as_bytes(),
            pay_to_reemission_tree: trees.pay_to_reemission,
        }
    }

    fn reemission_token(rules: &ReemissionRuleInputs, amount: u64) -> Token {
        Token {
            token_id: Digest32::from_bytes(rules.reemission_token_id),
            amount,
        }
    }

    #[test]
    fn reemission_token_box_is_skipped_with_rules_enabled() {
        // Direct unit check of the exclusion: with EIP-27 rules wired, a
        // token-carrying eligible box produces no claim at all (nothing
        // else to sweep), instead of a claim the validator would reject.
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let rules = reemission_rules(0);
        let tokened = box_with_tokens(10_000_000_000, 0, 0xD2, vec![reemission_token(&rules, 12)]);

        let claim =
            build_rent_claim(&[tokened], height, &params, CLAIMS, &MINER_PK, Some(&rules)).unwrap();
        assert!(
            claim.is_none(),
            "a re-emission-token box must not be claimable under EIP-27 rules"
        );
    }

    #[test]
    fn reemission_token_box_claimed_without_rules() {
        // `None` rules (a network without EIP-27, e.g. the public testnet):
        // the same box is an ordinary token-carrying box, claimed via the
        // recreate branch, and the claim passes consensus validation
        // (whose reemission check is equally off — TxValidationRules
        // default).
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let rules = reemission_rules(0);
        let tokened = box_with_tokens(10_000_000_000, 0, 0xD3, vec![reemission_token(&rules, 12)]);

        let claim = build_rent_claim(&[tokened], height, &params, CLAIMS, &MINER_PK, None)
            .unwrap()
            .expect("without EIP-27 the box is an ordinary claimable box");
        validate_rent(&claim, height, &params)
            .expect("claim must pass consensus validation with reemission off");
    }

    #[test]
    fn reemission_token_box_claimed_at_activation_height() {
        // Scala's trigger is STRICTLY `height > activationHeight`; at
        // exactly the activation height the burn rule does not apply yet,
        // so the box is claimable (the shared `reemission_obligation_core`
        // encodes this boundary — pinned here against builder drift).
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let rules = reemission_rules(height);
        let tokened = box_with_tokens(10_000_000_000, 0, 0xD4, vec![reemission_token(&rules, 12)]);

        let claim =
            build_rent_claim(&[tokened], height, &params, CLAIMS, &MINER_PK, Some(&rules)).unwrap();
        assert!(
            claim.is_some(),
            "at exactly the activation height the trigger is off (strict >)"
        );
    }

    #[test]
    fn budget_bounded_claim_excludes_reemission_token_box() {
        // A rent-eligible reward-shaped box still carrying re-emission
        // tokens is consensus-unclaimable: `checkExpiredBox`'s recreate
        // branch demands the output keep the box's exact tokens, while
        // `verifyReemissionSpending` rejects any output carrying the
        // re-emission token — no output satisfies both. The builder must
        // exclude the box (and still sweep the clean ones) instead of
        // producing a claim the validator rejects with "an output carries
        // the re-emission token".
        let params = rent_params(10, 1_250_000);
        let height = 100;
        let rules = reemission_rules(0);

        let clean = aged_box(10_000_000_000, 0, 0xD0);
        let tokened = box_with_tokens(
            10_000_000_000,
            0,
            0xD1,
            vec![reemission_token(&rules, 12_000_000_000)],
        );
        let ctx = TransactionContext {
            height,
            miner_pubkey: MINER_PK,
            pre_header_timestamp: 0,
            activated_script_version: 2,
            pre_header_version: 3,
            pre_header_parent_id: [0u8; 32],
            pre_header_n_bits: 0,
            pre_header_votes: [0u8; 3].into(),
        };

        let (checked, _, _) = build_budget_bounded_rent_claim(
            &[clean.clone(), tokened],
            height,
            &params,
            CLAIMS,
            &MINER_PK,
            &ctx,
            &[],
            u64::MAX,
            u64::MAX,
            Some(&rules),
        )
        .expect("builder must not error over a re-emission-token box")
        .expect("the clean box must still be claimed");

        assert_eq!(
            checked.transaction().inputs.len(),
            1,
            "only the clean box may be claimed"
        );
        assert_eq!(
            checked.transaction().inputs[0].box_id,
            clean.box_id().unwrap(),
            "the claimed input must be the clean box"
        );
    }
}
