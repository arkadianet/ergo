pub mod data_inputs;
pub mod diagnosis;
pub mod ge;
pub mod heights;
pub mod monetary;
pub mod reemission;
mod rent_outputs;
pub(crate) mod script;
pub mod stored_outputs;
pub mod structural;

use ergo_primitives::digest::blake2b256;
use ergo_primitives::reader::VlqReader;
use ergo_ser::block_transactions::INTERPRETER_60_BLOCK_VERSION;
use ergo_ser::ergo_box::ErgoBox;
use ergo_ser::transaction::{bytes_to_sign, read_transaction, Transaction};

use ergo_primitives::cost::JitCost;

use crate::block::SharedBoxValues;
use crate::context::{LocalPolicy, ProtocolParams, TransactionContext, UtxoView};
use crate::cost::CostAccumulator;
use crate::error::ValidationError;
use crate::tx::reemission::{verify_reemission_spending, ReemissionRuleInputs};

/// Consensus rule inputs that are network constants rather than per-tx or
/// per-epoch data — bundled so they thread through the single shared
/// validation entry point ([`TxValidationCtx`]) instead of being applied
/// as bolt-on checks at each call site.
///
/// This mirrors the Scala reference, where `verifyReemissionSpending` (and
/// the rest of the stateful rules) live inside the one `validateStateful`
/// that both mempool admission and block application call. New
/// network-constant rules belong here so every caller — block apply,
/// mempool admission, mining candidate assembly — gets them by construction.
#[derive(Debug, Default, Clone, Copy)]
pub struct TxValidationRules<'a> {
    /// EIP-27 re-emission rule inputs for the network, or `None` where
    /// EIP-27 is not enabled (testnet) — in which case the re-emission
    /// burning check is skipped. See [`ReemissionRuleInputs`].
    pub reemission: Option<&'a ReemissionRuleInputs>,
}

/// Bundle of per-tx validation borrows threaded through
/// [`validate_transaction`], [`validate_transaction_parsed`], and the
/// internal `script::validate_scripts`. Replaces the four-positional-
/// arg pattern (ctx, params, cost, last_headers) that the script and
/// composable-parsed entry points used to require.
///
/// Construction is at the validation boundary (block apply, mempool
/// admission, oracle test harness) and the bundle is consumed by a
/// single tx-validation call. `cost` is a mutable borrow because the
/// accumulator must thread across all evaluator opcodes; the other
/// fields are shared immutable refs.
pub struct TxValidationCtx<'a> {
    /// Per-tx context: height, miner_pubkey, pre-header fields. The
    /// same `TransactionContext` is shared across all txs in a block.
    pub ctx: &'a TransactionContext,
    /// Mainnet protocol parameters at the validating height.
    pub params: &'a ProtocolParams,
    /// JIT cost accumulator. Mutated by every opcode that charges cost.
    pub cost: &'a mut CostAccumulator,
    /// Block headers for evaluator `CONTEXT.headers`, tip-first. The
    /// count is caller-defined: block validation passes exactly 9
    /// (`sigmaLastHeaders = lastHeaders.drop(1)`), and candidate/mempool
    /// admission passes the newest [`crate::UPCOMING_LAST_HEADERS`] (9,
    /// `UpcomingStateContext` built from `lastHeaders.take(9)` since Scala
    /// `681a1842d`). Scripts observe `headers.size`, so a caller passing a
    /// different count changes what scripts see.
    pub last_headers: &'a [ergo_ser::header::Header],
    /// Network-constant consensus rules applied inside this validation
    /// (currently EIP-27 re-emission). Default is "no extra rules", which
    /// every caller that doesn't supply them gets via
    /// `TxValidationRules::default()`.
    pub rules: TxValidationRules<'a>,
}

/// A transaction accepted by a transaction-validation entry point.
///
/// Private fields preserve the checked transaction and resolved boxes.
/// Parsed entry points may skip script evaluation and its cost accounting
/// under a caller-authorized checkpoint. Their caller also owns the parse
/// context and, for the sideband variant, the exact group-element list.
/// A checked value therefore records the checks performed on that path;
/// it does not certify that scripts ran when `skip_scripts` was true.
///
/// `tx_id` is computed internally during validation (blake2b256 of
/// bytes_to_sign). It is NOT accepted as a parameter from callers.
/// State apply uses `checked.tx_id()` to avoid recomputing it.
#[derive(Debug)]
pub struct CheckedTransaction {
    transaction: Transaction,
    resolved_inputs: Vec<ErgoBox>,
    resolved_data_inputs: Vec<ErgoBox>,
    tx_id: [u8; 32],
}

impl CheckedTransaction {
    /// Borrow the validated [`Transaction`].
    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }
    /// Borrow the resolved input boxes (one per `transaction.inputs`,
    /// in declaration order).
    pub fn resolved_inputs(&self) -> &[ErgoBox] {
        &self.resolved_inputs
    }
    /// Borrow the resolved data-input boxes (one per
    /// `transaction.data_inputs`, in declaration order).
    pub fn resolved_data_inputs(&self) -> &[ErgoBox] {
        &self.resolved_data_inputs
    }
    /// 32-byte transaction id (`Blake2b256(bytes_to_sign(tx))`),
    /// computed once during validation and reused by state apply.
    pub fn tx_id(&self) -> &[u8; 32] {
        &self.tx_id
    }
}

/// Full validation pipeline from raw bytes.
///
/// Stages (cheapest first, matching spec Section 1):
/// 0. Local policy size check (not consensus)
/// 1. Deserialize (reject malformed bytes)
/// 2. Structural validation (stateless — size limits, no duplicates)
/// 4. Resolve inputs from UTXO set
/// 5. Monetary validation (ERG + token conservation)
/// 6. Script validation (per-input ErgoTree eval + proof verify)
pub fn validate_transaction(
    tx_bytes: &[u8],
    utxo: &dyn UtxoView,
    policy: &LocalPolicy,
    cx: &mut TxValidationCtx<'_>,
) -> Result<CheckedTransaction, ValidationError> {
    // Stage 0: local policy size check (not consensus)
    if tx_bytes.len() > policy.max_transaction_size {
        return Err(ValidationError::Deserialization(format!(
            "transaction size {} exceeds local policy limit {}",
            tx_bytes.len(),
            policy.max_transaction_size,
        )));
    }

    // Stage 1: deserialize (also collects every group element seen on the wire)
    let (tx, group_elements) = deserialize_transaction(tx_bytes, cx.ctx.activated_script_version)?;

    // Stage 1.5: every group element must be on-curve. Scala rejects an off-curve
    // / bad-prefix point while deserializing the transaction; the node's
    // deserialize is crypto-free, so we curve-check the collected points here
    // (earliest stateless stage) to match that deserialize-time rejection.
    ge::validate_group_elements(&group_elements)?;

    cx.params.require_transaction_parameters()?;

    // Stage 2: structural (stateless)
    structural::validate_structural(&tx, cx.params)?;

    // Accepted wire encodings may normalize when written. IDs below commit
    // to bytes_to_sign, while the mempool retains received bytes for relay.
    // https://github.com/ergoplatform/ergo/blob/v6.0.7/src/main/scala/org/ergoplatform/network/ErgoNodeViewSynchronizer.scala#L793-L800
    // https://github.com/ergoplatform/ergo/blob/v6.0.7/src/main/scala/org/ergoplatform/network/ErgoNodeViewSynchronizer.scala#L1193

    // Stage 4: resolve inputs
    let resolved_inputs = resolve_inputs(&tx, utxo)?;
    let resolved_data_inputs = resolve_data_inputs(&tx, utxo)?;
    verify_resolved_inputs_match(&tx, &resolved_inputs)?;
    verify_resolved_data_inputs_match(&tx, &resolved_data_inputs)?;

    // Stage 4.5: per-output height constraints (Scala rules 112 + 124).
    // Runs after structural so we know we have outputs to walk, and
    // before monetary because a future-output rejection should
    // surface even on otherwise-conserved txs. Rule 124 is soft-fork-
    // gated to `block_version >= 3`; v1/v2 blocks treat it as a no-op.
    //
    // Order vs monetary mirrors Scala
    // (`ergo-core/.../mempool/ErgoTransaction.scala:424-433`): the
    // `validateSeq(outputs) { verifyOutput }` call (firing rules
    // 111, 112, 124, 120, 121 per output) runs BEFORE
    // `txInputsSum` (115) → `txErgPreservation` (116) →
    // `verifyAssets` (117). Our stage 4.5 → stage 5 matches that
    // relative position: on a multi-violation tx where both rule 124
    // and rule 116/117 would fire, Scala surfaces rule 124 first and
    // so do we.
    // Rule 108 (txPositiveAssets) — Scala fires this in validateStateful
    // before the per-output verifyOutput loop (112/124); it is stateless
    // (output token amounts only), so it runs here, ahead of the height loop.
    monetary::check_positive_assets(&tx)?;
    // Rule 110 (txDataInputsUnique) — Scala checks it after the data boxes
    // resolve and before the per-output loop.
    if cx.params.is_rule_active(110) {
        data_inputs::validate_data_inputs_unique(&tx, cx.ctx.height)?;
    }
    heights::validate_output_heights(&tx, cx.ctx)?;
    if cx.params.is_rule_active(124) {
        heights::validate_monotonic_heights(&tx, &resolved_inputs, cx.ctx.block_version())?;
    }
    stored_outputs::validate_stored_outputs(&tx, cx.ctx.height, cx.params)?;

    // Stage 5: monetary
    monetary::validate_monetary(&tx, &resolved_inputs)?;
    if cx.params.is_rule_active(125) {
        rent_outputs::validate_rent_output_indices(&tx, cx.ctx.height)?;
    }

    // Stage 5.5: transaction init cost
    let init_cost = script::compute_tx_init_cost(&tx, &resolved_inputs, cx.params);
    let init_jit = JitCost::from_block_cost(init_cost)
        .map_err(|e| ValidationError::JitCostOverflow(e.to_string()))?;
    cx.cost.add(init_jit).map_err(|e| match e {
        ergo_primitives::cost::CostError::LimitExceeded { current, limit } => {
            ValidationError::CostExceeded { current, limit }
        }
        ergo_primitives::cost::CostError::Overflow(je) => {
            ValidationError::JitCostOverflow(je.to_string())
        }
    })?;

    // Compute bytes_to_sign + tx_id once. Passed to validate_scripts to avoid
    // recomputation there. tx_id is stored on CheckedTransaction for state apply.
    let message = bytes_to_sign(&tx)
        .map_err(|e| ValidationError::Deserialization(format!("bytes_to_sign: {e}")))?;
    let tx_id = *blake2b256(&message).as_bytes();

    // Stage 6: script (receives precomputed message)
    script::validate_scripts(
        &tx,
        &resolved_inputs,
        &resolved_data_inputs,
        &message,
        &SharedBoxValues::default(),
        cx,
    )?;

    // Stage 7: EIP-27 re-emission burning (Scala `verifyReemissionSpending`,
    // run inside `validateStateful` after `verifyInput`). Network-constant rule
    // carried on `cx.rules`; a no-op when not supplied (testnet / no EIP-27).
    if let Some(rules) = cx
        .rules
        .reemission
        .filter(|_| cx.params.is_rule_active(123))
    {
        verify_reemission_spending(&tx, &resolved_inputs, cx.ctx.height, rules)?;
    }

    Ok(CheckedTransaction {
        transaction: tx,
        resolved_inputs,
        resolved_data_inputs,
        tx_id,
    })
}

/// Composable validation for callers that already have parsed Transaction
/// and resolved inputs (e.g. block validation with batch UTXO resolution).
///
/// Verifies the lengths and IDs of both resolved box lists. IDs commit to
/// reserialized message bytes. The original-byte argument remains available
/// to callers sharing the parsed and unparsed validation interfaces.
/// The caller owns
/// the original parse's version context and authorizes `skip_scripts`;
/// skipping scripts also skips their init-cost and evaluator charges.
pub fn validate_transaction_parsed(
    tx: Transaction,
    original_bytes: &[u8],
    resolved_inputs: Vec<ErgoBox>,
    resolved_data_inputs: Vec<ErgoBox>,
    skip_scripts: bool,
    cx: &mut TxValidationCtx<'_>,
) -> Result<CheckedTransaction, ValidationError> {
    validate_transaction_in_block(
        tx,
        original_bytes,
        None,
        resolved_inputs,
        resolved_data_inputs,
        skip_scripts,
        &SharedBoxValues::default(),
        cx,
    )
}

/// Same as [`validate_transaction_parsed`], but the caller supplies this
/// transaction's group-element points instead of having the function re-parse
/// `original_bytes` to re-collect them.
///
/// `group_elements` MUST be exactly this `tx`'s points, collected in the same
/// deserialize that produced `tx`, so a tx cannot dodge the on-curve check via
/// mismatched points. The on-curve rule is otherwise identical — Scala
/// curve-checks group elements at deserialize.
pub fn validate_transaction_parsed_with_group_elements(
    tx: Transaction,
    original_bytes: &[u8],
    group_elements: &[[u8; 33]],
    resolved_inputs: Vec<ErgoBox>,
    resolved_data_inputs: Vec<ErgoBox>,
    skip_scripts: bool,
    cx: &mut TxValidationCtx<'_>,
) -> Result<CheckedTransaction, ValidationError> {
    validate_transaction_in_block(
        tx,
        original_bytes,
        Some(group_elements),
        resolved_inputs,
        resolved_data_inputs,
        skip_scripts,
        &SharedBoxValues::default(),
        cx,
    )
}

/// [`validate_transaction_parsed`] for one transaction of a block. `shared`
/// holds the box values it shares with the block's other transactions.
///
/// `group_elements`, when given, replace a second parse of `original_bytes`
/// that collects them, on the terms of
/// [`validate_transaction_parsed_with_group_elements`]. The block validator
/// passes the points it collected, index-aligned, in the block's one parse.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_transaction_in_block(
    tx: Transaction,
    original_bytes: &[u8],
    group_elements: Option<&[[u8; 33]]>,
    resolved_inputs: Vec<ErgoBox>,
    resolved_data_inputs: Vec<ErgoBox>,
    skip_scripts: bool,
    shared: &SharedBoxValues,
    cx: &mut TxValidationCtx<'_>,
) -> Result<CheckedTransaction, ValidationError> {
    validate_parsed(
        tx,
        original_bytes,
        group_elements,
        resolved_inputs,
        resolved_data_inputs,
        skip_scripts,
        shared,
        cx,
        None,
    )
}

/// A report, when requested, only receives the reason for a refusal.
#[allow(clippy::too_many_arguments)]
fn validate_parsed(
    tx: Transaction,
    original_bytes: &[u8],
    group_elements: Option<&[[u8; 33]]>,
    resolved_inputs: Vec<ErgoBox>,
    resolved_data_inputs: Vec<ErgoBox>,
    skip_scripts: bool,
    shared: &SharedBoxValues,
    cx: &mut TxValidationCtx<'_>,
    report: Option<&mut diagnosis::ScriptReport>,
) -> Result<CheckedTransaction, ValidationError> {
    // Callers without pre-collected group elements (single-tx validation, the
    // sequential block path, tests): re-collect the points from `original_bytes`
    // here. The production block validator skips this re-parse — it already
    // collected the points at the one authoritative deserialize.
    //
    // This re-parse is NOT the acceptance decision for `tx`: the caller's parse
    // that produced `tx` already ran the box-script gates under its own
    // `VersionContext` scope (the block reader's wire-derived one, or the
    // mempool's tip-activated one). It therefore runs under the reader's default
    // context — re-gating here at the block's activated version would reject a
    // pre-6.0 block's transaction the reference parses under its default
    // context (see `check_tree_version_supported`). Only a transaction of a 6.0
    // block that does not read there is read under that block's own version:
    // some stored constants exist from script version 3 only.
    let collected;
    let group_elements = match group_elements {
        Some(points) => points,
        None => {
            let collect = |mut r: VlqReader<'_>| {
                read_transaction(&mut r)
                    .map(|_| r.take_group_elements())
                    .map_err(|e| ValidationError::Deserialization(e.to_string()))
            };
            let block_version = cx.ctx.pre_header_version;
            collected = collect(VlqReader::new(original_bytes)).or_else(|error| {
                if (block_version as i8) < INTERPRETER_60_BLOCK_VERSION as i8 {
                    return Err(error);
                }
                collect(
                    VlqReader::new(original_bytes).with_activated_script_version(block_version - 1),
                )
            })?;
            &collected
        }
    };

    // Verify resolved inputs match transaction
    verify_resolved_inputs_match(&tx, &resolved_inputs)?;
    verify_resolved_data_inputs_match(&tx, &resolved_data_inputs)?;

    // The reference has no received-bytes equality rule. Its block section
    // root commits to parsed transaction IDs and proof hashes, not raw tx bytes.
    // https://github.com/ergoplatform/ergo/blob/v6.0.7/ergo-core/src/main/scala/org/ergoplatform/modifiers/history/BlockTransactions.scala#L49-L68

    if !skip_scripts {
        cx.params.require_transaction_parameters()?;
    }

    // Structural
    structural::validate_structural(&tx, cx.params)?;

    // Group elements on-curve (Scala curve-checks them at deserialize).
    ge::validate_group_elements(group_elements)?;

    // Rule 108 (txPositiveAssets) — before the per-output 112/124 loop.
    monetary::check_positive_assets(&tx)?;
    // Rule 110 (txDataInputsUnique), in Scala's position.
    if cx.params.is_rule_active(110) {
        data_inputs::validate_data_inputs_unique(&tx, cx.ctx.height)?;
    }
    // Per-output height constraints (Scala rules 112 + 124)
    heights::validate_output_heights(&tx, cx.ctx)?;
    if cx.params.is_rule_active(124) {
        heights::validate_monotonic_heights(&tx, &resolved_inputs, cx.ctx.block_version())?;
    }
    // Rule 126, the last of the per-output rules. Like every transaction rule
    // of the reference, it is not applied below the checkpoint.
    if !skip_scripts {
        stored_outputs::validate_stored_outputs(&tx, cx.ctx.height, cx.params)?;
    }

    // Monetary
    monetary::validate_monetary(&tx, &resolved_inputs)?;
    if cx.params.is_rule_active(125) {
        rent_outputs::validate_rent_output_indices(&tx, cx.ctx.height)?;
    }

    // Compute bytes_to_sign + tx_id once. Always needed (tx_id is stored
    // on CheckedTransaction for state apply, regardless of script
    // skipping). Below the checkpoint we still derive tx_id the same way
    // so AVL/UTXO mutations land at identical box_ids — the per-block
    // state-root verification depends on it.
    let message = bytes_to_sign(&tx)
        .map_err(|e| ValidationError::Deserialization(format!("bytes_to_sign: {e}")))?;
    let tx_id = *blake2b256(&message).as_bytes();

    if !skip_scripts {
        // Transaction init cost — only meaningful when scripts run.
        // Skipping init_cost below the checkpoint matches Scala: cost
        // accounting is paired with script evaluation; both are off
        // when scripts are skipped.
        let init_cost = script::compute_tx_init_cost(&tx, &resolved_inputs, cx.params);
        let init_jit = JitCost::from_block_cost(init_cost)
            .map_err(|e| ValidationError::JitCostOverflow(e.to_string()))?;
        cx.cost.add(init_jit).map_err(|e| match e {
            ergo_primitives::cost::CostError::LimitExceeded { current, limit } => {
                ValidationError::CostExceeded { current, limit }
            }
            ergo_primitives::cost::CostError::Overflow(je) => {
                ValidationError::JitCostOverflow(je.to_string())
            }
        })?;

        script::validate_scripts_at_index(
            &tx,
            &resolved_inputs,
            &resolved_data_inputs,
            &message,
            shared,
            cx,
            None,
            report,
        )?;
    }

    // EIP-27 re-emission burning (Scala `verifyReemissionSpending`, run inside
    // `validateStateful` after `verifyInput`). Network-constant rule carried on
    // `cx.rules`; a no-op when not supplied (testnet / no EIP-27). Runs even
    // when scripts are skipped below the checkpoint — it is a stateful
    // token/monetary rule, not script evaluation.
    if let Some(rules) = cx
        .rules
        .reemission
        .filter(|_| cx.params.is_rule_active(123))
    {
        verify_reemission_spending(&tx, &resolved_inputs, cx.ctx.height, rules)?;
    }

    Ok(CheckedTransaction {
        transaction: tx,
        resolved_inputs,
        resolved_data_inputs,
        tx_id,
    })
}

/// Returns the parsed transaction and every group element seen during the parse
/// (collected on the reader's sideband), so the caller can curve-check them —
/// matching Scala's deserialize-time `GroupElementSerializer.parse`.
///
/// `activated_script_version` scopes the box-script version gate exactly as
/// Scala's transaction-level parse does (`ErgoMemPool.scala:259`,
/// `ErgoNodeViewSynchronizer.scala:778`: `VersionContext.withVersions(activated,
/// activated)`): this entry point is the single-transaction (mempool / API)
/// path, whose activated version is the tip's.
fn deserialize_transaction(
    tx_bytes: &[u8],
    activated_script_version: u8,
) -> Result<(Transaction, Vec<[u8; 33]>), ValidationError> {
    let mut r = VlqReader::new(tx_bytes).with_activated_script_version(activated_script_version);
    let tx =
        read_transaction(&mut r).map_err(|e| ValidationError::Deserialization(e.to_string()))?;
    if !r.is_empty() {
        return Err(ValidationError::Deserialization(format!(
            "{} trailing bytes after transaction",
            r.remaining(),
        )));
    }
    Ok((tx, r.take_group_elements()))
}

fn resolve_inputs(tx: &Transaction, utxo: &dyn UtxoView) -> Result<Vec<ErgoBox>, ValidationError> {
    tx.inputs
        .iter()
        .map(|input| {
            utxo.get_box(&input.box_id)
                .ok_or_else(|| ValidationError::InputBoxNotFound {
                    box_id: hex::encode(input.box_id.as_bytes()),
                })
        })
        .collect()
}

fn resolve_data_inputs(
    tx: &Transaction,
    utxo: &dyn UtxoView,
) -> Result<Vec<ErgoBox>, ValidationError> {
    tx.data_inputs
        .iter()
        .map(|di| {
            utxo.get_box(&di.box_id)
                .ok_or_else(|| ValidationError::DataInputBoxNotFound {
                    box_id: hex::encode(di.box_id.as_bytes()),
                })
        })
        .collect()
}

fn verify_resolved_inputs_match(
    tx: &Transaction,
    resolved: &[ErgoBox],
) -> Result<(), ValidationError> {
    if tx.inputs.len() != resolved.len() {
        return Err(ValidationError::ResolvedInputsMismatch {
            expected: tx.inputs.len(),
            got: resolved.len(),
        });
    }
    for (i, (input, b)) in tx.inputs.iter().zip(resolved).enumerate() {
        let box_id = b.box_id().map_err(|e| ValidationError::ScriptError {
            index: i,
            reason: format!("box_id computation failed: {e}"),
        })?;
        if input.box_id != box_id {
            return Err(ValidationError::ResolvedInputIdMismatch {
                index: i,
                expected: hex::encode(input.box_id.as_bytes()),
            });
        }
    }
    Ok(())
}

/// The reference refuses a data box with another id when it builds the script
/// context (`ErgoLikeContext` requires that the data boxes correspond to the
/// data inputs).
fn verify_resolved_data_inputs_match(
    tx: &Transaction,
    resolved: &[ErgoBox],
) -> Result<(), ValidationError> {
    if tx.data_inputs.len() != resolved.len() {
        return Err(ValidationError::ResolvedDataInputsMismatch {
            expected: tx.data_inputs.len(),
            got: resolved.len(),
        });
    }
    for (i, (di, b)) in tx.data_inputs.iter().zip(resolved).enumerate() {
        let box_id = b.box_id().map_err(|e| ValidationError::ScriptError {
            index: i,
            reason: format!("box_id computation failed: {e}"),
        })?;
        if di.box_id != box_id {
            return Err(ValidationError::ResolvedDataInputIdMismatch {
                index: i,
                expected: hex::encode(di.box_id.as_bytes()),
            });
        }
    }
    Ok(())
}
