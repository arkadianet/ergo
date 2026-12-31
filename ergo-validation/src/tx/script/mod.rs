//! Script validation: ErgoTree evaluation + spending proof verification.
//!
//! ## JIT cost model
//!
//! Per-opcode cost accumulation matching Scala's sigmastate-interpreter JIT model.
//! Transaction init cost (interpreterInitCost + per-input/output/data-input +
//! tokenAccessCost) is computed here and added to the caller's CostAccumulator.
//! Per-opcode and crypto verification costs are accumulated inside the evaluator.
//!
//! ## Interpreter coverage
//!
//! Covers every opcode observed on mainnet by the validator's recent-block
//! corpus (heights 1.76M+), including GetVar (0xE3), DeserializeContext
//! (0xD4), FuncValue/FuncApply, and collection lambdas (Fold, Map, Filter,
//! ForAll, Exists). Authoritative coverage signal lives in
//! `tests/recent_block_validation.rs` rather than this comment.
//!
//! - [`cost`] — the JIT init-cost formula (`compute_tx_init_cost*`) and its
//!   token-counting helpers.
//! - [`storage_rent_check`] — the storage-rent eligibility predicate and
//!   `checkExpiredBox` port. Named `storage_rent_check.rs`, not
//!   `storage_rent.rs`, since the crate already has a top-level
//!   `src/storage_rent.rs` for the (different) fee-computation concern.
//! - [`eval_box`] — `ErgoBox`/`ErgoBoxCandidate` → evaluator `EvalBox`
//!   conversion.
//!
//! [`validate_scripts`]'s per-input loop body stays as one function
//! deliberately: it mirrors Scala's `ErgoInterpreter.verify` fallback
//! structure (storage-rent short-circuit, then normal script
//! verification) end to end.

mod cost;
pub(crate) mod each_input;
mod eval_box;
mod storage_rent_check;

pub use cost::{compute_tx_init_cost, compute_tx_init_cost_with_costs, INTERPRETER_INIT_COST};

// Re-exported at the exact path the lib.rs `test_helpers` shim already
// calls (`crate::tx::script::ergo_box_to_eval_box` /
// `crate::tx::script::candidate_to_eval_box`), so moving these functions
// out to eval_box.rs doesn't require touching that call site.
pub(crate) use eval_box::{candidate_to_eval_box, ergo_box_to_eval_box};

use super::diagnosis::ScriptReport;
use each_input::InputOutcome;
use ergo_primitives::digest::{blake2b256, ModifierId};
use ergo_ser::ergo_box::ErgoBox;
use ergo_ser::transaction::Transaction;
use ergo_sigma::evaluator::{EvalBox, EvalError, EvalHeader, ReductionContext};
use ergo_sigma::reduce::{verify_spending_proof_with_refusal, VerifySpendingError};
use ergo_sigma::verify::SigmaVerifyError;

use crate::block::SharedBoxValues;
use crate::error::ValidationError;
use crate::tx::TxValidationCtx;
pub use storage_rent_check::STORAGE_CONTRACT_COST;
use storage_rent_check::{
    check_storage_rent, is_storage_rent_eligible, StorageRentCheck, STORAGE_INDEX_VAR_ID,
};

/// Map a `VerifySpendingError` from the script evaluator onto the
/// validation envelope, preserving JitCost arithmetic overflow as a
/// distinct category (`ValidationError::JitCostOverflow`) so it does
/// not get hidden inside the generic `ScriptError` bucket.
///
/// `EvalError::CostExceeded` (the honest cost-limit-hit path) still
/// surfaces as `ScriptError`, matching the pre-existing classifier.
/// Only `EvalError::JitCostOverflow` — the typed surfacing of a
/// `JitCostError` from `ergo_primitives::cost` — gets the structured
/// route. See `EvalError::JitCostOverflow` doc for the unreachability
/// argument from honest mainnet input.
///
/// A local script policy limit (`EvalError::SigmaTreeDepthPolicy`,
/// `EvalError::EvalDepthPolicy`, `EvalError::AvlProofHeightPolicy`,
/// `EvalError::TypeSizePolicy`, `EvalError::WorkPolicy`,
/// `EvalError::MemoryPolicy`, `SigmaVerifyError::ProofLengthPolicy`) maps to
/// `ValidationError::ScriptPolicy`, so callers can tell a policy decline from
/// an invalid script.
pub(crate) fn classify_verify_error(
    err: VerifySpendingError,
    input_index: usize,
) -> ValidationError {
    match err {
        VerifySpendingError::Eval(EvalError::JitCostOverflow(je)) => {
            ValidationError::JitCostOverflow(je.to_string())
        }
        VerifySpendingError::Eval(
            policy @ (EvalError::SigmaTreeDepthPolicy { .. }
            | EvalError::EvalDepthPolicy { .. }
            | EvalError::AvlProofHeightPolicy { .. }
            | EvalError::TypeSizePolicy { .. }
            | EvalError::WorkPolicy { .. }
            | EvalError::MemoryPolicy { .. }),
        ) => ValidationError::ScriptPolicy {
            index: input_index,
            reason: policy.to_string(),
        },
        VerifySpendingError::Verification(policy @ SigmaVerifyError::ProofLengthPolicy { .. }) => {
            ValidationError::ScriptPolicy {
                index: input_index,
                reason: policy.to_string(),
            }
        }
        other => ValidationError::ScriptError {
            index: input_index,
            reason: other.to_string(),
        },
    }
}

/// Run script validation across every input of `tx`. Each input's
/// `ErgoTree` is reduced (with full evaluator access to the supplied
/// context, last headers, and resolved boxes), then the per-input
/// spending proof is verified against `message` (= `bytes_to_sign(tx)`).
/// Per-opcode and crypto verification costs accumulate into `cost`;
/// the caller is responsible for the transaction-init cost. `shared` holds the
/// box values this transaction shares with others of its block.
pub(crate) fn validate_scripts(
    tx: &Transaction,
    resolved_inputs: &[ErgoBox],
    resolved_data_inputs: &[ErgoBox],
    message: &[u8],
    shared: &SharedBoxValues,
    cx: &mut TxValidationCtx<'_>,
) -> Result<(), ValidationError> {
    validate_scripts_at_index(
        tx,
        resolved_inputs,
        resolved_data_inputs,
        message,
        shared,
        cx,
        None,
        None,
    )
}

/// Run the production script path for all inputs or one oracle-selected input.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_scripts_at_index(
    tx: &Transaction,
    resolved_inputs: &[ErgoBox],
    resolved_data_inputs: &[ErgoBox],
    message: &[u8],
    shared: &SharedBoxValues,
    cx: &mut TxValidationCtx<'_>,
    only: Option<(usize, &ergo_ser::ergo_tree::ErgoTree)>,
    mut report: Option<&mut ScriptReport>,
) -> Result<(), ValidationError> {
    // A context header's id is the hash of the node codec's bytes. sigma-state
    // builds it with `Header.toSigma`, whose `CHeader` has no received bytes
    // and no unparsed bytes, so its id hashes the script codec's bytes. The
    // two differ only for a v1 header with `d = 0` (one `0x00` byte here, an
    // empty field there), which a valid proof of work practically never has,
    // and for a header that carries unparsed bytes.
    // https://github.com/ergoplatform/ergo/blob/v6.0.7/ergo-core/src/main/scala/org/ergoplatform/modifiers/history/header/Header.scala#L158-L175
    let eval_headers: Vec<EvalHeader> = cx
        .last_headers
        .iter()
        .map(|h| {
            let (_, hid) = ergo_ser::header::serialize_header(h).map_err(|e| {
                ValidationError::Deserialization(format!("last_headers serialize: {e}"))
            })?;
            Ok(EvalHeader::from_header(h, *hid.as_bytes()))
        })
        .collect::<Result<Vec<_>, ValidationError>>()?;

    let tx_id = ModifierId::from_bytes(*blake2b256(message).as_bytes());

    let mut eval_inputs: Vec<EvalBox> = resolved_inputs
        .iter()
        .enumerate()
        .map(|(i, b)| ergo_box_to_eval_box(b, i))
        .collect::<Result<_, _>>()?;

    let mut eval_outputs: Vec<EvalBox> = tx
        .output_candidates
        .iter()
        .enumerate()
        .map(|(i, c)| candidate_to_eval_box(c, &tx_id, i as u16))
        .collect::<Result<_, _>>()?;

    let mut eval_data_inputs: Vec<EvalBox> = resolved_data_inputs
        .iter()
        .enumerate()
        .map(|(i, b)| ergo_box_to_eval_box(b, i))
        .collect::<Result<_, _>>()?;

    for boxes in [&mut eval_inputs, &mut eval_outputs, &mut eval_data_inputs] {
        shared.install(boxes);
    }

    // Per-input extensions, indexed by input position. Built once
    // before the per-input loop so each input's eval can resolve
    // `CONTEXT.getVarFromInput[T](otherIndex, varId)` without
    // reaching back into `tx.inputs`. Empty BTreeMap for an input
    // whose spending proof has no extension entries.
    let input_extensions: Vec<
        indexmap::IndexMap<
            u8,
            (
                ergo_ser::sigma_type::SigmaType,
                ergo_ser::sigma_value::SigmaValue,
            ),
        >,
    > = tx
        .inputs
        .iter()
        .map(|i| i.spending_proof.extension().values.clone())
        .collect();
    for (i, (input, resolved)) in tx.inputs.iter().zip(resolved_inputs).enumerate() {
        if only.is_some_and(|(index, _)| index != i) {
            continue;
        }
        #[cfg(feature = "cost-trace")]
        ergo_sigma::cost_trace::record(format!("InputStart:{i}"), 0, cx.cost.total().value());
        // Storage rent path: if the box is old enough, proof is empty,
        // and context extension contains the output index variable,
        // check storage rent rules instead of script verification.
        // Matches Scala ErgoInterpreter.verify(): only an unreadable
        // output index falls back to script verification.
        let box_age = cx
            .ctx
            .height
            .saturating_sub(resolved.candidate.creation_height);
        let proof_empty = input.spending_proof.proof.is_empty();
        let has_storage_var = input
            .spending_proof
            .extension()
            .values
            .contains_key(&STORAGE_INDEX_VAR_ID);

        if is_storage_rent_eligible(
            box_age,
            cx.params.storage_period,
            proof_empty,
            has_storage_var,
        ) {
            let rent = check_storage_rent(
                resolved,
                input.spending_proof.extension(),
                tx,
                cx.ctx.height,
                cx.params,
            );
            if rent == StorageRentCheck::Accepted {
                // Storage rent check passed — skip script/proof verification.
                // Convert the fixed block-unit charge to the JIT accumulator unit.
                cx.cost
                    .add(
                        ergo_primitives::cost::JitCost::from_block_cost(STORAGE_CONTRACT_COST)
                            .map_err(|e| ValidationError::JitCostOverflow(e.to_string()))?,
                    )
                    .map_err(|e| match e {
                        ergo_primitives::cost::CostError::LimitExceeded { current, limit } => {
                            ValidationError::CostExceeded { current, limit }
                        }
                        ergo_primitives::cost::CostError::Overflow(je) => {
                            ValidationError::JitCostOverflow(je.to_string())
                        }
                    })?;
                #[cfg(feature = "cost-trace")]
                {
                    ergo_sigma::cost_trace::record(
                        format!("Rent:{i}"),
                        STORAGE_CONTRACT_COST * 10,
                        cx.cost.total().value(),
                    );
                    ergo_sigma::cost_trace::record(
                        format!("InputEnd:{i}"),
                        0,
                        cx.cost.total().value(),
                    );
                }
                continue;
            }
            if rent == StorageRentCheck::Rejected {
                // `checkExpiredBox` returned false. Scala's `verify` yields
                // `Success((false, StorageContractCost))`, and `verifyInput`
                // fails `txScriptValidation` on it before the cost is added
                // or limit-checked, so nothing is charged here. The trace
                // still reports the input's own cost, as Scala's per-input
                // result does (`#0 => Success((false,50))`, #668).
                #[cfg(feature = "cost-trace")]
                ergo_sigma::cost_trace::record(
                    format!("RentRefused:{i}"),
                    STORAGE_CONTRACT_COST * 10,
                    cx.cost.total().value(),
                );
                if let Some(report) = report {
                    report.refused = Some(InputOutcome::RentRefused);
                }
                return Err(ValidationError::ProofFailed { index: i });
            }
            // `ScriptFallback`: Scala's `Try` threw, and
            // `.recoverWith { case _ => super.verify(...) }` runs normal
            // script verification below.
        }

        // Mainnet populates LastBlockUtxoRootHash from the previous state
        // digest via ErgoInterpreter.avlTreeFromDigest — digest from the
        // parent header (eval_headers[0]), AllOperationsAllowed flags,
        // keyLength = 32, no value-length constraint. See
        // ergo-master/ergo-wallet/…/ErgoInterpreter.scala:103.
        let last_block_utxo_root =
            eval_headers
                .first()
                .map(|h| ergo_ser::sigma_value::AvlTreeData {
                    digest: h.state_root.to_vec(),
                    insert_allowed: true,
                    update_allowed: true,
                    remove_allowed: true,
                    key_length: 32,
                    value_length_opt: None,
                });
        let ergo_tree = only.map_or_else(|| resolved.candidate.ergo_tree(), |(_, tree)| tree);

        let reduction_ctx = ReductionContext {
            validation_settings: cx.params.validation_settings.clone(),
            height: cx.ctx.height,
            self_box: Some(&eval_inputs[i]),
            self_creation_height: resolved.candidate.creation_height,
            outputs: &eval_outputs,
            inputs: &eval_inputs,
            data_inputs: &eval_data_inputs,
            miner_pubkey: cx.ctx.miner_pubkey,
            pre_header_timestamp: cx.ctx.pre_header_timestamp,
            pre_header_version: cx.ctx.pre_header_version,
            pre_header_parent_id: cx.ctx.pre_header_parent_id,
            pre_header_n_bits: cx.ctx.pre_header_n_bits,
            pre_header_votes: cx.ctx.pre_header_votes,
            extension: input.spending_proof.extension().values.clone(),
            input_extensions: &input_extensions,
            last_headers: &eval_headers,
            last_block_utxo_root,
            activated_script_version: cx.ctx.activated_script_version,
            // ErgoTree HEADER version (low 3 bits of the tree's header byte),
            // distinct from activatedScriptVersion. Scala keys
            // isV3OrLaterErgoTreeVersion on this for the v6 SHeader data
            // serialization gate.
            ergo_tree_version: ergo_tree.version,
        };

        let verified = verify_spending_proof_with_refusal(
            ergo_tree,
            &input.spending_proof.proof,
            message,
            &reduction_ctx,
            cx.cost,
            |left| {
                if let Some(report) = &mut report {
                    report.refused = Some(InputOutcome::refused(
                        left,
                        input.spending_proof.proof.is_empty(),
                    ));
                }
            },
        )
        .map_err(|e| {
            let script = match &e {
                VerifySpendingError::Eval(error) if report.is_some() => Some(error.to_string()),
                _ => None,
            };
            let error = classify_verify_error(e, i);
            if let (Some(report), ValidationError::ScriptError { index, reason }) =
                (&mut report, &error)
            {
                // A malformed proof follows a successful reduction. Keep its
                // proposition, and only record a script error if none exists.
                report.refused.get_or_insert_with(|| InputOutcome::Failed {
                    error: ValidationError::ScriptError {
                        index: *index,
                        reason: reason.clone(),
                    },
                    script,
                });
            }
            error
        })?;

        #[cfg(feature = "cost-trace")]
        ergo_sigma::cost_trace::record(format!("InputEnd:{i}"), 0, cx.cost.total().value());
        if !verified {
            return Err(ValidationError::ProofFailed { index: i });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::cost::JitCostError;

    // ----- helpers -----

    fn jit_overflow() -> JitCostError {
        JitCostError::Overflow {
            operation: "checked_add",
            value: i32::MAX as u64 + 1,
        }
    }

    // ----- error paths -----

    /// The reasons that stand for a limit are those the evaluator gives.
    #[test]
    fn the_memory_limit_is_told_from_other_limits() {
        for (error, memory) in [
            (EvalError::MemoryPolicy { max: 9 }, true),
            (EvalError::WorkPolicy { max: 9 }, false),
            (EvalError::TypeSizePolicy { size: 10, max: 9 }, false),
            (EvalError::EvalDepthPolicy { depth: 10, max: 9 }, false),
        ] {
            let error = classify_verify_error(VerifySpendingError::Eval(error), 3);
            assert!(matches!(error, ValidationError::ScriptPolicy { .. }));
            assert_eq!(error.is_memory_limit(), memory, "{error}");
        }
    }

    #[test]
    fn jit_cost_overflow_inside_eval_routes_to_typed_validation_variant() {
        // The load-bearing claim of the typed-error pass: a JitCost
        // arithmetic overflow that surfaces from the evaluator must
        // land in `ValidationError::JitCostOverflow`, NOT in the
        // generic `ScriptError` bucket. Pre-pass the boundary
        // collapsed both into ScriptError, hiding overflow under
        // script-failure telemetry.
        let je = jit_overflow();
        let envelope = VerifySpendingError::Eval(EvalError::JitCostOverflow(je));
        match classify_verify_error(envelope, 7) {
            ValidationError::JitCostOverflow(reason) => {
                assert!(
                    reason.contains("checked_add"),
                    "expected the typed JitCostError detail to survive the boundary, got {reason}"
                );
            }
            other => panic!("JitCost overflow must surface as JitCostOverflow, got {other:?}"),
        }
    }

    #[test]
    fn ordinary_cost_exceeded_inside_eval_still_routes_to_script_error() {
        // Negative-space pin: only JitCost overflow gets the typed
        // route; the honest "cost limit hit" case keeps the existing
        // ScriptError envelope so we don't change classification for
        // the common path.
        let envelope =
            VerifySpendingError::Eval(EvalError::CostExceeded("100 > 10 (JitCost units)".into()));
        match classify_verify_error(envelope, 3) {
            ValidationError::ScriptError { index, reason } => {
                assert_eq!(index, 3);
                assert!(reason.contains("100 > 10"), "reason was {reason}");
            }
            other => panic!("ordinary CostExceeded must stay ScriptError, got {other:?}"),
        }
        // The limit check of the evaluator, from its own error to the verdict.
        let limit = ergo_primitives::cost::CostError::LimitExceeded {
            current: 100,
            limit: 10,
        };
        let error = classify_verify_error(VerifySpendingError::Eval(EvalError::from(limit)), 3);
        assert!(error.is_cost_limit(), "{error}");
        let error = classify_verify_error(
            VerifySpendingError::Eval(EvalError::DepthLimitExceeded(99)),
            3,
        );
        assert!(!error.is_cost_limit(), "{error}");
    }

    #[test]
    fn non_eval_verify_error_routes_to_script_error() {
        // Reduction / verification-phase errors retain the legacy
        // ScriptError mapping. Only the Eval(JitCostOverflow) case is
        // promoted by this pass.
        let envelope = VerifySpendingError::Eval(EvalError::DepthLimitExceeded(99));
        assert!(matches!(
            classify_verify_error(envelope, 0),
            ValidationError::ScriptError { .. }
        ));
    }

    #[test]
    fn eval_depth_policy_routes_to_script_policy() {
        let envelope = VerifySpendingError::Eval(EvalError::EvalDepthPolicy {
            depth: 111,
            max: 110,
        });
        match classify_verify_error(envelope, 2) {
            ValidationError::ScriptPolicy { index, reason } => {
                assert_eq!(index, 2);
                assert!(
                    reason.contains(
                        "script evaluation depth 111 exceeds the local policy maximum 110"
                    ),
                    "reason was {reason}"
                );
            }
            other => panic!("EvalDepthPolicy must map to ScriptPolicy, got {other:?}"),
        }
    }

    #[test]
    fn sigma_tree_depth_policy_routes_to_script_policy() {
        // A local policy limit is not an invalid-script verdict: it gets its
        // own category so admission can decline without a penalty.
        let envelope = VerifySpendingError::Eval(EvalError::SigmaTreeDepthPolicy {
            depth: 111,
            max: 110,
        });
        match classify_verify_error(envelope, 5) {
            ValidationError::ScriptPolicy { index, reason } => {
                assert_eq!(index, 5);
                assert!(
                    reason.contains(
                        "SigmaBoolean tree depth 111 exceeds the local policy maximum 110"
                    ),
                    "reason was {reason}"
                );
            }
            other => panic!("SigmaTreeDepthPolicy must map to ScriptPolicy, got {other:?}"),
        }
    }

    #[test]
    fn work_and_memory_policy_map_to_script_policy() {
        for error in [
            EvalError::WorkPolicy { max: 1 },
            EvalError::MemoryPolicy { max: 1 },
        ] {
            let mapped = classify_verify_error(VerifySpendingError::Eval(error), 3);
            assert!(
                matches!(mapped, ValidationError::ScriptPolicy { index: 3, .. }),
                "{mapped:?}"
            );
        }
    }
}
