//! The inputs of one transaction, one at a time, for a diagnosis.
//!
//! Validation stops at the first input that fails. This evaluates any input
//! on its own, in the context validation gives it and with the functions
//! validation calls. Nothing here takes part in accepting a transaction.

use ergo_primitives::cost::{CostAccumulator, JitCost};
use ergo_primitives::digest::{blake2b256, ModifierId};
use ergo_ser::ergo_box::ErgoBox;
use ergo_ser::header::Header;
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{AvlTreeData, SigmaBoolean, SigmaValue};
use ergo_ser::transaction::Transaction;
use ergo_sigma::crypto_cost::estimate_crypto_cost;
use ergo_sigma::evaluator::explain::{explain_script, ExplainLimits, Explanation, NotExplained};
use ergo_sigma::evaluator::{EvalBox, EvalError, EvalHeader, ReductionContext};
use ergo_sigma::reduce::{
    reduce_ergo_tree_with_context_and_cost, verify_spending_proof_with_context_and_cost,
    VerifySpendingError,
};

use super::storage_rent_check::{
    check_storage_rent, is_storage_rent_eligible, StorageRentCheck, STORAGE_CONTRACT_COST,
    STORAGE_INDEX_VAR_ID,
};
use super::{candidate_to_eval_box, classify_verify_error, ergo_box_to_eval_box};
use crate::context::{ProtocolParams, TransactionContext};
use crate::error::ValidationError;

type Extension = indexmap::IndexMap<u8, (SigmaType, SigmaValue)>;

/// What one input came to.
#[derive(Debug)]
pub enum InputOutcome {
    /// The script and its proof are right.
    Verified,
    /// The box is old enough to pay storage rent, and the transaction pays it.
    RentPaid,
    /// The input claims storage rent, and the output it names is not right.
    RentRefused,
    /// The script reduced to false.
    ScriptFalse,
    /// The script left a proposition to prove, and there is no proof.
    ProofMissing(SigmaBoolean),
    /// The proof does not prove the proposition the script left.
    ProofWrong(SigmaBoolean),
    /// The script failed, or a limit ended it.
    Failed {
        /// The error validation gives.
        error: ValidationError,
        /// The interpreter's own words, if the script failed.
        script: Option<String>,
    },
}

/// Whether input `index`, which spends `held`, asks for storage rent instead of
/// a proof.
fn claims_rent(
    tx: &Transaction,
    index: usize,
    held: &ErgoBox,
    ctx: &TransactionContext,
    params: &ProtocolParams,
) -> bool {
    let proof = &tx.inputs[index].spending_proof;
    is_storage_rent_eligible(
        ctx.height.saturating_sub(held.candidate.creation_height),
        params.storage_period,
        proof.proof.is_empty(),
        proof.extension().values.contains_key(&STORAGE_INDEX_VAR_ID),
    )
}

/// Whether validation accepts input `index` for the storage rent it pays. If it
/// names no output, validation runs the script of the box instead.
pub fn pays_rent(
    tx: &Transaction,
    index: usize,
    held: &ErgoBox,
    ctx: &TransactionContext,
    params: &ProtocolParams,
) -> bool {
    let extension = tx.inputs[index].spending_proof.extension();
    claims_rent(tx, index, held, ctx, params)
        && matches!(
            check_storage_rent(held, extension, tx, ctx.height, params),
            StorageRentCheck::Accepted
        )
}

/// What is known of an input's proof before its script is looked at.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Proof {
    /// To be checked.
    Check,
    /// There is none yet, so what the script leaves to prove is the answer.
    Absent,
    /// Validation checked it, and refused.
    Refused,
}

/// The evaluation contexts of the inputs of one transaction, built once.
pub struct EachInput<'a> {
    tx: &'a Transaction,
    resolved: &'a [ErgoBox],
    ctx: &'a TransactionContext,
    params: &'a ProtocolParams,
    message: &'a [u8],
    headers: Vec<EvalHeader>,
    inputs: Vec<EvalBox>,
    outputs: Vec<EvalBox>,
    data_inputs: Vec<EvalBox>,
    extensions: Vec<Extension>,
}

impl<'a> EachInput<'a> {
    /// `resolved` and `data` hold the boxes of all inputs and data inputs in
    /// order; `message` is what the proofs sign.
    pub fn new(
        tx: &'a Transaction,
        message: &'a [u8],
        resolved: &'a [ErgoBox],
        data: &[ErgoBox],
        ctx: &'a TransactionContext,
        params: &'a ProtocolParams,
        last_headers: &[Header],
    ) -> Result<Self, ValidationError> {
        let headers = last_headers
            .iter()
            .map(|header| {
                let (_, id) = ergo_ser::header::serialize_header(header)
                    .map_err(|e| ValidationError::Deserialization(e.to_string()))?;
                Ok(EvalHeader::from_header(header, *id.as_bytes()))
            })
            .collect::<Result<_, ValidationError>>()?;
        let boxes = |boxes: &[ErgoBox]| -> Result<Vec<EvalBox>, ValidationError> {
            boxes
                .iter()
                .enumerate()
                .map(|(i, b)| ergo_box_to_eval_box(b, i))
                .collect()
        };
        let tx_id = ModifierId::from_bytes(*blake2b256(message).as_bytes());
        let outputs = tx
            .output_candidates
            .iter()
            .enumerate()
            .map(|(i, c)| candidate_to_eval_box(c, &tx_id, i as u16))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            tx,
            resolved,
            ctx,
            params,
            message,
            headers,
            inputs: boxes(resolved)?,
            outputs,
            data_inputs: boxes(data)?,
            extensions: tx
                .inputs
                .iter()
                .map(|i| i.spending_proof.extension().values.clone())
                .collect(),
        })
    }

    fn context(&self, index: usize) -> ReductionContext<'_> {
        let held = &self.resolved[index].candidate;
        ReductionContext {
            validation_settings: self.params.validation_settings.clone(),
            height: self.ctx.height,
            self_box: Some(&self.inputs[index]),
            self_creation_height: held.creation_height,
            outputs: &self.outputs,
            inputs: &self.inputs,
            data_inputs: &self.data_inputs,
            miner_pubkey: self.ctx.miner_pubkey,
            pre_header_timestamp: self.ctx.pre_header_timestamp,
            pre_header_version: self.ctx.pre_header_version,
            pre_header_parent_id: self.ctx.pre_header_parent_id,
            pre_header_n_bits: self.ctx.pre_header_n_bits,
            pre_header_votes: self.ctx.pre_header_votes,
            extension: self.extensions[index].clone(),
            input_extensions: &self.extensions,
            last_headers: &self.headers,
            last_block_utxo_root: self.headers.first().map(|h| AvlTreeData {
                digest: h.state_root.to_vec(),
                insert_allowed: true,
                update_allowed: true,
                remove_allowed: true,
                key_length: 32,
                value_length_opt: None,
            }),
            activated_script_version: self.ctx.activated_script_version,
            ergo_tree_version: held.ergo_tree().version,
        }
    }

    /// Evaluate input `index`; returns also the block cost validation counts
    /// for it. Without `check_proof` the script is reduced and what it leaves
    /// to prove is reported as [`InputOutcome::ProofMissing`].
    pub fn check(
        &self,
        index: usize,
        check_proof: bool,
        cost: &mut CostAccumulator,
    ) -> (InputOutcome, u64) {
        let proof = if check_proof {
            Proof::Check
        } else {
            Proof::Absent
        };
        let before = cost.total_block_cost();
        let mut counted = None;
        let outcome = self.outcome(index, proof, cost, &mut counted);
        let counted = counted.unwrap_or_else(|| cost.total_block_cost());
        (outcome, counted.saturating_sub(before))
    }

    /// What input `index` came to, given that validation refused its script or
    /// proof: the script is reduced once more for what it leaves to prove, and
    /// the proof is not checked a second time.
    pub fn refusal(&self, index: usize, cost: &mut CostAccumulator) -> InputOutcome {
        self.outcome(index, Proof::Refused, cost, &mut None)
    }

    /// `counted` is set where work follows that validation does not do.
    fn outcome(
        &self,
        index: usize,
        state: Proof,
        cost: &mut CostAccumulator,
        counted: &mut Option<u64>,
    ) -> InputOutcome {
        let resolved = &self.resolved[index];
        let proof = &self.tx.inputs[index].spending_proof;
        if claims_rent(self.tx, index, resolved, self.ctx, self.params) {
            let rent = check_storage_rent(
                resolved,
                proof.extension(),
                self.tx,
                self.ctx.height,
                self.params,
            );
            match rent {
                StorageRentCheck::Accepted => {
                    let charged = JitCost::from_block_cost(STORAGE_CONTRACT_COST)
                        .map_err(|e| ValidationError::JitCostOverflow(e.to_string()))
                        .and_then(|c| {
                            cost.add(c)
                                .map_err(|e| VerifySpendingError::Eval(e.into()))
                                .map_err(|e| classify_verify_error(e, index))
                        });
                    return match charged {
                        Ok(()) => InputOutcome::RentPaid,
                        Err(error) => InputOutcome::Failed {
                            error,
                            script: None,
                        },
                    };
                }
                StorageRentCheck::Rejected => return InputOutcome::RentRefused,
                StorageRentCheck::ScriptFallback => {}
            }
        }
        let context = self.context(index);
        let tree = resolved.candidate.ergo_tree();
        let failed = |error: VerifySpendingError| {
            let script = match &error {
                VerifySpendingError::Eval(error) => Some(error.to_string()),
                _ => None,
            };
            InputOutcome::Failed {
                error: classify_verify_error(error, index),
                script,
            }
        };
        let mut bad_proof = None;
        if state == Proof::Check {
            match verify_spending_proof_with_context_and_cost(
                tree,
                &proof.proof,
                self.message,
                &context,
                cost,
            ) {
                Ok(true) => return InputOutcome::Verified,
                Ok(false) => {}
                // The script itself was fine; what it leaves to prove follows.
                Err(error @ VerifySpendingError::Verification(_)) => bad_proof = Some(error),
                Err(error) => return failed(error),
            }
            *counted = Some(cost.total_block_cost());
        }
        let start = cost.total_block_cost();
        let mut reduced = reduce_ergo_tree_with_context_and_cost(tree, &context, cost);
        let failed_to_run = matches!(
            reduced,
            Err(VerifySpendingError::Eval(EvalError::RuntimeException(_)))
        );
        if failed_to_run && state == Proof::Absent {
            // A script that validation accepts without running it, because a
            // later version replaced a rule it breaks, cannot be reduced. No
            // proof matters for it, so an empty one shows the acceptance.
            let tried = cost.total_block_cost();
            let verified = verify_spending_proof_with_context_and_cost(
                tree,
                &[],
                self.message,
                &context,
                cost,
            );
            match verified {
                Ok(true) => {
                    let used = cost.total_block_cost().saturating_sub(tried);
                    *counted = Some(start.saturating_add(used));
                    return InputOutcome::Verified;
                }
                Ok(false) => {}
                // A limit here leaves open whether the script is accepted.
                Err(error) => reduced = Err(error),
            }
        }
        if let (Ok(left), Proof::Absent) = (&reduced, state) {
            // What checking the proof will cost.
            let proof = JitCost::from_jit_block_aligned(estimate_crypto_cost(left));
            if let Err(error) = cost.add(proof) {
                return failed(VerifySpendingError::Eval(error.into()));
            }
        }
        match reduced {
            Ok(SigmaBoolean::TrivialProp(true)) if state == Proof::Absent => InputOutcome::Verified,
            Ok(SigmaBoolean::TrivialProp(false)) => InputOutcome::ScriptFalse,
            Ok(left) if proof.proof.is_empty() || state == Proof::Absent => {
                InputOutcome::ProofMissing(left)
            }
            Ok(left) => match bad_proof.map(|e| classify_verify_error(e, index)) {
                Some(error @ ValidationError::ScriptPolicy { .. }) => InputOutcome::Failed {
                    error,
                    script: None,
                },
                _ => InputOutcome::ProofWrong(left),
            },
            Err(error) => failed(error),
        }
    }

    /// Name the conditions behind `outcome`, which [`Self::check`] gave for
    /// input `index`.
    pub fn explain(
        &self,
        index: usize,
        outcome: &InputOutcome,
        cost: &mut CostAccumulator,
        limits: ExplainLimits,
    ) -> Result<Explanation, NotExplained> {
        const FALSE: SigmaBoolean = SigmaBoolean::TrivialProp(false);
        let real = match outcome {
            InputOutcome::ScriptFalse => Ok(&FALSE),
            InputOutcome::ProofMissing(left) | InputOutcome::ProofWrong(left) => Ok(left),
            InputOutcome::Failed {
                script: Some(error),
                ..
            } => Err(error.as_str()),
            _ => return Err(NotExplained::NothingFound),
        };
        let tree = self.resolved[index].candidate.ergo_tree();
        explain_script(tree, &self.context(index), real, cost, limits)
    }
}
