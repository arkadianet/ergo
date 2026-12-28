//! Production [`Validator`] bridging `ergo_validation::validate_transaction_parsed`.
//!
//! Owns nothing — purely a stateless adapter. Handed to
//! [`crate::admission::process`] alongside the tip context. Errors from
//! `ergo_validation::ValidationError` are mapped to our coarser
//! [`ValidationErr`] so the admission pipeline can route penalties
//! and observability uniformly.

use std::borrow::Cow;

use ergo_primitives::digest::{blake2b256, Digest32, ModifierId};
use ergo_primitives::reader::VlqReader;
use ergo_ser::block_transactions::{block_form_of_received, BlockFormError, BlockFormTransaction};
use ergo_ser::ergo_box::{ErgoBox, MAX_RELAY_DATALESS_ITEMS};
use ergo_ser::transaction::{bytes_to_sign, read_transaction, Transaction};
use ergo_validation::{
    is_relayable_output, validate_transaction_parsed_with_group_elements, LocalScriptPolicy,
    ScriptPolicyScope, TransactionContext, UtxoView, ValidationError,
};

use crate::admission::{PeekedStructure, PeekedTx, Validated, ValidationErr, Validator};

/// Canonical mainnet miner-fee ErgoTree bytes, defined once in
/// [`ergo_validation::fee`] and re-exported here so the historical
/// `ergo_mempool::validator::MAINNET_FEE_PROPOSITION_BYTES` path keeps
/// working. Used by the mempool admission gate AND by the §10.4 fee-stats
/// routes (`poolHistogram` / `getFee` / `waitTime`) to compute per-tx fee
/// without resolving inputs.
pub use ergo_validation::MAINNET_FEE_PROPOSITION_BYTES;

/// Test-only re-export for the harness at `tests/m7_mainnet_corpus.rs`.
#[doc(hidden)]
pub const MAINNET_FEE_PROPOSITION_BYTES_FOR_TEST: &[u8] = MAINNET_FEE_PROPOSITION_BYTES;

/// Script evaluation limits for transactions this pool admits.
///
/// Local policy, not consensus: block validation accepts transactions above
/// these limits. No parsed proposition is deeper than the reader bound, so a
/// script that builds a deeper one while it runs is declined; no AVL+ tree is
/// taller than the one height byte of its digest can say, so a script that
/// verifies a taller proof is declined too. That keeps such
/// transactions out of relay and out of locally assembled blocks.
pub const MEMPOOL_SCRIPT_POLICY: LocalScriptPolicy = LocalScriptPolicy::STANDARD;

/// The newest script version whose spends this node can check.
const NEWEST_KNOWN_SCRIPT_VERSION: u8 = 3;

/// Whether one of the `spent` boxes has a script of a version that the network
/// uses and this node does not know. Local policy, not consensus: a block may
/// spend such a box, as the rules for a soft fork ask, but this node cannot
/// judge the script, so its pool and its own blocks leave the transaction to
/// updated nodes.
pub fn spends_unknown_script_version(spent: &[ErgoBox], activated_script_version: u8) -> bool {
    // The version is a signed byte in the reference node.
    activated_script_version as i8 > NEWEST_KNOWN_SCRIPT_VERSION as i8
        && spent
            .iter()
            .any(|held| held.candidate.ergo_tree().version > NEWEST_KNOWN_SCRIPT_VERSION)
}

/// Default production validator. Resolves regular inputs against
/// `input_view` and data inputs against `data_input_view` (both the pool
/// overlay in admission), then delegates to `validate_transaction_parsed`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ErgoValidator;

/// `tx_bytes` in the form a block at this context would carry. The received
/// bytes are read under the activated script version, as Scala's mempool parse
/// is (`ErgoMemPool.scala:259`: `VersionContext.withVersions(scriptVersion,
/// scriptVersion)`), so a box script whose header version exceeds it is refused.
fn read_block_form(
    tx_bytes: &[u8],
    ctx: &TransactionContext,
) -> Result<BlockFormTransaction, ValidationErr> {
    block_form_of_received(
        tx_bytes,
        ctx.activated_script_version,
        ctx.pre_header_version,
    )
    .map_err(|error| match error {
        // A transaction that cannot be written has no id.
        BlockFormError::Received(_) | BlockFormError::Write(_) => ValidationErr::Deserialize,
        BlockFormError::ReadBack(_) | BlockFormError::Changed(_) => ValidationErr::SerializedForm,
    })
}

/// The transaction in `tx_bytes`, for its id and shape, read under the script
/// version validation reads it under. Not an acceptance decision, see
/// [`Validator::validate`].
fn read_to_peek(
    tx_bytes: &[u8],
    activated_script_version: u8,
) -> Result<Transaction, ValidationErr> {
    let mut r = VlqReader::new(tx_bytes).with_activated_script_version(activated_script_version);
    match read_transaction(&mut r) {
        Ok(tx) if r.is_empty() => Ok(tx),
        _ => Err(ValidationErr::Deserialize),
    }
}

impl Validator for ErgoValidator {
    fn block_form<'a>(
        &self,
        tx_bytes: &'a [u8],
        tx_context: &TransactionContext,
    ) -> Result<Cow<'a, [u8]>, ValidationErr> {
        let form = read_block_form(tx_bytes, tx_context)?;
        Ok(if form.bytes == tx_bytes {
            Cow::Borrowed(tx_bytes)
        } else {
            Cow::Owned(form.bytes)
        })
    }

    fn received_form_failure(
        &self,
        received: &[u8],
        input_view: &dyn UtxoView,
        data_input_view: &dyn UtxoView,
        cx: &mut ergo_validation::TxValidationCtx<'_>,
    ) -> Option<ValidationErr> {
        let mut r =
            VlqReader::new(received).with_activated_script_version(cx.ctx.activated_script_version);
        let Ok(tx) = read_transaction(&mut r) else {
            return Some(ValidationErr::Deserialize);
        };
        let bytes = &received[..received.len() - r.remaining()];
        let points = r.take_group_elements();
        validate_read(tx, bytes, &points, input_view, data_input_view, cx).err()
    }

    fn peek_fee(
        &self,
        tx_bytes: &[u8],
        activated_script_version: u8,
    ) -> Result<PeekedTx, ValidationErr> {
        // Deserialize only. No structural check, no input resolution,
        // no cost counter — just enough to read output values and
        // compute tx_id. Short-circuits below-min-fee txs before any
        // expensive validation.
        let tx = read_to_peek(tx_bytes, activated_script_version)?;

        // Fee sum uses saturating arithmetic. A parseable malicious
        // tx with multiple huge canonical fee outputs cannot panic
        // (debug) or wrap (release). On saturation the cheap gate
        // lets the tx through — full validation then rejects via
        // monetary/structural rules (ERG conservation over u64 is
        // impossible if a single output is u64::MAX). The gate's job
        // is only "reject clearly below-fee"; "weird values" belong
        // to real validation.
        let fee = tx
            .output_candidates
            .iter()
            .filter(|c| c.ergo_tree_bytes() == MAINNET_FEE_PROPOSITION_BYTES)
            .map(|c| c.value)
            .fold(0u64, |acc, v| acc.saturating_add(v));

        // tx_id = blake2b256(bytes_to_sign(tx)). Matches what
        // `validate_transaction_parsed` computes internally, so
        // the admission layer's debug_assert fires if they ever
        // disagree for the same bytes.
        let message = bytes_to_sign(&tx).map_err(|_| ValidationErr::Deserialize)?;
        let tx_id = Digest32::from_bytes(*blake2b256(&message).as_bytes());
        let contains_storage_rent_claim = tx.inputs.iter().any(|input| {
            input.spending_proof.proof.is_empty()
                && input.spending_proof.extension().values.contains_key(&127)
        });
        Ok(PeekedTx {
            tx_id,
            fee,
            contains_storage_rent_claim,
        })
    }

    fn peek_structure(
        &self,
        tx_bytes: &[u8],
        activated_script_version: u8,
    ) -> Result<PeekedStructure, ValidationErr> {
        // Deserialize only — same bounded parse as `peek_fee`, with the
        // trailing-byte check that mirrors ergo-validation. No input
        // resolution, no script eval, no cost counter.
        let tx = read_to_peek(tx_bytes, activated_script_version)?;

        // Fee: identical canonical-fee-output sum as `peek_fee`, saturating.
        let fee = tx
            .output_candidates
            .iter()
            .filter(|c| c.ergo_tree_bytes() == MAINNET_FEE_PROPOSITION_BYTES)
            .map(|c| c.value)
            .fold(0u64, |acc, v| acc.saturating_add(v));

        // tx_id = blake2b256(bytes_to_sign(tx)) — the same id `validate`
        // and `peek_fee` compute, so downstream box-id derivation matches.
        let message = bytes_to_sign(&tx).map_err(|_| ValidationErr::Deserialize)?;
        let tx_id_bytes = *blake2b256(&message).as_bytes();
        let tx_id = Digest32::from_bytes(tx_id_bytes);
        let tx_id_modifier: ModifierId = tx_id.into();

        // Input box-ids: declared spends, in order (same as `validate`).
        let input_box_ids: Vec<Digest32> = tx.inputs.iter().map(|i| i.box_id).collect();
        // Data-input box-ids, in order.
        let data_input_box_ids: Vec<Digest32> = tx.data_inputs.iter().map(|di| di.box_id).collect();

        // Output box-ids: derived from (tx_id, index) exactly as `validate`
        // materializes them — box_id = H(bytes(box)); a serialization error
        // on a parseable candidate is treated as a deserialize failure so
        // the structural peek only ever fails with `Deserialize`.
        let mut output_box_ids = Vec::with_capacity(tx.output_candidates.len());
        for (idx, candidate) in tx.output_candidates.iter().enumerate() {
            let ergo_box = ErgoBox {
                candidate: candidate.clone(),
                transaction_id: tx_id_modifier,
                index: idx as u16,
            };
            let id = ergo_box.box_id().map_err(|_| ValidationErr::Deserialize)?;
            output_box_ids.push(id);
        }

        Ok(PeekedStructure {
            tx_id,
            fee,
            input_box_ids,
            data_input_box_ids,
            output_box_ids,
        })
    }

    fn validate(
        &self,
        tx_bytes: &[u8],
        input_view: &dyn UtxoView,
        data_input_view: &dyn UtxoView,
        cx: &mut ergo_validation::TxValidationCtx<'_>,
    ) -> Result<Validated, ValidationErr> {
        // This read, not the `peek_*` prefilters, is the acceptance decision.
        // Admission passes the block form. A pooled transaction can stop being
        // in block form when the block version changes.
        let form = read_block_form(tx_bytes, cx.ctx)?;
        if form.bytes != tx_bytes {
            return Err(ValidationErr::SerializedForm);
        }
        validate_parsed(form, input_view, data_input_view, cx)
    }
}

/// [`Validator::validate`] of a transaction already read.
fn validate_parsed(
    form: BlockFormTransaction,
    input_view: &dyn UtxoView,
    data_input_view: &dyn UtxoView,
    cx: &mut ergo_validation::TxValidationCtx<'_>,
) -> Result<Validated, ValidationErr> {
    validate_read(
        form.transaction,
        &form.bytes,
        &form.group_elements,
        input_view,
        data_input_view,
        cx,
    )
}

/// Judge `tx`, read from `tx_bytes` with these group elements, by the
/// consensus rules and the pool's local policy.
fn validate_read(
    tx: Transaction,
    tx_bytes: &[u8],
    group_elements: &[[u8; 33]],
    input_view: &dyn UtxoView,
    data_input_view: &dyn UtxoView,
    cx: &mut ergo_validation::TxValidationCtx<'_>,
) -> Result<Validated, ValidationErr> {
    // Local policy, before anything is resolved.
    let mut dataless = tx.dataless_items();
    if dataless > MAX_RELAY_DATALESS_ITEMS {
        return Err(ValidationErr::ScriptPolicy);
    }

    // Resolve inputs against the pool overlay.
    let resolved_inputs = resolve_inputs(&tx, input_view)?;
    if spends_unknown_script_version(&resolved_inputs, cx.ctx.activated_script_version) {
        return Err(ValidationErr::ScriptPolicy);
    }
    // Scala #2555: only OUTPUTS are filtered. Reward distributions burn
    // input re-emission tokens and must still reach normal validation.
    // Emission transactions are assembled directly by miners, not relayed.
    if cx.rules.reemission.is_some_and(|rules| {
        tx.output_candidates.iter().any(|out| {
            out.tokens
                .iter()
                .any(|token| token.token_id.as_bytes() == &rules.reemission_token_id)
        })
    }) {
        return Err(ValidationErr::ReemissionPolicy);
    }

    // Resolve data inputs against committed UTXO only — never the
    // pool overlay; data inputs cannot reference pending state.
    let resolved_data_inputs = resolve_data_inputs(&tx, data_input_view)?;

    // The same with the boxes it reads.
    for held in resolved_inputs.iter().chain(&resolved_data_inputs) {
        dataless = dataless.saturating_add(held.candidate.dataless_items());
    }
    if dataless > MAX_RELAY_DATALESS_ITEMS {
        return Err(ValidationErr::ScriptPolicy);
    }

    // Delegate to the validation crate. Script evaluation runs here,
    // under the local script policy.
    let _policy = ScriptPolicyScope::local(MEMPOOL_SCRIPT_POLICY);
    let checked = validate_transaction_parsed_with_group_elements(
        tx.clone(),
        tx_bytes,
        group_elements,
        resolved_inputs.clone(),
        resolved_data_inputs,
        false, // scripts on
        cx,
    )
    .map_err(map_validation_error)?;

    // Fee: sum of output values whose proposition matches the
    // mainnet miner-fee ErgoTree. In Ergo, fees are paid AS an
    // output to the fee tree; total inputs == total outputs (ERG
    // conservation), so `inputs - outputs` is zero. Matches
    // Scala `ErgoMemPool`: filter outputs by ergoTree equality
    // against `feePropositionBytes`, sum values.
    let fee: u64 = tx
        .output_candidates
        .iter()
        .filter(|c| c.ergo_tree_bytes() == MAINNET_FEE_PROPOSITION_BYTES)
        .map(|c| c.value)
        .sum();

    // Materialize output boxes (tx_id + index). Collect box ids in
    // parallel. On any serialization error we treat it as a
    // structural failure — it shouldn't happen for a validated tx.
    let tx_id_bytes = *checked.tx_id();
    let tx_id_digest = Digest32::from_bytes(tx_id_bytes);
    // ErgoBox.transaction_id is a ModifierId newtype (post-2026-05-06);
    // Validated.tx_id is still Digest32 for cross-crate API stability.
    let tx_id_modifier: ModifierId = tx_id_digest.into();
    let mut output_boxes = Vec::with_capacity(tx.output_candidates.len());
    let mut output_ids = Vec::with_capacity(tx.output_candidates.len());
    for (idx, candidate) in tx.output_candidates.iter().enumerate() {
        let ergo_box = ErgoBox {
            candidate: candidate.clone(),
            transaction_id: tx_id_modifier,
            index: idx as u16,
        };
        let id = ergo_box.box_id().map_err(|_| ValidationErr::Structural)?;
        // Local policy, after the consensus rules.
        if !is_relayable_output(&ergo_box) {
            return Err(ValidationErr::OutputPolicy);
        }
        output_ids.push(id);
        output_boxes.push(ergo_box);
    }

    // Cross-check: tx_id we store must match blake2b256(bytes_to_sign)
    // so downstream box_id derivation is consistent. CheckedTransaction
    // already computed this; redo the hash as an assertion.
    let message = bytes_to_sign(&tx).map_err(|_| ValidationErr::Structural)?;
    debug_assert_eq!(*blake2b256(&message).as_bytes(), tx_id_bytes);

    let input_box_ids: Vec<Digest32> = tx.inputs.iter().map(|i| i.box_id).collect();

    Ok(Validated {
        tx_id: tx_id_digest,
        input_box_ids,
        output_box_ids: output_ids,
        outputs: output_boxes,
        fee,
        size_bytes: tx_bytes.len() as u32,
        consumed_cost: cx.cost.consumed(),
    })
}

fn resolve_inputs(tx: &Transaction, view: &dyn UtxoView) -> Result<Vec<ErgoBox>, ValidationErr> {
    tx.inputs
        .iter()
        .map(|input| {
            view.get_box(&input.box_id)
                .ok_or(ValidationErr::UnresolvedInput)
        })
        .collect()
}

fn resolve_data_inputs(
    tx: &Transaction,
    view: &dyn UtxoView,
) -> Result<Vec<ErgoBox>, ValidationErr> {
    tx.data_inputs
        .iter()
        .map(|di| {
            view.get_box(&di.box_id)
                .ok_or(ValidationErr::UnresolvedDataInput)
        })
        .collect()
}

fn map_validation_error(err: ValidationError) -> ValidationErr {
    use ValidationError as E;
    match err {
        E::Deserialization(_) => ValidationErr::Deserialize,
        E::NonCanonical => ValidationErr::NonCanonical,
        // Admission-fast-fail bucket. Mempool uses this to route
        // rejections that can be decided without script eval or UTXO
        // re-resolution. Includes per-output verifier failures
        // (dust 111, future 112, boxSize 120, propSize 121) that
        // Scala surfaces from `verifyOutput` — `scala_rejection_parity`
        // categorizes those as MONETARY because that bucket follows
        // Scala's verifier-path provenance, but for admission routing
        // they're all fast-fails alongside collection-level rules.
        E::NoInputs
        | E::NoOutputs
        | E::DuplicateInput { .. }
        | E::TooManyInputs { .. }
        | E::TooManyDataInputs { .. }
        | E::TooManyOutputs { .. }
        | E::OutputValueTooLow { .. }
        | E::OutputValueTooHigh { .. }
        | E::OutputSumTooHigh
        | E::TooManyTokens { .. }
        | E::BoxTooLarge { .. }
        | E::OutputRegisterNotSerializable { .. }
        | E::PropositionTooLarge { .. }
        | E::OutputFromFuture { .. }
        | E::OutputCreationHeightBelowInputs { .. }
        | E::DuplicateStorageRentOutput { .. }
        | E::DuplicateDataInputs { .. } => ValidationErr::Structural,
        // The same answer as from the output policy.
        E::UnreadableOutput { .. } => ValidationErr::OutputPolicy,
        E::InputBoxNotFound { .. } => ValidationErr::UnresolvedInput,
        E::DataInputBoxNotFound { .. } => ValidationErr::UnresolvedDataInput,
        E::ResolvedInputsMismatch { .. }
        | E::ResolvedInputIdMismatch { .. }
        | E::ResolvedDataInputsMismatch { .. }
        | E::ResolvedDataInputIdMismatch { .. } => {
            ValidationErr::Other("resolved-inputs contract violation".into())
        }
        E::InternalInvariantViolated(_) => {
            ValidationErr::Other("internal validator invariant violated".into())
        }
        E::ErgNotConserved { .. }
        | E::InputSumTooHigh
        | E::TokenNotConserved { .. }
        | E::TokenSumTooHigh { .. }
        | E::NonPositiveTokenAmount { .. }
        | E::InvalidMinting { .. }
        // EIP-27 re-emission burning is a token/ERG-conservation-class rule
        // (Scala surfaces it from `validateStateful`), so it shares the
        // monetary admission bucket.
        | E::ReemissionRulesViolated(_) => ValidationErr::MonetaryFailed,
        E::ScriptError { .. } | E::ProofFailed { .. } => ValidationErr::ScriptFailed,
        E::ScriptPolicy { .. } => ValidationErr::ScriptPolicy,
        E::CostExceeded { .. } => ValidationErr::CostExceeded,
        // JitCost arithmetic overflow is structurally distinct from a
        // limit hit (see ValidationError::JitCostOverflow doc), but the
        // mempool's failure surface treats both as cost-class rejections.
        E::JitCostOverflow(_) => ValidationErr::CostExceeded,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::cost::{CostAccumulator, JitCost};
    use ergo_primitives::reader::VlqReader;
    use ergo_validation::{ProtocolParams, TransactionContext, TxValidationCtx};

    struct EmptyUtxo;
    impl UtxoView for EmptyUtxo {
        fn get_box(&self, _: &Digest32) -> Option<ErgoBox> {
            None
        }
    }

    pub(super) fn dummy_ctx() -> TransactionContext {
        TransactionContext {
            height: 1000,
            miner_pubkey: [0u8; 33],
            pre_header_timestamp: 0,
            activated_script_version: 2,
            pre_header_version: 3,
            pre_header_parent_id: [0u8; 32],
            pre_header_n_bits: 0,
            pre_header_votes: [0u8; 3].into(),
        }
    }

    /// Drift guard for the mainnet miner-fee proposition bytes. The
    /// hardcoded constant must equal the Scala-derived fixture at
    /// `test-vectors/mainnet/fee_proposition.hex`, which is
    /// regenerated from `ErgoTreePredef.feeProposition(720)` via
    /// `test-vectors/scripts/scala/PrintFeePropositionBytes.scala`.
    /// If Scala's serialization ever changes, regenerate the fixture
    /// — this test will then fail, forcing an explicit constant
    /// update in lockstep.
    // ----- happy path -----

    #[test]
    fn fee_proposition_matches_scala_derived_fixture() {
        let fixture = std::fs::read_to_string("../test-vectors/mainnet/fee_proposition.hex")
            .expect(
                "test-vectors/mainnet/fee_proposition.hex not found — \
             regenerate with test-vectors/scripts/scala/PrintFeePropositionBytes.scala",
            );
        let fixture_bytes =
            hex::decode(fixture.trim()).expect("fee_proposition.hex is not valid hex");
        assert_eq!(
            MAINNET_FEE_PROPOSITION_BYTES,
            fixture_bytes.as_slice(),
            "hardcoded MAINNET_FEE_PROPOSITION_BYTES drifted from Scala-derived fixture. \
             Either regenerate fixture and update constant in lockstep, or investigate why \
             they diverge."
        );
    }

    #[test]
    fn peek_fee_saturates_on_multi_output_overflow() {
        // Construct a tx with two canonical-fee outputs whose values
        // sum to overflow. `peek_fee` must saturate (not panic, not
        // wrap) so the cheap gate cannot be the termination point
        // for a malicious parseable tx. Full validation's monetary
        // check then rejects via ERG-conservation over finite input
        // sums.
        use ergo_primitives::writer::VlqWriter;
        use ergo_ser::ergo_box::ErgoBoxCandidate;
        use ergo_ser::ergo_tree::read_ergo_tree;
        use ergo_ser::input::{ContextExtension, Input, SpendingProof};
        use ergo_ser::register::AdditionalRegisters;
        use ergo_ser::transaction::{write_transaction, Transaction};

        let tree_bytes = MAINNET_FEE_PROPOSITION_BYTES.to_vec();
        let mut r = VlqReader::new(&tree_bytes);
        let tree = read_ergo_tree(&mut r).unwrap();
        let mk_fee_out = |value: u64| {
            ErgoBoxCandidate::from_trusted_raw_parts(
                value,
                tree.clone(),
                tree_bytes.clone(),
                0,
                vec![],
                AdditionalRegisters::empty(),
                vec![0u8],
            )
        };
        let tx = Transaction {
            inputs: vec![Input {
                box_id: Digest32::from_bytes([1u8; 32]),
                spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty()).unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![mk_fee_out(u64::MAX), mk_fee_out(u64::MAX)],
        };
        let mut w = VlqWriter::new();
        write_transaction(&mut w, &tx).unwrap();
        let bytes = w.result();

        let v = ErgoValidator;
        let peeked = v
            .peek_fee(&bytes, 2)
            .expect("peek_fee must not panic on overflow");
        assert_eq!(
            peeked.fee,
            u64::MAX,
            "fee saturates on overflow — gate passes the tx through, full validation rejects later"
        );
    }

    #[test]
    fn peek_fee_returns_real_tx_id() {
        use ergo_primitives::writer::VlqWriter;
        use ergo_ser::ergo_box::ErgoBoxCandidate;
        use ergo_ser::ergo_tree::read_ergo_tree;
        use ergo_ser::input::{ContextExtension, Input, SpendingProof};
        use ergo_ser::register::AdditionalRegisters;
        use ergo_ser::transaction::{bytes_to_sign, write_transaction, Transaction};

        // `00 08 d3` = Const(SSigmaProp, TrivialProp::true): a SigmaProp root
        // (a bare Boolean root is rejected by CheckDeserializedScriptIsSigmaProp).
        let tree_bytes = vec![0x00u8, 0x08, 0xd3];
        let mut r = VlqReader::new(&tree_bytes);
        let tree = read_ergo_tree(&mut r).unwrap();
        let tx = Transaction {
            inputs: vec![Input {
                box_id: Digest32::from_bytes([7u8; 32]),
                spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty()).unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![ErgoBoxCandidate::new(
                1_000,
                tree,
                0,
                vec![],
                AdditionalRegisters::empty(),
            )
            .unwrap()],
        };
        let mut w = VlqWriter::new();
        write_transaction(&mut w, &tx).unwrap();
        let bytes = w.result();

        let peeked = ErgoValidator.peek_fee(&bytes, 2).unwrap();
        let expected_id =
            Digest32::from_bytes(*blake2b256(&bytes_to_sign(&tx).unwrap()).as_bytes());
        assert_eq!(
            peeked.tx_id, expected_id,
            "peek_fee returns real tx_id, not a placeholder"
        );
    }

    #[test]
    fn peek_structure_extracts_ids_fee_inputs_outputs() {
        use ergo_primitives::digest::ModifierId;
        use ergo_primitives::writer::VlqWriter;
        use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
        use ergo_ser::ergo_tree::read_ergo_tree;
        use ergo_ser::input::{ContextExtension, Input, SpendingProof};
        use ergo_ser::register::AdditionalRegisters;
        use ergo_ser::transaction::{bytes_to_sign, write_transaction, Transaction};

        // One canonical-fee output + one ordinary output, two inputs.
        let fee_tree_bytes = MAINNET_FEE_PROPOSITION_BYTES.to_vec();
        let mut fr = VlqReader::new(&fee_tree_bytes);
        let fee_tree = read_ergo_tree(&mut fr).unwrap();
        let ord_tree_bytes = vec![0x00u8, 0x08, 0xd3];
        let mut or = VlqReader::new(&ord_tree_bytes);
        let ord_tree = read_ergo_tree(&mut or).unwrap();

        let fee_out = ErgoBoxCandidate::from_trusted_raw_parts(
            1_500_000,
            fee_tree,
            fee_tree_bytes,
            0,
            vec![],
            AdditionalRegisters::empty(),
            vec![0u8],
        );
        let ord_out =
            ErgoBoxCandidate::new(900_000, ord_tree, 0, vec![], AdditionalRegisters::empty())
                .unwrap();
        let in0 = Digest32::from_bytes([3u8; 32]);
        let in1 = Digest32::from_bytes([4u8; 32]);
        let tx = Transaction {
            inputs: vec![
                Input {
                    box_id: in0,
                    spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty())
                        .unwrap(),
                },
                Input {
                    box_id: in1,
                    spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty())
                        .unwrap(),
                },
            ],
            data_inputs: vec![],
            output_candidates: vec![fee_out.clone(), ord_out.clone()],
        };
        let mut w = VlqWriter::new();
        write_transaction(&mut w, &tx).unwrap();
        let bytes = w.result();

        let peeked = ErgoValidator.peek_structure(&bytes, 2).unwrap();

        // tx_id.
        let expected_id =
            Digest32::from_bytes(*blake2b256(&bytes_to_sign(&tx).unwrap()).as_bytes());
        assert_eq!(peeked.tx_id, expected_id, "tx_id");
        // fee = only the canonical-fee output's value.
        assert_eq!(peeked.fee, 1_500_000, "fee is the miner-fee output sum");
        // input box ids, in order.
        assert_eq!(peeked.input_box_ids, vec![in0, in1], "input box ids");
        // output box ids match manual (tx_id, idx) derivation.
        let modifier: ModifierId = expected_id.into();
        let expected_out0 = ErgoBox {
            candidate: fee_out,
            transaction_id: modifier,
            index: 0,
        }
        .box_id()
        .unwrap();
        let expected_out1 = ErgoBox {
            candidate: ord_out,
            transaction_id: modifier,
            index: 1,
        }
        .box_id()
        .unwrap();
        assert_eq!(
            peeked.output_box_ids,
            vec![expected_out0, expected_out1],
            "output box ids derived from (tx_id, index)"
        );
    }

    #[test]
    fn peek_structure_and_peek_fee_agree_on_id_and_fee() {
        use ergo_primitives::writer::VlqWriter;
        use ergo_ser::ergo_box::ErgoBoxCandidate;
        use ergo_ser::ergo_tree::read_ergo_tree;
        use ergo_ser::input::{ContextExtension, Input, SpendingProof};
        use ergo_ser::register::AdditionalRegisters;
        use ergo_ser::transaction::{write_transaction, Transaction};

        let tree_bytes = vec![0x00u8, 0x08, 0xd3];
        let mut r = VlqReader::new(&tree_bytes);
        let tree = read_ergo_tree(&mut r).unwrap();
        let tx = Transaction {
            inputs: vec![Input {
                box_id: Digest32::from_bytes([7u8; 32]),
                spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty()).unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![ErgoBoxCandidate::new(
                1_000,
                tree,
                0,
                vec![],
                AdditionalRegisters::empty(),
            )
            .unwrap()],
        };
        let mut w = VlqWriter::new();
        write_transaction(&mut w, &tx).unwrap();
        let bytes = w.result();

        let s = ErgoValidator.peek_structure(&bytes, 2).unwrap();
        let f = ErgoValidator.peek_fee(&bytes, 2).unwrap();
        assert_eq!(s.tx_id, f.tx_id, "peek_structure/peek_fee tx_id agree");
        assert_eq!(s.fee, f.fee, "peek_structure/peek_fee fee agree");
    }

    #[test]
    fn peek_structure_rejects_malformed_bytes() {
        assert!(matches!(
            ErgoValidator
                .peek_structure(b"\xff\xff\xff", 2)
                .unwrap_err(),
            ValidationErr::Deserialize
        ));
    }

    #[test]
    fn peek_structure_rejects_trailing_bytes() {
        use ergo_primitives::writer::VlqWriter;
        use ergo_ser::ergo_box::ErgoBoxCandidate;
        use ergo_ser::ergo_tree::read_ergo_tree;
        use ergo_ser::input::{ContextExtension, Input, SpendingProof};
        use ergo_ser::register::AdditionalRegisters;
        use ergo_ser::transaction::{write_transaction, Transaction};

        let tree_bytes = vec![0x00u8, 0x08, 0xd3];
        let mut r = VlqReader::new(&tree_bytes);
        let tree = read_ergo_tree(&mut r).unwrap();
        let tx = Transaction {
            inputs: vec![Input {
                box_id: Digest32::from_bytes([7u8; 32]),
                spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty()).unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![ErgoBoxCandidate::new(
                1_000,
                tree,
                0,
                vec![],
                AdditionalRegisters::empty(),
            )
            .unwrap()],
        };
        let mut w = VlqWriter::new();
        write_transaction(&mut w, &tx).unwrap();
        let mut bytes = w.result();
        bytes.push(0xAB); // trailing garbage
        assert!(matches!(
            ErgoValidator.peek_structure(&bytes, 2).unwrap_err(),
            ValidationErr::Deserialize
        ));
    }

    #[test]
    fn deserialize_failure_maps_to_deserialize_err() {
        let v = ErgoValidator;
        let u = EmptyUtxo;
        let ctx = dummy_ctx();
        let params = ProtocolParams::mainnet_default();
        let mut cost = CostAccumulator::new(JitCost::from_block_cost(1_000_000).unwrap());
        let mut tx_cx = TxValidationCtx {
            ctx: &ctx,
            params: &params,
            cost: &mut cost,
            last_headers: &[],
            rules: ergo_validation::TxValidationRules::default(),
        };
        let err = v.validate(b"\xff\xff\xff", &u, &u, &mut tx_cx).unwrap_err();
        assert!(matches!(err, ValidationErr::Deserialize));
    }

    #[test]
    fn error_mapping_is_exhaustive() {
        // Every ValidationError variant the validation crate can throw
        // must map to one of our ValidationErr variants. Sampling all
        // branches keeps the admission penalty table honest.
        assert!(matches!(
            map_validation_error(ValidationError::Deserialization("x".into())),
            ValidationErr::Deserialize
        ));
        assert!(matches!(
            map_validation_error(ValidationError::NonCanonical),
            ValidationErr::NonCanonical
        ));
        assert!(matches!(
            map_validation_error(ValidationError::NoInputs),
            ValidationErr::Structural
        ));
        assert!(matches!(
            map_validation_error(ValidationError::NoOutputs),
            ValidationErr::Structural
        ));
        assert!(matches!(
            map_validation_error(ValidationError::DuplicateInput { index: 0 }),
            ValidationErr::Structural
        ));
        assert!(matches!(
            map_validation_error(ValidationError::InputBoxNotFound { box_id: "x".into() }),
            ValidationErr::UnresolvedInput
        ));
        assert!(matches!(
            map_validation_error(ValidationError::DataInputBoxNotFound { box_id: "x".into() }),
            ValidationErr::UnresolvedDataInput
        ));
        assert!(matches!(
            map_validation_error(ValidationError::ErgNotConserved {
                inputs: 1,
                outputs: 2
            }),
            ValidationErr::MonetaryFailed
        ));
        assert!(matches!(
            map_validation_error(ValidationError::TokenNotConserved {
                token_id: "x".into(),
                input: 0,
                output: 1
            }),
            ValidationErr::MonetaryFailed
        ));
        assert!(matches!(
            map_validation_error(ValidationError::InvalidMinting {
                token_id: "x".into()
            }),
            ValidationErr::MonetaryFailed
        ));
        assert!(matches!(
            map_validation_error(ValidationError::ReemissionRulesViolated("x".into())),
            ValidationErr::MonetaryFailed
        ));
        assert!(matches!(
            map_validation_error(ValidationError::NonPositiveTokenAmount {
                index: 0,
                token_id: "x".into(),
                amount: 0
            }),
            ValidationErr::MonetaryFailed
        ));
        assert!(matches!(
            map_validation_error(ValidationError::ScriptError {
                index: 0,
                reason: "x".into()
            }),
            ValidationErr::ScriptFailed
        ));
        assert!(matches!(
            map_validation_error(ValidationError::ProofFailed { index: 0 }),
            ValidationErr::ScriptFailed
        ));
        assert!(matches!(
            map_validation_error(ValidationError::CostExceeded {
                current: 0,
                limit: 0
            }),
            ValidationErr::CostExceeded
        ));
        assert!(matches!(
            map_validation_error(ValidationError::OutputValueTooLow {
                index: 0,
                value: 1,
                min: 2
            }),
            ValidationErr::Structural
        ));
        assert!(matches!(
            map_validation_error(ValidationError::TooManyTokens {
                index: 0,
                count: 100,
                max: 10
            }),
            ValidationErr::Structural
        ));
        assert!(matches!(
            map_validation_error(ValidationError::BoxTooLarge {
                index: 0,
                size: 1,
                max: 0
            }),
            ValidationErr::Structural
        ));
        assert!(matches!(
            map_validation_error(ValidationError::ResolvedInputsMismatch {
                expected: 1,
                got: 0
            }),
            ValidationErr::Other(_)
        ));
        assert!(matches!(
            map_validation_error(ValidationError::ResolvedInputIdMismatch {
                index: 0,
                expected: "x".into()
            }),
            ValidationErr::Other(_)
        ));
    }
}

#[cfg(test)]
mod reemission_tests;

#[cfg(test)]
mod script_policy_tests;

#[cfg(test)]
mod sized_tree_tests;

#[cfg(test)]
mod reference_serialization_tests;
