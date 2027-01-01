//! Oracle: test-vectors/scala/bool_collection_logical_cost.json

use ergo_primitives::cost::{CostAccumulator, CostError, JitCost};
use ergo_ser::ergo_tree::ErgoTree;
use ergo_ser::opcode::{Expr, IrNode, Payload};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{SigmaBoolean, SigmaValue};
use thiserror::Error;

/// Cost of evaluating a SigmaProp constant (trivial reduction path).
/// Source: sigmastate-interpreter Interpreter.scala:533
pub const EVAL_SIGMA_PROP_CONSTANT: JitCost = JitCost::from_jit(50);

/// Scala `Interpreter.CostPerTreeByte` (`Interpreter.scala:88`) — the
/// per-ergo-tree-byte cost of the deserialize-substitution pass.
pub const COST_PER_TREE_BYTE: u64 = 2;

/// Scala `VersionContext.V6SoftForkVersion` (`VersionContext.scala:56`): the
/// activated-script version at/after which `isV6Activated` is true. Our
/// `ReductionContext::activated_script_version` is the same quantity
/// (`Block.headerVersion - 1`), so the deserialize-substitution cost is
/// charged when `activated_script_version >= V6_SOFT_FORK_VERSION`.
const V6_SOFT_FORK_VERSION: u8 = 3;

/// Scala `VersionContext.MaxSupportedScriptVersion` (`VersionContext.scala:48`):
/// the highest activated script version this interpreter implements.
const MAX_SUPPORTED_SCRIPT_VERSION: u8 = 3;

/// Scala `Interpreter.checkSoftForkCondition` (`Interpreter.scala:298-331`),
/// which `verify` runs BEFORE `fullReduction` (`:362-365`):
///
/// ```text
/// if (context.activatedScriptVersion > VersionContext.MaxSupportedScriptVersion) {
///   if (ergoTree.version > VersionContext.MaxSupportedScriptVersion) return Some(true -> initCost)
/// } else {
///   if (ergoTree.version > context.activatedScriptVersion) throw new InterpreterException(…)
/// }
/// None
/// ```
///
/// `Some(true)` = accept the spend without verification (a soft fork this
/// interpreter does not implement is active AND the script needs it: rely on
/// the upgraded majority); `Err` = the tree's header version exceeds the
/// activated version, an `InterpreterException`; `None` = proceed. The second
/// arm is a real consensus rule on historical spends: a v3 tree box is legally
/// CREATED under header version 1..3 (the deserialize-time `VersionContext`
/// require is inert below activated 2, and a pre-6.0 block section parses
/// under the default context — `ergo_ser::ergo_tree::check_tree_version_supported`),
/// but SPENDING it by script at activated 2 (header version 3, mainnet
/// 889,856–1,628,159) is refused by the reference. It also means a v4+ tree
/// can never be spent by script at activated < 2 (`4 > 1`), whatever its body.
/// Runs after the storage-rent path in the validator, as `ErgoInterpreter.verify`
/// tries rent first and only falls through to `super.verify`.
fn check_soft_fork_condition(
    ergo_tree: &ErgoTree,
    activated_script_version: u8,
) -> Result<Option<bool>, VerifySpendingError> {
    // ErgoTreeSerializer.scala:202 constructs caught validation failures with
    // DefaultHeader (version zero), retaining the wire header only in bytes.
    let tree_version = match &ergo_tree.body {
        Expr::Unparsed(tree) if tree.validation_error.is_some() => 0,
        _ => ergo_tree.version,
    };
    // Deliberately match the JVM signed-byte consensus quirk: negative
    // activation is below every tree version, rather than a future soft fork.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/interpreter/Interpreter.scala#L298-L331
    let activated_script_version = activated_script_version as i8;
    if activated_script_version > MAX_SUPPORTED_SCRIPT_VERSION as i8 {
        if tree_version > MAX_SUPPORTED_SCRIPT_VERSION {
            return Ok(Some(true));
        }
    } else if (tree_version as i8) > activated_script_version {
        return Err(VerifySpendingError::Eval(
            super::evaluator::EvalError::TreeVersionAboveActivated {
                tree_version,
                activated_script_version,
            },
        ));
    }
    Ok(None)
}

/// Re-serialized length of a parsed ErgoTree.
///
/// FALLBACK ONLY: used for the deserialize-substitution cost when the spent
/// box's original wire bytes are unavailable (in-memory trees built for
/// proving/tests, where `self_box` is `None`). Such trees are canonical, so
/// their re-serialized length equals their original length.
///
/// It must NOT be used on the consensus spend path: re-serialization is not
/// guaranteed byte-identical to the original wire form for every encoding, so it
/// could diverge from Scala's `ergoTree.bytes.length`. The consensus path uses
/// `self_box.script_bytes` (the preserved original bytes) instead — see the cost
/// site below. (The one historically non-canonical form this crate produced —
/// the expanded `Relation2` boolean-constant pair — is now written compactly,
/// but using the preserved bytes remains the robust, reference-matching rule.)
fn serialized_ergo_tree_len(tree: &ErgoTree) -> Result<usize, VerifySpendingError> {
    let mut w = ergo_primitives::writer::VlqWriter::new();
    ergo_ser::ergo_tree::write_ergo_tree(&mut w, tree).map_err(|_| {
        VerifySpendingError::Eval(super::evaluator::EvalError::RuntimeException(
            "ergo tree re-serialization failed while costing deserialize substitution",
        ))
    })?;
    Ok(w.result().len())
}

/// Failures raised by the trivial-reduction fast path.
///
/// Mirrors Scala's `Interpreter.fullReduction` (`Interpreter.scala:203-228`)
/// which only takes the fast path on the exact pattern
/// `SigmaPropConstant(p)` and falls through to
/// `CErgoTreeEvaluator.evalToCrypto` for other body shapes. Non-SigmaProp
/// roots with statically determinable types, including top-level `SBoolean`
/// constants, fail parser rule 1001 for every tree version. Size-delimited
/// trees are soft-fork wrapped instead of returned as valid parsed trees.
///
/// Two of these variants are caller-must-fall-through (the trivial
/// path didn't match Scala's `SigmaPropConstant(p)` pattern); two
/// are hard rejects (the tree is structurally malformed).
#[derive(Debug, Error)]
pub enum ReductionError {
    /// Body is not a single constant — caller must fall back to the
    /// full evaluator. Caller MUST fall through.
    #[error("ErgoTree does not trivially reduce to a sigma proposition")]
    NotTriviallyReducible,
    /// Body IS a single constant, but not of type `SSigmaProp`
    /// in an internally constructed tree. Statically determinable non-SigmaProp
    /// roots fail parser rule 1001 for every ErgoTree version; size-delimited
    /// trees are soft-fork wrapped.
    /// Caller MUST fall through.
    #[error("body constant type is {0:?}, not SSigmaProp — full evaluator needed")]
    BodyConstantNotSigmaProp(SigmaType),
    /// A `ConstPlaceholder` referenced an index past the constants
    /// table. Hard reject — the tree is malformed.
    #[error("constant index {0} out of bounds")]
    ConstantIndexOutOfBounds(u32),
    /// Constant was tagged `SSigmaProp` but the value isn't a
    /// `SigmaProp(_)` — a deserializer / structural bug. Hard reject;
    /// the full evaluator wouldn't be able to recover this either.
    #[error("malformed constant: tagged SSigmaProp but value is not SigmaProp")]
    MalformedSigmaPropConstant,
}

/// Attempt trivial reduction of an ErgoTree to a SigmaBoolean.
///
/// Handles:
/// - Non-segregated P2PK: body is `Const { tpe: SSigmaProp, val: SigmaProp(...) }`
/// - Segregated P2PK: body is `Op(ConstPlaceholder { index: 0 })` referencing a SigmaProp constant
///
/// Returns `Err(NotTriviallyReducible)` for complex scripts.
pub fn trivial_reduce(tree: &ErgoTree) -> Result<SigmaBoolean, ReductionError> {
    match &tree.body {
        // Inline constant (non-segregated)
        Expr::Const { tpe, val } => sigma_value_to_sigma_boolean(tpe, val),

        // Opcode node — check for ConstPlaceholder
        Expr::Op(IrNode {
            opcode: 0x73,
            payload: Payload::ConstPlaceholder { index },
        }) => {
            if !tree.constant_segregation {
                return Err(ReductionError::NotTriviallyReducible);
            }
            let idx = *index as usize;
            if idx >= tree.constants.len() {
                return Err(ReductionError::ConstantIndexOutOfBounds(*index));
            }
            let (tpe, val) = &tree.constants[idx];
            sigma_value_to_sigma_boolean(tpe, val)
        }

        _ => Err(ReductionError::NotTriviallyReducible),
    }
}

fn sigma_value_to_sigma_boolean(
    tpe: &SigmaType,
    val: &SigmaValue,
) -> Result<SigmaBoolean, ReductionError> {
    match (tpe, val) {
        (SigmaType::SSigmaProp, SigmaValue::SigmaProp(sb)) => Ok((**sb).clone()),
        // tpe says SSigmaProp but val isn't — structural malformed.
        // Hard reject; the full evaluator can't recover this either.
        (SigmaType::SSigmaProp, _) => Err(ReductionError::MalformedSigmaPropConstant),
        // tpe is anything else (e.g. SBoolean in an internally constructed tree).
        // Scala's fast path only matches SigmaPropConstant(p); every
        // other constant type is the evaluator's job, including the
        // implicit Bool → SigmaProp coercion under 6.0. Caller must
        // fall through.
        (other, _) => Err(ReductionError::BodyConstantNotSigmaProp(other.clone())),
    }
}

/// Verify a spending proof for a transaction input (trivial reduction only).
pub fn verify_spending_proof(
    ergo_tree: &ErgoTree,
    proof_bytes: &[u8],
    bytes_to_sign: &[u8],
) -> Result<bool, VerifySpendingError> {
    let proposition = trivial_reduce(ergo_tree).map_err(VerifySpendingError::Reduction)?;
    super::verify::verify_sigma_proof(&proposition, proof_bytes, bytes_to_sign)
        .map_err(VerifySpendingError::Verification)
}

/// Verify a spending proof using the expression evaluator with context.
/// Falls back from trivial reduction to expression evaluation for supported scripts.
///
/// Uses a recording-only cost accumulator (no limit enforcement).
pub fn verify_spending_proof_with_context(
    ergo_tree: &ErgoTree,
    proof_bytes: &[u8],
    bytes_to_sign: &[u8],
    ctx: &super::evaluator::ReductionContext<'_>,
) -> Result<bool, VerifySpendingError> {
    let mut cost = CostAccumulator::recording_only();
    verify_spending_proof_with_context_and_cost(
        ergo_tree,
        proof_bytes,
        bytes_to_sign,
        ctx,
        &mut cost,
    )
}

/// Verify a spending proof using the expression evaluator with context,
/// accumulating cost into the provided accumulator.
pub fn verify_spending_proof_with_context_and_cost(
    ergo_tree: &ErgoTree,
    proof_bytes: &[u8],
    bytes_to_sign: &[u8],
    ctx: &super::evaluator::ReductionContext<'_>,
    cost: &mut CostAccumulator,
) -> Result<bool, VerifySpendingError> {
    verify_spending_proof_with_refusal(ergo_tree, proof_bytes, bytes_to_sign, ctx, cost, drop)
}

/// Verify as in [`verify_spending_proof_with_context_and_cost`]. If proof
/// checking refuses the spend, pass the already reduced proposition to the
/// caller. This includes a script that reduced to false. Neither an evaluator
/// error nor a successful spend invokes the callback.
pub fn verify_spending_proof_with_refusal(
    ergo_tree: &ErgoTree,
    proof_bytes: &[u8],
    bytes_to_sign: &[u8],
    ctx: &super::evaluator::ReductionContext<'_>,
    cost: &mut CostAccumulator,
    refused: impl FnOnce(SigmaBoolean),
) -> Result<bool, VerifySpendingError> {
    // Scala `verify` runs `checkSoftForkCondition` first (`Interpreter.scala:362`):
    // the tree-version-vs-activated rule, and the "accept without verification"
    // arm for a soft fork this interpreter does not implement.
    if let Some(accepted) = check_soft_fork_condition(ergo_tree, ctx.activated_script_version)? {
        return Ok(accepted);
    }

    let proposition = reduce_ergo_tree_inner(ergo_tree, ctx, cost, ReductionPurpose::Verification)?;

    // Scala `Interpreter.addCryptoCost` adds `estimateCryptoVerifyCost(sb).toBlockCost`,
    // i.e. the per-input crypto JitCost is truncated to a block-unit multiple before it
    // joins the running total. Adding the raw JitCost would carry the remainder into
    // the next input's snap baseline and into the JIT-unit limit check.
    let crypto_cost = super::crypto_cost::estimate_crypto_cost(&proposition);
    let crypto_cost_snapped = JitCost::from_jit_block_aligned(crypto_cost);
    #[cfg(feature = "cost-trace")]
    super::cost_trace::record(
        format!("Crypto:{}", crypto_cost_snapped.value()),
        crypto_cost_snapped.value(),
        cost.total().value() + crypto_cost_snapped.value(),
    );
    cost.add(crypto_cost_snapped)
        .map_err(|e| VerifySpendingError::Eval(e.into()))?;

    let verified = super::verify::verify_sigma_proof(&proposition, proof_bytes, bytes_to_sign);
    if !matches!(verified, Ok(true)) {
        refused(proposition);
    }
    verified.map_err(VerifySpendingError::Verification)
}

/// Reduce a full ErgoTree using the same evaluator and metering as spending validation.
/// The accumulator includes prior transaction costs and enforces its supplied limit.
/// Crypto verification cost is separate and is not charged by this operation.
/// A script accepted by verification without evaluation cannot be reduced for
/// signing; this operation rejects all verifier-only soft-fork paths, including
/// future versions, retained parser failures and validation failures during evaluation.
///
/// Reduction runs under [`LocalScriptPolicy::STANDARD`](crate::policy::LocalScriptPolicy::STANDARD)
/// (or a tighter policy the caller entered): a reduced proposition is carried
/// in the reader's format, which bounds its depth, so a deeper one is declined
/// with [`EvalError::SigmaTreeDepthPolicy`](super::evaluator::EvalError::SigmaTreeDepthPolicy).
/// The same policy declines a script that verifies an AVL proof taller than
/// any real tree
/// ([`EvalError::AvlProofHeightPolicy`](super::evaluator::EvalError::AvlProofHeightPolicy)).
pub fn reduce_ergo_tree_with_context_and_cost(
    ergo_tree: &ErgoTree,
    ctx: &super::evaluator::ReductionContext<'_>,
    cost: &mut CostAccumulator,
) -> Result<SigmaBoolean, VerifySpendingError> {
    if check_soft_fork_condition(ergo_tree, ctx.activated_script_version)?.is_some() {
        return Err(unsupported_script_for_signing());
    }
    let _policy =
        crate::policy::ScriptPolicyScope::local(crate::policy::LocalScriptPolicy::STANDARD);
    reduce_ergo_tree_inner(ergo_tree, ctx, cost, ReductionPurpose::Signing)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReductionPurpose {
    Verification,
    Signing,
}

fn unsupported_script_for_signing() -> VerifySpendingError {
    VerifySpendingError::Eval(super::evaluator::EvalError::RuntimeException(
        "cannot reduce an unsupported soft-fork script for signing",
    ))
}

fn reduce_ergo_tree_inner(
    ergo_tree: &ErgoTree,
    ctx: &super::evaluator::ReductionContext<'_>,
    cost: &mut CostAccumulator,
    purpose: ReductionPurpose,
) -> Result<SigmaBoolean, VerifySpendingError> {
    // Whole-tree, pre-reduction parity checks Scala performs at context build /
    // deserialize (ContextExtension key domain via `toSigmaContext`; every
    // GroupElement constant on-curve via `GroupElementSerializer.parse`). These
    // fire BEFORE the trivial-reduction fast path below — which never enters the
    // evaluator's `eval_expr` (where the same checks also live) — so a bare P2PK
    // spend with a high-bit extension key or an off-curve GE constant is rejected
    // exactly as the reference node does, not silently accepted. Run before any
    // cost is charged, mirroring the throw happening ahead of reduction.
    super::evaluator::pre_reduction_checks(ctx, &ergo_tree.constants, &ergo_tree.body)
        .map_err(VerifySpendingError::Eval)?;

    // Interpreter.scala:246-259 checks initCost + 2*ergoTree.bytes.length
    // before choosing context1 or context. VersionContext.current.isV6Activated
    // (activation >= 3) retains the charge; earlier activation discards it only
    // AFTER the limit check, even for deserialize nodes on dead branches.
    // Scala forks on `ErgoTree.hasDeserialize`, which for a tree read from
    // bytes is the reader's flag rather than the nodes the body holds.
    let has_deserialize = super::evaluator::tree_has_deserialize(ergo_tree);
    let mut soft_fork_cost = None;
    if has_deserialize {
        // Scala costs `ergoTree.bytes.length` — the ORIGINAL bytes the tree was
        // deserialized from (`ErgoTree.propositionBytes`, Interpreter.scala:246),
        // NOT a re-serialization. On the consensus spend path `self_box` is the
        // box being spent and `ergo_tree` is its guard, so `self_box.script_bytes`
        // (the preserved original wire bytes) is exactly that length. Using it
        // avoids a re-serialization that is not byte-identical for non-canonical
        // wire forms (e.g. the compact `Relation2` 0x85 boolean pair → expands to
        // two `Const`s, a LONGER re-encoding), which would over-charge the cost
        // and reject-valid a transaction the reference node accepts. Fallback to
        // re-serialization only for in-memory trees (proving/tests, self_box=None),
        // which are canonical so the two lengths agree.
        let tree_len = match ctx.self_box {
            Some(b) => b.script_bytes.len(),
            None => serialized_ergo_tree_len(ergo_tree)?,
        };
        let subst_block_cost = (tree_len as u64).saturating_mul(COST_PER_TREE_BYTE);
        let subst = JitCost::from_block_cost(subst_block_cost)
            .map_err(|e| VerifySpendingError::Eval(CostError::from(e).into()))?;
        let mut substituted_cost = cost.clone();
        let checked = substituted_cost.add(subst);
        soft_fork_cost = Some(substituted_cost.clone());
        if checked.is_err() || (ctx.activated_script_version as i8) >= V6_SOFT_FORK_VERSION as i8 {
            // Preserve charged-to-failure cost, including the discarded-context
            // branch; the successful pre-A6 path keeps the original accumulator.
            *cost = substituted_cost;
        } else {
            cost.observe_checked_cost(substituted_cost.checked_peak());
        }
        checked.map_err(|e| VerifySpendingError::Eval(e.into()))?;
    }

    // Record baseline so we can snap eval cost to block boundary later.
    // Scala's verify() truncates eval_jit via toBlockCost before adding
    // crypto cost (which is also independently truncated to block cost).
    let pre_eval = cost.total();

    // Try trivial reduction first. Mirrors Scala
    // `Interpreter.fullReduction:210-225`: the fast path only handles
    // the `SigmaPropConstant(p)` pattern; other body shapes go through
    // the full evaluator. Statically determinable non-SigmaProp roots fail
    // parser rule 1001 for every version; size-delimited trees are soft-fork wrapped.
    // Interpreter.scala:131-141 substitutes TrueSigmaProp for a recognized
    // retained parser error, then fullReduction:210-218 charges the same
    // constant fast path as any other SigmaPropConstant (5 block units).
    let reduction = match &ergo_tree.body {
        ergo_ser::opcode::Expr::Unparsed(unparsed)
            if unparsed
                .validation_error
                .as_ref()
                .is_some_and(|(rule_id, args)| {
                    ctx.validation_settings.is_soft_fork(
                        *rule_id,
                        args,
                        ctx.activated_script_version,
                    )
                }) =>
        {
            if purpose == ReductionPurpose::Signing {
                return Err(unsupported_script_for_signing());
            }
            Ok(SigmaBoolean::TrivialProp(true))
        }
        _ => trivial_reduce(ergo_tree),
    };
    let proposition = match reduction {
        Ok(prop) => {
            // Scala charges Eval_SigmaPropConstant(50) for trivially-reducible scripts
            // (Interpreter.scala:211). Without this, P2PK inputs are underpriced.
            cost.add(EVAL_SIGMA_PROP_CONSTANT)
                .map_err(|e| VerifySpendingError::Eval(e.into()))?;
            prop
        }
        Err(ReductionError::NotTriviallyReducible)
        | Err(ReductionError::BodyConstantNotSigmaProp(_)) => {
            // The evaluator substitutes deserialize nodes bottom-up before the first
            // expression charge, adding 2 BC per embedded script byte after the
            // whole-tree charge above. These aligned charges survive the eval snap.
            match super::evaluator::reduce_script_with_cost(
                &ergo_tree.body,
                ctx,
                &ergo_tree.constants,
                cost,
                Some(has_deserialize),
                &ergo_tree.read_types,
            ) {
                Ok(prop) => prop,
                Err(super::evaluator::EvalError::SigmaValidation { rule_id, args })
                    if ctx.validation_settings.is_soft_fork(
                        rule_id,
                        &args,
                        ctx.activated_script_version,
                    ) =>
                {
                    if purpose == ReductionPurpose::Signing {
                        return Err(unsupported_script_for_signing());
                    }
                    // Interpreter.scala:249 uses (TrueSigmaProp, context1), discarding
                    // partial substitution charges even before A6. The evaluator then
                    // charges the inline constant (5 JIT), NOT the trivial fast path.
                    cost.restore_cost(
                        soft_fork_cost.expect("validation rule arises during substitution"),
                    );
                    cost.add(crate::cost_table::INLINE_CONSTANT)
                        .map_err(|e| VerifySpendingError::Eval(e.into()))?;
                    SigmaBoolean::TrivialProp(true)
                }
                Err(error) => return Err(VerifySpendingError::Eval(error)),
            }
        }
        Err(e) => return Err(VerifySpendingError::Reduction(e)),
    };

    // `Interpreter.fullReduction` checks the proposition it returns once more,
    // after the ones the script built on the way.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/interpreter/shared/src/main/scala/sigmastate/interpreter/Interpreter.scala#L205-L231
    super::evaluator::check_sigma_limits(&proposition).map_err(VerifySpendingError::Eval)?;

    // Match Scala's per-input toBlockCost truncation: drop the JitCost
    // remainder from evaluation before adding crypto cost.
    #[cfg(feature = "cost-trace")]
    let before_snap = cost.total().value();
    cost.snap_to_block_boundary(pre_eval);
    #[cfg(feature = "cost-trace")]
    super::cost_trace::record_snap(before_snap, cost.total().value());

    Ok(proposition)
}

/// Errors produced by the spending-proof entry points. Variants
/// distinguish the failure phase so callers can map each to the
/// appropriate consensus / mempool error envelope.
#[derive(Debug, Error)]
pub enum VerifySpendingError {
    /// Trivial reduction surfaced an unrecoverable error (typed
    /// constant mismatch, out-of-bounds placeholder index).
    #[error("reduction error: {0}")]
    Reduction(ReductionError),
    /// The fallback evaluator raised — opcode not implemented, type
    /// mismatch at runtime, cost limit exceeded, etc.
    #[error("evaluation error: {0}")]
    Eval(super::evaluator::EvalError),
    /// Reduced cleanly but the actual sigma-proof verification failed.
    #[error("verification error: {0}")]
    Verification(super::verify::SigmaVerifyError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_ser::ergo_tree::ErgoTree;
    use ergo_ser::opcode::{Expr, IrNode, Payload};

    // ----- helpers -----

    fn p2pk_constant() -> SigmaValue {
        SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true).into())
    }

    fn inline_const_tree(tpe: SigmaType, val: SigmaValue) -> ErgoTree {
        ErgoTree {
            version: 0,
            has_size: false,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: Vec::new(),
            body: Expr::Const { tpe, val },
        }
    }

    fn segregated_const_tree(index: u32, constants: Vec<(SigmaType, SigmaValue)>) -> ErgoTree {
        ErgoTree {
            version: 0,
            has_size: false,
            constant_segregation: true,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants,
            body: Expr::Op(IrNode {
                opcode: 0x73,
                payload: Payload::ConstPlaceholder { index },
            }),
        }
    }

    // ----- happy path: SigmaProp constant (Scala SigmaPropConstant(p)) -----

    #[test]
    fn trivial_reduce_inline_sigmaprop_constant_ok() {
        let t = inline_const_tree(SigmaType::SSigmaProp, p2pk_constant());
        let sb = trivial_reduce(&t).expect("inline SigmaProp constant is the canonical fast path");
        assert!(matches!(sb, SigmaBoolean::TrivialProp(true)));
    }

    #[test]
    fn trivial_reduce_segregated_sigmaprop_constant_ok() {
        let t = segregated_const_tree(0, vec![(SigmaType::SSigmaProp, p2pk_constant())]);
        let sb =
            trivial_reduce(&t).expect("segregated SigmaProp constant is the canonical fast path");
        assert!(matches!(sb, SigmaBoolean::TrivialProp(true)));
    }

    // ----- fall-through cases (caller must invoke full evaluator) -----

    #[test]
    fn trivial_reduce_inline_sboolean_root_falls_through() {
        // This internally constructed tree bypasses parser rule 1001.
        // The trivial path must signal fall-through to the full evaluator
        // because the body is not a SigmaProp constant.
        let t = inline_const_tree(SigmaType::SBoolean, SigmaValue::Boolean(true));
        let err = trivial_reduce(&t).expect_err("SBoolean root is not the fast path");
        assert!(
            matches!(
                err,
                ReductionError::BodyConstantNotSigmaProp(SigmaType::SBoolean)
            ),
            "expected BodyConstantNotSigmaProp(SBoolean), got {err:?}",
        );
    }

    #[test]
    fn trivial_reduce_segregated_sboolean_constant_falls_through() {
        // This internally constructed tree bypasses parser rule 1001.
        // Its ConstPlaceholder points to a Boolean constant, so trivial
        // reduction must signal fall-through to the full evaluator.
        let t = segregated_const_tree(0, vec![(SigmaType::SBoolean, SigmaValue::Boolean(false))]);
        let err = trivial_reduce(&t).expect_err("SBoolean constant is not the fast path");
        assert!(
            matches!(
                err,
                ReductionError::BodyConstantNotSigmaProp(SigmaType::SBoolean)
            ),
            "expected BodyConstantNotSigmaProp(SBoolean), got {err:?}",
        );
    }

    #[test]
    fn trivial_reduce_complex_body_falls_through() {
        // Anything that isn't an inline Const or a single ConstPlaceholder
        // is just "not trivially reducible" — the original fast-path miss.
        let t = ErgoTree {
            version: 0,
            has_size: false,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: Vec::new(),
            body: Expr::Op(IrNode {
                opcode: 0xFF, // arbitrary non-placeholder opcode
                payload: Payload::Zero,
            }),
        };
        let err = trivial_reduce(&t).expect_err("complex body is not the fast path");
        assert!(matches!(err, ReductionError::NotTriviallyReducible));
    }

    // ----- hard-reject cases (malformed tree, evaluator can't recover) -----

    #[test]
    fn trivial_reduce_placeholder_out_of_bounds_hard_rejects() {
        let t = segregated_const_tree(5, vec![(SigmaType::SSigmaProp, p2pk_constant())]);
        let err = trivial_reduce(&t).expect_err("OOB placeholder is structural corruption");
        assert!(matches!(err, ReductionError::ConstantIndexOutOfBounds(5)));
    }

    #[test]
    fn trivial_reduce_malformed_sigmaprop_constant_hard_rejects() {
        // tpe tagged SSigmaProp but val isn't a SigmaProp — deserializer
        // bug or tampering. The full evaluator can't recover this either
        // (the type/value pair is internally inconsistent), so we hard
        // reject in the fast path with a distinct error class.
        let t = segregated_const_tree(0, vec![(SigmaType::SSigmaProp, SigmaValue::Boolean(true))]);
        let err = trivial_reduce(&t).expect_err("malformed SigmaProp constant must hard reject");
        assert!(
            matches!(err, ReductionError::MalformedSigmaPropConstant),
            "expected MalformedSigmaPropConstant, got {err:?}",
        );
    }

    // ----- caller-side classification (the actual bug fix) -----

    #[test]
    fn caller_falls_through_on_body_constant_not_sigmaprop() {
        // The fix: BodyConstantNotSigmaProp must be classified the same
        // as NotTriviallyReducible at the call site. This test checks
        // the discriminant matches, leaving the full-evaluator path
        // exercised by validation-level integration tests.
        let fall_through = |e: &ReductionError| {
            matches!(
                e,
                ReductionError::NotTriviallyReducible | ReductionError::BodyConstantNotSigmaProp(_)
            )
        };
        let hard_reject = |e: &ReductionError| {
            matches!(
                e,
                ReductionError::ConstantIndexOutOfBounds(_)
                    | ReductionError::MalformedSigmaPropConstant
            )
        };
        assert!(fall_through(&ReductionError::NotTriviallyReducible));
        assert!(fall_through(&ReductionError::BodyConstantNotSigmaProp(
            SigmaType::SBoolean
        )));
        assert!(hard_reject(&ReductionError::ConstantIndexOutOfBounds(7)));
        assert!(hard_reject(&ReductionError::MalformedSigmaPropConstant));
    }

    // ----- deserialize-substitution cost (Scala reductionWithDeserialize) -----

    /// `if(ph0:Bool, ph1:Bool, deserialize[Bool](id 0))` over two segregated
    /// `Boolean(true)` constants: body type SBoolean reduces to `Bool(true)`
    /// (the `else` deserialize branch is dead, never evaluated), which the
    /// evaluator coerces to `TrivialProp(true)`. `hasDeserialize` is true
    /// (the 0xD4 node is present syntactically), so the V6 substitution cost
    /// applies even though the node never runs — exactly the block-111927
    /// dead-branch shape.
    fn deser_dead_branch_tree() -> ErgoTree {
        let body = Expr::Op(IrNode {
            opcode: 0x95, // If
            payload: Payload::Three(
                Box::new(Expr::Op(IrNode {
                    opcode: 0x73,
                    payload: Payload::ConstPlaceholder { index: 0 },
                })),
                Box::new(Expr::Op(IrNode {
                    opcode: 0x73,
                    payload: Payload::ConstPlaceholder { index: 1 },
                })),
                Box::new(Expr::Op(IrNode {
                    opcode: 0xD4, // DeserializeContext
                    payload: Payload::DeserializeContext {
                        id: 0,
                        tpe: SigmaType::SBoolean,
                    },
                })),
            ),
        });
        ErgoTree {
            version: 0,
            has_size: false,
            constant_segregation: true,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![
                (SigmaType::SBoolean, SigmaValue::Boolean(true)),
                (SigmaType::SBoolean, SigmaValue::Boolean(true)),
            ],
            body,
        }
    }

    fn verify_block_cost(tree: &ErgoTree, activated: u8) -> u64 {
        let mut ctx = crate::evaluator::ReductionContext::minimal(500_000, 0);
        ctx.activated_script_version = activated;
        ctx.ergo_tree_version = tree.version; // 0; keep <= activated
        let mut cost = CostAccumulator::recording_only();
        let ok = verify_spending_proof_with_context_and_cost(tree, &[], &[], &ctx, &mut cost)
            .expect("dead-branch deserialize tree reduces to TrueProp and verifies");
        assert!(ok, "TrivialProp(true) must verify with an empty proof");
        cost.total_block_cost()
    }

    #[test]
    fn deserialize_substitution_cost_charged_only_at_v6() {
        // Scala reductionWithDeserialize adds treeBytes * CostPerTreeByte to
        // initCost, gated on isV6Activated (activatedVersion >= 3). The ONLY
        // difference between activated 2 and 3 for this tree is that charge,
        // so the block-cost delta must equal treeBytes * 2 (non-circular).
        let tree = deser_dead_branch_tree();
        let len = serialized_ergo_tree_len(&tree).expect("re-serialize") as u64;
        assert!(len > 0);
        let cost_v6 = verify_block_cost(&tree, 3);
        let cost_pre = verify_block_cost(&tree, 2);
        assert_eq!(
            cost_v6,
            cost_pre + len * COST_PER_TREE_BYTE,
            "V6 must add deserializeSubstitutionCost = treeBytes({len}) * {COST_PER_TREE_BYTE} block units",
        );
    }

    #[test]
    fn deserialize_substitution_cost_uses_self_box_original_bytes_not_reserialized() {
        // Regression for the consensus cost divergence: Scala costs
        // `ergoTree.bytes.length` = the ORIGINAL deserialized bytes
        // (Interpreter.scala:246), not a re-serialization. The node now reads
        // the spent box's preserved `self_box.script_bytes` on the consensus
        // path. Prove the charge tracks script_bytes.len() and NOT the
        // re-serialized length, by giving the box an original-bytes length that
        // deliberately differs from the writer's re-encoding (here +7 bytes —
        // standing in for any non-canonical wire form like the compact
        // Relation2 0x85 boolean pair, which re-encodes LONGER).
        let tree = deser_dead_branch_tree();
        let reserialized = serialized_ergo_tree_len(&tree).expect("re-serialize") as u64;
        let mut original_bytes = ergo_primitives::writer::VlqWriter::new();
        ergo_ser::ergo_tree::write_ergo_tree(&mut original_bytes, &tree).expect("write tree");
        let mut script_bytes = original_bytes.result();
        script_bytes.extend_from_slice(&[0u8; 7]); // distinct from `reserialized`
        let self_box = crate::evaluator::EvalBox::simple(0, script_bytes.clone());

        // Hold self_box constant; the only difference between activated 2 and 3
        // is the deserialize-substitution charge, so the delta isolates it.
        let run = |activated: u8| {
            let mut ctx = crate::evaluator::ReductionContext::minimal(500_000, 0);
            ctx.activated_script_version = activated;
            ctx.ergo_tree_version = tree.version;
            ctx.self_box = Some(&self_box);
            let mut cost = CostAccumulator::recording_only();
            verify_spending_proof_with_context_and_cost(&tree, &[], &[], &ctx, &mut cost)
                .expect("dead-branch deserialize tree reduces to TrueProp and verifies");
            cost.total_block_cost()
        };
        let delta = run(3) - run(2);
        assert_eq!(
            delta,
            script_bytes.len() as u64 * COST_PER_TREE_BYTE,
            "V6 deser-subst cost must use self_box.script_bytes.len()={}, not reserialized={reserialized}",
            script_bytes.len(),
        );
        assert_ne!(
            script_bytes.len() as u64,
            reserialized,
            "test is only meaningful when original-bytes length differs from re-serialized length",
        );
    }

    #[test]
    fn deserialize_substitution_cost_uses_original_compact_relation2_wire() {
        // Realistic fixture using a genuine compact Relation2 0x85 boolean-pair
        // wire form — an INTEGRATION check that the two halves of the fix
        // compose: this crate now (a) re-serializes that form canonically (the
        // compact-writer fix) AND (b) costs the deserialize-substitution off the
        // spent box's preserved original bytes. So for this tree the preserved
        // original length, the re-serialized length, and the charged length all
        // AGREE — matching Scala's `ergoTree.bytes.length`. (The synthetic
        // fixture above is what discriminates original-vs-reserialized via a
        // length mismatch; this one additionally guards real parse/preservation
        // and the writer-canon ↔ cost agreement.)
        //
        // body = If(Eq(true, true), true, DeserializeContext[SBoolean])
        // The deserialize node is on the (dead) else branch — Eq(true,true)=true
        // selects the `true` then-branch — so it is never evaluated.
        let bool_const = |b: bool| {
            Box::new(Expr::Const {
                tpe: SigmaType::SBoolean,
                val: SigmaValue::Boolean(b),
            })
        };
        let tree = ErgoTree {
            version: 0,
            has_size: false,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![],
            body: Expr::Op(IrNode {
                opcode: 0x95, // If
                payload: Payload::Three(
                    Box::new(Expr::Op(IrNode {
                        opcode: 0x93, // Eq (Relation2)
                        payload: Payload::Two(bool_const(true), bool_const(true)),
                    })),
                    bool_const(true),
                    Box::new(Expr::Op(IrNode {
                        opcode: 0xD4, // DeserializeContext
                        payload: Payload::DeserializeContext {
                            id: 0,
                            tpe: SigmaType::SBoolean,
                        },
                    })),
                ),
            }),
        };

        // Hand-assembled COMPACT wire (Eq in the 0x85 form). The parse
        // cross-check proves these bytes decode to exactly `tree`:
        //   0x00 header(v0) | 0x95 If
        //   | 0x93 0x85 0x03  Eq(true,true) compact (packed bits 0b11)
        //   | 0x01 0x01       Const(true)  (SBoolean type, value true)
        //   | 0xD4 0x01 0x00  DeserializeContext (type SBoolean, id 0)
        let compact = vec![0x00, 0x95, 0x93, 0x85, 0x03, 0x01, 0x01, 0xD4, 0x01, 0x00];
        let parsed = {
            let mut r = ergo_primitives::reader::VlqReader::new(&compact);
            ergo_ser::ergo_tree::read_ergo_tree(&mut r).expect("compact tree parses")
        };
        assert_eq!(
            parsed, tree,
            "hand-assembled compact bytes must decode to the expected tree",
        );

        // The compact-writer fix re-serializes the Relation2 bool pair back to
        // the same 0x85 form, so re-serialization now equals the preserved
        // compact original BYTE-FOR-BYTE (the divergence is closed from both
        // sides).
        let reserialized = {
            let mut w = ergo_primitives::writer::VlqWriter::new();
            ergo_ser::ergo_tree::write_ergo_tree(&mut w, &tree).expect("re-serialize");
            w.result()
        };
        assert_eq!(
            reserialized, compact,
            "compact writer must re-serialize this tree byte-identically to its original",
        );

        // The box preserves the compact original bytes (as
        // candidate.ergo_tree_bytes() does). Cost must use that length.
        let self_box = crate::evaluator::EvalBox::simple(0, compact.clone());
        let run = |activated: u8| {
            let mut ctx = crate::evaluator::ReductionContext::minimal(500_000, 0);
            ctx.activated_script_version = activated;
            ctx.ergo_tree_version = tree.version;
            ctx.self_box = Some(&self_box);
            let mut cost = CostAccumulator::recording_only();
            verify_spending_proof_with_context_and_cost(&tree, &[], &[], &ctx, &mut cost)
                .expect("dead-branch deserialize tree verifies without error");
            cost.total_block_cost()
        };
        let delta = run(3) - run(2);
        assert_eq!(
            delta,
            compact.len() as u64 * COST_PER_TREE_BYTE,
            "V6 deser-subst cost must track the preserved original length ({})",
            compact.len(),
        );
    }

    // ----- oracle parity -----

    /// A general-`STuple` type of arity != 2 now deserializes (the
    /// `count < 2` reject was dropped from `ergo-ser/src/sigma_type/read.rs`
    /// to match Scala's read-side parity), which makes EQ over such a value
    /// reachable at reduce time for the first time. Scala's
    /// `DataValueComparer.equalDataValues` (sigma-state 6.0.2,
    /// `data/.../DataValueComparer.scala:331`) dispatches its tuple case with
    /// `case tup1: Tuple2[_,_] =>` — it matches ONLY arity 2; any other
    /// tuple arity falls through every case and hits the comparator's final
    /// default, which throws a bare `RuntimeException`.
    ///
    /// Oracle (`ErgoSerdeOracle.scala`, sigma-state 6.0.2, surface `reduce`):
    ///
    /// ```text
    /// reduce 00d1936001040060010400             -> REJECT RuntimeException   (sigmaProp((0,) == (0,)), 1-tuple)
    /// reduce 00d1934804040402040648040404020406 -> REJECT RuntimeException   (sigmaProp((1,2,3) == (1,2,3)), 3-tuple)
    /// ```
    ///
    /// Both trees themselves parse fine (`ergo_tree` surface: ACCEPT) — the
    /// reject is at evaluation, not deserialization.
    #[test]
    fn reduce_tuple_eq_arity_other_than_two_rejects_runtimeexception() {
        for hex_bytes in [
            "00d1936001040060010400",
            "00d1934804040402040648040404020406",
        ] {
            let bytes = hex::decode(hex_bytes).unwrap();
            let mut r = ergo_primitives::reader::VlqReader::new(&bytes);
            let tree = ergo_ser::ergo_tree::read_ergo_tree(&mut r)
                .unwrap_or_else(|e| panic!("tree {hex_bytes} must parse (JVM: ACCEPT): {e:?}"));
            let ctx = crate::evaluator::ReductionContext::minimal(0, 0);
            let mut cost = CostAccumulator::recording_only();
            let err = crate::evaluator::reduce_expr_with_cost(
                &tree.body,
                &ctx,
                &tree.constants,
                &mut cost,
            )
            .expect_err(
                "EQ over a non-2-arity tuple must reject, matching Scala's \
                 DataValueComparer RuntimeException",
            );
            assert!(
                matches!(err, crate::evaluator::EvalError::RuntimeException(_)),
                "expected RuntimeException, got {err:?}"
            );
        }
    }

    /// Discriminator: arity 2 is the one shape Scala's `DataValueComparer`
    /// DOES support, so it must keep reducing (not be swept into the arity
    /// gate above).
    #[test]
    fn reduce_tuple_eq_arity_two_still_reduces() {
        let left = Box::new(Expr::Const {
            tpe: SigmaType::tuple(vec![SigmaType::SInt, SigmaType::SInt]),
            val: SigmaValue::Tuple(vec![SigmaValue::Int(1), SigmaValue::Int(2)].into()),
        });
        let right = Box::new(Expr::Const {
            tpe: SigmaType::tuple(vec![SigmaType::SInt, SigmaType::SInt]),
            val: SigmaValue::Tuple(vec![SigmaValue::Int(1), SigmaValue::Int(2)].into()),
        });
        let eq = Box::new(Expr::Op(IrNode {
            opcode: 0x93, // EQ
            payload: Payload::Two(left, right),
        }));
        let expr = Expr::Op(IrNode {
            opcode: 0xD1, // BoolToSigmaProp
            payload: Payload::One(eq),
        });
        let ctx = crate::evaluator::ReductionContext::minimal(0, 0);
        let mut cost = CostAccumulator::recording_only();
        let sb = crate::evaluator::reduce_expr_with_cost(&expr, &ctx, &[], &mut cost)
            .expect("a 2-tuple EQ is the one arity Scala's comparator supports");
        assert!(matches!(sb, SigmaBoolean::TrivialProp(true)));
    }
}

#[cfg(test)]
mod pre_reduction_check_tests {
    use super::*;

    fn p2pk_trivial() -> SigmaValue {
        SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true).into())
    }

    fn inline_sigmaprop_tree() -> ErgoTree {
        ErgoTree {
            version: 0,
            has_size: false,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: Vec::new(),
            body: Expr::Const {
                tpe: SigmaType::SSigmaProp,
                val: p2pk_trivial(),
            },
        }
    }

    /// A trivially-reducible (P2PK-shaped) tree still verifies cleanly under a
    /// well-formed context — the new pre-reduction checks must not break the
    /// fast path.
    #[test]
    fn trivial_p2pk_clean_ctx_verifies() {
        let tree = inline_sigmaprop_tree();
        let ctx = crate::evaluator::ReductionContext::minimal(500_000, 0);
        let mut cost = CostAccumulator::recording_only();
        let ok = verify_spending_proof_with_context_and_cost(&tree, &[], b"msg", &ctx, &mut cost)
            .expect("trivial P2PK verifies under a clean context");
        assert!(ok);
    }

    /// A ContextExtension key with the high bit set (>= 0x80) must reject the
    /// spend BEFORE the trivial-reduction fast path — Scala `toSigmaContext`
    /// throws at context build, so even a bare P2PK input fails. (Regression
    /// guard: the depth-0 eval_expr check is bypassed by trivial_reduce.)
    #[test]
    fn trivial_p2pk_extension_key_high_bit_rejects() {
        let tree = inline_sigmaprop_tree();
        let mut ctx = crate::evaluator::ReductionContext::minimal(500_000, 0);
        ctx.extension
            .insert(128, (SigmaType::SInt, SigmaValue::Int(42)));
        let mut cost = CostAccumulator::recording_only();
        let res = verify_spending_proof_with_context_and_cost(&tree, &[], b"msg", &ctx, &mut cost);
        assert!(
            res.is_err(),
            "extension key 0x80 must reject even a trivial P2PK spend, got {res:?}"
        );
    }

    /// An off-curve GroupElement constant in the segregated table must reject a
    /// trivially-reducible spend, even though the live (trivial) path never
    /// reads it — Scala curve-validates every GE constant at deserialize.
    #[test]
    fn trivial_p2pk_offcurve_ge_constant_rejects() {
        let mut ge = [0xffu8; 33];
        ge[0] = 0x02; // off-curve x
        let tree = ErgoTree {
            version: 0,
            has_size: false,
            constant_segregation: true,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![
                (SigmaType::SSigmaProp, p2pk_trivial()),
                (
                    SigmaType::SGroupElement,
                    SigmaValue::GroupElement(
                        ergo_primitives::group_element::GroupElement::from_bytes(ge),
                    ),
                ),
            ],
            body: Expr::Op(IrNode {
                opcode: 0x73,
                payload: Payload::ConstPlaceholder { index: 0 },
            }),
        };
        let ctx = crate::evaluator::ReductionContext::minimal(500_000, 0);
        let mut cost = CostAccumulator::recording_only();
        let res = verify_spending_proof_with_context_and_cost(&tree, &[], b"msg", &ctx, &mut cost);
        assert!(
            res.is_err(),
            "off-curve GE constant must reject even a trivial spend, got {res:?}"
        );
    }
}

#[cfg(test)]
mod context_extension_evaluated_value_tests {
    //! Oracle parity for ContextExtension entries encoded as non-`Constant`
    //! `EvaluatedValue` nodes. Every expectation below is a verdict/cost the
    //! Scala reference stack (sigma-state 6.0.2 + ergo-core 6.0.2) produced;
    //! the vectors are pinned in
    //! `test-vectors/scala/context_extension_evaluated_values.json`.

    use ergo_primitives::cost::{CostAccumulator, JitCost};
    use ergo_primitives::reader::VlqReader;
    use ergo_ser::input::read_context_extension;

    use crate::evaluator::{reduce_expr_with_cost, ReductionContext};

    // ----- helpers -----

    /// The Scala-emitted ContextExtension block from the oracle vector:
    /// var 1 = `Tuple(IntConstant(1), IntConstant(2))` (`0x86`),
    /// var 2 = `ConcreteCollection(7, 8 : Int)` (`0x83`).
    const ORACLE_EXTENSION_HEX: &str = "020186020402040402830204040e0410";

    fn from_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// Reduce `tree_hex` under the oracle's dummy context with the oracle's
    /// extension bound, returning `(sigma-boolean hex, jit cost)`.
    fn reduce_with_oracle_extension(tree_hex: &str) -> Result<(String, u64), String> {
        let tree_bytes = from_hex(tree_hex);
        let mut r = VlqReader::new(&tree_bytes);
        let tree = ergo_ser::ergo_tree::read_ergo_tree(&mut r).map_err(|e| format!("{e:?}"))?;

        let ext_bytes = from_hex(ORACLE_EXTENSION_HEX);
        let mut er = VlqReader::new(&ext_bytes);
        let ext = read_context_extension(&mut er).map_err(|e| format!("{e:?}"))?;

        let ctx = ReductionContext {
            extension: ext.values,
            ergo_tree_version: tree.version,
            ..ReductionContext::minimal_v6(0, 0)
        };
        let mut cost = CostAccumulator::new(JitCost::from_block_cost(1_000_000).expect("limit"));
        let sb = reduce_expr_with_cost(&tree.body, &ctx, &tree.constants, &mut cost)
            .map_err(|e| format!("{e:?}"))?;
        let mut w = ergo_primitives::writer::VlqWriter::new();
        ergo_ser::sigma_value::write_sigma_boolean(&mut w, &sb).map_err(|e| format!("{e:?}"))?;
        Ok((
            w.result().iter().map(|b| format!("{b:02x}")).collect(),
            cost.total().value(),
        ))
    }

    // ----- oracle parity -----

    /// The whole point of the fix: a transaction whose input extension carries
    /// a `Tuple` node is mined by the Scala node, and a script that never
    /// reads the var still reduces to `TrivialProp(true)` at cost 16. Before
    /// the fix the extension failed to PARSE, so the Rust node rejected a
    /// block the reference accepts — a reject-valid stall.
    #[test]
    fn true_leaf_with_tuple_node_extension_reduces_to_scala_verdict() {
        assert_eq!(
            reduce_with_oracle_extension("10010101d17300"),
            Ok(("d3".to_string(), 16)),
        );
    }

    /// `getVar[(Int, Int)](1).isDefined` — Scala's `getVar` matches on the
    /// declared `STuple` type and hands back `Tuple.value`, so the option is
    /// `Some` and `isDefined` is true. Cost 35.
    #[test]
    fn tuple_node_var_is_defined_matches_scala() {
        assert_eq!(
            reduce_with_oracle_extension("1000d1e6e30158"),
            Ok(("d3".to_string(), 35)),
        );
    }

    /// `getVar[(Int, Int)](1).get._1 == 1` — Scala REJECTS: `Tuple.value` is a
    /// `Coll`, not a `Tuple2`, so `Value.checkType` at `OptionGet` throws
    /// `InterpreterException("Invalid type returned by evaluator ... resulting
    /// value: Coll(1,2)")`. We must reject too: a tuple-node context var is
    /// unusable as a tuple, and accepting it would be an accept-invalid fork.
    #[test]
    fn tuple_node_var_select_field_rejects_like_scala() {
        let res = reduce_with_oracle_extension("10010402d1938ce4e30158017300");
        assert!(
            res.is_err(),
            "a Tuple-node context var must not satisfy a tuple-typed consumer \
             (Scala throws InterpreterException), got {res:?}"
        );
    }

    /// `getVar[Coll[Int]](2).get(0) == 7` — a `ConcreteCollection` (0x83)
    /// context var IS usable: `EvaluatedCollection.value` is a real `Coll`.
    /// Scala ACCEPTs at cost 75.
    #[test]
    fn concrete_collection_var_by_index_matches_scala() {
        assert_eq!(
            reduce_with_oracle_extension("10020400040ed193b2e4e302107300007301"),
            Ok(("d3".to_string(), 75)),
        );
    }
}

#[cfg(test)]
mod evaluated_value_reduce_parity_tests {
    //! Reduce-surface parity for the remaining `EvaluatedValue` forms and for
    //! `getVar` / `getReg` type-mismatch semantics. Every verdict and JIT cost
    //! is the JVM's, produced by
    //! `scripts/jvm_evaluated_value_oracle/EvaluatedValueOracle.scala` and
    //! pinned in `test-vectors/scala/evaluated_value_forms.json` /
    //! `test-vectors/scala/get_var_type_mismatch.json`.

    use ergo_primitives::cost::{CostAccumulator, JitCost};
    use ergo_primitives::reader::VlqReader;
    use ergo_ser::input::read_context_extension;
    use ergo_ser::register::read_registers;
    use ergo_ser::sigma_type::SigmaType;
    use ergo_ser::sigma_value::SigmaValue;

    use crate::evaluator::{reduce_expr_with_cost, EvalBox, ReductionContext};

    // ----- helpers -----

    fn from_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// Reduce `tree_hex` with `ext_hex` bound as the SELF input's extension and
    /// `reg_hex` (a full register block, count byte first) as SELF's registers.
    fn reduce(tree_hex: &str, ext_hex: &str, reg_hex: &str) -> Result<(String, u64), String> {
        let tree_bytes = from_hex(tree_hex);
        let mut r = VlqReader::new(&tree_bytes);
        let tree = ergo_ser::ergo_tree::read_ergo_tree(&mut r).map_err(|e| format!("{e:?}"))?;

        let ext_bytes = from_hex(ext_hex);
        let mut er = VlqReader::new(&ext_bytes);
        let ext = read_context_extension(&mut er).map_err(|e| format!("{e:?}"))?;

        let reg_bytes = from_hex(reg_hex);
        let mut rr = VlqReader::new(&reg_bytes);
        let regs = read_registers(&mut rr).map_err(|e| format!("{e:?}"))?;
        let mut self_box = EvalBox::simple(0, tree_bytes.clone());
        for (i, rv) in regs.registers.iter().enumerate() {
            self_box.registers[i] = Some(rv.clone());
        }
        let inputs = [self_box];

        let ctx = ReductionContext {
            self_box: Some(&inputs[0]),
            inputs: &inputs,
            extension: ext.values,
            ergo_tree_version: tree.version,
            ..ReductionContext::minimal_v6(0, 0)
        };
        let mut cost = CostAccumulator::new(JitCost::from_block_cost(1_000_000).expect("limit"));
        let sb = reduce_expr_with_cost(&tree.body, &ctx, &tree.constants, &mut cost)
            .map_err(|e| format!("{e:?}"))?;
        let mut w = ergo_primitives::writer::VlqWriter::new();
        ergo_ser::sigma_value::write_sigma_boolean(&mut w, &sb).map_err(|e| format!("{e:?}"))?;
        Ok((
            w.result().iter().map(|b| format!("{b:02x}")).collect(),
            cost.total().value(),
        ))
    }

    const NO_REGS: &str = "00";
    const NO_EXT: &str = "00";

    // ----- oracle parity: GroupGenerator (0x82) -----

    /// `sigmaProp(getVar[GroupElement](1).get == groupGenerator)` over an
    /// extension whose var 1 is the `GroupGenerator` NODE. Scala's
    /// `GroupGenerator.value` is `CryptoConstants.dlogGroup.generator`, so the
    /// comparison holds. ACCEPT, cost 222.
    #[test]
    fn group_generator_extension_var_equals_generator_matches_scala() {
        assert_eq!(
            reduce("1000d193e4e3010782", "010182", NO_REGS),
            Ok(("d3".to_string(), 222)),
        );
    }

    /// `sigmaProp(getVar[GroupElement](1).isDefined)`. ACCEPT, cost 35.
    #[test]
    fn group_generator_extension_var_is_defined_matches_scala() {
        assert_eq!(
            reduce("1000d1e6e30107", "010182", NO_REGS),
            Ok(("d3".to_string(), 35)),
        );
    }

    /// `sigmaProp(SELF.R4[GroupElement].get == groupGenerator)` over an R4
    /// holding the node. ACCEPT, cost 272 — identical to the group-element
    /// CONSTANT control below, which is the point: the node and the constant
    /// are value-equivalent and differ only in wire form.
    #[test]
    fn group_generator_register_equals_generator_matches_scala() {
        assert_eq!(
            reduce("1000d193e4c6a7040782", NO_EXT, "0182"),
            Ok(("d3".to_string(), 272)),
        );
    }

    #[test]
    fn group_element_constant_register_equals_generator_matches_scala_control() {
        assert_eq!(
            reduce(
                "1000d193e4c6a7040782",
                NO_EXT,
                "01070279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            ),
            Ok(("d3".to_string(), 272)),
        );
    }

    // ----- oracle parity: TrueLeaf / FalseLeaf (0x7f / 0x80) -----

    /// `sigmaProp(getVar[Boolean](1).get)` over a `TrueLeaf`-encoded var.
    /// ACCEPT `d3` (true), cost 40; the `FalseLeaf` twin gives `d2` (false)
    /// at the same cost.
    #[test]
    fn true_leaf_extension_var_reduces_to_scala_verdict() {
        assert_eq!(
            reduce("1000d1e4e30101", "01017f", NO_REGS),
            Ok(("d3".to_string(), 40)),
        );
    }

    #[test]
    fn false_leaf_extension_var_reduces_to_scala_verdict() {
        assert_eq!(
            reduce("1000d1e4e30101", "010180", NO_REGS),
            Ok(("d2".to_string(), 40)),
        );
    }

    /// `sigmaProp(SELF.R4[Boolean].get)` over a `7f`-encoded R4. ACCEPT, 90.
    #[test]
    fn true_leaf_register_reduces_to_scala_verdict() {
        assert_eq!(
            reduce("1000d1e4c6a70401", NO_EXT, "017f"),
            Ok(("d3".to_string(), 90)),
        );
    }

    // ----- oracle parity: ConcreteCollectionBooleanConstant (0x85) -----

    /// `sigmaProp(getVar[Coll[Boolean]](1).get(0))` over a packed `0x85`
    /// boolean collection `(true, false)`. ACCEPT, cost 71.
    #[test]
    fn bool_collection_extension_var_by_index_matches_scala() {
        assert_eq!(
            reduce("10010400d1b2e4e3010d730000", "0101850201", NO_REGS),
            Ok(("d3".to_string(), 71)),
        );
    }

    /// `sigmaProp(SELF.R4[Coll[Boolean]].get(0))`. ACCEPT, cost 121.
    #[test]
    fn bool_collection_register_by_index_matches_scala() {
        assert_eq!(
            reduce("10010400d1b2e4c6a7040d730000", NO_EXT, "01850201"),
            Ok(("d3".to_string(), 121)),
        );
    }

    // ----- oracle parity: AND / OR / XorOf over boolean collections (#311) -----
    //
    // Every verdict and cost asserted here is loaded from
    // `test-vectors/scala/bool_collection_logical_cost.json`, whose `expected`
    // field is the live JVM oracle's verbatim `ACCEPT P:<sigma>|<cost>` line
    // (sigmastate 6.0.2, `scripts/jvm_serde_oracle`, `difftest --oracle`).
    // The tests name the vector; the file holds the number — they cannot
    // drift apart.
    //
    // Derivation: the packed 0x85 form deserializes on the JVM into a plain
    // `ConcreteCollection` of `BooleanConstant` items
    // (ConcreteCollectionBooleanConstantSerializer.scala:35-48), so
    // `ConcreteCollection.eval` (values.scala:858-869) charges Fixed(20) once
    // plus `Constant.eval` Fixed(5) per item (values.scala:351, 380).
    // `AND`/`OR` (trees.scala:270-283 / 199-212) hand `addSeqCost` the number
    // of items their short-circuiting loop VISITED; `XorOf` (trees.scala:239-
    // 245) charges the full length.

    #[derive(serde::Deserialize)]
    struct BoolCollVector {
        id: String,
        tree_hex: String,
        /// Context-extension block bound to SELF's input; absent = empty.
        #[serde(default)]
        ext_hex: Option<String>,
        /// The oracle's verbatim `ACCEPT P:<sigma_hex>|<jit_cost>` line.
        expected: String,
    }

    #[derive(serde::Deserialize)]
    struct BoolCollVectorFile {
        vectors: Vec<BoolCollVector>,
    }

    const BOOL_COLL_VECTORS_JSON: &str =
        include_str!("../../test-vectors/scala/bool_collection_logical_cost.json");

    fn bool_coll_vectors() -> Vec<BoolCollVector> {
        serde_json::from_str::<BoolCollVectorFile>(BOOL_COLL_VECTORS_JSON)
            .expect("parse bool_collection_logical_cost.json")
            .vectors
    }

    /// Reduce the named vector and compare against the JVM's line.
    fn assert_bool_coll_vector(id: &str) {
        let vectors = bool_coll_vectors();
        let v = vectors
            .iter()
            .find(|v| v.id == id)
            .unwrap_or_else(|| panic!("vector {id} missing from JSON"));
        let payload = v
            .expected
            .strip_prefix("ACCEPT P:")
            .unwrap_or_else(|| panic!("vector {id}: expected `ACCEPT P:…`, got {}", v.expected));
        let (sigma, cost) = payload
            .split_once('|')
            .unwrap_or_else(|| panic!("vector {id}: malformed expected {}", v.expected));
        let cost: u64 = cost.parse().expect("jit cost");
        let ext = v.ext_hex.as_deref().unwrap_or(NO_EXT);
        assert_eq!(
            reduce(&v.tree_hex, ext, NO_REGS),
            Ok((sigma.to_string(), cost)),
            "vector {id} ({})",
            v.tree_hex
        );
    }

    /// Every id the tests below assert. A JSON row not on this list is a
    /// pinned number nobody checks — `bool_coll_vectors_all_asserted` fails.
    const BOOL_COLL_VECTOR_IDS: &[&str] = &[
        "and_packed_ftt",
        "or_packed_ftt",
        "xorof_packed_ftt",
        "and_unpacked_fft",
        "and_coll_boolean_constant",
        "and_packed_empty",
        "and_packed_33_first_false",
        "and_packed_33_all_true",
        "and_packed_32_first_false",
        "or_packed_65_first_true",
        "or_packed_65_all_false",
        "or_packed_64_first_true",
        "xorof_packed_33",
        "and_getvar_33_first_false",
        "or_getvar_65_first_true",
    ];

    #[test]
    fn bool_coll_vectors_all_asserted() {
        let mut in_json: Vec<String> = bool_coll_vectors().into_iter().map(|v| v.id).collect();
        let mut asserted: Vec<String> =
            BOOL_COLL_VECTOR_IDS.iter().map(|s| s.to_string()).collect();
        in_json.sort();
        asserted.sort();
        assert_eq!(
            in_json, asserted,
            "JSON rows and asserted ids must match 1:1"
        );
    }

    /// THE #311 vector: `sigmaProp(AND(Coll[Boolean](false, true, true)))`,
    /// packed 0x85. 15 (BoolToSigmaProp) + 20 + 3·5 (coll) + 10 + 5 (AND,
    /// 1 item visited). Pre-fix Rust charged the flat 20 for the collection.
    // ledger: OP-0x83, OP-0x96, EVAL-const-inline
    #[test]
    fn and_over_packed_bool_collection_matches_scala_cost() {
        assert_bool_coll_vector("and_packed_ftt");
    }

    /// `sigmaProp(OR(Coll[Boolean](false, true, true)))`, packed.
    // ledger: OP-0x83, OP-0x97, EVAL-const-inline
    #[test]
    fn or_over_packed_bool_collection_matches_scala_cost() {
        assert_bool_coll_vector("or_packed_ftt");
    }

    /// `sigmaProp(XorOf(Coll[Boolean](false, true, true)))`, packed.
    // ledger: OP-0x83, EVAL-const-inline
    #[test]
    fn xor_of_over_packed_bool_collection_matches_scala_cost() {
        assert_bool_coll_vector("xorof_packed_ftt");
    }

    /// Control: the UNPACKED 0x83 form with explicit FalseLeaf/FalseLeaf/
    /// TrueLeaf children costs the same as the packed form — the packed form
    /// must not be cheaper than what it abbreviates.
    // ledger: OP-0x83, OP-0x96, EVAL-const-inline
    #[test]
    fn and_over_unpacked_bool_collection_matches_scala_cost() {
        assert_bool_coll_vector("and_unpacked_fft");
    }

    /// Control: a `Coll[Boolean]` CONSTANT (type code 0x0d) is one Constant
    /// node — Fixed(5), no per-item charge.
    // ledger: OP-0x96, EVAL-const-inline
    #[test]
    fn and_over_coll_boolean_constant_matches_scala_cost() {
        assert_bool_coll_vector("and_coll_boolean_constant");
    }

    /// Empty packed collection: `AND(Coll[Boolean]())` is `true`; the
    /// PerItemCost formula still charges one chunk at n = 0.
    // ledger: OP-0x83, OP-0x96
    #[test]
    fn and_over_empty_packed_bool_collection_matches_scala_cost() {
        assert_bool_coll_vector("and_packed_empty");
    }

    /// Short-circuit cost across the 32-item AND chunk boundary: 33 packed
    /// items, first `false` — Scala visits 1 item (1 chunk); charging the
    /// full 33 would be 2 chunks.
    // ledger: OP-0x83, OP-0x96, EVAL-const-inline
    #[test]
    fn and_33_items_first_false_charges_visited_prefix_like_scala() {
        assert_bool_coll_vector("and_packed_33_first_false");
    }

    /// Same 33 items, all `true`: no short-circuit, 2 chunks.
    // ledger: OP-0x83, OP-0x96, EVAL-const-inline
    #[test]
    fn and_33_items_all_true_charges_two_chunks_like_scala() {
        assert_bool_coll_vector("and_packed_33_all_true");
    }

    /// 32 items, first `false`: below the boundary the visited prefix and
    /// the full length both round to 1 chunk.
    // ledger: OP-0x83, OP-0x96, EVAL-const-inline
    #[test]
    fn and_32_items_first_false_matches_scala_cost() {
        assert_bool_coll_vector("and_packed_32_first_false");
    }

    /// OR's chunk is 64: 65 packed items, first `true` — 1 visited, 1 chunk.
    // ledger: OP-0x83, OP-0x97, EVAL-const-inline
    #[test]
    fn or_65_items_first_true_charges_visited_prefix_like_scala() {
        assert_bool_coll_vector("or_packed_65_first_true");
    }

    /// 65 items, all `false`: no short-circuit, 2 chunks.
    // ledger: OP-0x83, OP-0x97, EVAL-const-inline
    #[test]
    fn or_65_items_all_false_charges_two_chunks_like_scala() {
        assert_bool_coll_vector("or_packed_65_all_false");
    }

    /// 64 items, first `true`: below the boundary.
    // ledger: OP-0x83, OP-0x97, EVAL-const-inline
    #[test]
    fn or_64_items_first_true_matches_scala_cost() {
        assert_bool_coll_vector("or_packed_64_first_true");
    }

    /// XorOf never short-circuits: 33 items → 2 chunks.
    // ledger: OP-0x83, EVAL-const-inline
    #[test]
    fn xor_of_33_items_charges_full_length_like_scala() {
        assert_bool_coll_vector("xorof_packed_33");
    }

    /// Runtime-produced collection, not a literal: `sigmaProp(AND(getVar
    /// [Coll[Boolean]](1).get))` over an extension var holding 33 booleans,
    /// first `false`. The visited-prefix rule applies to whatever value
    /// reaches `AND`, not only to 0x85/0x83 literals.
    // ledger: OP-0x96
    #[test]
    fn and_over_getvar_33_first_false_charges_visited_prefix_like_scala() {
        assert_bool_coll_vector("and_getvar_33_first_false");
    }

    /// `sigmaProp(OR(getVar[Coll[Boolean]](1).get))` over 65 booleans,
    /// first `true` — the OR twin on the runtime path.
    // ledger: OP-0x97
    #[test]
    fn or_over_getvar_65_first_true_charges_visited_prefix_like_scala() {
        assert_bool_coll_vector("or_getvar_65_first_true");
    }

    // ----- oracle parity: getVar / getReg type-mismatch semantics -----

    /// THE fork vector. Extension var 1 holds an `Int`; the script asks for a
    /// `Long`. Scala's `CContext.getVar` throws
    /// `InvalidType("Cannot getVar[Long](1): invalid type of value
    /// TestValue(5) at id=1")` for a PRESENT var of the wrong type — it does
    /// NOT return `None`. Rust used to return `Opt(None)`, so
    /// `sigmaProp(getVar[Long](1).isDefined)` reduced to `false` and
    /// `... == false` scripts SUCCEEDED against an input the reference node
    /// rejects: accept-invalid.
    #[test]
    fn get_var_type_mismatch_on_present_var_rejects_like_scala() {
        let res = reduce("1000d1e6e30105", "01010404", NO_REGS);
        assert!(
            res.is_err(),
            "a present context var of the wrong type must fail the spend \
             (Scala throws InvalidType), got {res:?}"
        );
        // ...and the negated form, which is the one an attacker would use to
        // turn the silent `None` into a satisfied script.
        let negated = reduce("1000d1efe6e30105", "01010404", NO_REGS);
        assert!(negated.is_err(), "got {negated:?}");
    }

    /// The other half of the same rule: an ABSENT slot is `None`, not an
    /// error. `sigmaProp(getVar[Long](1).isDefined)` over an empty extension
    /// reduces to `d2` (false) at cost 35, and its negation to `d3` at 50.
    #[test]
    fn get_var_absent_slot_returns_none_like_scala() {
        assert_eq!(
            reduce("1000d1e6e30105", NO_EXT, NO_REGS),
            Ok(("d2".to_string(), 35)),
        );
        assert_eq!(
            reduce("1000d1efe6e30105", NO_EXT, NO_REGS),
            Ok(("d3".to_string(), 50)),
        );
    }

    /// Control: a matching type still resolves. `getVar[Int](1)` over the same
    /// `Int` var — ACCEPT `d3`, cost 35.
    #[test]
    fn get_var_matching_type_still_resolves() {
        assert_eq!(
            reduce("1000d1e6e30104", "01010404", NO_REGS),
            Ok(("d3".to_string(), 35)),
        );
    }

    /// The register analogue behaves the same way and was already correct:
    /// `SELF.R4[Long].isDefined` over an `Int` R4 throws
    /// `InvalidType("Cannot getReg[Long](4)")`, while an absent R4 is `None`
    /// (`d2`, cost 85).
    #[test]
    fn get_reg_type_mismatch_on_present_register_rejects_like_scala() {
        let res = reduce("1000d1e6c6a70405", NO_EXT, "010404");
        assert!(res.is_err(), "got {res:?}");
        assert_eq!(
            reduce("1000d1e6c6a70405", NO_EXT, NO_REGS),
            Ok(("d2".to_string(), 85)),
        );
    }

    // ----- helpers: decoded-value sanity -----

    /// The `0x82` node decodes to the generator-valued group element the
    /// evaluator materializes, not to an opaque marker.
    #[test]
    fn group_generator_value_is_the_secp256k1_generator() {
        let bytes = from_hex("010182");
        let mut r = VlqReader::new(&bytes);
        let ext = read_context_extension(&mut r).unwrap();
        assert_eq!(
            ext.values[&1],
            (SigmaType::SGroupElement, SigmaValue::GroupGenerator)
        );
        assert_eq!(
            ergo_ser::sigma_value::SECP256K1_GENERATOR,
            crate::evaluator::SECP256K1_GENERATOR
        );
    }
}

#[cfg(test)]
mod soft_fork_condition_tests {
    use super::*;
    use crate::evaluator::EvalError;
    use ergo_primitives::reader::VlqReader;

    // ----- helpers -----

    fn tree(hex: &str) -> ErgoTree {
        let bytes = hex::decode(hex).unwrap();
        // Parse under the default context (activated 1), as a stored box is.
        ergo_ser::ergo_tree::read_ergo_tree(&mut VlqReader::new(&bytes)).unwrap()
    }

    fn verify_at(tree: &ErgoTree, activated: u8) -> Result<bool, VerifySpendingError> {
        let ctx = super::super::evaluator::ReductionContext {
            activated_script_version: activated,
            ergo_tree_version: tree.version,
            ..super::super::evaluator::ReductionContext::minimal(0, 0)
        };
        verify_spending_proof_with_context(tree, &[], &[], &ctx)
    }

    // ----- happy path -----

    /// `Interpreter.scala:325-328`: a tree at or below the activated version
    /// proceeds to reduction (sigmaProp(true) with an empty proof verifies).
    #[test]
    fn spend_tree_version_at_or_below_activated_proceeds() {
        assert!(verify_at(&tree("0b0208d3"), 3).unwrap());
        assert!(verify_at(&tree("0a0208d3"), 2).unwrap());
        assert!(verify_at(&tree("080208d3"), 0).unwrap());
    }

    #[test]
    fn signed_negative_activation_rejects_before_reduction_or_soft_fork() {
        for activated in [-1i8, -57, -128] {
            for hex in ["080208d3", "0d0208d3"] {
                assert!(matches!(
                    verify_at(&tree(hex), activated as u8),
                    Err(VerifySpendingError::Eval(
                        super::super::evaluator::EvalError::TreeVersionAboveActivated {
                            activated_script_version,
                            ..
                        }
                    )) if activated_script_version == activated
                ));
            }
        }
        // -128 - 1 wraps back to 127: the unsupported-activation path remains.
        assert!(verify_at(&tree("0d0208d3"), 127).unwrap());
    }

    /// `Interpreter.scala:304-318`: an activated version this interpreter does
    /// not implement AND a tree needing it → accepted without verification.
    #[test]
    fn spend_under_unsupported_activation_accepts_future_tree_unverified() {
        assert!(verify_at(&tree("0d0208d3"), 4).unwrap());
    }

    #[test]
    fn signing_reduction_cannot_turn_verifier_future_script_skip_into_true() {
        let tree = tree("0d0208d3");
        let context = super::super::evaluator::ReductionContext {
            activated_script_version: 4,
            ergo_tree_version: tree.version,
            ..super::super::evaluator::ReductionContext::minimal(0, 0)
        };
        let mut cost = CostAccumulator::new(JitCost::from_jit(1000));
        assert!(reduce_ergo_tree_with_context_and_cost(&tree, &context, &mut cost).is_err());
        assert_eq!(cost.total(), JitCost::ZERO);
        assert!(
            verify_spending_proof_with_context_and_cost(&tree, &[], &[], &context, &mut cost,)
                .unwrap()
        );
        assert_eq!(cost.total(), JitCost::ZERO);
    }

    #[test]
    fn signing_reduction_rejects_soft_forked_unparsed_tree() {
        use crate::evaluator::{ReductionContext, RuleStatus};

        // JVM soft-fork-wrapped.json: a sized IntConstant fails rule 1001.
        let tree = tree("08020402");
        assert!(matches!(&tree.body, Expr::Unparsed(t)
            if t.validation_error.as_ref().map(|e| e.0) == Some(1001)));
        for activated in [2, 3] {
            let mut context = ReductionContext {
                activated_script_version: activated,
                ergo_tree_version: tree.version,
                ..ReductionContext::minimal(0, 0)
            };
            context
                .validation_settings
                .0
                .insert(1001, RuleStatus::Replaced(2000));
            let mut cost = CostAccumulator::recording_only();
            cost.add(JitCost::from_jit(170)).unwrap();
            let error = reduce_ergo_tree_with_context_and_cost(&tree, &context, &mut cost)
                .expect_err("an unrecognized script must not become a signable True proposition");
            assert!(error.to_string().contains("cannot reduce"), "{error}");
            assert_eq!(cost.total(), JitCost::from_jit(170));

            // Consensus still accepts the replaced parser rule and charges the
            // same five block units as the JVM, on top of the existing cost.
            assert!(verify_spending_proof_with_context_and_cost(
                &tree,
                &[],
                &[],
                &context,
                &mut cost,
            )
            .unwrap());
            assert_eq!(cost.total(), JitCost::from_jit(220));
            context.validation_settings.0.clear();
            assert!(verify_spending_proof_with_context(&tree, &[], &[], &context).is_err());
        }
    }

    #[test]
    fn signing_reduction_rejects_soft_forked_deserialize_validation() {
        use crate::evaluator::{ReductionContext, RuleStatus};
        use ergo_ser::sigma_value::CollValue;

        // sigmaProp(deserializeContext[Boolean](0)); the supplied IntConstant
        // parses, but substitution raises type-mismatch validation rule 1000.
        let tree = tree("00d1d40100");
        for activated in [2, 3] {
            let mut context = ReductionContext {
                activated_script_version: activated,
                ergo_tree_version: tree.version,
                ..ReductionContext::minimal(0, 0)
            };
            context.extension.insert(
                0,
                (
                    SigmaType::coll(SigmaType::SByte),
                    SigmaValue::Coll(CollValue::Bytes(vec![0x04, 0x02])),
                ),
            );
            context
                .validation_settings
                .0
                .insert(1000, RuleStatus::Replaced(2000));
            let mut cost = CostAccumulator::recording_only();
            cost.add(JitCost::from_jit(170)).unwrap();
            let error = reduce_ergo_tree_with_context_and_cost(&tree, &context, &mut cost)
                .expect_err("a substitution validation fallback must not be signable");
            assert!(error.to_string().contains("cannot reduce"), "{error}");

            // The verifier retains the substitution context, discards partial
            // charges and snaps the inline True constant on both sides of A6.
            let mut cost = CostAccumulator::recording_only();
            cost.add(JitCost::from_jit(170)).unwrap();
            assert!(verify_spending_proof_with_context_and_cost(
                &tree,
                &[],
                &[],
                &context,
                &mut cost,
            )
            .unwrap());
            assert_eq!(cost.total(), JitCost::from_jit(270));
            context.validation_settings.0.clear();
            assert!(verify_spending_proof_with_context(&tree, &[], &[], &context).is_err());

            // A supported payload still reduces normally, even while the rule
            // is replaced: rejecting a fallback must not disable deserialize.
            context
                .validation_settings
                .0
                .insert(1000, RuleStatus::Replaced(2000));
            context.extension.get_mut(&0).unwrap().1 =
                SigmaValue::Coll(CollValue::Bytes(vec![0x7f]));
            assert_eq!(
                reduce_ergo_tree_with_context_and_cost(
                    &tree,
                    &context,
                    &mut CostAccumulator::recording_only(),
                )
                .unwrap(),
                SigmaBoolean::TrivialProp(true),
            );
        }
    }

    // ----- error paths -----

    /// A v3 tree box is legally created under header version 1..3 but
    /// script-spending it at activated 2 is an InterpreterException (JVM
    /// `verify@2 0b0208d3` → REJECT InterpreterException); a v5 tree can never
    /// be script-spent below activated 2.
    #[test]
    fn spend_tree_version_above_activated_is_rejected_before_reduction() {
        for (hex, activated) in [("0b0208d3", 2u8), ("0d0208d3", 1), ("0c0208d3", 3)] {
            let t = tree(hex);
            match verify_at(&t, activated) {
                Err(VerifySpendingError::Eval(
                    super::super::evaluator::EvalError::TreeVersionAboveActivated {
                        tree_version,
                        activated_script_version,
                    },
                )) => {
                    assert_eq!(tree_version, t.version);
                    assert_eq!(activated_script_version, activated as i8);
                }
                other => panic!(
                    "{hex} at activated {activated}: expected the version reject, got {other:?}"
                ),
            }
        }
    }

    // ----- depth of propositions built during evaluation -----
    //
    // Verification has no bound; a local script policy and signing apply the
    // reader bound. The full prover/verifier round-trip at the reader bound
    // lives in ergo-wallet (proving_internal_consistency.rs); here the entries
    // both sides share are pinned: `reduce_ergo_tree_with_context_and_cost` is
    // the prover-side reduction and `verify_spending_proof_with_context_and_cost`
    // the verifier-side.

    /// A `Fold` over a context-extension `Coll[Byte]` as an in-memory AST:
    /// each fold step appends the fixed `pk` to the accumulating `CAND`, so
    /// the reduced tree's depth is `extension length + 1`.
    fn fold_and_chain_tree(pk: &SigmaBoolean) -> ErgoTree {
        let sigma_and = Expr::Op(IrNode {
            opcode: 0xEA, // SigmaAnd
            payload: Payload::SigmaCollection {
                items: vec![
                    // acc — the first field of the fold's (acc, item) tuple.
                    Expr::Op(IrNode {
                        opcode: 0x8C, // SelectField
                        payload: Payload::SelectField {
                            input: Box::new(Expr::Op(IrNode {
                                opcode: 0x72, // ValUse
                                payload: Payload::ValUse { id: 1 },
                            })),
                            field_idx: 1,
                        },
                    }),
                    Expr::Const {
                        tpe: SigmaType::SSigmaProp,
                        val: SigmaValue::SigmaProp(pk.clone().into()),
                    },
                ],
            },
        });
        ErgoTree {
            version: 0,
            has_size: false,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: Vec::new(),
            body: Expr::Op(IrNode {
                opcode: 0xB0, // Fold
                payload: Payload::Three(
                    Box::new(Expr::Op(IrNode {
                        opcode: 0xE4, // OptionGet
                        payload: Payload::One(Box::new(Expr::Op(IrNode {
                            opcode: 0xE3, // GetVar
                            payload: Payload::GetVar {
                                var_id: 1,
                                tpe: SigmaType::coll(SigmaType::SByte),
                            },
                        }))),
                    })),
                    Box::new(Expr::Const {
                        tpe: SigmaType::SSigmaProp,
                        val: SigmaValue::SigmaProp(pk.clone().into()),
                    }),
                    Box::new(Expr::Op(IrNode {
                        opcode: 0xD9, // FuncValue
                        payload: Payload::FuncValue {
                            // Single (acc, item) tuple parameter, as the
                            // reference compiler emits for `{(acc, b) => ...}`.
                            args: vec![(
                                1,
                                Some(SigmaType::tuple(vec![
                                    SigmaType::SSigmaProp,
                                    SigmaType::SByte,
                                ])),
                            )],
                            body: Box::new(sigma_and),
                        },
                    })),
                ),
            }),
        }
    }

    fn fold_tree_context(ext_len: usize) -> crate::evaluator::ReductionContext<'static> {
        use ergo_ser::sigma_value::CollValue;
        let mut ctx = crate::evaluator::ReductionContext::minimal(0, 0);
        ctx.ergo_tree_version = 0; // v0 tree; keep <= activated
        ctx.extension.insert(
            1,
            (
                SigmaType::coll(SigmaType::SByte),
                SigmaValue::Coll(CollValue::Bytes(vec![0u8; ext_len])),
            ),
        );
        // The tree inlines its own `pk` constant (the generator); the context
        // only supplies the extension the fold walks.
        ctx
    }

    /// The fold chain built and then dropped: the script's value is the second
    /// field of `(chain, true)`, so it reduces to `true` at any chain depth.
    fn discarded_fold_chain_tree(pk: &SigmaBoolean) -> ErgoTree {
        let mut tree = fold_and_chain_tree(pk);
        let chain = std::mem::replace(
            &mut tree.body,
            Expr::Const {
                tpe: SigmaType::SBoolean,
                val: SigmaValue::Boolean(false),
            },
        );
        tree.body = Expr::Op(IrNode {
            opcode: 0x8C, // SelectField
            payload: Payload::SelectField {
                input: Box::new(Expr::Op(IrNode {
                    opcode: 0x86, // Tuple
                    payload: Payload::Tuple {
                        items: vec![
                            chain,
                            Expr::Const {
                                tpe: SigmaType::SSigmaProp,
                                val: SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true).into()),
                            },
                        ],
                    },
                })),
                field_idx: 2,
            },
        });
        tree
    }

    fn generator_pk() -> SigmaBoolean {
        use k256::elliptic_curve::group::GroupEncoding;
        let point = k256::ProjectivePoint::GENERATOR.to_affine().to_bytes();
        SigmaBoolean::ProveDlog(ergo_primitives::group_element::GroupElement::from_bytes(
            point.into(),
        ))
    }

    /// Reduce as spending validation does, returning the proposition.
    fn reduce_for_verification(
        tree: &ErgoTree,
        ctx: &crate::evaluator::ReductionContext<'_>,
    ) -> Result<SigmaBoolean, VerifySpendingError> {
        reduce_ergo_tree_inner(
            tree,
            ctx,
            &mut CostAccumulator::recording_only(),
            ReductionPurpose::Verification,
        )
    }

    fn assert_depth_policy(err: &VerifySpendingError, depth: usize) {
        use ergo_ser::sigma_value::MAX_SIGMA_TREE_DEPTH;
        assert!(
            matches!(
                err,
                VerifySpendingError::Eval(EvalError::SigmaTreeDepthPolicy { depth: d, max })
                    if *d == depth && *max == MAX_SIGMA_TREE_DEPTH
            ),
            "expected SigmaTreeDepthPolicy at depth {depth}, got {err:?}"
        );
    }

    // ----- consensus -----

    #[test]
    fn verification_bounds_the_depth_of_built_propositions() {
        use ergo_ser::sigma_value::MAX_SIGMA_TREE_DEPTH;
        let pk = generator_pk();
        let verify_discarded = |fold_len| {
            verify_spending_proof_with_context_and_cost(
                &discarded_fold_chain_tree(&pk),
                &[],
                &[],
                &fold_tree_context(fold_len),
                &mut CostAccumulator::recording_only(),
            )
        };

        // Fold length N builds a chain of depth N + 1.
        let ctx = fold_tree_context(MAX_SIGMA_TREE_DEPTH - 1);
        let reduced = reduce_for_verification(&fold_and_chain_tree(&pk), &ctx).unwrap();
        assert_eq!(reduced.depth(), MAX_SIGMA_TREE_DEPTH);
        let verified = verify_discarded(MAX_SIGMA_TREE_DEPTH - 1);
        assert!(matches!(verified, Ok(true)), "got {verified:?}");

        // One deeper fails, whether or not the script keeps the chain.
        let ctx = fold_tree_context(MAX_SIGMA_TREE_DEPTH);
        for result in [
            reduce_for_verification(&fold_and_chain_tree(&pk), &ctx).map(|_| true),
            verify_discarded(MAX_SIGMA_TREE_DEPTH),
            verify_discarded(60_000),
        ] {
            assert!(
                matches!(
                    result,
                    Err(VerifySpendingError::Eval(EvalError::RuntimeException(_)))
                ),
                "got {result:?}"
            );
        }
    }

    /// A small stack is enough for the deepest chain.
    #[test]
    fn deep_built_propositions_verify_on_a_limited_stack() {
        use ergo_ser::sigma_value::MAX_SIGMA_TREE_DEPTH;
        let pk = generator_pk();
        let tree = discarded_fold_chain_tree(&pk);
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let ctx = fold_tree_context(MAX_SIGMA_TREE_DEPTH - 1);
                let verified = verify_spending_proof_with_context_and_cost(
                    &tree,
                    &[],
                    &[],
                    &ctx,
                    &mut CostAccumulator::recording_only(),
                );
                assert!(matches!(verified, Ok(true)), "got {verified:?}");
            })
            .unwrap()
            .join()
            .unwrap();
    }

    // ----- local policy: the reader bound -----

    #[test]
    fn local_policy_declines_built_propositions_deeper_than_reader_bound() {
        use crate::policy::{LocalScriptPolicy, ScriptPolicyScope};
        use ergo_ser::sigma_value::MAX_SIGMA_TREE_DEPTH;
        let pk = generator_pk();
        let _policy = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);

        // At the bound: the reduced chain and the dropped one both pass.
        let ctx = fold_tree_context(MAX_SIGMA_TREE_DEPTH - 1);
        let reduced = reduce_for_verification(&fold_and_chain_tree(&pk), &ctx).unwrap();
        assert_eq!(reduced.depth(), MAX_SIGMA_TREE_DEPTH);
        let verified = verify_spending_proof_with_context_and_cost(
            &discarded_fold_chain_tree(&pk),
            &[],
            &[],
            &ctx,
            &mut CostAccumulator::recording_only(),
        );
        assert!(matches!(verified, Ok(true)), "got {verified:?}");

        // One deeper: declined while the chain is built, whether or not the
        // script keeps it.
        let ctx = fold_tree_context(MAX_SIGMA_TREE_DEPTH);
        let err = reduce_for_verification(&fold_and_chain_tree(&pk), &ctx).unwrap_err();
        assert_depth_policy(&err, MAX_SIGMA_TREE_DEPTH + 1);
        let err = verify_spending_proof_with_context_and_cost(
            &discarded_fold_chain_tree(&pk),
            &[],
            &[],
            &ctx,
            &mut CostAccumulator::recording_only(),
        )
        .unwrap_err();
        assert_depth_policy(&err, MAX_SIGMA_TREE_DEPTH + 1);
    }

    #[test]
    fn signing_reduction_applies_the_standard_policy() {
        use ergo_ser::sigma_value::MAX_SIGMA_TREE_DEPTH;
        let pk = generator_pk();
        let tree = fold_and_chain_tree(&pk);

        let ctx = fold_tree_context(MAX_SIGMA_TREE_DEPTH - 1);
        let reduced = reduce_ergo_tree_with_context_and_cost(
            &tree,
            &ctx,
            &mut CostAccumulator::recording_only(),
        )
        .unwrap();
        assert_eq!(reduced.depth(), MAX_SIGMA_TREE_DEPTH);

        let ctx = fold_tree_context(MAX_SIGMA_TREE_DEPTH);
        let err = reduce_ergo_tree_with_context_and_cost(
            &tree,
            &ctx,
            &mut CostAccumulator::recording_only(),
        )
        .unwrap_err();
        assert_depth_policy(&err, MAX_SIGMA_TREE_DEPTH + 1);
        let err = reduce_ergo_tree_with_context_and_cost(
            &discarded_fold_chain_tree(&pk),
            &ctx,
            &mut CostAccumulator::recording_only(),
        )
        .unwrap_err();
        assert_depth_policy(&err, MAX_SIGMA_TREE_DEPTH + 1);

        // The signing policy ends with the call.
        assert_eq!(crate::policy::sigma_tree_depth_bound(), None);
    }

    #[test]
    fn signing_reduction_declines_avl_proofs_taller_than_a_digest_can_describe() {
        use ergo_ser::sigma_value::{AvlTreeData, CollValue};
        // !avl.contains(Coll(1), getVar[Coll[Byte]](1).get), where no proof
        // matches the digest, so any proof that can be verified gives true.
        let bytes_type = || SigmaType::coll(SigmaType::SByte);
        let op = |opcode, payload| Expr::Op(IrNode { opcode, payload });
        let proof = op(
            0xE4, // OptionGet
            Payload::One(Box::new(op(
                0xE3, // GetVar
                Payload::GetVar {
                    var_id: 1,
                    tpe: bytes_type(),
                },
            ))),
        );
        let contains = op(
            0xDC, // MethodCall
            Payload::MethodCall {
                type_id: 100,
                method_id: 9,
                obj: Box::new(Expr::Const {
                    tpe: SigmaType::SAvlTree,
                    val: SigmaValue::AvlTree(AvlTreeData {
                        digest: vec![0; 33],
                        insert_allowed: true,
                        update_allowed: true,
                        remove_allowed: true,
                        key_length: 1,
                        value_length_opt: Some(0),
                    }),
                }),
                args: vec![
                    Expr::Const {
                        tpe: bytes_type(),
                        val: SigmaValue::Coll(CollValue::Bytes(vec![1])),
                    },
                    proof,
                ],
                type_args: vec![],
            },
        );
        let mut tree = fold_and_chain_tree(&generator_pk());
        // BoolToSigmaProp(LogicalNot(contains))
        tree.body = op(
            0xD1,
            Payload::One(Box::new(op(0xEF, Payload::One(Box::new(contains))))),
        );
        let reduce = |height: usize| {
            // A left spine: leaf, `height` internal nodes, end of tree.
            let mut proof = vec![2u8, 0, 1];
            proof.extend([2, 1, 0].repeat(height));
            proof.extend([4, 0]);
            let mut ctx = fold_tree_context(0);
            ctx.extension
                .insert(1, (bytes_type(), SigmaValue::Coll(CollValue::Bytes(proof))));
            reduce_ergo_tree_with_context_and_cost(
                &tree,
                &ctx,
                &mut CostAccumulator::recording_only(),
            )
        };
        assert_eq!(reduce(255).unwrap(), SigmaBoolean::TrivialProp(true));
        assert!(matches!(
            reduce(256).unwrap_err(),
            VerifySpendingError::Eval(EvalError::AvlProofHeightPolicy {
                height: 256,
                max: 255
            })
        ));
    }
}

#[cfg(test)]
#[path = "reduce/deserialization_607.rs"]
mod deserialization_607;
