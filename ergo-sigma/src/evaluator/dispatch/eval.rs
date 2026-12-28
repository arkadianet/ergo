//! The evaluation core: `eval_expr` (the depth-tracked router that
//! dispatches on node shape, after `eval_root` has applied whole-tree
//! pre-checks and constant inlining) and `eval_op` (the single opcode dispatch table). They are
//! tightly coupled — sharing depth/cost/trace/env — and stay in one file; the
//! `eval_op` `match (opcode, payload)` is kept intact as the one exhaustive
//! opcode table for the whole evaluator.

use ergo_primitives::cost::CostAccumulator;
use ergo_ser::opcode::{Expr, IrNode, Payload};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::SigmaValue;

use super::ast_walk::{expr_has_deserialize, inline_placeholders, substitute_deserialize};
use super::pre_checks::pre_reduction_checks;
use super::TraceEntry;
use crate::evaluator::cost::*;
use crate::evaluator::eval_ctx::EvalCtx;
use crate::evaluator::helpers::*;
use crate::evaluator::opcodes;
use crate::evaluator::types::*;

/// Evaluate an expression. Every nesting level of a script passes through
/// here, so this keeps little on the stack; what only the first call needs is
/// in [`eval_root`].
pub(in crate::evaluator) fn eval_expr(
    expr: &Expr,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
    env: &mut Env,
    depth: &mut EvalDepth,
    cost: &mut CostAccumulator,
    trace: &mut Option<Vec<TraceEntry>>,
) -> Result<Value, EvalError> {
    if depth.is_root() {
        let cx = EvalCtx {
            ctx,
            constants,
            env,
            depth,
            cost,
            trace,
        };
        return eval_root(expr, cx, false, None, &Default::default());
    }
    eval_below_root(expr, ctx, constants, env, depth, cost, trace)
}

#[inline(always)]
fn eval_below_root(
    expr: &Expr,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
    env: &mut Env,
    depth: &mut EvalDepth,
    cost: &mut CostAccumulator,
    trace: &mut Option<Vec<TraceEntry>>,
) -> Result<Value, EvalError> {
    if depth.keeps_list() {
        super::listed::eval_listed(expr, ctx, constants, env, depth, cost, trace)
    } else {
        eval_node(expr, ctx, constants, env, depth, cost, trace)
    }
}

/// Evaluate one expression node, one level deeper than its parent.
pub(super) fn eval_node(
    expr: &Expr,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
    env: &mut Env,
    depth: &mut EvalDepth,
    cost: &mut CostAccumulator,
    trace: &mut Option<Vec<TraceEntry>>,
) -> Result<Value, EvalError> {
    depth.enter()?;
    let result = match expr {
        Expr::Const { tpe, val } => {
            cost.add(crate::cost_table::INLINE_CONSTANT)?;
            crate::evaluator::lowered::stored(val, || sigma_to_value_versioned(tpe, val, ctx))
        }
        Expr::Op(node) => eval_op(node, ctx, constants, env, depth, cost, trace),
        // A soft-fork-wrapped tree body cannot be evaluated — Scala throws on an
        // `UnparsedErgoTree` (unless its error is an active soft-fork), so the
        // box is UNSPENDABLE rather than trivially `true`.
        Expr::Unparsed(_) => Err(EvalError::UnparsedErgoTree),
    };
    depth.leave();
    // One node evaluated. Checked after it, so its result counts as held.
    crate::policy::spend(5)?;
    #[cfg(feature = "value-trace")]
    if let Ok(v) = &result {
        crate::value_trace::record(expr, v);
    }
    result
}

/// Interpreter reduction also normalizes the substituted root script type.
/// Raw value evaluation keeps arbitrary result types for evaluator diagnostics.
/// `has_deserialize` is the script tree's `hasDeserialize` where known;
/// `None` takes it from the deserialize nodes `expr` holds. `read_types` are
/// the types the tree's read gave nodes of `expr`
/// ([`ergo_ser::ergo_tree::ReadTypes`]).
#[allow(clippy::too_many_arguments)]
pub(super) fn eval_script_expr(
    expr: &Expr,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
    env: &mut Env,
    depth: &mut EvalDepth,
    cost: &mut CostAccumulator,
    trace: &mut Option<Vec<TraceEntry>>,
    has_deserialize: Option<bool>,
    read_types: &ergo_ser::ergo_tree::ReadTypes,
) -> Result<Value, EvalError> {
    eval_root(
        expr,
        EvalCtx {
            ctx,
            constants,
            env,
            depth,
            cost,
            trace,
        },
        true,
        has_deserialize,
        read_types,
    )
}

/// Evaluate a whole script or, in tests, a whole expression.
#[inline(never)]
fn eval_root(
    expr: &Expr,
    cx: EvalCtx<'_>,
    script_root: bool,
    has_deserialize: Option<bool>,
    read_types: &ergo_ser::ergo_tree::ReadTypes,
) -> Result<Value, EvalError> {
    let EvalCtx {
        ctx,
        constants,
        env,
        depth,
        cost,
        trace,
    } = cx;
    // Scala `Interpreter.fullReduction` forks on `ErgoTree.hasDeserialize`:
    // a tree containing DeserializeContext/DeserializeRegister goes
    // through `propositionFromErgoTree` →
    // `toProposition(isConstantSegregation)` — segregated constants are
    // INLINED into the proposition — and `reduceToCryptoJITC` then
    // evaluates with `EmptyConstants`. An inline `Constant` charges
    // `Constant.costKind` (5 jit) where a `ConstantPlaceholder` charges
    // 1, so the reduction cost of a deserialize-carrying segregated
    // tree differs from the placeholder path even when no deserialize
    // node is ever evaluated (vector:
    // DeserializeContext_over_absent_wrong_typed_var dead-branch
    // entries, +4 per segregated constant).
    //
    // Done at every evaluator entry and nowhere below it. Substitution uses empty
    // constants and preserves evaluation depth; inserted deserialize nodes are
    // not revisited by the bottom-up pass. The fork follows the tree's flag
    // where the caller knows it: a tree whose flag is clear evaluates a
    // deserialize node it holds as is, which fails like Scala's
    // `DeserializeContext.eval` ("Should be overriden").
    // The static node types used by the reference's runtime type checks live
    // for this evaluation (see `static_types`).
    let _types_scope = crate::evaluator::static_types::Scope::enter();
    crate::evaluator::static_types::note_read_types(expr, read_types);
    // Whole-tree checks Scala performs at context/deserialize time, BEFORE
    // any bytecode runs — so they fire even when the live path never reaches
    // the offending value (off-curve GE constant on a dead branch; a
    // high-bit ContextExtension key with the script never reading it). Run
    // once at the shared depth-0 entry (real reduce path, test-only
    // `eval_to_value`, and the conformance hook all funnel here at depth 0).
    // The verifier ALSO runs these before its trivial-reduction fast path
    // (which bypasses this function); re-running here is cheap and keeps the
    // non-verifier entries covered.
    pre_reduction_checks(ctx, constants, expr)?;
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/org/ergoplatform/ErgoLikeContext.scala#L158-L162
    // ErgoLikeContext.toSigmaContext materializes every extension entry;
    // Interpreter's SigmaPropConstant fast path bypasses this evaluator.
    for (tpe, value) in ctx.extension.values() {
        opcodes::box_context::check_extension_var(tpe, value, ctx)?;
    }
    let substituted = if has_deserialize.unwrap_or_else(|| expr_has_deserialize(expr)) {
        let mut inlined = inline_placeholders(expr, constants);
        crate::evaluator::static_types::copy_read_types(expr, &inlined);
        crate::evaluator::static_types::keep_variable_types(expr, constants, &inlined);
        let root_type = substitute_deserialize(&mut inlined, ctx, cost)?
            .map_err(|_| EvalError::RuntimeException("substituted root type read failed"))?;
        // A script in place of the whole tree is typed as any tree is: nothing
        // is bound before it.
        crate::evaluator::static_types::take_fresh_root(&inlined);
        // Interpreter.toValidScriptTypeJITC wraps a substituted Boolean root.
        // Use the actual node so BoolToSigmaProp's normal 15-JIT charge applies.
        // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/interpreter/Interpreter.scala#L598-L602
        if script_root && root_type == Some(SigmaType::SBoolean) {
            // The root moves into the wrapper; its descendants stay put.
            let root_read = crate::evaluator::static_types::take_read_type(&inlined);
            inlined = Expr::Op(IrNode {
                opcode: 0xD1,
                payload: Payload::One(Box::new(inlined)),
            });
            if let Expr::Op(IrNode {
                payload: Payload::One(root),
                ..
            }) = &inlined
            {
                crate::evaluator::static_types::put_read_type(root, root_read);
            }
        } else if script_root && root_type.is_some() && root_type != Some(SigmaType::SSigmaProp) {
            return Err(EvalError::RuntimeException(
                "substituted root must be Boolean or SigmaProp",
            ));
        }
        Some(inlined)
    } else {
        None
    };
    let (expr, constants) = match &substituted {
        Some(expr) => (expr, &[][..]),
        None => (expr, constants),
    };
    crate::evaluator::static_types::annotate(expr, constants);
    crate::evaluator::static_types::check_type_size_policy()?;
    eval_below_root(expr, ctx, constants, env, depth, cost, trace)
}

#[inline(never)]
fn eval_op(
    node: &IrNode,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
    env: &mut Env,
    depth: &mut EvalDepth,
    cost: &mut CostAccumulator,
    trace: &mut Option<Vec<TraceEntry>>,
) -> Result<Value, EvalError> {
    // Bundle the six shared borrows once. Converted opcode helpers take
    // `&mut cx`; helpers that genuinely need only a subset of the bundle
    // (`eval_const_placeholder`, `eval_val_use`, `eval_func_value`,
    // `eval_get_var`, simple constant emitters) keep their narrow
    // signatures and read fields directly off `cx`.
    let mut cx = EvalCtx {
        ctx,
        constants,
        env,
        depth,
        cost,
        trace,
    };
    match (node.opcode, &node.payload) {
        // ConstPlaceholder(index)
        (0x73, Payload::ConstPlaceholder { index }) => {
            opcodes::binding::eval_const_placeholder(*index, cx.constants, cx.cost)
        }

        // ValUse — reference a bound variable
        // Value.checkType(this, res) against ValUse.tpe (values.scala:991).
        (0x72, Payload::ValUse { id }) => opcodes::binding::eval_val_use(*id, cx.env, cx.cost)
            .and_then(|v| {
                crate::evaluator::static_types::check_op(node, &v, ctx.is_v3_ergo_tree())?;
                Ok(v)
            }),

        // BlockValue — evaluate ValDefs then return result
        (0xD8, Payload::BlockValue { items, result }) => {
            opcodes::binding::eval_block_value(items, result, &mut cx)
        }

        // ValDef — standalone reject. Binding happens ONLY inside the
        // BlockValue item loop (Scala BlockValue.eval binds items
        // inline; the ValDef node itself has no eval and a bare
        // occurrence hits notSupportedError).
        (0xD6, _) => opcodes::errors::eval_val_def_standalone(),

        // True constant
        (0x7F, Payload::Zero) => opcodes::constants::eval_true(cost),

        // False constant
        (0x80, Payload::Zero) => opcodes::constants::eval_false(cost),

        // 0x81 UnitConstant: no dispatch arm. Scala does not register a
        // serializer for 0x81 at the dispatch position; SUnit values
        // flow through the constant-encoding path (type-prefixed, byte
        // ≤ LastConstantCode). The parser at ergo-ser/src/opcode.rs
        // rejects 0x81, so this byte is unreachable from real wire
        // bytes. `Value::Unit` still exists and reaches the evaluator
        // via `sigma_to_value(SUnit)` for legitimate Unit constants.

        // GroupGenerator — secp256k1 generator. values.scala:709-723, Fixed(10).
        (0x82, Payload::Zero) => opcodes::constants::eval_group_generator(cost),

        // If(condition, then_branch, else_branch)
        (0x95, Payload::Three(cond, then_br, else_br)) => {
            opcodes::binding::eval_if(cond, then_br, else_br, &mut cx)
        }

        // Lt (<)
        (0x8F, Payload::Two(left, right)) => opcodes::comparison::eval_lt(left, right, &mut cx),

        // Le (<=)
        (0x90, Payload::Two(left, right)) => opcodes::comparison::eval_le(left, right, &mut cx),

        // Gt (>)
        (0x91, Payload::Two(left, right)) => opcodes::comparison::eval_gt(left, right, &mut cx),

        // Neq (!=)
        (0x94, Payload::Two(left, right)) => {
            if is_any_typed_tuple_item(left, cx.constants)
                || is_any_typed_tuple_item(right, cx.constants)
            {
                return Err(any_typed_operand());
            }
            opcodes::comparison::eval_neq(left, right, &mut cx)
        }

        // Minus (-). The arithmetic nodes take their implementation from the
        // left operand's static type (`ArithOp.tpe`), so only an `Any` there
        // fails.
        (0x99, Payload::Two(left, right)) => {
            if has_no_numeric_implementation(left, cx.constants) {
                return Err(any_typed_operand());
            }
            opcodes::arithmetic::eval_minus(left, right, &mut cx)
        }

        // Multiply (*)
        (0x9C, Payload::Two(left, right)) => {
            if has_no_numeric_implementation(left, cx.constants) {
                return Err(any_typed_operand());
            }
            opcodes::arithmetic::eval_multiply(left, right, &mut cx)
        }

        // Division (/)
        (0x9D, Payload::Two(left, right)) => {
            if has_no_numeric_implementation(left, cx.constants) {
                return Err(any_typed_operand());
            }
            opcodes::arithmetic::eval_division(left, right, &mut cx)
        }

        // Modulo (%)
        (0x9E, Payload::Two(left, right)) => {
            if has_no_numeric_implementation(left, cx.constants) {
                return Err(any_typed_operand());
            }
            opcodes::arithmetic::eval_modulo(left, right, &mut cx)
        }

        // Upcast — numeric type widening.
        (0x7E, Payload::NumericCast { input, tpe }) => {
            opcodes::cast::eval_upcast(input, tpe, &mut cx)
        }

        // Downcast — numeric type narrowing (Math.toIntExact-style; overflow throws).
        (0x7D, Payload::NumericCast { input, tpe }) => {
            opcodes::cast::eval_downcast(input, tpe, &mut cx)
        }

        // OR (||) — boolean reducer over Coll[Boolean] (not sigma)
        (0x97, Payload::One(inner)) => opcodes::boolean::eval_or_collection(inner, &mut cx),

        // HEIGHT
        (0xA3, Payload::Zero) => opcodes::constants::eval_height(ctx, cost),

        // GetVar(var_id, type) -> Option[T] — extension lookup with exact-type match.
        (0xE3, Payload::GetVar { var_id, tpe }) => {
            opcodes::box_context::eval_get_var(*var_id, tpe, cx.ctx, cx.cost)
        }

        // DeserializeContext(id, type) -> T
        (0xD4, Payload::DeserializeContext { id, tpe: _ }) => {
            opcodes::sigma::eval_deserialize_context(*id, &mut cx)
        }

        // DeserializeRegister(reg_id, type, default) -> T
        (
            0xD5,
            Payload::DeserializeRegister {
                reg_id,
                tpe: _,
                default,
            },
        ) => opcodes::sigma::eval_deserialize_register(*reg_id, default.as_deref(), &mut cx),

        // SELF
        (0xA7, Payload::Zero) => opcodes::constants::eval_self(cost),

        // ExtractCreationInfo(box) -> Tuple(Int, Coll[Byte])
        // Scala: (creationHeight, transactionId ++ Shorts.toByteArray(outputIndex))
        // The Coll[Byte] is 34 bytes: 32-byte txId + 2-byte big-endian index.
        // ExtractCreationInfo — (creationHeight, txId++index).
        (0xC7, Payload::One(input)) => {
            opcodes::box_context::eval_extract_creation_info(input, &mut cx)
        }

        // ExtractAmount(box) -> Long.
        (0xC1, Payload::One(input)) => opcodes::box_context::eval_extract_amount(input, &mut cx),

        // ExtractId(box) -> Coll[Byte].
        (0xC5, Payload::One(input)) => opcodes::box_context::eval_extract_id(input, &mut cx),

        // ExtractRegisterAs(box, reg_id, tpe) -> Option[T] for R0..R9.
        (0xC6, Payload::ExtractRegisterAs { input, reg_id, tpe }) => {
            opcodes::box_context::eval_extract_register_as(input, *reg_id, tpe, &mut cx)
        }

        // INPUTS
        (0xA4, Payload::Zero) => opcodes::constants::eval_inputs(cost),

        // CONTEXT (0xFE) — placeholder; context ops handled via MethodCall.
        (0xFE, Payload::Zero) => opcodes::constants::eval_context(cost),

        // OptionGet — unwrap Option, error if None or non-Option.
        (0xE4, Payload::One(inner)) => opcodes::option::eval_option_get(inner, &mut cx),

        // BinOr (lazy ||) — short-circuit
        (0xEC, Payload::Two(left, right)) => opcodes::boolean::eval_bin_or(left, right, &mut cx),

        // BinAnd (lazy &&) — short-circuit
        (0xED, Payload::Two(left, right)) => opcodes::boolean::eval_bin_and(left, right, &mut cx),

        // LogicalNot — boolean negation
        (0xEF, Payload::One(inner)) => opcodes::boolean::eval_logical_not(inner, &mut cx),

        // Global object — SGlobal singleton for method dispatch
        (0xDD, Payload::Zero) => opcodes::constants::eval_global(cost),

        // MethodCall — dispatch on type_id and method_id
        // MethodCall — dispatch on type_id and method_id.
        // `type_args` is parsed at the wire layer (v6 explicit-type
        // args) and threaded through so methods like
        // `SContext.getVar[T]` / `SGlobal.deserializeTo[T]` can
        // consult the explicit `[T]` binding.
        (
            0xDC,
            Payload::MethodCall {
                type_id,
                method_id,
                obj,
                args,
                type_args,
            },
        ) => eval_checked_method_call(node, (*type_id, *method_id), obj, args, type_args, &mut cx),

        // PropertyCall — no-arg method invocation. Shared dispatch table
        // with MethodCall lives in opcodes::property_call::eval_no_arg_method.
        (
            0xDB,
            Payload::MethodCall {
                type_id,
                method_id,
                obj,
                type_args,
                ..
            },
        ) => {
            let v = opcodes::property_call::eval_property_call(*type_id, *method_id, obj, &mut cx)?;
            // `Global.none[T]` resolves its type argument's runtime type.
            if (*type_id, *method_id) == (106, 10) {
                for tpe in type_args {
                    crate::evaluator::helpers::check_rtype(tpe)?;
                }
            }
            Ok(v)
        }

        // SelectField(input, field_idx) — 1-indexed tuple field access.
        (0x8C, Payload::SelectField { input, field_idx }) => {
            opcodes::binding::eval_select_field(input, *field_idx, &mut cx)
        }

        // GE (>=)
        (0x92, Payload::Two(left, right)) => opcodes::comparison::eval_ge(left, right, &mut cx),

        // Plus (+)
        (0x9A, Payload::Two(left, right)) => {
            if has_no_numeric_implementation(left, cx.constants) {
                return Err(any_typed_operand());
            }
            opcodes::arithmetic::eval_plus(left, right, &mut cx)
        }

        // BoolToSigmaProp — pre-JIT pass-through for double-wrapped SigmaProp.
        (0xD1, Payload::One(inner)) => opcodes::boolean::eval_bool_to_sigma_prop(inner, &mut cx),

        // AtLeast(bound, children) -> SigmaProp
        // k-of-n threshold: returns CTHRESHOLD(k, sigma_1, ..., sigma_n)
        // AtLeast(bound, children) -> SigmaProp k-of-n threshold.
        (0x98, Payload::Two(bound_expr, children_expr)) => {
            opcodes::sigma::eval_at_least(bound_expr, children_expr, &mut cx)
        }

        // SigmaAnd (collection form) — short-circuit on TrivialFalse.
        (0xEA, Payload::SigmaCollection { items }) => {
            opcodes::sigma::eval_sigma_and_collection(items, &mut cx)
        }

        // SigmaOr (collection form) — short-circuit on TrivialTrue.
        (0xEB, Payload::SigmaCollection { items }) => {
            opcodes::sigma::eval_sigma_or_collection(items, &mut cx)
        }

        // EQ (==)
        (0x93, Payload::Two(left, right)) => {
            if is_any_typed_tuple_item(left, cx.constants)
                || is_any_typed_tuple_item(right, cx.constants)
            {
                return Err(any_typed_operand());
            }
            opcodes::comparison::eval_eq(left, right, &mut cx)
        }

        // AND (&&) — boolean reducer over Coll[Boolean] (not sigma)
        (0x96, Payload::One(inner)) => opcodes::boolean::eval_and_collection(inner, &mut cx),

        // OUTPUTS
        (0xA5, Payload::Zero) => opcodes::constants::eval_outputs(cost),

        // LastBlockUtxoRootHash — values.scala:1490-1502, Fixed(15).
        (0xA6, Payload::Zero) => opcodes::constants::eval_last_block_utxo_root_hash(ctx, cost),

        // MinerPubkey
        (0xAC, Payload::Zero) => opcodes::constants::eval_miner_pubkey(ctx, cost),

        // SizeOf(collection)
        (0xB1, Payload::One(inner)) => opcodes::collection::eval_size_of(inner, &mut cx),

        // ByIndex(collection, index, default?)
        (
            0xB2,
            Payload::ByIndex {
                input,
                index,
                default,
            },
        ) => opcodes::collection::eval_by_index(input, index, default.as_deref(), &mut cx),

        // ExtractScriptBytes(box).
        (0xC2, Payload::One(input)) => {
            opcodes::box_context::eval_extract_script_bytes(input, &mut cx)
        }

        // ExtractBytes(box) — full serialized box bytes.
        (0xC3, Payload::One(input)) => opcodes::box_context::eval_extract_bytes(input, &mut cx),

        // ExtractBytesWithNoRef(box) — candidate bytes (raw_bytes minus
        // 32-byte txId + VLQ-encoded output_index suffix).
        (0xC4, Payload::One(input)) => {
            opcodes::box_context::eval_extract_bytes_with_no_ref(input, &mut cx)
        }

        // SubstConstants(script_bytes, positions, new_values)
        // Generic: new_values can be Coll[SigmaProp], Coll[Coll[Byte]], Coll[GroupElement], etc.
        // SubstConstants(script_bytes, positions, new_values).
        (0x74, Payload::Three(script_expr, positions_expr, values_expr)) => {
            opcodes::sigma::eval_subst_constants(script_expr, positions_expr, values_expr, &mut cx)
        }

        // ConcreteCollection evaluation
        // A literal builds its value at an abstract element type, so a
        // primitive collection it makes is not the reference's specialised
        // one (`PrimColl::generic`).
        (0x83, Payload::ConcreteCollection { elem_type, items }) => {
            eval_concrete_collection(elem_type, items, &mut cx)
        }

        // ProveDlog(group_element) — create sigma proposition from point.
        (0xCD, Payload::One(inner)) => opcodes::sigma::eval_prove_dlog(inner, &mut cx),

        // ProveDHTuple(g, h, u, v) — create DHT sigma proposition.
        (0xCE, Payload::Four(g_expr, h_expr, u_expr, v_expr)) => {
            opcodes::sigma::eval_prove_dh_tuple(g_expr, h_expr, u_expr, v_expr, &mut cx)
        }

        // DecodePoint(bytes) — parse compressed point from first 33 bytes.
        (0xEE, Payload::One(inner)) => opcodes::sigma::eval_decode_point(inner, &mut cx),

        // Min
        (0xA1, Payload::Two(left, right)) => {
            if has_no_numeric_implementation(left, cx.constants) {
                return Err(any_typed_operand());
            }
            opcodes::arithmetic::eval_min(left, right, &mut cx)
        }

        // Max
        (0xA2, Payload::Two(left, right)) => {
            if has_no_numeric_implementation(left, cx.constants) {
                return Err(any_typed_operand());
            }
            opcodes::arithmetic::eval_max(left, right, &mut cx)
        }

        // Negation (unary minus)
        (0xF0, Payload::One(inner)) => opcodes::arithmetic::eval_negation(inner, &mut cx),

        // SigmaPropBytes — SigmaProp → ErgoTree-wrapped Coll[Byte].
        (0xD0, Payload::One(inner)) => opcodes::sigma::eval_sigma_prop_bytes(inner, &mut cx),

        // Tuple creation
        (0x86, Payload::Tuple { items }) => opcodes::binding::eval_tuple(items, &mut cx),

        // 0x87/0x88/0x89/0x8A/0x8B Select1-Select5: no dispatch arms.
        // Scala registers only SelectField (0x8C) at
        // ValueSerializer.scala:47; Select1-5 have no serializer
        // registration and the compiler always emits SelectField.
        // Tuple field access goes exclusively through the 0x8C
        // SelectField arm; the parser at ergo-ser/src/opcode.rs
        // rejects 0x87..=0x8B.

        // XorOf — XOR-reduce of a Coll[Boolean] -> Boolean. Scala
        // wires this opcode through `LogicalTransformerSerializer`
        // (one Coll[SBoolean] input), same shape as 0x96 And / 0x97 Or.
        (0xFF, Payload::One(input)) => opcodes::arithmetic::eval_xor_of(input, &mut cx),

        // OptionIsDefined — check if Option is Some.
        (0xE6, Payload::One(inner)) => opcodes::option::eval_option_is_defined(inner, &mut cx),

        // OptionGetOrElse — unwrap Option with default.
        (0xE5, Payload::Two(opt_expr, default_expr)) => {
            opcodes::option::eval_option_get_or_else(opt_expr, default_expr, &mut cx)
        }

        // 0xDF NoneValue: no dispatch arm. Scala does not register a
        // serializer for 0xDF at the dispatch position. `None: Option[T]`
        // values flow through the constant-encoding path (type-prefixed
        // SOption encoding at sigma_value.rs:149,513), reaching
        // sigma_to_value which lowers to Value::Opt(None).

        // CalcBlake2b256 — accepts Coll[Byte] and Coll[Int] (bytes widened by Map).
        (0xCB, Payload::One(inner)) => opcodes::sigma::eval_calc_blake2b256(inner, &mut cx),

        // CalcSha256 — accepts Coll[Byte] and Coll[Int].
        (0xCC, Payload::One(inner)) => opcodes::sigma::eval_calc_sha256(inner, &mut cx),

        // FuncValue — closure capturing the current environment.
        (0xD9, Payload::FuncValue { args, body }) => {
            opcodes::binding::eval_func_value(args, body, cx.env, cx.cost)
        }

        // FuncApply — closure invocation (charges AddToEnv per call).
        (
            0xDA,
            Payload::FuncApply {
                func,
                args: arg_exprs,
            },
        ) => opcodes::binding::eval_func_apply(func, arg_exprs, &mut cx),

        // ForAll(collection, predicate)
        (0xAF, Payload::Two(coll_expr, pred_expr)) => {
            opcodes::collection::eval_forall(coll_expr, pred_expr, &mut cx)
        }

        // Filter(collection, predicate)
        (0xB5, Payload::Two(coll_expr, pred_expr)) => {
            opcodes::collection::eval_filter(coll_expr, pred_expr, &mut cx)
        }

        // Fold(collection, zero, op) — left fold
        (0xB0, Payload::Three(coll_expr, zero_expr, op_expr)) => {
            opcodes::collection::eval_fold(coll_expr, zero_expr, op_expr, &mut cx)
        }

        // MapCollection(collection, mapper) — output type inferred from mapper.
        (0xAD, Payload::Two(coll_expr, mapper_expr)) => {
            eval_checked_map(coll_expr, mapper_expr, &mut cx)
        }

        // Exists(collection, predicate)
        (0xAE, Payload::Two(coll_expr, pred_expr)) => {
            opcodes::collection::eval_exists(coll_expr, pred_expr, &mut cx)
        }

        // Append(left, right) — concatenate two collections
        (0xB3, Payload::Two(left_expr, right_expr)) => {
            opcodes::collection::eval_append(left_expr, right_expr, &mut cx)
        }

        // Slice(collection, from, until)
        (0xB4, Payload::Three(coll_expr, from_expr, until_expr)) => {
            opcodes::collection::eval_slice(coll_expr, from_expr, until_expr, &mut cx)
        }

        // LongToByteArray
        (0x7A, Payload::One(inner)) => opcodes::arithmetic::eval_long_to_byte_array(inner, &mut cx),

        // ByteArrayToBigInt
        (0x7B, Payload::One(inner)) => {
            opcodes::arithmetic::eval_byte_array_to_big_int(inner, &mut cx)
        }

        // ByteArrayToLong
        (0x7C, Payload::One(inner)) => opcodes::arithmetic::eval_byte_array_to_long(inner, &mut cx),

        // Exponentiate: GroupElement ** BigInt — EC scalar multiplication.
        (0x9F, Payload::Two(left, right)) => {
            opcodes::sigma::eval_exponentiate(left, right, &mut cx)
        }

        // MultiplyGroup: GroupElement * GroupElement — EC point addition.
        (0xA0, Payload::Two(left, right)) => {
            opcodes::sigma::eval_multiply_group(left, right, &mut cx)
        }

        // BinXor — Boolean XOR (Fixed(20) cost, strict eager).
        (0xF4, Payload::Two(left, right)) => {
            opcodes::sigma::eval_bin_xor_bool(left, right, &mut cx)
        }

        // Xor (byte-array) — element-wise XOR over Coll[Byte], truncates to shorter.
        (0x9B, Payload::Two(left, right)) => opcodes::sigma::eval_xor(left, right, &mut cx),

        // Standalone ConcreteCollectionBooleanConstant. Scala `values.scala:844`
        // switches the companion from `ConcreteCollection` to this variant
        // when all items are boolean constants, affecting only the emitted
        // opcode byte (0x85 vs 0x83); `eval` is the same
        // `ConcreteCollection.eval` at values.scala:858 — Fixed(20) for the
        // collection plus `Constant.eval` Fixed(5) for EVERY item (the packed
        // form deserializes to BooleanConstant items on the JVM; see the
        // callee's docblock). Our parser pre-decodes the packed bits into
        // `Payload::BoolCollection`, so the arm only has to wire the
        // Vec<bool> to Value::CollBool and charge 20 + 5·n.
        (0x85, Payload::BoolCollection { bits }) => {
            opcodes::constants::eval_bool_collection(bits, cost).map(Value::into_generic_array)
        }

        // Reject-only arms inherit Value.eval and throw without charging.
        (0xB6, _) => opcodes::errors::eval_create_avl_tree(),
        (0xB7, _) => opcodes::errors::eval_tree_lookup(),
        (0xF2, _) => opcodes::errors::eval_bit_or(),
        (0xF3, _) => opcodes::errors::eval_bit_and(),
        (0xF5, _) => opcodes::errors::eval_bit_xor(),
        (0xF6, _) => opcodes::errors::eval_bit_shift_right(),
        (0xF7, _) => opcodes::errors::eval_bit_shift_left(),
        (0xF8, _) => opcodes::errors::eval_bit_shift_right_zeroed(),
        (0xCF, _) => opcodes::errors::eval_sigma_prop_is_proven(),

        // FunDef — standalone reject, same rule as ValDef above:
        // binding happens only inside the BlockValue item loop.
        (0xD7, _) => opcodes::errors::eval_fun_def_standalone(),
        (0xE7, _) => opcodes::errors::eval_mod_q_e7(),
        (0xE8, _) => opcodes::errors::eval_mod_q_e8(),
        (0xE9, _) => opcodes::errors::eval_mod_q_e9(),
        (0xF1, _) => opcodes::errors::eval_bit_inversion(),

        // A tagged variable has no evaluation: the reference throws on it.
        (0x71, _) => Err(EvalError::NotExecutable(0x71, "TaggedVariable")),
        _ => Err(EvalError::UnsupportedOpcode(node.opcode)),
    }
}

/// 0x83 ConcreteCollection: evaluate the items in order into a collection of
/// the declared item type.
#[inline(never)]
fn eval_concrete_collection(
    elem_type: &SigmaType,
    items: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let EvalCtx {
        ctx,
        constants,
        env,
        depth,
        cost,
        trace,
    } = cx;
    add_cost(cost, 0x83)?;
    // The node resolves its item type's runtime type before it builds
    // anything, an empty collection included.
    crate::evaluator::helpers::check_rtype(elem_type)?;
    // It would fail once the items are evaluated.
    crate::evaluator::helpers::check_item_pair_depth(elem_type)?;
    (|| match elem_type {
        SigmaType::SBoolean => {
            let mut bools = Vec::with_capacity(items.len());
            for item in items {
                match eval_collection_item(
                    elem_type, item, ctx, constants, env, depth, cost, trace,
                )? {
                    Value::Bool(b) => bools.push(b),
                    other => {
                        return Err(EvalError::TypeError {
                            expected: "Bool",
                            got: format!("{other:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollBool(bools.into()))
        }
        SigmaType::SSigmaProp => {
            let mut props = Vec::with_capacity(items.len());
            for item in items {
                match eval_collection_item(
                    elem_type, item, ctx, constants, env, depth, cost, trace,
                )? {
                    Value::SigmaProp(sp) => props.push(sp),
                    other => {
                        return Err(EvalError::TypeError {
                            expected: "SigmaProp",
                            got: format!("{other:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollSigmaProp(props.into()))
        }
        SigmaType::SByte => {
            let mut bytes = Vec::with_capacity(items.len());
            for item in items {
                match eval_collection_item(
                    elem_type, item, ctx, constants, env, depth, cost, trace,
                )? {
                    Value::Byte(v) => bytes.push(v as u8),
                    other => {
                        return Err(EvalError::TypeError {
                            expected: "Byte in ConcreteCollection",
                            got: format!("{other:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollBytes(bytes.into()))
        }
        SigmaType::SShort => {
            let mut shorts = Vec::with_capacity(items.len());
            for item in items {
                match eval_collection_item(
                    elem_type, item, ctx, constants, env, depth, cost, trace,
                )? {
                    Value::Short(v) => shorts.push(v),
                    other => {
                        return Err(EvalError::TypeError {
                            expected: "Short in ConcreteCollection",
                            got: format!("{other:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollShort(shorts.into()))
        }
        SigmaType::SInt => {
            let mut ints = Vec::with_capacity(items.len());
            for item in items {
                match eval_collection_item(
                    elem_type, item, ctx, constants, env, depth, cost, trace,
                )? {
                    Value::Int(v) => ints.push(v),
                    other => {
                        return Err(EvalError::TypeError {
                            expected: "Int",
                            got: format!("{other:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollInt(ints.into()))
        }
        SigmaType::SLong => {
            let mut longs = Vec::with_capacity(items.len());
            for item in items {
                match eval_collection_item(
                    elem_type, item, ctx, constants, env, depth, cost, trace,
                )? {
                    Value::Long(v) => longs.push(v),
                    other => {
                        return Err(EvalError::TypeError {
                            expected: "Long",
                            got: format!("{other:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollLong(longs.into()))
        }
        SigmaType::SBox => {
            let mut boxes = Vec::with_capacity(items.len());
            for item in items {
                let v =
                    eval_collection_item(elem_type, item, ctx, constants, env, depth, cost, trace)?;
                boxes.push(v);
            }
            Ok(Value::CollBox(boxes.into()))
        }
        SigmaType::SGroupElement => {
            // Boxed-element coll carrier (no typed Vec<GE>).
            let mut vals = Vec::with_capacity(items.len());
            for item in items {
                vals.push(
                    eval_collection_item(elem_type, item, ctx, constants, env, depth, cost, trace)
                        .and_then(crate::evaluator::helpers::reject_sstring)?,
                );
            }
            Ok(Value::CollGeneric(
                vals.into(),
                SigmaType::SGroupElement.into(),
            ))
        }
        _ => {
            // Boxed-element coll fallback (Coll[Tuple],
            // Coll[Header], etc.). The `CollGeneric` carrier
            // distinguishes Coll[X] from real `Value::Tuple`
            // (STuple), so mutating methods like
            // `Coll.updated` can accept the former and reject
            // the latter. The IR-declared `elem_type` is
            // tagged onto the carrier so empty results and
            // serialize-back preserve the right `Coll[T]` T.
            let mut vals = Vec::with_capacity(items.len());
            for item in items {
                let value =
                    eval_collection_item(elem_type, item, ctx, constants, env, depth, cost, trace)
                        .and_then(crate::evaluator::helpers::reject_sstring)?;
                opcodes::binding::check_runtime_tuple_type(elem_type, &value)?;
                vals.push(value);
            }
            let coll = Value::CollGeneric(vals.into(), elem_type.clone().into());
            // `Colls.fromArray` at a pair type splits the pairs into a
            // column per side (CollsOverArrays.scala:226-231).
            if matches!(elem_type, SigmaType::STuple(sides) if sides.len() == 2) {
                opcodes::method_call::check_rebuilt_pairs(elem_type, &coll, ctx)?;
            }
            Ok(coll)
        }
    })()
    .map(Value::into_generic_array)
}

/// 0xDC MethodCall, with the check of its result type.
#[inline(never)]
fn eval_checked_method_call(
    node: &IrNode,
    (type_id, method_id): (u8, u8),
    obj: &Expr,
    args: &[Expr],
    type_args: &[SigmaType],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let v =
        opcodes::method_call::eval_method_call(node, type_id, method_id, obj, args, type_args, cx)?;
    // map_eval / flatMap_eval convert `mc.tpe`'s element type to an
    // RType (methods.scala:863, 1005).
    if matches!((type_id, method_id), (12, 3) | (12, 15)) {
        check_coll_result_rtype(crate::evaluator::static_types::op_type(node))?;
    }
    Ok(v)
}

/// 0xAD MapCollection, with the check of the mapper's declared result type.
#[inline(never)]
fn eval_checked_map(
    coll_expr: &Expr,
    mapper_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let v = opcodes::collection::eval_map_collection(coll_expr, mapper_expr, cx)?;
    // MapCollection.eval converts `mapper.tpe.tRange` to an RType
    // (transformers.scala:43).
    if let Some(SigmaType::SFunc { t_range, .. }) =
        crate::evaluator::static_types::node_type(mapper_expr)
    {
        check_rtype(&t_range)?;
    }
    Ok(v)
}

/// A ConcreteCollection item, checked against its own static type:
/// `Value.checkType(item, itemV)` (values.scala:894).
#[allow(clippy::too_many_arguments)]
fn eval_collection_item(
    elem_type: &SigmaType,
    item: &Expr,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
    env: &mut Env,
    depth: &mut EvalDepth,
    cost: &mut CostAccumulator,
    trace: &mut Option<Vec<TraceEntry>>,
) -> Result<Value, EvalError> {
    let v = eval_expr(item, ctx, constants, env, depth, cost, trace)?;
    let v3 = ctx.is_v3_ergo_tree();
    crate::evaluator::static_types::check_node(item, &v, v3)?;
    // The value goes into an array of the item type's class. An array for
    // `Any`, or for a tuple that is no pair, takes any value.
    let any_value = match elem_type {
        SigmaType::SAny => true,
        SigmaType::STuple(items) => items.len() != 2,
        _ => false,
    };
    if !any_value && crate::evaluator::static_types::retyped() {
        crate::evaluator::helpers::check_value_type(elem_type, &v, v3)?;
    }
    Ok(v)
}
