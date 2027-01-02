//! Binding and control-flow opcodes:
//!
//! - 0x73 ConstPlaceholder — index into the segregated constant pool
//! - 0x72 ValUse           — reference a bound variable
//! - 0xD8 BlockValue       — sequence of ValDefs then a result expression
//! - 0xD6 ValDef           — bind a value to an id in the environment
//! - 0x95 If               — three-arm conditional with trace push for the condition
//! - 0x86 Tuple            — eager n-ary tuple construction
//! - 0x8C SelectField      — 1-indexed tuple field access
//! - 0xD9 FuncValue        — closure capturing the current environment
//! - 0xDA FuncApply        — closure invocation (charges AddToEnv per call)
//!
//! These arms drive the recursion contract: every arm calls back into
//! `eval_expr` (the same depth-aware router from `dispatch::eval_expr`)
//! so depth accounting stays in one place.

use ergo_primitives::cost::{CostAccumulator, JitCost};
use ergo_ser::opcode::{Expr, IrNode, Payload};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::SigmaValue;

use super::super::cost::{add_cost, add_cost_per_item};
use super::super::dispatch::{eval_expr, TraceEntry};
use super::super::eval_ctx::EvalCtx;
use super::super::helpers::{infer_expr_type, reject_sstring, sigma_to_value, trace_val};
use super::super::types::{Closure, Env, EvalError, Value};

// 0x73 ConstPlaceholder(index)
pub(in crate::evaluator) fn eval_const_placeholder(
    index: u32,
    constants: &[(SigmaType, SigmaValue)],
    cost: &mut CostAccumulator,
) -> Result<Value, EvalError> {
    add_cost(cost, 0x73)?;
    let idx = index as usize;
    if idx >= constants.len() {
        return Err(EvalError::ConstantOutOfBounds(index));
    }
    // `ConstantPlaceholder.eval` runs `Value.checkType` on the constant, and
    // `isValueOfType` has no case for a tuple of other than two items
    // ("Unsupported tuple type"), so such a segregated constant cannot be
    // read through a placeholder.
    if matches!(&constants[idx].0, SigmaType::STuple(items) if items.len() != 2) {
        return Err(EvalError::RuntimeException(
            "segregated tuple constant of other than two items",
        ));
    }
    let (tpe, val) = &constants[idx];
    crate::evaluator::lowered::stored(val, || sigma_to_value(tpe, val)).and_then(reject_sstring)
}

// 0x72 ValUse — reference a bound variable
pub(in crate::evaluator) fn eval_val_use(
    id: u32,
    env: &Env,
    cost: &mut CostAccumulator,
) -> Result<Value, EvalError> {
    add_cost(cost, 0x72)?;
    env.get(&id)
        .cloned()
        .ok_or_else(|| EvalError::TypeError {
            expected: "bound variable",
            got: format!("unbound ValUse(id={id})"),
        })
        .and_then(reject_sstring)
}

// 0xD8 BlockValue — bind ValDef/FunDef items then return result.
//
// Scala `BlockValue.eval` casts every item `asInstanceOf[ValDef]`
// (FunDef IS a ValDef with non-empty tpeArgs) and binds it inline —
// the ValDef/FunDef NODES are never dispatched (they have no eval
// override; see the standalone reject arms in dispatch). A non-ValDef
// item fails the cast (ClassCastException → script error).
//
// SCOPING: Scala threads a LOCAL `curEnv` (immutable map) — item
// bindings are visible to later items and to `result`, but the
// caller's env is untouched once the block returns. Bindings must not
// leak past the block, and a shadowed outer id must reappear
// afterwards (an expression evaluated after the block sees the
// PRE-block env). Mirrored by binding in place and restoring every
// shadowed or new id when the block returns; closures created
// inside the block capture the block env, exactly like Scala's
// FuncValue capturing `curEnv`.
/// Scala's shallow tuple check also rejects a register's CreateTuple carrier
/// when it is a Coll rather than Tuple2, and rejects non-pair tuple types.
/// Bare strings are checked separately before the environment charge.
fn check_valdef_pair_type(
    rhs: &Expr,
    constants: &[(SigmaType, SigmaValue)],
    val: &Value,
) -> Result<(), EvalError> {
    // Scala runs `Value.checkType(vd, v)` on every ValDef binding
    // (values.scala:998) and `SType.isValueOfType` handles ONLY the
    // pair case for tuples: `STuple(2)` requires a `Tuple2` runtime
    // value, and any other tuple arity hits
    // `sys.error("Unsupported tuple type …")` — which inside
    // `verifyInput` is also a rejection, unconditionally, whatever
    // the runtime value class (SType.scala:200-202). Mirror both:
    //
    //   - a two-element `Value::Tuple` satisfies `STuple(2)` — the
    //     only tuple shape Scala accepts — so it short-circuits
    //     before the inference walk;
    //   - inferred `STuple(2)` with any other value class rejects
    //     (the poisoned 0x86-register Coll);
    //   - inferred `STuple(n != 2)` rejects regardless of the value,
    //     matching the `sys.error` (a 0x86 register of arity 3+ read
    //     at its tuple type lands here).
    if matches!(val, Value::Tuple(items) if items.len() == 2) {
        return Ok(());
    }
    if let Some(SigmaType::STuple(elems)) =
        infer_expr_type(rhs, &std::collections::HashMap::new(), constants)
    {
        if elems.len() == 2 {
            return Err(EvalError::TypeError {
                expected:
                    "Tuple2 for an (_, _) binding (Scala Value.checkType / SType.isValueOfType)",
                got: "non-pair value — a 0x86 CreateTuple register read as (_, _) yields a Coll"
                    .to_string(),
            });
        }
        return Err(EvalError::TypeError {
            expected: "pair — Scala SType.isValueOfType supports only 2-tuples and \
                       sys.errors on any other STuple arity (SType.scala:200-202)",
            got: format!("STuple arity {} binding", elems.len()),
        });
    }
    Ok(())
}

pub(in crate::evaluator) fn eval_block_value(
    items: &[Expr],
    result: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost_per_item(cx.cost, 0xD8, items.len() as u32)?;
    // The block binds into the caller's environment and restores every
    // shadowed or new id afterwards (on success and on error), instead of
    // copying the whole environment per block evaluation.
    let mut saved: Shadowed = Vec::with_capacity(items.len());
    let result = eval_block_bindings(items, cx, &mut saved)
        .and_then(|()| cx.eval_expr(result).map(|v| (result, v)))
        .and_then(|(result, v)| finish_block(result, v, cx));
    restore_shadowed(saved, cx.env);
    result
}

/// What a block's bindings replaced, in the order they were made.
pub(in crate::evaluator) type Shadowed = Vec<(u32, Option<Value>)>;

/// Undo a block's bindings.
pub(in crate::evaluator) fn restore_shadowed(saved: Shadowed, env: &mut Env) {
    for (id, old) in saved.into_iter().rev() {
        match old {
            Some(v) => {
                env.insert(id, v);
            }
            None => {
                env.remove(&id);
            }
        }
    }
}

// The bindings are apart from the result because blocks nest cheaply: only
// what the result's evaluation needs stays on the stack during it.
#[inline(never)]
fn eval_block_bindings(
    items: &[Expr],
    cx: &mut EvalCtx<'_>,
    saved: &mut Shadowed,
) -> Result<(), EvalError> {
    for item in items {
        let (id, rhs) = block_item(item)?;
        let val = cx.eval_expr(rhs)?;
        bind_block_item(id, rhs, val, cx, saved)?;
    }
    Ok(())
}

/// The variable a block item binds, and what it binds it to.
pub(in crate::evaluator) fn block_item(item: &Expr) -> Result<(u32, &Expr), EvalError> {
    let got = match item {
        Expr::Op(node) => match &node.payload {
            Payload::ValDef { id, rhs, .. } | Payload::FunDef { id, rhs, .. } => {
                return Ok((*id, rhs));
            }
            _ => format!("opcode 0x{:02X}", node.opcode),
        },
        Expr::Const { .. } => "inline constant".to_string(),
        Expr::Unparsed(_) => "unparsed-tree body".to_string(),
    };
    Err(EvalError::TypeError {
        expected: "ValDef/FunDef as BlockValue item (Scala asInstanceOf[ValDef])",
        got,
    })
}

/// Bind the evaluated `rhs` of a block item.
pub(in crate::evaluator) fn bind_block_item(
    id: u32,
    rhs: &Expr,
    val: Value,
    cx: &mut EvalCtx<'_>,
    saved: &mut Shadowed,
) -> Result<(), EvalError> {
    let val = reject_sstring(val)?;
    // Value.checkType(vd, v): ValDef.tpe is rhs.tpe.
    crate::evaluator::static_types::check_node(rhs, &val, cx.ctx.is_v3_ergo_tree())?;
    // AddToEnvironment — Scala charges it AFTER the rhs
    // eval (addFixedCost wraps only the env update).
    add_cost(cx.cost, 0xD6)?;
    // The inferred tuple type catches register values whose runtime
    // carrier differs from Scala's required Tuple2 representation.
    check_valdef_pair_type(rhs, cx.constants, &val)?;
    if let Some(t) = cx.trace.as_mut() {
        t.push(TraceEntry {
            label: format!("ValDef({id})"),
            value: trace_val(&val),
        });
    }
    saved.push((id, cx.env.insert(id, val)));
    Ok(())
}

/// The value of a block whose `result` evaluated to `result_val`.
pub(in crate::evaluator) fn finish_block(
    result: &Expr,
    result_val: Value,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    // Value.checkType(result, res) (values.scala:1034).
    crate::evaluator::static_types::check_node(result, &result_val, cx.ctx.is_v3_ergo_tree())?;
    if let Some(t) = cx.trace.as_mut() {
        t.push(TraceEntry {
            label: "BlockValue result".into(),
            value: trace_val(&result_val),
        });
    }
    reject_sstring(result_val)
}

// 0x95 If(condition, then_branch, else_branch)
pub(in crate::evaluator) fn eval_if(
    cond: &Expr,
    then_br: &Expr,
    else_br: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let c = cx.eval_expr(cond)?;
    let branch = if_branch(c, then_br, else_br, cx)?;
    let v = cx.eval_expr(branch)?;
    finish_branch(branch, v, cx)
}

/// The branch an `If` takes for its evaluated condition.
pub(in crate::evaluator) fn if_branch<'e>(
    c: Value,
    then_br: &'e Expr,
    else_br: &'e Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<&'e Expr, EvalError> {
    add_cost(cx.cost, 0x95)?;
    if let Some(t) = cx.trace.as_mut() {
        t.push(TraceEntry {
            label: "If condition".into(),
            value: trace_val(&c),
        });
    }
    match c {
        Value::Bool(true) => Ok(then_br),
        Value::Bool(false) => Ok(else_br),
        _ => Err(EvalError::TypeError {
            expected: "Bool for If condition",
            got: format!("{c:?}"),
        }),
    }
}

/// The value of an `If` whose `branch` evaluated to `v`: Value.checkType(branch,
/// res) (trees.scala:1360-1364), each branch against its OWN static type.
pub(in crate::evaluator) fn finish_branch(
    branch: &Expr,
    v: Value,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let v = reject_sstring(v)?;
    crate::evaluator::static_types::check_node(branch, &v, cx.ctx.is_v3_ergo_tree())?;
    Ok(v)
}

// 0x86 Tuple — eager construction. Scala `Tuple.eval` (values.scala) rejects
// any arity other than 2 (`if (items.length != 2) syntax.error("Invalid
// tuple ...")`) — only pairs are valid in v4/v5/v6. (ExtractCreationInfo is a
// separate node producing an arity-2 result and is unaffected.)
//
// The arity check is intentionally BEFORE `add_cost`, mirroring Scala
// exactly: Tuple.eval runs the `items.length != 2` check first and calls
// `addCost(Tuple.costKind)` only at the very end (after evaluating the two
// items). So a non-pair tuple errors with the arity error WITHOUT charging
// the Tuple cost — even under a cost budget below 0x86's fixed cost, the
// arity error must win over a cost-limit error (matching Scala's
// `syntax.error` firing before `addCost`). Do NOT move `add_cost` above this
// guard: that would surface CostExceeded where Scala surfaces "Invalid
// tuple" — a consensus divergence on the error class.
pub(in crate::evaluator) fn eval_tuple(
    items: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    if items.len() != 2 {
        return Err(EvalError::ArityMismatch {
            expected: 2,
            got: items.len(),
        });
    }
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        let v = cx.eval_expr(item).and_then(reject_sstring)?;
        crate::evaluator::static_types::check_node(item, &v, cx.ctx.is_v3_ergo_tree())?;
        // Scala `Tuple.eval` runs `Value.checkType(item, itemV)` per item;
        // `SType.isValueOfType` then `sys.error("Unsupported tuple type")` for
        // any item whose type is a tuple of arity != 2 — only pairs are a valid
        // runtime tuple representation. A nested *pair* item is fine. The check
        // is shallow (the item's own arity), mirroring the per-item checkType.
        if let Value::Tuple(inner) = &v {
            if inner.len() != 2 {
                return Err(EvalError::TypeError {
                    expected: "pair (arity-2) tuple item",
                    got: format!("tuple item of arity {}", inner.len()),
                });
            }
        }
        values.push(v);
    }
    add_cost(cx.cost, 0x86)?;
    Ok(Value::Tuple(values.into()))
}

// 0x8C SelectField(input, field_idx) — 1-indexed tuple field access
pub(in crate::evaluator) fn eval_select_field(
    input: &Expr,
    field_idx: u8,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    if let (
        1,
        Expr::Op(IrNode {
            opcode: 0xC7,
            payload: Payload::One(box_expr),
        }),
    ) = (field_idx, input)
    {
        if cx.can_skip_storage() {
            let height = cx.inline_op(|cx| {
                super::box_context::creation_info(box_expr, cx, |height, _, _| {
                    Value::Int(height as i32)
                })
            })?;
            add_cost(cx.cost, 0x8C)?;
            return Ok(height);
        }
    }
    let tuple = cx.eval_expr(input)?;
    // Scala v6.0.2 transformers.scala:298-299 charges after receiver evaluation.
    add_cost(cx.cost, 0x8C)?;
    match tuple {
        // Scala `SelectField.eval` (transformers.scala:295-306) matches only
        // `Tuple2`. A non-pair `STuple` value is materialized by
        // `Evaluation.toDslTuple` as the raw `Coll` (arity != 2), so it reaches
        // the evaluator as a collection and falls through to
        // `Value.typeError` — it never indexes a non-pair tuple. Reject any
        // non-pair carrier here so the node errors exactly where the reference
        // errors (SANTA `SelectField.non_pair`).
        Value::Tuple(items) if items.len() == 2 => {
            // 1-based like Scala's `productElement(fieldIndex - 1)`; index 0 is
            // already a parse-time hard reject, this keeps eval consistent for
            // any internally constructed tree.
            let idx = (field_idx as usize)
                .checked_sub(1)
                .ok_or(EvalError::RuntimeException(
                    "SelectField index 0 (indexes are 1-based)",
                ))?;
            items.get(idx).cloned().ok_or_else(|| EvalError::TypeError {
                expected: "valid tuple index",
                got: format!("index {field_idx} in tuple of len {}", items.len()),
            })
        }
        _ => Err(EvalError::TypeError {
            expected: "pair (arity-2) tuple",
            got: format!("{tuple:?}"),
        }),
    }
}

// 0xD9 FuncValue — closure capturing the current environment
pub(in crate::evaluator) fn eval_func_value(
    args: &[(u32, Option<SigmaType>)],
    body: &Expr,
    env: &Env,
    cost: &mut CostAccumulator,
) -> Result<Value, EvalError> {
    check_func_value(args, cost)?;
    let params: Vec<u32> = args.iter().map(|(id, _)| *id).collect();
    let (param_types, body) = crate::evaluator::static_types::func_parts(args, body);
    Ok(Value::Func(std::rc::Rc::new(Closure {
        captured_env: env.clone(),
        params,
        param_types,
        body,
    })))
}

/// Charge and validate a function literal, including one used immediately.
pub(super) fn check_func_value(
    args: &[(u32, Option<SigmaType>)],
    cost: &mut CostAccumulator,
) -> Result<(), EvalError> {
    add_cost(cost, 0xD9)?;
    // Scala `FuncValue.eval` (values.scala:1040-1056): after charging the
    // fixed cost, `if (args.length == 1) <closure> else syntax.error(...)`.
    // A 0- or multi-arg lambda errors when the node is EVALUATED (created),
    // before any application — multi-arg functions are not representable in
    // the evaluator (closures are unary; tuples carry multiple values). A
    // FuncValue on a dead branch is never evaluated, so it never errors.
    if args.len() != 1 {
        return Err(EvalError::RuntimeException(
            "FuncValue must have exactly 1 argument",
        ));
    }
    Ok(())
}

/// Scala `FuncValue.eval` closures run `Value.checkType(argTpe, vArg)`
/// on EVERY invocation. `SType.isValueOfType` is SHALLOW — a `Coll[T]`
/// parameter accepts any `Coll` value (`case _: SCollectionType[_] =>
/// x.isInstanceOf[Coll[_]]`, no element recursion) — but it has NO
/// case for a top-level `SString` or `STypeVar` and falls through to
/// `sys.error("Unknown type")`. So a polymorphic lambda
/// `(x: T) => ...` CREATES fine but ALWAYS errors when invoked, from
/// any call path: direct `FuncApply` and every HOF loop
/// (map/filter/forall/exists/fold/flatMap). Called per invocation so
/// a HOF over an EMPTY collection never errors (Scala never enters
/// the closure). Vector: HOF_FunDef_type_var_body
/// identity-applied-reject.
pub(in crate::evaluator) fn check_closure_param_types(
    param_types: &[(u32, Option<SigmaType>)],
) -> Result<(), EvalError> {
    for (_, tpe) in param_types {
        if matches!(tpe, Some(SigmaType::SString)) {
            return Err(EvalError::RuntimeException("Unknown type SString"));
        }
        if let Some(SigmaType::STypeVar(name)) = tpe {
            return Err(EvalError::TypeError {
                expected:
                    "concrete lambda parameter type (Scala isValueOfType has no STypeVar case)",
                got: format!("STypeVar({name})"),
            });
        }
    }
    Ok(())
}

/// Scala's closure runs `Value.checkType(argTpe, vArg)` on its argument
/// before binding it (values.scala:1074): a shallow class test against the
/// DECLARED parameter type, so `(x: BigInt) => ..` over a `Coll[Int]` fails on
/// its first call. Types without a runtime class (type variables, `SString`)
/// throw whatever the argument.
pub(in crate::evaluator) fn check_closure_arg(
    param_types: &[(u32, Option<SigmaType>)],
    arg: &Value,
    ctx: &super::super::types::ReductionContext<'_>,
) -> Result<(), EvalError> {
    check_closure_param_types(param_types)?;
    if let Some((_, Some(tpe))) = param_types.first() {
        crate::evaluator::helpers::check_value_type(tpe, arg, ctx.is_v3_ergo_tree())?;
    }
    Ok(())
}

/// Scala's closure runs `Value.checkType(body, res)` on its result
/// (values.scala:1080) against the body's static type.
pub(in crate::evaluator) fn check_closure_result(
    body: &Expr,
    result: Value,
    ctx: &super::super::types::ReductionContext<'_>,
) -> Result<Value, EvalError> {
    crate::evaluator::static_types::check_node(body, &result, ctx.is_v3_ergo_tree())?;
    Ok(result)
}

// 0xDA FuncApply — closure invocation. Charges AddToEnv (5 jit) per call.
pub(in crate::evaluator) fn eval_func_apply(
    func: &Expr,
    arg_exprs: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xDA)?;
    let func_val = cx.eval_expr(func)?;
    match func_val {
        Value::Func(f) => {
            if f.params.len() != arg_exprs.len() {
                return Err(EvalError::ArityMismatch {
                    expected: f.params.len(),
                    got: arg_exprs.len(),
                });
            }
            let mut call_env = f.captured_env.clone();
            for (param_id, arg_expr) in f.params.iter().zip(arg_exprs.iter()) {
                let arg_val = cx.eval_expr(arg_expr)?;
                check_closure_arg(&f.param_types, &arg_val, cx.ctx)?;
                call_env.insert(*param_id, arg_val);
            }
            // AddToEnvironment — charged once per invocation, AFTER
            // arg evaluation and checkType: Scala's closure runs
            // checkType first and only then addFixedCost(AddToEnv)
            // around the env update, so a polymorphic reject must not
            // pay this charge. (Scala closures are always 1-arg —
            // multi-param creation errors there — so the single
            // post-loop charge is exact for every Scala-reachable
            // shape and keeps the per-invocation convention for the
            // multi-arg extension.)
            cx.cost.add(JitCost::from_jit(5))?;
            #[cfg(feature = "cost-trace")]
            crate::cost_trace::record("AddToEnv", 5, cx.cost.total().value());
            // Body evaluates with a fresh `call_env`, not the caller's env.
            // Direct call to the free function so we can swap envs without
            // disturbing `cx.env`.
            eval_expr(
                &f.body,
                cx.ctx,
                cx.constants,
                &mut call_env,
                cx.depth,
                cx.cost,
                cx.trace,
            )
            .and_then(reject_sstring)
            .and_then(|r| check_closure_result(&f.body, r, cx.ctx))
        }
        _ => Err(EvalError::TypeError {
            expected: "Func for FuncApply",
            got: format!("{func_val:?}"),
        }),
    }
}

/// Shallow `Value.checkType` for tuple carriers (SType.scala:200-202).
/// Options and collections deliberately do not inspect their contents here.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/ast/SType.scala#L200-L202>
pub(in crate::evaluator) fn check_runtime_tuple_type(
    tpe: &SigmaType,
    value: &Value,
) -> Result<(), EvalError> {
    if let SigmaType::STuple(items) = tpe {
        if items.len() != 2 {
            return Err(EvalError::RuntimeException(
                "unsupported non-pair STuple in Value.checkType",
            ));
        }
        if !matches!(value, Value::Tuple(values) if values.len() == 2) {
            return Err(EvalError::TypeError {
                expected: "Tuple2 for STuple",
                got: format!("{value:?}"),
            });
        }
    }
    Ok(())
}

pub(in crate::evaluator) fn check_expr_tuple_type(
    expr: &Expr,
    constants: &[(SigmaType, SigmaValue)],
    value: &Value,
) -> Result<(), EvalError> {
    // Only a tuple carrier, or the `Coll[Any]` a stored Tuple node materializes
    // to, can fail the check. Every other value skips the static type walk,
    // which visits the whole operand subtree (Scala reads a cached `tpe`).
    let may_fail = match value {
        Value::Tuple(_) => true,
        Value::CollGeneric(_, elem) => matches!(elem.as_ref(), SigmaType::SAny),
        _ => false,
    };
    if !may_fail {
        return Ok(());
    }
    if let Some(tpe) = ergo_ser::ergo_tree::determinable_root_type_of(expr, constants) {
        check_runtime_tuple_type(&tpe, value)?;
    }
    Ok(())
}
