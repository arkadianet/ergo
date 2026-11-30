//! `SCollection` (type_id 12) `0xDC MethodCall` arms: indexOf(26), zip(29),
//! startsWith(31)/endsWith(32), get(33), flatMap(15), patch(19), updated(20),
//! updateMany(21). Each was one arm of the `eval_method_call` match; the
//! router in `mod.rs` delegates by `(type_id, method_id)`.

pub const COST_INDEX_OF: CostKind = CostKind::PerItem {
    base: JitCost::from_jit(20),
    per_chunk: JitCost::from_jit(10),
    chunk_size: 2,
};
pub const COST_ZIP: CostKind = CostKind::PerItem {
    base: JitCost::from_jit(10),
    per_chunk: JitCost::from_jit(1),
    chunk_size: 10,
};
pub const COST_STARTS_ENDS_WITH: CostKind = CostKind::PerItem {
    base: JitCost::from_jit(10),
    per_chunk: JitCost::from_jit(1),
    chunk_size: 10,
};
pub const COST_FLAT_MAP: CostKind = CostKind::PerItem {
    base: JitCost::from_jit(60),
    per_chunk: JitCost::from_jit(10),
    chunk_size: 8,
};
pub const COST_PATCH: CostKind = CostKind::PerItem {
    base: JitCost::from_jit(30),
    per_chunk: JitCost::from_jit(2),
    chunk_size: 10,
};
pub const COST_UPDATED: CostKind = CostKind::PerItem {
    base: JitCost::from_jit(20),
    per_chunk: JitCost::from_jit(1),
    chunk_size: 10,
};
pub const COST_UPDATE_MANY: CostKind = CostKind::PerItem {
    base: JitCost::from_jit(20),
    per_chunk: JitCost::from_jit(2),
    chunk_size: 10,
};
pub const COST_GET: u64 = 30;

use crate::evaluator::helpers::{reflect_sstring_error, reject_sstring};
use ergo_primitives::cost::{CostKind, JitCost};
use ergo_ser::opcode::Expr;
use ergo_ser::sigma_type::SigmaType;

use super::check_arity;
use crate::evaluator::cost::{add_method_cost, collection_len, eq_with_cost};
use crate::evaluator::dispatch::eval_expr;
use crate::evaluator::eval_ctx::EvalCtx;
use crate::evaluator::helpers::{
    coll_elem_type, collection_to_values, infer_expr_type, not_a_collection, sigma_type_compatible,
    sigma_type_to_coll_kind, value_to_sigma_type, values_equal, values_to_collection, CollKind,
};
use crate::evaluator::opcodes::binding::{check_closure_arg, check_closure_result};
use crate::evaluator::types::{EvalError, Value};

// Reflection-based methods evaluate arguments before their method charge.
pub(super) fn apply(
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    check_arity(args, 1)?;
    let index = cx.eval_expr(&args[0])?;
    super::super::super::cost::add_cost(cx.cost, 0xB2)?;
    let Some(index) = super::widen_to_int(&index) else {
        return Err(EvalError::TypeError {
            expected: "Int index",
            got: format!("{index:?}"),
        });
    };
    if let Some(len) = crate::evaluator::helpers::fast_len(&obj_val) {
        return usize::try_from(index)
            .ok()
            .and_then(|i| crate::evaluator::helpers::fast_element(&obj_val, i))
            .ok_or(EvalError::TypeError {
                expected: "valid collection index",
                got: format!("index={index}, len={len}"),
            });
    }
    let (_, items) = collection_to_values(obj_val, cx.ctx)?;
    usize::try_from(index)
        .ok()
        .and_then(|i| items.get(i))
        .cloned()
        .ok_or(EvalError::TypeError {
            expected: "valid collection index",
            got: format!("index={index}, len={}", items.len()),
        })
}

pub(super) fn map(obj_val: Value, args: &[Expr], cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
    check_arity(args, 1)?;
    let mapper = cx.eval_expr(&args[0])?;
    let n = collection_len(&obj_val, cx.ctx);
    super::super::super::cost::add_cost_per_item(cx.cost, 0xAD, n as u32)?;
    super::super::collection::map_values(obj_val, mapper, cx)
}

// Reflection-based Coll.getOrElse evaluates both arguments eagerly, even in v3.
pub(super) fn get_or_else(
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    if args.len() != 2 {
        return Err(EvalError::ArityMismatch {
            expected: 2,
            got: args.len(),
        });
    }
    let index = cx.eval_expr(&args[0])?;
    let default = cx.eval_expr(&args[1])?;
    super::super::super::cost::add_cost(cx.cost, 0xB2)?;
    let default = reject_sstring(default).map_err(reflect_sstring_error)?;
    // getOrElse_eval runs Value.checkType(mc.args.last.tpe, default)
    // (methods.scala:842) inside the reflective call.
    crate::evaluator::static_types::check_node(&args[1], &default, cx.ctx.is_v3_ergo_tree())
        .map_err(|_| EvalError::InvocationTargetException("Coll.getOrElse default type"))?;
    let Some(index) = super::widen_to_int(&index) else {
        return Err(EvalError::TypeError {
            expected: "Int index",
            got: format!("{index:?}"),
        });
    };
    // A strict receiver unboxes the default to its element class.
    if let Some(class) = crate::evaluator::helpers::strict_class(&obj_val) {
        if !crate::evaluator::helpers::item_fits_strict(class, &default) {
            return Err(EvalError::InvocationTargetException(
                "Coll.getOrElse default class",
            ));
        }
    }
    if crate::evaluator::helpers::fast_len(&obj_val).is_some() {
        return Ok(usize::try_from(index)
            .ok()
            .and_then(|i| crate::evaluator::helpers::fast_element(&obj_val, i))
            .unwrap_or(default));
    }
    let (_, items) = collection_to_values(obj_val, cx.ctx)?;
    Ok(usize::try_from(index)
        .ok()
        .and_then(|i| items.get(i))
        .cloned()
        .unwrap_or(default))
}

/// Item equality of `indexOf`, `startsWith` and `endsWith` where it differs
/// from the ordinary comparison: the reference compares boxed items with
/// `==`, which compares two integers by value whatever their widths, and an
/// option or a pair compares its contents the same way. `None` when no such
/// pair of integers is involved, so the ordinary comparison stands. The
/// other components of a pair go through the contextual comparison, which
/// resolves box references.
fn numeric_items_equal(
    a: &Value,
    b: &Value,
    ctx: &crate::evaluator::ReductionContext<'_>,
) -> Result<Option<bool>, EvalError> {
    fn integral(v: &Value) -> Option<i64> {
        match v {
            Value::Byte(n) => Some(i64::from(*n)),
            Value::Short(n) => Some(i64::from(*n)),
            Value::Int(n) => Some(i64::from(*n)),
            Value::Long(n) => Some(*n),
            _ => None,
        }
    }
    match (a, b) {
        (Value::Opt(Some(x)), Value::Opt(Some(y))) => numeric_items_equal(x, y, ctx),
        (Value::Tuple(x), Value::Tuple(y)) if x.len() == 2 && y.len() == 2 => {
            let first = numeric_items_equal(&x[0], &y[0], ctx)?;
            let second = numeric_items_equal(&x[1], &y[1], ctx)?;
            if first.is_none() && second.is_none() {
                return Ok(None);
            }
            let side = |own: Option<bool>, l: &Value, r: &Value| match own {
                Some(equal) => Ok(equal),
                None => values_equal(l, r, ctx),
            };
            Ok(Some(
                side(first, &x[0], &y[0])? && side(second, &x[1], &y[1])?,
            ))
        }
        _ => Ok(match (integral(a), integral(b)) {
            (Some(x), Some(y)) => Some(x == y),
            _ => None,
        }),
    }
}

// SCollection(12).indexOf(26) -> Int
// Cost: PerItemCost(20, 10, 2) charged on actual iterations.
//
// Negative `from` clamps to 0 — Scala parity. `methods.scala`
// `indexOf_eval` computes `val start = math.max(from, 0)` and
// loops from `start`. It does NOT throw. Mirror with
// `v.max(0) as usize` below.
pub(super) fn index_of(
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    if args.len() != 2 {
        return Err(EvalError::ArityMismatch {
            expected: 2,
            got: args.len(),
        });
    }
    let elem = cx.eval_expr(&args[0])?;
    let from_val = cx.eval_expr(&args[1])?;
    let from = match super::widen_to_int(&from_val) {
        Some(v) => v.max(0) as usize,
        None => {
            let other = from_val;
            return Err(EvalError::TypeError {
                expected: "Int for indexOf from",
                got: format!("{other:?}"),
            });
        }
    };
    let mut result: i32 = -1;
    let mut iters = 0u32;
    // Read the elements in place where the carrier allows it.
    let items: Box<dyn Iterator<Item = (usize, Value)>> =
        match crate::evaluator::helpers::fast_len(&obj_val) {
            Some(len) => Box::new((from.min(len)..len).filter_map(move |i| {
                crate::evaluator::helpers::fast_element(&obj_val, i).map(|v| (i, v))
            })),
            None => Box::new(
                collection_to_values(obj_val, cx.ctx)?
                    .1
                    .into_iter()
                    .enumerate()
                    .skip(from),
            ),
        };
    for (i, item) in items {
        iters += 1;
        // Scala `indexOf_eval` calls `DataValueComparer.equalDataValues`
        // per iteration, charging its cost (e.g. EQ_Prim(3) for a
        // primitive element) inside the addSeqCost loop body.
        let equal = eq_with_cost(&item, &elem, cx.ctx, cx.cost)?;
        if numeric_items_equal(&item, &elem, cx.ctx)?.unwrap_or(equal) {
            result = i as i32;
            break;
        }
    }
    let index_of_cost = COST_INDEX_OF;
    let index_of_delta = index_of_cost.compute(iters)?;
    cx.cost.add(index_of_delta)?;
    #[cfg(feature = "cost-trace")]
    crate::cost_trace::record(
        format!("Method:indexOf(n={})", iters),
        index_of_delta.value(),
        cx.cost.total().value(),
    );
    Ok(Value::Int(result))
}

// SCollection(12).zip(29) -> Coll[(A, B)]
// Cost: PerItemCost(10, 1, 10) charged on xs.length (first collection).
pub(super) fn zip(obj_val: Value, args: &[Expr], cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
    if args.len() != 1 {
        return Err(EvalError::ArityMismatch {
            expected: 1,
            got: args.len(),
        });
    }
    let ys_val = cx.eval_expr(&args[0])?;
    let n = collection_len(&obj_val, cx.ctx) as u32;
    let zip_cost = COST_ZIP;
    cx.cost.add(zip_cost.compute(n)?)?;
    // CollsOverArrays.scala:184: VersionContext.current.isJitActivated (>= 2).
    if (cx.ctx.activated_script_version as i8) < 2 {
        return crate::evaluator::helpers::legacy_pair(obj_val, ys_val, cx.ctx);
    }
    // Capture each operand's element type before
    // `collection_to_values` consumes the carrier; the
    // result is `Coll[(A, B)]`, so the carrier is tagged
    // with `STuple(A, B)`.
    let elem_a = coll_elem_type(&obj_val).unwrap_or(SigmaType::SAny);
    let elem_b = coll_elem_type(&ys_val).unwrap_or(SigmaType::SAny);
    let elem_type = Box::new(SigmaType::STuple(vec![elem_a, elem_b]));
    // Like the reference's PairOfCols, keep the two columns and build the
    // pairs only when they are read (CollsOverArrays.scala:183-203), so a
    // zip that is only sized, indexed or sliced does not box every row.
    let fast = (
        crate::evaluator::helpers::fast_len(&obj_val),
        crate::evaluator::helpers::fast_len(&ys_val),
    );
    if let (Some(len_a), Some(len_b)) = fast {
        return Ok(Value::CollGeneric(
            crate::evaluator::CollItems::zip(obj_val, ys_val, len_a.min(len_b)),
            elem_type,
        ));
    }
    let (_kind_a, items_a) = collection_to_values(obj_val, cx.ctx)?;
    let (_kind_b, items_b) = collection_to_values(ys_val, cx.ctx)?;
    let zipped: Vec<Value> = items_a
        .into_iter()
        .zip(items_b)
        .map(|(a, b)| Value::Tuple(vec![a, b]))
        .collect();
    // Outer is Coll[(A, B)] — boxed-element coll carrier;
    // each inner element is a real 2-tuple pair (kept as
    // `Value::Tuple`).
    Ok(Value::CollGeneric(zipped.into(), elem_type))
}

// SColl(12).reverse(30) is a zero-arg method handled by the shared
// `eval_no_arg_method` table (reachable via 0xDB PropertyCall — the
// form the compiler emits — and the 0xDC no-arg fallthrough).
// SColl(12).startsWith(31) / endsWith(32) -> Boolean
// EIP-50 v6 methods. Scala cost is `Zip_CostKind`
// (`PerItemCost(10, 1, 10)`) over the receiver length.
// Element comparison uses `values_equal` to match the
// generic-comparison semantics seen elsewhere.
pub(super) fn starts_ends_with(
    method_id: u8,
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    check_arity(args, 1)?;
    let prefix_val = cx.eval_expr(&args[0])?;
    let receiver_len = collection_len(&obj_val, cx.ctx) as u32;
    let cmp_cost = COST_STARTS_ENDS_WITH;
    cx.cost.add(cmp_cost.compute(receiver_len)?)?;
    // A strict receiver casts the argument's array to its own class.
    if let Some(class) = crate::evaluator::helpers::strict_class(&obj_val) {
        if !crate::evaluator::helpers::coll_fits_strict(class, &prefix_val, true) {
            return Err(crate::evaluator::helpers::strict_class_mismatch(
                class,
                &prefix_val,
            ));
        }
        // A two-column receiver compares side by side, so a specialised
        // column casts the argument's side.
        if !crate::evaluator::helpers::pair_columns_fit(&obj_val, &prefix_val) {
            return Err(crate::evaluator::helpers::strict_class_mismatch(
                class,
                &prefix_val,
            ));
        }
    }
    let (_ka, a) = collection_to_values(obj_val, cx.ctx)?;
    let (_kb, b) = collection_to_values(prefix_val, cx.ctx)?;
    if b.len() > a.len() {
        return Ok(Value::Bool(false));
    }
    let offset = if method_id == 31 {
        0
    } else {
        a.len() - b.len()
    };
    for (i, item) in b.iter().enumerate() {
        let x = &a[offset + i];
        let equal = match numeric_items_equal(x, item, cx.ctx)? {
            Some(equal) => equal,
            None => values_equal(x, item, cx.ctx)?,
        };
        if !equal {
            return Ok(Value::Bool(false));
        }
    }
    Ok(Value::Bool(true))
}

// SColl(12).get(33) -> SOption[T]
// EIP-50 v6 method. Bounds-checked indexed access; returns
// `Some(coll[i])` if in range, else `None`. Scala cost is
// `ByIndex.costKind` = `Fixed(30)`.
pub(super) fn get(obj_val: Value, args: &[Expr], cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
    check_arity(args, 1)?;
    let idx_val = cx.eval_expr(&args[0])?;
    let idx = match super::widen_to_int(&idx_val) {
        Some(n) => n,
        None => {
            let other = idx_val;
            return Err(EvalError::TypeError {
                expected: "Int for SColl.get index",
                got: format!("{other:?}"),
            });
        }
    };
    add_method_cost(cx.cost, COST_GET)?;
    if crate::evaluator::helpers::fast_len(&obj_val).is_some() {
        let item = usize::try_from(idx)
            .ok()
            .and_then(|i| crate::evaluator::helpers::fast_element(&obj_val, i));
        return Ok(Value::Opt(item.map(Box::new)));
    }
    let (_kind, items) = collection_to_values(obj_val, cx.ctx)?;
    if idx < 0 || (idx as usize) >= items.len() {
        Ok(Value::Opt(None))
    } else {
        Ok(Value::Opt(Some(Box::new(items[idx as usize].clone()))))
    }
}

// SColl(12).flatMap(15) -> Coll[B]
// Scala: xs.flatMap(f) — map each element to a collection, flatten results.
/// Recover the element type without invoking a mapper on an empty receiver.
/// Captured values and parameter types are part of the closure's environment.
fn flatmap_output_elem_type(
    body: &Expr,
    bindings: &std::collections::HashMap<u32, SigmaType>,
    constants: &[(SigmaType, ergo_ser::sigma_value::SigmaValue)],
) -> Option<SigmaType> {
    use ergo_ser::opcode::Payload;
    if let Some(SigmaType::SColl(elem)) = infer_expr_type(body, bindings, constants) {
        return Some(*elem);
    }
    match body {
        Expr::Const {
            tpe: SigmaType::SColl(elem),
            ..
        } => Some((**elem).clone()),
        Expr::Op(node) => match &node.payload {
            Payload::ConcreteCollection { elem_type, .. } => Some(elem_type.clone()),
            Payload::BoolCollection { .. } => Some(SigmaType::SBoolean),
            // If (0x95): both branches share the `Coll[B]` result type, so the
            // then-branch determines B.
            Payload::Three(_cond, then_branch, _else_branch) if node.opcode == 0x95 => {
                flatmap_output_elem_type(then_branch, bindings, constants)
            }
            _ => None,
        },
        _ => None,
    }
}

/// Static types that can never unify with flatMap's `Coll[B]` mapper result.
fn is_certainly_not_collection(tpe: &SigmaType) -> bool {
    matches!(
        tpe,
        SigmaType::SBoolean
            | SigmaType::SByte
            | SigmaType::SShort
            | SigmaType::SInt
            | SigmaType::SLong
            | SigmaType::SBigInt
            | SigmaType::SUnsignedBigInt
            | SigmaType::SGroupElement
            | SigmaType::SSigmaProp
            | SigmaType::SUnit
            | SigmaType::SBox
            | SigmaType::SAvlTree
            | SigmaType::SHeader
            | SigmaType::SPreHeader
            | SigmaType::SOption(_)
            | SigmaType::SFunc { .. }
    )
}

/// Empty collection `Value` in the carrier the evaluator uses for `elem`.
fn empty_coll_for_elem(elem: &SigmaType) -> Value {
    match elem {
        SigmaType::SByte => Value::CollBytes(Vec::new().into()),
        SigmaType::SShort => Value::CollShort(Vec::new().into()),
        SigmaType::SInt => Value::CollInt(Vec::new().into()),
        SigmaType::SLong => Value::CollLong(Vec::new().into()),
        SigmaType::SBoolean => Value::CollBool(Vec::new().into()),
        SigmaType::SSigmaProp => Value::CollSigmaProp(Vec::new()),
        SigmaType::SBox => Value::CollBox(Vec::new()),
        SigmaType::SHeader => Value::CollHeader(Vec::new()),
        other => Value::CollGeneric(Vec::new().into(), Box::new(other.clone())),
    }
}

pub(super) fn flat_map(
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    if args.len() != 1 {
        return Err(EvalError::ArityMismatch {
            expected: 1,
            got: args.len(),
        });
    }
    // MethodCall.costKind = FixedCost(4) is charged ONCE at the
    // eval_method_call entry (opcode 0xDC); the FuncValue arg eval
    // charges FixedCost(5). The flatMap method's own cost is
    // FlatMapMethod_CostKind = PerItemCost(60,10,8) over the OUTPUT
    // (flattened) length, charged below — Scala flatMap_eval
    // (methods.scala) wraps `xs.flatMap(f); res.length` in addSeqCost.
    let func_val = cx.eval_expr(&args[0])?;
    let (_kind, items) = collection_to_values(obj_val, cx.ctx)?;
    match func_val {
        Value::Func {
            captured_env,
            params,
            param_types,
            body,
        } => {
            // Collect all inner collections, preserving the raw Value form
            // so we can reassemble the correct output type.
            let inner_colls_was_empty = items.is_empty();
            let mut inner_colls: Vec<Value> = Vec::new();
            // One environment for every call: the body never mutates it and
            // each call rebinds the parameter, so the captured values are
            // not copied per element.
            let mut call_env = (*captured_env).clone();
            for item in items {
                // Scala closure invocation: Value.checkType runs
                // before the AddToEnvironment charge.
                check_closure_arg(&param_types, &item, cx.ctx).map_err(reflect_sstring_error)?;
                if let Some(param_id) = params.first() {
                    // Scala FuncValue closure binds its argument on each
                    // application: addFixedCost(AddToEnvironment = 5).
                    cx.cost.add(JitCost::from_jit(5))?;
                    call_env.insert(*param_id, item);
                }
                let inner = eval_expr(
                    &body,
                    cx.ctx,
                    cx.constants,
                    &mut call_env,
                    cx.depth,
                    cx.cost,
                    cx.trace,
                )
                .and_then(reject_sstring)
                .and_then(|r| check_closure_result(&body, r, cx.ctx))
                .map_err(reflect_sstring_error)?;
                inner_colls.push(inner);
            }

            // Capture the pre-filter shape so an all-empty
            // flatMap result preserves the original element
            // type instead of collapsing to `Coll[Byte]`.
            let first_shape: Option<Value> = inner_colls.first().map(|v| match v {
                Value::CollBytes(_) => Value::CollBytes(vec![].into()),
                Value::CollShort(_) => Value::CollShort(vec![].into()),
                Value::CollInt(_) => Value::CollInt(vec![].into()),
                Value::CollLong(_) => Value::CollLong(vec![].into()),
                Value::CollBool(_) => Value::CollBool(vec![].into()),
                Value::CollSigmaProp(_) => Value::CollSigmaProp(vec![]),
                Value::CollBox(_) | Value::BoxCollection(_) => Value::CollBox(vec![]),
                Value::CollHeader(_) => Value::CollHeader(vec![]),
                Value::Tokens(_) => Value::Tokens(vec![]),
                Value::CollGeneric(_, elem) | Value::CollLegacyPair(_, elem, _) => {
                    Value::CollGeneric(Vec::new().into(), elem.clone())
                }
                _ => Value::CollBytes(vec![].into()),
            });
            inner_colls.retain(|v| !matches!(v, Value::CollGeneric(t, _) | Value::CollLegacyPair(t, _, _) if t.is_empty()));
            if inner_colls.is_empty() {
                // Empty receiver: no inner collection exists to read the shape
                // from, so recover the output element type B from the mapper
                // body's static `Coll[B]` type (Scala threads `RType[B]`),
                // rather than losing the type of a captured collection. The
                // existing fallback remains for types inference cannot recover.
                let mut bindings: std::collections::HashMap<_, _> = captured_env
                    .iter()
                    .filter_map(|(id, value)| value_to_sigma_type(value).map(|tpe| (*id, tpe)))
                    .collect();
                bindings.extend(
                    param_types
                        .iter()
                        .filter_map(|(id, tpe)| tpe.clone().map(|tpe| (*id, tpe))),
                );
                // flatMap_eval resolves RType[B] from the call's static
                // `Coll[B]` type before iterating, so a mapper whose static
                // result is not a collection fails even on an empty receiver
                // (stypeToRType of the unresolved type variable throws).
                // Only result types that are certainly not collections are
                // judged; unknown, tuple and SAny results keep the fallback.
                // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/methods.scala#L993-L1001
                if inner_colls_was_empty {
                    if let Some(tpe) = infer_expr_type(&body, &bindings, cx.constants) {
                        if is_certainly_not_collection(&tpe) {
                            return Err(EvalError::TypeError {
                                expected: "collection result type for flatMap mapper",
                                got: format!("{tpe:?}"),
                            });
                        }
                    }
                }
                // An empty result is a collection of the lambda's declared
                // item type.
                let declared = match crate::evaluator::static_types::node_type(&body) {
                    Some(SigmaType::SColl(elem)) => Some(empty_coll_for_elem(&elem)),
                    _ => None,
                };
                let result = declared
                    .or(first_shape)
                    .or_else(|| {
                        flatmap_output_elem_type(&body, &bindings, cx.constants)
                            .map(|b| empty_coll_for_elem(&b))
                    })
                    .unwrap_or_else(|| Value::CollBytes(Vec::new().into()));
                // An empty output still pays compute(0) = 70 (chunks
                // truncate to 1); see `flatten_flat_map_results`.
                cx.cost.add(COST_FLAT_MAP.compute(0)?)?;
                return Ok(result);
            }
            // Static element types can have several runtime carriers:
            // token-width pairs use Tokens or CollGeneric, reverse uses
            // boxed carriers, and INPUTS/OUTPUTS can remain lazy. Flatten
            // their elements losslessly instead of filtering or nesting
            // carriers that differ from the first.
            let elem_type =
                coll_elem_type(&inner_colls[0]).ok_or_else(|| EvalError::TypeError {
                    expected: "collection result from flatMap body",
                    got: format!("{:?}", inner_colls[0]),
                })?;
            // The result's array is of the lambda's declared item class,
            // whatever class an empty first part has.
            let elem_type = match crate::evaluator::static_types::node_type(&body) {
                Some(SigmaType::SColl(declared))
                    if collection_len(&inner_colls[0], cx.ctx) == 0 =>
                {
                    *declared
                }
                _ => elem_type,
            };
            let token_elem_type = SigmaType::STuple(vec![
                SigmaType::SColl(Box::new(SigmaType::SByte)),
                SigmaType::SLong,
            ]);
            let kind = if elem_type == token_elem_type {
                CollKind::Token
            } else {
                sigma_type_to_coll_kind(&elem_type).unwrap_or(CollKind::Tuple)
            };
            // Each part is stored into an array of the result's item class,
            // the lambda's declared one, which refuses an item of another.
            if let Some(SigmaType::SColl(declared)) =
                crate::evaluator::static_types::node_type(&body)
            {
                // An array of `Unit` takes a count, not the items.
                if *declared == SigmaType::SUnit {
                    let total: usize = inner_colls
                        .iter()
                        .map(|part| collection_len(part, cx.ctx))
                        .sum();
                    crate::evaluator::helpers::check_array_length(total)?;
                    let units = Value::CollGeneric(
                        vec![Value::Unit; total].into(),
                        Box::new(SigmaType::SUnit),
                    );
                    return flatten_flat_map_results(
                        CollKind::Tuple,
                        SigmaType::SUnit,
                        vec![units],
                        cx,
                    );
                }
                for part in &inner_colls {
                    if !part_fits_item_class(&declared, part, cx.ctx)? {
                        return Err(EvalError::TypeError {
                            expected: "flatMap part holding items of the result's class",
                            got: format!("{declared:?} over {part:?}"),
                        });
                    }
                }
            }
            flatten_flat_map_results(kind, elem_type, inner_colls, cx)
        }
        _ => Err(EvalError::TypeError {
            expected: "Func for flatMap",
            got: format!("{func_val:?}"),
        }),
    }
}

/// Concatenate flatMap's per-element results into the carrier `kind` selects.
/// Results already in that carrier are copied, never boxed into one `Value`
/// per element.
///
/// FlatMapMethod_CostKind = PerItemCost(60, 10, 8) is charged over the OUTPUT
/// (flattened) length: Scala flatMap_eval (methods.scala) does
/// `addSeqCost(costKind){ res.length }`; compute(0) = 70 because chunks
/// truncate to 1. That length is the sum of the result lengths, so it is
/// charged before the output is built, and a flatMap over the cost limit fails
/// without building it. Errors keep their order: a result that is not a
/// collection, then the first element that does not fit `kind` (Scala's cast
/// also fails before its charge), then the cost. A length beyond `u32`
/// saturates and overflows the cost instead of wrapping to a cheap charge.
fn flatten_flat_map_results(
    kind: CollKind,
    elem_type: SigmaType,
    results: Vec<Value>,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let ctx = cx.ctx;
    let mut out_len = 0usize;
    for result in &results {
        if coll_elem_type(result).is_none() {
            return Err(not_a_collection(result));
        }
        out_len = out_len.saturating_add(collection_len(result, ctx));
    }
    // `builder.fromArray(toArray.flatMap(..))`: the result is one
    // array-backed collection, built before flatMap_eval's charge.
    crate::evaluator::helpers::check_array_length(out_len)?;
    // Box and boxed-element (`Tuple`) outputs hold one `Value` per element and
    // accept any element. Every other kind has its own carrier: convert each
    // result that uses another carrier now, one result at a time, so an
    // element that does not fit is still reported before the charge.
    let boxed = matches!(kind, CollKind::Box | CollKind::Tuple);
    let results = if boxed {
        results
    } else {
        results
            .into_iter()
            .map(|result| {
                if in_output_carrier(kind, &result) {
                    return Ok(result);
                }
                let (_, items) = collection_to_values(result, ctx)?;
                values_to_collection(kind, items, elem_type.clone())
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    cx.cost
        .add(COST_FLAT_MAP.compute(u32::try_from(out_len).unwrap_or(u32::MAX))?)?;
    macro_rules! concat_carrier {
        ($carrier:ident) => {{
            let mut out = Vec::with_capacity(out_len);
            for result in results {
                match result {
                    Value::$carrier(items) => out.extend(items),
                    other => {
                        return Err(EvalError::TypeError {
                            expected: "flatMap result in the output carrier",
                            got: format!("{other:?}"),
                        })
                    }
                }
            }
            Value::$carrier(out.into())
        }};
    }
    Ok(match kind {
        CollKind::Byte => concat_carrier!(CollBytes),
        CollKind::Short => concat_carrier!(CollShort),
        CollKind::Int => concat_carrier!(CollInt),
        CollKind::Long => concat_carrier!(CollLong),
        CollKind::Bool => concat_carrier!(CollBool),
        CollKind::SigmaProp => concat_carrier!(CollSigmaProp),
        CollKind::Header => concat_carrier!(CollHeader),
        // A pair whose id is not 32 bytes stays boxed (`values_to_collection`),
        // and then so does the whole output.
        CollKind::Token if results.iter().all(|r| matches!(r, Value::Tokens(_))) => {
            concat_carrier!(Tokens)
        }
        _ => {
            let mut items = Vec::with_capacity(out_len);
            for result in results {
                items.extend(collection_to_values(result, ctx)?.1);
            }
            values_to_collection(kind, items, elem_type)?
        }
    })
}

/// Whether every item of `part` can be stored in an array of item type `elem`.
fn part_fits_item_class(
    elem: &SigmaType,
    part: &Value,
    ctx: &crate::evaluator::ReductionContext<'_>,
) -> Result<bool, EvalError> {
    let same_carrier = matches!(
        (elem, part),
        (SigmaType::SByte, Value::CollBytes(_))
            | (SigmaType::SBoolean, Value::CollBool(_))
            | (SigmaType::SShort, Value::CollShort(_))
            | (SigmaType::SInt, Value::CollInt(_))
            | (SigmaType::SLong, Value::CollLong(_))
    );
    // A part tagged with the declared item type is not unpacked.
    if same_carrier || coll_elem_type(part).as_ref() == Some(elem) || collection_len(part, ctx) == 0
    {
        return Ok(true);
    }
    let items = match part {
        Value::Tuple(items) => items.to_vec(),
        other => collection_to_values(other.clone(), ctx)?.1,
    };
    Ok(items.iter().all(|item| item_fits_array_class(elem, item)))
}

/// `map` stores each result into an array of the mapper's declared result
/// class, one item at a time, so a result of another class fails (a `Unit`
/// array included). Mapped from a two-column receiver, pairs land in one
/// array that takes any pair; otherwise each component is stored too.
pub(in crate::evaluator) fn check_map_result_class(
    declared: &SigmaType,
    result: &Value,
    ctx: &crate::evaluator::ReductionContext<'_>,
) -> Result<(), EvalError> {
    // Pairs not left in one array are split into two columns at the declared
    // pair type, which looks at every component whatever the tag says.
    let split_pairs = matches!(declared, SigmaType::STuple(sides) if sides.len() == 2)
        && !matches!(result, Value::CollGeneric(items, _) if items.is_one_array());
    if (!split_pairs && coll_elem_type(result).as_ref() == Some(declared))
        || collection_len(result, ctx) == 0
    {
        return Ok(());
    }
    let any_pair = matches!(
        (declared, result),
        (SigmaType::STuple(sides), Value::CollGeneric(items, _))
            if sides.len() == 2 && items.is_one_array()
    );
    let items = match result {
        Value::Tuple(items) => items.to_vec(),
        other => collection_to_values(other.clone(), ctx)?.1,
    };
    let fits = |item: &Value| match (declared, item) {
        (SigmaType::SUnit, v) => matches!(v, Value::Unit),
        (_, Value::Tuple(pair)) if any_pair => pair.len() == 2,
        _ => item_fits_array_class(declared, item),
    };
    match items.iter().find(|item| !fits(item)) {
        None => Ok(()),
        Some(item) => Err(EvalError::TypeError {
            expected: "map result of the mapper's declared class",
            got: format!("{declared:?} over {item:?}"),
        }),
    }
}

/// Whether `item` is of the JVM class an array of item type `elem` holds. A
/// pair is stored side by side, so its components are checked too.
fn item_fits_array_class(elem: &SigmaType, item: &Value) -> bool {
    match (elem, item) {
        (SigmaType::SByte, v) => matches!(v, Value::Byte(_)),
        (SigmaType::SBoolean, v) => matches!(v, Value::Bool(_)),
        (SigmaType::SShort, v) => matches!(v, Value::Short(_)),
        (SigmaType::SInt, v) => matches!(v, Value::Int(_)),
        (SigmaType::SLong, v) => matches!(v, Value::Long(_)),
        (SigmaType::STuple(sides), Value::Tuple(items)) if sides.len() == 2 => {
            items.len() == 2
                && item_fits_array_class(&sides[0], &items[0])
                && item_fits_array_class(&sides[1], &items[1])
        }
        (SigmaType::STuple(sides), _) if sides.len() == 2 => false,
        (SigmaType::SColl(_), v) => crate::evaluator::helpers::is_coll_value(v),
        (SigmaType::SOption(_), v) => matches!(v, Value::Opt(_)),
        // A part is appended to a `Unit` array without a look at its items.
        (SigmaType::SAny | SigmaType::SUnit | SigmaType::STuple(_) | SigmaType::STypeVar(_), _) => {
            true
        }
        (elem, v) => value_to_sigma_type(v).is_none_or(|own| own == *elem),
    }
}

/// The pair type a collection held in one array of pairs was built at, when
/// known (see [`crate::evaluator::types::CollItems::declared_pair`]).
pub(in crate::evaluator) fn one_array_declared_pair(value: &Value) -> Option<SigmaType> {
    match value {
        Value::CollGeneric(items, _) => items.declared_pair().cloned(),
        _ => None,
    }
}

/// Pairs held in one array become two columns when the reference rebuilds the
/// collection (`CollOverArrayBuilder.fromArray` at a pair type, through
/// `fromBoxedPairs`) or unzips it (`unzip`), CollsOverArrays.scala:226-258.
/// Each side is an array of its component's class, so every item of `result`
/// must fit the pair type the collection was built at.
pub(in crate::evaluator) fn check_rebuilt_pairs(
    declared: &SigmaType,
    result: &Value,
    ctx: &crate::evaluator::ReductionContext<'_>,
) -> Result<(), EvalError> {
    let items = collection_to_values(result.clone(), ctx)?.1;
    match items
        .iter()
        .find(|item| !item_fits_array_class(declared, item))
    {
        None => Ok(()),
        Some(item) => Err(EvalError::TypeError {
            expected: "pair components of the collection's declared item type",
            got: format!("{declared:?} over {item:?}"),
        }),
    }
}

/// The result of rebuilding one-array pairs built at `declared`: checked as
/// [`check_rebuilt_pairs`] does, and held as two columns from then on.
pub(in crate::evaluator) fn rebuilt_pairs(
    declared: Option<&SigmaType>,
    result: Value,
    ctx: &crate::evaluator::ReductionContext<'_>,
) -> Result<Value, EvalError> {
    let Some(declared) = declared else {
        return Ok(result);
    };
    check_rebuilt_pairs(declared, &result, ctx)?;
    Ok(match result {
        Value::CollGeneric(items, elem) => Value::CollGeneric(items.in_columns(), elem),
        other => other,
    })
}

/// Whether `value` is pairs the reference holds in two columns (`PairOfCols`).
fn is_pair_columns(value: &Value) -> bool {
    matches!(value, Value::CollGeneric(items, elem)
        if !items.is_one_array() && matches!(elem.as_ref(), SigmaType::STuple(ts) if ts.len() == 2))
}

/// Whether `tpe` is known exactly: no `Any` and no type variable in it.
pub(in crate::evaluator) fn is_exact_type(tpe: &SigmaType) -> bool {
    match tpe {
        SigmaType::SAny | SigmaType::STypeVar(_) => false,
        SigmaType::SColl(t) | SigmaType::SOption(t) => is_exact_type(t),
        SigmaType::STuple(ts) => ts.iter().all(is_exact_type),
        SigmaType::SFunc {
            t_dom,
            t_range,
            tpe_params,
        } => tpe_params.is_empty() && t_dom.iter().all(is_exact_type) && is_exact_type(t_range),
        _ => true,
    }
}

/// Record the mapper's declared result type on pairs `map` left in one array.
pub(in crate::evaluator) fn with_declared_pair(value: Value, declared: &SigmaType) -> Value {
    match value {
        Value::CollGeneric(items, elem)
            if items.is_one_array()
                && matches!(declared, SigmaType::STuple(ts) if ts.len() == 2)
                && is_exact_type(declared) =>
        {
            Value::CollGeneric(items.with_declared_pair(declared.clone()), elem)
        }
        other => other,
    }
}

/// Whether `coll` already uses the carrier of a flatMap output of `kind`.
fn in_output_carrier(kind: CollKind, coll: &Value) -> bool {
    matches!(
        (kind, coll),
        (CollKind::Byte, Value::CollBytes(_))
            | (CollKind::Short, Value::CollShort(_))
            | (CollKind::Int, Value::CollInt(_))
            | (CollKind::Long, Value::CollLong(_))
            | (CollKind::Bool, Value::CollBool(_))
            | (CollKind::SigmaProp, Value::CollSigmaProp(_))
            | (CollKind::Header, Value::CollHeader(_))
            | (CollKind::Token, Value::Tokens(_))
    )
}

// SColl(12).patch(19) -> Coll[T]
//
// Scala-parity oracle: sigma-state CollsOverArrays.scala:94-98
// delegates to `Array[A].patch(from, patch.toArray, replaced)`,
// which is Scala 2.13's `mutable.ArrayOps.patch$extension`. The
// bytecode-decoded algorithm (verified against scala-library
// 2.13.16) is:
//
//     chunk1           = if (from > 0) min(from, xs.length) else 0
//     clampedReplaced  = if (replaced < 0) 0 else replaced
//     chunk2           = xs.length - chunk1 - clampedReplaced
//     if (chunk2 > 0):
//         suffix = xs[xs.length - chunk2 .. xs.length]
//     else:
//         suffix = []
//     result = xs[0..chunk1] ++ patch ++ suffix
//
// Negative `from` and negative `replaced` both clamp to 0
// silently; neither throws. The same shape holds for
// `immutable.Vector.patch` (default impl in
// `immutable.StrictOptimizedSeqOps`), which Vector inherits.
//
// The Rust form below is equivalent. With `from_u = max(0, from)`
// and `replaced_u = max(0, replaced)`, the splice region
// `from_u.min(n) .. (from_u + replaced_u).min(n)` removes exactly
// `coll[start..end]` where start = chunk1 and end = chunk1 +
// clampedReplaced (capped at n). The resulting buffer
// `coll[0..start] ++ patch ++ coll[end..n]` is byte-identical to
// Scala's `xs[0..chunk1] ++ patch ++ xs[xs.length - chunk2 ..]`
// for every i32 input pair (oracle-verified, 12 cases incl. i32
// boundaries). `Coll.updated` is the only method in the Coll
// family whose Scala backing throws on out-of-range indices —
// see the updated arm below.
pub(super) fn patch(
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    if args.len() != 3 {
        return Err(EvalError::ArityMismatch {
            expected: 3,
            got: args.len(),
        });
    }
    let from_val = cx.eval_expr(&args[0])?;
    let patch_val = cx.eval_expr(&args[1])?;
    let replaced_val = cx.eval_expr(&args[2])?;
    // n.max(0) mirrors Scala's `if (from > 0) ... else 0` /
    // `if (replaced < 0) 0 else replaced` clamp.
    let from = match super::widen_to_int(&from_val) {
        Some(n) => n.max(0) as usize,
        None => {
            return Err(EvalError::TypeError {
                expected: "Int for patch from",
                got: format!("{from_val:?}"),
            })
        }
    };
    let replaced = match super::widen_to_int(&replaced_val) {
        Some(n) => n.max(0) as usize,
        None => {
            return Err(EvalError::TypeError {
                expected: "Int for patch replaced",
                got: format!("{replaced_val:?}"),
            })
        }
    };
    // Scala-anchored cost: sigma-state `methods.scala::PatchMethod`
    // declares `PerItemCost(baseCost = JitCost(30), perChunkCost
    // = JitCost(2), chunkSize = 10)` charged over
    // `xs.length + patch.length`. The prior fallback through
    // `add_cost_per_item(cx.cost, 0xDC, n)` resolved to
    // `Fixed(4)` — under-charging vs. Scala (consensus-loosening).
    let xs_len = collection_len(&obj_val, cx.ctx);
    let patch_len = collection_len(&patch_val, cx.ctx);
    let cost_n = (xs_len + patch_len) as u32;
    let patch_cost = COST_PATCH;
    let patch_delta = patch_cost.compute(cost_n)?;
    cx.cost.add(patch_delta)?;
    #[cfg(feature = "cost-trace")]
    crate::cost_trace::record(
        format!("Method:patch(n={})", cost_n),
        patch_delta.value(),
        cx.cost.total().value(),
    );
    // Generic carrier: Scala `Coll[A].patch` accepts every element type
    // (CollsOverArrays), so decompose both receiver and patch to a `Vec<Value>`
    // and splice — rather than enumerating a few carriers (which reject-valid'd
    // `Coll[Short]` / `Coll[Boolean]` / tuple / box / header receivers). Mirrors
    // the generic path `updateMany` already uses.
    // The receiver's `patch` casts the patch's whole array to its own array
    // class before reading anything, so even an empty patch of another class
    // fails.
    // A strict receiver casts the patch's whole array to its own class.
    if let Some(class) = crate::evaluator::helpers::strict_class(&obj_val) {
        if !crate::evaluator::helpers::coll_fits_strict(class, &patch_val, false) {
            return Err(crate::evaluator::helpers::strict_class_mismatch(
                class, &patch_val,
            ));
        }
        if !crate::evaluator::helpers::pair_columns_fit(&obj_val, &patch_val) {
            return Err(crate::evaluator::helpers::strict_class_mismatch(
                class, &patch_val,
            ));
        }
    }
    // One-array pairs are a CollOverArray at their declared pair type; a
    // two-column receiver unzips a one-array patch at the patch's
    // (CollsOverArrays.scala:94-98, :423-428).
    let declared = one_array_declared_pair(&obj_val);
    if declared.is_none() && is_pair_columns(&obj_val) {
        if let Some(patch_declared) = one_array_declared_pair(&patch_val) {
            check_rebuilt_pairs(&patch_declared, &patch_val, cx.ctx)?;
        }
    }
    let elem_type = match &declared {
        Some(d) => d.clone(),
        None => coll_elem_type(&obj_val).ok_or_else(|| EvalError::TypeError {
            expected: "Coll for patch receiver",
            got: format!("{obj_val:?}"),
        })?,
    };
    let (kind, mut items) = collection_to_values(obj_val, cx.ctx)?;
    let (_patch_kind, patch_items) = collection_to_values(patch_val, cx.ctx)?;
    // An array of `Unit` takes a count, not the items: whatever is appended
    // becomes that many units.
    let patch_items = if elem_type == SigmaType::SUnit {
        vec![Value::Unit; patch_items.len()]
    } else {
        patch_items
    };
    // Each patched-in element must be assignable to the receiver's element
    // type: Scala's `patch(_, patch: Coll[A], _)` is backed by `Array[A]`, so a
    // foreign element throws ArrayStoreException. An empty patch writes nothing
    // and is accepted regardless of its declared element type — matching Scala
    // and the `updateMany` empty-values rule.
    for p in &patch_items {
        let p_ty = value_to_sigma_type(p).ok_or_else(|| EvalError::TypeError {
            expected: "patch element with recoverable SigmaType",
            got: format!("{p:?}"),
        })?;
        if !item_fits(&elem_type, &p_ty, true) {
            return Err(EvalError::TypeError {
                expected: "matching element type for patch",
                got: format!("{elem_type:?} vs {p_ty:?}"),
            });
        }
    }
    // splice(start..end, patch) yields xs[0..start] ++ patch ++ xs[end..n],
    // equivalent to Scala's chunk1/chunk2 model above. `from + replaced` cannot
    // overflow usize on supported targets: both args are clamped to
    // [0, i32::MAX], so the worst-case sum 2 * i32::MAX fits in u32.
    let end = (from + replaced).min(items.len());
    // The patched array becomes a CollOverArray (MaxArrayLength).
    let start = from.min(items.len());
    crate::evaluator::helpers::check_array_length(items.len() - (end - start) + patch_items.len())?;
    items.splice(from.min(items.len())..end, patch_items);
    let result = values_to_collection(kind, items, elem_type)?;
    rebuilt_pairs(declared.as_ref(), result, cx.ctx)
}

// SColl(12).updated(20) -> Coll[T]
// Scala: coll.updated(index, elem) — replace element at index.
// sigma-state's `CollsOverArrays.scala:100-104` delegates to
// `Array[A].updated(index, elem)`, which throws
// `IndexOutOfBoundsException` for any `index < 0 || index >= length`.
// The previous Rust implementation silently no-op'd both cases
// (negative wrapped to `usize::MAX` via `as usize`, then the
// implicit `if idx < coll.len()` check skipped the write and
// returned the original collection).
//
// Order of checks below keeps the error class for non-collection
// receivers as `TypeError`:
//   1. Eval args, type-check index is `Int`.
//   2. Charge cost — matches Scala's `addSeqCost(costKind,
//      coll.length, opDesc) { coll.updated(...) }` ordering at
//      `methods.scala::updated_eval`.
//   3. Type-check receiver is a `Coll` — `TypeError` on miss.
//   4. Bounds-check index — `RuntimeException` on out-of-range.
//   5. Dispatch by carrier — `TypeError` on elem mismatch.
// The Scala-source citation above is the rejection-parity oracle
// (sigma-state delegates to Scala stdlib whose Scaladoc pins the
// throw semantics).
/// Whether an item of type `item` may be stored in a receiver of element type
/// `elem`. An `Object[]` receiver (`Coll[Any]`, a non-pair tuple) holds an item
/// of any class.
/// The store is checked by the item's class alone: a collection, an option or
/// a pair fits whatever it holds.
/// A pair is rebuilt side by side, so each component is stored into its own
/// side's array.
fn item_fits(elem: &SigmaType, item: &SigmaType, appended: bool) -> bool {
    let fits = |elem: &SigmaType, item: &SigmaType| {
        // `patch` appends to an array of `Unit` without a look at the items;
        // `updated` and `updateMany` store into it and do look.
        *elem == SigmaType::SAny
            || (appended && *elem == SigmaType::SUnit)
            || sigma_type_compatible(elem, item)
            || crate::evaluator::helpers::same_erased_class(elem, item)
    };
    match (elem, item) {
        (SigmaType::STuple(sides), SigmaType::STuple(items))
            if sides.len() == 2 && items.len() == 2 =>
        {
            fits(&sides[0], &items[0]) && fits(&sides[1], &items[1])
        }
        _ => fits(elem, item),
    }
}

pub(super) fn updated(
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    // One-array pairs take any pair, then rebuild at their declared pair type
    // (CollsOverArrays.scala:100-104).
    let declared = one_array_declared_pair(&obj_val);
    let result = updated_items(obj_val, args, cx)?;
    rebuilt_pairs(declared.as_ref(), result, cx.ctx)
}

fn updated_items(obj_val: Value, args: &[Expr], cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
    if args.len() != 2 {
        return Err(EvalError::ArityMismatch {
            expected: 2,
            got: args.len(),
        });
    }
    let idx_val = cx.eval_expr(&args[0])?;
    let elem_val = cx.eval_expr(&args[1])?;
    let idx_i32 = match super::widen_to_int(&idx_val) {
        Some(n) => n,
        None => {
            return Err(EvalError::TypeError {
                expected: "Int for updated index",
                got: format!("{idx_val:?}"),
            })
        }
    };
    // Scala-anchored cost: sigma-state `methods.scala::UpdatedMethod`
    // declares `PerItemCost(baseCost = JitCost(20), perChunkCost
    // = JitCost(1), chunkSize = 10)` charged over `coll.length`.
    // Prior fallback through `add_cost_per_item(cx.cost, 0xDC, n)`
    // resolved to `Fixed(4)` — under-charging vs. Scala.
    // A non-pair tuple is a `Coll[Any]` at run time; update it as one.
    let obj_val = match obj_val {
        Value::Tuple(items) if crate::evaluator::helpers::tuple_is_runtime_coll(&items) => {
            Value::CollGeneric(items.into(), Box::new(SigmaType::SAny))
        }
        other => other,
    };
    let n = collection_len(&obj_val, cx.ctx);
    let updated_cost = COST_UPDATED;
    let updated_delta = updated_cost.compute(n as u32)?;
    cx.cost.add(updated_delta)?;
    #[cfg(feature = "cost-trace")]
    crate::cost_trace::record(
        format!("Method:updated(n={})", n),
        updated_delta.value(),
        cx.cost.total().value(),
    );
    // Receiver type-gate. `collection_len` returns 0 for
    // non-collections, which would make the bounds-check below
    // fire RuntimeException for any idx — wrong error class.
    // Filter here so the dispatch below only sees real Colls.
    //
    // Scala-sigma's `Coll[T].updated` accepts any element-typed
    // collection (`CollsOverArrays.scala:100-104` delegates to
    // `Array[A].updated` for any `A`). The allow-list covers
    // every Coll carrier the Value enum can represent with a
    // strict element-type check: primitives
    // (CollBytes/Short/Int/Long/Bool), strictly-typed boxed
    // carriers (CollSigmaProp, CollHeader), special-shape
    // carriers (CollBox, Tokens), and the source-ref box
    // carrier (BoxCollection — produced by INPUTS, OUTPUTS,
    // dataInputs).
    //
    // A pair (`Value::Tuple` of two) is a `Tuple2` in the
    // reference, not a collection, and is refused; other tuples
    // were turned into `Coll[Any]` above.
    // `Value::CollGeneric` is the boxed-element coll carrier
    // (Coll[Tuple], Coll[Header], nested colls); accepted
    // here because Scala's `Coll[A].updated` is generic over
    // any `A`. The element-type compatibility is trusted to
    // the script-load type-check — runtime simply replaces
    // the box at the index.
    if !matches!(
        obj_val,
        Value::CollBytes(_)
            | Value::CollShort(_)
            | Value::CollInt(_)
            | Value::CollLong(_)
            | Value::CollBool(_)
            | Value::CollSigmaProp(_)
            | Value::CollHeader(_)
            | Value::CollBox(_)
            | Value::Tokens(_)
            | Value::BoxCollection(_)
            | Value::CollGeneric(_, _)
            | Value::CollLegacyPair(_, _, _)
    ) {
        return Err(EvalError::TypeError {
            expected: "Coll for updated receiver",
            got: format!("{obj_val:?}"),
        });
    }
    if idx_i32 < 0 || (idx_i32 as usize) >= n {
        return Err(EvalError::RuntimeException(
            "Coll.updated: index out of bounds",
        ));
    }
    let idx = idx_i32 as usize;
    match (obj_val, elem_val) {
        // CollBytes accepts a Byte element — the natural carrier
        // produced by `eval_by_index` on a Coll[Byte] (see
        // collection.rs:118). Scala-sigma's typed dispatch
        // accepts `Coll[Byte].updated(i, e: Byte)` and the
        // Rust evaluator must match: a natural ErgoScript like
        // `bytes.updated(0, otherBytes(0))` cannot otherwise
        // round-trip a single byte without a manual
        // `toInt`/`toByte` dance the script author never wrote.
        //
        // Strict Byte-only: no `(CollBytes, Int)` arm. Scala's
        // typed dispatch on `Coll[Byte].updated` pins the
        // element to `SByte`, so a hand-built ErgoTree
        // presenting an `Int` element falls through to the
        // mismatch arm below and TypeErrors — matching Scala
        // rejection semantics.
        (Value::CollBytes(mut coll), Value::Byte(v)) => {
            coll[idx] = v as u8;
            Ok(Value::CollBytes(coll))
        }
        (Value::CollShort(mut coll), Value::Short(v)) => {
            coll[idx] = v;
            Ok(Value::CollShort(coll))
        }
        (Value::CollInt(mut coll), Value::Int(v)) => {
            coll[idx] = v;
            Ok(Value::CollInt(coll))
        }
        (Value::CollLong(mut coll), Value::Long(v)) => {
            coll[idx] = v;
            Ok(Value::CollLong(coll))
        }
        (Value::CollBool(mut coll), Value::Bool(v)) => {
            coll[idx] = v;
            Ok(Value::CollBool(coll))
        }
        (Value::CollSigmaProp(mut coll), Value::SigmaProp(v)) => {
            coll[idx] = v;
            Ok(Value::CollSigmaProp(coll))
        }
        (Value::CollHeader(mut coll), Value::Header(v)) => {
            coll[idx] = *v;
            Ok(Value::CollHeader(coll))
        }
        // CollBox accepts any box-typed value: BoxRef (from
        // INPUTS/OUTPUTS-derived collections), SelfBox (the
        // current input), or InlineBox (from OpaqueBoxBytes
        // constants). Other variants fall through to the
        // TypeError arm below.
        (
            Value::CollBox(mut coll),
            elem @ (Value::BoxRef { .. } | Value::SelfBox | Value::InlineBox(_)),
        ) => {
            coll[idx] = elem;
            Ok(Value::CollBox(coll))
        }
        // BoxCollection (INPUTS / OUTPUTS / dataInputs source-
        // ref carrier) materializes through collection_to_values
        // into a `Vec<Value::BoxRef>`, then rebuilds as
        // CollBox. Scala-sigma treats these as first-class
        // Coll[Box], so `INPUTS.updated(0, SELF)` must work
        // here.
        (
            obj @ Value::BoxCollection(_),
            elem @ (Value::BoxRef { .. } | Value::SelfBox | Value::InlineBox(_)),
        ) => {
            let (_kind, mut items) = collection_to_values(obj, cx.ctx)?;
            items[idx] = elem;
            Ok(Value::CollBox(items))
        }
        // Tokens stores canonical (TokenId, Long) pairs. The
        // typical update path is `tokens.updated(i,
        // (idBytes, amt))` where the element matches the
        // canonical 32-byte+Long shape — preserve as Tokens.
        //
        // For mismatched shapes (non-32-byte id, non-Long
        // amount, or wrong arity), `values_to_collection`'s
        // Token-fallback at helpers.rs degrades to
        // `Value::CollGeneric` (the boxed-element coll
        // carrier). Scala-sigma's generic
        // `Coll[(Coll[Byte], Long)].updated` accepts any
        // compatible element-typed tuple; rejecting on
        // non-canonical shape would be stricter than Scala.
        (Value::Tokens(coll), Value::Tuple(parts)) => {
            // The pair is rebuilt side by side: its first component is stored
            // into an array of collections and its second into one of longs.
            let fits = matches!(
                parts.as_slice(),
                [id, Value::Long(_)] if crate::evaluator::helpers::is_coll_value(id)
            );
            if !fits {
                return Err(EvalError::TypeError {
                    expected: "matching element type for Coll.updated",
                    got: format!("(Coll[Byte], Long) vs {parts:?}"),
                });
            }
            // Re-materialize via collection_to_values so the
            // existing Tuple<->Tokens reconciliation logic
            // in values_to_collection drives the shape
            // decision uniformly.
            let mut items: Vec<Value> = coll
                .into_iter()
                .map(|(id, amt)| {
                    Value::Tuple(vec![
                        Value::CollBytes(id.to_vec().into()),
                        Value::Long(amt as i64),
                    ])
                })
                .collect();
            items[idx] = Value::Tuple(parts);
            let token_elem_type = SigmaType::STuple(vec![
                SigmaType::SColl(Box::new(SigmaType::SByte)),
                SigmaType::SLong,
            ]);
            values_to_collection(CollKind::Token, items, token_elem_type)
        }
        // `CollGeneric` is the boxed-element coll carrier:
        // `Coll[Tuple]`, `Coll[Header]`, `Coll[Option[_]]`,
        // nested colls, AVL batch result. Scala's
        // `Coll[A].updated` is generic over `A`. The carrier-
        // tagged `elem_type` is the IR-pinned `A`; the
        // runtime defends against malformed ErgoTree bytes
        // by recovering the replacement's `SigmaType` via
        // `value_to_sigma_type` (exhaustive over runtime
        // variants — handles `Opt`, `Header`, real `Tuple`,
        // nested `CollGeneric`) and requiring equality
        // against the carrier's `elem_type`.
        (
            Value::CollGeneric(mut coll, elem_type) | Value::CollLegacyPair(mut coll, elem_type, _),
            elem,
        ) => {
            let elem_ty = value_to_sigma_type(&elem).ok_or(EvalError::TypeError {
                expected: "element with recoverable SigmaType for Coll.updated",
                got: format!("{elem:?}"),
            })?;
            // `sigma_type_compatible` treats `SAny` as a
            // wildcard so `Value::Opt(None)` (which can only
            // surface its inner as `SAny`) flows through a
            // carrier tagged `SOption(concreteT)` — matching
            // Scala's `Coll[Option[T]].updated(i, None)`.
            // Pairs held in one array take any pair.
            let any_pair = coll.is_one_array()
                && matches!(&elem_ty, SigmaType::STuple(ts) if ts.len() == 2)
                && matches!(&*elem_type, SigmaType::STuple(ts) if ts.len() == 2);
            if !any_pair && !item_fits(&elem_type, &elem_ty, false) {
                return Err(EvalError::TypeError {
                    expected: "matching element type for Coll.updated",
                    got: format!("{elem_type:?} vs {elem_ty:?}"),
                });
            }
            coll[idx] = elem;
            Ok(Value::CollGeneric(coll, elem_type))
        }
        (c, e) => Err(EvalError::TypeError {
            expected: "matching collection/element types for updated",
            got: format!("{c:?}, {e:?}"),
        }),
    }
}

// SCollection(12).updateMany(21) -> Coll[T]
// Scala `CollOverArray.updateMany(indexes, values)`
// (CollsOverArrays.scala): `requireSameLength(indexes, values)`
// (throws on length mismatch), clone the receiver, then for each i
// set `resArr[indexes[i]] = values[i]` — an index `< 0 || >= len`
// throws IndexOutOfBoundsException; duplicate indexes are allowed
// (processed in order, last write wins). Cost is
// `PerItemCost(baseCost=20, perChunkCost=2, chunkSize=10)` charged
// over the RECEIVER length (methods.scala UpdateManyMethod /
// updateMany_eval `addSeqCost(costKind, coll.length)`).
pub(super) fn update_many(
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    // One-array pairs are a CollOverArray at their declared pair type: the
    // values are written into its array of pairs, which is then rebuilt
    // (CollsOverArrays.scala:106-116).
    let declared = one_array_declared_pair(&obj_val);
    let obj_val = match (obj_val, &declared) {
        (Value::CollGeneric(items, _), Some(d)) => Value::CollGeneric(items, Box::new(d.clone())),
        (other, _) => other,
    };
    let result = update_many_items(obj_val, args, cx)?;
    rebuilt_pairs(declared.as_ref(), result, cx.ctx)
}

fn update_many_items(
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    if args.len() != 2 {
        return Err(EvalError::ArityMismatch {
            expected: 2,
            got: args.len(),
        });
    }
    // Capture the receiver's element type and length before
    // `collection_to_values` consumes the carrier. A non-collection
    // receiver has no element type -> reject (matches the
    // type-checked surface; `collection_len` would otherwise return
    // 0 and mis-class the error).
    let elem_type = coll_elem_type(&obj_val).ok_or(EvalError::TypeError {
        expected: "Coll for updateMany receiver",
        got: format!("{obj_val:?}"),
    })?;
    let n = collection_len(&obj_val, cx.ctx);
    let indexes_val = cx.eval_expr(&args[0])?;
    let values_val = cx.eval_expr(&args[1])?;
    // PerItemCost(20,2,10) over the receiver length, charged before
    // the operation (matches Scala addSeqCost wrapping the block).
    let delta = COST_UPDATE_MANY.compute(n as u32)?;
    cx.cost.add(delta)?;
    #[cfg(feature = "cost-trace")]
    crate::cost_trace::record(
        format!("Method:updateMany(n={n})"),
        delta.value(),
        cx.cost.total().value(),
    );
    // Decompose `indexes` as a generic collection rather than
    // requiring the `CollInt` carrier up front. Scala's JIT erases
    // the static `Coll[Int]` type, so a malformed-but-deserializable
    // tree whose indexes carrier is empty with a non-Int element type
    // (e.g. `Coll[Long]()`) still passes `requireSameLength` and the
    // zero-iteration loop, returning the receiver clone. Each index
    // is cast to Int only when READ (Scala `indexes(i)` -> Int, a
    // ClassCastException on a non-Int element).
    let (_ikind, index_vals) = collection_to_values(indexes_val, cx.ctx)?;
    let (kind, mut items) = collection_to_values(obj_val, cx.ctx)?;
    let (_vkind, values) = collection_to_values(values_val, cx.ctx)?;
    // requireSameLength(indexes, values) — IllegalArgumentException.
    if index_vals.len() != values.len() {
        return Err(EvalError::RuntimeException(
            "Coll.updateMany: indexes and values length mismatch",
        ));
    }
    for (idx_val, val) in index_vals.into_iter().zip(values) {
        let pos = match idx_val {
            Value::Int(n) => n,
            other => {
                return Err(EvalError::TypeError {
                    expected: "Int index for updateMany",
                    got: format!("{other:?}"),
                })
            }
        };
        if pos < 0 || pos as usize >= items.len() {
            return Err(EvalError::RuntimeException(
                "Coll.updateMany: index out of bounds",
            ));
        }
        // Each WRITTEN value must be assignable to the receiver's
        // element type. Scala's `Coll[A]` is backed by `Array[A]`, so
        // storing a value of a different type throws ArrayStoreException
        // (the values:Coll[A] signature is otherwise enforced at type-
        // check time). We mirror that per write — using the SAny-aware
        // `sigma_type_compatible` so `Coll[Option[T]].updateMany(_,
        // [None])` (None erases to SOption(SAny)) still passes. An
        // empty values collection writes nothing, so it is accepted
        // regardless of its declared element type — matching Scala.
        let val_ty = value_to_sigma_type(&val).ok_or(EvalError::TypeError {
            expected: "element with recoverable SigmaType for updateMany",
            got: format!("{val:?}"),
        })?;
        if !item_fits(&elem_type, &val_ty, false) {
            return Err(EvalError::TypeError {
                expected: "matching element type for updateMany",
                got: format!("{elem_type:?} vs {val_ty:?}"),
            });
        }
        items[pos as usize] = val;
    }
    // `values_to_collection` rebuilds the receiver's carrier (the
    // written elements are already type-checked above).
    values_to_collection(kind, items, elem_type)
}
