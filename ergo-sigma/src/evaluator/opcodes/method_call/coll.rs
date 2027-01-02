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
/// From this block height on `startsWith` and `endsWith` of a collection fail.
pub const STARTS_ENDS_WITH_END_HEIGHT: u32 = 1_951_593;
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
use ergo_ser::sigma_type::{SigmaType, TypeList, TypeRef};

use super::check_arity;
use crate::evaluator::cost::{add_method_cost, collection_len, eq_with_cost};
use crate::evaluator::dispatch::eval_expr;
use crate::evaluator::eval_ctx::EvalCtx;
use crate::evaluator::helpers::{
    any_element, boxed_items_equal, check_array_length, check_item_pair_depth, check_pair_depth,
    coll_elem_type, collection_to_values, concat_pairs, equal_by_integers, fast_element,
    first_misfit, infer_expr_type, is_coll_value, list_of, listed, memo, new_list,
    not_a_collection, part_equals, sigma_type_to_coll_kind, take_pairs, value_to_sigma_type,
    values_to_collection, ArrayUse, CollKind, Elements, FuncVars, VarTypes,
};
use crate::evaluator::opcodes::binding::{check_closure_arg, check_closure_result};
use crate::evaluator::types::{Boxed, CollItems, EvalError, Items, Value};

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
            .ok_or_else(|| EvalError::TypeError {
                expected: "valid collection index",
                got: format!("index={index}, len={len}"),
            });
    }
    let (_, items) = collection_to_values(obj_val, cx.ctx)?;
    usize::try_from(index)
        .ok()
        .and_then(|i| items.get(i))
        .cloned()
        .ok_or_else(|| EvalError::TypeError {
            expected: "valid collection index",
            got: format!("index={index}, len={}", items.len()),
        })
}

pub(super) fn map(
    node: &ergo_ser::opcode::IrNode,
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    check_arity(args, 1)?;
    let mapper = super::super::collection::Callback::eval(&args[0], cx)?;
    let n = collection_len(&obj_val, cx.ctx);
    super::super::super::cost::add_cost_per_item(cx.cost, 0xAD, n as u32)?;
    let declared = match crate::evaluator::static_types::op_type(node) {
        Some(SigmaType::SColl(item)) => Some(item),
        _ => None,
    };
    super::super::collection::map_values(obj_val, mapper, declared, cx)
}

/// `result` of a `map` as an array of item type `declared`, where that is not
/// the type of the items. Mapped from two columns, pairs stay in one array.
pub(in crate::evaluator) fn with_item_type(
    declared: TypeRef,
    result: Value,
    one_array: bool,
    ctx: &crate::evaluator::ReductionContext<'_>,
) -> Result<Value, EvalError> {
    check_map_result_class(&declared, &result, ctx)?;
    if coll_elem_type(&result).as_ref() == Some(&*declared) {
        return Ok(result);
    }
    let pairs = matches!(&*declared, SigmaType::STuple(sides) if sides.len() == 2);
    let items = collection_to_values(result, ctx)?.1;
    if items.is_empty() && !(pairs && one_array) {
        return Ok(empty_coll_for_elem(&declared).into_generic_array());
    }
    let items = crate::evaluator::types::CollItems::new(items);
    if !(pairs && one_array) {
        return Ok(Value::CollGeneric(items, declared));
    }
    let pairs = Value::CollGeneric(items.in_one_array(), declared.clone());
    Ok(with_declared_pair(pairs, &declared))
}

/// The item type of a `flatMap` call's result, which selects the class of its
/// array (`mc.tpe.elemType`). Where the call's own type is unknown, that of
/// the mapper's body stands in.
fn flat_map_item_type(node: &ergo_ser::opcode::IrNode, body: &Expr) -> Option<TypeRef> {
    use crate::evaluator::static_types::{node_type, op_type};
    match op_type(node).or_else(|| node_type(body)) {
        Some(SigmaType::SColl(item)) => Some(item),
        _ => None,
    }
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
        // The reference compares boxed items with `==`.
        if eq_with_cost(&item, &elem, cx.ctx, cx.cost)? || equal_by_integers(&item, &elem, cx.ctx)?
        {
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
    let elem_type = SigmaType::STuple(vec![elem_a, elem_b].into()).into();
    let (obj_val, ys_val) = (listed(obj_val, cx.ctx), listed(ys_val, cx.ctx));
    // Like the reference's PairOfCols, keep the two columns and build the
    // pairs only when they are read (CollsOverArrays.scala:183-203), so a
    // zip that is only sized, indexed or sliced does not box every row.
    let fast = (
        crate::evaluator::helpers::fast_len(&obj_val),
        crate::evaluator::helpers::fast_len(&ys_val),
    );
    if let (Some(len_a), Some(len_b)) = fast {
        // The longer side is sliced, which splits one array of pairs.
        let len = len_a.min(len_b);
        let sliced = |side: Value, side_len: usize| {
            if side_len <= len {
                return Ok(side);
            }
            let rebuild = Rebuild::of(&side);
            let part = crate::evaluator::helpers::fast_slice(&side, 0, len).unwrap_or(side);
            rebuild.finish(part, cx.ctx)
        };
        let (left, right) = (sliced(obj_val, len_a)?, sliced(ys_val, len_b)?);
        let items = crate::evaluator::CollItems::zip(left, right, len);
        return Ok(Value::CollGeneric(items, elem_type));
    }
    let (_kind_a, items_a) = collection_to_values(obj_val, cx.ctx)?;
    let (_kind_b, items_b) = collection_to_values(ys_val, cx.ctx)?;
    let zipped: Vec<Value> = items_a
        .into_iter()
        .zip(items_b)
        .map(|(a, b)| Value::Tuple(vec![a, b].into()))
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
// Items compare as boxed values (`boxed_items_equal`).
pub(super) fn starts_ends_with(
    method_id: u8,
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    check_arity(args, 1)?;
    let prefix_val = cx.eval_expr(&args[0])?;
    // `SCollectionHelpers.checkPrefixOperationAllowed`, once the call has its
    // arguments and before it is charged.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/data/shared/src/main/scala/sigma/ast/methods.scala#L805-L815
    if cx.ctx.height >= STARTS_ENDS_WITH_END_HEIGHT {
        return Err(EvalError::RuntimeException(
            "startsWith and endsWith are disabled at this height",
        ));
    }
    let receiver_len = collection_len(&obj_val, cx.ctx) as u32;
    let cmp_cost = COST_STARTS_ENDS_WITH;
    cx.cost.add(cmp_cost.compute(receiver_len)?)?;
    let misfit = first_misfit(&obj_val, &prefix_val, ArrayUse::Compare);
    // A receiver, then an argument, that is not a collection.
    let (_, a) = Elements::of(obj_val.clone(), cx.ctx)?;
    let (_, b) = Elements::of(prefix_val.clone(), cx.ctx)?;
    let (a_len, b_len) = (a.size_hint().0, b.size_hint().0);
    let first_array = misfit.as_ref().is_some_and(|path| !path.contains(&1));
    if b_len > a_len && !first_array {
        return Ok(Value::Bool(false));
    }
    let offset = if method_id == 31 {
        0
    } else {
        a_len.saturating_sub(b_len)
    };
    if let Some(path) = misfit {
        // The arrays are compared one after the other, up to the first that
        // differs: one the receiver cannot take fails if it is reached.
        for (x, item) in a.skip(offset).zip(b) {
            if !sides_before_equal(x, item, &path, cx.ctx)? {
                return Ok(Value::Bool(false));
            }
        }
        return Err(arrays_do_not_fit(&obj_val, &prefix_val));
    }
    if let Some(equal) = part_equals(&obj_val, offset, &prefix_val, cx.ctx) {
        return equal.map(Value::Bool);
    }
    for (x, item) in a.skip(offset).zip(b) {
        if !boxed_items_equal(&x, &item, cx.ctx)? {
            return Ok(Value::Bool(false));
        }
    }
    Ok(Value::Bool(true))
}

/// Whether two items are equal in all their arrays before the one at `path`
/// (see [`first_misfit`]).
fn sides_before_equal(
    mut left: Value,
    mut right: Value,
    path: &[usize],
    ctx: &crate::evaluator::ReductionContext<'_>,
) -> Result<bool, EvalError> {
    for &side in path {
        let (Value::Tuple(a), Value::Tuple(b)) = (&left, &right) else {
            return Ok(false);
        };
        if side == 1 && !boxed_items_equal(&a[0], &b[0], ctx)? {
            return Ok(false);
        }
        (left, right) = (a[side].clone(), b[side].clone());
    }
    Ok(true)
}

fn arrays_do_not_fit(receiver: &Value, arg: &Value) -> EvalError {
    EvalError::TypeError {
        expected: "a collection whose arrays are of the receiver's classes",
        got: format!(
            "{:?} for {:?}",
            coll_elem_type(arg),
            coll_elem_type(receiver)
        ),
    }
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
        return Ok(Value::Opt(item.map(Boxed::from)));
    }
    let (_kind, items) = collection_to_values(obj_val, cx.ctx)?;
    if idx < 0 || (idx as usize) >= items.len() {
        Ok(Value::Opt(None))
    } else {
        Ok(Value::Opt(Some(Boxed::from(items[idx as usize].clone()))))
    }
}

// SColl(12).flatMap(15) -> Coll[B]
// Scala: xs.flatMap(f) — map each element to a collection, flatten results.
/// Recover the element type without invoking a mapper on an empty receiver.
/// Captured values and parameter types are part of the closure's environment.
fn flatmap_output_elem_type(
    body: &Expr,
    bindings: &dyn VarTypes,
    constants: &[(SigmaType, ergo_ser::sigma_value::SigmaValue)],
) -> Option<SigmaType> {
    use ergo_ser::opcode::Payload;
    if let Some(SigmaType::SColl(elem)) = infer_expr_type(body, bindings, constants) {
        return Some(elem.into_type());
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
        SigmaType::SSigmaProp => Value::CollSigmaProp(Vec::new().into()),
        SigmaType::SBox => Value::CollBox(Vec::new().into()),
        SigmaType::SHeader => Value::CollHeader(Vec::new().into()),
        other => Value::CollGeneric(Vec::new().into(), other.clone().into()),
    }
}

pub(super) fn flat_map(
    node: &ergo_ser::opcode::IrNode,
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
        Value::Func(f) => {
            // Collect all inner collections, preserving the raw Value form
            // so we can reassemble the correct output type.
            let inner_colls_was_empty = items.is_empty();
            let mut inner_colls: Vec<Value> = Vec::new();
            let mut out_len = 0;
            // One environment for every call: the body never mutates it and
            // each call rebinds the parameter, so the captured values are
            // not copied per element.
            let mut call_env = f.captured_env.clone();
            for item in items {
                // Scala closure invocation: Value.checkType runs
                // before the AddToEnvironment charge.
                check_closure_arg(&f.param_types, &item, cx.ctx).map_err(reflect_sstring_error)?;
                if let Some(param_id) = f.params.first() {
                    // Scala FuncValue closure binds its argument on each
                    // application: addFixedCost(AddToEnvironment = 5).
                    cx.cost.add(JitCost::from_jit(5))?;
                    call_env.insert(*param_id, item);
                }
                let inner = eval_expr(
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
                .map_err(reflect_sstring_error)?;
                // `CollOverArray.flatMap` counts the items as it goes.
                out_len += collection_len(&inner, cx.ctx);
                check_array_length(out_len)?;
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
                Value::CollSigmaProp(_) => Value::CollSigmaProp(vec![].into()),
                Value::CollBox(_) | Value::BoxCollection(_) => Value::CollBox(vec![].into()),
                Value::CollHeader(_) => Value::CollHeader(vec![].into()),
                Value::Tokens(_) => Value::CollGeneric(Vec::new().into(), token_pair_type().into()),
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
                let bindings = FuncVars {
                    captured: &f.captured_env,
                    params: &f.param_types,
                };
                // flatMap_eval resolves RType[B] from the call's static
                // `Coll[B]` type before iterating, so a mapper whose static
                // result is not a collection fails even on an empty receiver
                // (stypeToRType of the unresolved type variable throws).
                // Only result types that are certainly not collections are
                // judged; unknown, tuple and SAny results keep the fallback.
                // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/methods.scala#L993-L1001
                if inner_colls_was_empty && crate::evaluator::static_types::op_type(node).is_none()
                {
                    if let Some(tpe) = infer_expr_type(&f.body, &bindings, cx.constants) {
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
                let declared =
                    flat_map_item_type(node, &f.body).map(|item| empty_coll_for_elem(&item));
                let result = declared
                    .or(first_shape)
                    .or_else(|| {
                        flatmap_output_elem_type(&f.body, &bindings, cx.constants)
                            .map(|b| empty_coll_for_elem(&b))
                    })
                    .unwrap_or_else(|| Value::CollBytes(Vec::new().into()));
                // An empty output still pays compute(0) = 70 (chunks
                // truncate to 1); see `flatten_flat_map_results`.
                cx.cost.add(COST_FLAT_MAP.compute(0)?)?;
                return Ok(result.into_generic_array());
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
            // The result's array is of the call's static item type, whatever
            // class its first part has.
            let elem_type = flat_map_item_type(node, &f.body)
                .map_or(elem_type, |declared| declared.into_type());
            let token_elem_type =
                SigmaType::STuple(vec![SigmaType::coll(SigmaType::SByte), SigmaType::SLong].into());
            let kind = if elem_type == token_elem_type {
                CollKind::Token
            } else {
                sigma_type_to_coll_kind(&elem_type).unwrap_or(CollKind::Tuple)
            };
            // Each part is stored into an array of the result's item class,
            // the lambda's declared one, which refuses an item of another.
            if let Some(declared) = flat_map_item_type(node, &f.body) {
                // An array of `Unit` takes a count, not the items.
                if *declared == SigmaType::SUnit {
                    let total: usize = inner_colls
                        .iter()
                        .map(|part| collection_len(part, cx.ctx))
                        .sum();
                    crate::evaluator::helpers::check_array_length(total)?;
                    let units = Value::CollGeneric(
                        vec![Value::Unit; total].into(),
                        SigmaType::SUnit.into(),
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
            // The array is built at an abstract item type, as `map`'s is.
            flatten_flat_map_results(kind, elem_type, inner_colls, cx)
                .map(Value::into_generic_array)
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
    // Box and boxed-element (`Tuple`, `Token`) outputs hold one `Value` per element and
    // accept any element. Every other kind has its own carrier: convert each
    // result that uses another carrier now, one result at a time, so an
    // element that does not fit is still reported before the charge.
    let boxed = matches!(kind, CollKind::Box | CollKind::Tuple | CollKind::Token);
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
        _ => {
            let lists: Option<Vec<_>> = results.iter().map(|r| list_of(r, ctx)).collect();
            if let Some(items) = lists.and_then(|l| concat_pairs(&l.iter().collect::<Vec<_>>())) {
                return Ok(match kind {
                    CollKind::Box => Value::CollBox(items),
                    _ => Value::CollGeneric(items, elem_type.into()),
                });
            }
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
    // A part tagged with the declared item type is not unpacked, unless it
    // holds pairs in one array: that takes any pair, and the result is split
    // into two columns at the declared type.
    let tagged = coll_elem_type(part).as_ref() == Some(elem);
    let any_pair =
        one_array_declared_pair(part).is_some() || matches!(part, Value::CollLegacyPair(..));
    if same_carrier || (tagged && !any_pair) || collection_len(part, ctx) == 0 {
        return Ok(true);
    }
    if matches!(part, Value::CollGeneric(..)) {
        return Ok(every_item_fits(elem, part));
    }
    let mut fitted = Fitted::default();
    let mut fits = |item: &Value| item_fits_array_class(elem, item, &mut fitted);
    Ok(match part {
        Value::Tuple(items) => items.iter().all(&mut fits),
        other => Elements::of(other.clone(), ctx)?.1.all(|item| fits(&item)),
    })
}

/// `map` stores each result into an array of the mapper's declared result
/// class, one item at a time, so a result of another class fails (a `Unit`
/// array included). Mapped from a two-column receiver, pairs land in one
/// array that takes any pair; otherwise each component is stored too.
fn check_map_result_class(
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
    let mut fitted = Fitted::default();
    let mut fits = |item: &Value| match (declared, item) {
        (SigmaType::SUnit, v) => matches!(v, Value::Unit),
        (_, Value::Tuple(pair)) if any_pair => pair.len() == 2,
        _ => item_fits_array_class(declared, item, &mut fitted),
    };
    let unfit = match result {
        Value::Tuple(items) => items.iter().find(|item| !fits(item)).cloned(),
        other => Elements::of(other.clone(), ctx)?.1.find(|item| !fits(item)),
    };
    match unfit {
        None => Ok(()),
        Some(item) => Err(EvalError::TypeError {
            expected: "map result of the mapper's declared class",
            got: format!("{declared:?} over {item:?}"),
        }),
    }
}

/// How items are checked against an array class, and the pairs found to fit a
/// pair type, by the storage of both. An entry holds the pairs, so that their
/// address keeps naming them; the type outlives the check.
#[derive(Default)]
struct Fitted {
    known: std::collections::HashMap<(usize, (usize, u32, u32)), Items>,
    /// An array of `Unit` takes any item: `patch` only counts what it adds to
    /// one, where a single store looks at the item.
    counts_units: bool,
}

impl Fitted {
    fn counting_units() -> Self {
        Self {
            counts_units: true,
            ..Self::default()
        }
    }
}

/// Whether `item` is of the JVM class an array of item type `elem` holds. A
/// pair is stored side by side, so its components are checked too.
fn item_fits_array_class(elem: &SigmaType, item: &Value, fitted: &mut Fitted) -> bool {
    let mut sides_left = Vec::new();
    if !outer_class_fits(elem, item, &mut sides_left, fitted) {
        return false;
    }
    while let Some((types, items, side)) = sides_left.pop() {
        if side == 0 {
            sides_left.push((types.clone(), items.clone(), 1));
        }
        if !outer_class_fits(&types[side], &items[side], &mut sides_left, fitted) {
            return false;
        }
    }
    true
}

/// [`item_fits_array_class`], leaving the components of a pair to the caller.
fn outer_class_fits(
    elem: &SigmaType,
    item: &Value,
    sides_left: &mut Vec<(TypeList, Items, usize)>,
    fitted: &mut Fitted,
) -> bool {
    match (elem, item) {
        (SigmaType::SByte, v) => matches!(v, Value::Byte(_)),
        (SigmaType::SBoolean, v) => matches!(v, Value::Bool(_)),
        (SigmaType::SShort, v) => matches!(v, Value::Short(_)),
        (SigmaType::SInt, v) => matches!(v, Value::Int(_)),
        (SigmaType::SLong, v) => matches!(v, Value::Long(_)),
        (SigmaType::STuple(sides), Value::Tuple(items)) if sides.len() == 2 => {
            if items.len() != 2 {
                return false;
            }
            // A pair other holders share is met again: look at it once. The
            // check ends at the first item that does not fit, so one met
            // before fits or ends it.
            let known = items.is_shared()
                && items.summary().depth > 1
                && fitted
                    .known
                    .insert((sides.address(), items.view()), items.clone())
                    .is_some();
            if !known {
                sides_left.push((sides.clone(), items.clone(), 0));
            }
            true
        }
        (SigmaType::STuple(sides), _) if sides.len() == 2 => false,
        // A tuple of other than two items is a collection.
        (SigmaType::SColl(_) | SigmaType::STuple(_), v) => is_coll_value(v),
        (SigmaType::SOption(_), v) => matches!(v, Value::Opt(_)),
        (SigmaType::SUnit, v) => fitted.counts_units || matches!(v, Value::Unit),
        (SigmaType::SAny | SigmaType::STypeVar(_), _) => true,
        (SigmaType::SFunc { .. }, v) => matches!(v, Value::Func { .. }),
        (_, Value::Func { .. }) => false,
        (elem, v) => value_to_sigma_type(v).is_none_or(|own| own == *elem),
    }
}

/// [`item_fits_array_class`] for every item. Pairs held in columns are checked
/// a column at a time, and a typed column at once.
fn items_fit_array_class(elem: &SigmaType, items: &CollItems, fitted: &mut Fitted) -> bool {
    let mut waiting = vec![(elem.clone(), items.clone())];
    while let Some((elem, items)) = waiting.pop() {
        if items.is_empty() {
            continue;
        }
        let (SigmaType::STuple(sides), Some((left, right, from))) = (&elem, items.stored_columns())
        else {
            let mut each = items.each();
            if !each.all(|item| item_fits_array_class(&elem, &item, fitted)) {
                return false;
            }
            continue;
        };
        if sides.len() != 2 {
            // The array is one of collections, and the items are pairs.
            return false;
        }
        let rows = from..from + items.len();
        // The left column is taken from the list first.
        for (side, column) in [(&sides[1], right), (&sides[0], left)] {
            match (side, column) {
                (SigmaType::SByte, Value::CollBytes(_))
                | (SigmaType::SBoolean, Value::CollBool(_))
                | (SigmaType::SShort, Value::CollShort(_))
                | (SigmaType::SInt, Value::CollInt(_))
                | (SigmaType::SLong, Value::CollLong(_)) => {}
                (side, Value::CollGeneric(column, _)) => {
                    let column = column.slice(rows.start, rows.end);
                    // Equal columns, of pairs of pairs built from one
                    // another, are checked once.
                    if let (SigmaType::STuple(sides), true) =
                        (side, column.stored_columns().is_some())
                    {
                        let key = (sides.address(), column.view());
                        if fitted.known.insert(key, column.store().clone()).is_some() {
                            continue;
                        }
                    }
                    waiting.push((side.clone(), column));
                }
                (side, column) => {
                    let mut each = rows.clone().map(|row| fast_element(column, row));
                    if !each.all(|item| {
                        item.is_some_and(|item| item_fits_array_class(side, &item, fitted))
                    }) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// The item type of `SBox.tokens`.
fn token_pair_type() -> SigmaType {
    SigmaType::tuple(vec![SigmaType::coll(SigmaType::SByte), SigmaType::SLong])
}

/// The pair type at which the reference builds a collection anew out of the
/// arrays of `value`, where that splits an array of pairs: `value` is one, or a
/// column of it is. The type such an array was built at is kept with it (see
/// [`crate::evaluator::types::CollItems::declared_pair`]). Columns nest no
/// deeper than [`crate::evaluator::helpers::check_pair_depth`] lets them.
pub(in crate::evaluator) fn one_array_declared_pair(value: &Value) -> Option<SigmaType> {
    fn within(value: &Value) -> Option<SigmaType> {
        let Value::CollGeneric(items, elem) = value else {
            return matches!(value, Value::Tokens(_)).then(token_pair_type);
        };
        if items.is_one_array() {
            return items.declared_pair().cloned();
        }
        let (SigmaType::STuple(types), Some((left, right))) = (&**elem, items.columns()) else {
            return None;
        };
        let [a, b] = [left, right].map(within);
        if a.is_none() && b.is_none() {
            return None;
        }
        let side =
            |i: usize, built_at: Option<SigmaType>| built_at.unwrap_or_else(|| types[i].clone());
        Some(SigmaType::tuple(vec![side(0, a), side(1, b)]))
    }
    within(value)
}

/// `value` with every column that is one array of pairs held in two. Where an
/// empty `receiver` gives `value` back, only the columns that it holds in two
/// itself: it splits the sides of the other collection to get to its own.
pub(in crate::evaluator) fn in_columns_throughout(value: Value, receiver: Option<&Value>) -> Value {
    fn within(value: Value, receiver: Option<&Value>) -> Value {
        if receiver.is_some_and(|receiver| !is_pair_columns(receiver)) {
            return value;
        }
        let (items, elem) = match value {
            Value::CollGeneric(items, elem) => (items, elem),
            Value::Tokens(tokens) => {
                let tokens = CollItems::new(crate::evaluator::cost::token_tuple_values(&tokens));
                return Value::CollGeneric(tokens, token_pair_type().into());
            }
            other => return other,
        };
        let Some((left, right)) = items.columns() else {
            return Value::CollGeneric(items.in_columns(), elem);
        };
        let receivers = receiver.map(columns_or_empty);
        let side = |i: usize| receivers.as_ref().map(|sides| &sides[i]);
        let left = within(left.clone(), side(0));
        let right = within(right.clone(), side(1));
        Value::CollGeneric(items.with_columns(left, right), elem)
    }
    match one_array_declared_pair(&value) {
        Some(_) => within(value, receiver),
        None => value,
    }
}

/// The two columns of a collection of pairs without items.
fn columns_or_empty(receiver: &Value) -> [Value; 2] {
    let Value::CollGeneric(items, elem) = receiver else {
        unreachable!("pairs held in columns");
    };
    if let Some((left, right)) = items.columns() {
        return [left.clone(), right.clone()];
    }
    let SigmaType::STuple(types) = &**elem else {
        unreachable!("a collection of pairs");
    };
    [&types[0], &types[1]].map(empty_coll_for_elem)
}

/// Whether every item of `coll` fits an array of `elem`; found out once in an
/// evaluation. `false` also for a collection that is not looked at this way.
fn every_item_fits(elem: &SigmaType, coll: &Value) -> bool {
    match coll {
        Value::CollGeneric(items, _) => memo::fits(elem, coll, || {
            items_fit_array_class(elem, items, &mut Fitted::default())
        }),
        _ => false,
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
    if every_item_fits(declared, result) {
        return Ok(());
    }
    let mut fitted = Fitted::default();
    match Elements::of(result.clone(), ctx)?
        .1
        .find(|item| !item_fits_array_class(declared, item, &mut fitted))
    {
        None => Ok(()),
        Some(item) => Err(EvalError::TypeError {
            expected: "pair components of the collection's declared item type",
            got: format!("{declared:?} over {item:?}"),
        }),
    }
}

/// How an operation on a collection builds its result: anew at the type the
/// receiver was built at, where that is held in one array of pairs, and never
/// of pairs nested too deeply.
pub(in crate::evaluator) struct Rebuild(Option<(SigmaType, Vec<Value>)>);

impl Rebuild {
    pub(in crate::evaluator) fn of(receiver: &Value) -> Self {
        Self(one_array_declared_pair(receiver).map(|built_at| (built_at, vec![receiver.clone()])))
    }

    /// A result that is not built anew.
    pub(in crate::evaluator) fn not() -> Self {
        Self(None)
    }

    pub(in crate::evaluator) fn built_at(&self) -> Option<&SigmaType> {
        self.0.as_ref().map(|(built_at, _)| built_at)
    }

    /// Another collection whose items can be in the result.
    pub(in crate::evaluator) fn with_items_of(&mut self, source: &Value) {
        if let Some((_, sources)) = &mut self.0 {
            sources.push(source.clone());
        }
    }

    /// `result`, checked and held as two columns from then on where it is
    /// built anew ([`check_rebuilt_pairs`]). Where every item of the receiver
    /// and the other sources fits, which is found out once in an evaluation,
    /// the result itself is not looked at.
    pub(in crate::evaluator) fn finish(
        self,
        result: Value,
        ctx: &crate::evaluator::ReductionContext<'_>,
    ) -> Result<Value, EvalError> {
        let Some((built_at, sources)) = self.0 else {
            check_pair_depth(&result)?;
            return Ok(result);
        };
        check_item_pair_depth(&built_at)?;
        if !sources.iter().all(|s| every_item_fits(&built_at, s)) {
            check_rebuilt_pairs(&built_at, &result, ctx)?;
        }
        let result = in_columns_throughout(result, None);
        check_pair_depth(&result)?;
        Ok(result)
    }
}

/// Whether `value` is pairs the reference holds in two columns (`PairOfCols`).
fn is_pair_columns(value: &Value) -> bool {
    matches!(value, Value::CollGeneric(items, elem)
        if !items.is_one_array() && matches!(elem.as_ref(), SigmaType::STuple(ts) if ts.len() == 2))
}

/// Record the mapper's declared result type on pairs `map` left in one array.
pub(in crate::evaluator) fn with_declared_pair(value: Value, declared: &SigmaType) -> Value {
    match value {
        Value::CollGeneric(items, elem)
            if items.is_one_array()
                && matches!(declared, SigmaType::STuple(ts) if ts.len() == 2)
                && crate::evaluator::helpers::is_exact_type(declared) =>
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
    crate::policy::spend(u64::from(cost_n) / 8)?;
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
    // A specialised receiver casts the patch's whole array to its own class
    // before reading anything, and one of pairs takes the sides of the patch's
    // item type.
    if first_misfit(&obj_val, &patch_val, ArrayUse::Patch).is_some() {
        return Err(arrays_do_not_fit(&obj_val, &patch_val));
    }
    // One-array pairs are a CollOverArray at their declared pair type; a
    // two-column receiver unzips a one-array patch at the patch's
    // (CollsOverArrays.scala:94-98, :423-428).
    let mut rebuild = Rebuild::of(&obj_val);
    rebuild.with_items_of(&patch_val);
    if rebuild.built_at().is_none() && is_pair_columns(&obj_val) {
        if let Some(patch_declared) = one_array_declared_pair(&patch_val) {
            check_rebuilt_pairs(&patch_declared, &patch_val, cx.ctx)?;
        }
    }
    let elem_type = match rebuild.built_at() {
        Some(built_at) => built_at.clone(),
        None => coll_elem_type(&obj_val).ok_or_else(|| EvalError::TypeError {
            expected: "Coll for patch receiver",
            got: format!("{obj_val:?}"),
        })?,
    };
    let receiver_len = collection_len(&obj_val, cx.ctx);
    // splice(start..end, patch) yields xs[0..start] ++ patch ++ xs[end..n],
    // equivalent to Scala's chunk1/chunk2 model above. `from + replaced` cannot
    // overflow usize on supported targets: both args are clamped to
    // [0, i32::MAX], so the worst-case sum 2 * i32::MAX fits in u32.
    let start = from.min(receiver_len);
    let end = (from + replaced).min(receiver_len);
    // Arrays of one of these types hold only items that fit each other.
    macro_rules! patch_arrays {
        ($($carrier:ident)*) => {
            match (&obj_val, &patch_val) {
                $((Value::$carrier(xs), Value::$carrier(patch)) => {
                    // The patched array becomes a CollOverArray (MaxArrayLength).
                    check_array_length(receiver_len - (end - start) + patch.len())?;
                    let parts = [&xs[..start], &patch[..], &xs[end..]];
                    return Ok(Value::$carrier(parts.concat().into()));
                })*
                _ => {}
            }
        };
    }
    patch_arrays!(CollBytes CollBool CollShort CollInt CollLong CollSigmaProp);
    // `Unit` items are only counted, see below.
    let columns = match elem_type {
        SigmaType::SUnit => None,
        _ => list_of(&obj_val, cx.ctx).zip(list_of(&patch_val, cx.ctx)),
    };
    let known_to_fit = every_item_fits(&elem_type, &patch_val);
    // Pairs are checked and spliced a column at a time, without building them,
    // and the items of a list by their places.
    // An item that does not fit is reported below.
    if let Some((items, patch)) = &columns {
        check_array_length(receiver_len - (end - start) + patch.len())?;
        let parts = [
            &items.slice(0, start),
            patch,
            &items.slice(end, receiver_len),
        ];
        if known_to_fit || items_fit_array_class(&elem_type, patch, &mut Fitted::counting_units()) {
            if let Some(spliced) = concat_pairs(&parts) {
                let result = new_list(&obj_val, spliced, elem_type.into());
                return rebuild.finish(result, cx.ctx);
            }
        }
    }
    let (kind, _) = Elements::of(obj_val.clone(), cx.ctx)?;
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
    let mut fitted = Fitted::counting_units();
    for p in patch_items.iter().filter(|_| !known_to_fit) {
        if !item_fits_array_class(&elem_type, p, &mut fitted) {
            return Err(does_not_fit(
                "matching element type for patch",
                &elem_type,
                p,
            ));
        }
    }
    // The patched array becomes a CollOverArray (MaxArrayLength).
    check_array_length(receiver_len - (end - start) + patch_items.len())?;
    let (_, mut items) = collection_to_values(obj_val, cx.ctx)?;
    items.splice(start..end, patch_items);
    let result = values_to_collection(kind, items, elem_type)?;
    rebuild.finish(result, cx.ctx)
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
fn does_not_fit(expected: &'static str, elem: &SigmaType, item: &Value) -> EvalError {
    EvalError::TypeError {
        expected,
        got: format!("{elem:?} vs {item:?}"),
    }
}

/// Whether the reference stores `item` into the array or arrays of `items`,
/// of item type `elem`. One array of pairs takes any pair; it is split into
/// two only afterwards ([`Rebuild`]).
fn item_can_be_stored(
    items: Option<&CollItems>,
    elem: &SigmaType,
    item: &Value,
    fitted: &mut Fitted,
) -> bool {
    let one_array = items.is_some_and(CollItems::is_one_array);
    match (elem, item) {
        (SigmaType::STuple(types), Value::Tuple(sides)) if one_array && types.len() == 2 => {
            sides.len() == 2
        }
        _ => item_fits_array_class(elem, item, fitted),
    }
}

pub(super) fn updated(
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    // One-array pairs take any pair, then rebuild at their declared pair type
    // (CollsOverArrays.scala:100-104).
    let mut rebuild = Rebuild::of(&obj_val);
    let (result, index) = updated_items(obj_val, args, cx)?;
    if rebuild.built_at().is_some() {
        let item = crate::evaluator::helpers::fast_slice(&result, index, index + 1);
        rebuild.with_items_of(item.as_ref().unwrap_or(&result));
    }
    rebuild.finish(result, cx.ctx)
}

/// The collection with one item replaced, and the index of that item.
fn updated_items(
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<(Value, usize), EvalError> {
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
            Value::CollGeneric(CollItems::shared(items), SigmaType::SAny.into())
        }
        other => other,
    };
    let n = collection_len(&obj_val, cx.ctx);
    let updated_cost = COST_UPDATED;
    let updated_delta = updated_cost.compute(n as u32)?;
    cx.cost.add(updated_delta)?;
    crate::policy::spend(n as u64 / 8)?;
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
    let updated = match (obj_val, elem_val) {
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
            coll.set(idx, v as u8);
            Ok(Value::CollBytes(coll))
        }
        (Value::CollShort(mut coll), Value::Short(v)) => {
            coll.set(idx, v);
            Ok(Value::CollShort(coll))
        }
        (Value::CollInt(mut coll), Value::Int(v)) => {
            coll.set(idx, v);
            Ok(Value::CollInt(coll))
        }
        (Value::CollLong(mut coll), Value::Long(v)) => {
            coll.set(idx, v);
            Ok(Value::CollLong(coll))
        }
        (Value::CollBool(mut coll), Value::Bool(v)) => {
            coll.set(idx, v);
            Ok(Value::CollBool(coll))
        }
        (Value::CollSigmaProp(mut coll), Value::SigmaProp(v)) => {
            coll.set(idx, v);
            Ok(Value::CollSigmaProp(coll))
        }
        (Value::CollHeader(mut coll), Value::Header(v)) => {
            coll.set(idx, v);
            Ok(Value::CollHeader(coll))
        }
        // CollBox accepts any box-typed value: BoxRef (from
        // INPUTS/OUTPUTS-derived collections), SelfBox (the
        // current input), or InlineBox (from OpaqueBoxBytes
        // constants). Other variants fall through to the
        // TypeError arm below.
        (
            Value::CollBox(coll),
            elem @ (Value::BoxRef { .. } | Value::SelfBox | Value::InlineBox(_)),
        ) => Ok(Value::CollBox(coll.with_item(idx, elem))),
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
            let items = list_of(&obj, cx.ctx).unwrap_or_else(|| Vec::new().into());
            Ok(Value::CollBox(items.with_item(idx, elem)))
        }
        // The result is rebuilt as any other collection of pairs.
        (Value::Tokens(coll), Value::Tuple(parts)) => {
            // The pair is rebuilt side by side: its first component is stored
            // into an array of collections and its second into one of longs.
            let fits = matches!(
                &parts[..],
                [id, Value::Long(_)] if crate::evaluator::helpers::is_coll_value(id)
            );
            if !fits {
                return Err(EvalError::TypeError {
                    expected: "matching element type for Coll.updated",
                    got: format!("(Coll[Byte], Long) vs {parts:?}"),
                });
            }
            let token_elem_type =
                SigmaType::STuple(vec![SigmaType::coll(SigmaType::SByte), SigmaType::SLong].into());
            let items = list_of(&Value::Tokens(coll), cx.ctx).unwrap_or_else(|| Vec::new().into());
            let items = items.with_item(idx, Value::Tuple(parts));
            Ok(Value::CollGeneric(items, token_elem_type.into()))
        }
        // `CollGeneric` is the boxed-element coll carrier:
        // `Coll[Tuple]`, `Coll[Header]`, `Coll[Option[_]]`,
        // nested colls, AVL batch result. Scala's
        // `Coll[A].updated` is generic over `A`. The carrier-
        // tagged `elem_type` is the IR-pinned `A`; the item
        // has to fit the arrays of that type.
        (Value::CollGeneric(coll, elem_type) | Value::CollLegacyPair(coll, elem_type, _), elem) => {
            if !item_can_be_stored(Some(&coll), &elem_type, &elem, &mut Fitted::default()) {
                return Err(does_not_fit(
                    "matching element type for Coll.updated",
                    &elem_type,
                    &elem,
                ));
            }
            Ok(Value::CollGeneric(coll.with_item(idx, elem), elem_type))
        }
        (c, e) => Err(EvalError::TypeError {
            expected: "matching collection/element types for updated",
            got: format!("{c:?}, {e:?}"),
        }),
    }?;
    Ok((updated, idx))
}

// SCollection(12).updateMany(21) -> Coll[T]
// Scala `CollOverArray.updateMany(indexes, values)`
// (CollsOverArrays.scala): `requireSameLength(indexes, values)`
// (throws on length mismatch), clone the receiver, then for each i
// set `resArr[indexes[i]] = values[i]` — an index `< 0 || >= len`
// throws IndexOutOfBoundsException; duplicate indexes are allowed
// (processed in order, last write wins). Cost is
// `PerItemCost(baseCost=20, perChunkCost=2, chunkSize=10)` charged
// over the length of the receiver and of the indexes together
// (methods.scala updateMany_eval).
pub(super) fn update_many(
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    // One-array pairs are a CollOverArray at their declared pair type: the
    // values are written into its array of pairs, which is then rebuilt
    // (CollsOverArrays.scala:106-116).
    let mut rebuild = Rebuild::of(&obj_val);
    let obj_val = match (obj_val, rebuild.built_at()) {
        (Value::CollGeneric(items, _), Some(d)) => Value::CollGeneric(items, d.clone().into()),
        (other, _) => other,
    };
    let (result, values) = update_many_items(obj_val, args, cx)?;
    rebuild.with_items_of(&values);
    rebuild.finish(result, cx.ctx)
}

/// The collection with the values written into it, and the values.
fn update_many_items(
    obj_val: Value,
    args: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<(Value, Value), EvalError> {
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
    let elem_type = coll_elem_type(&obj_val).ok_or_else(|| EvalError::TypeError {
        expected: "Coll for updateMany receiver",
        got: format!("{obj_val:?}"),
    })?;
    let n = collection_len(&obj_val, cx.ctx);
    let indexes_val = cx.eval_expr(&args[0])?;
    let values_val = cx.eval_expr(&args[1])?;
    // PerItemCost(20,2,10) over the lengths of the receiver and of the
    // indexes, charged before the operation (addSeqCost wrapping the block).
    let charged = n + collection_len(&indexes_val, cx.ctx);
    let delta = COST_UPDATE_MANY.compute(charged as u32)?;
    cx.cost.add(delta)?;
    #[cfg(feature = "cost-trace")]
    crate::cost_trace::record(
        format!("Method:updateMany(n={charged})"),
        delta.value(),
        cx.cost.total().value(),
    );
    crate::policy::spend(charged as u64 / 8)?;
    if let Some(updated) =
        update_many_at_once(&obj_val, &indexes_val, &values_val, &elem_type, cx.ctx)
    {
        return Ok((updated, values_val));
    }
    let values = values_val.clone();
    update_many_one_by_one(obj_val, indexes_val, values_val, elem_type, cx.ctx)
        .map(|updated| (updated, values))
}

/// [`update_many_one_by_one`] where it succeeds, without boxing an index or a
/// value. `None` leaves the call, and its error, to the one by
/// one form; an error ends the script, so that happens once.
fn update_many_at_once(
    receiver: &Value,
    indexes: &Value,
    values: &Value,
    elem_type: &SigmaType,
    ctx: &crate::evaluator::ReductionContext<'_>,
) -> Option<Value> {
    let n = collection_len(receiver, ctx);
    let written = if is_coll_value(values) {
        collection_len(values, ctx)
    } else {
        return None;
    };
    let unboxed: Vec<i32>;
    let indexes: &[i32] = match indexes {
        Value::CollInt(indexes) => indexes,
        other => {
            unboxed = (0..is_coll_value(other).then(|| collection_len(other, ctx))?)
                .map(|i| match any_element(other, i) {
                    Some(Value::Int(index)) => Some(index),
                    _ => None,
                })
                .collect::<Option<_>>()?;
            &unboxed
        }
    };
    if indexes.len() != written {
        return None;
    }
    // A negative index is a large one as `u32`.
    let in_bounds = |chunk: &[i32]| {
        let largest = chunk.iter().fold(0u32, |max, i| max.max(*i as u32));
        (largest as usize) < n
    };
    if !indexes.chunks(1024).all(in_bounds) {
        return None;
    }
    // Arrays of one primitive type hold only items that fit each other.
    macro_rules! update_arrays {
        ($($carrier:ident)*) => {
            match (receiver, values) {
                $((Value::$carrier(xs), Value::$carrier(values)) => {
                    let mut updated = xs.to_vec();
                    for (index, value) in indexes.iter().zip(values.iter()) {
                        updated[*index as usize] = *value;
                    }
                    return Some(Value::$carrier(updated.into()));
                })*
                _ => {}
            }
        };
    }
    update_arrays!(CollBytes CollBool CollShort CollInt CollLong);
    // The last value written to a position is the one that stays. Look for it
    // from the end, and stop once every position has one.
    let mut source: Vec<Option<u32>> = vec![None; n];
    let mut open = n;
    for (i, index) in indexes.iter().enumerate().rev() {
        let source = &mut source[*index as usize];
        if source.is_none() {
            *source = Some(i as u32);
            open -= 1;
            if open == 0 {
                break;
            }
        }
    }
    // Each position's value, or the receiver's item where none is written.
    macro_rules! update_items {
        ($($carrier:ident)*) => {
            match (receiver, values) {
                $((Value::$carrier(xs), Value::$carrier(values)) => {
                    return Some(Value::$carrier(written_over(xs, values, &source).into()));
                })*
                _ => {}
            }
        };
    }
    update_items!(CollSigmaProp);
    let receiver_items = match receiver {
        Value::CollGeneric(items, _) => Some(items),
        _ => None,
    };
    let all_fit = || match values {
        Value::CollGeneric(values, _) if !receiver_items.is_some_and(CollItems::is_one_array) => {
            items_fit_array_class(elem_type, values, &mut Fitted::default())
        }
        _ => {
            let mut fitted = Fitted::default();
            (0..indexes.len()).all(|i| {
                any_element(values, i).is_some_and(|value| {
                    item_can_be_stored(receiver_items, elem_type, &value, &mut fitted)
                })
            })
        }
    };
    let fits = if receiver_items.is_some_and(CollItems::is_one_array) {
        all_fit()
    } else {
        memo::fits(elem_type, values, all_fit)
    };
    if !indexes.is_empty() && !fits {
        return None;
    }
    if let (Some(xs), Some(values)) = (list_of(receiver, ctx), list_of(values, ctx)) {
        // Append the written values and pick each row from its source.
        let written: Vec<u32> = source.iter().flatten().copied().collect();
        let written = take_pairs(&values, &written)?;
        let mut next = n as u32;
        let rows: Vec<u32> = source
            .iter()
            .enumerate()
            .map(|(row, source)| match source {
                Some(_) => {
                    next += 1;
                    next - 1
                }
                None => row as u32,
            })
            .collect();
        if let Some(updated) =
            concat_pairs(&[&xs, &written]).and_then(|all| take_pairs(&all, &rows))
        {
            return Some(new_list(receiver, updated, elem_type.clone().into()));
        }
    }
    let (kind, items) = Elements::of(receiver.clone(), ctx).ok()?;
    let items: Vec<Value> = source
        .iter()
        .zip(items)
        .map(|(source, item)| match source {
            Some(i) => any_element(values, *i as usize),
            None => Some(item),
        })
        .collect::<Option<_>>()?;
    values_to_collection(kind, items, elem_type.clone()).ok()
}

/// `items`, with `values[i]` at each position whose source is `i`.
fn written_over<T: Clone>(items: &[T], values: &[T], source: &[Option<u32>]) -> Vec<T> {
    let mut updated = items.to_vec();
    for (item, source) in updated.iter_mut().zip(source) {
        if let Some(i) = source {
            *item = values[*i as usize].clone();
        }
    }
    updated
}

/// Write the values one by one, as the reference's loop does, stopping at the
/// first index or value it cannot use.
fn update_many_one_by_one(
    obj_val: Value,
    indexes_val: Value,
    values_val: Value,
    elem_type: SigmaType,
    ctx: &crate::evaluator::ReductionContext<'_>,
) -> Result<Value, EvalError> {
    // Decompose `indexes` as a generic collection rather than
    // requiring the `CollInt` carrier up front. Scala's JIT erases
    // the static `Coll[Int]` type, so a malformed-but-deserializable
    // tree whose indexes carrier is empty with a non-Int element type
    // (e.g. `Coll[Long]()`) still passes `requireSameLength` and the
    // zero-iteration loop, returning the receiver clone. Each index
    // is cast to Int only when READ (Scala `indexes(i)` -> Int, a
    // ClassCastException on a non-Int element).
    let receiver_items = match &obj_val {
        Value::CollGeneric(items, _) => Some(items.clone()),
        _ => None,
    };
    let mut fitted = Fitted::default();
    let (_ikind, index_vals) = collection_to_values(indexes_val, ctx)?;
    let (kind, mut items) = collection_to_values(obj_val, ctx)?;
    let (_vkind, values) = collection_to_values(values_val, ctx)?;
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
        // Each value written must fit the receiver's arrays.
        if !item_can_be_stored(receiver_items.as_ref(), &elem_type, &val, &mut fitted) {
            return Err(does_not_fit(
                "matching element type for updateMany",
                &elem_type,
                &val,
            ));
        }
        items[pos as usize] = val;
    }
    // `values_to_collection` rebuilds the receiver's carrier (the
    // written elements are already type-checked above).
    values_to_collection(kind, items, elem_type)
}
/// The two forms of `updateMany` give the same collection wherever the one
/// that writes at once applies.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::evaluator::types::{PrimColl, ReductionContext};

    #[test]
    fn writing_at_once_equals_writing_one_by_one() {
        let bytes = || Value::CollBytes(PrimColl::generic((0..50u8).collect()));
        let longs = || Value::CollLong((0..50i64).collect());
        let pairs = |a: Value, b: Value| {
            let tpe = SigmaType::STuple(
                vec![coll_elem_type(&a).unwrap(), coll_elem_type(&b).unwrap()].into(),
            );
            Value::CollGeneric(CollItems::zip(a, b, 50), tpe.into())
        };
        let boxed = |v: Value| {
            let tpe = coll_elem_type(&v).unwrap();
            let items = collection_to_values(v, &ReductionContext::minimal(1, 0)).unwrap();
            Value::CollGeneric(items.1.into(), tpe.into())
        };
        let tokens = || Value::Tokens((0..50u8).map(|i| ([i; 32], u64::from(i))).collect());
        let nested = || pairs(pairs(bytes(), longs()), longs());
        let ctx = ReductionContext::minimal(1, 0);
        let index_sets: [Vec<i32>; 5] = [
            vec![],
            vec![3],
            (0..50).rev().collect(),
            (0..50).map(|i| i % 7).collect(),
            vec![0, 50],
        ];
        let cases = [
            (bytes(), bytes()),
            (longs(), longs()),
            (bytes(), longs()),
            (longs(), boxed(longs())),
            (pairs(bytes(), longs()), pairs(bytes(), longs())),
            (boxed(pairs(bytes(), longs())), pairs(bytes(), longs())),
            (nested(), boxed(nested())),
            (tokens(), tokens()),
            (pairs(bytes(), longs()), pairs(longs(), longs())),
        ];
        let mut applied = 0;
        for (receiver, values) in cases {
            for set in &index_sets {
                let values = crate::evaluator::helpers::fast_slice(&values, 0, set.len());
                let Some(values) = values else { continue };
                let indexes = Value::CollInt(set.clone().into());
                let elem = coll_elem_type(&receiver).unwrap();
                let one_by_one = update_many_one_by_one(
                    receiver.clone(),
                    indexes.clone(),
                    values.clone(),
                    elem.clone(),
                    &ctx,
                );
                match update_many_at_once(&receiver, &indexes, &values, &elem, &ctx) {
                    Some(at_once) => {
                        applied += 1;
                        assert_eq!(format!("{at_once:?}"), format!("{:?}", one_by_one.unwrap()));
                    }
                    None => assert!(one_by_one.is_err(), "{receiver:?} {set:?}"),
                }
            }
        }
        assert!(applied >= 25, "{applied}");
    }
}
