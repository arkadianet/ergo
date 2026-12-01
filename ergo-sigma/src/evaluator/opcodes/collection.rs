//! Collection / higher-order opcodes:
//!
//! - 0xB1 SizeOf
//! - 0xB2 ByIndex
//! - 0xAF ForAll, 0xB5 Filter, 0xB0 Fold, 0xAD MapCollection,
//!   0xAE Exists, 0xB3 Append, 0xB4 Slice
//!
//! The higher-order arms (ForAll / Filter / Fold / Map / Exists)
//! recurse into `eval_expr` per element and charge an `AddToEnv`
//! (5 jit) per closure invocation. Cost-charge sequencing is preserved
//! exactly: collection and function construction precede the known-length
//! overhead charge; per-element AddToEnv charges precede each closure body.
//! Scala transformers.scala:40-45,123-127,160-164,187-191,224-230
//! uses addSeqCostNoOp for these operations.

use crate::evaluator::helpers::reject_sstring;
use ergo_primitives::cost::JitCost;
use ergo_ser::opcode::Expr;
use ergo_ser::sigma_type::SigmaType;

use super::super::cost::{add_cost, add_cost_per_item, collection_len};
use super::super::dispatch::eval_expr;
use super::super::eval_ctx::EvalCtx;
use super::super::helpers::{
    coll_elem_type, collection_to_values, infer_collection, value_to_sigma_type,
    values_to_collection,
};
use super::super::types::{BoxSource, EvalError, Value};
use super::binding::{check_closure_arg, check_closure_result};

// 0xB1 SizeOf
pub(in crate::evaluator) fn eval_size_of(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xB1)?;
    let val = cx.eval_expr(inner)?;
    match val {
        Value::BoxCollection(src) => {
            let len = match src {
                BoxSource::Outputs => cx.ctx.outputs.len(),
                BoxSource::Inputs => cx.ctx.inputs.len(),
                BoxSource::DataInputs => cx.ctx.data_inputs.len(),
            };
            Ok(Value::Int(len as i32))
        }
        Value::CollBool(v) => Ok(Value::Int(v.len() as i32)),
        Value::CollBytes(v) => Ok(Value::Int(v.len() as i32)),
        Value::CollShort(v) => Ok(Value::Int(v.len() as i32)),
        Value::CollInt(v) => Ok(Value::Int(v.len() as i32)),
        Value::CollLong(v) => Ok(Value::Int(v.len() as i32)),
        Value::CollSigmaProp(v) => Ok(Value::Int(v.len() as i32)),
        Value::CollBox(v) => Ok(Value::Int(v.len() as i32)),
        // `CONTEXT.headers.size` — Scala answers 10 on mainnet; without
        // this arm the Rust node raised a type error (consensus divergence
        // for any script that reads it).
        Value::CollHeader(v) => Ok(Value::Int(v.len() as i32)),
        Value::Tokens(v) => Ok(Value::Int(v.len() as i32)),
        // Boxed-element coll carrier (Coll[Tuple], Coll[Header]
        // fallback, etc.). A real `Value::Tuple` is not a collection
        // and falls through to the type-error arm.
        Value::CollGeneric(v, _) | Value::CollLegacyPair(v, _, _) => Ok(Value::Int(v.len() as i32)),
        // A non-pair tuple is a `Coll[Any]` at run time.
        Value::Tuple(v) if crate::evaluator::helpers::tuple_is_runtime_coll(&v) => {
            Ok(Value::Int(v.len() as i32))
        }
        _ => Err(EvalError::TypeError {
            expected: "Collection",
            got: format!("{val:?}"),
        }),
    }
}

// 0xB2 ByIndex(collection, index, default?)
pub(in crate::evaluator) fn eval_by_index(
    input: &Expr,
    index: &Expr,
    default: Option<&Expr>,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let coll = cx.eval_expr(input)?;
    let idx = cx.eval_expr(index)?;
    let idx = match idx {
        Value::Int(i) => i as usize,
        _ => {
            return Err(EvalError::TypeError {
                expected: "Int index",
                got: format!("{idx:?}"),
            })
        }
    };
    // Scala ByIndex.eval (transformers.scala): pre-v3 trees evaluate the
    // default eagerly after the index — its cost (and any error) lands even
    // when the index is in bounds. V3+ trees (isV3OrLaterErgoTreeVersion)
    // evaluate it lazily, only on an out-of-bounds index.
    let mut eager_default = match default {
        Some(d) if !cx.ctx.is_v3_ergo_tree() => {
            let v = cx.eval_expr(d).and_then(reject_sstring)?;
            // Value.checkType(d, dV) (transformers.scala:273).
            crate::evaluator::static_types::check_node(d, &v, false)?;
            Some(v)
        }
        _ => None,
    };
    // Charge sequencing per Scala ByIndex.eval: input, index, and the
    // pre-v3 eager default all evaluate BEFORE the ByIndex fixed charge;
    // the element access / lazy default come after it.
    add_cost(cx.cost, 0xB2)?;
    // `getOrElse` on a strict receiver unboxes the default to its element
    // class: always before v3, and only on the out-of-range path after.
    let strict = super::super::helpers::strict_class(&coll);
    if let (Some(class), Some(d)) = (strict, &eager_default) {
        if !super::super::helpers::item_fits_strict(class, d) {
            return Err(super::super::helpers::strict_class_mismatch(class, d));
        }
    }
    match coll {
        Value::BoxCollection(src) => {
            let len = match src {
                BoxSource::Outputs => cx.ctx.outputs.len(),
                BoxSource::Inputs => cx.ctx.inputs.len(),
                BoxSource::DataInputs => cx.ctx.data_inputs.len(),
            };
            if idx < len {
                Ok(Value::BoxRef {
                    source: src,
                    index: idx,
                })
            } else if let Some(d) = default {
                take_default(d, &mut eager_default, strict, cx)
            } else {
                Err(EvalError::TypeError {
                    expected: "valid box index",
                    got: format!("{src:?}[{idx}] (len={len})"),
                })
            }
        }
        Value::Tokens(ref tokens) => {
            if idx < tokens.len() {
                let (token_id, amount) = &tokens[idx];
                Ok(Value::Tuple(vec![
                    Value::CollBytes(token_id.to_vec().into()),
                    Value::Long(*amount as i64),
                ]))
            } else if let Some(d) = default {
                take_default(d, &mut eager_default, strict, cx)
            } else {
                Err(EvalError::TypeError {
                    expected: "valid token index",
                    got: format!("index {idx} in {} tokens", tokens.len()),
                })
            }
        }
        Value::CollBytes(ref bytes) => {
            if idx < bytes.len() {
                // Element boundary produces Value::Byte, not erased Int —
                // typed-carrier invariant pinned by the parity tests.
                Ok(Value::Byte(bytes[idx] as i8))
            } else if let Some(d) = default {
                take_default(d, &mut eager_default, strict, cx)
            } else {
                Err(EvalError::TypeError {
                    expected: "valid byte index",
                    got: format!("index {idx} in {} bytes", bytes.len()),
                })
            }
        }
        Value::CollInt(ref ints) => {
            if idx < ints.len() {
                Ok(Value::Int(ints[idx]))
            } else if let Some(d) = default {
                take_default(d, &mut eager_default, strict, cx)
            } else {
                Err(EvalError::TypeError {
                    expected: "valid int index",
                    got: format!("index {idx} in {} ints", ints.len()),
                })
            }
        }
        Value::CollLong(ref longs) => {
            if idx < longs.len() {
                Ok(Value::Long(longs[idx]))
            } else if let Some(d) = default {
                take_default(d, &mut eager_default, strict, cx)
            } else {
                Err(EvalError::TypeError {
                    expected: "valid long index",
                    got: format!("index {idx} in {} longs", longs.len()),
                })
            }
        }
        Value::CollShort(ref shorts) => {
            if idx < shorts.len() {
                Ok(Value::Short(shorts[idx]))
            } else if let Some(d) = default {
                take_default(d, &mut eager_default, strict, cx)
            } else {
                Err(EvalError::TypeError {
                    expected: "valid short index",
                    got: format!("index {idx} in {} shorts", shorts.len()),
                })
            }
        }
        Value::CollSigmaProp(ref props) => {
            if idx < props.len() {
                Ok(Value::SigmaProp(props[idx].clone()))
            } else if let Some(d) = default {
                take_default(d, &mut eager_default, strict, cx)
            } else {
                Err(EvalError::TypeError {
                    expected: "valid sigmaprop index",
                    got: format!("index {idx} in {} props", props.len()),
                })
            }
        }
        Value::CollBool(ref bools) => {
            if idx < bools.len() {
                Ok(Value::Bool(bools[idx]))
            } else if let Some(d) = default {
                take_default(d, &mut eager_default, strict, cx)
            } else {
                Err(EvalError::TypeError {
                    expected: "valid bool index",
                    got: format!("index {idx} in {} bools", bools.len()),
                })
            }
        }
        Value::CollBox(ref items) => {
            if idx < items.len() {
                Ok(items[idx].clone())
            } else if let Some(d) = default {
                take_default(d, &mut eager_default, strict, cx)
            } else {
                Err(EvalError::TypeError {
                    expected: "valid box index",
                    got: format!("index {idx} in {} boxes", items.len()),
                })
            }
        }
        Value::CollHeader(ref headers) => {
            if idx < headers.len() {
                Ok(Value::Header(Box::new(headers[idx].clone())))
            } else if let Some(d) = default {
                take_default(d, &mut eager_default, strict, cx)
            } else {
                Err(EvalError::TypeError {
                    expected: "valid header index",
                    got: format!("index {idx} in {} headers", headers.len()),
                })
            }
        }
        // Boxed-element coll carrier. ByIndex is a Coll operation, so
        // a real `Value::Tuple` (fixed-arity STuple) falls through to
        // the type-error arm — STuple field access goes through
        // `SelectField` (0x8C), not `ByIndex` (0xB2).
        Value::CollGeneric(ref items, _) | Value::CollLegacyPair(ref items, _, _) => {
            if let Some(item) = items.item(idx) {
                Ok(item)
            } else if let Some(d) = default {
                take_default(d, &mut eager_default, strict, cx)
            } else {
                Err(EvalError::TypeError {
                    expected: "valid collection index",
                    got: format!("index {idx} in {} items", items.len()),
                })
            }
        }
        // A non-pair tuple is a `Coll[Any]` at run time and is indexed like
        // any boxed-element collection.
        Value::Tuple(ref items) if crate::evaluator::helpers::tuple_is_runtime_coll(items) => {
            if let Some(item) = items.get(idx) {
                Ok(item.clone())
            } else if let Some(d) = default {
                take_default(d, &mut eager_default, strict, cx)
            } else {
                Err(EvalError::TypeError {
                    expected: "valid collection index",
                    got: format!("index {idx} in {} items", items.len()),
                })
            }
        }
        _ => Err(EvalError::TypeError {
            expected: "indexed collection",
            got: format!("{coll:?}"),
        }),
    }
}

// Out-of-bounds ByIndex default: hand back the pre-v3 eagerly evaluated
// value, or evaluate lazily (v3+ trees only evaluate the default on a miss).
fn take_default(
    d: &Expr,
    eager: &mut Option<Value>,
    strict: Option<super::super::helpers::StrictClass>,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    match eager.take() {
        Some(v) => Ok(v),
        None => {
            let v = cx.eval_expr(d).and_then(reject_sstring)?;
            // Value.checkType(d, dV) (transformers.scala:268).
            crate::evaluator::static_types::check_node(d, &v, cx.ctx.is_v3_ergo_tree())?;
            if let Some(class) = strict {
                if !super::super::helpers::item_fits_strict(class, &v) {
                    return Err(super::super::helpers::strict_class_mismatch(class, &v));
                }
            }
            Ok(v)
        }
    }
}

// 0xAF ForAll(collection, predicate)
pub(in crate::evaluator) fn eval_forall(
    coll_expr: &Expr,
    pred_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let coll = cx.eval_expr(coll_expr)?;
    let n = collection_len(&coll, cx.ctx);
    let pred = cx.eval_expr(pred_expr)?;
    add_cost_per_item(cx.cost, 0xAF, n as u32)?;
    let (_coll_kind, items) = collection_to_values(coll, cx.ctx)?;
    match pred {
        Value::Func {
            captured_env,
            params,
            param_types,
            body,
        } => {
            // One environment for every call: the body never mutates it and
            // each call rebinds the parameter, so the captured values are
            // not copied per element.
            let mut call_env = (*captured_env).clone();
            for item in items {
                // Scala closure invocation: Value.checkType runs before
                // the AddToEnvironment charge (see check_closure_param_types).
                check_closure_arg(&param_types, &item, cx.ctx)?;
                cx.cost.add(JitCost::from_jit(5))?;
                #[cfg(feature = "cost-trace")]
                crate::cost_trace::record("AddToEnv", 5, cx.cost.total().value());
                if let Some(param_id) = params.first() {
                    call_env.insert(*param_id, item);
                }
                let result = eval_expr(
                    &body,
                    cx.ctx,
                    cx.constants,
                    &mut call_env,
                    cx.depth,
                    cx.cost,
                    cx.trace,
                )
                .and_then(reject_sstring)
                .and_then(|r| check_closure_result(&body, r, cx.ctx))?;
                match result {
                    Value::Bool(false) => return Ok(Value::Bool(false)),
                    Value::Bool(true) => {}
                    _ => {
                        return Err(EvalError::TypeError {
                            expected: "Bool from ForAll predicate",
                            got: format!("{result:?}"),
                        })
                    }
                }
            }
            Ok(Value::Bool(true))
        }
        _ => Err(EvalError::TypeError {
            expected: "Func for ForAll",
            got: format!("{pred:?}"),
        }),
    }
}

// 0xB5 Filter(collection, predicate)
pub(in crate::evaluator) fn eval_filter(
    coll_expr: &Expr,
    pred_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let coll = cx.eval_expr(coll_expr)?;
    let n = collection_len(&coll, cx.ctx);
    let pred = cx.eval_expr(pred_expr)?;
    add_cost_per_item(cx.cost, 0xB5, n as u32)?;
    // Filter preserves the input's element type; capture before
    // `collection_to_values` consumes the carrier so the rebuild
    // step can re-tag the `CollGeneric` fallback with the right T.
    let elem_type = coll_elem_type(&coll).unwrap_or(SigmaType::SAny);
    // Filter builds its result in the receiver's class.
    let keep_class = super::super::helpers::receiver_class(&coll);
    // One-array pairs rebuild at their declared pair type
    // (CollsOverArrays.scala:36).
    let declared = super::method_call::one_array_declared_pair(&coll);
    let (coll_kind, items) = collection_to_values(coll, cx.ctx)?;
    match pred {
        Value::Func {
            captured_env,
            params,
            param_types,
            body,
        } => {
            let mut result = Vec::new();
            // One environment for every call: the body never mutates it and
            // each call rebinds the parameter, so the captured values are
            // not copied per element.
            let mut call_env = (*captured_env).clone();
            for item in items {
                // Scala closure invocation: Value.checkType runs before
                // the AddToEnvironment charge (see check_closure_param_types).
                check_closure_arg(&param_types, &item, cx.ctx)?;
                cx.cost.add(JitCost::from_jit(5))?;
                #[cfg(feature = "cost-trace")]
                crate::cost_trace::record("AddToEnv", 5, cx.cost.total().value());
                if let Some(param_id) = params.first() {
                    call_env.insert(*param_id, item.clone());
                }
                let keep = eval_expr(
                    &body,
                    cx.ctx,
                    cx.constants,
                    &mut call_env,
                    cx.depth,
                    cx.cost,
                    cx.trace,
                )
                .and_then(reject_sstring)
                .and_then(|r| check_closure_result(&body, r, cx.ctx))?;
                // The reference unboxes each invoked predicate result as Boolean.
                // Empty collections never invoke the callback or perform this cast.
                // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/transformers.scala#L123-L127
                match keep {
                    Value::Bool(true) => result.push(item),
                    Value::Bool(false) => {}
                    other => {
                        return Err(EvalError::TypeError {
                            expected: "Bool from Filter predicate",
                            got: format!("{other:?}"),
                        })
                    }
                }
            }
            let kept =
                values_to_collection(coll_kind, result, elem_type).map(|v| keep_class.apply(v))?;
            super::method_call::rebuilt_pairs(declared.as_ref(), kept, cx.ctx)
        }
        _ => Err(EvalError::TypeError {
            expected: "Func for Filter",
            got: format!("{pred:?}"),
        }),
    }
}

// 0xB0 Fold(collection, zero, op) — left fold
pub(in crate::evaluator) fn eval_fold(
    coll_expr: &Expr,
    zero_expr: &Expr,
    op_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let coll = cx.eval_expr(coll_expr)?;
    let n = collection_len(&coll, cx.ctx);
    let mut acc = cx.eval_expr(zero_expr).and_then(reject_sstring)?;
    // Value.checkType(zero, zeroV) (transformers.scala:227).
    crate::evaluator::static_types::check_node(zero_expr, &acc, cx.ctx.is_v3_ergo_tree())?;
    let op = cx.eval_expr(op_expr)?;
    add_cost_per_item(cx.cost, 0xB0, n as u32)?;
    let (_coll_kind, items) = collection_to_values(coll, cx.ctx)?;
    match op {
        Value::Func {
            captured_env,
            params,
            param_types,
            body,
        } => {
            // One environment for every call: the body never mutates it and
            // each call rebinds the parameter, so the captured values are
            // not copied per element.
            let mut call_env = (*captured_env).clone();
            for item in items {
                // Scala closure invocation: Value.checkType runs before
                // the AddToEnvironment charge (see check_closure_param_types).
                // Fold's closure takes the (acc, item) pair.
                let arg = Value::Tuple(vec![acc, item]);
                check_closure_arg(&param_types, &arg, cx.ctx)?;
                cx.cost.add(JitCost::from_jit(5))?;
                #[cfg(feature = "cost-trace")]
                crate::cost_trace::record("AddToEnv", 5, cx.cost.total().value());
                // Fold function takes (acc, item) as a tuple via params
                if params.len() >= 2 {
                    let Value::Tuple(mut pair) = arg else {
                        unreachable!()
                    };
                    let item = pair.pop().unwrap_or(Value::Unit);
                    let acc = pair.pop().unwrap_or(Value::Unit);
                    call_env.insert(params[0], acc);
                    call_env.insert(params[1], item);
                } else if params.len() == 1 {
                    // Single param: receives (acc, item) as tuple
                    call_env.insert(params[0], arg);
                }
                acc = eval_expr(
                    &body,
                    cx.ctx,
                    cx.constants,
                    &mut call_env,
                    cx.depth,
                    cx.cost,
                    cx.trace,
                )
                .and_then(reject_sstring)
                .and_then(|r| check_closure_result(&body, r, cx.ctx))?;
            }
            Ok(acc)
        }
        _ => Err(EvalError::TypeError {
            expected: "Func for Fold",
            got: format!("{op:?}"),
        }),
    }
}

// 0xAD MapCollection(collection, mapper)
// Output type is inferred from mapper results, not the input collection.
pub(in crate::evaluator) fn eval_map_collection(
    coll_expr: &Expr,
    mapper_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let coll = cx.eval_expr(coll_expr)?;
    let n = collection_len(&coll, cx.ctx);
    let mapper = cx.eval_expr(mapper_expr)?;
    add_cost_per_item(cx.cost, 0xAD, n as u32)?;
    map_values(coll, mapper, cx)
}

/// Map an evaluated collection and closure after the caller's scheduled charge.
pub(in crate::evaluator) fn map_values(
    coll: Value,
    mapper: Value,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    // PairOfCols.map (CollsOverArrays.scala:317) returns CollOverArray,
    // whereas CollOverArray.map uses builder.fromArray, which unzips pairs.
    // Pairs already held in one array are a CollOverArray: mapping them
    // rebuilds through fromArray like any other.
    let maps_pair_columns = matches!(coll_elem_type(&coll),
        Some(SigmaType::STuple(ref types)) if types.len() == 2)
        && !matches!(&coll, Value::CollLegacyPair(_, _, None))
        && !matches!(&coll, Value::CollGeneric(items, _) if items.is_one_array());
    let (_input_kind, items) = collection_to_values(coll, cx.ctx)?;
    match mapper {
        Value::Func {
            captured_env,
            params,
            param_types,
            body,
        } => {
            let mut result = Vec::new();
            // One environment for every call: the body never mutates it and
            // each call rebinds the parameter, so the captured values are
            // not copied per element.
            let mut call_env = (*captured_env).clone();
            for item in items {
                // Scala closure invocation: Value.checkType runs before
                // the AddToEnvironment charge (see check_closure_param_types).
                check_closure_arg(&param_types, &item, cx.ctx)?;
                cx.cost.add(JitCost::from_jit(5))?;
                #[cfg(feature = "cost-trace")]
                crate::cost_trace::record("AddToEnv", 5, cx.cost.total().value());
                if let Some(param_id) = params.first() {
                    call_env.insert(*param_id, item);
                }
                result.push(
                    eval_expr(
                        &body,
                        cx.ctx,
                        cx.constants,
                        &mut call_env,
                        cx.depth,
                        cx.cost,
                        cx.trace,
                    )
                    .and_then(reject_sstring)
                    .and_then(|r| check_closure_result(&body, r, cx.ctx))?,
                );
            }
            // Build type bindings for type inference: captured env + param types
            let mut param_bindings = std::collections::HashMap::new();
            // Captured closure values → derive types from runtime values
            for (id, val) in captured_env.iter() {
                if let Some(t) = value_to_sigma_type(val) {
                    param_bindings.insert(*id, t);
                }
            }
            // Explicit parameter types override captured bindings
            for (id, tpe) in &param_types {
                if let Some(t) = tpe {
                    param_bindings.insert(*id, t.clone());
                }
            }
            let result = infer_collection(result, &body, &param_bindings, cx.constants)?;
            // The reference's result has the mapper's declared item type
            // (`MapCollection.tpe`, transformers.scala:43), whatever the
            // items turned out to be; an array of objects takes them all.
            let result = match (result, crate::evaluator::static_types::node_type(&body)) {
                (Value::CollGeneric(items, _), Some(declared))
                    if crate::evaluator::helpers::is_exact_type(&declared) =>
                {
                    Value::CollGeneric(items, Box::new(declared))
                }
                (other, _) => other,
            };
            // Only PairOfCols.map leaves a Tuple2 array for pre-JIT append.
            if (cx.ctx.activated_script_version as i8) < 2 && maps_pair_columns {
                if let Value::CollGeneric(items, elem_type) = result {
                    if matches!(elem_type.as_ref(), SigmaType::STuple(ts) if ts.len() == 2) {
                        return Ok(Value::CollLegacyPair(items, elem_type, None));
                    }
                    return Ok(Value::CollGeneric(items, elem_type));
                }
            }
            // `map` builds its result at an abstract element type: a
            // primitive result is not a specialised collection, and the pairs
            // of a two-column receiver land in one array.
            Ok(match result.into_generic_array() {
                Value::CollGeneric(items, elem_type) if maps_pair_columns => {
                    let one_array = Value::CollGeneric(items.in_one_array(), elem_type);
                    // The array is built at the mapper's declared result type
                    // (`MapCollection.tpe`, transformers.scala:43).
                    match crate::evaluator::static_types::node_type(&body) {
                        Some(declared) => {
                            super::method_call::with_declared_pair(one_array, &declared)
                        }
                        None => one_array,
                    }
                }
                other => other,
            })
        }
        _ => Err(EvalError::TypeError {
            expected: "Func for MapCollection",
            got: format!("{mapper:?}"),
        }),
    }
}

// 0xAE Exists(collection, predicate)
pub(in crate::evaluator) fn eval_exists(
    coll_expr: &Expr,
    pred_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let coll = cx.eval_expr(coll_expr)?;
    let n = collection_len(&coll, cx.ctx);
    let pred = cx.eval_expr(pred_expr)?;
    add_cost_per_item(cx.cost, 0xAE, n as u32)?;
    let (_coll_kind, items) = collection_to_values(coll, cx.ctx)?;
    match pred {
        Value::Func {
            captured_env,
            params,
            param_types,
            body,
        } => {
            // One environment for every call: the body never mutates it and
            // each call rebinds the parameter, so the captured values are
            // not copied per element.
            let mut call_env = (*captured_env).clone();
            for item in items {
                // Scala closure invocation: Value.checkType runs before
                // the AddToEnvironment charge (see check_closure_param_types).
                check_closure_arg(&param_types, &item, cx.ctx)?;
                cx.cost.add(JitCost::from_jit(5))?;
                #[cfg(feature = "cost-trace")]
                crate::cost_trace::record("AddToEnv", 5, cx.cost.total().value());
                if let Some(param_id) = params.first() {
                    call_env.insert(*param_id, item);
                }
                let result = eval_expr(
                    &body,
                    cx.ctx,
                    cx.constants,
                    &mut call_env,
                    cx.depth,
                    cx.cost,
                    cx.trace,
                )
                .and_then(reject_sstring)
                .and_then(|r| check_closure_result(&body, r, cx.ctx))?;
                // Deliberately match the reference's Boolean unboxing failure
                // instead of treating a non-Boolean result as false.
                // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/transformers.scala#L160-L164
                match result {
                    Value::Bool(true) => return Ok(Value::Bool(true)),
                    Value::Bool(false) => {}
                    other => {
                        return Err(EvalError::TypeError {
                            expected: "Bool from Exists predicate",
                            got: format!("{other:?}"),
                        })
                    }
                }
            }
            Ok(Value::Bool(false))
        }
        _ => Err(EvalError::TypeError {
            expected: "Func for Exists",
            got: format!("{pred:?}"),
        }),
    }
}

// 0xB3 Append(left, right) — concatenate two collections
pub(in crate::evaluator) fn eval_append(
    left_expr: &Expr,
    right_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let left = cx.eval_expr(left_expr)?;
    let right = cx.eval_expr(right_expr)?;
    // Both operands are read as collections before the charge
    // (`inputV.length + col2V.length`), so a pair or any other value that is
    // not a collection at run time fails here, the receiver first.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/transformers.scala#L63-L68
    for operand in [&left, &right] {
        if !super::super::helpers::is_coll_value(operand) {
            return Err(EvalError::TypeError {
                expected: "a collection for append",
                got: format!("{operand:?}"),
            });
        }
    }
    let total = collection_len(&left, cx.ctx) + collection_len(&right, cx.ctx);
    add_cost_per_item(cx.cost, 0xB3, total as u32)?;
    // A non-empty receiver builds the result in its own class.
    let class =
        (collection_len(&left, cx.ctx) > 0).then(|| super::super::helpers::receiver_class(&left));
    // Non-empty one-array pairs rebuild the whole result at their declared
    // pair type; two columns unzip one-array pairs appended to them at the
    // appended pairs' (CollsOverArrays.scala:48-57, :379-382).
    let left_declared = match collection_len(&left, cx.ctx) {
        0 => None,
        _ => super::method_call::one_array_declared_pair(&left),
    };
    if super::method_call::one_array_declared_pair(&left).is_none() && is_pair_columns(&left) {
        if let Some(right_declared) = super::method_call::one_array_declared_pair(&right) {
            super::method_call::check_rebuilt_pairs(&right_declared, &right, cx.ctx)?;
        }
    }
    let appended = append_values(left, right, cx).map(|v| match &class {
        Some(class) => class.apply(v),
        None => v,
    })?;
    super::method_call::rebuilt_pairs(left_declared.as_ref(), appended, cx.ctx)
}

/// Whether `value` is pairs the reference holds in two columns (`PairOfCols`).
fn is_pair_columns(value: &Value) -> bool {
    matches!(value, Value::CollGeneric(items, elem)
        if !items.is_one_array() && matches!(elem.as_ref(), SigmaType::STuple(ts) if ts.len() == 2))
}

/// Append's single charge covers the recursive PairOfCols column appends.
fn append_values(left: Value, right: Value, cx: &EvalCtx<'_>) -> Result<Value, EvalError> {
    let elem_type = coll_elem_type(&left).unwrap_or(SigmaType::SAny);
    // CollsOverArrays.scala:50,184: VersionContext.current.isJitActivated
    // (activation >= 2) fixes Tuple2 array concatenation and truncates zip sides.
    if (cx.ctx.activated_script_version as i8) < 2 {
        if let Value::CollLegacyPair(items, _, None) = &left {
            if !items.is_empty() {
                return Err(EvalError::TypeError {
                    expected: "Tuple2 array for pre-JIT append",
                    got: "Object array".into(),
                });
            }
            return Ok(right);
        }
        if matches!(&elem_type, SigmaType::STuple(ts) if ts.len() == 2) {
            let (left_a, left_b) = pair_columns(left, cx)?;
            let (right_a, right_b) = pair_columns(right, cx)?;
            let a = append_values(left_a, right_a, cx)?;
            let b = append_values(left_b, right_b, cx)?;
            return super::super::helpers::legacy_pair(a, b, cx.ctx);
        }
    }
    // CollOverArray.append returns the argument for an empty receiver;
    // otherwise the concatenation is limited to MaxArrayLength items.
    let left_len = collection_len(&left, cx.ctx);
    if left_len > 0 {
        super::super::helpers::check_array_length(left_len + collection_len(&right, cx.ctx))?;
    }
    // A non-pair tuple is a `Coll[Any]` backed by an object array.
    // `safeConcatArrays_v5` allocates the receiver's array class and
    // `System.arraycopy`s both sides into it, which refuses to mix a primitive
    // array with an object array; an empty receiver returns the argument.
    let is_tuple = |v: &Value| matches!(v, Value::Tuple(items) if super::super::helpers::tuple_is_runtime_coll(items));
    if is_tuple(&left) || is_tuple(&right) {
        if left_len == 0 {
            return Ok(right);
        }
        if super::super::helpers::tuple_array_class_mismatch(&left, &right)
            || !(is_tuple(&left)
                || matches!(&left, Value::CollGeneric(_, t) if **t == SigmaType::SAny))
        {
            return Err(EvalError::TypeError {
                expected: "arrays of the same class for append",
                got: format!("{left:?} ++ {right:?}"),
            });
        }
        let (_, mut items) = collection_to_values(left, cx.ctx)?;
        let (_, tail) = collection_to_values(right, cx.ctx)?;
        items.extend(tail);
        return Ok(Value::CollGeneric(items.into(), Box::new(SigmaType::SAny)));
    }
    // An empty receiver returns the argument as it is. One held as two
    // columns unzips the argument first, which reads a non-empty argument's
    // items as pairs.
    if left_len == 0 {
        use super::super::helpers::{coll_fits_strict, strict_class, StrictClass};
        if strict_class(&left) == Some(StrictClass::Pair)
            && collection_len(&right, cx.ctx) > 0
            && !coll_fits_strict(StrictClass::Pair, &right, false)
        {
            return Err(EvalError::TypeError {
                expected: "a collection of pairs for append",
                got: format!("{right:?}"),
            });
        }
        return Ok(right);
    }
    // The receiver copies both sides into an array of its own class.
    if left_len > 0 {
        let right_empty = collection_len(&right, cx.ctx) == 0;
        if !super::super::helpers::append_classes_fit(&left, &right, right_empty) {
            return Err(EvalError::TypeError {
                expected: "arrays of the same class for append",
                got: format!("{left:?} ++ {right:?}"),
            });
        }
    }
    // Same-kind primitive carriers concatenate in place (no per-element
    // conversion); everything else takes the unpacking path.
    let (left, right) = match (left, right) {
        (Value::CollBytes(mut a), Value::CollBytes(b)) => {
            a.extend_from_slice(&b);
            return Ok(Value::CollBytes(a));
        }
        (Value::CollShort(mut a), Value::CollShort(b)) => {
            a.extend_from_slice(&b);
            return Ok(Value::CollShort(a));
        }
        (Value::CollInt(mut a), Value::CollInt(b)) => {
            a.extend_from_slice(&b);
            return Ok(Value::CollInt(a));
        }
        (Value::CollLong(mut a), Value::CollLong(b)) => {
            a.extend_from_slice(&b);
            return Ok(Value::CollLong(a));
        }
        (Value::CollBool(mut a), Value::CollBool(b)) => {
            a.extend_from_slice(&b);
            return Ok(Value::CollBool(a));
        }
        pair => pair,
    };
    let (kind, mut items) = collection_to_values(left, cx.ctx)?;
    let (_, tail) = collection_to_values(right, cx.ctx)?;
    items.extend(tail);
    values_to_collection(kind, items, elem_type)
}

fn pair_columns(value: Value, cx: &EvalCtx<'_>) -> Result<(Value, Value), EvalError> {
    if let Value::CollLegacyPair(_, _, Some(columns)) = value {
        return Ok(*columns);
    }
    let Some(SigmaType::STuple(types)) = coll_elem_type(&value) else {
        return Err(EvalError::TypeError {
            expected: "pair collection for append",
            got: format!("{value:?}"),
        });
    };
    if types.len() != 2 {
        return Err(EvalError::TypeError {
            expected: "pair collection for append",
            got: format!("tuple arity {}", types.len()),
        });
    }
    let (_, items) = collection_to_values(value, cx.ctx)?;
    let mut a = Vec::with_capacity(items.len());
    let mut b = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::Tuple(mut pair) if pair.len() == 2 => {
                b.push(pair.pop().expect("pair has two elements"));
                a.push(pair.pop().expect("pair has two elements"));
            }
            other => {
                return Err(EvalError::TypeError {
                    expected: "pair for append",
                    got: format!("{other:?}"),
                })
            }
        }
    }
    let kind_a = super::super::helpers::sigma_type_to_coll_kind(&types[0])
        .unwrap_or(super::super::helpers::CollKind::Tuple);
    let kind_b = super::super::helpers::sigma_type_to_coll_kind(&types[1])
        .unwrap_or(super::super::helpers::CollKind::Tuple);
    Ok((
        values_to_collection(kind_a, a, types[0].clone())?,
        values_to_collection(kind_b, b, types[1].clone())?,
    ))
}

// 0xB4 Slice(collection, from, until)
//
// Negative bounds clamp to 0 — Scala parity. `transformers.scala::Slice.eval`
// delegates to `inputV.slice(fromV, untilV)`, which Scala's `Array.slice`
// implements as `lo = math.max(from, 0); hi = math.min(math.max(until, 0),
// xs.length); if (hi > lo) copyOfRange(xs, lo, hi) else new Array[A](0)`.
// No throw on negative; `until < from` returns empty. Mirror with
// `v.max(0) as usize` below plus the `if from <= until` branch.
pub(in crate::evaluator) fn eval_slice(
    coll_expr: &Expr,
    from_expr: &Expr,
    until_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let coll = cx.eval_expr(coll_expr)?;
    let from = match cx.eval_expr(from_expr)? {
        Value::Int(v) => v,
        other => {
            return Err(EvalError::TypeError {
                expected: "Int for Slice from",
                got: format!("{other:?}"),
            })
        }
    };
    let until = match cx.eval_expr(until_expr)? {
        Value::Int(v) => v,
        other => {
            return Err(EvalError::TypeError {
                expected: "Int for Slice until",
                got: format!("{other:?}"),
            })
        }
    };
    // One-array pairs rebuild at their declared pair type
    // (CollsOverArrays.scala:40).
    let declared = super::method_call::one_array_declared_pair(&coll);
    // Primitive carriers are sliced in place (the reference slices its array).
    if let Some(sliced) =
        super::super::helpers::fast_slice(&coll, from.max(0) as usize, until.max(0) as usize)
    {
        let cost_n = until.wrapping_sub(from).max(0) as u32;
        add_cost_per_item(cx.cost, 0xB4, cost_n)?;
        return super::method_call::rebuilt_pairs(declared.as_ref(), sliced, cx.ctx);
    }
    let elem_type = coll_elem_type(&coll).unwrap_or(SigmaType::SAny);
    let (kind, items) = collection_to_values(coll, cx.ctx)?;
    let len = items.len();
    // Deliberately match JVM Int overflow on the raw operands for consensus;
    // collection bounds are clamped only after calculating the charged length.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/transformers.scala#L94-L102
    let cost_n = until.wrapping_sub(from).max(0) as u32;
    add_cost_per_item(cx.cost, 0xB4, cost_n)?;
    let from = from.max(0) as usize;
    let until = until.max(0) as usize;
    let from_clamped = from.min(len);
    let until_clamped = until.min(len);
    let sliced: Vec<Value> = if from_clamped <= until_clamped {
        items
            .into_iter()
            .skip(from_clamped)
            .take(until_clamped - from_clamped)
            .collect()
    } else {
        Vec::new()
    };
    let sliced = values_to_collection(kind, sliced, elem_type)?;
    super::method_call::rebuilt_pairs(declared.as_ref(), sliced, cx.ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evaluator::types::{Env, ReductionContext};
    use ergo_primitives::cost::CostAccumulator;
    use ergo_ser::opcode::{IrNode, Payload};

    // ----- error paths -----

    #[test]
    fn append_empty_non_pair_right_pre_jit_returns_type_error() {
        for arity in [0, 1, 3] {
            let collection = |arity| {
                Expr::Op(IrNode {
                    opcode: 0x83,
                    payload: Payload::ConcreteCollection {
                        elem_type: SigmaType::STuple(vec![SigmaType::SInt; arity]),
                        items: vec![],
                    },
                })
            };
            let ctx = ReductionContext {
                activated_script_version: 1,
                ..ReductionContext::minimal(500_000, 0)
            };
            let mut cost = CostAccumulator::recording_only();
            let mut env = Env::new();
            let mut depth = 0;
            let mut trace = None;
            let mut cx = EvalCtx {
                ctx: &ctx,
                constants: &[],
                env: &mut env,
                depth: &mut depth,
                cost: &mut cost,
                trace: &mut trace,
            };
            assert!(matches!(
                eval_append(&collection(2), &collection(arity), &mut cx),
                Err(EvalError::TypeError { .. })
            ));
        }
    }
}
