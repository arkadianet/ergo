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
use ergo_ser::opcode::{Expr, IrNode, Payload};
use ergo_ser::sigma_type::SigmaType;

use super::super::cost::{add_cost, add_cost_per_item, collection_len};
use super::super::dispatch::eval_expr;
use super::super::eval_ctx::EvalCtx;
use super::super::helpers::{
    check_pair_depth, coll_elem_type, collect_native, collection_to_values, concat_pairs,
    first_misfit, infer_collection, list_of, new_list, sigma_type_to_coll_kind, take_pairs,
    values_to_collection, ArrayUse, CollKind, Elements, FuncVars, FILTER_RESERVE,
};
use super::super::types::{BoxSource, CollItems, Env, EvalError, Items, Value};
use super::binding::{check_closure_arg, check_func_value};
use super::method_call::Rebuild;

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
                Ok(Value::Tuple(
                    vec![
                        Value::CollBytes(token_id.to_vec().into()),
                        Value::Long(*amount as i64),
                    ]
                    .into(),
                ))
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
                Ok(items.item(idx).expect("an index below the length"))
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
                Ok(Value::Header(headers[idx].clone()))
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

/// A function consumed by this operation. A literal's body stays in the
/// evaluated tree, with its node types already recorded. Only a function
/// passed around as a value needs a separate, owned copy of its body.
pub(super) enum Callback<'a> {
    Literal {
        captured: Env,
        args: &'a [(u32, Option<SigmaType>)],
        body: &'a Expr,
    },
    Evaluated(Value),
}

impl<'a> Callback<'a> {
    pub(super) fn eval(expr: &'a Expr, cx: &mut EvalCtx<'_>) -> Result<Self, EvalError> {
        if cx.can_inline() {
            if let Expr::Op(IrNode {
                opcode: 0xD9,
                payload: Payload::FuncValue { args, body },
            }) = expr
            {
                cx.inline_op(|cx| check_func_value(args, cx.cost))?;
                return Ok(Self::Literal {
                    captured: cx.env.clone(),
                    args,
                    body,
                });
            }
        }
        cx.eval_expr(expr).map(Self::Evaluated)
    }

    // Check the operand's class only after the per-item charge and receiver
    // checks, just as for a function obtained by evaluating an expression.
    fn prepare(&self, expected: &'static str) -> Result<Call<'_>, EvalError> {
        let (captured, params, ids, body) = match self {
            Self::Literal {
                captured,
                args,
                body,
            } => (captured, *args, std::slice::from_ref(&args[0].0), *body),
            Self::Evaluated(Value::Func(f)) => {
                (&f.captured_env, &*f.param_types, &*f.params, &*f.body)
            }
            Self::Evaluated(other) => {
                return Err(EvalError::TypeError {
                    expected,
                    got: format!("{other:?}"),
                })
            }
        };
        Ok(Call {
            body,
            result_type: crate::evaluator::static_types::node_type(body),
            vars: FuncVars { captured, params },
            ids,
            env: captured.clone(),
            calls: 0,
        })
    }
}

/// One environment for the whole loop. Rebinding the parameter leaves
/// captures of earlier invocations intact through Env's copy-on-write.
struct Call<'a> {
    body: &'a Expr,
    result_type: Option<SigmaType>,
    vars: FuncVars<'a>,
    ids: &'a [u32],
    env: Env,
    calls: usize,
}

impl Call<'_> {
    #[inline]
    fn invoke(&mut self, arg: Value, cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
        self.check_arg(&arg, cx)?;
        if let Some(id) = self.ids.first() {
            self.env.insert(*id, arg);
        }
        self.eval_body(cx)
    }

    // Value.checkType on the argument precedes AddToEnvironment.
    #[inline]
    fn check_arg(&self, arg: &Value, cx: &mut EvalCtx<'_>) -> Result<(), EvalError> {
        check_closure_arg(self.vars.params, arg, cx.ctx)?;
        cx.cost.add(JitCost::from_jit(5))?;
        #[cfg(feature = "cost-trace")]
        crate::cost_trace::record("AddToEnv", 5, cx.cost.total().value());
        Ok(())
    }

    fn eval_body(&mut self, cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
        self.calls += 1;
        if self.calls == 2 {
            crate::evaluator::static_types::repeated_call();
        }
        let result = eval_expr(
            self.body,
            cx.ctx,
            cx.constants,
            &mut self.env,
            cx.depth,
            cx.cost,
            cx.trace,
        )
        .and_then(reject_sstring)?;
        // The body's static type is the same on every invocation.
        if let Some(tpe) = &self.result_type {
            super::super::helpers::check_value_type(tpe, &result, cx.ctx.is_v3_ergo_tree())?;
        }
        Ok(result)
    }
}

// 0xAF ForAll(collection, predicate)
pub(in crate::evaluator) fn eval_forall(
    coll_expr: &Expr,
    pred_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    eval_quantifier(coll_expr, pred_expr, true, cx)
}

// 0xAE Exists(collection, predicate)
pub(in crate::evaluator) fn eval_exists(
    coll_expr: &Expr,
    pred_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    eval_quantifier(coll_expr, pred_expr, false, cx)
}

fn eval_quantifier(
    coll_expr: &Expr,
    pred_expr: &Expr,
    forall: bool,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let coll = cx.eval_expr(coll_expr)?;
    let n = collection_len(&coll, cx.ctx);
    let pred = Callback::eval(pred_expr, cx)?;
    let (opcode, expected, result_type) = if forall {
        (0xAF, "Func for ForAll", "Bool from ForAll predicate")
    } else {
        (0xAE, "Func for Exists", "Bool from Exists predicate")
    };
    add_cost_per_item(cx.cost, opcode, n as u32)?;
    let (_, items) = Elements::of(coll, cx.ctx)?;
    let mut call = pred.prepare(expected)?;
    for item in items {
        // Unbox only predicates actually invoked, stopping at the first
        // false for ForAll or the first true for Exists.
        match call.invoke(item, cx)? {
            Value::Bool(b) if b != forall => return Ok(Value::Bool(b)),
            Value::Bool(_) => {}
            other => {
                return Err(EvalError::TypeError {
                    expected: result_type,
                    got: format!("{other:?}"),
                })
            }
        }
    }
    Ok(Value::Bool(forall))
}

// 0xB5 Filter(collection, predicate)
pub(in crate::evaluator) fn eval_filter(
    coll_expr: &Expr,
    pred_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let coll = cx.eval_expr(coll_expr)?;
    let n = collection_len(&coll, cx.ctx);
    let pred = Callback::eval(pred_expr, cx)?;
    add_cost_per_item(cx.cost, 0xB5, n as u32)?;
    // Filter preserves the input's element type; capture before
    // `collection_to_values` consumes the carrier so the rebuild
    // step can re-tag the `CollGeneric` fallback with the right T.
    let elem_type = coll_elem_type(&coll).unwrap_or(SigmaType::SAny);
    // Filter builds its result in the receiver's class.
    let keep_class = super::super::helpers::receiver_class(&coll);
    // One-array pairs rebuild at their declared pair type
    // (CollsOverArrays.scala:36).
    let rebuild = Rebuild::of(&coll);
    // Items of a list, and pairs held in columns, are kept by their rows.
    let columns = list_of(&coll, cx.ctx).map(|items| {
        let empty = new_list(&coll, CollItems::new(Vec::new()), elem_type.clone().into());
        (items, empty)
    });
    let (coll_kind, items) = Elements::of(coll, cx.ctx)?;
    let mut call = pred.prepare("Func for Filter")?;
    // Only invoked predicates are unboxed. Empty collections never perform
    // this cast (transformers.scala:123-127).
    let mut keep = |item| match call.invoke(item, cx)? {
        Value::Bool(b) => Ok(b),
        other => Err(EvalError::TypeError {
            expected: "Bool from Filter predicate",
            got: format!("{other:?}"),
        }),
    };
    let kept = if let Some((source, like)) = columns {
        let mut rows = Vec::new();
        for (row, item) in items.enumerate() {
            if keep(item)? {
                if rows.is_empty() {
                    rows.reserve((n - row).min(FILTER_RESERVE));
                }
                rows.push(row as u32);
            }
        }
        let kept = take_pairs(&source, &rows).unwrap_or_else(|| {
            rows.iter()
                .filter_map(|i| source.item(*i as usize))
                .collect()
        });
        new_list(&like, kept, elem_type.into())
    } else {
        let filtered = items.filter_map(|item| {
            keep(item.clone())
                .map(|yes| yes.then_some(item))
                .transpose()
        });
        let kept = match coll_kind {
            CollKind::Box | CollKind::Tuple | CollKind::Token => {
                values_to_collection(coll_kind, filtered.collect::<Result<_, _>>()?, elem_type)?
            }
            kind => collect_native(kind, filtered)?,
        };
        keep_class.apply(kept)
    };
    rebuild.finish(kept, cx.ctx)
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
    let op = Callback::eval(op_expr, cx)?;
    add_cost_per_item(cx.cost, 0xB0, n as u32)?;
    let (_coll_kind, items) = Elements::of(coll, cx.ctx)?;
    let mut call = op.prepare("Func for Fold")?;
    for (index, item) in items.enumerate() {
        // A unary fold rebinds its argument on every call. It may have
        // escaped into the accumulator or a closure, so reuse it only if
        // this binding is its last owner.
        let previous = match call.ids {
            [id] if index != 0 => call.env.remove(id),
            _ => None,
        };
        let pair = match previous {
            Some(Value::Tuple(pair)) => pair.replace_pair(acc, item),
            _ => Items::pair(acc, item),
        };
        acc = if let [first, second, ..] = call.ids {
            // A prebuilt function can bind the two fields separately.
            let arg = Value::Tuple(pair);
            call.check_arg(&arg, cx)?;
            let Value::Tuple(pair) = arg else {
                unreachable!()
            };
            call.env.insert(*first, pair[0].clone());
            call.env.insert(*second, pair[1].clone());
            drop(pair);
            call.eval_body(cx)?
        } else {
            call.invoke(Value::Tuple(pair), cx)?
        };
    }
    Ok(acc)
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
    let mapper = Callback::eval(mapper_expr, cx)?;
    add_cost_per_item(cx.cost, 0xAD, n as u32)?;
    // The node is typed by its mapper, rebuilt with it.
    let declared = match crate::evaluator::static_types::node_type(mapper_expr) {
        Some(SigmaType::SFunc { t_range, .. }) => Some(t_range),
        _ => None,
    };
    map_values(coll, mapper, declared, cx)
}

/// Map an evaluated collection and closure after the caller's scheduled charge.
/// `declared` is the item type of the call's static type, which selects the
/// class of the result.
pub(super) fn map_values(
    coll: Value,
    mapper: Callback<'_>,
    declared: Option<ergo_ser::sigma_type::TypeRef>,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    // PairOfCols.map (CollsOverArrays.scala:317) returns CollOverArray,
    // whereas CollOverArray.map uses builder.fromArray, which unzips pairs.
    // Pairs already held in one array are a CollOverArray: mapping them
    // rebuilds through fromArray like any other.
    let maps_pair_columns = matches!(coll_elem_type(&coll),
        Some(SigmaType::STuple(ref types)) if types.len() == 2)
        && !matches!(&coll, Value::CollLegacyPair(_, _, None) | Value::Tokens(_))
        && !matches!(&coll, Value::CollGeneric(items, _) if items.is_one_array());
    let (_input_kind, items) = Elements::of(coll, cx.ctx)?;
    let mut call = mapper.prepare("Func for MapCollection")?;
    // A primitive body type is checked on every return, so there is no
    // possibility of a later class mismatch. For other types keep the
    // reference's inference and error order, including empty maps.
    let kind = call.result_type.as_ref().and_then(sigma_type_to_coll_kind);
    let mapped = items.map(|item| call.invoke(item, cx));
    let result = match kind {
        Some(
            kind @ (CollKind::Byte
            | CollKind::Short
            | CollKind::Int
            | CollKind::Long
            | CollKind::Bool
            | CollKind::SigmaProp),
        ) => collect_native(kind, mapped)?,
        _ => {
            let result = mapped.collect::<Result<_, _>>()?;
            infer_collection(result, call.body, &call.vars, cx.constants)?
        }
    };
    // The reference's result has the mapper's declared item type
    // (`MapCollection.tpe`, transformers.scala:43), whatever the
    // items turned out to be; an array of objects takes them all.
    let result = match (result, call.result_type.clone()) {
        (Value::CollGeneric(items, _), Some(declared))
            if crate::evaluator::helpers::is_exact_type(&declared) =>
        {
            Value::CollGeneric(items, declared.into())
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
    let result = match result.into_generic_array() {
        Value::CollGeneric(items, elem_type) if maps_pair_columns => {
            let one_array = Value::CollGeneric(items.in_one_array(), elem_type);
            // The array is built at the mapper's declared result type
            // (`MapCollection.tpe`, transformers.scala:43).
            match &call.result_type {
                Some(declared) => super::method_call::with_declared_pair(one_array, declared),
                None => one_array,
            }
        }
        other => other,
    };
    let result = match declared {
        Some(item) => super::method_call::with_item_type(item, result, maps_pair_columns, cx.ctx)?,
        None => result,
    };
    check_pair_depth(&result)?;
    Ok(result)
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
    let mut rebuild = match collection_len(&left, cx.ctx) {
        0 => Rebuild::not(),
        _ => Rebuild::of(&left),
    };
    rebuild.with_items_of(&right);
    if is_pair_columns(&left) {
        if let Some(right_declared) = super::method_call::one_array_declared_pair(&right) {
            super::method_call::check_rebuilt_pairs(&right_declared, &right, cx.ctx)?;
        }
    }
    let appended = append_values(left, right, cx).map(|v| match &class {
        Some(class) => class.apply(v),
        None => v,
    })?;
    rebuild.finish(appended, cx.ctx)
}

/// Whether `value` is pairs the reference holds in two columns (`PairOfCols`).
fn is_pair_columns(value: &Value) -> bool {
    matches!(value, Value::CollGeneric(items, elem)
        if !items.is_one_array() && matches!(elem.as_ref(), SigmaType::STuple(ts) if ts.len() == 2))
}

/// Append's single charge covers the recursive PairOfCols column appends.
fn append_values(left: Value, right: Value, cx: &EvalCtx<'_>) -> Result<Value, EvalError> {
    let copied = collection_len(&left, cx.ctx) + collection_len(&right, cx.ctx);
    crate::policy::spend(copied as u64 / 16)?;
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
        return Ok(Value::CollGeneric(items.into(), SigmaType::SAny.into()));
    }
    // `append` of the reference's collection classes.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/core/shared/src/main/scala/sigma/data/CollsOverArrays.scala#L245-L258
    let how = ArrayUse::Append {
        receiver_empty: left_len == 0,
        arg_empty: collection_len(&right, cx.ctx) == 0,
    };
    if first_misfit(&left, &right, how).is_some() {
        return Err(EvalError::TypeError {
            expected: "arrays of the same class for append",
            got: format!("{left:?} ++ {right:?}"),
        });
    }
    if left_len == 0 {
        return Ok(super::method_call::in_columns_throughout(
            right,
            Some(&left),
        ));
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
        (Value::CollSigmaProp(a), Value::CollSigmaProp(b)) => {
            crate::policy::spend(copied as u64)?;
            return Ok(Value::CollSigmaProp([&a[..], &b[..]].concat().into()));
        }
        pair => pair,
    };
    if let (Some(a), Some(b)) = (list_of(&left, cx.ctx), list_of(&right, cx.ctx)) {
        if let Some(appended) = concat_pairs(&[&a, &b]) {
            return Ok(new_list(&left, appended, elem_type.into()));
        }
    }
    let (kind, mut items) = collection_to_values(left, cx.ctx)?;
    let (_, tail) = collection_to_values(right, cx.ctx)?;
    items.extend(tail);
    values_to_collection(kind, items, elem_type)
}

fn pair_columns(value: Value, cx: &EvalCtx<'_>) -> Result<(Value, Value), EvalError> {
    if let Value::CollLegacyPair(_, _, Some(columns)) = value {
        return Ok((*columns).clone());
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
            Value::Tuple(pair) if pair.len() == 2 => {
                a.push(pair[0].clone());
                b.push(pair[1].clone());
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
    // The number of items asked for has to fit into an Int; a negative one is
    // charged as none. The bounds are clamped only after the charge.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/data/shared/src/main/scala/sigma/ast/transformers.scala#L94-L104
    let cost_n = until
        .checked_sub(from)
        .ok_or(EvalError::RuntimeException(
            "Slice length does not fit into Int",
        ))?
        .max(0) as u32;
    // One-array pairs rebuild at their declared pair type
    // (CollsOverArrays.scala:40).
    let rebuild = Rebuild::of(&coll);
    // Primitive carriers are sliced in place (the reference slices its array).
    if let Some(sliced) =
        super::super::helpers::fast_slice(&coll, from.max(0) as usize, until.max(0) as usize)
    {
        add_cost_per_item(cx.cost, 0xB4, cost_n)?;
        return rebuild.finish(sliced, cx.ctx);
    }
    let elem_type = coll_elem_type(&coll).unwrap_or(SigmaType::SAny);
    let (kind, items) = collection_to_values(coll, cx.ctx)?;
    let len = items.len();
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
    rebuild.finish(sliced, cx.ctx)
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
                        elem_type: SigmaType::STuple(vec![SigmaType::SInt; arity].into()),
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
            let mut depth = crate::evaluator::EvalDepth::default();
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
