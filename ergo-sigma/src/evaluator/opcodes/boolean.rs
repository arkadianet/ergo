//! Boolean opcodes: BoolToSigmaProp (0xD1), BinOr (0xEC), BinAnd (0xED),
//! LogicalNot (0xEF), AND-collection (0x96).
//!
//! BinOr/BinAnd are short-circuit (`||`/`&&`) — right side evaluates
//! conditionally. Trace push order, labels, and the `trace_val`
//! truncation behavior are byte-preserved against the Scala interpreter.

use ergo_ser::opcode::Expr;
use ergo_ser::sigma_value::SigmaBoolean;

use super::super::cost::{add_cost, add_cost_per_item};
use super::super::dispatch::TraceEntry;
use super::super::eval_ctx::EvalCtx;
use super::super::helpers::trace_val;
use super::super::types::{EvalError, Value};

// 0xD1 BoolToSigmaProp — historical SigmaProp pass-through before JIT.
pub(in crate::evaluator) fn eval_bool_to_sigma_prop(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let val = cx.eval_expr(inner)?;
    add_cost(cx.cost, 0xD1)?;
    if let Some(t) = cx.trace.as_mut() {
        t.push(TraceEntry {
            label: "BoolToSigmaProp".into(),
            value: trace_val(&val),
        });
    }
    match val {
        Value::Bool(b) => {
            // These two immutable propositions are independent of the tree
            // and context. Keep reference counts local to each worker.
            thread_local! {
                static TRIVIAL: [std::sync::Arc<SigmaBoolean>; 2] =
                    [false, true].map(|v| SigmaBoolean::TrivialProp(v).into());
            }
            Ok(Value::SigmaProp(
                TRIVIAL.with(|p| p[usize::from(b)].clone()),
            ))
        }
        // trees.scala:39: VersionContext.current.isJitActivated is activation >= 2.
        Value::SigmaProp(_) if (cx.ctx.activated_script_version as i8) < 2 => Ok(val),
        _ => Err(EvalError::TypeError {
            expected: "Bool",
            got: format!("{val:?}"),
        }),
    }
}

// 0xEC BinOr (lazy ||) — short-circuit
pub(in crate::evaluator) fn eval_bin_or(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let l = cx.eval_expr(left)?;
    // Match the reference's Boolean cast before charging this operation.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/trees.scala#L1246-L1273
    if matches!(l, Value::Bool(_)) {
        add_cost(cx.cost, 0xEC)?;
    }
    match l {
        Value::Bool(true) => {
            if let Some(t) = cx.trace.as_mut() {
                t.push(TraceEntry {
                    label: "BinOr short-circuit".into(),
                    value: "left=true → true".into(),
                });
            }
            Ok(Value::Bool(true))
        }
        Value::Bool(false) => {
            let r = cx.eval_expr(right)?;
            if let Some(t) = cx.trace.as_mut() {
                t.push(TraceEntry {
                    label: "BinOr".into(),
                    value: format!("left=false, right={}", trace_val(&r)),
                });
            }
            // The right operand is cast to Boolean too (ClassCastException).
            match r {
                Value::Bool(_) => Ok(r),
                _ => Err(EvalError::TypeError {
                    expected: "Bool for BinOr right operand",
                    got: format!("{r:?}"),
                }),
            }
        }
        _ => Err(EvalError::TypeError {
            expected: "Bool for BinOr",
            got: format!("{l:?}"),
        }),
    }
}

// 0xED BinAnd (lazy &&) — short-circuit
pub(in crate::evaluator) fn eval_bin_and(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let l = cx.eval_expr(left)?;
    // Match the reference's Boolean cast before charging this operation.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/trees.scala#L1246-L1273
    if matches!(l, Value::Bool(_)) {
        add_cost(cx.cost, 0xED)?;
    }
    match l {
        Value::Bool(false) => {
            if let Some(t) = cx.trace.as_mut() {
                t.push(TraceEntry {
                    label: "BinAnd short-circuit".into(),
                    value: "left=false → false".into(),
                });
            }
            Ok(Value::Bool(false))
        }
        Value::Bool(true) => {
            let r = cx.eval_expr(right)?;
            if let Some(t) = cx.trace.as_mut() {
                t.push(TraceEntry {
                    label: "BinAnd".into(),
                    value: format!("left=true, right={}", trace_val(&r)),
                });
            }
            // The right operand is cast to Boolean too (ClassCastException).
            match r {
                Value::Bool(_) => Ok(r),
                _ => Err(EvalError::TypeError {
                    expected: "Bool for BinAnd right operand",
                    got: format!("{r:?}"),
                }),
            }
        }
        _ => Err(EvalError::TypeError {
            expected: "Bool for BinAnd",
            got: format!("{l:?}"),
        }),
    }
}

// 0xEF LogicalNot
pub(in crate::evaluator) fn eval_logical_not(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    match cx.eval_expr(inner)? {
        Value::Bool(b) => {
            // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/trees.scala#L1381-L1384
            add_cost(cx.cost, 0xEF)?;
            Ok(Value::Bool(!b))
        }
        other => Err(EvalError::TypeError {
            expected: "Bool for LogicalNot",
            got: format!("{other:?}"),
        }),
    }
}

/// Scala `AND.eval` / `OR.eval` over a collection that is not a
/// `Coll[Boolean]` carrier: `while (i < len && res == and) res = item(i)`,
/// each item unboxed to Boolean as it is read. Returns the number of items
/// visited and the result. A value that is not a collection fails the
/// reference's `evalTo[Coll[Boolean]]` cast.
fn reduce_booleans(
    coll: Value,
    cx: &mut EvalCtx<'_>,
    and: bool,
    expected: &'static str,
) -> Result<(usize, bool), EvalError> {
    // Only a value that is not a collection is reported, so only that one is
    // formatted.
    let shown = (!crate::evaluator::helpers::is_coll_value(&coll)).then(|| format!("{coll:?}"));
    let (_, items) =
        crate::evaluator::helpers::collection_to_values(coll, cx.ctx).map_err(|e| {
            EvalError::TypeError {
                expected,
                got: shown.unwrap_or_else(|| format!("{e:?}")),
            }
        })?;
    let mut res = and;
    let mut visited = 0usize;
    for item in &items {
        if res != and {
            break;
        }
        visited += 1;
        match item {
            Value::Bool(b) => res = *b,
            other => {
                return Err(EvalError::TypeError {
                    expected: "Boolean collection item",
                    got: format!("{other:?}"),
                })
            }
        }
    }
    Ok((visited, res))
}

// 0x96 AND on Coll[Boolean] (NOT sigma — boolean reducer over a collection)
pub(in crate::evaluator) fn eval_and_collection(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let val = cx.eval_expr(inner)?;
    match val {
        Value::CollBool(items) => {
            // Scala `AND.eval` (trees.scala:270-283) hands `addSeqCost` the
            // number of items its `while (i < len && res)` loop actually
            // visited — the prefix up to and including the first `false`,
            // not the collection length. Past a 32-item chunk boundary the
            // two differ, and cost is consensus.
            let first_false = items.iter().position(|b| !*b);
            let visited = first_false.map_or(items.len(), |i| i + 1);
            add_cost_per_item(cx.cost, 0x96, visited as u32)?;
            Ok(Value::Bool(first_false.is_none()))
        }
        // Any other collection (including a non-pair tuple, a `Coll[Any]` at
        // run time): the reference casts each item to Boolean only as its
        // loop reads it, so items after the first `false` are never checked.
        other => {
            let (visited, res) = reduce_booleans(other, cx, true, "Coll[Boolean]")?;
            add_cost_per_item(cx.cost, 0x96, visited as u32)?;
            Ok(Value::Bool(res))
        }
    }
}

// 0x97 OR on Coll[Boolean] (NOT sigma — boolean reducer over a collection)
pub(in crate::evaluator) fn eval_or_collection(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let val = cx.eval_expr(inner)?;
    match val {
        Value::CollBool(items) => {
            // Scala `OR.eval` (trees.scala:199-212): `while (i < len && !res)`
            // — items visited up to and including the first `true`. Chunk
            // size is 64, so the divergence surfaces at 65+ items.
            let first_true = items.iter().position(|b| *b);
            let visited = first_true.map_or(items.len(), |i| i + 1);
            add_cost_per_item(cx.cost, 0x97, visited as u32)?;
            Ok(Value::Bool(first_true.is_some()))
        }
        // As AND: items are cast as read, up to and including the first
        // `true`.
        other => {
            let (visited, res) = reduce_booleans(other, cx, false, "Coll[Boolean] for OR")?;
            add_cost_per_item(cx.cost, 0x97, visited as u32)?;
            Ok(Value::Bool(res))
        }
    }
}
