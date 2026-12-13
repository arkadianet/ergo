//! Evaluation entry points and the reduction pipeline, split by concern.
//! `mod.rs` holds the crate-facing reduce/trace API; the exhaustive tree
//! walks, consensus pre-checks, and opcode dispatch live in the submodules
//! and are re-exported here so `crate::evaluator::dispatch::*` (and the
//! `pub use dispatch::*` at `evaluator/mod.rs`) surface the same items.

use ergo_primitives::cost::CostAccumulator;
use ergo_ser::opcode::Expr;
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{SigmaBoolean, SigmaValue};

use crate::evaluator::types::*;

mod ast_walk;
mod eval;
mod pre_checks;

// Re-exports preserving the pre-split `dispatch::*` surface (and, transitively,
// `evaluator::*` via `pub use dispatch::*`). `eval_expr` is the depth-aware
// router the opcode handlers recurse through; `expr_has_deserialize` and
// `pre_reduction_checks` are consumed by `crate::reduce`.
use ast_walk::reads_deserialize_node;
pub(in crate::evaluator) use eval::eval_expr;
pub(crate) use pre_checks::pre_reduction_checks;
pub use pre_checks::validate_group_element;
pub(crate) use pre_checks::validate_recorded_group_elements;

pub fn reduce_expr(
    expr: &Expr,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
) -> Result<SigmaBoolean, EvalError> {
    let mut cost = CostAccumulator::recording_only();
    reduce_expr_with_cost(expr, ctx, constants, &mut cost)
}

/// Evaluate an ErgoTree expression to a SigmaBoolean, accumulating cost.
pub fn reduce_expr_with_cost(
    expr: &Expr,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
    cost: &mut CostAccumulator,
) -> Result<SigmaBoolean, EvalError> {
    reduce_script_with_cost(expr, ctx, constants, cost, None, &Default::default())
}

/// Evaluate a script tree to a SigmaBoolean, accumulating cost, as sigma-state
/// evaluates an `ErgoTree`: with its `hasDeserialize` flag
/// (`tree_has_deserialize`) and the types its read gave its nodes
/// ([`ergo_ser::ergo_tree::ErgoTree::read_types`]).
pub fn reduce_tree_with_cost(
    tree: &ergo_ser::ergo_tree::ErgoTree,
    ctx: &ReductionContext<'_>,
    cost: &mut CostAccumulator,
) -> Result<SigmaBoolean, EvalError> {
    reduce_script_with_cost(
        &tree.body,
        ctx,
        &tree.constants,
        cost,
        Some(tree_has_deserialize(tree)),
        &tree.read_types,
    )
}

/// Scala's `ErgoTree.hasDeserialize`: the flag the reader left for a tree read
/// from bytes, or, for a tree built in memory, whether reading its body would
/// meet a deserialize node (see `reads_deserialize_node`).
pub(crate) fn tree_has_deserialize(tree: &ergo_ser::ergo_tree::ErgoTree) -> bool {
    tree.has_deserialize
        .get()
        .unwrap_or_else(|| reads_deserialize_node(&tree.body))
}

/// [`reduce_expr_with_cost`] for a script whose `hasDeserialize` is known
/// (`Some`); `None` takes it from the deserialize nodes `expr` holds.
/// `read_types` are the types the script's read gave nodes of `expr`
/// ([`ergo_ser::ergo_tree::ErgoTree::read_types`]).
pub(crate) fn reduce_script_with_cost(
    expr: &Expr,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
    cost: &mut CostAccumulator,
    has_deserialize: Option<bool>,
    read_types: &ergo_ser::ergo_tree::ReadTypes,
) -> Result<SigmaBoolean, EvalError> {
    let mut env = Env::new();
    let mut depth = 0usize;
    let mut trace = None;
    let val = eval::eval_script_expr(
        expr,
        ctx,
        constants,
        &mut env,
        &mut depth,
        cost,
        &mut trace,
        has_deserialize,
        read_types,
    )?;
    script_result(val)
}

/// `CErgoTreeEvaluator.evalToCrypto` accepts only a SigmaProp result. A Boolean
/// can only come from a root whose static type is not SigmaProp, which Scala
/// never evaluates (rule 1001), or a branch of another type; a substituted
/// Boolean root is wrapped in `BoolToSigmaProp` before evaluation.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/interpreter/CErgoTreeEvaluator.scala#L535-L543>
fn script_result(val: Value) -> Result<SigmaBoolean, EvalError> {
    match val {
        Value::SigmaProp(sb) => Ok(sb),
        other => Err(EvalError::TypeError {
            expected: "SigmaProp script result",
            got: format!("{other:?}"),
        }),
    }
}

/// Trace entry recording an intermediate evaluation result.
#[derive(Debug, Clone)]
pub struct TraceEntry {
    pub label: String,
    pub value: String,
}

/// Evaluate an expression to a raw Value (test-only).
#[cfg(test)]
pub(crate) fn eval_to_value(
    expr: &Expr,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
) -> Result<Value, EvalError> {
    let mut env = Env::new();
    let mut depth = 0usize;
    let mut cost = CostAccumulator::recording_only();
    let mut trace = None;
    eval_expr(
        expr, ctx, constants, &mut env, &mut depth, &mut cost, &mut trace,
    )
}

/// Evaluate with tracing — records each ValDef binding, If condition,
/// and SigmaOr/SigmaAnd child result. For debugging wrong-branch reductions.
pub fn reduce_expr_traced(
    expr: &Expr,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
) -> (Result<SigmaBoolean, EvalError>, Vec<TraceEntry>) {
    let mut cost = CostAccumulator::recording_only();
    reduce_expr_traced_with_cost(expr, ctx, constants, &mut cost)
}

/// Evaluate with tracing, accumulating cost.
pub fn reduce_expr_traced_with_cost(
    expr: &Expr,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
    cost: &mut CostAccumulator,
) -> (Result<SigmaBoolean, EvalError>, Vec<TraceEntry>) {
    let mut env = Env::new();
    let mut depth = 0usize;
    let mut trace = Some(Vec::new());
    let result = eval::eval_script_expr(
        expr,
        ctx,
        constants,
        &mut env,
        &mut depth,
        cost,
        &mut trace,
        None,
        &Default::default(),
    );
    let entries = trace.unwrap_or_default();
    let sb_result = result.and_then(script_result);
    (sb_result, entries)
}
