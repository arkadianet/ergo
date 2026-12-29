//! Evaluation that keeps nested expressions in a list.
//!
//! [`super::eval::eval_node`] calls itself for every expression inside another.
//! That is the fastest way to evaluate an ordinary script. Deeply nested ones
//! are evaluated by [`crate::evaluator::deep`]
//! this way instead: only a call of a function, by the script or by an operation
//! that applies one to a collection or an option, takes native stack, and every
//! such call costs enough for the script's cost limit to bound them all.
//!
//! An operation's operands are evaluated first and kept with it, then the
//! operation runs as usual and finds them where it would evaluate them. All
//! costs, checks and results are those of the ordinary evaluation; only the
//! order in which some costs are added differs.

use ergo_primitives::cost::{CostAccumulator, CostKind, JitCost};
use ergo_ser::opcode::{Expr, IrNode, Payload};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::SigmaValue;

use super::eval::eval_node;
use super::TraceEntry;
use crate::evaluator::cost::add_cost_per_item;
use crate::evaluator::eval_ctx::EvalCtx;
use crate::evaluator::opcodes::binding::{
    bind_block_item, block_item, finish_block, finish_branch, if_branch, restore_shadowed, Shadowed,
};
use crate::evaluator::types::*;

/// Operands of an operation evaluated before it, by the address of their
/// expression.
pub(in crate::evaluator) type Operands = Vec<(usize, Value)>;

pub(in crate::evaluator) fn address(expr: &Expr) -> usize {
    std::ptr::from_ref(expr) as usize
}

/// An expression waiting for one inside it.
enum Waiting<'e> {
    /// An operation, with the operands evaluated so far, the next one and a
    /// cost the operation is sure to charge.
    Operation {
        expr: &'e Expr,
        node: &'e IrNode,
        next: usize,
        operands: Operands,
        charge: u64,
    },
    Condition {
        expr: &'e Expr,
        then_br: &'e Expr,
        else_br: &'e Expr,
    },
    Branch {
        expr: &'e Expr,
        branch: &'e Expr,
    },
    /// A block, with the item to bind next, if one is being evaluated.
    Block {
        expr: &'e Expr,
        items: &'e [Expr],
        result: &'e Expr,
        next: usize,
        shadowed: Shadowed,
    },
    /// Blocks without items, each the result of the one before. Their values
    /// and types are those of the block inside the last.
    EmptyBlocks(usize),
}

/// What to do next.
enum Step<'e> {
    Evaluate(&'e Expr),
    Value(Value),
}

/// Operand `i` of an operation, in the order it evaluates them. Only operands
/// it always evaluates; it evaluates any other itself.
fn operand(node: &IrNode, i: usize) -> Option<&Expr> {
    match &node.payload {
        Payload::One(a) => [&**a].get(i).copied(),
        // The right side of `||` and `&&` and a default value may not be
        // needed.
        Payload::Two(a, _) if matches!(node.opcode, 0xEC | 0xED | 0xE5) => [&**a].get(i).copied(),
        Payload::Two(a, b) => [&**a, &**b].get(i).copied(),
        Payload::Three(a, b, c) => [&**a, &**b, &**c].get(i).copied(),
        Payload::Four(a, b, c, d) => [&**a, &**b, &**c, &**d].get(i).copied(),
        Payload::MethodCall { obj, args, .. } => match i {
            0 => Some(obj),
            _ if node.opcode == 0xDC => args.get(i - 1),
            _ => None,
        },
        Payload::FuncApply { func, args } => match i {
            0 => Some(func),
            _ => args.get(i - 1),
        },
        Payload::ConcreteCollection { items, .. }
        | Payload::Tuple { items }
        | Payload::SigmaCollection { items } => items.get(i),
        Payload::SelectField { input, .. }
        | Payload::ExtractRegisterAs { input, .. }
        | Payload::NumericCast { input, .. } => [&**input].get(i).copied(),
        Payload::ByIndex { input, index, .. } => [&**input, &**index].get(i).copied(),
        _ => None,
    }
}

/// Whether nothing inside the expression is evaluated when it is.
fn is_leaf(expr: &Expr) -> bool {
    match expr {
        Expr::Op(node) => {
            !matches!(node.payload, Payload::BlockValue { .. }) && operand(node, 0).is_none()
        }
        Expr::Const { .. } | Expr::Unparsed(_) => true,
    }
}

fn is_empty_block(expr: &Expr) -> bool {
    matches!(expr, Expr::Op(node)
        if matches!(&node.payload, Payload::BlockValue { items, .. } if items.is_empty()))
}

/// A cost evaluating the operation is sure to add.
fn sure_charge(node: &IrNode) -> u64 {
    match node.opcode {
        // Equality charges by what it compares.
        0x93 | 0x94 => 1,
        // A method charges its own cost.
        0xDB | 0xDC => 1,
        opcode => match crate::cost_table::opcode_cost(opcode) {
            Ok(CostKind::Fixed(cost)) => cost.value(),
            Ok(CostKind::PerItem { base, .. }) => base.value(),
            _ => 0,
        },
    }
}

/// [`super::eval::eval_expr`] below the root of a deep evaluation.
#[allow(clippy::too_many_arguments)]
pub(super) fn eval_listed(
    expr: &Expr,
    ctx: &ReductionContext<'_>,
    constants: &[(SigmaType, SigmaValue)],
    env: &mut Env,
    depth: &mut EvalDepth,
    cost: &mut CostAccumulator,
    trace: &mut Option<Vec<TraceEntry>>,
) -> Result<Value, EvalError> {
    if let Some(value) = depth.take_operand(address(expr)) {
        return Ok(value);
    }
    if is_leaf(expr) {
        return eval_node(expr, ctx, constants, env, depth, cost, trace);
    }
    depth.check_stack()?;
    // An operation that runs a function has taken its operands by now, but the
    // function can hold the same operation again: keep them apart.
    let operands = depth.replace_operands(Vec::new());
    let mut walk = Walk {
        cx: EvalCtx {
            ctx,
            constants,
            env,
            depth,
            cost,
            trace,
        },
        waiting: Vec::new(),
    };
    let result = walk.run(expr);
    walk.cx.depth.replace_operands(operands);
    result
}

struct Walk<'a, 'e> {
    cx: EvalCtx<'a>,
    waiting: Vec<Waiting<'e>>,
}

impl<'e> Walk<'_, 'e> {
    /// Kept small: one of these is on the native stack for every function call.
    fn run(&mut self, expr: &'e Expr) -> Result<Value, EvalError> {
        let mut step = Step::Evaluate(expr);
        loop {
            step = match step {
                Step::Evaluate(expr) => self.enter(expr)?,
                Step::Value(value) => match self.waiting.pop() {
                    Some(waiting) => self.resume(waiting, value)?,
                    None => return Ok(value),
                },
            };
        }
    }

    /// Start on an expression.
    #[inline(never)]
    fn enter(&mut self, expr: &'e Expr) -> Result<Step<'e>, EvalError> {
        let node = match expr {
            Expr::Op(node) if !is_leaf(expr) => node,
            _ => return self.operation(expr),
        };
        match (node.opcode, &node.payload) {
            (0x95, Payload::Three(condition, then_br, else_br)) => {
                self.cx.depth.enter()?;
                self.waiting.push(Waiting::Condition {
                    expr,
                    then_br,
                    else_br,
                });
                Ok(Step::Evaluate(condition))
            }
            (0xD8, Payload::BlockValue { items, result }) => {
                self.cx.depth.enter()?;
                add_cost_per_item(self.cx.cost, 0xD8, items.len() as u32)?;
                if !cfg!(feature = "value-trace") && items.is_empty() && is_empty_block(result) {
                    match self.waiting.last_mut() {
                        Some(Waiting::EmptyBlocks(count)) => *count += 1,
                        _ => self.waiting.push(Waiting::EmptyBlocks(1)),
                    }
                    return Ok(Step::Evaluate(result));
                }
                self.block(expr, items, result, 0, Vec::new())
            }
            _ => {
                let charge = sure_charge(node);
                self.cx.depth.enter()?;
                self.cx.depth.expect_charge(charge, self.cx.cost)?;
                self.operands(expr, node, 0, Vec::new(), charge)
            }
        }
    }

    /// Go on with an expression, given the value of the one it waited for.
    #[inline(never)]
    fn resume(&mut self, waiting: Waiting<'e>, value: Value) -> Result<Step<'e>, EvalError> {
        match waiting {
            Waiting::Operation {
                expr,
                node,
                next,
                mut operands,
                charge,
            } => {
                if let Some(operand) = operand(node, next) {
                    operands.push((address(operand), value));
                }
                self.operands(expr, node, next + 1, operands, charge)
            }
            Waiting::Condition {
                expr,
                then_br,
                else_br,
            } => {
                let branch = if_branch(value, then_br, else_br, &mut self.cx)?;
                self.waiting.push(Waiting::Branch { expr, branch });
                Ok(Step::Evaluate(branch))
            }
            Waiting::Branch { expr, branch } => {
                let value = finish_branch(branch, value, &mut self.cx)?;
                self.leave(expr, value)
            }
            Waiting::Block {
                expr,
                items,
                result,
                next,
                mut shadowed,
            } => match items.get(next) {
                Some(item) => {
                    let (id, rhs) = block_item(item)?;
                    bind_block_item(id, rhs, value, &mut self.cx, &mut shadowed)?;
                    self.block(expr, items, result, next + 1, shadowed)
                }
                None => {
                    let value = finish_block(result, value, &mut self.cx)?;
                    restore_shadowed(shadowed, self.cx.env);
                    self.leave(expr, value)
                }
            },
            Waiting::EmptyBlocks(count) => {
                for _ in 0..count {
                    self.cx.depth.leave();
                    crate::policy::spend(5)?;
                }
                Ok(Step::Value(value))
            }
        }
    }

    /// Bind the items of a block from `next` on, then go on to its result.
    fn block(
        &mut self,
        expr: &'e Expr,
        items: &'e [Expr],
        result: &'e Expr,
        next: usize,
        shadowed: Shadowed,
    ) -> Result<Step<'e>, EvalError> {
        let inner = match items.get(next) {
            Some(item) => block_item(item)?.1,
            None => result,
        };
        self.waiting.push(Waiting::Block {
            expr,
            items,
            result,
            next,
            shadowed,
        });
        Ok(Step::Evaluate(inner))
    }

    /// Evaluate the operands of an operation from `next` on, then the
    /// operation.
    fn operands(
        &mut self,
        expr: &'e Expr,
        node: &'e IrNode,
        mut next: usize,
        operands: Operands,
        charge: u64,
    ) -> Result<Step<'e>, EvalError> {
        while let Some(inner) = operand(node, next) {
            // The operation evaluates these itself without going deeper.
            if is_leaf(inner) {
                next += 1;
                continue;
            }
            self.waiting.push(Waiting::Operation {
                expr,
                node,
                next,
                operands,
                charge,
            });
            return Ok(Step::Evaluate(inner));
        }
        self.cx.depth.forget_charge(charge);
        self.cx.depth.leave();
        let before = self.cx.cost.total();
        self.cx.depth.replace_operands(operands);
        let step = self.operation(expr);
        let unused = self.cx.depth.replace_operands(Vec::new());
        if step.is_ok() {
            debug_assert!(
                unused.is_empty(),
                "0x{:02X} left operands unevaluated: {node:?}",
                node.opcode
            );
            debug_assert!(
                self.cx.cost.total().value() >= before.value() + charge,
                "0x{:02X} charged less than {charge}",
                node.opcode
            );
        }
        step
    }

    /// Run an operation whose operands are ready.
    #[inline(always)]
    fn operation(&mut self, expr: &'e Expr) -> Result<Step<'e>, EvalError> {
        eval_node(
            expr,
            self.cx.ctx,
            self.cx.constants,
            self.cx.env,
            self.cx.depth,
            self.cx.cost,
            self.cx.trace,
        )
        .map(Step::Value)
    }

    /// What [`eval_node`] does once an expression has a value.
    fn leave(&mut self, _expr: &'e Expr, value: Value) -> Result<Step<'e>, EvalError> {
        self.cx.depth.leave();
        crate::policy::spend(5)?;
        #[cfg(feature = "value-trace")]
        crate::value_trace::record(_expr, &value);
        Ok(Step::Value(value))
    }
}

/// The cost limit counts a charge an operation makes after its operands only
/// once they are evaluated. Fail as soon as it is sure to be exceeded.
pub(in crate::evaluator) fn check_expected(
    cost: &mut CostAccumulator,
    expected: u64,
) -> Result<(), EvalError> {
    if cost.remaining().is_some_and(|left| left.value() < expected) {
        cost.add(JitCost::from_jit(expected))?;
    }
    Ok(())
}
