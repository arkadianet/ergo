//! Evaluation of scripts that nest deeper than a thread's own stack is meant
//! for.
//!
//! The evaluator recurses: one level for every expression inside another, and
//! for every function body a call runs.
//!
//! An evaluation starts on the calling thread. Where it goes deeper than
//! [`OWN_STACK_LEVELS`] it starts over on a thread with a larger stack, and
//! keeps nested expressions in a list (`crate::evaluator::dispatch::listed`),
//! so that only function calls take native stack. The stack is reserved for all
//! the calls the cost limit allows; memory is taken only as far as an
//! evaluation gets.
//!
//! Several threads can have a small stack at once. An evaluation that needs a
//! larger one runs alone.

use std::sync::{Mutex, PoisonError};

use ergo_primitives::cost::{CostAccumulator, JitCost};

use super::dispatch::listed::{check_expected, Operands};
use super::types::{EvalError, Value};

/// Deepest evaluation on the calling thread's stack: the reader's bound on
/// nested expressions, which every thread that evaluates scripts has room for.
pub(crate) const OWN_STACK_LEVELS: usize = 110;

/// Limits of an evaluation that may run on several threads at once: levels,
/// which take memory for the list, and stack.
const PARALLEL_LEVELS: usize = 100_000;
const PARALLEL_STACK: usize = 64 * 1024 * 1024;

/// Unoptimized code takes several times the stack.
const BUILD_FACTOR: usize = if cfg!(debug_assertions) { 6 } else { 1 };

/// Stack reserved for each unit of cost a script may spend. The most
/// demanding calls take about half of this.
const STACK_PER_COST: usize = 64 * BUILD_FACTOR;

/// Stack for what the deepest level itself may call: reading a value from
/// bytes, or verifying an AVL+ proof.
const STACK_RESERVE: usize = ergo_ser::decode_stack::DECODE_THREAD_STACK_BYTES;

/// Stack for a script whose cost is only recorded, in a tool or a test.
const UNLIMITED_COST_STACK: usize = 256 * 1024 * 1024 * BUILD_FACTOR;

/// How deep an evaluation is, and how deep it may go.
#[derive(Debug)]
pub(crate) struct EvalDepth {
    level: usize,
    max: usize,
    beyond: Beyond,
    exceeded: bool,
    /// Set where nested expressions are kept in a list.
    list: Option<Box<ListState>>,
}

/// What it means to go deeper than allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Beyond {
    /// The local script policy declines the script.
    Policy,
    /// The evaluation needs a larger stack.
    MoreStack,
}

#[derive(Debug, Default)]
struct ListState {
    /// Operands evaluated for the operation about to run.
    operands: Operands,
    /// Costs the operations waiting in lists are sure to charge.
    expected: u64,
    /// An address near the start of the thread's stack, and the bytes that may
    /// be used from there.
    start: usize,
    room: usize,
    /// The most bytes used, for the tests.
    used: usize,
}

/// An address in the calling function's part of the stack.
#[inline(always)]
fn stack_address() -> usize {
    let here = 0u8;
    std::hint::black_box(std::ptr::from_ref(&here)) as usize
}

impl Default for EvalDepth {
    fn default() -> Self {
        Self::own_stack()
    }
}

impl EvalDepth {
    /// For an evaluation on the calling thread, under its script policy.
    pub(crate) fn own_stack() -> Self {
        Self::limited(OWN_STACK_LEVELS, None)
    }

    /// For an evaluation on this thread that keeps nested expressions in a
    /// list and may use `room` bytes of the stack from here.
    fn listed(max: usize, room: usize) -> Self {
        let list = ListState {
            start: stack_address(),
            room,
            ..ListState::default()
        };
        Self::limited(max, Some(Box::new(list)))
    }

    fn limited(max: usize, list: Option<Box<ListState>>) -> Self {
        let (max, beyond) = match crate::policy::eval_depth_bound() {
            Some(policy) if policy <= max => (policy, Beyond::Policy),
            _ => (max, Beyond::MoreStack),
        };
        Self {
            level: 0,
            max,
            beyond,
            exceeded: false,
            list,
        }
    }

    /// Whether nothing is being evaluated yet.
    #[inline]
    pub(crate) fn is_root(&self) -> bool {
        self.level == 0
    }

    /// Whether nested expressions are kept in a list.
    #[inline]
    pub(crate) fn keeps_list(&self) -> bool {
        self.list.is_some()
    }

    /// Go one level deeper.
    #[inline]
    pub(crate) fn enter(&mut self) -> Result<(), EvalError> {
        self.level += 1;
        if self.level > self.max {
            return Err(self.exceed(self.beyond));
        }
        Ok(())
    }

    #[cold]
    fn exceed(&mut self, beyond: Beyond) -> EvalError {
        self.beyond = beyond;
        self.exceeded = true;
        match beyond {
            Beyond::Policy => EvalError::EvalDepthPolicy {
                depth: self.level,
                max: self.max,
            },
            Beyond::MoreStack => EvalError::DepthLimitExceeded(self.level),
        }
    }

    /// Return one level.
    #[inline]
    pub(crate) fn leave(&mut self) {
        self.level -= 1;
    }

    /// One node evaluated. Check after leaving it, with the result still held.
    #[inline]
    pub(crate) fn finish_node(&mut self) -> Result<(), EvalError> {
        self.leave();
        crate::policy::spend(5)?;
        Ok(())
    }

    /// Whether the evaluation stopped for want of a larger stack, so that its
    /// result says nothing about the script.
    pub(crate) fn needs_more_stack(&self) -> bool {
        self.exceeded && self.beyond == Beyond::MoreStack
    }

    /// Fail when the stack this evaluation may use is used up.
    pub(crate) fn check_stack(&mut self) -> Result<(), EvalError> {
        let Some(list) = &mut self.list else {
            return Ok(());
        };
        let used = list.start.abs_diff(stack_address());
        list.used = list.used.max(used);
        if used > list.room {
            return Err(self.exceed(Beyond::MoreStack));
        }
        Ok(())
    }

    /// The operand evaluated for the expression at `address`, if there is one.
    pub(crate) fn take_operand(&mut self, address: usize) -> Option<Value> {
        let operands = &mut self.list.as_mut()?.operands;
        let at = operands.iter().position(|(of, _)| *of == address)?;
        Some(operands.remove(at).1)
    }

    /// Hand over the operands of the operation about to run.
    pub(crate) fn replace_operands(&mut self, operands: Operands) -> Operands {
        match &mut self.list {
            Some(list) => std::mem::replace(&mut list.operands, operands),
            None => operands,
        }
    }

    /// An operation is sure to charge `charge` once its operands are
    /// evaluated: fail if that will exceed the cost limit.
    pub(crate) fn expect_charge(
        &mut self,
        charge: u64,
        cost: &mut CostAccumulator,
    ) -> Result<(), EvalError> {
        let Some(list) = &mut self.list else {
            return Ok(());
        };
        list.expected = list.expected.saturating_add(charge);
        check_expected(cost, list.expected)
    }

    /// The operation is about to make its charge.
    pub(crate) fn forget_charge(&mut self, charge: u64) {
        if let Some(list) = &mut self.list {
            list.expected = list.expected.saturating_sub(charge);
        }
    }
}

/// Run `evaluate` on a thread with a stack for deep evaluation, with this
/// thread's script policy and what is left of its work and memory.
/// `cost_left` is what the script may still cost, `None` where that is only
/// recorded. `evaluate` may be run more than once and must start from the same
/// state each time; the result is that of the last run.
///
/// A panic in `evaluate` continues on this thread. The failure to get a stack
/// that is large enough also panics: it is no verdict on the script.
pub(crate) fn run<R: Send>(
    cost_left: Option<JitCost>,
    evaluate: impl Fn(&mut EvalDepth) -> R + Sync,
) -> R {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    match run_with_stack(PARALLEL_LEVELS, PARALLEL_STACK * BUILD_FACTOR, &evaluate) {
        Ok((result, false)) => return result,
        Ok((_, true)) => {}
        Err(error) => panic!("cannot start a thread to evaluate a script: {error}"),
    }

    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let mut stack = match cost_left {
        Some(cost) => usize::try_from(cost.value())
            .unwrap_or(usize::MAX)
            .saturating_mul(STACK_PER_COST)
            .max(PARALLEL_STACK * BUILD_FACTOR),
        None => UNLIMITED_COST_STACK,
    };
    let mut refused = false;
    loop {
        match run_with_stack(usize::MAX, stack, &evaluate) {
            Ok((result, false)) => return result,
            // Nothing else would end a script without a cost limit.
            Ok((result, true)) if cost_left.is_none() => return result,
            Ok((_, true)) if refused => {
                panic!("cannot reserve a stack to evaluate a script, {stack} bytes are too few")
            }
            Ok((_, true)) => stack = stack.saturating_mul(2),
            // A system can refuse more than it has memory for, or limit
            // address space.
            Err(_) if stack > PARALLEL_STACK => {
                refused = true;
                stack /= 2;
            }
            Err(error) => panic!("cannot start a thread to evaluate a script: {error}"),
        }
    }
}

/// The result, and whether the evaluation needs a larger stack.
fn run_with_stack<R: Send>(
    max: usize,
    stack: usize,
    evaluate: &(impl Fn(&mut EvalDepth) -> R + Sync),
) -> std::io::Result<(R, bool)> {
    let policy = crate::policy::Carried::here();
    let (outcome, work) = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("deep-script".into())
            .stack_size(stack.saturating_add(STACK_RESERVE))
            .spawn_scoped(scope, move || {
                policy.resume();
                let mut depth = EvalDepth::listed(max, stack);
                let result = evaluate(&mut depth);
                let outcome = (result, depth.needs_more_stack());
                (outcome, crate::policy::work_done())
            })
            .map(|thread| {
                thread
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
    })?;
    if !outcome.1 {
        crate::policy::set_work_done(work);
    }
    Ok(outcome)
}

/// The debugging traces a thread records (features `cost-trace` and
/// `value-trace`), to continue them on another thread. Empty without them.
#[derive(Clone, Default)]
pub(crate) struct DebugTraces {
    #[cfg(feature = "cost-trace")]
    costs: Option<crate::cost_trace::CostTrace>,
    #[cfg(feature = "value-trace")]
    values: Option<crate::value_trace::Recorder>,
}

/// Lengths of the traces at some point ([`DebugTraces::mark`]).
#[derive(Clone, Copy)]
pub(crate) struct TraceMark {
    #[cfg(feature = "cost-trace")]
    costs: usize,
    #[cfg(feature = "value-trace")]
    values: usize,
}

impl DebugTraces {
    /// Note how much this thread has recorded.
    pub(crate) fn mark() -> TraceMark {
        TraceMark {
            #[cfg(feature = "cost-trace")]
            costs: crate::cost_trace::len(),
            #[cfg(feature = "value-trace")]
            values: crate::value_trace::len(),
        }
    }

    /// Stop recording on this thread, dropping what came after `_mark`.
    pub(crate) fn take_until(_mark: TraceMark) -> Self {
        Self {
            #[cfg(feature = "cost-trace")]
            costs: crate::cost_trace::take_until(_mark.costs),
            #[cfg(feature = "value-trace")]
            values: crate::value_trace::take_until(_mark.values),
        }
    }

    /// Stop recording on this thread.
    pub(crate) fn take() -> Self {
        Self::take_until(Self::mark())
    }

    /// Continue recording on this thread.
    pub(crate) fn resume(self) {
        #[cfg(feature = "cost-trace")]
        crate::cost_trace::resume(self.costs);
        #[cfg(feature = "value-trace")]
        crate::value_trace::resume(self.values);
    }
}
