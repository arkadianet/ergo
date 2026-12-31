//! Why a script is false, or which operation of it failed.
//!
//! This is a diagnosis for people and no part of validation. It takes a script
//! whose verdict is already known, evaluates the tree again piece by piece
//! with the interpreter's own operations, and follows the parts that are false
//! down to the smallest ones. The value of every part comes from the
//! interpreter; this module only decides which part to look at next. When its
//! evaluation of the whole script does not give the verdict it was told, it
//! explains nothing.
//!
//! The work is bounded by the caller's cost accumulator, by the script policy
//! in force, by a deadline and by the number of findings.

mod text;

use std::time::Instant;

use ergo_primitives::cost::CostAccumulator;
use ergo_ser::ergo_tree::ErgoTree;
use ergo_ser::opcode::{Expr, IrNode, Payload};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{SigmaBoolean, SigmaValue};

use super::dispatch::{
    eval_expr, inline_placeholders, substitute_deserialize, tree_has_deserialize,
};
use super::helpers::{resolve_box, Elements};
use super::opcodes::binding::block_item;
use super::types::*;
use text::{is_constant, shorten, strict_children_of, type_text, value_text, Names};

pub use text::proposition_text;

/// Characters of one expression in a finding.
const EXPRESSION_CHARS: usize = 240;
/// Nesting the search follows.
const MAX_LEVEL: usize = 40;
/// Steps of the way to a finding that are told, the last ones.
const MAX_PATH: usize = 8;
/// Alternatives of an `exists` that are looked into one by one.
const MAX_EXISTS_ITEMS: usize = 3;

/// The bounds of one explanation, besides its cost.
#[derive(Debug, Clone, Copy)]
pub struct ExplainLimits {
    /// Findings reported.
    pub max_conditions: usize,
    /// Collection elements looked at one by one.
    pub max_elements: usize,
    /// When to give up.
    pub deadline: Instant,
}

/// One smallest part of a script that is false or that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedCondition {
    /// The condition as text, such as `OUTPUTS(0).value >= 5000000`.
    pub text: String,
    /// The parts of it that are not constants, and their values.
    pub values: Vec<(String, String)>,
    /// How the script came to it: branches taken, alternatives, elements.
    pub path: Vec<String>,
    /// Set when the operation failed instead of giving false.
    pub error: Option<String>,
}

impl FailedCondition {
    /// The condition and its values in one line.
    pub fn sentence(&self) -> String {
        if let Some(error) = &self.error {
            return format!("{}: {error}", self.text);
        }
        match self.values.as_slice() {
            [] => self.text.clone(),
            [(_, value)] => format!("{}: {value}", self.text),
            values => {
                let values: Vec<String> = values
                    .iter()
                    .map(|(expression, value)| format!("{expression} is {value}"))
                    .collect();
                format!("{}: {}", self.text, values.join(", "))
            }
        }
    }
}

/// What was found out about a script.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Explanation {
    /// The conditions, in the order the script reaches them.
    pub conditions: Vec<FailedCondition>,
    /// There are more than the limit allows.
    pub more: bool,
}

/// Why there is no explanation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotExplained {
    #[error("the code the script reads from a register or a context variable cannot be loaded")]
    NotLoaded,
    #[error("the script is nested too deeply to be followed")]
    TooDeep,
    #[error("the cost, memory or time set aside for explanations is used up")]
    Budget,
    #[error("following the script step by step did not give the result of the validation")]
    Differs,
    #[error("no single condition could be made out")]
    NothingFound,
}

/// Explain the verdict `real` of `tree` in `ctx`: what it reduced to, or the
/// text of the error that ended it. For a proposition that is left to prove, the findings
/// are the false conditions of the other ways to spend.
pub fn explain_script(
    tree: &ErgoTree,
    ctx: &ReductionContext<'_>,
    real: Result<&SigmaBoolean, &str>,
    cost: &mut CostAccumulator,
    limits: ExplainLimits,
) -> Result<Explanation, NotExplained> {
    // The node types the interpreter's checks use live for one evaluation;
    // this one covers all the parts of the tree looked at below.
    let _types = super::static_types::Scope::enter();
    super::static_types::note_read_types(&tree.body, &tree.read_types);
    let loaded = if tree_has_deserialize(tree) {
        Some(load_code(tree, ctx, cost)?)
    } else {
        None
    };
    let (body, constants) = match &loaded {
        Some(body) => (body, &[][..]),
        None => (&tree.body, &tree.constants[..]),
    };
    super::static_types::annotate(body, constants);
    super::static_types::check_type_size_policy().map_err(|_| NotExplained::Budget)?;

    let mut search = Search {
        ctx,
        constants,
        cost,
        limits,
        elements_left: limits.max_elements,
        names: Names::default(),
        path: Vec::new(),
        level: 0,
        found: Explanation::default(),
    };
    let mut env = Env::new();
    let value = search.eval(body, &mut env)?;
    match (&value, real) {
        (Ok(Value::SigmaProp(ours)), Ok(real)) if **ours == *real => {
            let value = Value::SigmaProp(ours.clone());
            search.follow(body, &env, &value)?;
        }
        (Err(ours), Err(real)) if ours.to_string() == real => {
            search.find_failure(body, &env, ours)?;
        }
        _ => return Err(NotExplained::Differs),
    }
    let open = matches!(real, Ok(p) if !matches!(p, SigmaBoolean::TrivialProp(false)));
    if search.found.conditions.is_empty() && !open {
        return Err(NotExplained::NothingFound);
    }
    Ok(search.found)
}

/// The body with the code it loads from registers and context variables in
/// place, as the interpreter prepares it before it evaluates such a script.
fn load_code(
    tree: &ErgoTree,
    ctx: &ReductionContext<'_>,
    cost: &mut CostAccumulator,
) -> Result<Expr, NotExplained> {
    let mut body = inline_placeholders(&tree.body, &tree.constants);
    super::static_types::copy_read_types(&tree.body, &body);
    super::static_types::keep_variable_types(&tree.body, &tree.constants, &body);
    let root_type = match substitute_deserialize(&mut body, ctx, cost) {
        Ok(Ok(root_type)) => root_type,
        Err(error) if is_bound(&error) => return Err(NotExplained::Budget),
        _ => return Err(NotExplained::NotLoaded),
    };
    super::static_types::take_fresh_root(&body);
    if root_type == Some(SigmaType::SBoolean) {
        let read = super::static_types::take_read_type(&body);
        body = Expr::Op(IrNode {
            opcode: 0xD1,
            payload: Payload::One(Box::new(body)),
        });
        if let Expr::Op(IrNode {
            payload: Payload::One(root),
            ..
        }) = &body
        {
            super::static_types::put_read_type(root, read);
        }
    }
    Ok(body)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Truth {
    True,
    False,
    /// A proposition that someone has to prove.
    Open,
}

fn truth(value: &Value) -> Option<Truth> {
    Some(match value {
        Value::Bool(true) => Truth::True,
        Value::Bool(false) => Truth::False,
        Value::SigmaProp(p) => match **p {
            SigmaBoolean::TrivialProp(true) => Truth::True,
            SigmaBoolean::TrivialProp(false) => Truth::False,
            _ => Truth::Open,
        },
        _ => return None,
    })
}

/// Whether an evaluation ended on a bound rather than on the script.
fn is_bound(error: &EvalError) -> bool {
    matches!(
        error,
        EvalError::CostExceeded(_)
            | EvalError::JitCostOverflow(_)
            | EvalError::DepthLimitExceeded(_)
            | EvalError::EvalDepthPolicy { .. }
            | EvalError::SigmaTreeDepthPolicy { .. }
            | EvalError::AvlProofHeightPolicy { .. }
            | EvalError::TypeSizePolicy { .. }
            | EvalError::WorkPolicy { .. }
            | EvalError::MemoryPolicy { .. }
    )
}

struct Search<'s, 't> {
    ctx: &'s ReductionContext<'s>,
    constants: &'s [(SigmaType, SigmaValue)],
    cost: &'s mut CostAccumulator,
    limits: ExplainLimits,
    elements_left: usize,
    names: Names<'t>,
    path: Vec<String>,
    level: usize,
    found: Explanation,
}

type Found = Result<(), NotExplained>;
type Params = [(u32, Option<SigmaType>)];

impl<'t> Search<'_, 't> {
    fn eval(
        &mut self,
        expr: &Expr,
        env: &mut Env,
    ) -> Result<Result<Value, EvalError>, NotExplained> {
        if Instant::now() > self.limits.deadline {
            return Err(NotExplained::Budget);
        }
        let mut depth = EvalDepth::own_stack();
        // Below the root: the whole tree was prepared once.
        depth.enter().map_err(|_| NotExplained::TooDeep)?;
        let result = eval_expr(
            expr,
            self.ctx,
            self.constants,
            env,
            &mut depth,
            self.cost,
            &mut None,
        );
        if depth.needs_more_stack() {
            return Err(NotExplained::TooDeep);
        }
        match result {
            Err(error) if is_bound(&error) => Err(NotExplained::Budget),
            result => Ok(result),
        }
    }

    fn text(&self, expr: &Expr) -> (String, Vec<u32>) {
        text::expression(
            expr,
            &self.names,
            self.constants,
            self.ctx,
            EXPRESSION_CHARS,
        )
    }

    fn full(&mut self) -> bool {
        let full = self.found.conditions.len() >= self.limits.max_conditions;
        self.found.more |= full;
        full
    }

    fn report(&mut self, text: String, values: Vec<(String, String)>, error: Option<String>) {
        if self.full() {
            return;
        }
        let finding = FailedCondition {
            text,
            values,
            path: self.path[self.path.len().saturating_sub(MAX_PATH)..].to_vec(),
            error,
        };
        if !self.found.conditions.contains(&finding) {
            self.found.conditions.push(finding);
        }
    }

    fn within(&mut self, step: String, look: impl FnOnce(&mut Self) -> Found) -> Found {
        self.path.push(step);
        let result = look(self);
        self.path.pop();
        result
    }

    /// Look into `expr`, whose value in `env` is `value`, for what makes it
    /// false, or for the false alternatives of what it leaves to prove.
    fn follow(&mut self, expr: &'t Expr, env: &Env, value: &Value) -> Found {
        let Some(state) = truth(value).filter(|t| *t != Truth::True) else {
            return Ok(());
        };
        if self.full() {
            return Ok(());
        }
        self.level += 1;
        let before = self.found.conditions.len();
        if self.level <= MAX_LEVEL {
            self.follow_node(expr, env, value, state)?;
        }
        if state == Truth::False && self.found.conditions.len() == before && !self.found.more {
            self.report_false(expr, env)?;
        }
        self.level -= 1;
        Ok(())
    }

    fn follow_node(&mut self, expr: &'t Expr, env: &Env, value: &Value, state: Truth) -> Found {
        let Expr::Op(node) = expr else {
            return Ok(());
        };
        match (node.opcode, &node.payload) {
            (_, Payload::BlockValue { items, result }) => {
                let mut env = env.clone();
                for item in items {
                    let Ok((id, rhs)) = block_item(item) else {
                        return Ok(());
                    };
                    self.names.define(id, rhs);
                    let Ok(bound) = self.eval(rhs, &mut env)? else {
                        return Ok(());
                    };
                    env.insert(id, bound);
                }
                self.follow(result, &env, value)
            }
            (_, Payload::ValUse { id }) => match self.names.definition(*id) {
                Some(definition) => self.follow(definition, env, value),
                None => Ok(()),
            },
            (0x95, Payload::Three(condition, then, other)) => {
                let Ok(Value::Bool(taken)) = self.eval(condition, &mut env.clone())? else {
                    return Ok(());
                };
                let step = format!("because ({}) is {taken}", self.text(condition).0);
                let branch = if taken { then } else { other };
                self.within(step, |s| s.follow(branch, env, value))
            }
            (0xD1, Payload::One(inner)) => {
                let Ok(value) = self.eval(inner, &mut env.clone())? else {
                    return Ok(());
                };
                self.follow(inner, env, &value)
            }
            (0x96, Payload::One(list)) => match self.items_of(list) {
                Some(items) => self.follow_all(&items, env, state),
                None => Ok(()),
            },
            (0xEA, Payload::SigmaCollection { items }) => {
                self.follow_all(&items.iter().collect::<Vec<_>>(), env, state)
            }
            (0xED, Payload::Two(left, right)) => self.follow_all(&[left, right], env, state),
            (0x97, Payload::One(list)) => match self.items_of(list) {
                Some(items) => self.follow_any(&items, env, "alternative"),
                None => Ok(()),
            },
            (0xEB, Payload::SigmaCollection { items }) => {
                self.follow_any(&items.iter().collect::<Vec<_>>(), env, "alternative")
            }
            (0xEC, Payload::Two(left, right)) => {
                let mut items = Vec::new();
                flatten_or(left, &mut items);
                flatten_or(right, &mut items);
                self.follow_any(&items, env, "alternative")
            }
            (0x98, Payload::Two(needed, list)) => {
                let needed = match self.eval(needed, &mut env.clone())? {
                    Ok(value) => value_text(&value, self.ctx),
                    Err(_) => return Ok(()),
                };
                match self.items_of(list) {
                    Some(items) => {
                        self.follow_any(&items, env, &format!("atLeast({needed}), member"))
                    }
                    None => Ok(()),
                }
            }
            (_, Payload::FuncApply { func, args }) => {
                let Some((params, body)) = self.function(func) else {
                    return Ok(());
                };
                let Ok(call_env) = self.bind_args(params, args, env)? else {
                    return Ok(());
                };
                self.follow(body, &call_env, value)
            }
            (0xAF, Payload::Two(list, func)) => {
                self.each_element(list, func, env, "element", |s, body, env, step, _| {
                    let Ok(value) = s.eval(body, &mut env.clone())? else {
                        return Ok(false);
                    };
                    if truth(&value) != Some(Truth::False) {
                        return Ok(true);
                    }
                    s.within(step, |s| s.follow(body, env, &value))?;
                    Ok(false)
                })
            }
            (0xAE, Payload::Two(list, func)) => {
                self.each_element(list, func, env, "element", |s, body, env, step, len| {
                    if len > MAX_EXISTS_ITEMS {
                        return Ok(false);
                    }
                    let Ok(value) = s.eval(body, &mut env.clone())? else {
                        return Ok(false);
                    };
                    s.within(format!("exists, {step}"), |s| s.follow(body, env, &value))?;
                    Ok(true)
                })
            }
            _ => Ok(()),
        }
    }

    /// Every part has to hold.
    fn follow_all(&mut self, items: &[&'t Expr], env: &Env, state: Truth) -> Found {
        for item in items {
            // A lazy `&&` may guard its right side, which can fail then.
            let Ok(value) = self.eval(item, &mut env.clone())? else {
                continue;
            };
            if truth(&value) == Some(state) {
                self.follow(item, env, &value)?;
            }
        }
        Ok(())
    }

    /// One part, or some of them, would be enough.
    fn follow_any(&mut self, items: &[&'t Expr], env: &Env, name: &str) -> Found {
        for (i, item) in items.iter().enumerate() {
            let Ok(value) = self.eval(item, &mut env.clone())? else {
                continue;
            };
            let step = format!("{name} {} of {}", i + 1, items.len());
            self.within(step, |s| s.follow(item, env, &value))?;
        }
        Ok(())
    }

    /// The items of a collection written out in the script.
    fn items_of(&self, list: &'t Expr) -> Option<Vec<&'t Expr>> {
        let Expr::Op(IrNode { payload, .. }) = list else {
            return None;
        };
        match payload {
            Payload::ConcreteCollection { items, .. } => Some(items.iter().collect()),
            Payload::ValUse { id } => {
                let definition = self.names.definition(*id)?;
                // One step is enough: the compiler does not chain names.
                match definition {
                    Expr::Op(IrNode {
                        payload: Payload::ConcreteCollection { items, .. },
                        ..
                    }) => Some(items.iter().collect()),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn function(&self, func: &'t Expr) -> Option<(&'t Params, &'t Expr)> {
        let mut expr = func;
        for _ in 0..4 {
            let Expr::Op(IrNode { payload, .. }) = expr else {
                return None;
            };
            match payload {
                Payload::FuncValue { args, body } => return Some((args, body)),
                Payload::ValUse { id } => expr = self.names.definition(*id)?,
                _ => return None,
            }
        }
        None
    }

    fn short_name(&self, expr: &Expr) -> Option<String> {
        let (text, named) = self.text(expr);
        let short = text.chars().count() <= 60 && named.is_empty() && !text.contains('…');
        short.then(|| {
            if text.contains(' ') {
                format!("({text})")
            } else {
                text
            }
        })
    }

    /// The environment of a call, or the argument that failed.
    #[allow(clippy::type_complexity)]
    fn bind_args(
        &mut self,
        params: &Params,
        args: &'t [Expr],
        env: &Env,
    ) -> Result<Result<Env, (&'t Expr, EvalError)>, NotExplained> {
        let mut call_env = env.clone();
        let mut names = Vec::new();
        for ((id, _), arg) in params.iter().zip(args) {
            match self.eval(arg, &mut env.clone())? {
                Ok(value) => call_env.insert(*id, value),
                Err(error) => return Ok(Err((arg, error))),
            };
            names.push((*id, self.short_name(arg)));
        }
        for (id, name) in names {
            self.names.name_arg(id, name);
        }
        Ok(Ok(call_env))
    }

    /// Run `look` on the body of `func` for the elements of `list` until it
    /// says to stop.
    fn each_element(
        &mut self,
        list: &'t Expr,
        func: &'t Expr,
        env: &Env,
        word: &str,
        mut look: impl FnMut(&mut Self, &'t Expr, &Env, String, usize) -> Result<bool, NotExplained>,
    ) -> Found {
        let Some((params, body)) = self.function(func) else {
            return Ok(());
        };
        let Some((id, _)) = params.first() else {
            return Ok(());
        };
        let Ok(coll) = self.eval(list, &mut env.clone())? else {
            return Ok(());
        };
        let Ok((_, elements)) = Elements::of(coll.clone(), self.ctx) else {
            return Ok(());
        };
        let len = super::cost::collection_len(&coll, self.ctx);
        let name = self.short_name(list);
        for (i, element) in elements.enumerate() {
            if self.elements_left == 0 {
                return Err(NotExplained::Budget);
            }
            self.elements_left -= 1;
            let mut env = env.clone();
            env.insert(*id, element);
            let before = self
                .names
                .name_arg(*id, name.as_ref().map(|name| format!("{name}({i})")));
            let step = format!("{word} {i} of {len}");
            let go_on = look(self, body, &env, step, len);
            self.names.name_arg(*id, before);
            if !go_on? {
                break;
            }
        }
        Ok(())
    }

    /// The values of the parts of `expr` that do not say their own value.
    fn values(&mut self, expr: &Expr, env: &Env) -> Result<Vec<(String, String)>, NotExplained> {
        let Expr::Op(node) = expr else {
            return Ok(Vec::new());
        };
        // `!(a == b)`: the sides say more than the comparison.
        if let (0xEF, Payload::One(inner)) = (node.opcode, &node.payload) {
            return self.values(inner, env);
        }
        let mut values = Vec::new();
        for part in strict_children_of(&node.payload).into_iter().take(4) {
            if is_constant(part) || says_itself(part) {
                continue;
            }
            if let Ok(value) = self.eval(part, &mut env.clone())? {
                if matches!(value, Value::Func(_)) {
                    continue;
                }
                let value = value_text(&value, self.ctx);
                values.push((self.text(part).0, value));
            }
        }
        Ok(values)
    }

    /// Say what the names in a text stand for.
    fn add_named(&mut self, named: &[u32], env: &Env, values: &mut Vec<(String, String)>) {
        for id in named.iter().take(4) {
            let name = format!("v{id}");
            let Some(value) = env.get(id).map(|v| value_text(v, self.ctx)) else {
                continue;
            };
            values.retain(|(expression, _)| *expression != name);
            let meaning = self
                .names
                .definition(*id)
                .map(|definition| shorten(&self.text(definition).0, 120));
            let expression = match meaning {
                Some(meaning) if meaning != name => format!("{name} = {meaning}"),
                _ => name,
            };
            values.push((expression, value));
        }
    }

    fn report_false(&mut self, expr: &Expr, env: &Env) -> Found {
        let (text, named) = self.text(expr);
        let mut values = self.values(expr, env)?;
        self.add_named(&named, env, &mut values);
        if is_constant(expr) {
            self.report(
                text,
                values,
                Some("the script says false here whatever the transaction is".into()),
            );
            return Ok(());
        }
        self.report(text, values, None);
        Ok(())
    }

    /// Find the smallest part of `expr` that fails, given that it fails with
    /// `error` in `env`.
    fn find_failure(&mut self, expr: &'t Expr, env: &Env, error: &EvalError) -> Found {
        self.level += 1;
        if self.level > MAX_LEVEL {
            return Err(NotExplained::TooDeep);
        }
        let Expr::Op(node) = expr else {
            return self.report_failure(expr, env, error);
        };
        match (node.opcode, &node.payload) {
            (_, Payload::BlockValue { items, result }) => {
                let mut env = env.clone();
                for item in items {
                    let Ok((id, rhs)) = block_item(item) else {
                        return self.report_failure(expr, &env, error);
                    };
                    match self.eval(rhs, &mut env)? {
                        Ok(value) => {
                            self.names.define(id, rhs);
                            env.insert(id, value);
                        }
                        Err(error) => return self.find_failure(rhs, &env, &error),
                    }
                }
                self.find_failure(result, &env, error)
            }
            (0x95, Payload::Three(condition, then, other)) => {
                match self.eval(condition, &mut env.clone())? {
                    Err(error) => self.find_failure(condition, env, &error),
                    Ok(Value::Bool(taken)) => {
                        let step = format!("because ({}) is {taken}", self.text(condition).0);
                        let branch = if taken { then } else { other };
                        self.within(step, |s| s.find_failure(branch, env, error))
                    }
                    Ok(_) => self.report_failure(expr, env, error),
                }
            }
            (0xEC | 0xED, Payload::Two(left, right)) => match self.eval(left, &mut env.clone())? {
                Err(error) => self.find_failure(left, env, &error),
                Ok(_) => self.find_failure(right, env, error),
            },
            (_, Payload::FuncApply { func, args }) => {
                let Some((params, body)) = self.function(func) else {
                    return self.report_failure(expr, env, error);
                };
                match self.bind_args(params, args, env)? {
                    Err((arg, error)) => self.find_failure(arg, env, &error),
                    Ok(call_env) => match self.eval(body, &mut call_env.clone())? {
                        Err(error) => self.find_failure(body, &call_env, &error),
                        Ok(_) => self.report_failure(expr, env, error),
                    },
                }
            }
            (0xAD | 0xAE | 0xAF | 0xB5, Payload::Two(list, func)) => {
                if let Err(error) = self.eval(list, &mut env.clone())? {
                    return self.find_failure(list, env, &error);
                }
                let before = self.found.conditions.len();
                self.each_element(list, func, env, "element", |s, body, env, step, _| match s
                    .eval(body, &mut env.clone())?
                {
                    Err(error) => {
                        s.within(step, |s| s.find_failure(body, env, &error))?;
                        Ok(false)
                    }
                    Ok(_) => Ok(true),
                })?;
                if self.found.conditions.len() == before {
                    return self.report_failure(expr, env, error);
                }
                Ok(())
            }
            (0xB0, Payload::Three(list, zero, func)) => {
                for part in [list, zero] {
                    if let Err(error) = self.eval(part, &mut env.clone())? {
                        return self.find_failure(part, env, &error);
                    }
                }
                let Ok(mut acc) = self.eval(zero, &mut env.clone())? else {
                    return self.report_failure(expr, env, error);
                };
                let Some((id, _)) = self.function(func).and_then(|(params, _)| params.first())
                else {
                    return self.report_failure(expr, env, error);
                };
                let id = *id;
                let before = self.found.conditions.len();
                self.each_element(list, func, env, "element", |s, body, env, step, _| {
                    let mut env = env.clone();
                    let element = env.get(&id).cloned().unwrap_or(Value::Unit);
                    env.insert(id, Value::Tuple(vec![acc.clone(), element].into()));
                    let element = s.names.name_arg(id, None);
                    s.names.name_folded(id, element);
                    match s.eval(body, &mut env.clone())? {
                        Err(error) => {
                            s.within(format!("fold, {step}"), |s| {
                                s.find_failure(body, &env, &error)
                            })?;
                            Ok(false)
                        }
                        Ok(value) => {
                            acc = value;
                            Ok(true)
                        }
                    }
                })?;
                if self.found.conditions.len() == before {
                    return self.report_failure(expr, env, error);
                }
                Ok(())
            }
            (_, payload) => {
                for part in strict_children_of(payload) {
                    if let Err(error) = self.eval(part, &mut env.clone())? {
                        return self.find_failure(part, env, &error);
                    }
                }
                self.report_failure(expr, env, error)
            }
        }
    }

    fn report_failure(&mut self, expr: &Expr, env: &Env, error: &EvalError) -> Found {
        let (text, named) = self.text(expr);
        let mut values = self.values(expr, env)?;
        self.add_named(&named, env, &mut values);
        let reason = match self.known_failure(expr, env)? {
            Some(reason) => reason,
            None => shorten(&error.to_string(), 300),
        };
        self.report(text, values, Some(reason));
        Ok(())
    }

    /// A plain sentence for the failures contract authors meet most.
    fn known_failure(&mut self, expr: &Expr, env: &Env) -> Result<Option<String>, NotExplained> {
        let Expr::Op(node) = expr else {
            return Ok(None);
        };
        let holds = |what: String, stored: &SigmaType, asked: &SigmaType| {
            format!(
                "{what} holds {}, the script reads {}",
                type_text(stored),
                type_text(asked)
            )
        };
        Ok(match (node.opcode, &node.payload) {
            (0xE4, Payload::One(option)) => {
                let what = match &**option {
                    Expr::Op(IrNode {
                        payload: Payload::ExtractRegisterAs { input, reg_id, .. },
                        ..
                    }) => format!("register R{reg_id} of {} is not set", self.box_name(input)),
                    Expr::Op(IrNode {
                        payload: Payload::GetVar { var_id, .. },
                        ..
                    }) => format!("context variable {var_id} of this input is not set"),
                    _ => "the value is not defined".to_owned(),
                };
                Some(what)
            }
            (_, Payload::ExtractRegisterAs { input, reg_id, tpe }) => {
                let Ok(value) = self.eval(input, &mut env.clone())? else {
                    return Ok(None);
                };
                let stored = usize::from(*reg_id)
                    .checked_sub(4)
                    .zip(resolve_box(&value, self.ctx).ok())
                    .and_then(|(at, held)| held.registers.get(at)?.as_ref())
                    .map(|register| register.tpe.clone());
                let name = self.box_name(input);
                stored
                    .filter(|stored| stored != tpe)
                    .map(|stored| holds(format!("register R{reg_id} of {name}"), &stored, tpe))
            }
            (_, Payload::GetVar { var_id, tpe }) => self
                .ctx
                .extension
                .get(var_id)
                .filter(|(stored, _)| stored != tpe)
                .map(|(stored, _)| holds(format!("context variable {var_id}"), stored, tpe)),
            (_, Payload::ByIndex { input, index, .. }) => {
                let coll = self.eval(input, &mut env.clone())?;
                let index = self.eval(index, &mut env.clone())?;
                match (coll, index) {
                    (Ok(coll), Ok(Value::Int(index))) => {
                        let len = super::cost::collection_len(&coll, self.ctx);
                        let outside = usize::try_from(index).map_or(true, |i| i >= len);
                        outside.then(|| match len {
                            0 => format!("there is no element {index}, the collection is empty"),
                            1 => format!("there is no element {index}, the collection has 1"),
                            _ => format!("there is no element {index}, the collection has {len}"),
                        })
                    }
                    _ => None,
                }
            }
            (_, Payload::DeserializeContext { id, .. }) if !self.ctx.extension.contains_key(id) => {
                Some(format!("context variable {id} of this input is not set"))
            }
            (0x9D | 0x9E, Payload::Two(_, divisor)) => {
                match self.eval(divisor, &mut env.clone())? {
                    Ok(Value::Byte(0) | Value::Short(0) | Value::Int(0) | Value::Long(0)) => {
                        Some("division by zero".to_owned())
                    }
                    _ => None,
                }
            }
            _ => None,
        })
    }

    fn box_name(&self, input: &Expr) -> String {
        self.short_name(input)
            .unwrap_or_else(|| "the box".to_owned())
    }
}

/// `a || b || c` is nested to the left; its parts are equal alternatives.
fn flatten_or<'t>(expr: &'t Expr, items: &mut Vec<&'t Expr>) {
    match expr {
        Expr::Op(IrNode {
            opcode: 0xEC,
            payload: Payload::Two(left, right),
        }) if items.len() < 32 => {
            flatten_or(left, items);
            flatten_or(right, items);
        }
        _ => items.push(expr),
    }
}

/// Parts whose value adds nothing to their name.
fn says_itself(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Op(IrNode {
            opcode: 0xA4 | 0xA5 | 0xA7 | 0xDD | 0xFE | 0xD9,
            ..
        })
    )
}
