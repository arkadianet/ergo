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

use std::rc::Rc;
use std::time::Instant;

use ergo_primitives::cost::CostAccumulator;
use ergo_ser::ergo_tree::ErgoTree;
use ergo_ser::opcode::{Expr, IrNode, Payload};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{SigmaBoolean, SigmaValue};

use super::dispatch::{
    eval_expr, inline_placeholders, substitute_deserialize, tree_has_deserialize,
};
use super::eval_ctx::EvalCtx;
use super::helpers::{reject_sstring, resolve_box, Elements};
use super::opcodes::binding::{
    bind_block_item, block_item, check_closure_arg, check_closure_result,
};
use super::types::*;
use text::{
    is_constant, shorten, strict_children_of, type_text, value_text, Meaning, Names, Place,
};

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
    /// Only the result of the whole script is known.
    pub whole_script: bool,
}

impl Explanation {
    /// Show a known false result or evaluator error without executing any
    /// part of the script. The printer bounds both work and output. Do not
    /// infer which arm of a branch ran or which subexpression failed.
    pub fn whole_script(tree: &ErgoTree, ctx: &ReductionContext<'_>, error: Option<&str>) -> Self {
        let (text, _) = text::expression(
            &tree.body,
            &Names::default(),
            &Place::default().names,
            &tree.constants,
            ctx,
            EXPRESSION_CHARS,
        );
        Self {
            conditions: vec![FailedCondition {
                text,
                values: Vec::new(),
                path: Vec::new(),
                error: error.map(str::to_owned),
            }],
            whole_script: true,
            more: false,
        }
    }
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
        failure: real.err(),
        found: Explanation::default(),
    };
    let root = Place::default();
    let value = search.eval(body, &root)?;
    match (&value, real) {
        (Ok(Value::SigmaProp(ours)), Ok(real)) if **ours == *real => {
            let value = Value::SigmaProp(ours.clone());
            search.follow(body, &root, &value)?;
        }
        (Err(ours), Err(real)) if ours.to_string() == real => {
            search.find_failure(body, &root, ours)?;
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
    /// The error that ended the script, if one did.
    failure: Option<&'s str>,
    found: Explanation,
}

/// A function the script writes out, evaluated.
struct Callee<'t> {
    closure: Rc<Closure>,
    body: &'t Expr,
    /// Where the function is defined: a call sees the variables of that place,
    /// not those of the caller.
    place: Place,
}

type Found = Result<(), NotExplained>;
/// The outer error ends the search, the inner one is the script's.
type Evaluated<T> = Result<Result<T, EvalError>, NotExplained>;

impl<'t> Search<'_, 't> {
    fn eval(&mut self, expr: &Expr, place: &Place) -> Evaluated<Value> {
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
            &mut place.env.clone(),
            &mut depth,
            self.cost,
            &mut None,
        );
        if depth.needs_more_stack() {
            return Err(NotExplained::TooDeep);
        }
        within_bounds(result)
    }

    /// Bind the `val` `id` of a block in `place`, with the checks of the
    /// interpreter.
    fn bind(&mut self, place: &mut Place, id: u32, rhs: &'t Expr, value: Value) -> Evaluated<()> {
        let defined_at = place.clone();
        let mut cx = EvalCtx {
            ctx: self.ctx,
            constants: self.constants,
            env: &mut place.env,
            depth: &mut EvalDepth::own_stack(),
            cost: self.cost,
            trace: &mut None,
        };
        let bound = bind_block_item(id, rhs, value, &mut cx, &mut Vec::new());
        if bound.is_ok() {
            place.names.bind(id, self.names.define(rhs, defined_at));
        }
        within_bounds(bound)
    }

    /// The function that `func` evaluates to; `None` if the script does not
    /// write it out at one place.
    fn callee(&mut self, func: &'t Expr, place: &Place) -> Evaluated<Option<Callee<'t>>> {
        let closure = match self.eval(func, place)? {
            Ok(Value::Func(closure)) => closure,
            Ok(_) => return Ok(Ok(None)),
            Err(error) => return Ok(Err(error)),
        };
        Ok(Ok(self.resolve_callee(func, place, closure)))
    }

    /// Find the source of a function that has already been evaluated.
    fn resolve_callee(
        &self,
        func: &'t Expr,
        place: &Place,
        closure: Rc<Closure>,
    ) -> Option<Callee<'t>> {
        let (mut expr, mut names) = (func, place.names.clone());
        for _ in 0..4 {
            let Expr::Op(IrNode { payload, .. }) = expr else {
                break;
            };
            match payload {
                Payload::FuncValue { body, .. } => {
                    let env = closure.captured_env.clone();
                    return Some(Callee {
                        closure,
                        body,
                        place: Place { env, names },
                    });
                }
                Payload::ValUse { id } => match self.names.definition(&names, *id) {
                    Some((rhs, defined_at)) => {
                        let outer = defined_at.names.clone();
                        (expr, names) = (rhs, outer);
                    }
                    None => break,
                },
                _ => break,
            }
        }
        None
    }

    /// The place at which the body of `callee` runs for `arg`. The error is that
    /// of the interpreter's check of the argument.
    fn enter(
        &mut self,
        callee: &Callee<'t>,
        arg: Value,
        meaning: impl FnOnce(&Names<'t>, u32) -> Meaning<'t>,
    ) -> Result<Place, EvalError> {
        check_closure_arg(&callee.closure.param_types, &arg, self.ctx)?;
        let mut place = callee.place.clone();
        // The interpreter makes functions of one parameter only.
        if let Some(id) = callee.closure.params.first() {
            let meaning = meaning(&self.names, *id);
            place.env.insert(*id, arg);
            place.names.bind(*id, self.names.add(meaning));
        }
        Ok(place)
    }

    /// What the call returns whose body gave `value`.
    fn returned(&self, callee: &Callee<'t>, value: Value) -> Result<Value, EvalError> {
        let value = reject_sstring(value)?;
        check_closure_result(&callee.closure.body, value, self.ctx)
    }

    fn text(&self, expr: &Expr, place: &Place) -> (String, Vec<u32>) {
        text::expression(
            expr,
            &self.names,
            &place.names,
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

    /// Run `look`, and forget the names that it binds.
    fn scoped<T>(&mut self, look: impl FnOnce(&mut Self) -> T) -> T {
        let open = self.names.len();
        let result = look(self);
        self.names.truncate(open);
        result
    }

    /// Look into `expr`, whose value at `place` is `value`, for what makes it
    /// false, or for the false alternatives of what it leaves to prove.
    fn follow(&mut self, expr: &'t Expr, place: &Place, value: &Value) -> Found {
        let Some(state) = truth(value).filter(|t| *t != Truth::True) else {
            return Ok(());
        };
        if self.full() {
            return Ok(());
        }
        self.level += 1;
        let before = self.found.conditions.len();
        if self.level <= MAX_LEVEL {
            self.scoped(|s| s.follow_node(expr, place, value, state))?;
        }
        if state == Truth::False && self.found.conditions.len() == before && !self.found.more {
            self.report_false(expr, place)?;
        }
        self.level -= 1;
        Ok(())
    }

    fn follow_node(&mut self, expr: &'t Expr, place: &Place, value: &Value, state: Truth) -> Found {
        let Expr::Op(node) = expr else {
            return Ok(());
        };
        match (node.opcode, &node.payload) {
            (_, Payload::BlockValue { items, result }) => {
                let mut place = place.clone();
                for item in items {
                    let Ok((id, rhs)) = block_item(item) else {
                        return Ok(());
                    };
                    let Ok(bound) = self.eval(rhs, &place)? else {
                        return Ok(());
                    };
                    if self.bind(&mut place, id, rhs, bound)?.is_err() {
                        return Ok(());
                    }
                }
                self.follow(result, &place, value)
            }
            (_, Payload::ValUse { id }) => match self.definition(*id, place) {
                Some((definition, defined_at)) => self.follow(definition, &defined_at, value),
                None => Ok(()),
            },
            (0x95, Payload::Three(condition, then, other)) => {
                let Ok(Value::Bool(taken)) = self.eval(condition, place)? else {
                    return Ok(());
                };
                let step = format!("because ({}) is {taken}", self.text(condition, place).0);
                let branch = if taken { then } else { other };
                self.within(step, |s| s.follow(branch, place, value))
            }
            (0xD1, Payload::One(inner)) => {
                let Ok(value) = self.eval(inner, place)? else {
                    return Ok(());
                };
                self.follow(inner, place, &value)
            }
            (0x96, Payload::One(list)) => match self.items_of(list, place) {
                Some((items, place)) => self.follow_all(&items, &place, state),
                None => Ok(()),
            },
            (0xEA, Payload::SigmaCollection { items }) => {
                self.follow_all(&items.iter().collect::<Vec<_>>(), place, state)
            }
            (0xED, Payload::Two(left, right)) => self.follow_all(&[left, right], place, state),
            (0x97, Payload::One(list)) => match self.items_of(list, place) {
                Some((items, place)) => self.follow_any(&items, &place, "alternative"),
                None => Ok(()),
            },
            (0xEB, Payload::SigmaCollection { items }) => {
                self.follow_any(&items.iter().collect::<Vec<_>>(), place, "alternative")
            }
            (0xEC, Payload::Two(left, right)) => {
                let mut items = Vec::new();
                flatten_or(left, &mut items);
                flatten_or(right, &mut items);
                self.follow_any(&items, place, "alternative")
            }
            (0x98, Payload::Two(needed, list)) => {
                let needed = match self.eval(needed, place)? {
                    Ok(value) => value_text(&value, self.ctx),
                    Err(_) => return Ok(()),
                };
                match self.items_of(list, place) {
                    Some((items, place)) => {
                        self.follow_any(&items, &place, &format!("atLeast({needed}), member"))
                    }
                    None => Ok(()),
                }
            }
            (_, Payload::FuncApply { func, args }) => {
                let (Ok(Some(callee)), [arg]) = (self.callee(func, place)?, args.as_slice()) else {
                    return Ok(());
                };
                let Ok(value_of_arg) = self.eval(arg, place)? else {
                    return Ok(());
                };
                let name = self.short_name(arg, place);
                match self.enter(&callee, value_of_arg, |_, _| Meaning::Parameter(name)) {
                    Ok(inside) => self.follow(callee.body, &inside, value),
                    Err(_) => Ok(()),
                }
            }
            (0xAF, Payload::Two(list, func)) => {
                self.each_element(list, func, place, |s, callee, inside, step, _| {
                    let Ok(value) = s.eval(callee.body, inside)? else {
                        return Ok(false);
                    };
                    if truth(&value) != Some(Truth::False) {
                        return Ok(true);
                    }
                    s.within(step, |s| s.follow(callee.body, inside, &value))?;
                    Ok(false)
                })
            }
            (0xAE, Payload::Two(list, func)) => {
                self.each_element(list, func, place, |s, callee, inside, step, len| {
                    if len > MAX_EXISTS_ITEMS {
                        return Ok(false);
                    }
                    let Ok(value) = s.eval(callee.body, inside)? else {
                        return Ok(false);
                    };
                    s.within(format!("exists, {step}"), |s| {
                        s.follow(callee.body, inside, &value)
                    })?;
                    Ok(true)
                })
            }
            _ => Ok(()),
        }
    }

    /// Every part has to hold.
    fn follow_all(&mut self, items: &[&'t Expr], place: &Place, state: Truth) -> Found {
        for item in items {
            // A lazy `&&` may guard its right side, which can fail then.
            let Ok(value) = self.eval(item, place)? else {
                continue;
            };
            if truth(&value) == Some(state) {
                self.follow(item, place, &value)?;
            }
        }
        Ok(())
    }

    /// One part, or some of them, would be enough.
    fn follow_any(&mut self, items: &[&'t Expr], place: &Place, name: &str) -> Found {
        for (i, item) in items.iter().enumerate() {
            let Ok(value) = self.eval(item, place)? else {
                continue;
            };
            let step = format!("{name} {} of {}", i + 1, items.len());
            self.within(step, |s| s.follow(item, place, &value))?;
        }
        Ok(())
    }

    /// The right side of the `val` that variable `id` is, and the place at which
    /// it was evaluated.
    fn definition(&self, id: u32, place: &Place) -> Option<(&'t Expr, Place)> {
        let (rhs, defined_at) = self.names.definition(&place.names, id)?;
        Some((rhs, defined_at.clone()))
    }

    /// The items of a collection written out in the script, and the place at
    /// which it is.
    fn items_of(&self, list: &'t Expr, place: &Place) -> Option<(Vec<&'t Expr>, Place)> {
        let written = |expr: &'t Expr| match expr {
            Expr::Op(IrNode {
                payload: Payload::ConcreteCollection { items, .. },
                ..
            }) => Some(items.iter().collect()),
            _ => None,
        };
        if let Expr::Op(IrNode {
            payload: Payload::ValUse { id },
            ..
        }) = list
        {
            // One step is enough: the compiler does not chain names.
            let (definition, defined_at) = self.definition(*id, place)?;
            return Some((written(definition)?, defined_at));
        }
        Some((written(list)?, place.clone()))
    }

    fn short_name(&self, expr: &Expr, place: &Place) -> Option<String> {
        let (text, named) = self.text(expr, place);
        let short = text.chars().count() <= 60 && named.is_empty() && !text.contains('…');
        short.then(|| {
            if text.contains(' ') {
                format!("({text})")
            } else {
                text
            }
        })
    }

    /// Run `look` at the place of each call of `func` for the elements of
    /// `list`, in order, until it says to stop or a call takes no such element.
    fn each_element(
        &mut self,
        list: &'t Expr,
        func: &'t Expr,
        place: &Place,
        mut look: impl FnMut(
            &mut Self,
            &Callee<'t>,
            &Place,
            String,
            usize,
        ) -> Result<bool, NotExplained>,
    ) -> Found {
        let Ok(coll) = self.eval(list, place)? else {
            return Ok(());
        };
        let Ok(Some(callee)) = self.callee(func, place)? else {
            return Ok(());
        };
        let len = super::cost::collection_len(&coll, self.ctx);
        let Ok((_, elements)) = Elements::of(coll, self.ctx) else {
            return Ok(());
        };
        let name = self.short_name(list, place);
        for (i, element) in elements.enumerate() {
            self.take_element()?;
            let name = name.as_ref().map(|name| format!("{name}({i})"));
            let go_on = self.scoped(|s| {
                match s.enter(&callee, element, |_, _| Meaning::Parameter(name)) {
                    Ok(inside) => look(s, &callee, &inside, format!("element {i} of {len}"), len),
                    Err(_) => Ok(false),
                }
            })?;
            if !go_on {
                break;
            }
        }
        Ok(())
    }

    fn take_element(&mut self) -> Found {
        self.elements_left = self
            .elements_left
            .checked_sub(1)
            .ok_or(NotExplained::Budget)?;
        Ok(())
    }

    /// The values of the parts of `expr` that do not say their own value.
    fn values(
        &mut self,
        expr: &Expr,
        place: &Place,
    ) -> Result<Vec<(String, String)>, NotExplained> {
        let Expr::Op(node) = expr else {
            return Ok(Vec::new());
        };
        // `!(a == b)`: the sides say more than the comparison.
        if let (0xEF, Payload::One(inner)) = (node.opcode, &node.payload) {
            return self.values(inner, place);
        }
        let mut values = Vec::new();
        for part in strict_children_of(&node.payload).into_iter().take(4) {
            if is_constant(part) || says_itself(part) {
                continue;
            }
            if let Ok(value) = self.eval(part, place)? {
                if matches!(value, Value::Func(_)) {
                    continue;
                }
                let value = value_text(&value, self.ctx);
                values.push((self.text(part, place).0, value));
            }
        }
        Ok(values)
    }

    /// Say what the names in `text` stand for.
    fn add_named(
        &self,
        text: &str,
        named: &[u32],
        place: &Place,
        values: &mut Vec<(String, String)>,
    ) {
        for id in named.iter().take(4) {
            for (name, value) in self.names.values_in(text, *id, place) {
                let value = value_text(&value, self.ctx);
                values.retain(|(expression, _)| *expression != name);
                let expression = match self.meaning(*id, place) {
                    Some(meaning) if meaning != name => format!("{name} = {meaning}"),
                    _ => name,
                };
                values.push((expression, value));
            }
        }
    }

    /// The definition of variable `id` as text, if the names in it mean at
    /// `place` what they mean there.
    fn meaning(&self, id: u32, place: &Place) -> Option<String> {
        let (rhs, defined_at) = self.names.definition(&place.names, id)?;
        let (text, named) = self.text(rhs, defined_at);
        let same = |id: &u32| defined_at.names.agrees(&place.names, *id);
        named.iter().all(same).then(|| shorten(&text, 120))
    }

    fn report_false(&mut self, expr: &Expr, place: &Place) -> Found {
        // What is quoted must be false on its own, too.
        match self.eval(expr, place)? {
            Ok(value) if truth(&value) == Some(Truth::False) => {}
            _ => return Err(NotExplained::Differs),
        }
        let (text, named) = self.text(expr, place);
        let mut values = self.values(expr, place)?;
        self.add_named(&text, &named, place, &mut values);
        let always = "the script says false here whatever the transaction is";
        let error = is_constant(expr).then(|| always.to_owned());
        self.report(text, values, error);
        Ok(())
    }

    /// If `part` fails at `place`, find the smallest part of it that does.
    fn descend(&mut self, part: &'t Expr, place: &Place) -> Result<bool, NotExplained> {
        match self.eval(part, place)? {
            Err(error) => self.find_failure(part, place, &error).map(|()| true),
            Ok(_) => Ok(false),
        }
    }

    /// Find the smallest part of `expr` that fails, given that it fails with
    /// `error` at `place`. The parts are tried in the interpreter's order, and
    /// one that it leaves out is not tried.
    fn find_failure(&mut self, expr: &'t Expr, place: &Place, error: &EvalError) -> Found {
        self.level += 1;
        if self.level > MAX_LEVEL {
            return Err(NotExplained::TooDeep);
        }
        if self.failure != Some(error.to_string().as_str()) {
            return Err(NotExplained::Differs);
        }
        let found = self.scoped(|s| s.failing_part(expr, place))?;
        if !found {
            let reason = self.known_failure(expr, place)?;
            self.report_failure(expr, place, error, reason)?;
        }
        Ok(())
    }

    /// Look for a failing part of `expr`; `false` if `expr` fails itself.
    fn failing_part(&mut self, expr: &'t Expr, place: &Place) -> Result<bool, NotExplained> {
        let Expr::Op(node) = expr else {
            return Ok(false);
        };
        match (node.opcode, &node.payload) {
            (_, Payload::BlockValue { items, result }) => {
                let mut place = place.clone();
                for item in items {
                    let Ok((id, rhs)) = block_item(item) else {
                        return Ok(false);
                    };
                    let value = match self.eval(rhs, &place)? {
                        Ok(value) => value,
                        Err(error) => {
                            return self.find_failure(rhs, &place, &error).map(|()| true);
                        }
                    };
                    let defined_at = place.clone();
                    if let Err(error) = self.bind(&mut place, id, rhs, value)? {
                        // The right side has a value, but no `val` can hold it.
                        self.report_failure(rhs, &defined_at, &error, None)?;
                        return Ok(true);
                    }
                }
                self.descend(result, &place)
            }
            (0x95, Payload::Three(condition, then, other)) => match self.eval(condition, place)? {
                Err(error) => self.find_failure(condition, place, &error).map(|()| true),
                Ok(Value::Bool(taken)) => {
                    let step = format!("because ({}) is {taken}", self.text(condition, place).0);
                    let branch = if taken { then } else { other };
                    self.path.push(step);
                    let found = self.descend(branch, place);
                    self.path.pop();
                    found
                }
                Ok(_) => Ok(false),
            },
            (_, Payload::FuncApply { func, args }) => {
                // FuncApply checks the callee and arity before evaluating any
                // argument. Resolving a closure's source is only needed later,
                // when the failure could be in its body.
                let closure = match self.eval(func, place)? {
                    Err(error) => return self.find_failure(func, place, &error).map(|()| true),
                    Ok(Value::Func(closure)) if closure.params.len() == args.len() => closure,
                    Ok(_) => return Ok(false),
                };
                let [arg] = args.as_slice() else {
                    return Ok(false);
                };
                let value = match self.eval(arg, place)? {
                    Ok(value) => value,
                    Err(error) => {
                        return self.find_failure(arg, place, &error).map(|()| true);
                    }
                };
                let Some(callee) = self.resolve_callee(func, place, closure) else {
                    return Ok(false);
                };
                let name = self.short_name(arg, place);
                match self.enter(&callee, value, |_, _| Meaning::Parameter(name)) {
                    Ok(inside) => self.descend(callee.body, &inside),
                    Err(_) => Ok(false),
                }
            }
            (0xAD | 0xAE | 0xAF | 0xB5, Payload::Two(list, func)) => {
                if self.descend(list, place)? || self.descend(func, place)? {
                    return Ok(true);
                }
                let mut found = false;
                self.each_element(list, func, place, |s, callee, inside, step, _| {
                    match s.eval(callee.body, inside)? {
                        Err(error) => {
                            found = true;
                            s.within(step, |s| s.find_failure(callee.body, inside, &error))?;
                            Ok(false)
                        }
                        Ok(value) => Ok(s.returned(callee, value).is_ok()),
                    }
                })?;
                Ok(found)
            }
            (0xB0, Payload::Three(list, zero, func)) => {
                for part in [list, zero, func] {
                    if self.descend(part, place)? {
                        return Ok(true);
                    }
                }
                self.failing_fold(list, zero, func, place)
            }
            (
                _,
                Payload::ByIndex {
                    input,
                    index,
                    default,
                },
            ) => {
                if self.descend(input, place)? || self.descend(index, place)? {
                    return Ok(true);
                }
                let Some(default) = default else {
                    return Ok(false);
                };
                // Before version 3 a default is evaluated in any case.
                let used =
                    !self.ctx.is_v3_ergo_tree() || self.outside(input, index, place)?.is_some();
                Ok(used && self.descend(default, place)?)
            }
            (0xE5, Payload::Two(option, default)) => {
                if self.descend(option, place)? {
                    return Ok(true);
                }
                let used = !self.ctx.is_v3_ergo_tree()
                    || matches!(self.eval(option, place)?, Ok(Value::Opt(None)));
                Ok(used && self.descend(default, place)?)
            }
            // The right side of `&&` and `||` fails only if it is evaluated:
            // the left side did not fail, and it decides nothing.
            (_, payload) => {
                for part in strict_children_of(payload) {
                    if self.descend(part, place)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }

    fn failing_fold(
        &mut self,
        list: &'t Expr,
        zero: &'t Expr,
        func: &'t Expr,
        place: &Place,
    ) -> Result<bool, NotExplained> {
        let (Ok(coll), Ok(mut so_far)) = (self.eval(list, place)?, self.eval(zero, place)?) else {
            return Ok(false);
        };
        let Ok(Some(callee)) = self.callee(func, place)? else {
            return Ok(false);
        };
        let len = super::cost::collection_len(&coll, self.ctx);
        let Ok((_, elements)) = Elements::of(coll, self.ctx) else {
            return Ok(false);
        };
        let name = self.short_name(list, place);
        for (i, element) in elements.enumerate() {
            self.take_element()?;
            let open = self.names.len();
            let arg = Value::Tuple(vec![so_far, element].into());
            let element = name.as_ref().map(|name| format!("{name}({i})"));
            let inside = self.enter(&callee, arg, |names, id| Meaning::Folded {
                element,
                so_far: names.so_far(id),
            });
            let Ok(inside) = inside else {
                return Ok(false);
            };
            match self.eval(callee.body, &inside)? {
                Err(error) => {
                    let step = format!("fold, element {i} of {len}");
                    self.within(step, |s| s.find_failure(callee.body, &inside, &error))?;
                    return Ok(true);
                }
                Ok(value) => match self.returned(&callee, value) {
                    Ok(value) => so_far = value,
                    Err(_) => return Ok(false),
                },
            }
            self.names.truncate(open);
        }
        Ok(false)
    }

    /// Say that `expr` fails with `error`, in the words of `reason` if there are.
    fn report_failure(
        &mut self,
        expr: &Expr,
        place: &Place,
        error: &EvalError,
        reason: Option<String>,
    ) -> Found {
        let error = error.to_string();
        if self.failure != Some(error.as_str()) {
            return Err(NotExplained::Differs);
        }
        let (text, named) = self.text(expr, place);
        let mut values = self.values(expr, place)?;
        self.add_named(&text, &named, place, &mut values);
        let reason = reason.unwrap_or_else(|| shorten(&error, 300));
        self.report(text, values, Some(reason));
        Ok(())
    }

    /// The index and the length of the collection, if the index is outside.
    fn outside(
        &mut self,
        input: &Expr,
        index: &Expr,
        place: &Place,
    ) -> Result<Option<(i32, usize)>, NotExplained> {
        let (Ok(coll), Ok(Value::Int(index))) =
            (self.eval(input, place)?, self.eval(index, place)?)
        else {
            return Ok(None);
        };
        let len = super::cost::collection_len(&coll, self.ctx);
        let outside = usize::try_from(index).map_or(true, |i| i >= len);
        Ok(outside.then_some((index, len)))
    }

    /// A plain sentence for the failures contract authors meet most. The parts
    /// of `expr` did not fail.
    fn known_failure(
        &mut self,
        expr: &Expr,
        place: &Place,
    ) -> Result<Option<String>, NotExplained> {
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
                if !matches!(self.eval(option, place)?, Ok(Value::Opt(None))) {
                    return Ok(None);
                }
                let what = match &**option {
                    Expr::Op(IrNode {
                        payload: Payload::ExtractRegisterAs { input, reg_id, .. },
                        ..
                    }) => format!(
                        "register R{reg_id} of {} is not set",
                        self.box_name(input, place)
                    ),
                    Expr::Op(IrNode {
                        payload: Payload::GetVar { var_id, .. },
                        ..
                    }) => format!("context variable {var_id} of this input is not set"),
                    _ => "the value is not defined".to_owned(),
                };
                Some(what)
            }
            (_, Payload::ExtractRegisterAs { input, reg_id, tpe }) => {
                let Ok(value) = self.eval(input, place)? else {
                    return Ok(None);
                };
                let stored = usize::from(*reg_id)
                    .checked_sub(4)
                    .zip(resolve_box(&value, self.ctx).ok())
                    .and_then(|(at, held)| held.registers.get(at)?.as_ref())
                    .map(|register| register.tpe.clone());
                let name = self.box_name(input, place);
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
            (
                _,
                Payload::ByIndex {
                    input,
                    index,
                    default: None,
                },
            ) => self
                .outside(input, index, place)?
                .map(|(index, len)| match len {
                    0 => format!("there is no element {index}, the collection is empty"),
                    1 => format!("there is no element {index}, the collection has 1"),
                    _ => format!("there is no element {index}, the collection has {len}"),
                }),
            (_, Payload::DeserializeContext { id, .. }) if !self.ctx.extension.contains_key(id) => {
                Some(format!("context variable {id} of this input is not set"))
            }
            (0x9D | 0x9E, Payload::Two(_, divisor)) => match self.eval(divisor, place)? {
                Ok(Value::Byte(0) | Value::Short(0) | Value::Int(0) | Value::Long(0)) => {
                    Some("division by zero".to_owned())
                }
                _ => None,
            },
            _ => None,
        })
    }

    fn box_name(&self, input: &Expr, place: &Place) -> String {
        self.short_name(input, place)
            .unwrap_or_else(|| "the box".to_owned())
    }
}

fn within_bounds<T>(result: Result<T, EvalError>) -> Evaluated<T> {
    match result {
        Err(error) if is_bound(&error) => Err(NotExplained::Budget),
        result => Ok(result),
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

#[cfg(test)]
mod tests;
