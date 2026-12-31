//! Explanations against the interpreter. The texts and values of an explanation
//! are read back by a small evaluator of their own, which knows neither the
//! tree nor the interpreter: what a condition quotes must give the result the
//! explanation reports.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use ergo_primitives::cost::JitCost;

use super::*;
use crate::reduce::{reduce_ergo_tree_with_context_and_cost, VerifySpendingError};

// ----- helpers: scripts -----

const HEIGHT: i32 = 7;

fn op(opcode: u8, payload: Payload) -> Expr {
    Expr::Op(IrNode { opcode, payload })
}

fn int(n: i32) -> Expr {
    Expr::Const {
        tpe: SigmaType::SInt,
        val: SigmaValue::Int(n),
    }
}

fn height() -> Expr {
    op(0xA3, Payload::Zero)
}

fn one(opcode: u8, a: Expr) -> Expr {
    op(opcode, Payload::One(Box::new(a)))
}

fn two(opcode: u8, a: Expr, b: Expr) -> Expr {
    op(opcode, Payload::Two(Box::new(a), Box::new(b)))
}

fn three(opcode: u8, a: Expr, b: Expr, c: Expr) -> Expr {
    op(
        opcode,
        Payload::Three(Box::new(a), Box::new(b), Box::new(c)),
    )
}

fn var(id: u32) -> Expr {
    op(0x72, Payload::ValUse { id })
}

fn block(vals: Vec<(u32, Expr)>, result: Expr) -> Expr {
    let items = vals.into_iter().map(|(id, rhs)| {
        let rhs = Box::new(rhs);
        op(0xD6, Payload::ValDef { id, tpe: None, rhs })
    });
    op(
        0xD8,
        Payload::BlockValue {
            items: items.collect(),
            result: Box::new(result),
        },
    )
}

fn lambda(id: u32, tpe: SigmaType, body: Expr) -> Expr {
    op(
        0xD9,
        Payload::FuncValue {
            args: vec![(id, Some(tpe))],
            body: Box::new(body),
        },
    )
}

fn call(func: Expr, arg: Expr) -> Expr {
    op(
        0xDA,
        Payload::FuncApply {
            func: Box::new(func),
            args: vec![arg],
        },
    )
}

fn coll(elem_type: SigmaType, items: Vec<Expr>) -> Expr {
    op(0x83, Payload::ConcreteCollection { elem_type, items })
}

fn ints(items: Vec<Expr>) -> Expr {
    coll(SigmaType::SInt, items)
}

fn at(list: Expr, index: Expr, default: Option<Expr>) -> Expr {
    op(
        0xB2,
        Payload::ByIndex {
            input: Box::new(list),
            index: Box::new(index),
            default: default.map(Box::new),
        },
    )
}

fn variable(var_id: u8) -> Expr {
    let tpe = SigmaType::SInt;
    op(0xE3, Payload::GetVar { var_id, tpe })
}

/// What the interpreter says about `body`, and the explanation of it.
fn explained(body: Expr, version: u8) -> (Result<SigmaBoolean, String>, Explanation) {
    let tree = ErgoTree {
        version,
        has_size: version > 0,
        constant_segregation: false,
        reserved_header_bits: 0,
        has_deserialize: Default::default(),
        read_types: Default::default(),
        constants: vec![],
        body: one(0xD1, body),
    };
    let mut ctx = ReductionContext::minimal(HEIGHT as u32, 0);
    ctx.ergo_tree_version = version;
    // Variable 1 is set, variable 2 is not.
    ctx.extension
        .insert(1, (SigmaType::SInt, SigmaValue::Int(4)));
    let cost = || CostAccumulator::new(JitCost::from_jit(100_000_000));
    let real = reduce_ergo_tree_with_context_and_cost(&tree, &ctx, &mut cost());
    let real = real.map_err(|error| match error {
        VerifySpendingError::Eval(error) => error.to_string(),
        error => panic!("{error}"),
    });
    if real == Ok(SigmaBoolean::TrivialProp(true)) {
        return (real, Explanation::default());
    }
    let limits = ExplainLimits {
        max_conditions: 12,
        max_elements: 1_000,
        deadline: Instant::now() + Duration::from_secs(60),
    };
    let told = real.as_ref().map_err(String::as_str);
    let explanation = explain_script(&tree, &ctx, told, &mut cost(), limits)
        .unwrap_or_else(|reason| panic!("{reason}: {real:?} for {:?}", tree.body));
    (real, explanation)
}

// ----- helpers: reading an explanation back -----

#[derive(Debug, Clone, PartialEq)]
enum Val {
    Int(i32),
    Bool(bool),
    List(Vec<Val>),
    Pair(Box<(Val, Val)>),
    Opt(Option<Box<Val>>),
    Lambda(String, Rc<Vec<String>>, Known),
}

type Known = BTreeMap<String, Val>;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Stop {
    Overflow,
    DivisionByZero,
    NoElement,
    NotSet,
    /// The text leaves something out, or is no expression.
    Unreadable,
}

type Read<T> = Result<T, Stop>;

fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(first) = rest.chars().next() {
        let word = |c: char| c.is_alphanumeric() || c == '\'' || c == '_';
        let len = if rest.starts_with("<result") {
            rest.find('>').map_or(rest.len(), |end| end + 1)
        } else if first == '-' && rest[1..].starts_with(|c: char| c.is_ascii_digit()) {
            1 + rest[1..].find(|c| !word(c)).unwrap_or(rest.len() - 1)
        } else if word(first) {
            rest.find(|c| !word(c)).unwrap_or(rest.len())
        } else if ["<=", ">=", "==", "!=", "&&", "||", "=>"]
            .iter()
            .any(|op| rest.starts_with(op))
        {
            2
        } else {
            first.len_utf8()
        };
        if !first.is_whitespace() {
            out.push(rest[..len].to_owned());
        }
        rest = &rest[len..];
    }
    out
}

struct Reader<'a> {
    tokens: &'a [String],
    at: usize,
    known: Known,
    /// `false` in a part that the script does not evaluate.
    live: bool,
}

/// The value of `text`, where the names in it have the values `known`.
fn read(text: &str, known: &Known) -> Read<Val> {
    let tokens = tokens(text);
    if tokens.iter().any(|t| t == "…") {
        return Err(Stop::Unreadable);
    }
    run(&tokens, known.clone())
}

fn run(tokens: &[String], known: Known) -> Read<Val> {
    let mut reader = Reader {
        tokens,
        at: 0,
        known,
        live: true,
    };
    let value = reader.expression(0)?;
    match reader.at == tokens.len() {
        true => Ok(value),
        false => Err(Stop::Unreadable),
    }
}

const LEVELS: [&[&str]; 5] = [
    &["||"],
    &["&&"],
    &["<", "<=", ">", ">=", "==", "!="],
    &["+", "-"],
    &["*", "/", "%"],
];

impl Reader<'_> {
    fn peek(&self) -> &str {
        self.tokens.get(self.at).map_or("", String::as_str)
    }

    fn next(&mut self) -> Read<String> {
        let token = self.tokens.get(self.at).ok_or(Stop::Unreadable)?;
        self.at += 1;
        Ok(token.clone())
    }

    fn expect(&mut self, token: &str) -> Read<()> {
        match self.next()? == token {
            true => Ok(()),
            false => Err(Stop::Unreadable),
        }
    }

    /// Read a part that is evaluated only if `live`; else its value is any.
    fn lazy(&mut self, live: bool, level: usize) -> Read<Val> {
        let outer = self.live;
        self.live &= live;
        let value = self.expression(level);
        self.live = outer;
        value
    }

    fn stop(&self, stop: Stop, any: Val) -> Read<Val> {
        if self.live {
            Err(stop)
        } else {
            Ok(any)
        }
    }

    fn expression(&mut self, level: usize) -> Read<Val> {
        let Some(ops) = LEVELS.get(level) else {
            return self.tight();
        };
        let mut left = self.expression(level + 1)?;
        while ops.contains(&self.peek()) {
            let op = self.next()?;
            let live = match (op.as_str(), &left) {
                ("&&", left) => *left == Val::Bool(true),
                ("||", left) => *left == Val::Bool(false),
                _ => true,
            };
            let right = self.lazy(live, level + 1)?;
            left = match live {
                true => self.binary(&op, left, right)?,
                false => left,
            };
        }
        Ok(left)
    }

    fn binary(&self, op: &str, left: Val, right: Val) -> Read<Val> {
        let (a, b) = match (left, right) {
            (Val::Int(a), Val::Int(b)) => (a, b),
            (Val::Bool(_), Val::Bool(b)) if op == "&&" || op == "||" => return Ok(Val::Bool(b)),
            (a, b) if op == "==" => return Ok(Val::Bool(a == b)),
            (a, b) if op == "!=" => return Ok(Val::Bool(a != b)),
            _ => return self.stop(Stop::Unreadable, Val::Int(0)),
        };
        let checked = |result: Option<i32>, stop| match result {
            Some(n) => Ok(Val::Int(n)),
            None => self.stop(stop, Val::Int(0)),
        };
        match op {
            "+" => checked(a.checked_add(b), Stop::Overflow),
            "-" => checked(a.checked_sub(b), Stop::Overflow),
            "*" => checked(a.checked_mul(b), Stop::Overflow),
            "/" => checked(a.checked_div(b), Stop::DivisionByZero),
            "%" => checked(a.checked_rem(b), Stop::DivisionByZero),
            "<" => Ok(Val::Bool(a < b)),
            "<=" => Ok(Val::Bool(a <= b)),
            ">" => Ok(Val::Bool(a > b)),
            ">=" => Ok(Val::Bool(a >= b)),
            "==" => Ok(Val::Bool(a == b)),
            _ => Ok(Val::Bool(a != b)),
        }
    }

    fn list(&mut self) -> Read<Vec<Val>> {
        self.expect("(")?;
        let mut items = Vec::new();
        while self.peek() != ")" {
            if !items.is_empty() {
                self.expect(",")?;
            }
            items.push(self.expression(0)?);
        }
        self.expect(")")?;
        Ok(items)
    }

    fn tight(&mut self) -> Read<Val> {
        let token = self.next()?;
        let mut value = match token.as_str() {
            "!" => match self.tight()? {
                Val::Bool(b) => Val::Bool(!b),
                _ => return self.stop(Stop::Unreadable, Val::Bool(false)),
            },
            "(" if self.peek() == "if" => {
                self.next()?;
                self.expect("(")?;
                let condition = self.expression(0)?;
                self.expect(")")?;
                let then = self.lazy(condition == Val::Bool(true), 0)?;
                self.expect("else")?;
                let other = self.lazy(condition != Val::Bool(true), 0)?;
                self.expect(")")?;
                match condition {
                    Val::Bool(true) => then,
                    _ => other,
                }
            }
            "(" => {
                let first = self.expression(0)?;
                if self.peek() == "," {
                    self.next()?;
                    let second = self.expression(0)?;
                    self.expect(")")?;
                    Val::Pair(Box::new((first, second)))
                } else {
                    self.expect(")")?;
                    first
                }
            }
            "{" => {
                self.expect("(")?;
                let parameter = self.next()?;
                self.expect(")")?;
                self.expect("=>")?;
                let (start, mut open) = (self.at, 1);
                while open > 0 {
                    match self.next()?.as_str() {
                        "{" => open += 1,
                        "}" => open -= 1,
                        _ => {}
                    }
                }
                let body = self.tokens[start..self.at - 1].to_vec();
                Val::Lambda(parameter, Rc::new(body), self.known.clone())
            }
            "true" => Val::Bool(true),
            "false" => Val::Bool(false),
            "HEIGHT" => Val::Int(HEIGHT),
            "Coll" => Val::List(self.list()?),
            "None" => Val::Opt(None),
            "Some" => Val::Opt(self.list()?.pop().map(Box::new)),
            "getVar" => {
                for token in ["[", "Int", "]"] {
                    self.expect(token)?;
                }
                match self.list()?.as_slice() {
                    [Val::Int(1)] => Val::Opt(Some(Box::new(Val::Int(4)))),
                    _ => Val::Opt(None),
                }
            }
            "min" | "max" => match (token.as_str(), self.list()?.as_slice()) {
                ("min", [Val::Int(a), Val::Int(b)]) => Val::Int(*a.min(b)),
                (_, [Val::Int(a), Val::Int(b)]) => Val::Int(*a.max(b)),
                _ => return self.stop(Stop::Unreadable, Val::Int(0)),
            },
            "allOf" | "anyOf" => match self.list()?.as_slice() {
                [Val::List(items)] if token == "allOf" => {
                    Val::Bool(items.iter().all(|item| *item == Val::Bool(true)))
                }
                [Val::List(items)] => Val::Bool(items.contains(&Val::Bool(true))),
                _ => return self.stop(Stop::Unreadable, Val::Bool(false)),
            },
            token => match (token.parse(), self.known.get(token)) {
                (Ok(n), _) => Val::Int(n),
                (_, Some(value)) => value.clone(),
                _ => return Err(Stop::Unreadable),
            },
        };
        loop {
            value = match self.peek() {
                "(" => {
                    let mut args = self.list()?;
                    let arg = args.pop().ok_or(Stop::Unreadable)?;
                    match (value, arg) {
                        (value @ Val::Lambda(..), arg) => self.apply(&value, arg)?,
                        (Val::List(items), Val::Int(i)) => self.item(&items, i, None)?,
                        _ => return self.stop(Stop::Unreadable, Val::Int(0)),
                    }
                }
                "." => {
                    self.next()?;
                    let name = self.next()?;
                    self.member(value, &name)?
                }
                _ => return Ok(value),
            };
        }
    }

    fn item(&self, items: &[Val], index: i32, default: Option<Val>) -> Read<Val> {
        let item = usize::try_from(index).ok().and_then(|i| items.get(i));
        match item.cloned().or(default) {
            Some(item) => Ok(item),
            None => self.stop(Stop::NoElement, Val::Int(0)),
        }
    }

    fn apply(&self, function: &Val, arg: Val) -> Read<Val> {
        let Val::Lambda(parameter, body, known) = function else {
            return Err(Stop::Unreadable);
        };
        let mut known = known.clone();
        known.insert(parameter.clone(), arg);
        match run(body, known) {
            Err(stop) => self.stop(stop, Val::Int(0)),
            value => value,
        }
    }

    fn member(&mut self, on: Val, name: &str) -> Read<Val> {
        // A default is evaluated only when it is needed; before version 3 the
        // explanation names a default that fails by itself.
        if name == "getOrElse" {
            self.expect("(")?;
            return match on {
                Val::List(items) => {
                    let Val::Int(index) = self.expression(0)? else {
                        return Err(Stop::Unreadable);
                    };
                    self.expect(",")?;
                    let inside = usize::try_from(index).is_ok_and(|i| i < items.len());
                    let default = self.lazy(!inside, 0)?;
                    self.expect(")")?;
                    self.item(&items, index, Some(default))
                }
                Val::Opt(value) => {
                    let default = self.lazy(value.is_none(), 0)?;
                    self.expect(")")?;
                    Ok(value.map_or(default, |value| *value))
                }
                _ => Err(Stop::Unreadable),
            };
        }
        match (name, on) {
            ("size", Val::List(items)) => Ok(Val::Int(items.len() as i32)),
            ("isDefined", Val::Opt(value)) => Ok(Val::Bool(value.is_some())),
            ("get", Val::Opt(Some(value))) => Ok(*value),
            ("get", Val::Opt(None)) => self.stop(Stop::NotSet, Val::Int(0)),
            ("_1", Val::Pair(pair)) => Ok(pair.0),
            ("_2", Val::Pair(pair)) => Ok(pair.1),
            ("fold", Val::List(items)) => {
                let args = self.list()?;
                let [zero, function] = args.as_slice() else {
                    return Err(Stop::Unreadable);
                };
                items.into_iter().try_fold(zero.clone(), |so_far, item| {
                    self.apply(function, Val::Pair(Box::new((so_far, item))))
                })
            }
            ("map" | "filter" | "forall" | "exists", Val::List(items)) => {
                let function = self.list()?.pop().ok_or(Stop::Unreadable)?;
                let mut kept = Vec::new();
                for item in items {
                    let result = self.apply(&function, item.clone())?;
                    match (name, result) {
                        ("map", result) => kept.push(result),
                        ("filter", Val::Bool(true)) => kept.push(item),
                        ("forall", Val::Bool(false)) => return Ok(Val::Bool(false)),
                        ("exists", Val::Bool(true)) => return Ok(Val::Bool(true)),
                        _ => {}
                    }
                }
                Ok(match name {
                    "forall" => Val::Bool(true),
                    "exists" => Val::Bool(false),
                    _ => Val::List(kept),
                })
            }
            _ => self.stop(Stop::Unreadable, Val::Int(0)),
        }
    }
}

fn is_name(text: &str) -> bool {
    let id = text.strip_prefix(['v', 'x']);
    id.is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
        || (text.starts_with("<result so far") && text.ends_with('>'))
}

/// Read the condition back with the values it names; `false` if its text leaves
/// too much out for that. Panics if it does not say what it says it does.
fn check(condition: &FailedCondition, about: &str) -> bool {
    let mut known = Known::new();
    let mut parts = Vec::new();
    for (expression, shown) in &condition.values {
        let Ok(value) = read(shown, &Known::new()) else {
            continue;
        };
        match expression.split_once(" = ") {
            Some((name, meaning)) if is_name(name) => {
                known.insert(name.to_owned(), value.clone());
                parts.push((meaning, value));
            }
            _ if is_name(expression) => {
                known.insert(expression.clone(), value);
            }
            _ => parts.push((expression.as_str(), value)),
        }
    }
    // A function has no value to show; its definition says what it does.
    for (expression, _) in condition.values.iter().filter(|(_, v)| v == "function") {
        if let Some((name, meaning)) = expression.split_once(" = ") {
            if let Ok(function) = read(meaning, &known) {
                known.insert(name.to_owned(), function);
            }
        }
    }
    for (part, value) in parts {
        match read(part, &known) {
            Err(Stop::Unreadable) => {}
            found => assert_eq!(found, Ok(value), "{part} in {condition:?} of {about}"),
        }
    }
    let found = read(&condition.text, &known);
    let expected = match condition.error.as_deref() {
        _ if found == Err(Stop::Unreadable) => return false,
        None => Ok(Val::Bool(false)),
        Some(e) if e.contains("says false here") => Ok(Val::Bool(false)),
        Some(e) if e.contains("no element") || e.contains("valid int index") => {
            Err(Stop::NoElement)
        }
        Some(e) if e.contains("division by zero") || e.contains("divide by zero") => {
            Err(Stop::DivisionByZero)
        }
        Some(e)
            if ["not set", "not defined", "got None"]
                .iter()
                .any(|t| e.contains(t)) =>
        {
            Err(Stop::NotSet)
        }
        Some(e) if e.to_lowercase().contains("overflow") => Err(Stop::Overflow),
        Some(e) => panic!("{e}: {condition:?} of {about}"),
    };
    assert_eq!(found, expected, "{condition:?} of {about}");
    true
}

// ----- single cases -----

/// The conditions as `text: values` lines, each read back.
fn lines(body: Expr, version: u8) -> Vec<String> {
    let about = format!("{body:?}");
    let (_, explanation) = explained(body, version);
    let conditions = &explanation.conditions;
    conditions.iter().for_each(|c| {
        check(c, &about);
    });
    conditions.iter().map(FailedCondition::sentence).collect()
}

/// The left side is longer than a name that is written out.
fn long_sum(id: u32) -> Expr {
    (0..20).fold(var(id), |sum, _| two(0x9A, sum, int(0)))
}

#[test]
fn a_block_gives_names_back() {
    // { val v1 = 2; allOf(Coll({ val v1 = 1; v1 == 5 }, v1 == 0)) }
    let inner = block(vec![(1, int(1))], two(0x93, var(1), int(5)));
    let parts = coll(SigmaType::SBoolean, vec![inner, two(0x93, var(1), int(0))]);
    let body = block(vec![(1, int(2))], one(0x96, parts));
    assert_eq!(lines(body, 0), ["1 == 5: 1", "2 == 0: 2"]);

    // The same for a name that is not written out, and when the script fails.
    let inner = block(vec![(1, long_sum(3))], two(0x91, var(1), int(0)));
    let outer = two(0x93, var(1), two(0x9D, int(1), int(0)));
    let body = block(vec![(3, height()), (1, int(2))], two(0xED, inner, outer));
    assert_eq!(lines(body, 0), ["1 / 0: division by zero"]);
}

#[test]
fn a_definition_keeps_the_values_it_was_made_with() {
    // { val v1 = HEIGHT; val v2 = v1 + 1; { val v1 = 5; v2 == 0 } }
    let inner = block(vec![(1, int(5))], two(0x93, var(2), int(0)));
    let body = block(vec![(1, height()), (2, two(0x9A, var(1), int(1)))], inner);
    assert_eq!(lines(body, 0), ["(HEIGHT + 1) == 0: 8"]);

    // A condition with a name of its own is followed where it was defined.
    let body = block(
        vec![(1, height()), (2, two(0x93, var(1), int(1)))],
        block(vec![(1, int(1))], var(2)),
    );
    assert_eq!(lines(body, 0), ["HEIGHT == 1: 7"]);
}

#[test]
fn a_call_sees_the_place_of_its_function() {
    // { val v1 = 1; val v2 = { (x3) => v1 == 0 }; { val v1 = 0; v2(9) } }
    let function = lambda(3, SigmaType::SInt, two(0x93, var(1), int(0)));
    let with = |used: Expr| {
        block(
            vec![(1, int(1)), (2, function.clone())],
            block(vec![(1, int(0))], used),
        )
    };
    assert_eq!(lines(with(call(var(2), int(9))), 0), ["1 == 0: 1"]);
    let all = two(0xAF, ints(vec![int(9)]), var(2));
    assert_eq!(lines(with(all), 0), ["1 == 0: 1"]);

    // The argument, on the other hand, is the caller's.
    let function = lambda(3, SigmaType::SInt, two(0x93, var(3), var(1)));
    let body = block(
        vec![(1, int(1)), (2, function)],
        block(vec![(1, int(6))], call(var(2), var(1))),
    );
    assert_eq!(lines(body, 0), ["6 == 1: 6 is 6, 1 is 1"]);
}

#[test]
fn a_non_function_fails_before_its_argument_is_evaluated() {
    let expression = call(ints(vec![int(1)]), two(0x9D, int(1), int(0)));
    let (real, explanation) = explained(expression, 0);
    let error = real.unwrap_err();
    assert!(error.contains("Func for FuncApply"), "{error}");
    let [condition] = explanation.conditions.as_slice() else {
        panic!("{explanation:?}")
    };
    assert_eq!(condition.error.as_deref(), Some(error.as_str()));
}

#[test]
fn an_argument_can_fail_even_when_the_function_has_no_single_definition() {
    let function = || lambda(1, SigmaType::SInt, two(0x93, var(1), int(0)));
    let choice = three(
        0x95,
        two(0x93, height(), int(HEIGHT)),
        function(),
        function(),
    );
    let expression = call(choice, two(0x9D, int(1), int(0)));
    assert_eq!(lines(expression, 0), ["1 / 0: division by zero"]);
}

#[test]
fn a_binding_that_no_val_can_hold() {
    let text = Expr::Const {
        tpe: SigmaType::SString,
        val: SigmaValue::Str("abc".into()),
    };
    let body = block(vec![(1, text)], op(0x7F, Payload::Zero));
    let (real, explanation) = explained(body, 0);
    let [condition] = explanation.conditions.as_slice() else {
        panic!("{explanation:?}")
    };
    assert!(condition.text.contains("abc"), "{condition:?}");
    assert_eq!(condition.error, real.err());
}

#[test]
fn a_default_that_fails() {
    let failing = || two(0x9D, int(1), two(0x99, height(), height()));
    let is_one = |value: Expr| two(0x93, value, int(1));
    let expected = ["1 / (HEIGHT - HEIGHT): division by zero"];
    let list = || ints(vec![int(1)]);
    for version in [0, 3] {
        let outside = is_one(at(list(), int(2), Some(failing())));
        assert_eq!(lines(outside, version), expected);
        let missing = is_one(two(0xE5, variable(2), failing()));
        assert_eq!(lines(missing, version), expected);
        let nothing = is_one(at(list(), int(2), None));
        assert_eq!(
            lines(nothing, version),
            ["Coll(1)(2): there is no element 2, the collection has 1"]
        );
    }
    // Before version 3 a default that is not needed fails, too.
    for unused in [
        at(list(), int(0), Some(failing())),
        two(0xE5, variable(1), failing()),
    ] {
        assert_eq!(lines(is_one(unused.clone()), 0), expected);
        let later = two(0xED, is_one(unused.clone()), is_one(int(2)));
        let told = lines(later, 3);
        assert!(!told.iter().any(|line| line.contains("division by zero")));
    }
}

#[test]
fn a_fold_inside_a_fold() {
    let pair = || SigmaType::STuple(vec![SigmaType::SInt, SigmaType::SInt].into());
    let part = |id, field_idx| {
        let input = Box::new(var(id));
        op(0x8C, Payload::SelectField { input, field_idx })
    };
    let list = || ints(vec![int(3), int(0)]);
    let inner = lambda(2, pair(), two(0x9D, part(1, 1), part(2, 2)));
    let outer = lambda(1, pair(), three(0xB0, list(), int(1), inner));
    let body = two(0x93, three(0xB0, list(), int(8), outer), int(1));
    let told = lines(body, 0);
    assert_eq!(told.len(), 1);
    assert!(
        told[0].starts_with("<result so far> / (Coll(3, 0))(1)"),
        "{told:?}"
    );
}

// ----- generated scripts -----

/// A small generator with a fixed seed (splitmix64).
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % sides
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Int,
    Bool,
    List,
    /// The parameter of a `fold`.
    Pair,
    /// From an `Int` to an `Int` or a `Bool`.
    ToInt,
    ToBool,
}

impl Kind {
    /// Two ids for each kind: a reader of trees gives every use of an id the
    /// type of its last definition, wherever that is, and the interpreter
    /// refuses a value of another type.
    fn id(self, dice: &mut Dice) -> u32 {
        1 + 2 * self as u32 + dice.roll(2) as u32
    }
}

/// Generates scripts whose variables share few ids, so that blocks, functions
/// and definitions keep hiding each other's.
struct Scripts {
    dice: Dice,
    scope: BTreeMap<u32, Kind>,
}

impl Scripts {
    fn known(&mut self, kind: Kind) -> Option<Expr> {
        let ids: Vec<u32> = (self.scope.iter())
            .filter(|(_, k)| **k == kind)
            .map(|(id, _)| *id)
            .collect();
        let pick = self.dice.roll(ids.len().max(1) as u64) as usize;
        ids.get(pick).map(|id| var(*id))
    }

    fn block(&mut self, kind: Kind, depth: u32) -> Expr {
        let outer = self.scope.clone();
        let mut vals = Vec::new();
        for _ in 0..=self.dice.roll(3) {
            let kinds = [
                Kind::Int,
                Kind::Int,
                Kind::Bool,
                Kind::List,
                Kind::ToInt,
                Kind::ToBool,
            ];
            let of = kinds[self.dice.roll(6) as usize];
            let rhs = self.expr(of, depth - 1);
            let id = of.id(&mut self.dice);
            self.scope.insert(id, of);
            vals.push((id, rhs));
        }
        let result = self.expr(kind, depth - 1);
        self.scope = outer;
        block(vals, result)
    }

    fn function(&mut self, parameter: Kind, result: Kind, depth: u32) -> Expr {
        let outer = self.scope.clone();
        let id = parameter.id(&mut self.dice);
        self.scope.insert(id, parameter);
        let body = self.expr(result, depth.saturating_sub(1));
        self.scope = outer;
        let tpe = match parameter {
            Kind::Pair => SigmaType::STuple(vec![SigmaType::SInt, SigmaType::SInt].into()),
            _ => SigmaType::SInt,
        };
        lambda(id, tpe, body)
    }

    fn expr(&mut self, kind: Kind, depth: u32) -> Expr {
        let leaf = depth == 0;
        if leaf || self.dice.roll(4) == 0 {
            if let Some(known) = self.known(kind) {
                return known;
            }
        }
        if !leaf && self.dice.roll(5) == 0 {
            return self.block(kind, depth);
        }
        if !leaf && self.dice.roll(8) == 0 {
            let condition = self.expr(Kind::Bool, depth - 1);
            let then = self.expr(kind, depth - 1);
            return three(0x95, condition, then, self.expr(kind, depth - 1));
        }
        let small = self.dice.roll(5) as i32 - 1;
        match kind {
            Kind::Int if leaf => match self.dice.roll(3) {
                0 => height(),
                _ => int(small),
            },
            Kind::Int => match self.dice.roll(10) {
                0 => call(
                    self.expr(Kind::ToInt, depth - 1),
                    self.expr(Kind::Int, depth - 1),
                ),
                1 => {
                    let list = self.expr(Kind::List, depth - 1);
                    let index = match self.dice.roll(3) {
                        0 => self.expr(Kind::Int, depth - 1),
                        _ => int(small),
                    };
                    let default = self.dice.roll(3) > 0;
                    let default = default.then(|| self.expr(Kind::Int, depth - 1));
                    at(list, index, default)
                }
                2 => {
                    let id = 1 + self.dice.roll(2) as u8;
                    match self.dice.roll(3) {
                        0 => one(0xE4, variable(id)),
                        _ => two(0xE5, variable(id), self.expr(Kind::Int, depth - 1)),
                    }
                }
                3 => {
                    let list = self.expr(Kind::List, depth - 1);
                    let zero = self.expr(Kind::Int, depth - 1);
                    three(
                        0xB0,
                        list,
                        zero,
                        self.function(Kind::Pair, Kind::Int, depth - 1),
                    )
                }
                4 => one(0xB1, self.expr(Kind::List, depth - 1)),
                5 if self.scope.values().any(|k| *k == Kind::Pair) => {
                    let input = self.known(Kind::Pair).map(Box::new);
                    let field_idx = 1 + self.dice.roll(2) as u8;
                    let input = input.unwrap_or_else(|| unreachable!());
                    op(0x8C, Payload::SelectField { input, field_idx })
                }
                _ => {
                    let op = [0x99, 0x9A, 0x9C, 0x9D, 0x9E, 0xA1, 0xA2];
                    let op = op[self.dice.roll(7) as usize];
                    two(
                        op,
                        self.expr(Kind::Int, depth - 1),
                        self.expr(Kind::Int, depth - 1),
                    )
                }
            },
            Kind::Bool if leaf || self.dice.roll(2) == 0 => {
                let depth = depth.saturating_sub(1);
                two(
                    0x8F + self.dice.roll(6) as u8,
                    self.expr(Kind::Int, depth),
                    self.expr(Kind::Int, depth),
                )
            }
            Kind::Bool => match self.dice.roll(7) {
                0 => one(0xEF, self.expr(Kind::Bool, depth - 1)),
                1 => call(
                    self.expr(Kind::ToBool, depth - 1),
                    self.expr(Kind::Int, depth - 1),
                ),
                n @ (2 | 3) => {
                    let list = self.expr(Kind::List, depth - 1);
                    let function = self.expr(Kind::ToBool, depth - 1);
                    two(0xAC + n as u8, list, function)
                }
                n @ (4 | 5) => two(
                    0xE8 + n as u8,
                    self.expr(Kind::Bool, depth - 1),
                    self.expr(Kind::Bool, depth - 1),
                ),
                _ => {
                    let items = (0..3).map(|_| self.expr(Kind::Bool, depth - 1)).collect();
                    let op = 0x96 + self.dice.roll(2) as u8;
                    one(op, coll(SigmaType::SBoolean, items))
                }
            },
            Kind::List => match self.dice.roll(4) {
                0 if !leaf => {
                    let list = self.expr(Kind::List, depth - 1);
                    two(0xAD, list, self.expr(Kind::ToInt, depth - 1))
                }
                1 if !leaf => {
                    let list = self.expr(Kind::List, depth - 1);
                    two(0xB5, list, self.expr(Kind::ToBool, depth - 1))
                }
                _ => {
                    let count = self.dice.roll(4);
                    let depth = depth.saturating_sub(1);
                    ints((0..count).map(|_| self.expr(Kind::Int, depth)).collect())
                }
            },
            Kind::Pair => unreachable!("only a parameter is a pair"),
            Kind::ToInt => self.function(Kind::Int, Kind::Int, depth),
            Kind::ToBool => self.function(Kind::Int, Kind::Bool, depth),
        }
    }
}

/// Every condition that is quoted for a generated script is evaluated again from
/// its text and the values it names, and must be false or fail as reported.
/// [`explained`] panics when the verdict of the search is another one than that
/// of the interpreter.
#[test]
fn quoted_conditions_hold_for_generated_scripts() {
    let rounds = std::env::var("EXPLAIN_ROUNDS").map_or(4_000, |n| n.parse().unwrap());
    let (mut read_back, mut quoted, mut failed, mut held) = (0, 0, 0, 0);
    for seed in 0..rounds {
        let mut scripts = Scripts {
            dice: Dice(seed),
            scope: BTreeMap::new(),
        };
        let body = scripts.block(Kind::Bool, 3 + seed as u32 % 3);
        let about = format!("seed {seed}: {body:?}");
        let version = if scripts.dice.roll(2) == 0 { 0 } else { 3 };
        let (real, explanation) = explained(body, version);
        match &real {
            Err(_) => failed += 1,
            Ok(SigmaBoolean::TrivialProp(true)) => {
                held += 1;
                continue;
            }
            Ok(_) => {}
        }
        assert!(!explanation.conditions.is_empty(), "{about}");
        for condition in &explanation.conditions {
            assert_eq!(
                real.is_err(),
                condition
                    .error
                    .as_deref()
                    .is_some_and(|e| !e.contains("says false")),
            );
            quoted += 1;
            read_back += u64::from(check(condition, &about));
        }
    }
    println!("{rounds} scripts: {held} true, {failed} failed; {read_back} of {quoted} conditions read back");
    assert!(failed > rounds / 20 && held > rounds / 20);
    assert!(read_back * 10 > quoted * 7, "{read_back} of {quoted}");
}
