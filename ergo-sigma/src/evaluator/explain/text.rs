//! ErgoTree expressions and values as text a contract author can read.
//!
//! The text is for people. It follows ErgoScript where the tree still says
//! what the source said, and it is bounded in length and in work.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::OnceLock;

use ergo_ser::opcode::{opcode_name, Expr, IrNode, Payload};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{SigmaBoolean, SigmaValue};

use crate::evaluator::helpers::{resolve_box, sigma_to_value_versioned};
use crate::evaluator::types::*;

/// A definition longer than this is shown by its name.
const INLINE_CHARS: usize = 60;
/// Nodes one text may visit.
const MAX_STEPS: usize = 3_000;
/// Nesting one text shows.
const MAX_NESTING: usize = 40;
/// Bytes of a collection shown in full: an id or a public key.
const MAX_BYTES: usize = 40;
const MAX_ITEMS: usize = 6;

/// What the variables of a script stand for at one point of it.
#[derive(Default)]
pub(super) struct Names<'t> {
    defs: HashMap<u32, &'t Expr>,
    args: HashMap<u32, String>,
    /// The element a `fold` is at, by the parameter that holds it.
    folded: HashMap<u32, String>,
    short: RefCell<HashMap<u32, Option<Rc<str>>>>,
}

impl<'t> Names<'t> {
    pub fn define(&mut self, id: u32, rhs: &'t Expr) {
        self.defs.insert(id, rhs);
        self.args.remove(&id);
        self.short.borrow_mut().clear();
    }

    /// Name a function's parameter; returns the name it had.
    pub fn name_arg(&mut self, id: u32, text: Option<String>) -> Option<String> {
        self.short.borrow_mut().clear();
        match text {
            Some(text) => self.args.insert(id, text),
            None => self.args.remove(&id),
        }
    }

    /// Name the second part of a `fold` parameter.
    pub fn name_folded(&mut self, id: u32, element: Option<String>) {
        self.short.borrow_mut().clear();
        match element {
            Some(element) => self.folded.insert(id, element),
            None => self.folded.remove(&id),
        };
    }

    pub fn definition(&self, id: u32) -> Option<&'t Expr> {
        if self.args.contains_key(&id) {
            return None;
        }
        self.defs.get(&id).copied()
    }
}

#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Binds {
    Any,
    Or,
    And,
    Compare,
    Sum,
    Product,
    Tight,
}

struct Printer<'p, 't> {
    names: &'p Names<'t>,
    constants: &'p [(SigmaType, SigmaValue)],
    ctx: &'p ReductionContext<'p>,
    out: String,
    cap: usize,
    steps: &'p RefCell<usize>,
    nesting: usize,
    /// Variables shown by name.
    named: Vec<u32>,
    full: bool,
}

/// The text of `expr` and the variables it names without saying what they are.
pub(super) fn expression(
    expr: &Expr,
    names: &Names<'_>,
    constants: &[(SigmaType, SigmaValue)],
    ctx: &ReductionContext<'_>,
    cap: usize,
) -> (String, Vec<u32>) {
    let steps = RefCell::new(MAX_STEPS);
    let mut printer = Printer {
        names,
        constants,
        ctx,
        out: String::new(),
        cap,
        steps: &steps,
        nesting: 0,
        named: Vec::new(),
        full: false,
    };
    printer.expr(expr, Binds::Any);
    let mut seen = HashSet::new();
    printer.named.retain(|id| seen.insert(*id));
    let text = shorten(&printer.out, cap);
    (text, printer.named)
}

/// `text`, cut to `cap` characters.
pub(super) fn shorten(text: &str, cap: usize) -> String {
    match text.char_indices().nth(cap) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

impl Printer<'_, '_> {
    fn push(&mut self, text: &str) {
        if self.out.len() > self.cap.saturating_mul(4) || self.out.chars().count() > self.cap {
            self.full = true;
            return;
        }
        self.out.push_str(text);
    }

    fn expr(&mut self, expr: &Expr, outer: Binds) {
        if self.full {
            return;
        }
        let left = *self.steps.borrow();
        if left == 0 || self.nesting >= MAX_NESTING {
            return self.push("…");
        }
        *self.steps.borrow_mut() = left - 1;
        self.nesting += 1;
        match expr {
            Expr::Const { tpe, val } => self.constant(tpe, val),
            Expr::Op(node) => self.node(node, outer),
            Expr::Unparsed(_) => self.push("<unknown script>"),
        }
        self.nesting -= 1;
    }

    fn constant(&mut self, tpe: &SigmaType, val: &SigmaValue) {
        let text = match sigma_to_value_versioned(tpe, val, self.ctx) {
            Ok(value) => value_text(&value, self.ctx),
            Err(_) => format!("<constant {}>", type_text(tpe)),
        };
        self.push(&text);
    }

    fn list<'e>(&mut self, items: impl IntoIterator<Item = &'e Expr>) {
        for (i, item) in items.into_iter().enumerate() {
            if self.full {
                return;
            }
            if i > 0 {
                self.push(", ");
            }
            self.expr(item, Binds::Any);
        }
    }

    fn call<'e>(&mut self, name: &str, args: impl IntoIterator<Item = &'e Expr>) {
        self.push(name);
        self.push("(");
        self.list(args);
        self.push(")");
    }

    fn method<'e>(&mut self, on: &Expr, name: &str, args: impl IntoIterator<Item = &'e Expr>) {
        self.expr(on, Binds::Tight);
        self.push(".");
        self.call(name, args);
    }

    fn property(&mut self, on: &Expr, name: &str) {
        self.expr(on, Binds::Tight);
        self.push(".");
        self.push(name);
    }

    fn binary(&mut self, left: &Expr, op: &str, right: &Expr, own: Binds, outer: Binds) {
        let wrap = outer > own;
        if wrap {
            self.push("(");
        }
        self.expr(left, own);
        self.push(op);
        // `a - (b - c)` keeps its parentheses.
        let right_binds = match own {
            Binds::Sum => Binds::Product,
            Binds::Compare | Binds::Product => Binds::Tight,
            own => own,
        };
        self.expr(right, right_binds);
        if wrap {
            self.push(")");
        }
    }

    fn variable(&mut self, id: u32, outer: Binds) {
        if let Some(text) = self.names.args.get(&id) {
            let text = text.clone();
            return self.push(&text);
        }
        let Some(definition) = self.names.defs.get(&id).copied() else {
            return self.push(&format!("x{id}"));
        };
        let known = self.names.short.borrow().get(&id).cloned();
        let short = known.unwrap_or_else(|| {
            let mut inner = Printer {
                names: self.names,
                constants: self.constants,
                ctx: self.ctx,
                out: String::new(),
                cap: INLINE_CHARS,
                steps: self.steps,
                nesting: self.nesting,
                named: Vec::new(),
                full: false,
            };
            inner.expr(definition, Binds::Any);
            let fits = !inner.full
                && inner.named.is_empty()
                && !inner.out.contains('…')
                && inner.out.chars().count() <= INLINE_CHARS;
            let short = fits.then(|| Rc::from(inner.out.as_str()));
            self.names.short.borrow_mut().insert(id, short.clone());
            short
        });
        match short {
            Some(text) if outer > Binds::Any && text.contains(' ') => {
                self.push(&format!("({text})"));
            }
            Some(text) => self.push(&text),
            None => {
                self.named.push(id);
                self.push(&format!("v{id}"));
            }
        }
    }

    fn lambda(&mut self, args: &[(u32, Option<SigmaType>)], body: &Expr) {
        let params: Vec<String> = args.iter().map(|(id, _)| format!("x{id}")).collect();
        self.push(&format!("{{ ({}) => ", params.join(", ")));
        self.expr(body, Binds::Any);
        self.push(" }");
    }

    fn node(&mut self, node: &IrNode, outer: Binds) {
        use Binds::*;
        match (node.opcode, &node.payload) {
            (_, Payload::ValUse { id }) => self.variable(*id, outer),
            (_, Payload::ConstPlaceholder { index }) => match self.constants.get(*index as usize) {
                Some((tpe, val)) => self.constant(tpe, val),
                None => self.push("<constant>"),
            },
            (0x7F, _) => self.push("true"),
            (0x80, _) => self.push("false"),
            (0x82, _) => self.push("groupGenerator"),
            (0xA3, _) => self.push("HEIGHT"),
            (0xA4, _) => self.push("INPUTS"),
            (0xA5, _) => self.push("OUTPUTS"),
            (0xA6, _) => self.push("LastBlockUtxoRootHash"),
            (0xA7, _) => self.push("SELF"),
            (0xAC, _) => self.push("minerPubKey"),
            (0xDD, _) => self.push("Global"),
            (0xFE, _) => self.push("CONTEXT"),

            (0x8F, Payload::Two(l, r)) => self.binary(l, " < ", r, Compare, outer),
            (0x90, Payload::Two(l, r)) => self.binary(l, " <= ", r, Compare, outer),
            (0x91, Payload::Two(l, r)) => self.binary(l, " > ", r, Compare, outer),
            (0x92, Payload::Two(l, r)) => self.binary(l, " >= ", r, Compare, outer),
            (0x93, Payload::Two(l, r)) => self.binary(l, " == ", r, Compare, outer),
            (0x94, Payload::Two(l, r)) => self.binary(l, " != ", r, Compare, outer),
            (0xEC, Payload::Two(l, r)) => self.binary(l, " || ", r, Or, outer),
            (0xED, Payload::Two(l, r)) => self.binary(l, " && ", r, And, outer),
            (0xF4, Payload::Two(l, r)) => self.binary(l, " ^ ", r, And, outer),
            (0x99, Payload::Two(l, r)) => self.binary(l, " - ", r, Sum, outer),
            (0x9A, Payload::Two(l, r)) => self.binary(l, " + ", r, Sum, outer),
            (0xB3, Payload::Two(l, r)) => self.binary(l, " ++ ", r, Sum, outer),
            (0x9C, Payload::Two(l, r)) => self.binary(l, " * ", r, Product, outer),
            (0x9D, Payload::Two(l, r)) => self.binary(l, " / ", r, Product, outer),
            (0x9E, Payload::Two(l, r)) => self.binary(l, " % ", r, Product, outer),
            (0xF2, Payload::Two(l, r)) => self.binary(l, " | ", r, Sum, outer),
            (0xF3, Payload::Two(l, r)) => self.binary(l, " & ", r, Sum, outer),
            (0xA0, Payload::Two(l, r)) => self.method(l, "multiply", [&**r]),
            (0x9F, Payload::Two(l, r)) => self.method(l, "exp", [&**r]),
            (0xA1, Payload::Two(l, r)) => self.call("min", [&**l, &**r]),
            (0xA2, Payload::Two(l, r)) => self.call("max", [&**l, &**r]),
            (0x9B, Payload::Two(l, r)) => self.call("xor", [&**l, &**r]),
            (0xEF, Payload::One(x)) => {
                self.push("!");
                self.expr(x, Tight);
            }
            (0xF0, Payload::One(x)) => {
                self.push("-");
                self.expr(x, Tight);
            }

            (0x96, Payload::One(x)) => self.of_items("allOf", x),
            (0x97, Payload::One(x)) => self.of_items("anyOf", x),
            (0xFF, Payload::One(x)) => self.of_items("xorOf", x),
            (0xEA, Payload::SigmaCollection { items }) => self.chain(items, " && ", And, outer),
            (0xEB, Payload::SigmaCollection { items }) => self.chain(items, " || ", Or, outer),
            (0x98, Payload::Two(k, items)) => self.call("atLeast", [&**k, &**items]),
            (0xD1, Payload::One(x)) => self.call("sigmaProp", [&**x]),
            (0xCD, Payload::One(x)) => self.call("proveDlog", [&**x]),
            (0xCE, Payload::Four(g, h, u, v)) => {
                self.call("proveDHTuple", [&**g, &**h, &**u, &**v]);
            }
            (0xD0, Payload::One(x)) => self.property(x, "propBytes"),
            (0xCF, Payload::One(x)) => self.property(x, "isProven"),

            (0xC1, Payload::One(x)) => self.property(x, "value"),
            (0xC2, Payload::One(x)) => self.property(x, "propositionBytes"),
            (0xC3, Payload::One(x)) => self.property(x, "bytes"),
            (0xC4, Payload::One(x)) => self.property(x, "bytesWithoutRef"),
            (0xC5, Payload::One(x)) => self.property(x, "id"),
            (0xC7, Payload::One(x)) => self.property(x, "creationInfo"),
            (_, Payload::ExtractRegisterAs { input, reg_id, tpe }) => {
                self.property(input, &format!("R{reg_id}[{}]", type_text(tpe)));
            }
            (_, Payload::GetVar { var_id, tpe }) => {
                self.push(&format!("getVar[{}]({var_id})", type_text(tpe)));
            }
            (_, Payload::DeserializeContext { id, tpe }) => {
                self.push(&format!("executeFromVar[{}]({id})", type_text(tpe)));
            }
            (_, Payload::DeserializeRegister { reg_id, tpe, .. }) => {
                self.push(&format!("executeFromSelfReg[{}]({reg_id})", type_text(tpe)));
            }
            (0xE4, Payload::One(x)) => self.property(x, "get"),
            (0xE5, Payload::Two(x, d)) => self.method(x, "getOrElse", [&**d]),
            (0xE6, Payload::One(x)) => self.property(x, "isDefined"),

            (0xB1, Payload::One(x)) => self.property(x, "size"),
            (0xAD, Payload::Two(x, f)) => self.method(x, "map", [&**f]),
            (0xAE, Payload::Two(x, f)) => self.method(x, "exists", [&**f]),
            (0xAF, Payload::Two(x, f)) => self.method(x, "forall", [&**f]),
            (0xB5, Payload::Two(x, f)) => self.method(x, "filter", [&**f]),
            (0xB0, Payload::Three(x, z, f)) => self.method(x, "fold", [&**z, &**f]),
            (0xB4, Payload::Three(x, a, b)) => self.method(x, "slice", [&**a, &**b]),
            (
                _,
                Payload::ByIndex {
                    input,
                    index,
                    default,
                },
            ) => match default {
                Some(default) => self.method(input, "getOrElse", [&**index, &**default]),
                None => {
                    self.expr(input, Tight);
                    self.push("(");
                    self.expr(index, Any);
                    self.push(")");
                }
            },
            (_, Payload::SelectField { input, field_idx }) => {
                if let Expr::Op(IrNode {
                    payload: Payload::ValUse { id },
                    ..
                }) = &**input
                {
                    match (self.names.folded.get(id), field_idx) {
                        (Some(element), 2) => return self.push(&element.clone()),
                        (Some(_), 1) => return self.push("<result so far>"),
                        _ => {}
                    }
                }
                self.property(input, &format!("_{field_idx}"));
            }
            // A literal the compiler widened reads as the literal.
            (0x7E, Payload::NumericCast { input, .. }) if is_constant(input) => {
                self.expr(input, outer);
            }
            (_, Payload::NumericCast { input, tpe }) => {
                self.property(input, &format!("to{}", type_text(tpe)));
            }
            (0xCB, Payload::One(x)) => self.call("blake2b256", [&**x]),
            (0xCC, Payload::One(x)) => self.call("sha256", [&**x]),
            (0x7A, Payload::One(x)) => self.call("longToByteArray", [&**x]),
            (0x7B, Payload::One(x)) => self.call("byteArrayToBigInt", [&**x]),
            (0x7C, Payload::One(x)) => self.call("byteArrayToLong", [&**x]),
            (0xEE, Payload::One(x)) => self.call("decodePoint", [&**x]),
            (0x74, Payload::Three(a, b, c)) => self.call("substConstants", [&**a, &**b, &**c]),

            (0x95, Payload::Three(c, a, b)) => {
                self.push("(if (");
                self.expr(c, Any);
                self.push(") ");
                self.expr(a, Any);
                self.push(" else ");
                self.expr(b, Any);
                self.push(")");
            }
            (_, Payload::BlockValue { result, .. }) => {
                self.push("{ … ");
                self.expr(result, Any);
                self.push(" }");
            }
            (_, Payload::FuncValue { args, body }) => self.lambda(args, body),
            (_, Payload::FuncApply { func, args }) => {
                self.expr(func, Tight);
                self.call("", args);
            }
            (_, Payload::ConcreteCollection { items, .. }) => self.call("Coll", items),
            (_, Payload::BoolCollection { bits }) => {
                let bits: Vec<&str> = bits
                    .iter()
                    .take(MAX_ITEMS)
                    .map(|b| if *b { "true" } else { "false" })
                    .collect();
                self.push(&format!("Coll({})", bits.join(", ")));
            }
            (_, Payload::Tuple { items }) => self.call("", items),
            (
                _,
                Payload::MethodCall {
                    type_id,
                    method_id,
                    obj,
                    args,
                    ..
                },
            ) => match method_name(*type_id, *method_id) {
                Some(name) if args.is_empty() => self.property(obj, name),
                Some(name) => self.method(obj, name, args),
                None => {
                    let name = format!("method_{type_id}_{method_id}");
                    self.method(obj, &name, args);
                }
            },
            (op, payload) => {
                let children = strict_children_of(payload);
                self.call(opcode_name(op), children);
            }
        }
    }

    fn of_items(&mut self, name: &str, items: &Expr) {
        self.call(name, [items]);
    }

    fn chain(&mut self, items: &[Expr], op: &str, own: Binds, outer: Binds) {
        let wrap = outer > own;
        if wrap {
            self.push("(");
        }
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.push(op);
            }
            self.expr(item, own);
        }
        if wrap {
            self.push(")");
        }
    }
}

fn method_name(type_id: u8, method_id: u8) -> Option<&'static str> {
    static NAMES: OnceLock<HashMap<(u8, u8), &'static str>> = OnceLock::new();
    NAMES
        .get_or_init(|| {
            crate::evaluator::method_cost_rows()
                .into_iter()
                .map(|(id, name, _)| (id, name))
                .collect()
        })
        .get(&(type_id, method_id))
        .copied()
}

/// Whether the expression says its own value.
pub(super) fn is_constant(expr: &Expr) -> bool {
    match expr {
        Expr::Const { .. } => true,
        Expr::Unparsed(_) => false,
        Expr::Op(node) => match (node.opcode, &node.payload) {
            (0x7F | 0x80, _) => true,
            (_, Payload::ConstPlaceholder { .. } | Payload::BoolCollection { .. }) => true,
            (_, Payload::NumericCast { input, .. }) => is_constant(input),
            (_, Payload::ConcreteCollection { items, .. }) => items.iter().all(is_constant),
            _ => false,
        },
    }
}

/// The operands an operation evaluates before it does its own work.
pub(super) fn strict_children_of(payload: &Payload) -> Vec<&Expr> {
    match payload {
        Payload::One(a) => vec![a],
        Payload::Two(a, b) => vec![a, b],
        Payload::Three(a, b, c) => vec![a, b, c],
        Payload::Four(a, b, c, d) => vec![a, b, c, d],
        Payload::MethodCall { obj, args, .. } => std::iter::once(&**obj).chain(args).collect(),
        Payload::ConcreteCollection { items, .. }
        | Payload::Tuple { items }
        | Payload::SigmaCollection { items } => items.iter().collect(),
        Payload::SelectField { input, .. }
        | Payload::ExtractRegisterAs { input, .. }
        | Payload::NumericCast { input, .. } => vec![input],
        Payload::ByIndex { input, index, .. } => vec![input, index],
        Payload::FuncApply { func, args } => std::iter::once(&**func).chain(args).collect(),
        _ => Vec::new(),
    }
}

pub(super) fn type_text(tpe: &SigmaType) -> String {
    fn write(tpe: &SigmaType, out: &mut String, depth: usize) {
        if depth > 6 || out.len() > 200 {
            out.push('…');
            return;
        }
        let name = match tpe {
            SigmaType::SBoolean => "Boolean",
            SigmaType::SByte => "Byte",
            SigmaType::SShort => "Short",
            SigmaType::SInt => "Int",
            SigmaType::SLong => "Long",
            SigmaType::SBigInt => "BigInt",
            SigmaType::SUnsignedBigInt => "UnsignedBigInt",
            SigmaType::SGroupElement => "GroupElement",
            SigmaType::SSigmaProp => "SigmaProp",
            SigmaType::SBox => "Box",
            SigmaType::SAvlTree => "AvlTree",
            SigmaType::SHeader => "Header",
            SigmaType::SPreHeader => "PreHeader",
            SigmaType::SString => "String",
            SigmaType::SUnit => "Unit",
            SigmaType::SAny => "Any",
            SigmaType::SContext => "Context",
            SigmaType::SGlobal => "Global",
            SigmaType::SColl(item) => {
                out.push_str("Coll[");
                write(item, out, depth + 1);
                out.push(']');
                return;
            }
            SigmaType::SOption(item) => {
                out.push_str("Option[");
                write(item, out, depth + 1);
                out.push(']');
                return;
            }
            SigmaType::STuple(items) => {
                out.push('(');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    write(item, out, depth + 1);
                }
                out.push(')');
                return;
            }
            _ => "?",
        };
        out.push_str(name);
    }
    let mut out = String::new();
    write(tpe, &mut out, 0);
    out
}

fn bytes_text(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "empty Coll[Byte]".into();
    }
    if bytes.len() <= MAX_BYTES {
        return hex_text(bytes);
    }
    format!("{}… ({} bytes)", hex_text(&bytes[..16]), bytes.len())
}

fn hex_text(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// A proposition as text: what has to be proven to spend.
pub fn proposition_text(proposition: &SigmaBoolean) -> String {
    fn write(p: &SigmaBoolean, out: &mut String, depth: usize) {
        if depth > 12 || out.len() > 1_500 {
            out.push('…');
            return;
        }
        let join = |out: &mut String, name: &str, items: Vec<&SigmaBoolean>| {
            out.push_str(name);
            for (i, item) in items.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                if out.len() > 1_500 {
                    out.push('…');
                    break;
                }
                write(item, out, depth + 1);
            }
            out.push(')');
        };
        match p {
            SigmaBoolean::TrivialProp(b) => out.push_str(if *b { "true" } else { "false" }),
            SigmaBoolean::ProveDlog(key) => {
                out.push_str("proveDlog(");
                out.push_str(&hex_text(key.as_bytes()));
                out.push(')');
            }
            SigmaBoolean::ProveDHTuple { g, h, u, v } => {
                out.push_str("proveDHTuple(");
                for (i, point) in [g, h, u, v].into_iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&hex_text(point.as_bytes()));
                }
                out.push(')');
            }
            SigmaBoolean::Cand(items) => join(out, "allOf(", items.into_iter().collect()),
            SigmaBoolean::Cor(items) => join(out, "anyOf(", items.into_iter().collect()),
            SigmaBoolean::Cthreshold { k, children } => {
                join(
                    out,
                    &format!("atLeast({k}: "),
                    children.into_iter().collect(),
                );
            }
        }
    }
    let mut out = String::new();
    write(proposition, &mut out, 0);
    out
}

fn items_text<'v>(
    len: usize,
    items: impl Iterator<Item = &'v Value>,
    ctx: &ReductionContext<'_>,
    depth: usize,
) -> String {
    let shown: Vec<String> = items
        .take(MAX_ITEMS)
        .map(|v| value_at(v, ctx, depth + 1))
        .collect();
    list_text(len, shown)
}

fn list_text(len: usize, shown: Vec<String>) -> String {
    let more = if len > shown.len() {
        format!(", … ({len} items)")
    } else {
        String::new()
    };
    format!("Coll({}{more})", shown.join(", "))
}

/// A runtime value as text.
pub(super) fn value_text(value: &Value, ctx: &ReductionContext<'_>) -> String {
    shorten(&value_at(value, ctx, 0), 400)
}

fn value_at(value: &Value, ctx: &ReductionContext<'_>, depth: usize) -> String {
    if depth > 4 {
        return "…".into();
    }
    fn shown<T>(items: &[T], show: impl Fn(&T) -> String) -> String {
        list_text(
            items.len(),
            items.iter().take(MAX_ITEMS).map(show).collect(),
        )
    }
    match value {
        Value::Unit => "()".into(),
        Value::Byte(n) => n.to_string(),
        Value::Short(n) => n.to_string(),
        Value::Int(n) => n.to_string(),
        Value::Long(n) => n.to_string(),
        Value::BigInt(n) | Value::UnsignedBigInt(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Str(s) => format!("{:?}", shorten(s, 80)),
        Value::SigmaProp(p) => proposition_text(p),
        Value::Tuple(items) => {
            let parts: Vec<String> = items
                .iter()
                .take(MAX_ITEMS)
                .map(|v| value_at(v, ctx, depth + 1))
                .collect();
            format!("({})", parts.join(", "))
        }
        Value::CollGeneric(items, _) | Value::CollLegacyPair(items, _, _) => {
            let first: Vec<Value> = items.each().take(MAX_ITEMS).collect();
            items_text(items.len(), first.iter(), ctx, depth)
        }
        Value::CollBox(items) => {
            let first: Vec<Value> = items.each().take(MAX_ITEMS).collect();
            items_text(items.len(), first.iter(), ctx, depth)
        }
        Value::CollBool(items) => shown(items, bool::to_string),
        Value::CollBytes(items) => bytes_text(items),
        Value::CollShort(items) => shown(items, i16::to_string),
        Value::CollInt(items) => shown(items, i32::to_string),
        Value::CollLong(items) => shown(items, i64::to_string),
        Value::CollSigmaProp(items) => shown(items, |p| proposition_text(p)),
        Value::Tokens(items) => shown(items, |(id, amount)| {
            format!("({}, {amount})", hex_text(id))
        }),
        Value::GroupElement(point) => hex_text(point),
        Value::Opt(None) => "None".into(),
        Value::Opt(Some(inner)) => format!("Some({})", value_at(inner, ctx, depth + 1)),
        Value::SelfBox | Value::BoxRef { .. } | Value::InlineBox(_) => {
            let name = match value {
                Value::SelfBox => "SELF".to_owned(),
                Value::BoxRef { source, index } => format!("{}({index})", source_name(*source)),
                _ => "box".to_owned(),
            };
            match resolve_box(value, ctx) {
                Ok(held) => format!("{name} with id {}", hex_text(&held.id)),
                Err(_) => name,
            }
        }
        Value::BoxCollection(source) => {
            let len = match source {
                BoxSource::Outputs => ctx.outputs.len(),
                BoxSource::Inputs => ctx.inputs.len(),
                BoxSource::DataInputs => ctx.data_inputs.len(),
            };
            format!("{} boxes", len)
        }
        Value::Global => "Global".into(),
        Value::Context => "CONTEXT".into(),
        Value::PreHeader => "CONTEXT.preHeader".into(),
        Value::AvlTree(tree) => format!("AvlTree with digest {}", hex_text(&tree.digest)),
        Value::AvlTreeAnyDigest(_) => "AvlTree".into(),
        Value::Header(header) => format!("header with id {}", hex_text(&header.id)),
        Value::CollHeader(headers) => format!("{} headers", headers.len()),
        Value::Func(_) => "function".into(),
    }
}

pub(super) fn source_name(source: BoxSource) -> &'static str {
    match source {
        BoxSource::Outputs => "OUTPUTS",
        BoxSource::Inputs => "INPUTS",
        BoxSource::DataInputs => "CONTEXT.dataInputs",
    }
}
