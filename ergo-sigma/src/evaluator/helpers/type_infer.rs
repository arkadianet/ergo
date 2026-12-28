//! Static type inference over the IR (`infer_expr_type`/`infer_op_type`)
//! plus the runtime-value <-> `SigmaType` derivation and compatibility checks.

use ergo_ser::opcode::{Expr, IrNode, Payload};
use ergo_ser::sigma_type::{SigmaType, TypeList};
use ergo_ser::sigma_value::SigmaValue;

use crate::evaluator::types::*;

/// One-directional subtype check on `SigmaType` for the
/// serialize-back / `Coll.updated` type gate.
///
/// `SAny` is accepted ONLY on the `observed` side — it is the marker
/// the recovery path (`value_to_sigma_type`) emits when the runtime
/// value can't surface its precise inner type (the canonical case is
/// `Value::Opt(None)` → `SOption(SAny)`). Carriers must never declare
/// `SAny` in their `elem_type` tag; tightening the gate this way
/// rejects malformed carriers that lost type information at
/// construction time.
///
/// Recurses through `SOption`, `SColl`, and `STuple` so a nested
/// `None` inside a tuple inside a Coll still threads the wildcard
/// through.
pub(crate) fn sigma_type_compatible(declared: &SigmaType, observed: &SigmaType) -> bool {
    // Without a wildcard the check is equality.
    if !observed.has_any_outside_functions() {
        return declared == observed;
    }
    let mut pending = vec![(declared, observed)];
    // Pairs of shared parts already queued: a part that occurs many times is
    // looked at once per part it is matched with.
    let mut seen = std::collections::HashSet::new();
    while let Some((declared, observed)) = pending.pop() {
        match (declared, observed) {
            (_, SigmaType::SAny) => {}
            (SigmaType::SOption(a), SigmaType::SOption(b))
            | (SigmaType::SColl(a), SigmaType::SColl(b)) => {
                if seen.insert((a.address(), b.address())) {
                    pending.push((a, b));
                }
            }
            (SigmaType::STuple(a), SigmaType::STuple(b)) => {
                if a.len() != b.len() {
                    return false;
                }
                if seen.insert((a.address(), b.address())) {
                    pending.extend(a.iter().zip(b.iter()));
                }
            }
            (x, y) => {
                if x != y {
                    return false;
                }
            }
        }
    }
    true
}

/// `value_to_sigma_type` variant that never returns `SAny`-degraded
/// types — used when scanning a collection for a concrete elem-type
/// witness. Returns `None` for `Value::Opt(None)` so callers skip
/// past it to the next item rather than tagging the carrier with
/// `SOption(SAny)`.
pub(crate) fn strict_value_sigma_type(v: &Value) -> Option<SigmaType> {
    let t = value_to_sigma_type(v)?;
    if t.has_any_outside_functions() {
        None
    } else {
        Some(t)
    }
}

/// The types of the variables an expression uses.
pub(crate) trait VarTypes {
    /// The type of variable `id`, if it is known.
    fn var_type(&self, id: u32) -> Option<SigmaType>;
}

impl VarTypes for std::collections::HashMap<u32, SigmaType> {
    fn var_type(&self, id: u32) -> Option<SigmaType> {
        self.get(&id).cloned()
    }
}

/// The variables a function's body sees: its parameters by their declared
/// types, and the captured variables by the types of their values. A captured
/// value's type is derived only when the body uses it.
pub(crate) struct FuncVars<'a> {
    pub(crate) captured: &'a Env,
    pub(crate) params: &'a [(u32, Option<SigmaType>)],
}

impl VarTypes for FuncVars<'_> {
    fn var_type(&self, id: u32) -> Option<SigmaType> {
        self.params
            .iter()
            .rev()
            .find_map(|(param, tpe)| tpe.clone().filter(|_| *param == id))
            .or_else(|| self.captured.get(&id).and_then(value_to_sigma_type))
    }
}

/// A block's own variables in front of those around it.
struct InnerVars<'a> {
    outer: &'a dyn VarTypes,
    own: std::collections::HashMap<u32, SigmaType>,
}

impl VarTypes for InnerVars<'_> {
    fn var_type(&self, id: u32) -> Option<SigmaType> {
        self.own.var_type(id).or_else(|| self.outer.var_type(id))
    }
}

/// Derive the result SigmaType of an expression given a type environment.
///
/// This is lightweight structural type inference — not a full type checker,
/// but sound for the expressions it handles. Walks the IR recursively using
/// actual type rules (not opcode heuristics). Returns None when it can't
/// determine the type, which causes empty map results to carry `SAny`.
pub(crate) fn infer_expr_type(
    expr: &Expr,
    bindings: &dyn VarTypes,
    constants: &[(SigmaType, SigmaValue)],
) -> Option<SigmaType> {
    match expr {
        Expr::Const { tpe, .. } => Some(tpe.clone()),
        Expr::Op(node) => infer_op_type(node, bindings, constants),
        // No static type for an unparsed (soft-fork-wrapped) body.
        Expr::Unparsed(_) => None,
    }
}

pub(crate) fn infer_op_type(
    node: &IrNode,
    bindings: &dyn VarTypes,
    constants: &[(SigmaType, SigmaValue)],
) -> Option<SigmaType> {
    match (node.opcode, &node.payload) {
        // Variable lookup — type from bindings
        (0x72, Payload::ValUse { id }) => bindings.var_type(*id),
        // Constant placeholder — type from constants array
        (0x73, Payload::ConstPlaceholder { index }) => {
            constants.get(*index as usize).map(|(t, _)| t.clone())
        }
        // BlockValue — type of result expression (with ValDef bindings)
        (0xD8, Payload::BlockValue { items, result }) => {
            let mut inner_bindings = InnerVars {
                outer: bindings,
                own: std::collections::HashMap::new(),
            };
            for item in items {
                if let Expr::Op(def) = item {
                    if let (0xD6, Payload::ValDef { id, rhs, .. }) = (def.opcode, &def.payload) {
                        if let Some(t) = infer_expr_type(rhs, &inner_bindings, constants) {
                            inner_bindings.own.insert(*id, t);
                        }
                    }
                }
            }
            infer_expr_type(result, &inner_bindings, constants)
        }
        // If — type of then branch (both branches must have same type)
        (0x95, Payload::Three(_, then_br, _)) => infer_expr_type(then_br, bindings, constants),
        // Comparisons → Bool
        (0x8F..=0x94, _) => Some(SigmaType::SBoolean),
        // Boolean ops → Bool
        (0x96 | 0x97 | 0xEC | 0xED, _) => Some(SigmaType::SBoolean),
        (0xE6, _) => Some(SigmaType::SBoolean), // OptionIsDefined
        // Box extractors
        (0xC1, _) => Some(SigmaType::SLong), // ExtractAmount
        (0xC2, _) => Some(SigmaType::coll(SigmaType::SByte)), // ExtractScriptBytes
        (0xC3, _) => Some(SigmaType::coll(SigmaType::SByte)), // ExtractBytes
        (0xC4, _) => Some(SigmaType::coll(SigmaType::SByte)), // ExtractBytesNoRef
        (0xC5, _) => Some(SigmaType::coll(SigmaType::SByte)), // ExtractId
        (0xC6, Payload::ExtractRegisterAs { tpe, .. }) => Some(SigmaType::option(tpe.clone())),
        (0xC7, _) => Some(SigmaType::tuple(vec![
            SigmaType::SInt,
            SigmaType::coll(SigmaType::SByte),
        ])), // CreationInfo
        // SizeOf → Int
        (0xB1, _) => Some(SigmaType::SInt),
        // Context/box
        (0xA3, _) => Some(SigmaType::SInt), // Height
        (0xA7, _) => Some(SigmaType::SBox), // Self
        (0xA4 | 0xA5, _) => Some(SigmaType::coll(SigmaType::SBox)), // Inputs, Outputs
        // CreateAvlTree retains its static type even though evaluation is unsupported.
        (0xB6, Payload::Four(..)) => Some(SigmaType::SAvlTree),
        // Arithmetic — type of operand (recurse on first arg)
        (0x9A | 0x99 | 0x9C | 0x9D | 0x9E | 0xA1 | 0xA2, Payload::Two(left, _)) => {
            infer_expr_type(left, bindings, constants)
        }
        // Negation — type of operand
        (0xF0, Payload::One(inner)) => infer_expr_type(inner, bindings, constants),
        // Sigma constructors
        (0xD1 | 0xCD | 0xCE, _) => Some(SigmaType::SSigmaProp),
        (0xEA | 0xEB, _) => Some(SigmaType::SSigmaProp), // SigmaAnd, SigmaOr
        // Projections retain their static result types even when a mapper has
        // no elements from which to recover a runtime type.
        (0x8C, Payload::SelectField { input, field_idx }) => {
            match infer_expr_type(input, bindings, constants)? {
                SigmaType::STuple(fields) => {
                    fields.get(usize::from(*field_idx).checked_sub(1)?).cloned()
                }
                _ => None,
            }
        }
        (0xB2, Payload::ByIndex { input, .. }) => {
            match infer_expr_type(input, bindings, constants)? {
                SigmaType::SColl(elem) => Some(elem.into_type()),
                _ => None,
            }
        }
        // OptionGet — unwrap the option type
        (0xE4, Payload::One(inner)) => match infer_expr_type(inner, bindings, constants) {
            Some(SigmaType::SOption(t)) => Some(t.into_type()),
            _ => None,
        },
        // Downcast / Upcast — target type is on the node payload directly.
        (0x7D, Payload::NumericCast { tpe, .. }) => Some(tpe.clone()),
        (0x7E, Payload::NumericCast { tpe, .. }) => Some(tpe.clone()),
        // PropertyCall / MethodCall — return types needed by empty-collection
        // inference, including token projections and header/AVL accessors.
        // Methods absent from this table have no inferred return type.
        (
            0xDB | 0xDC,
            Payload::MethodCall {
                type_id, method_id, ..
            },
        ) => {
            match (*type_id, *method_id) {
                // SBox.tokens → Coll[(Coll[Byte], Long)].
                (99, 8) => Some(SigmaType::coll(SigmaType::tuple(vec![
                    SigmaType::coll(SigmaType::SByte),
                    SigmaType::SLong,
                ]))),
                // SHeader.version (type_id=104, method 2) → Byte
                (104, 2) => Some(SigmaType::SByte),
                // SPreHeader.version (type_id=105, method 1) → Byte.
                // Fixed from (105, 2) which is parentId (Coll[Byte]) — the
                // evaluator dispatch at lines 1396-1399 and Scala
                // methods.scala:1841 both agree version is method 1.
                (105, 1) => Some(SigmaType::SByte),
                // SAvlTree.enabledOperations (type_id=100, method 2) → Byte
                (100, 2) => Some(SigmaType::SByte),
                // SAvlTree.isInsertAllowed/isUpdateAllowed/isRemoveAllowed
                // (type_id=100, methods 5/6/7) → Boolean. Needed so an empty
                // `map` whose body is a flag accessor infers Coll[Boolean]
                // rather than degrading to CollGeneric(SAny). Cross-check:
                // eval_no_arg_method returns Value::Bool for the same ids.
                (100, 5) | (100, 6) | (100, 7) => Some(SigmaType::SBoolean),
                // SHeader.height (104, 9) → Int
                (104, 9) => Some(SigmaType::SInt),
                // SHeader.timestamp (104, 7) → Long
                (104, 7) => Some(SigmaType::SLong),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Derive a SigmaType from a runtime Value (for type environment construction).
pub(crate) fn value_to_sigma_type(val: &Value) -> Option<SigmaType> {
    match val {
        Value::Unit => Some(SigmaType::SUnit),
        Value::Byte(_) => Some(SigmaType::SByte),
        Value::Short(_) => Some(SigmaType::SShort),
        Value::Int(_) => Some(SigmaType::SInt),
        Value::Long(_) => Some(SigmaType::SLong),
        Value::BigInt(_) => Some(SigmaType::SBigInt),
        Value::UnsignedBigInt(_) => Some(SigmaType::SUnsignedBigInt),
        Value::Bool(_) => Some(SigmaType::SBoolean),
        Value::Str(_) => Some(SigmaType::SString),
        Value::GroupElement(_) => Some(SigmaType::SGroupElement),
        Value::SigmaProp(_) => Some(SigmaType::SSigmaProp),
        Value::CollBytes(_) => Some(SigmaType::coll(SigmaType::SByte)),
        Value::CollInt(_) => Some(SigmaType::coll(SigmaType::SInt)),
        Value::CollLong(_) => Some(SigmaType::coll(SigmaType::SLong)),
        Value::CollShort(_) => Some(SigmaType::coll(SigmaType::SShort)),
        Value::CollBool(_) => Some(SigmaType::coll(SigmaType::SBoolean)),
        Value::CollSigmaProp(_) => Some(SigmaType::coll(SigmaType::SSigmaProp)),
        Value::CollBox(_) => Some(SigmaType::coll(SigmaType::SBox)),
        Value::SelfBox | Value::BoxRef { .. } | Value::InlineBox(_) => Some(SigmaType::SBox),
        Value::BoxCollection(_) => Some(SigmaType::coll(SigmaType::SBox)),
        Value::PreHeader => Some(SigmaType::SPreHeader),
        Value::Header(_) => Some(SigmaType::SHeader),
        Value::CollHeader(_) => Some(SigmaType::coll(SigmaType::SHeader)),
        Value::AvlTree(_) | Value::AvlTreeAnyDigest(_) => Some(SigmaType::SAvlTree),
        Value::Context => Some(SigmaType::SContext),
        Value::Global => Some(SigmaType::SGlobal),
        Value::Func { .. } => None,
        // Tokens are `Coll[(Coll[Byte], Long)]`.
        Value::Tokens(_) => Some(SigmaType::coll(SigmaType::tuple(vec![
            SigmaType::coll(SigmaType::SByte),
            SigmaType::SLong,
        ]))),
        // Each shared tuple or option keeps its type, so a value that holds
        // one in many places is typed by its distinct parts.
        Value::Tuple(items) => Some(typed_parts(items, Holder::Tuple)),
        Value::Opt(Some(inner)) => Some(typed_parts(&inner.0, Holder::Option)),
        // `None` has no recoverable inner type, so surface `SOption(SAny)`
        // as the best available approximation.
        Value::Opt(None) => Some(SigmaType::option(SigmaType::SAny)),
        // Boxed-element coll carrier already carries its T.
        Value::CollGeneric(_, elem_type) | Value::CollLegacyPair(_, elem_type, _) => {
            Some(SigmaType::coll((**elem_type).clone()))
        }
    }
}

/// What a piece of shared storage holds the items of.
#[derive(Clone, Copy)]
enum Holder {
    Tuple,
    Option,
}

/// The shared storage of a tuple or an option.
fn held(value: &Value) -> Option<(&Items, Holder)> {
    match value {
        Value::Tuple(items) => Some((items, Holder::Tuple)),
        Value::Opt(Some(inner)) => Some((&inner.0, Holder::Option)),
        _ => None,
    }
}

#[cfg(test)]
thread_local! {
    /// Tuples and options whose type was derived on this thread.
    pub(crate) static DERIVED_PARTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The type of a tuple or an option whose nested parts are typed.
fn holder_type(items: &Items, holder: Holder) -> SigmaType {
    let type_of = |v: &Value| value_to_sigma_type(v).unwrap_or(SigmaType::SAny);
    items.holder_type(|| match (holder, items.compact_types()) {
        (Holder::Option, _) => SigmaType::option(type_of(&items.stored()[0])),
        (Holder::Tuple, Some(declared)) => SigmaType::STuple(compact_item_types(
            declared,
            items.stored().iter().map(type_of).collect(),
        )),
        (Holder::Tuple, None) => SigmaType::STuple(items.stored().iter().map(type_of).collect()),
    })
}

/// The item types of a tuple that was read at `declared` and leaves its items
/// without data out: `stored` are the runtime types of the others. The list is
/// `declared` itself where nothing differs, so the items of a collection keep
/// sharing it.
pub(crate) fn compact_item_types(declared: &TypeList, stored: Vec<SigmaType>) -> TypeList {
    let places = declared.items_with_data();
    if places
        .iter()
        .zip(&stored)
        .all(|(i, t)| declared[*i as usize] == *t)
    {
        return declared.clone();
    }
    let mut types = declared.to_vec();
    for (i, t) in places.iter().zip(stored) {
        types[*i as usize] = t;
    }
    types.into()
}

/// The type of `root`, after typing the tuples and options below it, the
/// innermost first and from a list.
fn typed_parts(root: &Items, holder: Holder) -> SigmaType {
    if let Some(known) = root.known_type() {
        return known.clone();
    }
    let mut pending = vec![(root, holder)];
    while let Some(&(items, holder)) = pending.last() {
        let waiting = pending.len();
        // An item left out of the storage has the type it was read at.
        let untyped = items.stored().iter().filter_map(held);
        pending.extend(untyped.filter(|(inner, _)| inner.known_type().is_none()));
        if pending.len() == waiting {
            pending.pop();
            crate::policy::note(1 + items.stored().len() as u64);
            #[cfg(test)]
            DERIVED_PARTS.with(|count| count.set(count.get() + 1));
            holder_type(items, holder);
        }
    }
    holder_type(root, holder)
}
