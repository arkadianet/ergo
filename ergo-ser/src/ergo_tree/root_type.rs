//! The rule-1001 (`CheckDeserializedScriptIsSigmaProp`) static
//! type-inference subsystem: a faithful replica of Scala's parse-order
//! `valDefTypeStore` plus the root-type judgement mirrored from Scala's
//! deserialize-time `Value.tpe` derivation.
//! Oracle: scripts/jvm_serde_oracle/ErgoSerdeOracle.scala

use super::ErgoTree;

/// Rule-1001 classification, including definite non-SigmaProp sentinels.
/// This judgment is deliberately independent of exact substitution inference:
/// unknown tuple components or function ranges cannot make those roots SigmaProp.
pub(super) fn determinable_root_type(tree: &ErgoTree) -> Option<crate::sigma_type::SigmaType> {
    rule_1001_root_type_of(&tree.body, &tree.constants)
}

/// The root type rule 1001 (`CheckDeserializedScriptIsSigmaProp`) judges.
/// Where [`determinable_root_type_of`] stays lenient (`None`) — projections it
/// does not track, such as `Coll(1).map(_ => true)(0)`, `(c ++ c)(0)` or
/// `((x: Int) => true)(1)` — the exact parse-order typer that substitution
/// uses supplies Scala's `Value.tpe`. Its `SAny` placeholder stays lenient.
pub(crate) fn rule_1001_root_type_of(
    body: &crate::opcode::Expr,
    constants: &[(crate::sigma_type::SigmaType, crate::sigma_value::SigmaValue)],
) -> Option<crate::sigma_type::SigmaType> {
    determinable_root_type_of(body, constants).or_else(|| {
        super::type_infer::exact_type_of(body, constants)
            .filter(|t| *t != crate::sigma_type::SigmaType::SAny)
    })
}

/// `determinable_root_type` over a raw `(body, constants)` pair — so the nested
/// `SBox`-constant inner-script path (which parses a body + constants without
/// building an [`ErgoTree`]) can run the same rule-1001 root-type judgement.
/// Entry point: the root is typed with an EMPTY `ValDefTypeStore`.
/// `Some(SSigmaProp)` accepts, `Some(other)` is the wrap/reject verdict, and
/// `None` is lenient (the root type is not statically determinable). Public so
/// the `difftest --methodcall` harness can diff this exact verdict against the
/// JVM reference.
///
/// Segregated constants are parsed BEFORE the body on the same Scala reader, so
/// a constant that materializes a box value (whose nested `ErgoTree` is parsed
/// on that shared reader) can pre-populate Scala's `valDefTypeStore` with ids
/// we never see. Starting from an empty store is still exact-or-lenient: an id
/// the BODY binds overwrites any constant-table pollution before the body can
/// read it (the body's `ValDef` write is the last write, both here and in
/// Scala), and an id the body never binds misses our store and resolves `None`
/// (lenient — Scala reads the polluted type, or throws for a genuinely unbound
/// id; see `infer_type` on both residuals).
pub fn determinable_root_type_of(
    body: &crate::opcode::Expr,
    constants: &[(crate::sigma_type::SigmaType, crate::sigma_value::SigmaValue)],
) -> Option<crate::sigma_type::SigmaType> {
    let mut store = ValDefTypeStore::default();
    infer_type(body, &mut store, constants)
}

/// The node-side replica of Scala's `ValDefTypeStore`
/// (`sigma/serialization/ValDefTypeStore.scala`): a single FLAT, never-scoped,
/// last-write-wins map from binding id to type, shared across the whole reader
/// and evolving in PARSE (serialization) order:
///
///  - `ValDefSerializer.parse` (ValDef 0xD6 / FunDef 0xD7) parses the `rhs`
///    FIRST (nested `ValUse`s read the store as it stands), THEN writes
///    `store(id) = rhs.tpe` — so a later `ValDef` of the same id overwrites.
///  - `FuncValueSerializer.parse` writes each argument's DECLARED type into the
///    store BEFORE parsing the body — and never pops it (the flat store has no
///    scoping), so lambda args survive past the lambda.
///  - `ValUseSerializer.parse` reads `store(id)` at its parse position:
///    whatever the most recent write before that point in the byte stream was.
///
/// [`infer_type`] therefore walks EVERY node in exact serialization order (not
/// just the type-determining spine): a rebind buried in an off-spine subtree
/// mutates the store a later spine `ValUse` reads. The stored value is
/// `Option<SigmaType>`: `Some(t)` when the writer's rhs/declared type is
/// statically determinable (then it is EXACT — every `Some` this typer
/// produces is oracle-verified to equal Scala's `Value.tpe`), `None` when it
/// is not (a `ValUse` of such an id stays lenient).
///
/// Worked examples (parse order = serialization order):
///  - `{ val x = 0L; val x = 0L; x }` → store\[x\]=SLong, store\[x\]=SLong,
///    `ValUse(x)`=SLong → root non-SigmaProp → REJECT (Scala rejects).
///  - `{ val x = sigmaProp; val y = x; val x = 0L; y }` → store\[x\]=SigmaProp;
///    `ValDef(y, ValUse(x))`: the rhs `ValUse(x)` reads SigmaProp so
///    store\[y\]=SigmaProp; then store\[x\]=SLong (rebind); the result
///    `ValUse(y)` reads SigmaProp → ACCEPT (Scala accepts — `y` was fixed
///    BEFORE the rebind; rejecting this shape would be a reject-valid = stall).
#[derive(Default)]
pub(crate) struct ValDefTypeStore {
    pub(crate) bindings: std::collections::HashMap<u32, Option<crate::sigma_type::SigmaType>>,
    constants_invalidated: bool,
    /// Read each box constant again and keep the bindings when its nested
    /// parse writes none ([`boxes_bind_nothing`]). Only the evaluator's node
    /// types set this; the walks over a parsed tree keep invalidating every
    /// binding at a box.
    pub(crate) keep_bindings_over_inert_boxes: bool,
    /// Set by the parser just before it types an inline constant holding a
    /// box: whether reading that constant recorded no binding on the reader
    /// ([`VlqReader::binding_writes`]). The parser saw the nested parse, so
    /// this answers exactly what [`boxes_bind_nothing`] reads the box again
    /// to approximate.
    ///
    /// [`VlqReader::binding_writes`]: ergo_primitives::reader::VlqReader::binding_writes
    pub(crate) next_box_inert: Option<bool>,
}

impl ValDefTypeStore {
    /// A store whose box constants keep the bindings when their nested parse
    /// writes none.
    pub(crate) fn keeping_bindings_over_inert_boxes() -> Self {
        Self {
            keep_bindings_over_inert_boxes: true,
            ..Self::default()
        }
    }
}

/// `true` when reading every box that `val` holds writes nothing to Scala's
/// `valDefTypeStore`. Its only writers are `ValDefSerializer` (`ValDef` and
/// `FunDef`) and `FuncValueSerializer`, so a box whose tree, constants and
/// registers hold none of those nodes, and no box that does, leaves the store
/// as it was.
/// Each box is read again here as the evaluator reads an `SBox` constant; a
/// box that does not read in full, or whose tree is kept unparsed (Scala may
/// have written bindings before the failure it wraps), is `false`.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ValDefSerializer.scala#L30-L50>
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/FuncValueSerializer.scala#L30-L45>
pub(crate) fn boxes_bind_nothing(val: &crate::sigma_value::SigmaValue) -> bool {
    use crate::sigma_value::{CollValue, SigmaValue};
    match val {
        SigmaValue::OpaqueBoxBytes(bytes) | SigmaValue::CanonicalBoxBytes { bytes, .. } => {
            box_binds_nothing(bytes)
        }
        SigmaValue::Coll(CollValue::Values(_))
        | SigmaValue::Tuple(_)
        | SigmaValue::ConcreteCollection { .. } => val.children().iter().all(boxes_bind_nothing),
        SigmaValue::Opt(Some(inner)) => boxes_bind_nothing(inner),
        SigmaValue::Unevaluated(expr) => expr_binds_nothing(expr),
        SigmaValue::Unit
        | SigmaValue::Boolean(_)
        | SigmaValue::Byte(_)
        | SigmaValue::Str(_)
        | SigmaValue::Short(_)
        | SigmaValue::Int(_)
        | SigmaValue::Long(_)
        | SigmaValue::BigInt(_)
        | SigmaValue::GroupElement(_)
        | SigmaValue::GroupGenerator
        | SigmaValue::SigmaProp(_)
        | SigmaValue::AvlTree(_)
        | SigmaValue::Coll(CollValue::BoolBits(_) | CollValue::Bytes(_))
        | SigmaValue::Opt(None)
        | SigmaValue::Header(..) => true,
    }
}

fn box_binds_nothing(bytes: &[u8]) -> bool {
    let mut r = ergo_primitives::reader::VlqReader::new(bytes);
    // As the evaluator reads an accepted `SBox` constant (`sigma_to_value`).
    r.set_ergo_tree_version(Some(3));
    let Ok(parsed) = crate::ergo_box::read_accepted_ergo_box(&mut r) else {
        return false;
    };
    let tree = parsed.candidate.ergo_tree();
    r.is_empty()
        && expr_binds_nothing(&tree.body)
        && tree.constants.iter().all(|(_, v)| boxes_bind_nothing(v))
        && parsed
            .candidate
            .additional_registers()
            .registers
            .iter()
            .all(|register| boxes_bind_nothing(&register.value))
}

fn expr_binds_nothing(expr: &crate::opcode::Expr) -> bool {
    use crate::opcode::{Expr, Payload};
    crate::opcode::preorder(expr).all(|(_, node)| match node {
        Expr::Const { val, .. } => boxes_bind_nothing(val),
        Expr::Unparsed(_) => false,
        Expr::Op(op) => !matches!(
            op.payload,
            Payload::ValDef { .. } | Payload::FunDef { .. } | Payload::FuncValue { .. }
        ),
    })
}

/// `true` if `val` MATERIALIZES at least one box value (possibly nested in a
/// collection / option / tuple). A box value is the only constant whose bytes embed
/// a nested ErgoTree, which Scala parses on the shared reader — so only an actual
/// box can pollute `valDefTypeStore`. We key on the VALUE, not the type: an empty
/// `Coll[SBox]` has a box-bearing type but materializes no box and changes nothing,
/// so it must NOT trigger `ValUse` leniency (which would be an accept-invalid).
pub(crate) fn value_contains_box(val: &crate::sigma_value::SigmaValue) -> bool {
    use crate::sigma_value::{CollValue, SigmaValue};
    match val {
        SigmaValue::OpaqueBoxBytes(_) | SigmaValue::CanonicalBoxBytes { .. } => true,
        // `BoolBits` / `Bytes` collections never hold boxes; only `Values` can.
        SigmaValue::Coll(CollValue::Values(_)) | SigmaValue::Tuple(_) => {
            val.children().iter().any(value_contains_box)
        }
        SigmaValue::Opt(Some(inner)) => value_contains_box(inner),
        _ => false,
    }
}

/// Single-pass static-type inference over the ErgoTree IR — the rule-1001
/// (`CheckDeserializedScriptIsSigmaProp`) root typechecker, computing the same
/// `Value.tpe` Scala derives bottom-up at deserialize while threading the
/// [`ValDefTypeStore`] through EVERY node in exact serialization order (each
/// arm walks all of its children, in the order the wire serializer emits them,
/// before computing its own type — so the store at any `ValUse` matches
/// Scala's at that byte position). Returns the type when it is STATICALLY
/// DETERMINABLE, or `None` (treated as lenient/accept by the gate) — so an
/// as-yet-unhandled shape can never reject a tree Scala accepts. Each node is
/// visited exactly once, so the whole judgement is linear in the tree size (no
/// re-walking of MethodCall receiver chains — a parse-time CPU-DoS guard).
///
/// Two shapes are left lenient (`None`) as DOCUMENTED, oracle-probed residuals
/// outside this typer:
///
///  - A `ValUse` of an id with NO prior write. Scala's `store(id)` throws
///    `NoSuchElementException` at PARSE — not a `ValidationException`, so
///    `deserializeErgoTree` does not wrap it: a hard reject even under
///    `has_size`. That is a PARSE-layer verdict this rule-1001 typer cannot
///    express (`Some(non-sigma)` would wrap-accept a has_size tree Scala hard
///    rejects); the parser rejects an unbound use when its store is complete,
///    while this typer stays lenient rather than mis-classify. (When a box
///    constant precedes the `ValUse`, lenient is also the CORRECT direction:
///    the box's nested script may have bound the id to any type.)
///  - A constant that MATERIALIZES a box value ([`value_contains_box`]).
///    Scala parses the box's nested ErgoTree on the SAME reader
///    (`ErgoTreeSerializer.deserializeErgoTree` saves `constantStore` /
///    `wasDeserialize` but NOT `valDefTypeStore`), so the nested script's
///    `ValDef`s — invisible to this walk — can rebind ANY id at the box's
///    parse position. Positionally exact handling: at the box constant, every
///    existing store entry becomes untrusted (`None`); a binding the outer
///    body re-establishes AFTER the box is trusted again (it overwrites the
///    pollution, last-write-wins — in Scala too).
fn infer_type(
    body: &crate::opcode::Expr,
    store: &mut ValDefTypeStore,
    constants: &[(crate::sigma_type::SigmaType, crate::sigma_value::SigmaValue)],
) -> Option<crate::sigma_type::SigmaType> {
    infer_node_type(body, store, constants, false, false, &mut infer_type)
}

/// Shared node rules. Parsing supplies already computed child types in wire
/// order; root inference supplies a recursive walk with its lenient root policy.
pub(crate) fn infer_node_type(
    body: &crate::opcode::Expr,
    store: &mut ValDefTypeStore,
    constants: &[(crate::sigma_type::SigmaType, crate::sigma_value::SigmaValue)],
    precise_types: bool,
    parse_time: bool,
    child_type: &mut impl FnMut(
        &crate::opcode::Expr,
        &mut ValDefTypeStore,
        &[(crate::sigma_type::SigmaType, crate::sigma_value::SigmaValue)],
    ) -> Option<crate::sigma_type::SigmaType>,
) -> Option<crate::sigma_type::SigmaType> {
    use crate::opcode::Payload;
    use crate::sigma_type::SigmaType;
    match body {
        crate::opcode::Expr::Const { tpe, val } => {
            let inert = store.next_box_inert.take();
            if value_contains_box(val) {
                // Box pollution point: the nested script may have rebound any
                // id — every entry written so far is now untrusted. (An id it
                // may have FRESHLY bound stays absent here and resolves
                // lenient, which is the same safe direction.) They are kept
                // when the box's parse binds nothing: the parser knows; the
                // evaluator's node types read the box again to find out.
                let inert = inert.unwrap_or_else(|| {
                    store.keep_bindings_over_inert_boxes && boxes_bind_nothing(val)
                });
                if !inert {
                    for t in store.bindings.values_mut() {
                        *t = None;
                    }
                }
                // ErgoTreeSerializer restores constantStore only on a successful
                // structural parse. A sized inner tree that wraps a validation
                // failure can leave its constants installed on Scala's reader.
                // The parser tracks that store and types each placeholder from
                // it; a walk over the parsed tree cannot see it, so subsequent
                // placeholders must not be inferred from the outer constants.
                if !parse_time {
                    store.constants_invalidated = true;
                }
            }
            Some(tpe.clone())
        }
        crate::opcode::Expr::Op(node) => match &node.payload {
            Payload::ConstPlaceholder { index } => {
                if store.constants_invalidated {
                    None
                } else {
                    constants.get(*index as usize).map(|(tpe, _)| tpe.clone())
                }
            }
            // Payloads carrying their result type EXPLICITLY in the IR.
            // `Deserialize{Context,Register}[T]` return `T` DIRECTLY, so they CAN
            // be SigmaProp (accept iff T == SSigmaProp); `NumericCast`'s target is
            // always a numeric type (never SigmaProp). Returning the declared type
            // lets the gate accept/reject exactly as Scala does (oracle-verified:
            // `DeserializeRegister[SigmaProp]` accepts, `[SLong]` rejects).
            Payload::DeserializeContext { tpe, .. } => Some(tpe.clone()),
            Payload::DeserializeRegister { tpe, default, .. } => {
                // The inline default expression is parsed on the same reader
                // (after the register id + type), so its bindings evolve the
                // store even though the result type is the declared `T`.
                if let Some(d) = default.as_deref() {
                    child_type(d, store, constants);
                }
                Some(tpe.clone())
            }
            Payload::NumericCast { input, tpe } => {
                child_type(input, store, constants);
                Some(tpe.clone())
            }
            // `getVar[T]` / `box.RX[T]` statically return `Option[T]` — never
            // SigmaProp, even for T = SigmaProp (oracle-verified).
            Payload::GetVar { tpe, .. } => Some(SigmaType::option(tpe.clone())),
            Payload::ExtractRegisterAs { input, tpe, .. } => {
                child_type(input, store, constants);
                Some(SigmaType::option(tpe.clone()))
            }
            // Collection / tuple literals — `Coll[..]` / a tuple — are never
            // SigmaProp even when every element is SigmaProp (oracle-verified:
            // `Coll[SigmaProp]` and `(SigmaProp, SigmaProp)` both reject).
            Payload::ConcreteCollection { elem_type, items } => {
                for i in items {
                    child_type(i, store, constants);
                }
                Some(SigmaType::coll(elem_type.clone()))
            }
            Payload::BoolCollection { .. } => Some(SigmaType::coll(SigmaType::SBoolean)),
            // Scala derives tuple component types even for root validation.
            // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/values.scala#L807-L812
            Payload::Tuple { items } => {
                let child_types: Vec<_> = items
                    .iter()
                    .map(|i| child_type(i, store, constants))
                    .collect();
                let types: Option<Vec<_>> = child_types.into_iter().collect();
                match types {
                    Some(types) => Some(SigmaType::STuple(types.into())),
                    _ if precise_types => None,
                    _ => Some(SigmaType::SAny),
                }
            }
            // ARG-DEPENDENT roots whose type is a PROJECTION of a child's type
            // (Scala computes these bottom-up at deserialize). Every child is
            // still walked (store evolution); only the projected child's type
            // is kept — a non-determinable child maps to `None` (lenient) and
            // this can NEVER reject a tree Scala accepts.
            //
            // ArithOp (Minus/Plus/Multiply/Division/Modulo/Min/Max): `tpe =
            // left.tpe` and Scala does NOT type-check the operands at deserialize,
            // so a SigmaProp LEFT operand makes the op SigmaProp (oracle-verified:
            // `Plus(sigma, x)` accepts, `Plus(Long, Long)` rejects).
            Payload::Two(left, right)
                if matches!(node.opcode, 0x99 | 0x9A | 0x9C | 0x9D | 0x9E | 0xA1 | 0xA2) =>
            {
                let t = child_type(left, store, constants);
                child_type(right, store, constants);
                t
            }
            // If: `If.tpe = trueBranch.tpe` (the then-branch, child 1; Scala does
            // NOT unify the branches at deserialize).
            Payload::Three(cond, then_branch, else_branch) if node.opcode == 0x95 => {
                child_type(cond, store, constants);
                let t = child_type(then_branch, store, constants);
                child_type(else_branch, store, constants);
                t
            }
            // Fold: result = the accumulator type = the `zero` arg (child 1;
            // wire order input, zero, foldOp — FoldSerializer.scala).
            Payload::Three(coll, zero, fold_op) if node.opcode == 0xB0 => {
                child_type(coll, store, constants);
                let t = child_type(zero, store, constants);
                child_type(fold_op, store, constants);
                t
            }
            // BlockValue `{ vals...; result }`: type = the result expression's
            // type. The items are walked first (in order) — each `ValDef` /
            // `FunDef` item writes the store from its own arm below.
            Payload::BlockValue { items, result } => {
                for item in items {
                    child_type(item, store, constants);
                }
                child_type(result, store, constants)
            }
            // ValDef 0xD6 / FunDef 0xD7 (`ValDefSerializer.parse`): the rhs is
            // parsed FIRST under the current store, then `store(id) = rhs.tpe`
            // (last-write-wins; a non-determinable rhs writes `None` so a
            // `ValUse` of it stays lenient — never a stale earlier type). The
            // node's own type is `rhs.tpe` (`ValDef.tpe`, values.scala:924) —
            // a `FunDef` rhs is NOT always a function (e.g. `fun x =
            // sigmaProp`), so deriving it from the rhs keeps a `ValUse` of a
            // SigmaProp-RHS binding accepting (oracle-verified).
            Payload::ValDef { id, rhs, .. } | Payload::FunDef { id, rhs, .. } => {
                let t = child_type(rhs, store, constants);
                store.bindings.insert(*id, t.clone());
                t
            }
            // ValUse: `store(id)` at this parse position (see
            // [`ValDefTypeStore`]). An untrusted (`None`) entry or an id with
            // no prior write resolves lenient (see [`infer_type`] residuals).
            Payload::ValUse { id } => store.bindings.get(id).cloned().flatten(),
            // FuncValue (`FuncValueSerializer.parse`): each arg's DECLARED
            // type is written to the store BEFORE the body is parsed — and
            // never popped. Scala `FuncValue.tpe = SFunc(args.map(_.tpe),
            // body.tpe)` — never SigmaProp, so a FuncValue root always fails
            // rule 1001 (oracle-verified). The `SFunc` is built only when the
            // body type is PRECISE ([`type_is_precise`]): `SAny` inside a
            // computed type is this typer's imprecision sentinel, and
            // embedding it would later compare as a real type in [`agree`] (a
            // false `specializeFor` mismatch = a reject-valid). An imprecise
            // body degrades the whole function to the top-level `SAny`
            // sentinel (still non-SigmaProp; `Unknown` to [`agree`]). The
            // declared arg types are wire-exact and kept as-is.
            Payload::FuncValue { args, body } => {
                if !parse_time {
                    for (id, tpe) in args {
                        store.bindings.insert(*id, tpe.clone());
                    }
                }
                let body_t = child_type(body, store, constants);
                let dom: Option<Vec<SigmaType>> = args.iter().map(|(_, t)| t.clone()).collect();
                match (dom, body_t) {
                    (Some(t_dom), Some(t_range)) if precise_types || type_is_precise(&t_range) => {
                        Some(SigmaType::SFunc {
                            t_dom: t_dom.into(),
                            t_range: t_range.into(),
                            tpe_params: Default::default(),
                        })
                    }
                    _ if precise_types => None,
                    _ => Some(SigmaType::SAny),
                }
            }
            // SelectField `tuple._i`: the i-th component type of the input tuple
            // (1-based). Only resolvable when the input's type is a determinable
            // `STuple` (e.g. a tuple constant); otherwise lenient.
            Payload::SelectField { input, field_idx } => {
                match child_type(input, store, constants) {
                    Some(SigmaType::STuple(items)) => (*field_idx as usize)
                        .checked_sub(1)
                        .and_then(|i| items.get(i))
                        .cloned(),
                    _ => None,
                }
            }
            // ByIndex `coll(i)`: the element type of the input collection.
            Payload::ByIndex {
                input,
                index,
                default,
            } => {
                let t = child_type(input, store, constants);
                child_type(index, store, constants);
                if let Some(d) = default.as_deref() {
                    child_type(d, store, constants);
                }
                match t {
                    Some(SigmaType::SColl(elem)) => Some(elem.into_type()),
                    // STuple extends SCollection[SAny], even for homogeneous tuples.
                    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/ast/SType.scala#L838-L846
                    Some(SigmaType::STuple(_)) => Some(SigmaType::SAny),
                    _ => None,
                }
            }
            // OptionGet `opt.get` / OptionGetOrElse `opt.getOrElse(d)`: the option's
            // element type (the option is child 0 in both).
            Payload::One(opt) if node.opcode == 0xE4 => match child_type(opt, store, constants) {
                Some(SigmaType::SOption(elem)) => Some(elem.into_type()),
                _ => None,
            },
            Payload::Two(opt, default) if node.opcode == 0xE5 => {
                let t = child_type(opt, store, constants);
                child_type(default, store, constants);
                match t {
                    Some(SigmaType::SOption(elem)) => Some(elem.into_type()),
                    _ => None,
                }
            }
            // MethodCall / PropertyCall: the receiver and value args are walked
            // first (wire order: obj, then args; the explicit type args carry
            // no expressions), then the method's result static type is
            // classified by the (type_id, method_id) registry the `difftest
            // --methodcall` harness verified end-to-end against the JVM
            // reference. See [`method_call_result_type`].
            Payload::MethodCall {
                type_id,
                method_id,
                obj,
                args,
                type_args,
            } => {
                let obj_type = child_type(obj, store, constants);
                let arg_types: Vec<Option<SigmaType>> = args
                    .iter()
                    .map(|a| child_type(a, store, constants))
                    .collect();
                if precise_types {
                    super::type_infer::method_call_result_type(
                        *type_id, *method_id, obj_type, &arg_types, type_args,
                    )
                } else {
                    method_call_result_type(
                        *type_id, *method_id, obj_type, &arg_types, args, type_args,
                    )
                }
            }
            // Scala `Apply.tpe`: a function callee gives its range, a
            // collection callee its element type, and any other callee
            // `NoType`. Otherwise only a precise parse-time type is trusted.
            Payload::FuncApply { func, args } => {
                let t = child_type(func, store, constants);
                for a in args {
                    child_type(a, store, constants);
                }
                // A constant's wire type and a numeric cast's target are
                // explicit, so either callee's type is exact in both modes. An
                // Apply whose own callee is exact has an exact type too (its
                // range, element type or `NoType`), so nested Applies over such
                // a callee are judged as Scala's `Apply.tpe` judges them.
                // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/values.scala#L1242-L1251
                let exact = precise_types || apply_callee_is_exact(func);
                match t {
                    Some(SigmaType::SFunc { t_range, .. }) if precise_types => {
                        Some(t_range.into_type())
                    }
                    Some(SigmaType::SColl(elem)) if exact => Some(elem.into_type()),
                    Some(t)
                        // The precise typer's `Any` and type variables are the
                        // reference's own, and neither is a function.
                        if exact
                            && (precise_types || type_is_precise(&t))
                            && !matches!(t, SigmaType::SFunc { .. }) =>
                    {
                        Some(SigmaType::NoType)
                    }
                    _ => None,
                }
            }
            // SigmaAnd / SigmaOr (0xEA / 0xEB) ARE SigmaProp — lenient `None`
            // is the same accept verdict at the root, and a `None` store entry
            // for a sigma-collection rhs can only turn "accept" into "accept"
            // (only a determinable non-SigmaProp type rejects).
            Payload::SigmaCollection { items } => {
                for i in items {
                    child_type(i, store, constants);
                }
                if precise_types {
                    super::type_infer::op_result_type(node.opcode)
                } else {
                    op_root_non_sigma_type(node.opcode)
                }
            }
            // A zero-argument (leaf) opcode root has a statically-known type and
            // NONE of them is `SSigmaProp` (see [`zero_arg_root_type`]), so a
            // script rooted at one fails CheckDeserializedScriptIsSigmaProp just
            // like an inline non-SigmaProp `Const`.
            Payload::Zero => Some(if precise_types {
                super::type_infer::zero_arg_type(node.opcode)
            } else {
                zero_arg_root_type(node.opcode)
            }),
            // Collection transforms preserve the input or project the mapper range.
            Payload::Two(input, mapper) if precise_types && node.opcode == 0xAD => {
                child_type(input, store, constants);
                match child_type(mapper, store, constants) {
                    Some(SigmaType::SFunc { t_range, .. }) => Some(SigmaType::SColl(t_range)),
                    _ => None,
                }
            }
            Payload::Two(input, other)
                if precise_types
                    && matches!(node.opcode, 0xB3 | 0xB5 | 0xF2 | 0xF3 | 0xF5..=0xF8) =>
            {
                let t = child_type(input, store, constants);
                child_type(other, store, constants);
                t
            }
            Payload::Three(input, from, until) if precise_types && node.opcode == 0xB4 => {
                let t = child_type(input, store, constants);
                child_type(from, store, constants);
                child_type(until, store, constants);
                t
            }
            Payload::One(input) if precise_types && matches!(node.opcode, 0xF0 | 0xF1) => {
                child_type(input, store, constants)
            }
            // ArithOp.tpe is its left operand's type. Pre-v3 deserialization
            // inserts Upcast nodes before construction; v3 preserves operands.
            // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/trees.scala#L704-L708
            Payload::Two(left, right)
                if precise_types
                    && matches!(node.opcode, 0x99..=0x9A | 0x9C..=0x9E | 0xA1..=0xA2) =>
            {
                let t = child_type(left, store, constants);
                child_type(right, store, constants);
                t
            }
            // Generic operator payloads: walk every child (store evolution),
            // then classify by opcode — relations, arithmetic, etc. whose
            // result is unconditionally non-SigmaProp get `Some(SAny)`;
            // SigmaProp-capable opcodes stay lenient (`None`).
            Payload::One(a) => {
                child_type(a, store, constants);
                if precise_types {
                    super::type_infer::op_result_type(node.opcode)
                } else {
                    op_root_non_sigma_type(node.opcode)
                }
            }
            Payload::Two(a, b) => {
                child_type(a, store, constants);
                child_type(b, store, constants);
                if precise_types {
                    super::type_infer::op_result_type(node.opcode)
                } else {
                    op_root_non_sigma_type(node.opcode)
                }
            }
            Payload::Three(a, b, c) => {
                child_type(a, store, constants);
                child_type(b, store, constants);
                child_type(c, store, constants);
                if precise_types {
                    super::type_infer::op_result_type(node.opcode)
                } else {
                    op_root_non_sigma_type(node.opcode)
                }
            }
            Payload::Four(a, b, c, d) => {
                child_type(a, store, constants);
                child_type(b, store, constants);
                child_type(c, store, constants);
                child_type(d, store, constants);
                if precise_types {
                    super::type_infer::op_result_type(node.opcode)
                } else {
                    op_root_non_sigma_type(node.opcode)
                }
            }
            // TaggedVariable's type is declared on the wire, including at the root.
            // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/TaggedVariableSerializer.scala#L15-L18
            Payload::TaggedVar { tpe, .. } => tpe.clone(),
            // NoneValue is not parser-reachable.
            Payload::NoneValue { .. } => {
                if precise_types {
                    super::type_infer::op_result_type(node.opcode)
                } else {
                    op_root_non_sigma_type(node.opcode)
                }
            }
        },
        crate::opcode::Expr::Unparsed(_) => None,
    }
}

/// `true` when an `Apply` callee's type is known exactly without the precise
/// parse-time types: a constant, a numeric cast, or another `Apply` whose own
/// callee is exact.
fn apply_callee_is_exact(func: &crate::opcode::Expr) -> bool {
    use crate::opcode::{Expr, IrNode, Payload};
    match func {
        Expr::Const { .. }
        | Expr::Op(IrNode {
            payload: Payload::NumericCast { .. },
            ..
        }) => true,
        Expr::Op(IrNode {
            payload: Payload::FuncApply { func, .. },
            ..
        }) => apply_callee_is_exact(func),
        _ => false,
    }
}

/// `true` when a computed type is PRECISE — i.e. contains no `SAny`, which this
/// typer also uses as its "non-`SigmaProp`, but exact type not tracked"
/// sentinel (a non-landmine `MethodCall`, a tuple with unknown components, a non-SigmaProp
/// operator, an unknown leaf, …). A sentinel is only safe at the TOP level of a
/// type (where [`agree`] maps it to `Unknown`); embedding one inside a
/// constructed type (the `FuncValue` → `SFunc` range) would let it structurally
/// compare against a real type and manufacture a false mismatch (a
/// reject-valid). A REAL wire `SAny` degraded by this check only widens
/// leniency — the safe direction.
pub(crate) fn type_is_precise(t: &crate::sigma_type::SigmaType) -> bool {
    // An unresolved type variable is not a concrete type. `unify_type_lists`
    // succeeds without binding `T` for methods whose range is
    // `SOption(STypeVar("T"))` with an empty explicit type-argument list
    // ((99, 9)-(99, 18), (101, 11)), so the specialized range can still carry
    // it. Treating that as precise would let it satisfy the exact-type check
    // in `substitute_deserialize`, whose declared type is read by `read_type`
    // and may itself be an `STypeVar`.
    !t.has_any() && !t.has_type_var()
}

/// The result static type of a `MethodCall` / `PropertyCall`, for the rule-1001
/// root judgement, from the ALREADY-INFERRED receiver/arg types (the caller's
/// single-pass walk computes each exactly once, in wire order). Scala computes
/// `MethodCall.tpe` as the SMethod's result type specialized for the
/// receiver/arg types; the only methods whose specialized result can be
/// `SigmaProp` are the 7 the `difftest --methodcall` harness verified
/// END-TO-END against the JVM reference (every other of the 199 registered methods
/// returns a concrete type or an `Option`/`Coll`/tuple wrapper — structurally never
/// `SigmaProp`). Each of the 7 is a projection of the receiver / args / explicit
/// type, exactly mirroring the `ByIndex` / `OptionGet` / `Fold` / `Deserialize`
/// arms of [`infer_type`]. A result type VARIABLE that occurs more than once
/// (`getOrElse`'s receiver + default, `fold`'s zero + op range) is reconciled with
/// [`agree`] — Scala `unifyTypeLists` makes the result `SigmaProp` only
/// when ALL occurrences are, so checking just one would accept a tree Scala rejects.
///
/// (A determinable occurrence MISMATCH actually makes Scala THROW at deserialize —
/// `specializeFor`'s `IllegalArgumentException` — which our structural parser does
/// not replicate at parse time. The rule-1001 verdict still matches where it is
/// enforced: this returns `SAny` (non-`SigmaProp`), so a SIZELESS conflict root is
/// rejected as Scala rejects it. A has_size conflict tree is soft-fork-wrapped here
/// vs hard-rejected by Scala — a pre-existing parse-layer accept-invalid, the safe
/// direction, outside this rule-1001 root typer.)
///
/// Reject-valid-safe by construction:
///  - a non-determinable projection returns `None` (lenient), so a SigmaProp-capable
///    method whose receiver type we cannot pin never gets rejected;
///  - every OTHER `(type_id, method_id)` returns `SAny` (non-`SigmaProp`). For the
///    192 known non-landmine methods this is the harness's verified result; an
///    UNKNOWN method is rejected by Scala at method resolution (so a non-`SigmaProp`
///    root verdict matches). The landmine set MUST stay complete — adding a method
///    here that can return `SigmaProp` without listing it would be a reject-valid.
fn method_call_result_type(
    type_id: u8,
    method_id: u8,
    obj_type: Option<crate::sigma_type::SigmaType>,
    arg_types: &[Option<crate::sigma_type::SigmaType>],
    args: &[crate::opcode::Expr],
    type_args: &[crate::sigma_type::SigmaType],
) -> Option<crate::sigma_type::SigmaType> {
    use crate::sigma_type::SigmaType;
    let arg_ty = |i: usize| arg_types.get(i).cloned().flatten();
    // The receiver's Coll / Option element type (the result type variable `IV`/`T`).
    let coll_elem = || match &obj_type {
        Some(SigmaType::SColl(elem)) => Some((**elem).clone()),
        _ => None,
    };
    let opt_elem = || match &obj_type {
        Some(SigmaType::SOption(elem)) => Some((**elem).clone()),
        _ => None,
    };
    // Each landmine's result is the receiver/explicit projection, GATED on every
    // signature constraint Scala's `specializeFor` (`unifyTypeLists`) enforces: a
    // FIXED-type arg must equal its signature type, and every additional occurrence
    // of the result type variable must agree with the receiver/zero. A determinable
    // violation leaves the variable unbound -> non-`SigmaProp` (`SAny`, reject); an
    // undeterminable one -> `None` (lenient). See [`gated`] / [`agree`].
    let int = Some(SigmaType::SInt);
    match (type_id, method_id) {
        // Coll.apply(index: SInt): IV. `IV` is only in the receiver, but the index
        // must be SInt (else specializeFor fails and IV stays unbound).
        (12, 10) => gated(coll_elem(), &[agree(arg_ty(0), int)]),
        // Coll.getOrElse(index: SInt, default: IV): IV. index = SInt; default = IV.
        (12, 2) => {
            let elem = coll_elem();
            gated(
                elem.clone(),
                &[agree(arg_ty(0), int), agree(elem, arg_ty(1))],
            )
        }
        // Coll.fold(zero: OV, op: (OV, IV) => OV): OV. OV = zero = op arg0 = op range;
        // IV (receiver elem) = op arg1. The op's declared arg types come from the
        // syntactic `FuncValue` payload (wire-exact); its RANGE from the op's
        // inferred `SFunc` type (precise by construction, and also available
        // when the op is a `ValUse` of a stored lambda).
        (12, 5) => {
            let zero = arg_ty(0);
            let (op_a0, op_a1) = args.get(1).map_or((None, None), func_value_arg_types);
            let op_range = match arg_ty(1) {
                Some(SigmaType::SFunc { t_range, .. }) => Some(t_range.into_type()),
                _ => None,
            };
            gated(
                zero.clone(),
                &[
                    agree(zero.clone(), op_range),
                    agree(zero, op_a0),
                    agree(coll_elem(), op_a1),
                ],
            )
        }
        // Option.get: the receiver Option's element type (`T` only in the receiver).
        (36, 3) => opt_elem(),
        // Option.getOrElse(default: T): T. T = receiver elem = default.
        (36, 4) => {
            let elem = opt_elem();
            gated(elem.clone(), &[agree(elem, arg_ty(0))])
        }
        // Global.deserializeTo[T] / fromBigEndianBytes[T]: the explicit type arg `T`.
        // Scala applies the EXPLICIT type subst (T -> ...) to the method BEFORE
        // `specializeFor`, and `specializeFor` returns that already-substituted method
        // even when `unifyTypeLists` fails — so the result is `T` REGARDLESS of the
        // receiver or the `Coll[Byte]` value arg. Oracle-verified: a has_size
        // `deserializeTo[SigmaProp]` on a `Global`, a `Box`(SELF), or with an `Int`
        // value arg ALL classify SIGMA. Hence no receiver/arg gating here.
        (106, 4) | (106, 5) => type_args.first().cloned(),
        // Every other method (and any unknown one) is non-SigmaProp.
        _ => Some(SigmaType::SAny),
    }
}

/// Three-state result of comparing two inferred types for `specializeFor`
/// unification: `Some(Match)` they are equal, `Some(Mismatch)` a determinable
/// conflict (Scala fails to unify), `None`-side -> `Unknown` (non-determinable).
#[derive(PartialEq)]
enum Unify {
    Match,
    Mismatch,
    Unknown,
}

/// Compare two occurrences of a unified type (or an arg against its fixed signature
/// type, passed as `b`): equal -> `Match`, both PRECISELY determinable but different
/// -> `Mismatch`, otherwise `Unknown`. `SAny` is the typer's "non-`SigmaProp`, but
/// precise type not tracked" sentinel (returned for a non-landmine `MethodCall`, a
/// a tuple with unknown components, a non-`SigmaProp` operator, …), NOT a literal `SAny` — so it is treated
/// as `Unknown`, never a `Mismatch`. Reporting `Mismatch` for it would reject a tree
/// Scala accepts, e.g. `Coll[SigmaProp].apply(coll.size)` whose `SInt` index the
/// sentinel hides (a reject-valid).
fn agree(
    a: Option<crate::sigma_type::SigmaType>,
    b: Option<crate::sigma_type::SigmaType>,
) -> Unify {
    use crate::sigma_type::SigmaType::SAny;
    match (a, b) {
        (Some(SAny), _) | (_, Some(SAny)) | (None, _) | (_, None) => Unify::Unknown,
        (Some(x), Some(y)) if x == y => Unify::Match,
        (Some(_), Some(_)) => Unify::Mismatch,
    }
}

/// Fold a landmine's projected `result` with its signature `checks`: any determinable
/// `Mismatch` makes `specializeFor` fail -> non-`SigmaProp` (`SAny`, reject); else any
/// `Unknown` -> lenient (`None`); else the projected result.
fn gated(
    result: Option<crate::sigma_type::SigmaType>,
    checks: &[Unify],
) -> Option<crate::sigma_type::SigmaType> {
    if checks.contains(&Unify::Mismatch) {
        Some(crate::sigma_type::SigmaType::SAny)
    } else if checks.contains(&Unify::Unknown) {
        None
    } else {
        result
    }
}

/// The first two declared argument types of a `FuncValue` operand (e.g.
/// `Coll.fold`'s `(OV, IV) => OV` reducer). `(None, None)` for a non-`FuncValue`.
fn func_value_arg_types(
    op: &crate::opcode::Expr,
) -> (
    Option<crate::sigma_type::SigmaType>,
    Option<crate::sigma_type::SigmaType>,
) {
    if let crate::opcode::Expr::Op(node) = op {
        if let crate::opcode::Payload::FuncValue { args, .. } = &node.payload {
            let a0 = args.first().and_then(|(_, t)| t.clone());
            let a1 = args.get(1).and_then(|(_, t)| t.clone());
            return (a0, a1);
        }
    }
    (None, None)
}

/// Classify fixed-result operators. Sigma constructors have an exact type;
/// other classified operators use the non-SigmaProp sentinel when their exact
/// type is not tracked. Substitution rejects that sentinel conservatively.
fn op_root_non_sigma_type(opcode: u8) -> Option<crate::sigma_type::SigmaType> {
    if matches!(opcode, 0x98 | 0xCD | 0xCE | 0xD1 | 0xEA | 0xEB) {
        return Some(crate::sigma_type::SigmaType::SSigmaProp);
    }
    use crate::sigma_type::SigmaType::*;
    let fixed = match opcode {
        0x8F..=0x94
        | 0x96
        | 0x97
        | 0xAE
        | 0xAF
        | 0xCF
        | 0xE6
        | 0xEC
        | 0xED
        | 0xEF
        | 0xF4
        | 0xFF => Some(SBoolean),
        0xB1 => Some(SInt),
        0x7C | 0xC1 => Some(SLong),
        0x7B | 0xE7..=0xE9 => Some(SBigInt),
        0x9F | 0xA0 | 0xEE => Some(SGroupElement),
        0x74 | 0x7A | 0x9B | 0xC2..=0xC5 | 0xCB | 0xCC | 0xD0 => {
            Some(crate::sigma_type::SigmaType::coll(SByte))
        }
        0xC7 => Some(crate::sigma_type::SigmaType::tuple(vec![
            SInt,
            crate::sigma_type::SigmaType::coll(SByte),
        ])),
        // CreateAvlTree has a fixed SAvlTree result, regardless of its operands.
        0xB6 => Some(SAvlTree),
        0xB7 => Some(crate::sigma_type::SigmaType::option(
            crate::sigma_type::SigmaType::coll(SByte),
        )),
        _ => None,
    };
    if fixed.is_some() {
        return fixed;
    }
    let never_sigma = matches!(
        opcode,
        0x8F..=0x94                    // Lt Le Gt Ge Eq Neq -> SBoolean
        // NB: ArithOp (Minus 0x99, Plus 0x9A, Multiply 0x9C, Division 0x9D,
        // Modulo 0x9E, Min 0xA1, Max 0xA2) is NOT here: Scala types it as
        // `left.tpe` with NO operand type-check, so a SigmaProp left operand makes
        // the whole op SigmaProp (oracle-verified ACCEPT). It is handled by the
        // arg-dependent left-operand arm in `infer_type`.
        | 0x9F | 0xA0                  // Exponentiate / MultiplyGroup (operand-typed -> reject sigma)
        | 0x7A | 0x7B | 0x7C           // LongToByteArray ByteArrayToBigInt ByteArrayToLong
        | 0xB1                         // SizeOf -> SInt
        | 0xCB | 0xCC                  // CalcBlake2b256 CalcSha256 -> Coll[SByte]
        | 0xC1 | 0xC2 | 0xC3 | 0xC4 | 0xC5 | 0xC7  // Extract{Amount,ScriptBytes,Bytes,BytesNoRef,Id,CreationInfo}
        | 0xCF | 0xD0                  // SigmaPropIsProven -> SBoolean, SigmaPropBytes -> Coll[SByte]
        // Boolean-result operators (predicates / Bool logic) -> SBoolean.
        | 0x96 | 0x97                  // And Or (Bool BinAnd/BinOr over Coll[Boolean]; NOT SigmaAnd/Or 0xEA/0xEB)
        | 0xAE | 0xAF                  // Exists ForAll
        | 0xE6                         // OptionIsDefined
        | 0xEC | 0xED | 0xEF | 0xF4 | 0xFF  // BinOr BinAnd LogicalNot BinXor XorOf
        // Numeric / byte-collection-result operators -> never SigmaProp.
        | 0x9B                         // Xor (byte-array)
        | 0xE7 | 0xE8 | 0xE9           // ModQ PlusModQ MinusModQ
        | 0xF0 | 0xF1 | 0xF2 | 0xF3 | 0xF5 | 0xF6 | 0xF7 | 0xF8  // Negation BitInversion BitOr BitAnd BitXor BitShift{Right,Left,RightZeroed}
        // Fixed-result structural ops.
        | 0x74                         // SubstConstants -> Coll[SByte]
        | 0xB7                         // TreeLookup -> Option[Coll[SByte]]
        | 0xEE                         // DecodePoint -> SGroupElement
        | 0xB3 | 0xB5                  // Append Filter -> Coll
        | 0xAD | 0xB4 // MapCollection Slice -> Coll
                      // NB: Fold (0xB0) / ByIndex (0xB2) / OptionGet (0xE4) / OptionGetOrElse
                      // (0xE5) are arg-dependent (result = accumulator / element type) and are
                      // handled by dedicated arms — they CAN be SigmaProp.
    );
    never_sigma.then_some(crate::sigma_type::SigmaType::SAny)
}

/// Statically-known result type of a zero-argument (leaf) ErgoTree opcode. EVERY
/// leaf in the parser's table is non-`SSigmaProp`: `True`/`False` → `SBoolean`,
/// `GroupGenerator` → `SGroupElement`, `Height` → `SInt`, `Inputs`/`Outputs` →
/// `Coll[SBox]`, `LastBlockUtxoRootHash` → `SAvlTree`, `Self` → `SBox`,
/// `MinerPubkey` → `Coll[SByte]`, `Global` → `SGlobal`, `Context` → `SContext`.
/// (A `SigmaProp`-producing op — `ProveDlog`, `BoolToSigmaProp`, `SigmaAnd`, … —
/// always takes arguments, so it is never a `Zero` leaf.) An unrecognized leaf
/// falls back to `SAny`, still `!= SSigmaProp`, so the rule-1001 gate rejects it.
fn zero_arg_root_type(opcode: u8) -> crate::sigma_type::SigmaType {
    use crate::sigma_type::SigmaType::*;
    match opcode {
        0x7F | 0x80 => SBoolean,                                 // True / False
        0x82 => SGroupElement,                                   // GroupGenerator
        0xA3 => SInt,                                            // Height
        0xA4 | 0xA5 => crate::sigma_type::SigmaType::coll(SBox), // Inputs / Outputs
        0xA6 => SAvlTree,                                        // LastBlockUtxoRootHash
        0xA7 => SBox,                                            // Self
        0xAC => crate::sigma_type::SigmaType::coll(SByte),       // MinerPubkey
        0xDD => SGlobal,                                         // Global
        0xFE => SContext,                                        // Context
        _ => SAny, // deprecated/unknown leaf — still non-SigmaProp
    }
}

#[cfg(test)]
mod tests {
    //! Focused unit tests for the parse-order `valDefTypeStore` replica: the
    //! duplicate-binding-id accept/reject boundary (Finding E). Every verdict
    //! below is pinned by the live-oracle probe set in
    //! `ergo-difftest/src/oracle.rs`
    //! (`valdef_type_store_shapes_match_jvm_oracle`).

    use super::determinable_root_type_of;
    use crate::opcode::{Expr, IrNode, Payload};
    use crate::sigma_type::SigmaType;
    use crate::sigma_value::{SigmaBoolean, SigmaValue};

    // ----- helpers -----

    fn op(opcode: u8, payload: Payload) -> Expr {
        Expr::Op(IrNode { opcode, payload })
    }
    fn long0() -> Expr {
        Expr::Const {
            tpe: SigmaType::SLong,
            val: SigmaValue::Long(0),
        }
    }
    fn sigma_const() -> Expr {
        Expr::Const {
            tpe: SigmaType::SSigmaProp,
            val: SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true).into()),
        }
    }
    fn box_const() -> Expr {
        Expr::Const {
            tpe: SigmaType::SBox,
            val: SigmaValue::OpaqueBoxBytes(vec![]),
        }
    }
    fn val_def(id: u32, rhs: Expr) -> Expr {
        op(
            0xD6,
            Payload::ValDef {
                id,
                tpe: None,
                rhs: Box::new(rhs),
            },
        )
    }
    fn fun_def(id: u32, rhs: Expr) -> Expr {
        op(
            0xD7,
            Payload::FunDef {
                id,
                tpe: None,
                tpe_args: vec![SigmaType::STypeVar("T".into())],
                rhs: Box::new(rhs),
            },
        )
    }
    fn val_use(id: u32) -> Expr {
        op(0x72, Payload::ValUse { id })
    }
    fn block(items: Vec<Expr>, result: Expr) -> Expr {
        op(
            0xD8,
            Payload::BlockValue {
                items,
                result: Box::new(result),
            },
        )
    }
    fn func_value(args: Vec<(u32, Option<SigmaType>)>, body: Expr) -> Expr {
        op(
            0xD9,
            Payload::FuncValue {
                args,
                body: Box::new(body),
            },
        )
    }
    fn root(body: &Expr) -> Option<SigmaType> {
        determinable_root_type_of(body, &[])
    }

    // ----- happy path -----

    /// The Finding-E accept-invalid, fixed: `{ val x = 0L; val x = 0L; x }`
    /// resolves the root `ValUse` from the last store write (SLong) → the gate
    /// rejects, as Scala does. And last-write-wins in the ACCEPT direction:
    /// `{ val x = 0L; val x = sigma; x }` is SigmaProp (a first-write-wins bug
    /// would reject-valid it).
    #[test]
    fn duplicate_id_valuse_resolves_to_last_parse_order_write() {
        let dup = block(vec![val_def(1, long0()), val_def(1, long0())], val_use(1));
        assert_eq!(root(&dup), Some(SigmaType::SLong));

        let last_sigma = block(
            vec![val_def(1, long0()), val_def(1, sigma_const())],
            val_use(1),
        );
        assert_eq!(root(&last_sigma), Some(SigmaType::SSigmaProp));
    }

    /// THE GUARDRAIL (a reject here = reject-valid = chain stall):
    /// `{ val x = sigma; val y = x; val x = 0L; y }` MUST classify SigmaProp —
    /// `y`'s rhs `ValUse(x)` reads the store BEFORE the rebind, exactly as
    /// Scala's `ValDefSerializer.parse` does (oracle ACCEPT).
    #[test]
    fn guardrail_forward_reference_fixed_before_rebind_stays_sigma() {
        let guardrail = block(
            vec![
                val_def(1, sigma_const()),
                val_def(2, val_use(1)),
                val_def(1, long0()),
            ],
            val_use(2),
        );
        assert_eq!(root(&guardrail), Some(SigmaType::SSigmaProp));
    }

    /// Off-spine and scope-boundary rebinds all reach the flat store in parse
    /// order (oracle REJECT for each — the node was lenient-ACCEPT pre-fix):
    /// a rebind nested in a later item's rhs; a `FuncValue` ARG declaration; a
    /// rebind inside a `FuncValue` BODY (no scoping/popping); a `FunDef` write.
    #[test]
    fn off_spine_and_boundary_rebinds_reach_the_store() {
        // { val x = sigma; val d = { val x = 0L; 0L }; x } -> SLong.
        let offspine = block(
            vec![
                val_def(1, sigma_const()),
                val_def(2, block(vec![val_def(1, long0())], long0())),
            ],
            val_use(1),
        );
        assert_eq!(root(&offspine), Some(SigmaType::SLong));

        // { val x = sigma; val f = (id1: Long) => 0L; x } -> the lambda ARG
        // rebinds x to its declared SLong.
        let arg_rebind = block(
            vec![
                val_def(1, sigma_const()),
                val_def(2, func_value(vec![(1, Some(SigmaType::SLong))], long0())),
            ],
            val_use(1),
        );
        assert_eq!(root(&arg_rebind), Some(SigmaType::SLong));

        // { val x = sigma; val f = (id3: Long) => { val x = 0L; 0L }; x } ->
        // the ValDef inside the lambda body rebinds x (flat store, never popped).
        let body_rebind = block(
            vec![
                val_def(1, sigma_const()),
                val_def(
                    2,
                    func_value(
                        vec![(3, Some(SigmaType::SLong))],
                        block(vec![val_def(1, long0())], long0()),
                    ),
                ),
            ],
            val_use(1),
        );
        assert_eq!(root(&body_rebind), Some(SigmaType::SLong));

        // { fun f[T] = sigma; val f = 0L; f } -> FunDef writes like ValDef;
        // the later ValDef wins.
        let fundef_rebind = block(
            vec![fun_def(1, sigma_const()), val_def(1, long0())],
            val_use(1),
        );
        assert_eq!(root(&fundef_rebind), Some(SigmaType::SLong));

        // Lambda args SURVIVE the lambda (never popped): a root ValUse of a
        // lambda arg id reads its declared type.
        let arg_survives = block(
            vec![val_def(
                2,
                func_value(vec![(5, Some(SigmaType::SLong))], long0()),
            )],
            val_use(5),
        );
        assert_eq!(root(&arg_survives), Some(SigmaType::SLong));
    }

    /// Leniency boundaries that MUST stay lenient (`None` = accept):
    /// a `ValUse` with no prior write (Scala throws at parse — a parse-layer
    /// verdict this typer cannot express, documented residual), and a dup-id
    /// tree whose root does not resolve through the store at all is still
    /// classified.
    #[test]
    fn unbound_valuse_is_lenient_and_independent_root_still_classified() {
        assert_eq!(root(&block(vec![], val_use(1))), None);
        // Use-before-def inside the same block: the write happens AFTER the
        // use in parse order, so the use sees nothing (Scala throws).
        let use_before_def = block(
            vec![val_def(2, val_use(1)), val_def(1, long0())],
            val_use(2),
        );
        assert_eq!(root(&use_before_def), None);
        // Root independent of the reused id -> still classified.
        let independent = block(
            vec![val_def(1, long0()), val_def(1, long0())],
            sigma_const(),
        );
        assert_eq!(root(&independent), Some(SigmaType::SSigmaProp));
    }

    /// Box-constant pollution is POSITIONAL: a box value's nested script parses
    /// on Scala's shared reader at the constant's position, so entries written
    /// BEFORE it become untrusted (lenient), while a binding (re)established
    /// AFTER it is trusted again (it overwrites any pollution, last-write-wins
    /// — in Scala too). A segregated box constant parses before the whole body,
    /// so a body-bound id stays trusted.
    #[test]
    fn box_constant_pollution_is_positional() {
        // { val x = sigma; val b = box; x } -> x's entry predates the box -> lenient.
        let poisoned = block(
            vec![val_def(1, sigma_const()), val_def(2, box_const())],
            val_use(1),
        );
        assert_eq!(root(&poisoned), None);

        // { val b = box; val x = sigma; x } -> x bound after the box -> trusted.
        let rebound = block(
            vec![val_def(2, box_const()), val_def(1, sigma_const())],
            val_use(1),
        );
        assert_eq!(root(&rebound), Some(SigmaType::SSigmaProp));

        // Segregated box constant + `{ val x = 0L; x }`: the constant table is
        // parsed BEFORE the body, so the body's ValDef overwrites any pollution
        // -> the SLong root is trusted (REJECT, as Scala: its last write to x
        // is also the body's).
        let body = block(vec![val_def(1, long0())], val_use(1));
        let constants = vec![(SigmaType::SBox, SigmaValue::OpaqueBoxBytes(vec![]))];
        assert_eq!(
            determinable_root_type_of(&body, &constants),
            Some(SigmaType::SLong)
        );
    }

    /// A bare `ValDef`/`FunDef` node types as its rhs (`ValDef.tpe = rhs.tpe`,
    /// values.scala:924) — a Long rhs is non-SigmaProp (reject), a sigma rhs is
    /// SigmaProp (accept).
    #[test]
    fn bare_valdef_root_types_as_its_rhs() {
        assert_eq!(root(&val_def(1, long0())), Some(SigmaType::SLong));
        assert_eq!(
            root(&val_def(1, sigma_const())),
            Some(SigmaType::SSigmaProp)
        );
        assert_eq!(root(&fun_def(1, long0())), Some(SigmaType::SLong));
    }

    /// A `FuncValue` types as `SFunc(declared args, body.tpe)` when the body is
    /// precise, degrading to the `SAny` sentinel otherwise — never SigmaProp
    /// either way (a FuncValue root always rejects).
    #[test]
    fn func_value_types_as_sfunc_when_precise() {
        let lambda = func_value(vec![(1, Some(SigmaType::SLong))], long0());
        assert_eq!(
            root(&lambda),
            Some(SigmaType::SFunc {
                t_dom: vec![SigmaType::SLong].into(),
                t_range: SigmaType::SLong.into(),
                tpe_params: Default::default(),
            })
        );
        // Literal tuple component types are known, including within lambdas.
        let tuple_body = func_value(
            vec![(1, Some(SigmaType::SLong))],
            op(
                0x86,
                Payload::Tuple {
                    items: vec![long0(), long0()],
                },
            ),
        );
        assert_eq!(
            root(&tuple_body),
            Some(SigmaType::SFunc {
                t_dom: vec![SigmaType::SLong].into(),
                t_range: SigmaType::tuple(vec![SigmaType::SLong, SigmaType::SLong]).into(),
                tpe_params: Default::default(),
            })
        );
        // An unbound component still makes the entire function imprecise.
        let imprecise = func_value(
            vec![(1, Some(SigmaType::SLong))],
            op(
                0x86,
                Payload::Tuple {
                    items: vec![val_use(2), long0()],
                },
            ),
        );
        assert_eq!(root(&imprecise), Some(SigmaType::SAny));
    }
    // ----- error paths -----

    #[test]
    fn root_gate_projections_preserve_leniency_and_substitution_is_precise() {
        use crate::ergo_tree::{read_ergo_tree, substitution_type_of};
        use ergo_primitives::reader::VlqReader;

        for body in [
            "dad900050000",                     // zero-argument Apply
            "b2b383010505008301050500040000",   // Append then ByIndex
            "b2b4830105050004000402040000",     // Slice then ByIndex
            "b2ad8301050500d90101057201040000", // Map then ByIndex
            "b2b58301050500d90101057f040000",   // Filter then ByIndex
        ] {
            let bytes = hex::decode(format!("00{body}")).unwrap();
            let tree = read_ergo_tree(&mut VlqReader::new(&bytes)).unwrap();
            assert_eq!(root(&tree.body), None, "{body}");
            assert_eq!(
                substitution_type_of(&tree.body),
                Some(SigmaType::SLong),
                "{body}"
            );

            // The rule-1001 gate falls back to the exact typer for these
            // projections: a definite non-SigmaProp root is wrapped and
            // consumes its declared region, as Scala's UnparsedErgoTree does.
            let mut sized = vec![8, bytes.len() as u8];
            sized.extend_from_slice(&bytes[1..]);
            sized.push(0);
            let mut reader = VlqReader::new(&sized);
            let wrapped = read_ergo_tree(&mut reader).unwrap();
            assert!(
                matches!(wrapped.body, crate::opcode::Expr::Unparsed(_)),
                "{body}"
            );
            assert_eq!(reader.position(), sized.len(), "{body}");
        }
        // The wire parser now rejects these unbound references. The typer
        // still needs a conservative answer for directly constructed ASTs.
        for body in [
            func_value(vec![], val_use(1)),
            op(
                0x86,
                Payload::Tuple {
                    items: vec![val_use(1), long0()],
                },
            ),
        ] {
            assert_eq!(root(&body), Some(SigmaType::SAny));
            assert_eq!(substitution_type_of(&body), None);
        }
    }

    // ----- oracle parity -----

    #[test]
    fn root_gate_serialized_shapes_match_jvm_verdicts() {
        use crate::ergo_tree::{check_sigma_prop_root, read_ergo_tree};
        use ergo_primitives::reader::VlqReader;

        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/ergo-tree-root-gate/cases.json"
        ))
        .unwrap();
        let responses = include_str!("../../../test-vectors/ergo-tree-root-gate/responses.txt");
        let cases = cases.as_array().unwrap();
        assert_eq!(cases.len(), responses.lines().count());
        for (case, expected) in cases.iter().zip(responses.lines()) {
            let bytes = hex::decode(case["hex"].as_str().unwrap()).unwrap();
            let mut reader = VlqReader::new(&bytes);
            let result = read_ergo_tree(&mut reader).and_then(|tree| check_sigma_prop_root(&tree));
            assert_eq!(
                result.is_ok(),
                expected.starts_with("ACCEPT"),
                "{}: {expected}",
                case["name"]
            );
            if expected.starts_with("ACCEPT") {
                // JVM canonical bytes include the trailing byte in the declared
                // size region: a non-SigmaProp root wraps the entire region.
                assert_eq!(expected.strip_prefix("ACCEPT ").unwrap(), case["hex"]);
                assert_eq!(reader.position(), bytes.len(), "{}", case["name"]);
            }
        }
    }
}
