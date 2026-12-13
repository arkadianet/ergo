//! Exact substitution type inference: a faithful replica of Scala's parse-order
//! `valDefTypeStore` plus expression types mirrored from Scala's
//! deserialize-time `Value.tpe` derivation.
//! Oracle: scripts/jvm_serde_oracle/MethodTypes.scala
//! Oracle: test-vectors/ergo-sigma/cost-ledger/fixtures/interpreter/deserialize-types.json.gz

mod method_registry;

use super::root_type::{type_is_precise, ValDefTypeStore};

/// Exact static type for embedded-script substitution. Unknown types and
/// imprecision sentinels cannot establish substitution compatibility.
pub fn substitution_type_of(body: &crate::opcode::Expr) -> Option<crate::sigma_type::SigmaType> {
    let mut store = ValDefTypeStore::default();
    infer_type(body, &mut store, &[]).filter(type_is_precise)
}

/// Exact static type of a tree body (fresh binding store), or `None`.
pub fn exact_type_of(
    body: &crate::opcode::Expr,
    constants: &[(crate::sigma_type::SigmaType, crate::sigma_value::SigmaValue)],
) -> Option<crate::sigma_type::SigmaType> {
    infer_type(body, &mut ValDefTypeStore::default(), constants)
}

/// The table key [`record_node_types`] uses for a node: the address of an
/// operation node's [`crate::opcode::IrNode`], so an evaluator holding only the
/// `IrNode` can look it up, and the `Expr`'s own address otherwise.
pub fn node_key(e: &crate::opcode::Expr) -> usize {
    match e {
        crate::opcode::Expr::Op(node) => node as *const crate::opcode::IrNode as usize,
        _ => e as *const crate::opcode::Expr as usize,
    }
}

/// Record the static type of every node of `body` whose type this typer
/// determines, keyed by the node's address. The walk is the parse-order
/// replica of Scala's `valDefTypeStore` started empty, as Scala's reader does
/// for a tree body, so a `ValUse` gets the type of the latest binding of its id
/// before it in wire order (Scala's `ValUse.tpe`), not of its lexical binding.
/// After a box constant the bindings written before it are unknown, as the
/// parser's own typer has them.
///
/// `fresh_roots` holds the addresses of substituted runtime-deserialized
/// expressions inside `body`. Scala parsed each of those on its own reader
/// (empty binding and constant stores), so each is typed with a fresh store and
/// its bindings do not reach the enclosing tree.
///
/// The addresses are only meaningful while `body` is alive and unmoved.
pub fn record_node_types(
    body: &crate::opcode::Expr,
    constants: &[(crate::sigma_type::SigmaType, crate::sigma_value::SigmaValue)],
    fresh_roots: &std::collections::HashSet<usize>,
    out: &mut std::collections::HashMap<usize, crate::sigma_type::SigmaType>,
) {
    record_types(
        body,
        constants,
        fresh_roots,
        &Default::default(),
        out,
        false,
    );
}

/// [`record_node_types`] as Scala types a tree it evaluates. Scala parses a box
/// constant's tree on the same reader as the enclosing tree, so a box whose
/// parse writes no binding (`boxes_bind_nothing`, such as a pay-to-public-key
/// box) leaves the bindings as they were; after any other box, the bindings
/// written before it are unknown.
///
/// `read_types` holds, by node address, the types the read gave nodes whose
/// type this typer cannot derive ([`super::ReadTypes`]); they are taken as
/// given, and the nodes above them are typed from them.
///
/// The evaluator uses these types for the reference's runtime
/// `Value.checkType` calls and the runtime types of its results.
pub fn record_evaluation_node_types(
    body: &crate::opcode::Expr,
    constants: &[(crate::sigma_type::SigmaType, crate::sigma_value::SigmaValue)],
    fresh_roots: &std::collections::HashSet<usize>,
    read_types: &std::collections::HashMap<usize, crate::sigma_type::SigmaType>,
    out: &mut std::collections::HashMap<usize, crate::sigma_type::SigmaType>,
) {
    record_types(body, constants, fresh_roots, read_types, out, true);
}

fn record_types(
    body: &crate::opcode::Expr,
    constants: &[(crate::sigma_type::SigmaType, crate::sigma_value::SigmaValue)],
    fresh_roots: &std::collections::HashSet<usize>,
    read_types: &std::collections::HashMap<usize, crate::sigma_type::SigmaType>,
    out: &mut std::collections::HashMap<usize, crate::sigma_type::SigmaType>,
    keep_bindings_over_inert_boxes: bool,
) {
    type Consts = [(crate::sigma_type::SigmaType, crate::sigma_value::SigmaValue)];
    struct Walk<'a> {
        fresh_roots: &'a std::collections::HashSet<usize>,
        read_types: &'a std::collections::HashMap<usize, crate::sigma_type::SigmaType>,
        out: &'a mut std::collections::HashMap<usize, crate::sigma_type::SigmaType>,
        keep_bindings_over_inert_boxes: bool,
    }
    impl Walk<'_> {
        fn store(&self) -> ValDefTypeStore {
            if self.keep_bindings_over_inert_boxes {
                ValDefTypeStore::keeping_bindings_over_inert_boxes()
            } else {
                ValDefTypeStore::default()
            }
        }
    }
    fn walk(
        e: &crate::opcode::Expr,
        store: &mut ValDefTypeStore,
        constants: &Consts,
        w: &mut Walk<'_>,
    ) -> Option<crate::sigma_type::SigmaType> {
        let addr = e as *const crate::opcode::Expr as usize;
        let key = node_key(e);
        let t = if w.fresh_roots.contains(&addr) {
            let mut fresh = w.store();
            infer_with(e, &mut fresh, &[], w)
        } else {
            infer_with(e, store, constants, w)
        };
        let t = match w.read_types.get(&key) {
            Some(read) => Some(read.clone()),
            None => t,
        };
        if let Some(t) = &t {
            w.out.insert(key, t.clone());
        }
        t
    }
    fn infer_with(
        e: &crate::opcode::Expr,
        store: &mut ValDefTypeStore,
        constants: &Consts,
        w: &mut Walk<'_>,
    ) -> Option<crate::sigma_type::SigmaType> {
        super::root_type::infer_node_type(e, store, constants, true, false, &mut |c, s, k| {
            walk(c, s, k, w)
        })
    }
    let mut w = Walk {
        fresh_roots,
        read_types,
        out,
        keep_bindings_over_inert_boxes,
    };
    let mut store = w.store();
    walk(body, &mut store, constants, &mut w);
}

/// Infer each node once, visiting all children in wire order before computing
/// its result. Unknown bindings and box-induced store pollution return `None`;
/// substitution rejects these types. A box constant's nested script can mutate
/// Scala's shared binding store, so entries predating that constant become
/// unknown; later explicit bindings become trusted again.
fn infer_type(
    body: &crate::opcode::Expr,
    store: &mut ValDefTypeStore,
    constants: &[(crate::sigma_type::SigmaType, crate::sigma_value::SigmaValue)],
) -> Option<crate::sigma_type::SigmaType> {
    super::root_type::infer_node_type(body, store, constants, true, false, &mut infer_type)
}

/// Specialize the JVM-extracted signature using Scala's directional unification.
/// A failed unification leaves the template unchanged (SMethod.specializeFor).
pub(super) fn method_call_result_type(
    type_id: u8,
    method_id: u8,
    obj_type: Option<crate::sigma_type::SigmaType>,
    arg_types: &[Option<crate::sigma_type::SigmaType>],
    type_args: &[crate::sigma_type::SigmaType],
) -> Option<crate::sigma_type::SigmaType> {
    method_call_node_type(type_id, method_id, obj_type, arg_types, type_args)
        .ok()
        .flatten()
}

/// A type substitution the reference cannot build: its generic rewriter
/// replaced the variable of a nested function type's type parameter with a
/// type that is not a variable, and rebuilding the parameter throws.
#[derive(Debug)]
pub(crate) struct TypeParamRebuild;

/// The static type of a method call node, as the reference's parser computes
/// it: the explicit type arguments are substituted into the method signature
/// (`withConcreteTypes`), the signature is specialized against the receiver
/// and argument types (`specializeFor`), and the node's type is the resulting
/// range with the explicit substitution applied once more (`MethodCall.tpe`).
/// `Ok(None)` when the method or an operand type is unknown.
pub(crate) fn method_call_node_type(
    type_id: u8,
    method_id: u8,
    obj_type: Option<crate::sigma_type::SigmaType>,
    arg_types: &[Option<crate::sigma_type::SigmaType>],
    type_args: &[crate::sigma_type::SigmaType],
) -> Result<Option<crate::sigma_type::SigmaType>, TypeParamRebuild> {
    use crate::sigma_type::SigmaType;
    let Some((signature, explicit)) = method_registry::signature(type_id, method_id) else {
        return Ok(None);
    };
    let mut explicit_subst = TypeSubst::new();
    for (param, arg) in explicit.iter().zip(type_args) {
        if let SigmaType::STypeVar(name) = param {
            explicit_subst.insert(name.clone(), arg.clone());
        }
    }
    let signature = with_subst_types(&signature, &explicit_subst)?;
    let SigmaType::SFunc { t_dom, .. } = &signature else {
        return Ok(None);
    };
    let actual: Option<Vec<_>> = std::iter::once(obj_type)
        .chain(arg_types.iter().cloned())
        .collect();
    let mut subst = TypeSubst::new();
    let signature = match actual {
        Some(actual) if unify_type_lists(t_dom, &actual, &mut subst) => {
            with_subst_types(&signature, &subst)?
        }
        Some(_) => signature,
        None => {
            // The operand types are unknown, so the specialization is too;
            // the explicit substitution alone still has to be buildable.
            let SigmaType::SFunc { t_range, .. } = &signature else {
                return Ok(None);
            };
            with_subst_types(t_range, &explicit_subst)?;
            return Ok(None);
        }
    };
    let SigmaType::SFunc { t_range, .. } = signature else {
        return Ok(None);
    };
    with_subst_types(&t_range, &explicit_subst).map(Some)
}

type TypeSubst = std::collections::HashMap<String, crate::sigma_type::SigmaType>;

/// Scala `SType.withSubstTypes`: an empty substitution returns the type as is.
fn with_subst_types(
    t: &crate::sigma_type::SigmaType,
    subst: &TypeSubst,
) -> Result<crate::sigma_type::SigmaType, TypeParamRebuild> {
    if subst.is_empty() {
        Ok(t.clone())
    } else {
        apply_type_subst(t, subst)
    }
}

/// Scala `applySubst`. A function type is rebuilt by hand, dropping the type
/// parameters the substitution binds; any other type goes through the generic
/// bottom-up rewriter ([`rewrite_type_vars`]).
fn apply_type_subst(
    t: &crate::sigma_type::SigmaType,
    subst: &TypeSubst,
) -> Result<crate::sigma_type::SigmaType, TypeParamRebuild> {
    use crate::sigma_type::SigmaType::*;
    match t {
        SFunc {
            t_dom,
            t_range,
            tpe_params,
        } => Ok(SFunc {
            t_dom: t_dom
                .iter()
                .map(|t| apply_type_subst(t, subst))
                .collect::<Result<_, _>>()?,
            t_range: Box::new(apply_type_subst(t_range, subst)?),
            tpe_params: tpe_params
                .iter()
                .filter(|t| !matches!(t, STypeVar(n) if subst.contains_key(n)))
                .cloned()
                .collect(),
        }),
        _ => rewrite_type_vars(t, subst),
    }
}

/// The reference's generic rewriter (`everywherebu`): every bound variable is
/// replaced, including the variable held by a nested function type's type
/// parameter, which can only hold a variable.
fn rewrite_type_vars(
    t: &crate::sigma_type::SigmaType,
    subst: &TypeSubst,
) -> Result<crate::sigma_type::SigmaType, TypeParamRebuild> {
    use crate::sigma_type::SigmaType::*;
    Ok(match t {
        STypeVar(name) => subst.get(name).cloned().unwrap_or_else(|| t.clone()),
        SColl(e) => SColl(Box::new(rewrite_type_vars(e, subst)?)),
        SOption(e) => SOption(Box::new(rewrite_type_vars(e, subst)?)),
        STuple(items) => STuple(
            items
                .iter()
                .map(|t| rewrite_type_vars(t, subst))
                .collect::<Result<_, _>>()?,
        ),
        SFunc {
            t_dom,
            t_range,
            tpe_params,
        } => SFunc {
            t_dom: t_dom
                .iter()
                .map(|t| rewrite_type_vars(t, subst))
                .collect::<Result<_, _>>()?,
            t_range: Box::new(rewrite_type_vars(t_range, subst)?),
            tpe_params: tpe_params
                .iter()
                .map(|p| match p {
                    STypeVar(name) => match subst.get(name) {
                        None => Ok(p.clone()),
                        Some(v @ STypeVar(_)) => Ok(v.clone()),
                        Some(_) => Err(TypeParamRebuild),
                    },
                    other => Ok(other.clone()),
                })
                .collect::<Result<_, _>>()?,
        },
        _ => t.clone(),
    })
}

/// Scala zips domains without an arity check; nested tuples/functions check lengths.
fn unify_type_lists(
    a: &[crate::sigma_type::SigmaType],
    b: &[crate::sigma_type::SigmaType],
    subst: &mut TypeSubst,
) -> bool {
    a.iter().zip(b).all(|(a, b)| unify_types(a, b, subst))
}

fn unify_types(
    a: &crate::sigma_type::SigmaType,
    b: &crate::sigma_type::SigmaType,
    subst: &mut TypeSubst,
) -> bool {
    use crate::sigma_type::SigmaType::*;
    match (a, b) {
        (STypeVar(a), STypeVar(b)) => a == b,
        (STypeVar(name), t) => match subst.get(name) {
            Some(previous) => previous == t,
            None => {
                subst.insert(name.clone(), t.clone());
                true
            }
        },
        (SColl(a), SColl(b)) | (SOption(a), SOption(b)) => unify_types(a, b, subst),
        (SColl(a), STuple(_)) => unify_types(a, &SAny, subst),
        (STuple(a), STuple(b)) => a.len() == b.len() && unify_type_lists(a, b, subst),
        (
            SFunc {
                t_dom: a,
                t_range: ar,
                ..
            },
            SFunc {
                t_dom: b,
                t_range: br,
                ..
            },
        ) => a.len() == b.len() && unify_type_lists(a, b, subst) && unify_types(ar, br, subst),
        (SBoolean, SSigmaProp) | (SAny, _) => true,
        _ => a == b,
    }
}

/// Fixed-result opcode types from the pinned Scala AST declarations.
pub(super) fn op_result_type(opcode: u8) -> Option<crate::sigma_type::SigmaType> {
    if matches!(opcode, 0x98 | 0xCD | 0xCE | 0xD1 | 0xEA | 0xEB) {
        return Some(crate::sigma_type::SigmaType::SSigmaProp);
    }
    use crate::sigma_type::SigmaType::*;
    match opcode {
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
        0x74 | 0x7A | 0x9B | 0xC2..=0xC5 | 0xCB | 0xCC | 0xD0 => Some(SColl(Box::new(SByte))),
        0xC7 => Some(STuple(vec![SInt, SColl(Box::new(SByte))])),
        // CreateAvlTreeSerializer reads four expressions; trees.scala:83 returns SAvlTree.
        0xB6 => Some(SAvlTree),
        0xB7 => Some(SOption(Box::new(SColl(Box::new(SByte))))),
        _ => None,
    }
}

/// Statically-known result type of a zero-argument (leaf) ErgoTree opcode. EVERY
/// leaf in the parser's table is non-`SSigmaProp`: `True`/`False` → `SBoolean`,
/// `GroupGenerator` → `SGroupElement`, `Height` → `SInt`, `Inputs`/`Outputs` →
/// `Coll[SBox]`, `LastBlockUtxoRootHash` → `SAvlTree`, `Self` → `SBox`,
/// `MinerPubkey` → `Coll[SByte]`, `Global` → `SGlobal`, `Context` → `SContext`.
/// (A `SigmaProp`-producing op — `ProveDlog`, `BoolToSigmaProp`, `SigmaAnd`, … —
/// always takes arguments, so it is never a `Zero` leaf.) An unrecognized leaf
/// falls back to `SAny`, which cannot establish substitution compatibility.
pub(super) fn zero_arg_type(opcode: u8) -> crate::sigma_type::SigmaType {
    use crate::sigma_type::SigmaType::*;
    match opcode {
        0x7F | 0x80 => SBoolean,              // True / False
        0x82 => SGroupElement,                // GroupGenerator
        0xA3 => SInt,                         // Height
        0xA4 | 0xA5 => SColl(Box::new(SBox)), // Inputs / Outputs
        0xA6 => SAvlTree,                     // LastBlockUtxoRootHash
        0xA7 => SBox,                         // Self
        0xAC => SColl(Box::new(SByte)),       // MinerPubkey
        0xDD => SGlobal,                      // Global
        0xFE => SContext,                     // Context
        _ => SAny,                            // deprecated/unknown leaf — still non-SigmaProp
    }
}

#[cfg(test)]
mod tests {
    //! Focused unit tests for the parse-order `valDefTypeStore` replica: the
    //! duplicate-binding-id accept/reject boundary (Finding E). Every verdict
    //! below is pinned by the live-oracle probe set in
    //! `ergo-difftest/src/oracle.rs`
    //! (`valdef_type_store_shapes_match_jvm_oracle`).

    use super::{infer_type, ValDefTypeStore};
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
            val: SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true)),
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
    fn exact_type_for_test(
        body: &crate::opcode::Expr,
        constants: &[(crate::sigma_type::SigmaType, crate::sigma_value::SigmaValue)],
    ) -> Option<crate::sigma_type::SigmaType> {
        infer_type(body, &mut ValDefTypeStore::default(), constants)
    }

    fn exact(body: &Expr) -> Option<SigmaType> {
        exact_type_for_test(body, &[])
    }

    // ----- oracle parity -----

    /// `{ val x = 0L; val x = 0L; x }`
    /// resolves the root `ValUse` from the last store write (SLong) → the gate
    /// rejects, as Scala does. And last-write-wins in the ACCEPT direction:
    /// `{ val x = 0L; val x = sigma; x }` is SigmaProp (a first-write-wins bug
    /// would reject-valid it).
    #[test]
    fn duplicate_id_valuse_resolves_to_last_parse_order_write() {
        let dup = block(vec![val_def(1, long0()), val_def(1, long0())], val_use(1));
        assert_eq!(exact(&dup), Some(SigmaType::SLong));

        let last_sigma = block(
            vec![val_def(1, long0()), val_def(1, sigma_const())],
            val_use(1),
        );
        assert_eq!(exact(&last_sigma), Some(SigmaType::SSigmaProp));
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
        assert_eq!(exact(&guardrail), Some(SigmaType::SSigmaProp));
    }

    /// Off-spine and scope-boundary rebinds all reach the flat store in parse
    /// order (oracle REJECT for each — the node was unknown-ACCEPT pre-fix):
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
        assert_eq!(exact(&offspine), Some(SigmaType::SLong));

        // { val x = sigma; val f = (id1: Long) => 0L; x } -> the lambda ARG
        // rebinds x to its declared SLong.
        let arg_rebind = block(
            vec![
                val_def(1, sigma_const()),
                val_def(2, func_value(vec![(1, Some(SigmaType::SLong))], long0())),
            ],
            val_use(1),
        );
        assert_eq!(exact(&arg_rebind), Some(SigmaType::SLong));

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
        assert_eq!(exact(&body_rebind), Some(SigmaType::SLong));

        // { fun f[T] = sigma; val f = 0L; f } -> FunDef writes like ValDef;
        // the later ValDef wins.
        let fundef_rebind = block(
            vec![fun_def(1, sigma_const()), val_def(1, long0())],
            val_use(1),
        );
        assert_eq!(exact(&fundef_rebind), Some(SigmaType::SLong));

        // Lambda args SURVIVE the lambda (never popped): a root ValUse of a
        // lambda arg id reads its declared type.
        let arg_survives = block(
            vec![val_def(
                2,
                func_value(vec![(5, Some(SigmaType::SLong))], long0()),
            )],
            val_use(5),
        );
        assert_eq!(exact(&arg_survives), Some(SigmaType::SLong));
    }

    /// Leniency boundaries that MUST stay unknown (`None` = accept):
    /// a `ValUse` with no prior write (Scala throws at parse — a parse-layer
    /// verdict this typer cannot express, documented residual), and a dup-id
    /// tree whose root does not resolve through the store at all is still
    /// classified.
    #[test]
    fn unbound_valuse_is_unknown_and_independent_root_still_classified() {
        assert_eq!(exact(&block(vec![], val_use(1))), None);
        // Use-before-def inside the same block: the write happens AFTER the
        // use in parse order, so the use sees nothing (Scala throws).
        let use_before_def = block(
            vec![val_def(2, val_use(1)), val_def(1, long0())],
            val_use(2),
        );
        assert_eq!(exact(&use_before_def), None);
        // Root independent of the reused id -> still classified.
        let independent = block(
            vec![val_def(1, long0()), val_def(1, long0())],
            sigma_const(),
        );
        assert_eq!(exact(&independent), Some(SigmaType::SSigmaProp));
    }

    /// Box-constant pollution is POSITIONAL: a box value's nested script parses
    /// on Scala's shared reader at the constant's position, so entries written
    /// BEFORE it become untrusted (unknown), while a binding (re)established
    /// AFTER it is trusted again (it overwrites any pollution, last-write-wins
    /// — in Scala too). A segregated box constant parses before the whole body,
    /// so a body-bound id stays trusted.
    #[test]
    fn box_constant_pollution_is_positional() {
        // { val x = sigma; val b = box; x } -> x's entry predates the box -> unknown.
        let poisoned = block(
            vec![val_def(1, sigma_const()), val_def(2, box_const())],
            val_use(1),
        );
        assert_eq!(exact(&poisoned), None);

        // { val b = box; val x = sigma; x } -> x bound after the box -> trusted.
        let rebound = block(
            vec![val_def(2, box_const()), val_def(1, sigma_const())],
            val_use(1),
        );
        assert_eq!(exact(&rebound), Some(SigmaType::SSigmaProp));

        // Segregated box constant + `{ val x = 0L; x }`: the constant table is
        // parsed BEFORE the body, so the body's ValDef overwrites any pollution
        // -> the SLong root is trusted (REJECT, as Scala: its last write to x
        // is also the body's).
        let body = block(vec![val_def(1, long0())], val_use(1));
        let constants = vec![(SigmaType::SBox, SigmaValue::OpaqueBoxBytes(vec![]))];
        assert_eq!(
            exact_type_for_test(&body, &constants),
            Some(SigmaType::SLong)
        );
    }

    /// A bare `ValDef`/`FunDef` node types as its rhs (`ValDef.tpe = rhs.tpe`,
    /// values.scala:924) — a Long rhs is non-SigmaProp (reject), a sigma rhs is
    /// SigmaProp (accept).
    #[test]
    fn bare_valdef_root_types_as_its_rhs() {
        assert_eq!(exact(&val_def(1, long0())), Some(SigmaType::SLong));
        assert_eq!(
            exact(&val_def(1, sigma_const())),
            Some(SigmaType::SSigmaProp)
        );
        assert_eq!(exact(&fun_def(1, long0())), Some(SigmaType::SLong));
    }

    /// A `FuncValue` types as `SFunc(declared args, body.tpe)` when the body is
    /// determinable, returning `None` otherwise.
    #[test]
    fn func_value_types_as_sfunc_when_precise() {
        let lambda = func_value(vec![(1, Some(SigmaType::SLong))], long0());
        assert_eq!(
            exact(&lambda),
            Some(SigmaType::SFunc {
                t_dom: vec![SigmaType::SLong],
                t_range: Box::new(SigmaType::SLong),
                tpe_params: vec![],
            })
        );
        // Tuple component types remain precise inside a function range.
        let tuple_range = func_value(
            vec![(1, Some(SigmaType::SLong))],
            op(
                0x86,
                Payload::Tuple {
                    items: vec![long0(), long0()],
                },
            ),
        );
        assert_eq!(
            exact(&tuple_range),
            Some(SigmaType::SFunc {
                t_dom: vec![SigmaType::SLong],
                t_range: Box::new(SigmaType::STuple(vec![SigmaType::SLong, SigmaType::SLong])),
                tpe_params: vec![],
            })
        );
    }
}

#[cfg(test)]
mod method_call_type_tests {
    use super::*;
    use crate::sigma_type::SigmaType::{self, *};

    fn generic_func(dom: SigmaType) -> SigmaType {
        SFunc {
            t_dom: vec![dom],
            t_range: Box::new(SInt),
            tpe_params: vec![STypeVar("T".into())],
        }
    }

    // ----- happy path -----

    #[test]
    fn a_concrete_type_argument_lands_in_the_result() {
        // Global.none[Int]: Option[Int].
        let tpe = method_call_node_type(106, 10, Some(SGlobal), &[], &[SInt]).unwrap();
        assert_eq!(tpe, Some(SOption(Box::new(SInt))));
    }

    #[test]
    fn the_explicit_substitution_is_applied_to_the_result_twice() {
        // Global.none[Coll[T]]: the argument names the method's own variable,
        // so the second pass rewrites it again.
        let arg = SColl(Box::new(STypeVar("T".into())));
        let tpe =
            method_call_node_type(106, 10, Some(SGlobal), &[], std::slice::from_ref(&arg)).unwrap();
        assert_eq!(tpe, Some(SOption(Box::new(SColl(Box::new(arg))))));
    }

    // ----- error paths -----

    #[test]
    fn rewriting_a_nested_type_parameter_to_a_non_variable_fails() {
        // Global.none[[T](Int) => Int]: the second pass reaches the function's
        // own type parameter T and cannot rebuild it around a function type.
        assert!(method_call_node_type(106, 10, Some(SGlobal), &[], &[generic_func(SInt)]).is_err());
    }

    #[test]
    fn a_type_parameter_under_another_name_is_left_alone() {
        let other = SFunc {
            t_dom: vec![SInt],
            t_range: Box::new(SInt),
            tpe_params: vec![STypeVar("U".into())],
        };
        assert!(method_call_node_type(106, 10, Some(SGlobal), &[], &[other]).is_ok());
    }
}
