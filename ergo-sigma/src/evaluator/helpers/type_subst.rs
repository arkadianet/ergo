//! Type unification and substitution mirroring the reference interpreter's
//! `sigma.ast.package.unifyTypes` / `applySubst`, used by the argument-aware
//! `SGlobal.some[T]` gate.
//!
//! On the JVM a `MethodCall` with explicit type arguments is specialized at
//! PARSE time: `MethodCallSerializer.parse` builds
//! `explicitTypeSubst = {tT -> <wire type arg>}`, applies it to the method
//! signature, then calls `SMethod.specializeFor(obj.tpe, argTypes)`, which
//! runs `unifyTypeLists(stype.tDom, objTpe +: args)`. If that unification
//! resolves the wire type argument's variables to concrete types, the
//! method's result type becomes RType-convertible and `extraDescriptors`
//! (forced in `MethodCall.eval`) succeeds; if variables remain, `stypeToRType`
//! throws "Don't know how to convert SType to RType".
//!
//! `SGlobal.some[T](x)` is the case where the type parameter `T` sits in the
//! ARGUMENT position (`SFunc(Array(SGlobal, tT), SOption(tT), ...)`), so the
//! wire `[T]` is unified against `x`'s static type. The node gate in
//! `opcodes/method_call/mod.rs` replicates that: unify the wire `[T]` with the
//! argument's static type, apply the resulting substitution, and
//! [`crate::evaluator::helpers::check_rtype`] the resolved type.
//!
//! <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/ast/package.scala#L17-L81>

use std::collections::HashMap;

use ergo_ser::sigma_type::SigmaType;

/// A substitution of type-variable names to concrete types, mirroring the
/// JVM's `STypeSubst = Map[STypeVar, SType]`. The node's [`SigmaType::STypeVar`]
/// carries a `String` name and JVM `STypeVar` is `case class STypeVar(name:
/// String)`, so two variables with the same name are the same variable and the
/// name is a faithful key.
pub(crate) type TypeSubst = HashMap<String, SigmaType>;

/// `sigma.ast.package.unifyTypes`: the most general substitution making
/// `applySubst(t1, subst)` equal to `t2`, or `None` when `t1` and `t2` do not
/// unify. The match arms follow the Scala source in order.
pub(crate) fn unify_types(t1: &SigmaType, t2: &SigmaType) -> Option<TypeSubst> {
    match (t1, t2) {
        // Two type variables unify only when they share a name; then there is
        // nothing to substitute.
        (SigmaType::STypeVar(n1), SigmaType::STypeVar(n2)) => {
            if n1 == n2 {
                Some(TypeSubst::new())
            } else {
                None
            }
        }
        // A type variable unifies with anything, binding to it.
        (SigmaType::STypeVar(n1), other) => {
            let mut subst = TypeSubst::new();
            subst.insert(n1.clone(), other.clone());
            Some(subst)
        }
        (SigmaType::SColl(e1), SigmaType::SColl(e2)) => unify_types(e1, e2),
        // A collection and a tuple unify by the collection element against
        // SAny (the JVM's `Coll ~ Tuple` arm).
        (SigmaType::SColl(e1), SigmaType::STuple(_)) => {
            unify_types(e1, &SigmaType::SAny)
        }
        (SigmaType::SOption(e1), SigmaType::SOption(e2)) => unify_types(e1, e2),
        (SigmaType::STuple(items1), SigmaType::STuple(items2))
            if items1.len() == items2.len() =>
        {
            unify_type_lists(items1, items2)
        }
        (
            SigmaType::SFunc {
                t_dom: d1,
                t_range: r1,
                ..
            },
            SigmaType::SFunc {
                t_dom: d2,
                t_range: r2,
                ..
            },
        ) if d1.len() == d2.len() => {
            let mut l1 = d1.clone();
            l1.push((**r1).clone());
            let mut l2 = d2.clone();
            l2.push((**r2).clone());
            unify_type_lists(&l1, &l2)
        }
        // `Coll[Boolean]` is accepted where `Coll[SigmaProp]` is expected
        // (implicit conversion in the reference).
        (SigmaType::SBoolean, SigmaType::SSigmaProp) => Some(TypeSubst::new()),
        // SAny is the top type: it unifies with everything, unbound.
        (SigmaType::SAny, _) => Some(TypeSubst::new()),
        // Equal primitive (non-structured) types unify without a substitution;
        // everything else does not unify.
        _ => {
            if t1 == t2 {
                Some(TypeSubst::new())
            } else {
                None
            }
        }
    }
}

/// Pairwise [`unify_types`] with the JVM's merge rule: a variable bound to two
/// different types in different positions makes the whole unification fail.
fn unify_type_lists(items1: &[SigmaType], items2: &[SigmaType]) -> Option<TypeSubst> {
    if items1.len() != items2.len() {
        return None;
    }
    let mut merged = TypeSubst::new();
    for (t1, t2) in items1.iter().zip(items2.iter()) {
        let subst = unify_types(t1, t2)?;
        for (id, t) in subst {
            if let Some(existing) = merged.get(&id) {
                if existing != &t {
                    return None;
                }
            }
            merged.insert(id, t);
        }
    }
    Some(merged)
}

/// `sigma.ast.package.applySubst`: replace every type variable present in
/// `subst` with its image. Structural recursion; an `SFunc` drops the type
/// parameters that `subst` resolves (the JVM's `remainingVars`).
pub(crate) fn apply_subst(tpe: &SigmaType, subst: &TypeSubst) -> SigmaType {
    match tpe {
        SigmaType::STypeVar(name) => subst.get(name).cloned().unwrap_or_else(|| tpe.clone()),
        SigmaType::SColl(e) => SigmaType::SColl(Box::new(apply_subst(e, subst))),
        SigmaType::SOption(e) => SigmaType::SOption(Box::new(apply_subst(e, subst))),
        SigmaType::STuple(items) => {
            SigmaType::STuple(items.iter().map(|t| apply_subst(t, subst)).collect())
        }
        SigmaType::SFunc {
            t_dom,
            t_range,
            tpe_params,
        } => {
            let remaining: Vec<SigmaType> = tpe_params
                .iter()
                .filter(|p| {
                    !matches!(p, SigmaType::STypeVar(n) if subst.contains_key(n))
                })
                .cloned()
                .collect();
            SigmaType::SFunc {
                t_dom: t_dom.iter().map(|t| apply_subst(t, subst)).collect(),
                t_range: Box::new(apply_subst(t_range, subst)),
                tpe_params: remaining,
            }
        }
        other => other.clone(),
    }
}

/// Resolve a `SGlobal.some[T]` wire type argument against the argument's
/// static type, mirroring `SMethod.specializeFor`: when `T` unifies with the
/// argument type the substitution is applied (resolving `T`'s variables); when
/// it does not unify — or the argument's static type is unknown — `T` is left
/// as-is so its unresolved variables fail the later [`check_rtype`].
///
/// Returns the resolved type argument; the caller feeds it to
/// [`crate::evaluator::helpers::check_rtype`], which is exactly the
/// `Evaluation.stypeToRType` convertibility test the reference performs on the
/// specialized result type.
pub(crate) fn resolve_some_type_arg(tau: &SigmaType, arg_type: Option<&SigmaType>) -> SigmaType {
    match arg_type {
        Some(a) => match unify_types(tau, a) {
            // `specializeFor` applies the substitution only when it is
            // non-empty; an empty (or failed) substitution leaves `T` untouched.
            Some(subst) if !subst.is_empty() => apply_subst(tau, &subst),
            _ => tau.clone(),
        },
        None => tau.clone(),
    }
}
