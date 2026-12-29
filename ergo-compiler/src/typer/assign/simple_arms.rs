use crate::stype::SType;
use crate::typed::{node_tpe, product_prefix, TypedExpr};
use crate::typer::methods::{container_exists, get_method, global_method};
use crate::typer::unify::{apply_subst_func, msg_type_of, unify_types};
use crate::typer::{coll_elem, TypeEnv, TyperCtx};

use super::*;

// ─────────────────────────────────────────────────────────────────────────────
// §1.1 Block
// ─────────────────────────────────────────────────────────────────────────────

/// Most parts, written out, in the type of a `val`: no script reads whose
/// types have more. The check is made at every `val`.
const MAX_VAL_TYPE_PARTS: u64 = ergo_ser::sigma_type::MAX_TYPE_SIZE;

pub(crate) fn assign_block(
    env: &TypeEnv,
    bindings: Vec<TypedExpr>,
    result: TypedExpr,
    block_pos: Pos,
    ctx: &TyperCtx,
    expected: Option<&SType>,
) -> Result<TypedExpr, TyperError> {
    let mut cur_env = env.clone();
    let mut new_binds = Vec::with_capacity(bindings.len());
    for b in bindings {
        let (name, explicit_type, body, v_pos) = match b {
            TypedExpr::ValNode {
                name,
                given_type,
                body,
                pos,
                ..
            } => (name, given_type, *body, pos),
            other => {
                return Err(TyperError::typer(
                    node_pos(&other),
                    format!("Block binding is not a Val: {}", product_prefix(&other)),
                ))
            }
        };
        // Duplicate-name check (SigmaTyper.scala:58-59: `v.sourceContext`).
        if let Some(prev) = cur_env.get(&name) {
            return Err(TyperError::typer(
                v_pos,
                format!("Variable {name} already defined ({name} = {prev:?}"),
            ));
        }
        // The type written after a `val` has to be the type of its value, and the
        // one after a `def f(args)` that of its result (SigmaTyper.scala of sigma
        // 6.0.10). The parser gives such a `def` a lambda with a result type.
        let is_fun_def = matches!(&body, TypedExpr::Lambda { given_res_type, .. }
            if *given_res_type != SType::NoType);
        let expected_body = (explicit_type != SType::NoType).then_some(&explicit_type);
        let b1 = assign_type_expected(&cur_env, body, ctx, expected_body)?;
        let b1_tpe = node_tpe(&b1).clone();
        let actual_type = match &b1_tpe {
            SType::SFunc { range, .. } if is_fun_def => range,
            other => other,
        };
        match &explicit_type {
            SType::NoType => {}
            SType::STypeVar(name) => {
                return Err(TyperError::typer(v_pos, format!("Unknown type {name}")))
            }
            declared if declared != actual_type => {
                return Err(TyperError::typer(
                    v_pos,
                    format!("Expected type {declared:?}, but got {actual_type:?}"),
                ))
            }
            _ => {}
        }
        if b1_tpe.written_size() > MAX_VAL_TYPE_PARTS {
            return Err(TyperError::typer(
                v_pos,
                format!("type of {name} has more than {MAX_VAL_TYPE_PARTS} parts"),
            ));
        }
        cur_env.insert(name.clone(), b1_tpe.clone());
        new_binds.push(TypedExpr::ValNode {
            name,
            given_type: b1_tpe.clone(),
            body: Box::new(b1),
            tpe: b1_tpe,
            pos: v_pos,
        });
    }
    let result1 = assign_type_expected(&cur_env, result, ctx, expected)?;
    let tpe = node_tpe(&result1).clone();
    Ok(TypedExpr::Block {
        bindings: new_binds,
        result: Box::new(result1),
        tpe,
        pos: block_pos,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// §1.3 ConcreteCollection (msgTypeOf — NO numeric widening across elements)
// ─────────────────────────────────────────────────────────────────────────────

pub(crate) fn assign_concrete_collection(
    env: &TypeEnv,
    items: Vec<TypedExpr>,
    elem_type: SType,
    cc_pos: Pos,
    ctx: &TyperCtx,
) -> Result<TypedExpr, TyperError> {
    let is_empty = items.is_empty();
    let new_items = type_all(env, items, ctx)?;
    // types = newItems.map(_.tpe).distinct (SigmaTyper.scala:546)
    let mut types: Vec<SType> = Vec::new();
    for it in &new_items {
        let t = node_tpe(it).clone();
        if !types.contains(&t) {
            types.push(t);
        }
    }
    let t_item = if is_empty {
        if elem_type == SType::NoType {
            // SigmaTyper.scala:549: `cc.sourceContext`
            return Err(TyperError::typer(
                cc_pos,
                "Undefined type of empty collection".to_string(),
            ));
        }
        elem_type
    } else {
        // msgTypeOf(types) (SigmaTyper.scala:552-553): folds msgType — collections
        // do NOT numeric-widen across elements ([1, 2L] -> None -> error);
        // `cc.sourceContext`.
        msg_type_of(&types).ok_or_else(|| {
            TyperError::typer(
                cc_pos,
                format!("All element of array should have the same type but found {types:?}"),
            )
        })?
    };
    let tpe = SType::coll(t_item.clone());
    // SigmaTyper.scala:556: the rebuilt collection inherits `cc.sourceContext`.
    Ok(TypedExpr::ConcreteCollection {
        items: new_items,
        elem_type: t_item,
        tpe,
        pos: cc_pos,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// §1.4 Ident
// ─────────────────────────────────────────────────────────────────────────────

pub(crate) fn assign_ident(
    name: &str,
    pos: Pos,
    env: &TypeEnv,
    ctx: &TyperCtx,
) -> Result<TypedExpr, TyperError> {
    // env.get(n) -> mkIdent(n, t) (SigmaTyper.scala:76-77)
    if let Some(t) = env.get(name) {
        return Ok(TypedExpr::Ident {
            name: name.to_string(),
            tpe: t.clone(),
            pos,
        });
    }
    // None -> SGlobalMethods.method(n): a no-arg global property (tDom.length==1,
    // e.g. `groupGenerator` without parens) -> processGlobalMethod
    // (SigmaTyper.scala:79-82).  groupGenerator lowers to the dedicated
    // GroupGenerator node via processGlobalMethod (§8.1); other no-arg SGlobal
    // properties fall back to a MethodCall(Global, …).
    if let Some(method) = global_method(name, ctx.tree_version) {
        if method.stype.dom.len() == 1 {
            return process_global_method(&method, vec![], pos);
        }
    }
    // else -> error (SigmaTyper.scala:84: `bound.sourceContext`)
    Err(TyperError::typer(
        pos,
        format!("Cannot assign type for variable '{name}' because it is not found in env"),
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// §1.5 Select(obj, n, None) — the method/property resolver
// ─────────────────────────────────────────────────────────────────────────────

pub(crate) fn assign_select(
    env: &TypeEnv,
    obj: TypedExpr,
    field: String,
    sel_pos: Pos,
    ctx: &TyperCtx,
) -> Result<TypedExpr, TyperError> {
    let new_obj = assign_type(env, obj, ctx)?;
    let t_obj = node_tpe(&new_obj).clone();
    // newObj.tpe must be SProduct (SigmaTyper.scala:90-91); container_exists is
    // true for every SProduct (incl. the empty SBoolean/SString/SAny/SUnit
    // containers), false for non-product types (SFunc/NoType/STypeVar/...).
    // SigmaTyper.scala:145-147,173 (v6.0.6): both errors cite the selector.
    if !container_exists(&t_obj) {
        return Err(TyperError::typer(
            sel_pos,
            format!("Cannot select field '{field}': receiver has non-product type {t_obj:?}"),
        ));
    }
    // getMethod(tNewObj, n) — None -> MethodNotFound (incl. empty containers, E4).
    let method = get_method(&t_obj, &field, ctx.tree_version).ok_or_else(|| {
        TyperError::method_not_found(
            sel_pos,
            format!("Cannot find method '{field}' on receiver of type {t_obj:?}"),
        )
    })?;

    // Compute tRes (SigmaTyper.scala:97-107).  Every descriptor has an SFunc
    // stype (SFuncSpec), so the SFunc branch always applies.
    let t_meth = &method.stype;
    let t_this = t_meth.dom.first().cloned().unwrap_or(SType::SAny); // dom[0] is always the receiver in practice
    let spec = match unify_types(&t_this, &t_obj) {
        Some(subst) if !subst.is_empty() => apply_subst_func(t_meth, &subst),
        _ => t_meth.clone(),
    };
    let t_res = if spec.dom.len() == 1 && spec.tpe_params.is_empty() {
        // property / nullary method -> tRange
        spec.range.clone()
    } else {
        // function type: drop the receiver, keep remaining args (consumed by Apply).
        // Carry the method's remaining type parameters onto the printed function type
        // so an *unapplied* polymorphic method value renders its `[T]`/`[OV]` binder
        // (oracle: `Coll(1,2,3).map` → `[OV]((Int) => OV) => Coll[OV]`; `SELF.R4` →
        // `[T]() => Option[T]`).  When the method is applied, the enclosing Apply
        // consumes this Select and substitutes the params away.
        SType::SFunc {
            dom: spec.dom_tail().to_vec().into(),
            range: spec.range.clone().into(),
            tpe_params: spec.tpe_params.clone(),
        }
    };
    let t_res_is_func = matches!(t_res, SType::SFunc { .. });

    // Node choice (SigmaTyper.scala:108-119).
    if method.has_ir_builder && !t_res_is_func {
        // Parameter-less property with a lowering builder.  Custom irBuilders
        // lower to dedicated nodes (SOption.get -> OptionGet, isDefined ->
        // OptionIsDefined); every other property survives as MethodCall (the golden
        // seed shows box/context/avltree/header properties as `%Owner.name [] {}`).
        // Cast methods (toByte..) and SCollection.size have has_ir_builder=false
        // and take the Select branch below (they stay Select until GraphBuilding).
        Ok(
            lower_method(&t_obj, &field, new_obj, vec![], t_res, ctx.tree_version)
                .with_pos(sel_pos),
        )
    } else {
        // Select survives: numeric cast methods (no irBuilder) and method-with-args
        // carriers (tRes.isFunc), consumed by an enclosing Apply (Task 6).
        Ok(TypedExpr::Select {
            obj: Box::new(new_obj),
            field,
            res_type: Some(t_res.clone()),
            tpe: t_res,
            pos: sel_pos,
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §1.6 Lambda
// ─────────────────────────────────────────────────────────────────────────────

pub(crate) fn assign_lambda(
    env: &TypeEnv,
    tpe_params: Vec<crate::typed::STypeParam>,
    args: Vec<(String, SType)>,
    given_res_type: SType,
    body: Option<Box<TypedExpr>>,
    lam_pos: Pos,
    ctx: &TyperCtx,
) -> Result<TypedExpr, TyperError> {
    // Args must be fully annotated (SigmaTyper.scala:125-127: `lam.sourceContext`).
    for (name, arg_t) in &args {
        if *arg_t == SType::NoType {
            return Err(TyperError::typer(
                lam_pos,
                format!("Invalid function: undefined type of argument {name}"),
            ));
        }
    }
    // lambdaEnv = env ++ args (SigmaTyper.scala:128)
    let mut lambda_env = env.clone();
    for (name, arg_t) in &args {
        lambda_env.insert(name.clone(), arg_t.clone());
    }
    let new_body = match body {
        Some(b) => Some(Box::new(assign_type(&lambda_env, *b, ctx)?)),
        None => None,
    };
    // Declared-result check (SigmaTyper.scala:130-133).
    if given_res_type != SType::NoType {
        if let Some(b) = &new_body {
            if given_res_type != *node_tpe(b) {
                // SigmaTyper.scala:132: `lam.sourceContext`
                return Err(TyperError::typer(
                    lam_pos,
                    format!(
                        "Invalid function: resulting expression type {:?} doesn't equal declared type {given_res_type:?}",
                        node_tpe(b)
                    ),
                ));
            }
        }
    }
    // mkGenLambda: resultType = newBody.fold(t)(_.tpe) (SigmaTyper.scala:134).
    let result_type = match &new_body {
        Some(b) => node_tpe(b).clone(),
        None => given_res_type,
    };
    let tpe = SType::SFunc {
        dom: args.iter().map(|(_, t)| t.clone()).collect(),
        range: result_type.clone().into(),
        tpe_params: vec![],
    };
    Ok(TypedExpr::Lambda {
        tpe_params,
        args,
        given_res_type: result_type,
        body: new_body,
        tpe,
        pos: lam_pos,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// §1.13 If, §1.14 AND/OR, §1.19 Exponentiate, §1.20 ByIndex
// ─────────────────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
pub(crate) fn assign_if(
    env: &TypeEnv,
    c: TypedExpr,
    t: TypedExpr,
    e: TypedExpr,
    if_pos: Pos,
    ctx: &TyperCtx,
    expected: Option<&SType>,
) -> Result<TypedExpr, TyperError> {
    let c1 = assign_type(env, c, ctx)?;
    // SigmaTyper.scala:491-508 (v6.0.6): infer a bare None from its sibling.
    let bare_none = |v: &TypedExpr| {
        ctx.tree_version >= 3 && matches!(v, TypedExpr::Ident { name, .. } if name == "None")
    };
    let (t1, e1) = match (bare_none(&t), bare_none(&e)) {
        (true, false) => {
            let e1 = assign_type_expected(env, e, ctx, expected)?;
            (assign_type_expected(env, t, ctx, Some(node_tpe(&e1)))?, e1)
        }
        (false, true) => {
            let t1 = assign_type_expected(env, t, ctx, expected)?;
            let e1 = assign_type_expected(env, e, ctx, Some(node_tpe(&t1)))?;
            (t1, e1)
        }
        _ => (
            assign_type_expected(env, t, ctx, expected)?,
            assign_type_expected(env, e, ctx, expected)?,
        ),
    };
    let tpe = node_tpe(&t1).clone(); // If.tpe = trueBranch.tpe
                                     // Condition check first, then branch-equality (SigmaTyper.scala:445-448).
    if !matches!(node_tpe(&c1), SType::SBoolean) {
        // SigmaTyper.scala:446: `c.sourceContext`
        return Err(TyperError::typer(
            node_pos(&c1),
            format!(
                "Invalid type of condition in If: expected Boolean; actual: {:?}",
                node_tpe(&c1)
            ),
        ));
    }
    if node_tpe(&t1) != node_tpe(&e1) {
        // SigmaTyper.scala:448: `t1.sourceContext`
        return Err(TyperError::typer(
            node_pos(&t1),
            format!(
                "Invalid type of condition If: both branches should have the same type but was {:?} and {:?}",
                node_tpe(&t1),
                node_tpe(&e1)
            ),
        ));
    }
    Ok(TypedExpr::If {
        condition: Box::new(c1),
        true_branch: Box::new(t1),
        false_branch: Box::new(e1),
        tpe,
        pos: if_pos,
    })
}

pub(crate) fn assign_and_or(
    env: &TypeEnv,
    input: TypedExpr,
    is_and: bool,
    op_pos: Pos,
    ctx: &TyperCtx,
) -> Result<TypedExpr, TyperError> {
    let input1 = assign_type(env, input, ctx)?;
    // require input1.tpe.isCollection && elemType == SBoolean (SigmaTyper.scala:453/459)
    let ok = matches!(node_tpe(&input1), SType::SColl(e) if **e == SType::SBoolean);
    if !ok {
        let opn = if is_and { "AND" } else { "OR" };
        // SigmaTyper.scala:454/460: `op.sourceContext`
        return Err(TyperError::typer(
            op_pos,
            format!("Invalid operation {opn}: {:?}", node_tpe(&input1)),
        ));
    }
    Ok(if is_and {
        TypedExpr::AND {
            input: Box::new(input1),
            tpe: SType::SBoolean,
            pos: op_pos,
        }
    } else {
        TypedExpr::OR {
            input: Box::new(input1),
            tpe: SType::SBoolean,
            pos: op_pos,
        }
    })
}

pub(crate) fn assign_exponentiate(
    env: &TypeEnv,
    ctx: &TyperCtx,
    left: TypedExpr,
    right: TypedExpr,
    exp_pos: Pos,
) -> Result<TypedExpr, TyperError> {
    let l1 = assign_type(env, left, ctx)?;
    let r1 = assign_type(env, right, ctx)?;
    // require exactly (SGroupElement, SBigInt) (SigmaTyper.scala:488-489)
    if !matches!(node_tpe(&l1), SType::SGroupElement) || !matches!(node_tpe(&r1), SType::SBigInt) {
        // SigmaTyper.scala:489: `l.sourceContext`
        return Err(TyperError::typer(
            node_pos(&l1),
            format!(
                "Invalid binary operation Exponentiate: expected argument types (GroupElement, BigInt); actual: ({:?}, {:?})",
                node_tpe(&l1),
                node_tpe(&r1)
            ),
        ));
    }
    Ok(TypedExpr::Exponentiate {
        left: Box::new(l1),
        right: Box::new(r1),
        tpe: SType::SGroupElement,
        pos: exp_pos,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn assign_byindex(
    env: &TypeEnv,
    ctx: &TyperCtx,
    input: TypedExpr,
    index: Box<TypedExpr>,
    default: Option<Box<TypedExpr>>,
    bi_pos: Pos,
) -> Result<TypedExpr, TyperError> {
    let c1 = assign_type(env, input, ctx)?;
    // require isCollectionLike (SigmaTyper.scala:494)
    let elem = match coll_elem(node_tpe(&c1)) {
        Some(e) => e.clone(),
        None => {
            // SigmaTyper.scala:495: `col.sourceContext`
            return Err(TyperError::typer(
                node_pos(&c1),
                format!(
                    "Invalid operation ByIndex: expected Collection argument type; actual: {:?}",
                    node_tpe(&c1)
                ),
            ));
        }
    };
    // default value type must match the element type (SigmaTyper.scala:497-498).
    // deviation (D-T11): Scala compares typeCode (which ignores type args); we compare
    // structural equality.  ByIndex is not produced by the binder or any in-scope
    // arm — the index/default carry pre-typed children and are passed through
    // un-retyped, exactly as Scala does (SigmaTyper.scala:499).
    // Ledger: ergo-compiler/docs/compiler-design-ledger.md § "Known M2 deviations" D-T11.
    if let Some(v) = &default {
        if *node_tpe(v) != elem {
            // SigmaTyper.scala:498: `v.sourceContext`
            return Err(TyperError::typer(
                node_pos(v),
                format!(
                    "Invalid operation ByIndex: expected default value type ({elem:?}); actual: ({:?})",
                    node_tpe(v)
                ),
            ));
        }
    }
    Ok(TypedExpr::ByIndex {
        input: Box::new(c1),
        index,
        default,
        tpe: elem,
        pos: bi_pos,
    })
}

/// SigmaTyper.scala:109-127 (v6.0.6): contextual None is Global.none[T]().
pub(crate) fn assign_bare_none(
    pos: Pos,
    expected: Option<&SType>,
) -> Result<TypedExpr, TyperError> {
    let Some(SType::SOption(elem)) = expected else {
        return Err(TyperError::typer(pos,
            "Cannot infer the type of `None`. Add a type ascription (e.g. `val x: Option[Int] = None`) or use `Global.none[T]()`.".into()));
    };
    Ok(TypedExpr::MethodCall {
        obj: Box::new(TypedExpr::Global {
            tpe: SType::SGlobal,
            pos: 0,
        }),
        method: crate::typed::MethodRef {
            owner: "SigmaDslBuilder".into(),
            name: "none".into(),
        },
        args: vec![],
        type_subst: vec![("T".into(), (**elem).clone())],
        tpe: SType::SOption(elem.clone()),
        pos,
    })
}

#[cfg(test)]
mod type_parts_tests {}
