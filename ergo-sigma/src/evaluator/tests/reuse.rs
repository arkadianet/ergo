// Regression cases for storage and type information shared during reduction.

#[test]
fn cached_prices_match_the_cost_table_including_invalid_opcodes() {
    use ergo_primitives::cost::JitCost;
    for opcode in 0..=u8::MAX {
        for limit in [0, 1, 10, 100_000] {
            let mut expected = CostAccumulator::new(JitCost::from_jit(limit));
            let expected_result = crate::cost_table::opcode_cost(opcode).and_then(|kind| {
                expected.add(kind.compute(0)?)?;
                Ok(())
            });
            let mut actual = CostAccumulator::new(JitCost::from_jit(limit));
            let result = add_cost(&mut actual, opcode);
            assert_eq!(
                format!("{result:?}"),
                format!("{expected_result:?}"),
                "{opcode:#x}"
            );
            assert_eq!(actual.total(), expected.total());
            assert_eq!(actual.checked_peak(), expected.checked_peak());
        }
    }
}

#[test]
fn a_reused_node_address_gets_the_current_scripts_type() {
    use super::static_types::{annotate, node_type, repeated_call, Scope};
    let expr = op(0x73, Payload::ConstPlaceholder { index: 0 });
    for (ty, val) in [
        (SigmaType::SInt, SigmaValue::Int(1)),
        (SigmaType::SBoolean, SigmaValue::Boolean(true)),
    ] {
        let _scope = Scope::enter();
        assert_eq!(node_type(&expr), None);
        annotate(&expr, &[(ty.clone(), val)]);
        repeated_call();
        assert_eq!(node_type(&expr).as_ref(), Some(&ty));
        let _nested = Scope::enter();
        assert_eq!(node_type(&expr), Some(ty));
    }
    assert_eq!(node_type(&expr), None);
}

#[test]
fn a_rebound_fold_pair_forgets_its_type_and_respects_other_holders() {
    let pair = Items::pair(Value::Int(1), Value::Int(2));
    let addr = pair.addr();
    pair.holder_type(|| SigmaType::tuple(vec![SigmaType::SInt, SigmaType::SInt]));
    let pair = pair.replace_pair(Value::Bool(true), Value::SelfBox);
    assert_eq!(pair.addr(), addr);
    assert!(pair.known_type().is_none());
    assert!(!pair.summary().reflexive);

    let escaped = pair.clone();
    let pair = pair.replace_pair(Value::Int(3), Value::Int(4));
    assert!(!pair.same(&escaped));
    assert_eq!(&*escaped, &[Value::Bool(true), Value::SelfBox]);
    let weak = pair.weak();
    let pair = pair.replace_pair(Value::Int(5), Value::Int(6));
    assert!(weak.upgrade().is_none());
    assert_eq!(&*pair, &[Value::Int(5), Value::Int(6)]);
}

#[test]
fn functions_returned_from_map_capture_their_own_iteration() {
    let inner = op(
        0xd9,
        Payload::FuncValue {
            args: vec![(2, Some(SigmaType::SInt))],
            body: op(0x72, Payload::ValUse { id: 1 }).into(),
        },
    );
    let mapper = const_pred_of(SigmaType::SInt, inner);
    let input = const_coll_int(vec![7, 8, 9]);
    let result = run_eval(&op(0xad, Payload::Two(input.into(), mapper.into())));
    let Value::CollGeneric(items, _) = result else {
        panic!("{result:?}")
    };
    for (item, n) in items.each().zip(7..=9) {
        let Value::Func(f) = item else {
            panic!("{item:?}")
        };
        assert_eq!(f.captured_env.get(&1), Some(&Value::Int(n)));
    }
    assert_eq!(items.len(), 3);
}

#[test]
fn typed_arrays_report_the_first_bad_stored_item_like_scalar_conversion() {
    use ergo_ser::sigma_value::CollValue;
    for (ty, good) in [
        (SigmaType::SByte, SigmaValue::Byte(-1)),
        (SigmaType::SShort, SigmaValue::Short(-2)),
        (SigmaType::SInt, SigmaValue::Int(3)),
        (SigmaType::SLong, SigmaValue::Long(4)),
        (SigmaType::SBoolean, SigmaValue::Boolean(true)),
        (
            SigmaType::SSigmaProp,
            SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true).into()),
        ),
    ] {
        let wrong = SigmaValue::Unit;
        let lazy = SigmaValue::Unevaluated(const_int(1).into());
        for (bad, later) in [(&wrong, &lazy), (&lazy, &wrong)] {
            let items = SigmaValue::Coll(CollValue::Values(vec![
                good.clone(),
                bad.clone(),
                later.clone(),
            ]));
            let actual = sigma_to_value(&SigmaType::coll(ty.clone()), &items).unwrap_err();
            let expected = sigma_to_value(&ty, bad).unwrap_err();
            assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
        }
    }
}

#[test]
fn moving_nested_register_defaults_keeps_both_deserialized_children() {
    use super::static_types::{take_fresh_root, Scope};
    use ergo_ser::sigma_value::CollValue;
    let b = make_test_box();
    let mut ctx = ctx_with_self_box(&b);
    for (id, boolean) in [(1, 0x7f), (2, 0x80)] {
        ctx.extension.insert(
            id,
            (
                SigmaType::coll(SigmaType::SByte),
                SigmaValue::Coll(CollValue::Bytes(vec![boolean])),
            ),
        );
    }
    let from_context = |id| {
        op(
            0xd4,
            Payload::DeserializeContext {
                id,
                tpe: SigmaType::SBoolean,
            },
        )
    };
    let absent = |reg_id, default: Expr| {
        op(
            0xd5,
            Payload::DeserializeRegister {
                reg_id,
                tpe: SigmaType::SBoolean,
                default: Some(default.into()),
            },
        )
    };
    let and = op(
        0xed,
        Payload::Two(from_context(1).into(), absent(8, from_context(2)).into()),
    );
    let mut expr = absent(9, and);
    assert_eq!(run_eval_ctx(&expr, &ctx), Value::Bool(false));
    let _scope = Scope::enter();
    let mut cost = CostAccumulator::recording_only();
    assert_eq!(
        substitute_deserialize(&mut expr, &ctx, &mut cost).unwrap(),
        Ok(Some(SigmaType::SBoolean))
    );
    let Expr::Op(IrNode {
        payload: Payload::Two(a, b),
        ..
    }) = &expr
    else {
        panic!()
    };
    assert!(take_fresh_root(a));
    assert!(take_fresh_root(b));
}

#[test]
fn immediate_register_get_matches_materialized_option_at_every_budget() {
    use crate::policy::{LocalScriptPolicy, ScriptPolicyScope};
    use ergo_primitives::cost::JitCost;
    let b = make_test_box();
    let ctx = ctx_with_self_box(&b);
    for (reg_id, tpe) in [
        (0, SigmaType::SLong),
        (1, SigmaType::coll(SigmaType::SByte)),
        (4, SigmaType::SInt),
        (4, SigmaType::SLong), // present with the wrong type
        (8, SigmaType::SInt),  // absent
        (10, SigmaType::SInt),
    ] {
        let get = op(0xe4, Payload::One(extract_register_as(reg_id, tpe).into()));
        let eval = |limit| {
            let mut cost = CostAccumulator::new(JitCost::from_jit(limit));
            let result = eval_expr(
                &get,
                &ctx,
                &[],
                &mut Env::new(),
                &mut EvalDepth::default(),
                &mut cost,
                &mut None,
            );
            (format!("{result:?}"), cost.total(), cost.checked_peak())
        };
        for limit in 0..=eval(1_000).1.value() {
            let direct = eval(limit);
            let _policy = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
            assert_eq!(direct, eval(limit), "R{reg_id}, limit {limit}");
        }
    }
}

#[test]
fn creation_height_forces_every_register_before_selecting_the_field() {
    let this = op(0xa7, Payload::Zero);
    let creation = op(0xc7, Payload::One(this.into()));
    let height = op(
        0x8c,
        Payload::SelectField {
            input: creation.clone().into(),
            field_idx: 1,
        },
    );
    let ctx = ReductionContext::minimal(500_000, 123);
    assert_eq!(run_eval_ctx(&height, &ctx), Value::Int(123));

    let mut b = make_test_box();
    b.registers[1].as_mut().unwrap().value = SigmaValue::Unevaluated(const_long(0).into());
    let ctx = ctx_with_self_box(&b);
    let (result, cost) = eval_value_and_cost(&height, &ctx);
    let (tuple, tuple_cost) = eval_value_and_cost(&creation, &ctx);
    assert!(matches!(result, Err(EvalError::RuntimeException(_))));
    assert_eq!(format!("{result:?}"), format!("{tuple:?}"));
    assert_eq!(cost, tuple_cost); // SelectField has not charged yet.
}

#[test]
fn substitution_charges_unpacking_even_one_box() {
    use crate::policy::{work_done, LocalScriptPolicy, ScriptPolicyScope};

    // A non-segregated tree ignores position zero. Both replacements lift
    // and have the same JIT cost, but unpacking the box takes one work unit.
    let expr = op(
        0x74,
        Payload::Three(
            const_bytes(vec![0, 0x7f]).into(),
            const_coll_int(vec![0]).into(),
            op(0x72, Payload::ValUse { id: 1 }).into(),
        ),
    );
    let ctx = ReductionContext {
        activated_script_version: 2,
        ..ReductionContext::minimal(500_000, 0)
    };
    let run = |values| {
        let mut env = Env::new();
        env.insert(1, values);
        let mut cost = CostAccumulator::recording_only();
        let _policy = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
        let result = eval_expr(
            &expr,
            &ctx,
            &[],
            &mut env,
            &mut EvalDepth::default(),
            &mut cost,
            &mut None,
        )
        .unwrap();
        (result, cost.total(), work_done())
    };
    let (result, cost, work) = run(Value::CollInt(vec![1].into()));
    let boxes = Value::CollBox(vec![Value::SelfBox].into());
    assert_eq!(run(boxes), (result, cost, work + 1));
}

#[test]
fn small_and_large_substitution_tables_keep_the_first_valid_position() {
    for n in [15, 16, 17, 32] {
        let mut template = vec![0x10, n as u8];
        template.extend([4, 0].repeat(n)); // n Int(0) constants
        template.extend([0xff, 0xaa]); // opaque body
        let mut expected = template.clone();
        expected[3] = 2;
        expected[2 * n + 1] = 6;
        let last = n as i32 - 1;
        let values = [1, 4, 3, 2, 5].map(Value::Int);
        let result = subst_constants(&template, &[0, -1, last, last, last + 1], &values, true);
        assert_eq!(result.unwrap(), (expected, n));
    }
}

#[test]
fn cached_substitutions_reencode_kept_constants_in_template_order() {
    // An overlong VLQ for Int(0), then Coll[Byte] constants whose wire
    // lengths fall either side of the inline encoding limit.
    let mut template = vec![0x10, 3, 4, 0x80, 0, 0x0e, 9];
    template.extend([1; 9]);
    template.extend([0x0e, 10]);
    template.extend([2; 10]);
    template.extend([0x73, 0]);
    let _scope = super::static_types::Scope::enter();
    for pos in [0, 2, 1, -1, 0, -1] {
        let replacement = match pos {
            0 => Value::Int(7),
            _ => Value::CollBytes(vec![42].into()),
        };
        let (result, count) = subst_constants(&template, &[pos], &[replacement], true).unwrap();
        let mut expected = vec![0x10, 3, 4, if pos == 0 { 14 } else { 0 }];
        for i in [1, 2] {
            if pos == i {
                expected.extend([0x0e, 1, 42]);
            } else {
                expected.extend([0x0e, 8 + i as u8]);
                expected.extend(vec![i as u8; 8 + i as usize]);
            }
        }
        expected.extend([0x73, 0]);
        assert_eq!(result, expected);
        assert_eq!(count, 3);
    }
}

#[test]
fn substitution_recomputes_size_width_and_releases_oversized_storage() {
    use ergo_primitives::writer::VlqWriter;
    let body = [0xaa; 124];
    // The constants plus body grow from 127 to 128 bytes. The size and
    // the signed Int both grow to two VLQ bytes.
    let mut template = vec![0x1b, 127, 1, 4, 0];
    template.extend(body);
    let mut expected = vec![0x1b, 0x80, 1, 1, 4, 0x80, 1];
    expected.extend(body);
    let (bytes, _) = subst_constants(&template, &[0], &[Value::Int(64)], true).unwrap();
    assert_eq!(bytes, expected);

    let mut template = VlqWriter::new();
    template.put_bytes(&[0x10, 1, 0x0e]); // one Coll[Byte]
    template.put_u16(16_384);
    template.put_bytes(&[42; 16_384]);
    template.put_bytes(&[0x73, 0]);
    let empty = Value::CollBytes(Vec::new().into());
    let (bytes, _) = subst_constants(template.as_slice(), &[0], &[empty], true).unwrap();
    assert_eq!(bytes, [0x10, 1, 0x0e, 0, 0x73, 0]);
    assert!(bytes.capacity() <= 2 * bytes.len());
}
