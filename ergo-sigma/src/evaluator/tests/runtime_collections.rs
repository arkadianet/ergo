// ── Run-time collection classes (reference `Coll[Any]` tuples, lazy reads) ──
//
// The reference represents a tuple of other than two items as `Coll[Any]`
// (`TupleData`), so collection operations read its items one at a time; a
// pair is a `Tuple2` and is not a collection. AvlTree methods read their
// arguments lazily, after the operation flag, and `updateDigest` stores its
// argument unread. Pinned against SANTA vectors (AND/OR.item_by_item,
// ByIndex.tuple_item, Coll.append_concat, ConstantPlaceholder.segregated_tuple,
// Tuple.non_pair_value_gates, AvlTree.item_bind, AvlTree.digest_any_collection).

// ----- helpers -----

fn mixed_tuple(items: Vec<(SigmaType, SigmaValue)>) -> Expr {
    let (types, values): (Vec<_>, Vec<_>) = items.into_iter().unzip();
    Expr::Const {
        tpe: SigmaType::STuple(types),
        val: SigmaValue::Tuple(values),
    }
}

fn bool_item(b: bool) -> (SigmaType, SigmaValue) {
    (SigmaType::SBoolean, SigmaValue::Boolean(b))
}

fn int_item(v: i32) -> (SigmaType, SigmaValue) {
    (SigmaType::SInt, SigmaValue::Int(v))
}

// ----- happy path -----

#[test]
fn and_reads_tuple_items_until_the_first_false() {
    let t = mixed_tuple(vec![bool_item(false), int_item(5), bool_item(true)]);
    assert_eq!(run_eval(&op(0x96, Payload::One(Box::new(t)))), Value::Bool(false));
}

#[test]
fn or_reads_tuple_items_until_the_first_true() {
    let t = mixed_tuple(vec![bool_item(true), int_item(5), bool_item(false)]);
    assert_eq!(run_eval(&op(0x97, Payload::One(Box::new(t)))), Value::Bool(true));
}

#[test]
fn size_and_index_read_a_non_pair_tuple() {
    let t = int_tuple_const(&[1, 2, 3]);
    assert_eq!(run_eval(&op(0xB1, Payload::One(Box::new(t.clone())))), Value::Int(3));
    let item = op(
        0xB2,
        Payload::ByIndex {
            input: Box::new(t),
            index: Box::new(const_int(2)),
            default: None,
        },
    );
    assert_eq!(run_eval(&item), Value::Int(3));
}

#[test]
fn tuples_append_into_an_object_array() {
    let t = int_tuple_const(&[1, 2, 3]);
    let both = op(0xB3, Payload::Two(Box::new(t.clone()), Box::new(t)));
    assert_eq!(run_eval(&op(0xB1, Payload::One(Box::new(both)))), Value::Int(6));
}

#[test]
fn flag_off_avl_insert_reads_no_entries() {
    let mut tree = test_avl_tree(None);
    tree.insert_allowed = false;
    let obj = Expr::Const {
        tpe: SigmaType::SAvlTree,
        val: SigmaValue::AvlTree(tree),
    };
    // Entries of another kind entirely: never bound, because the flag is off.
    let insert = avl_method(obj, 12, vec![int_tuple_const(&[5, 5, 5]), const_bytes(vec![])]);
    assert_eq!(run_eval(&insert), Value::Opt(None));
}

#[test]
fn update_digest_keeps_a_collection_of_any_class() {
    let updated = avl_method(avl_const_expr(vec![0; 33]), 15, vec![const_coll_int(vec![1, 2])]);
    let digest = avl_method(updated.clone(), 1, vec![]);
    assert_eq!(run_eval(&digest), Value::CollInt(vec![1, 2]));
    let key_length = avl_method(updated, 3, vec![]);
    assert_eq!(run_eval(&key_length), Value::Int(32));
}

// ----- error paths -----

#[test]
fn and_fails_when_it_reaches_a_non_boolean_item() {
    let t = mixed_tuple(vec![bool_item(true), int_item(5), bool_item(true)]);
    let err = run_eval_err(&op(0x96, Payload::One(Box::new(t))));
    assert!(matches!(err, EvalError::TypeError { .. }), "{err:?}");
}

#[test]
fn a_pair_is_not_a_collection() {
    let err = run_eval_err(&op(0xB1, Payload::One(Box::new(int_tuple_const(&[1, 2])))));
    assert!(matches!(err, EvalError::TypeError { .. }), "{err:?}");
}

#[test]
fn appending_a_primitive_array_to_a_tuple_fails() {
    let t = int_tuple_const(&[1, 2, 3]);
    for expr in [
        op(0xB3, Payload::Two(Box::new(t.clone()), Box::new(const_coll_int(vec![5])))),
        op(0xB3, Payload::Two(Box::new(const_coll_int(vec![5])), Box::new(t))),
    ] {
        assert!(run_eval_err(&expr).to_string().contains("append"));
    }
}

#[test]
fn a_non_pair_tuple_placeholder_fails() {
    let constants = [(
        SigmaType::STuple(vec![SigmaType::SBoolean, SigmaType::SInt, SigmaType::SBoolean]),
        SigmaValue::Tuple(vec![
            SigmaValue::Boolean(true),
            SigmaValue::Int(1),
            SigmaValue::Boolean(true),
        ]),
    )];
    let ph = op(0x73, Payload::ConstPlaceholder { index: 0 });
    let and = op(0x96, Payload::One(Box::new(ph)));
    assert!(eval_to_value(&and, &ReductionContext::minimal(500_000, 0), &constants).is_err());
}

#[test]
fn equality_on_an_any_typed_tuple_item_fails() {
    let item = || {
        op(
            0xB2,
            Payload::ByIndex {
                input: Box::new(int_tuple_const(&[1, 2, 3])),
                index: Box::new(const_int(0)),
                default: None,
            },
        )
    };
    let eq = op(0x93, Payload::Two(Box::new(item()), Box::new(item())));
    assert!(run_eval_err(&eq).to_string().contains("Any"));
}

#[test]
fn a_mutation_that_reads_a_non_byte_digest_fails() {
    // Flags on: the verifier needs the digest as bytes.
    let updated = avl_method(avl_const_expr(vec![0; 33]), 15, vec![const_coll_int(vec![1, 2])]);
    let entries = Expr::Const {
        tpe: SigmaType::SColl(Box::new(SigmaType::STuple(vec![
            SigmaType::SColl(Box::new(SigmaType::SByte)),
            SigmaType::SColl(Box::new(SigmaType::SByte)),
        ]))),
        val: SigmaValue::Coll(ergo_ser::sigma_value::CollValue::Values(vec![])),
    };
    let insert = avl_method(updated, 12, vec![entries, const_bytes(vec![])]);
    assert!(run_eval_err(&insert).to_string().contains("digest"));
}
