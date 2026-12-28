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
        tpe: SigmaType::STuple(types.into()),
        val: SigmaValue::Tuple(values.into()),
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
    assert_eq!(
        run_eval(&op(0x96, Payload::One(Box::new(t)))),
        Value::Bool(false)
    );
}

#[test]
fn or_reads_tuple_items_until_the_first_true() {
    let t = mixed_tuple(vec![bool_item(true), int_item(5), bool_item(false)]);
    assert_eq!(
        run_eval(&op(0x97, Payload::One(Box::new(t)))),
        Value::Bool(true)
    );
}

#[test]
fn size_and_index_read_a_non_pair_tuple() {
    let t = int_tuple_const(&[1, 2, 3]);
    assert_eq!(
        run_eval(&op(0xB1, Payload::One(Box::new(t.clone())))),
        Value::Int(3)
    );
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
    assert_eq!(
        run_eval(&op(0xB1, Payload::One(Box::new(both)))),
        Value::Int(6)
    );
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
    let insert = avl_method(
        obj,
        12,
        vec![int_tuple_const(&[5, 5, 5]), const_bytes(vec![])],
    );
    assert_eq!(run_eval(&insert), Value::Opt(None));
}

#[test]
fn update_digest_keeps_a_collection_of_any_class() {
    let updated = avl_method(
        avl_const_expr(vec![0; 33]),
        15,
        vec![const_coll_int(vec![1, 2])],
    );
    let digest = avl_method(updated.clone(), 1, vec![]);
    assert_eq!(run_eval(&digest), Value::CollInt(vec![1, 2].into()));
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
        op(
            0xB3,
            Payload::Two(Box::new(t.clone()), Box::new(const_coll_int(vec![5]))),
        ),
        op(
            0xB3,
            Payload::Two(Box::new(const_coll_int(vec![5])), Box::new(t)),
        ),
    ] {
        assert!(run_eval_err(&expr).to_string().contains("append"));
    }
}

#[test]
fn a_non_pair_tuple_placeholder_fails() {
    let constants = [(
        SigmaType::tuple(vec![
            SigmaType::SBoolean,
            SigmaType::SInt,
            SigmaType::SBoolean,
        ]),
        SigmaValue::Tuple(
            vec![
                SigmaValue::Boolean(true),
                SigmaValue::Int(1),
                SigmaValue::Boolean(true),
            ]
            .into(),
        ),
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
    let updated = avl_method(
        avl_const_expr(vec![0; 33]),
        15,
        vec![const_coll_int(vec![1, 2])],
    );
    let entries = Expr::Const {
        tpe: SigmaType::coll(SigmaType::tuple(vec![
            SigmaType::coll(SigmaType::SByte),
            SigmaType::coll(SigmaType::SByte),
        ])),
        val: SigmaValue::Coll(ergo_ser::sigma_value::CollValue::Values(vec![])),
    };
    let insert = avl_method(updated, 12, vec![entries, const_bytes(vec![])]);
    assert!(run_eval_err(&insert).to_string().contains("digest"));
}

// ----- static type Any through other nodes -----

fn tuple_item(index: i32) -> Expr {
    op(
        0xB2,
        Payload::ByIndex {
            input: Box::new(int_tuple_const(&[1, 2, 3])),
            index: Box::new(const_int(index)),
            default: None,
        },
    )
}

fn coll_method(obj: Expr, method_id: u8, args: Vec<Expr>) -> Expr {
    op(
        0xDC,
        Payload::MethodCall {
            type_id: 12,
            method_id,
            obj: Box::new(obj),
            args,
            type_args: vec![],
        },
    )
}

#[test]
fn an_if_whose_branch_is_typed_any_fails() {
    // `If` checks its branch's value against the branch's static type, and
    // there is no runtime class for Any.
    let e = op(
        0x95,
        Payload::Three(
            Box::new(op(0x7F, Payload::Zero)),
            Box::new(tuple_item(0)),
            Box::new(const_int(0)),
        ),
    );
    assert!(run_eval_err(&e).to_string().contains("type"));
    let plus = op(0x9A, Payload::Two(Box::new(e), Box::new(const_int(1))));
    assert!(run_eval_err(&plus).to_string().contains("type"));
}

#[test]
fn arithmetic_takes_its_type_from_the_left_operand() {
    let right_any = op(
        0x9A,
        Payload::Two(Box::new(const_int(1)), Box::new(tuple_item(0))),
    );
    assert_eq!(run_eval(&right_any), Value::Int(2));
    let left_any = op(
        0x9A,
        Payload::Two(Box::new(tuple_item(0)), Box::new(const_int(1))),
    );
    assert!(run_eval_err(&left_any).to_string().contains("Any"));
}

#[test]
fn patch_and_updated_treat_a_tuple_as_a_collection_of_any() {
    let t = || int_tuple_const(&[1, 2, 3]);
    let grown = coll_method(t(), 19, vec![const_int(0), t(), const_int(2)]);
    assert_eq!(
        run_eval(&op(0xB1, Payload::One(Box::new(grown)))),
        Value::Int(4)
    );
    // Two items left: still a collection, not a pair.
    let empty = op(
        0xB4,
        Payload::Three(
            Box::new(t()),
            Box::new(const_int(0)),
            Box::new(const_int(0)),
        ),
    );
    let shrunk = coll_method(t(), 19, vec![const_int(0), empty, const_int(1)]);
    assert_eq!(
        run_eval(&op(0xB1, Payload::One(Box::new(shrunk)))),
        Value::Int(2)
    );
    let updated = coll_method(t(), 20, vec![const_int(1), const_int(9)]);
    let read = op(
        0xB2,
        Payload::ByIndex {
            input: Box::new(updated),
            index: Box::new(const_int(1)),
            default: None,
        },
    );
    assert_eq!(run_eval(&read), Value::Int(9));
}

#[test]
fn a_tuple_digest_equals_the_same_items_as_a_collection() {
    let t = || int_tuple_const(&[1, 2, 3]);
    let sliced = op(
        0xB4,
        Payload::Three(
            Box::new(t()),
            Box::new(const_int(0)),
            Box::new(const_int(3)),
        ),
    );
    let tree = || avl_const_expr(vec![0; 33]);
    let eq = op(
        0x93,
        Payload::Two(
            Box::new(avl_method(tree(), 15, vec![t()])),
            Box::new(avl_method(tree(), 15, vec![sliced])),
        ),
    );
    assert_eq!(run_eval(&eq), Value::Bool(true));
}

#[test]
fn a_method_call_on_an_any_typed_item_runs_on_its_value() {
    // The reference keeps the unspecialized method and invokes it on the
    // runtime value: `(1, 2, 3)(0).shiftLeft(1)` is 2.
    let shifted = op(
        0xDC,
        Payload::MethodCall {
            type_id: 4,
            method_id: 12,
            obj: Box::new(tuple_item(0)),
            args: vec![const_int(1)],
            type_args: vec![],
        },
    );
    let ctx = ReductionContext::minimal_v6(500_000, 0);
    assert_eq!(run_eval_ctx(&shifted, &ctx), Value::Int(2));
}

// ----- collection classes (specialised and generic) -----

fn lit_coll(elem_type: SigmaType, items: Vec<Expr>) -> Expr {
    op(0x83, Payload::ConcreteCollection { elem_type, items })
}

fn patch_size(receiver: Expr, patch: Expr) -> Expr {
    op(
        0xB1,
        Payload::One(Box::new(coll_method(
            receiver,
            19,
            vec![const_int(0), patch, const_int(0)],
        ))),
    )
}

#[test]
fn a_specialised_byte_collection_refuses_a_patch_of_another_class() {
    // A byte constant casts even an empty patch to its own class; a literal of
    // the same bytes is the generic class and stores nothing.
    let empty_bools = const_coll_bool(vec![]);
    assert!(
        run_eval_err(&patch_size(const_bytes(vec![1]), empty_bools.clone()))
            .to_string()
            .contains("Byte")
    );
    let literal = lit_coll(
        SigmaType::SByte,
        vec![Expr::Const {
            tpe: SigmaType::SByte,
            val: SigmaValue::Byte(1),
        }],
    );
    assert_eq!(
        run_eval(&patch_size(literal, empty_bools.clone())),
        Value::Int(1)
    );
    // Other primitive collections are always the generic class.
    assert_eq!(
        run_eval(&patch_size(const_coll_int(vec![1]), empty_bools)),
        Value::Int(1)
    );
}

#[test]
fn get_or_else_unboxes_the_default_on_a_specialised_receiver() {
    let get_or_else = |coll: Expr| {
        op(
            0xB2,
            Payload::ByIndex {
                input: Box::new(coll),
                index: Box::new(const_int(9)),
                default: Some(Box::new(op(0x7F, Payload::Zero))),
            },
        )
    };
    assert!(run_eval_err(&get_or_else(const_bytes(vec![1])))
        .to_string()
        .contains("Byte"));
    assert_eq!(
        run_eval(&get_or_else(const_coll_int(vec![1]))),
        Value::Bool(true)
    );
}

#[test]
fn search_compares_integral_items_by_value() {
    let starts = coll_method(const_coll_int(vec![1, 2]), 31, vec![const_bytes(vec![1])]);
    assert_eq!(
        run_eval_ctx(&starts, &ReductionContext::minimal_v6(500_000, 0)),
        Value::Bool(true)
    );
    let index_of = coll_method(
        const_coll_long(vec![5, 1]),
        26,
        vec![const_int(1), const_int(0)],
    );
    assert_eq!(run_eval(&index_of), Value::Int(1));
}

#[test]
fn append_copies_only_between_arrays_of_one_class() {
    // Primitive arrays of different types never copy, even when empty.
    let mixed = op(
        0xB3,
        Payload::Two(
            Box::new(const_coll_int(vec![1])),
            Box::new(const_coll_long(vec![])),
        ),
    );
    assert!(run_eval_err(&mixed).to_string().contains("same class"));
    // Collections copy into a collection array whatever their own items.
    let nested = |inner: Expr| lit_coll(SigmaType::coll(SigmaType::SInt), vec![inner]);
    let colls = op(
        0xB3,
        Payload::Two(
            Box::new(nested(const_coll_int(vec![1]))),
            Box::new(nested(const_coll_int(vec![3]))),
        ),
    );
    assert_eq!(
        run_eval(&op(0xB1, Payload::One(Box::new(colls)))),
        Value::Int(2)
    );
}
