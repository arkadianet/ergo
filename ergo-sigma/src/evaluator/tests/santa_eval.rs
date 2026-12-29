// ---- SANTA eval vectors (`test-vectors/santa/eval/`), graded against
//      SANTA's JVM blessing (sigma-state 6.0.7) for the verdict and the value,
//      and against our own JVM run for the verdict and the cost
//      (`scripts/santa_eval_oracle`, sigma-state 6.0.10). Each entry's tree is read with
//      its size field removed, as SANTA's lenient reader parses a tree whose
//      root is not a SigmaProp, and evaluated with the entry's input bound to
//      context variable 1, as the vixen runner evaluates it. ----

/// SANTA `SValue` JSON against an evaluated value, for the kinds these
/// vectors return. A `Header` value is its retained input slice: the node's
/// header must keep that slice, carry its hash as its id and the fields the
/// script codec reads from it.
fn santa_value_matches(expected: &serde_json::Value, got: &Value) -> bool {
    use ergo_primitives::reader::VlqReader;
    match (expected["kind"].as_str().unwrap(), got) {
        ("Boolean", Value::Bool(b)) => expected["value"].as_bool() == Some(*b),
        ("Byte", Value::Byte(b)) => expected["value"].as_i64() == Some(i64::from(*b)),
        ("Int", Value::Int(i)) => expected["value"].as_i64() == Some(i64::from(*i)),
        ("Option", Value::Opt(inner)) => match (&expected["value"], inner) {
            (serde_json::Value::Null, None) => true,
            (value, Some(inner)) if !value.is_null() => santa_value_matches(value, inner),
            _ => false,
        },
        ("Coll", Value::CollBytes(items)) => {
            expected["elem"]["tag"] == "SByte"
                && expected["items"].as_array().unwrap().len() == items.len()
                && expected["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .zip(items.iter())
                    .all(|(e, b)| e["value"].as_i64() == Some(i64::from(*b as i8)))
        }
        ("Coll", Value::CollInt(items)) => {
            expected["elem"]["tag"] == "SInt"
                && expected["items"].as_array().unwrap().len() == items.len()
                && expected["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .zip(items.iter())
                    .all(|(e, i)| e["value"].as_i64() == Some(i64::from(*i)))
        }
        ("Header", Value::Header(eh)) => {
            let bytes = hex::decode(expected["bytes_hex"].as_str().unwrap()).unwrap();
            let mut r = VlqReader::new(&bytes);
            let header = ergo_ser::header::read_sigma_header(&mut r).unwrap();
            let id = *ergo_primitives::digest::blake2b256(&bytes).as_bytes();
            r.is_empty()
                && **eh == EvalHeader::from_header(&header, id)
                && eh.received_bytes() == Some(&bytes[..])
        }
        _ => false,
    }
}

/// Evaluate one SANTA eval entry: its value and JIT cost, or the error.
fn run_santa_eval_entry(entry: &serde_json::Value) -> (Result<Value, EvalError>, u64) {
    use ergo_primitives::reader::VlqReader;
    let mut bytes = hex::decode(entry["tree_bytes_hex"].as_str().unwrap()).unwrap();
    if bytes[0] & 0x08 != 0 {
        let mut size = VlqReader::new(&bytes[1..]);
        size.get_u32_exact().unwrap();
        let body = bytes.len() - size.remaining();
        bytes = std::iter::once(bytes[0] & !0x08)
            .chain(bytes[body..].iter().copied())
            .collect();
    }
    let activated = entry["version"]["activated"].as_u64().unwrap() as u8;
    let tree_version = entry["version"]["ergoTree"].as_u64().unwrap() as u8;
    let tree = ergo_ser::ergo_tree::read_ergo_tree(
        &mut VlqReader::new(&bytes).with_activated_script_version(activated),
    )
    .unwrap();
    // Every entry here binds an Int input at context variable 1.
    assert_eq!(entry["input"]["kind"], "Int");
    let input = entry["input"]["value"].as_i64().unwrap() as i32;
    let self_box = EvalBox::simple(0, bytes.clone());
    let inputs = [self_box.clone()];
    let mut ctx = ReductionContext::minimal(0, 0);
    ctx.activated_script_version = activated;
    ctx.ergo_tree_version = tree_version;
    ctx.self_box = Some(&self_box);
    ctx.inputs = &inputs;
    ctx.extension
        .insert(1, (SigmaType::SInt, SigmaValue::Int(input)));
    let mut env = Env::new();
    let mut depth = EvalDepth::default();
    let mut cost = CostAccumulator::recording_only();
    let mut trace = None;
    let result = eval_expr(
        &tree.body,
        &ctx,
        &tree.constants,
        &mut env,
        &mut depth,
        &mut cost,
        &mut trace,
    );
    (result, cost.total().value())
}

#[test]
fn santa_eval_vectors_match_the_jvm_blessing() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("test-vectors/santa/eval/v6/authored");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no SANTA eval vectors vendored");
    let mut failures = Vec::new();
    let mut graded = 0;
    for path in &files {
        let file: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let ours = std::fs::read_to_string(path.with_extension("jvm.tsv")).unwrap();
        let ours: std::collections::HashMap<&str, &str> = ours
            .lines()
            .map(|line| line.split_once('\t').unwrap())
            .collect();
        assert_eq!(ours.len(), file["entries"].as_array().unwrap().len());
        for entry in file["entries"].as_array().unwrap() {
            let name = format!(
                "{}/{}",
                path.file_name().unwrap().to_string_lossy(),
                entry["name"].as_str().unwrap()
            );
            let expected = &entry["expected"];
            let (result, cost) = run_santa_eval_entry(entry);
            let jvm = ours[entry["name"].as_str().unwrap()];
            assert_eq!(jvm == "errored", expected["error"] == "errored", "{name}");
            match (expected["error"].as_str(), result) {
                (Some("errored"), Err(_)) => {}
                (Some("errored"), Ok(v)) => failures.push(format!("{name}: accepted as {v:?}")),
                (None, Err(e)) => failures.push(format!("{name}: rejected: {e:?}")),
                (None, Ok(v)) => {
                    if jvm.parse() != Ok(cost) {
                        failures.push(format!("{name}: cost {cost}, expected {jvm}"));
                    }
                    if !santa_value_matches(&expected["value"], &v) {
                        failures.push(format!("{name}: value {v:?}"));
                    }
                }
                (Some(other), _) => panic!("{name}: unexpected expected error {other}"),
            }
            graded += 1;
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {graded} SANTA eval entries disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// `SHeader.powDistance` is the unsigned `d`: a v1 `d` whose first byte is
/// 0x80 or above stays positive, zero in either encoding is zero, and the
/// script writer rebuilds `d` in sigma-state's form (zero is empty).
#[test]
fn sheader_pow_distance_is_unsigned_and_rebuilt_in_script_form() {
    use ergo_primitives::group_element::GroupElement;
    use ergo_ser::autolykos::AutolykosSolution;
    let header_with = |d: Vec<u8>| {
        let mut h = test_eval_header_v2().to_header();
        h.version = 1;
        h.solution = AutolykosSolution::V1 {
            pk: GroupElement::from_bytes(SECP256K1_GENERATOR),
            w: GroupElement::from_bytes(SECP256K1_GENERATOR),
            nonce: [7; 8],
            d,
        };
        h
    };
    let mut top_bit = vec![0xFF; 32];
    top_bit[0] = 0x7F;
    for (d, expected, rebuilt) in [
        (vec![0x80], num_bigint::BigInt::from(0x80), vec![0x80]),
        (
            vec![0xFF, 0x01],
            num_bigint::BigInt::from(0xFF01),
            vec![0xFF, 0x01],
        ),
        (vec![0x00, 0x80], num_bigint::BigInt::from(0x80), vec![0x80]),
        (vec![], num_bigint::BigInt::from(0), vec![]),
        (vec![0x00], num_bigint::BigInt::from(0), vec![]),
        (
            [&[0x00][..], &top_bit].concat(),
            (num_bigint::BigInt::from(1) << 255) - 1,
            top_bit.clone(),
        ),
    ] {
        let eh = EvalHeader::from_header(&header_with(d.clone()), [0; 32]);
        assert_eq!(eh.pow_distance, expected, "d = {d:02x?}");
        match eh.to_header().solution {
            AutolykosSolution::V1 { d: written, .. } => assert_eq!(written, rebuilt),
            AutolykosSolution::V2 { .. } => panic!("v1 header rebuilt as v2"),
        }
    }
}

/// `Global.serialize` charges the `d` bytes the script writer puts: zero is
/// an empty field, and leading zero bytes are not written.
#[test]
fn serialize_put_cost_header_v1_charges_the_written_d() {
    use ergo_ser::autolykos::AutolykosSolution;
    use ergo_ser::sigma_type::SigmaType as T;
    use ergo_ser::sigma_value::SigmaValue as Sv;
    let mut eh = test_eval_header_v2();
    eh.version = 1;
    let base = eh.to_header();
    let cost_with = |d: Vec<u8>| {
        let mut h = base.clone();
        if let AutolykosSolution::V1 { d: field, .. } = &mut h.solution {
            *field = d;
        }
        crate::evaluator::opcodes::method_call::serialize_put_cost(
            &T::SHeader,
            &Sv::Header(Box::new(h), ([0u8; 32]).into(), None),
        )
        .unwrap()
    };
    // 283 is the cost with a three-byte d (see serialize_put_cost_header_v1_is_283).
    assert_eq!(cost_with(vec![1, 2, 3]), 283);
    assert_eq!(cost_with(vec![0, 0, 1, 2, 3]), 283);
    assert_eq!(cost_with(vec![]), 280);
    assert_eq!(cost_with(vec![0]), 280);
}

/// `SGlobal.some[T](x)` trees the JVM refuses when `MethodCall.eval`
/// converts the specialized result type to a runtime type: the argument's
/// static type is itself a type variable (`some[Q]` over an `OptionGet`),
/// `Coll[T]` does not unify with the `Int` argument, a receiver whose static
/// type is `Int` rather than `SGlobal` leaves `Q` unbound, and a function type
/// of two arguments has no runtime type (`stypeToRType` converts functions of
/// one argument only).
#[test]
fn global_some_with_an_unresolved_result_type_is_refused() {
    use ergo_primitives::reader::VlqReader;
    let mut cx = ReductionContext::minimal(0, 0);
    cx.activated_script_version = 3;
    cx.ergo_tree_version = 3;
    for (name, tree_hex) in [
        (
            "some[Q](OptionGet(..))",
            "03dc6a09dd01e4dc24079501000402dc6a09dd0104020401d90101040402670151",
        ),
        ("some[Coll[T]](1)", "03e6dc6a09dd0104020c670154"),
        (
            "some[(Int, Int) => Int](1)",
            "03e6dc6a09dd010402700204040400",
        ),
        (
            "If(false, 1, Global).some[Q](1)",
            "03dc6a099501000402dd010402670151",
        ),
    ] {
        let bytes = hex::decode(tree_hex).unwrap();
        let tree = ergo_ser::ergo_tree::read_ergo_tree(
            &mut VlqReader::new(&bytes).with_activated_script_version(3),
        )
        .unwrap();
        let result = eval_to_value(&tree.body, &cx, &tree.constants);
        assert!(result.is_err(), "{name}: {result:?}");
    }
}

/// `SGlobal.some[T](x)` trees sigma-state 6.0.7 accepts, blessed with SANTA's
/// JVM blesser (`santa.blesser.Main`): the value and JIT cost of each. In the
/// first five a pay-to-public-key box constant is read between the binding of
/// the argument (or receiver) and the call. Scala parses that box's tree on
/// the same reader, and it writes no binding, so `x` keeps its type `Int` and
/// `Q` resolves to it. In the segregated tree, a `DeserializeContext` on a dead
/// branch makes the node inline the box constant at its placeholder. The last
/// is a one-argument function type, which has a runtime type.
#[test]
fn global_some_resolves_its_type_variable_past_a_box_that_binds_nothing() {
    const BOX: &str = "63c0843d0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798000000000000000000000000000000000000000000000000000000000000000000000000";
    let some_one = Value::Opt(Some(Value::Int(1).into()));
    for (name, tree_hex, cost, expected) in [
        (
            "{val x = 1; val b = box; Global.some[Q](x)}",
            format!("0b5ed802d6010402d602{BOX}dc6a09dd017201670151"),
            41,
            Some(&some_one),
        ),
        (
            "{val g = Global; val b = box; g.some[Q](1)}",
            format!("0b5ed802d601ddd602{BOX}dc6a097201010402670151"),
            41,
            Some(&some_one),
        ),
        (
            "{val x = 1; Global.some[Q]((box, x))}",
            format!("0b5ed801d6010402dc6a09dd018602{BOX}7201670151"),
            51,
            None,
        ),
        (
            "{val x = 1; val f = (y: Int) => (box, y); Global.some[Q](x)}",
            format!("0b66d802d6010402d602d90103048602{BOX}7203dc6a09dd017201670151"),
            41,
            Some(&some_one),
        ),
        (
            "segregated [box]: If(true, {val x = 1; val b = placeholder 0; Global.some[Q](x)}, DeserializeContext(5))",
            format!("1b6601{BOX}957fd802d6010402d6027300dc6a09dd017201670151d42805"),
            56,
            Some(&some_one),
        ),
        (
            "Global.some[(Int) => Int](1).isDefined",
            "0b0de6dc6a09dd0104027001040400".to_string(),
            29,
            Some(&Value::Bool(true)),
        ),
    ] {
        let entry = serde_json::json!({
            "tree_bytes_hex": tree_hex,
            "version": {"activated": 3, "ergoTree": 3},
            "input": {"kind": "Int", "value": 0},
        });
        let (result, got_cost) = run_santa_eval_entry(&entry);
        let value = result.unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(got_cost, cost, "{name}");
        match expected {
            Some(expected) => assert_eq!(&value, expected, "{name}"),
            None => assert!(
                matches!(
                    &value,
                    Value::Opt(Some(pair)) if matches!(
                        &**pair,
                        Value::Tuple(items)
                            if matches!(&**items, [Value::InlineBox(_), Value::Int(1)])
                    )
                ),
                "{name}: {value:?}"
            ),
        }
    }
}
