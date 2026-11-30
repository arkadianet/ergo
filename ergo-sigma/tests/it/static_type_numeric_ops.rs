//! Evaluation cases with sigma-state 6.0.7 verdicts and costs. Each tree is
//! `sigmaProp(e == e)`, so it reduces to `true` exactly when `e` evaluates.
//!
//! - Numeric operations evaluate with the implementation of the node's static
//!   type. Their operand is an `If` with branches of different numeric types,
//!   so its run-time class can differ from its static type.
//! - Pairs `map` left in one array are split into columns at the mapper's
//!   declared pair type when an operation rebuilds them, so a component of
//!   another class fails there.
//! - An empty `map` result has the mapper's declared item type, and a
//!   collection literal of pairs splits them into columns at its item type.
//! - A numeric node refuses an operand typed by an unresolved type variable,
//!   a collection of `Global` keeps its item type, and a `map` result has the
//!   mapper's declared item type whatever its items are.

use ergo_primitives::{cost::CostAccumulator, reader::VlqReader};
use ergo_ser::ergo_tree::read_ergo_tree;
use ergo_ser::sigma_value::SigmaBoolean;
use ergo_sigma::evaluator::{reduce_expr_with_cost, EvalBox, ReductionContext};

#[derive(serde::Deserialize)]
struct Fixture {
    cases: Vec<Case>,
}

#[derive(serde::Deserialize)]
struct Case {
    id: String,
    tree_hex: String,
    tree_version: u8,
    activated_version: u8,
    accepted: bool,
    expected_jit_cost: Option<u64>,
}

#[test]
fn numeric_operations_follow_the_static_type_of_the_node() {
    check_fixture(
        include_str!("../../../test-vectors/ergo-sigma/static-type-ops/cases.json"),
        61,
    );
}

#[test]
fn one_array_pairs_rebuild_at_their_declared_pair_type() {
    check_fixture(
        include_str!("../../../test-vectors/ergo-sigma/pair-rebuild/cases.json"),
        156,
    );
}

#[test]
fn collections_are_built_at_their_declared_item_type() {
    check_fixture(
        include_str!("../../../test-vectors/ergo-sigma/collection-build/cases.json"),
        57,
    );
}

#[test]
fn operands_and_results_follow_their_declared_types() {
    check_fixture(
        include_str!("../../../test-vectors/ergo-sigma/operand-types/cases.json"),
        24,
    );
}

fn check_fixture(json: &str, count: usize) {
    let fixture: Fixture = serde_json::from_str(json).unwrap();
    assert_eq!(fixture.cases.len(), count);
    let mut failures = Vec::new();
    for case in fixture.cases {
        let bytes = hex::decode(&case.tree_hex).unwrap();
        let mut reader = VlqReader::new(&bytes);
        // A tree the reference refuses to build (a comparison of two static
        // types the builder does not accept, an operand of the wrong type)
        // fails when it is read.
        let tree = match read_ergo_tree(&mut reader) {
            Ok(tree) => tree,
            Err(_) if !case.accepted => continue,
            Err(e) => panic!("{}: read failed: {e:?}", case.id),
        };
        assert_eq!(tree.version, case.tree_version, "{} version", case.id);
        let self_box = EvalBox::simple(0, bytes.clone());
        let inputs = [self_box.clone()];
        let mut context = ReductionContext::minimal(0, 0);
        context.self_box = Some(&self_box);
        context.inputs = &inputs;
        context.activated_script_version = case.activated_version;
        context.ergo_tree_version = tree.version;
        let mut cost = CostAccumulator::recording_only();
        let reduced = reduce_expr_with_cost(&tree.body, &context, &tree.constants, &mut cost);
        let ok = match (&reduced, case.accepted) {
            (Ok(SigmaBoolean::TrivialProp(true)), true) => {
                Some(cost.total().value()) == case.expected_jit_cost
            }
            (Err(_), false) => true,
            _ => false,
        };
        if !ok {
            failures.push(format!(
                "{}: {reduced:?} at {} JIT, expected accepted={} at {:?}",
                case.id,
                cost.total().value(),
                case.accepted,
                case.expected_jit_cost
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
