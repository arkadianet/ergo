//! A proposition a script builds while it runs is held to the depth the reader
//! allows, in block validation and by the local script policy.
//!
//! Fixture `test-vectors/ergo-validation/runtime_sigma_depth_txs.json` holds
//! JVM-built transactions whose scripts build `CAND`/`COR` chains of depth 111
//! to 2,001 with nested folds over constant collections. The `built-*` scripts
//! return the second item of `(chain, pk)`, so the reduced proposition is `pk`;
//! the `final-*` scripts return the chain itself, signed for every leaf. Ergo
//! 6.0.9 refuses them all.
//!
//! Every case runs on a thread with the node's validation stack.

use crate::santa_tx::{validate, NodeVerdict};
use crate::synthetic_block::{validate_both, MapUtxo, HEIGHT, VALUE};
use ergo_primitives::digest::ModifierId;
use ergo_primitives::group_element::GroupElement;
use ergo_ser::decode_stack::DECODE_THREAD_STACK_BYTES;
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::ergo_tree::ErgoTree;
use ergo_ser::input::{ContextExtension, Input, SpendingProof};
use ergo_ser::opcode::{Expr, IrNode, Payload};
use ergo_ser::register::AdditionalRegisters;
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{CollValue, SigmaBoolean, SigmaValue, MAX_SIGMA_TREE_DEPTH};
use ergo_ser::transaction::Transaction;
use ergo_validation::context::ProtocolParams;
use ergo_validation::{LocalScriptPolicy, ScriptPolicyScope};
use serde_json::Value as J;

// ----- helpers -----

fn fixture_entries() -> Vec<J> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../test-vectors/ergo-validation/runtime_sigma_depth_txs.json"
    );
    let doc: J = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let entries = doc["entries"].as_array().unwrap().clone();
    assert_eq!(entries.len(), 6, "fixture entry count");
    entries
}

fn on_validation_stack(body: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(DECODE_THREAD_STACK_BYTES)
        .spawn(body)
        .expect("spawn validation-stack thread")
        .join()
        .expect("runtime sigma depth case");
}

/// The entry is refused as an invalid script, not as one over a local policy.
fn assert_refused(entry: &J) {
    let name = entry["name"].as_str().unwrap();
    assert_eq!(
        entry["expected"]["valid"],
        J::Bool(false),
        "fixture verdict"
    );
    match validate(entry).expect("fixture setup") {
        NodeVerdict::Reject(reason) => assert!(
            reason.contains("nested too deeply") && !reason.contains("local policy"),
            "{name}: {reason}"
        ),
        NodeVerdict::Accept(cost) => panic!("{name}: expected a refusal, got cost {cost}"),
    }
}

fn op(opcode: u8, payload: Payload) -> Expr {
    Expr::Op(IrNode { opcode, payload })
}

fn sigma_prop(sb: SigmaBoolean) -> Expr {
    Expr::Const {
        tpe: SigmaType::SSigmaProp,
        val: SigmaValue::SigmaProp(sb.into()),
    }
}

/// `(getVar[Coll[Byte]](1).get.fold(pk, {(acc, b) => acc && pk}), true)._2`:
/// builds a `CAND` chain one level deeper than context variable 1 is long,
/// then drops it. Reduces to `true`, so it needs no proof.
fn built_chain_tree() -> ErgoTree {
    // The secp256k1 generator, compressed.
    let generator: [u8; 33] =
        hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap()
            .try_into()
            .unwrap();
    let pk = SigmaBoolean::ProveDlog(GroupElement::from_bytes(generator));
    let step = op(
        0xEA, // SigmaAnd
        Payload::SigmaCollection {
            items: vec![
                op(
                    0x8C, // SelectField
                    Payload::SelectField {
                        input: Box::new(op(0x72, Payload::ValUse { id: 1 })),
                        field_idx: 1,
                    },
                ),
                sigma_prop(pk.clone()),
            ],
        },
    );
    let chain = op(
        0xB0, // Fold
        Payload::Three(
            Box::new(op(
                0xE4, // OptionGet
                Payload::One(Box::new(op(
                    0xE3, // GetVar
                    Payload::GetVar {
                        var_id: 1,
                        tpe: SigmaType::coll(SigmaType::SByte),
                    },
                ))),
            )),
            Box::new(sigma_prop(pk)),
            Box::new(op(
                0xD9, // FuncValue
                Payload::FuncValue {
                    args: vec![(
                        1,
                        Some(SigmaType::tuple(vec![
                            SigmaType::SSigmaProp,
                            SigmaType::SByte,
                        ])),
                    )],
                    body: Box::new(step),
                },
            )),
        ),
    );
    ErgoTree {
        version: 0,
        has_size: false,
        constant_segregation: false,
        reserved_header_bits: 0,
        has_deserialize: Default::default(),
        read_types: Default::default(),
        constants: vec![],
        body: op(
            0x8C, // SelectField
            Payload::SelectField {
                input: Box::new(op(
                    0x86, // Tuple
                    Payload::Tuple {
                        items: vec![chain, sigma_prop(SigmaBoolean::TrivialProp(true))],
                    },
                )),
                field_idx: 2,
            },
        ),
    }
}

/// A one-transaction block spending a built-chain box with a fold of
/// `fold_len` items: the chain reaches depth `fold_len + 1`.
fn built_chain_block(fold_len: usize) -> (Vec<Transaction>, MapUtxo) {
    let input = ErgoBox::new(
        ErgoBoxCandidate::new(
            VALUE,
            built_chain_tree(),
            HEIGHT - 10,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap(),
        ModifierId::from_bytes([7; 32]),
        0,
    );
    let mut extension = ContextExtension::empty();
    extension.values.insert(
        1,
        (
            SigmaType::coll(SigmaType::SByte),
            SigmaValue::Coll(CollValue::Bytes(vec![0; fold_len])),
        ),
    );
    let mut spend = crate::synthetic_block::tx(vec![input.box_id().unwrap()], vec![], HEIGHT);
    spend.inputs = vec![Input {
        box_id: input.box_id().unwrap(),
        spending_proof: SpendingProof::new(vec![], extension).unwrap(),
    }];
    (vec![spend], MapUtxo::of(&[&input]))
}

// ----- consensus -----

#[test]
fn built_propositions_deeper_than_the_reader_bound_are_refused() {
    on_validation_stack(|| {
        for entry in fixture_entries() {
            assert_refused(&entry);
        }
    });
}

// A local policy entered further up the thread does not reach evaluation in
// a consensus scope, the scope block validation enters for each transaction
// (covered at block level by the next test).
#[test]
fn consensus_scope_ignores_an_outer_local_policy() {
    on_validation_stack(|| {
        let _local = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
        let _consensus = ScriptPolicyScope::consensus();
        for entry in fixture_entries() {
            assert_refused(&entry);
        }
    });
}

// Block validation evaluates every transaction under consensus rules, even on
// a worker thread that has a local policy entered: the one-thread pool runs
// the parallel path's per-transaction work on the thread that holds the policy.
#[test]
fn block_validation_ignores_a_local_policy_on_its_threads() {
    let params = ProtocolParams::mainnet_default();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .stack_size(DECODE_THREAD_STACK_BYTES)
        .build()
        .unwrap();
    let validate_block = |fold_len| {
        let (transactions, utxo) = built_chain_block(fold_len);
        pool.install(|| {
            let _local = ScriptPolicyScope::local(LocalScriptPolicy {
                max_sigma_tree_depth: 5,
                ..LocalScriptPolicy::STANDARD
            });
            validate_both(transactions, &utxo, 2, &params)
        })
    };
    // The chain is one level deeper than the fold is long.
    for result in validate_block(MAX_SIGMA_TREE_DEPTH - 1) {
        assert!(result.is_ok(), "{result:?}");
    }
    for result in validate_block(MAX_SIGMA_TREE_DEPTH) {
        assert!(result.is_err());
    }
}

// ----- local policy -----

#[test]
fn local_policy_declines_propositions_deeper_than_reader_bound() {
    on_validation_stack(|| {
        let _policy = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
        for entry in fixture_entries() {
            let name = entry["name"].as_str().unwrap();
            match validate(&entry).expect("fixture setup") {
                NodeVerdict::Reject(reason) => assert!(
                    reason.contains("script exceeds local policy")
                        && reason.contains(&format!(
                            "exceeds the local policy maximum {MAX_SIGMA_TREE_DEPTH}"
                        )),
                    "{name}: expected a local policy decline, got: {reason}"
                ),
                NodeVerdict::Accept(cost) => {
                    panic!("{name}: expected a policy decline, got accept at cost {cost}")
                }
            }
        }
    });
}
