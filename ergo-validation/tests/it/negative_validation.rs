//! Negative validation tests: assert that each validation stage
//! rejects the right kind of bad transaction at the right stage.

use std::collections::HashMap;

use ergo_primitives::digest::Digest32;
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::ergo_tree::ErgoTree;
use ergo_ser::input::{ContextExtension, DataInput, Input, SpendingProof};
use ergo_ser::opcode::Expr;
use ergo_ser::register::AdditionalRegisters;
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::SigmaValue;
use ergo_ser::token::{Token, TokenId};
use ergo_ser::transaction::Transaction;

use ergo_validation::context::{LocalPolicy, ProtocolParams, TransactionContext};
use ergo_validation::cost::{CostAccumulator, CostError, JitCost};
use ergo_validation::error::ValidationError;
use ergo_validation::tx::validate_transaction;
use ergo_validation::UtxoView;

struct TestUtxo(HashMap<Digest32, ErgoBox>);

impl UtxoView for TestUtxo {
    fn get_box(&self, box_id: &Digest32) -> Option<ErgoBox> {
        self.0.get(box_id).cloned()
    }
}

fn simple_tree() -> ErgoTree {
    // TrivialTrue — SigmaProp constant that always validates
    ErgoTree {
        version: 0,
        has_size: true,
        constant_segregation: false,
        reserved_header_bits: 0,
        has_deserialize: Default::default(),
        read_types: Default::default(),
        constants: vec![],
        body: Expr::Const {
            tpe: SigmaType::SSigmaProp,
            val: SigmaValue::SigmaProp(
                ergo_ser::sigma_value::SigmaBoolean::TrivialProp(true).into(),
            ),
        },
    }
}

fn make_candidate(value: u64) -> ErgoBoxCandidate {
    ErgoBoxCandidate::new(
        value,
        simple_tree(),
        100,
        vec![],
        AdditionalRegisters::empty(),
    )
    .unwrap()
}

fn make_input(fill: u8) -> Input {
    Input {
        box_id: Digest32::from_bytes([fill; 32]),
        spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
    }
}

fn make_ergo_box(value: u64, fill: u8) -> ErgoBox {
    let candidate = make_candidate(value);
    ErgoBox {
        candidate,
        transaction_id: ergo_primitives::digest::ModifierId::from_bytes([fill; 32]),
        index: 0,
    }
}

fn default_ctx() -> TransactionContext {
    TransactionContext {
        height: 100,
        miner_pubkey: [0u8; 33],
        pre_header_timestamp: 0,
        activated_script_version: 0,
        pre_header_version: 0,
        pre_header_parent_id: [0u8; 32],
        pre_header_n_bits: 0,
        pre_header_votes: [0u8; 3].into(),
    }
}

fn serialize_tx(tx: &Transaction) -> Vec<u8> {
    let mut w = ergo_primitives::writer::VlqWriter::new();
    ergo_ser::transaction::write_transaction(&mut w, tx).unwrap();
    w.result()
}

// --- Structural validation tests ---

#[test]
fn raw_and_parsed_routes_reject_wrong_resolved_box_identity_before_cost() {
    use ergo_validation::tx::validate_transaction_parsed;
    let input = make_ergo_box(1_000_000_000, 1);
    let data = make_ergo_box(1_000_000_000, 2);
    let wrong = make_ergo_box(1_000_000_000, 3);
    for wrong_data in [false, true] {
        let tx = Transaction {
            inputs: vec![Input {
                box_id: input.box_id().unwrap(),
                spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
            }],
            data_inputs: vec![DataInput {
                box_id: data.box_id().unwrap(),
            }],
            output_candidates: vec![make_candidate(1_000_000_000)],
        };
        let inputs = vec![if wrong_data {
            input.clone()
        } else {
            wrong.clone()
        }];
        let data_inputs = vec![if wrong_data {
            wrong.clone()
        } else {
            data.clone()
        }];
        let view = TestUtxo(HashMap::from([
            (tx.inputs[0].box_id, inputs[0].clone()),
            (tx.data_inputs[0].box_id, data_inputs[0].clone()),
        ]));
        let bytes = serialize_tx(&tx);
        let ctx = default_ctx();
        let params = ProtocolParams::mainnet_default();
        let policy = LocalPolicy::default_policy();
        for parsed in [false, true] {
            let mut cost = CostAccumulator::recording_only();
            let mut cx = ergo_validation::TxValidationCtx {
                ctx: &ctx,
                params: &params,
                cost: &mut cost,
                last_headers: &[],
                rules: ergo_validation::TxValidationRules::default(),
            };
            let error = if parsed {
                validate_transaction_parsed(
                    tx.clone(),
                    &bytes,
                    inputs.clone(),
                    data_inputs.clone(),
                    false,
                    &mut cx,
                )
                .unwrap_err()
            } else {
                validate_transaction(&bytes, &view, &policy, &mut cx).unwrap_err()
            };
            if wrong_data {
                assert!(matches!(
                    error,
                    ValidationError::ResolvedDataInputIdMismatch { index: 0, .. }
                ));
            } else {
                assert!(matches!(
                    error,
                    ValidationError::ResolvedInputIdMismatch { index: 0, .. }
                ));
            }
            assert_eq!(cost.total_block_cost(), 0);
        }
    }
}

#[test]
fn reject_no_inputs() {
    let tx = Transaction {
        inputs: vec![],
        data_inputs: vec![],
        output_candidates: vec![make_candidate(1_000_000_000)],
    };
    let tx_bytes = serialize_tx(&tx);
    let utxo = TestUtxo(HashMap::new());
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };

    let err = validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx).unwrap_err();
    assert!(matches!(err, ValidationError::NoInputs));
}

#[test]
fn reject_duplicate_inputs() {
    let tx = Transaction {
        inputs: vec![make_input(1), make_input(1)],
        data_inputs: vec![],
        output_candidates: vec![make_candidate(1_000_000_000)],
    };
    let tx_bytes = serialize_tx(&tx);
    let utxo = TestUtxo(HashMap::new());
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };

    let err = validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx).unwrap_err();
    assert!(matches!(err, ValidationError::DuplicateInput { index: 1 }));
}

#[test]
fn reject_output_value_too_low() {
    let tx = Transaction {
        inputs: vec![make_input(1)],
        data_inputs: vec![],
        output_candidates: vec![make_candidate(1)], // 1 nanoErg, way below minimum
    };
    let tx_bytes = serialize_tx(&tx);
    let utxo = TestUtxo(HashMap::new());
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };

    let err = validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx).unwrap_err();
    assert!(matches!(err, ValidationError::OutputValueTooLow { .. }));
}

// --- State-dependent: missing input box ---

#[test]
fn reject_missing_input_box() {
    let tx = Transaction {
        inputs: vec![make_input(1)],
        data_inputs: vec![],
        output_candidates: vec![make_candidate(1_000_000_000)],
    };
    let tx_bytes = serialize_tx(&tx);
    // Empty UTXO — input box won't be found
    let utxo = TestUtxo(HashMap::new());
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };

    let err = validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx).unwrap_err();
    assert!(matches!(err, ValidationError::InputBoxNotFound { .. }));
}

// --- Monetary: ERG not conserved ---

#[test]
fn reject_erg_inflation() {
    let input_box = make_ergo_box(1_000_000_000, 1); // 1 ERG input
    let input_box_id = input_box.box_id().unwrap();
    let mut utxo_map = HashMap::new();
    utxo_map.insert(input_box_id, input_box);
    let utxo = TestUtxo(utxo_map);

    let tx = Transaction {
        inputs: vec![Input {
            box_id: input_box_id,
            spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
        }],
        data_inputs: vec![],
        output_candidates: vec![make_candidate(2_000_000_000)], // 2 ERG output > 1 ERG input
    };
    let tx_bytes = serialize_tx(&tx);
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };

    let err = validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx).unwrap_err();
    assert!(matches!(err, ValidationError::ErgNotConserved { .. }));
}

// --- Box values outside the reference's `Long` range ---

/// Validate a one-shot transaction spending `input_values` (fabricated UTXO
/// boxes) into outputs of `output_values`.
fn validate_values(input_values: &[u64], output_values: &[u64]) -> Result<(), ValidationError> {
    let mut utxo_map = HashMap::new();
    let mut inputs = Vec::new();
    for (i, value) in input_values.iter().enumerate() {
        let input_box = make_ergo_box(*value, i as u8 + 1);
        let id = input_box.box_id().unwrap();
        utxo_map.insert(id, input_box);
        inputs.push(Input {
            box_id: id,
            spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
        });
    }
    let tx = Transaction {
        inputs,
        data_inputs: vec![],
        output_candidates: output_values.iter().map(|v| make_candidate(*v)).collect(),
    };
    let tx_bytes = serialize_tx(&tx);
    let utxo = TestUtxo(utxo_map);
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };
    validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx).map(|_| ())
}

const TWO_POW_62: u64 = 1 << 62;
const TWO_POW_63: u64 = 1 << 63;

#[test]
fn reject_output_value_above_i64_max() {
    // Rule 105: the reference reads the value as a negative `Long`. The
    // conserved input makes the stateless rule the only failure.
    for value in [TWO_POW_63, u64::MAX] {
        let err = validate_values(&[value], &[value]).unwrap_err();
        assert!(
            matches!(err, ValidationError::OutputValueTooHigh { index: 0, value: v } if v == value),
            "{value}: {err:?}"
        );
    }
}

#[test]
fn reject_output_sum_above_i64_max() {
    // Rule 106: each output fits a `Long`, their sum does not.
    let err = validate_values(&[TWO_POW_62, TWO_POW_62], &[TWO_POW_62, TWO_POW_62]).unwrap_err();
    assert!(matches!(err, ValidationError::OutputSumTooHigh), "{err:?}");
}

#[test]
fn reject_input_sum_above_i64_max() {
    // Rule 115: the inputs overflow a `Long` even though the outputs fit.
    let err = validate_values(&[TWO_POW_62, TWO_POW_62], &[1_000_000_000]).unwrap_err();
    assert!(matches!(err, ValidationError::InputSumTooHigh), "{err:?}");
}

#[test]
fn values_up_to_i64_max_pass_the_range_rules() {
    // The largest `Long` is a valid amount; conservation decides as before.
    let max = i64::MAX as u64;
    let err = validate_values(&[max], &[max]);
    assert!(
        !matches!(
            err,
            Err(ValidationError::OutputValueTooHigh { .. }
                | ValidationError::OutputSumTooHigh
                | ValidationError::InputSumTooHigh)
        ),
        "{err:?}"
    );
    let err = validate_values(&[max - 1, 1], &[max]);
    assert!(
        !matches!(err, Err(ValidationError::InputSumTooHigh)),
        "{err:?}"
    );
}

// --- Monetary: invalid token minting ---

#[test]
fn reject_invalid_token_minting() {
    // Input value matches the single output so ERG is conserved and the minting
    // rule is what fires (not the strict-equality ERG check).
    let input_box = make_ergo_box(500_000_000, 1);
    let input_box_id = input_box.box_id().unwrap();
    let mut utxo_map = HashMap::new();
    utxo_map.insert(input_box_id, input_box);
    let utxo = TestUtxo(utxo_map);

    // Output has a token whose ID != inputs[0].boxId
    let fake_token_id = TokenId::from_bytes([0xAA; 32]);
    let output = ErgoBoxCandidate::new(
        500_000_000,
        simple_tree(),
        100,
        vec![Token {
            token_id: fake_token_id,
            amount: 100,
        }],
        AdditionalRegisters::empty(),
    )
    .unwrap();

    let tx = Transaction {
        inputs: vec![Input {
            box_id: input_box_id,
            spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
        }],
        data_inputs: vec![],
        output_candidates: vec![output],
    };
    let tx_bytes = serialize_tx(&tx);
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };

    let err = validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx).unwrap_err();
    assert!(matches!(err, ValidationError::InvalidMinting { .. }));
}

// --- Monetary: ERG must be strictly conserved (no burning) ---

#[test]
fn reject_erg_burn() {
    // Scala `txErgPreservation` requires inputSum == outputsSum exactly (the
    // miner fee is itself an output box). Burning ERG (input > output) must be
    // rejected; it was previously accepted because the check used `<`.
    let input_box = make_ergo_box(2_000_000_000, 1); // 2 ERG input
    let input_box_id = input_box.box_id().unwrap();
    let mut utxo_map = HashMap::new();
    utxo_map.insert(input_box_id, input_box);
    let utxo = TestUtxo(utxo_map);

    let tx = Transaction {
        inputs: vec![Input {
            box_id: input_box_id,
            spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
        }],
        data_inputs: vec![],
        output_candidates: vec![make_candidate(1_000_000_000)], // 1 ERG out — 1 ERG burned
    };
    let tx_bytes = serialize_tx(&tx);
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };

    let err = validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx).unwrap_err();
    assert!(matches!(err, ValidationError::ErgNotConserved { .. }));
}

// --- Monetary: per-token-id sum must use i64 (Scala Math.addExact) ---

#[test]
fn reject_token_sum_over_i64_max() {
    // Scala sums per-token-id amounts with `Math.addExact` (i64), so a per-type
    // sum in (i64::MAX, u64::MAX] overflows Long and is rejected. Previously the
    // Rust check summed with u64 and accepted such sums.
    let input_box = make_ergo_box(2_000_000_000, 1);
    let input_box_id = input_box.box_id().unwrap(); // == minted token id
    let mut utxo_map = HashMap::new();
    utxo_map.insert(input_box_id, input_box);
    let utxo = TestUtxo(utxo_map);

    // Two outputs minting the same token; amounts sum to i64::MAX + 1 (fits in
    // u64, overflows i64). ERG balances (1 + 1 == 2 ERG) so only the token rule
    // can fire.
    let mk_out = |amount: u64| {
        ErgoBoxCandidate::new(
            1_000_000_000,
            simple_tree(),
            100,
            vec![Token {
                token_id: input_box_id,
                amount,
            }],
            AdditionalRegisters::empty(),
        )
        .unwrap()
    };
    let tx = Transaction {
        inputs: vec![Input {
            box_id: input_box_id,
            spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
        }],
        data_inputs: vec![],
        output_candidates: vec![mk_out(i64::MAX as u64), mk_out(1)],
    };
    let tx_bytes = serialize_tx(&tx);
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };

    let err = validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx).unwrap_err();
    assert!(matches!(err, ValidationError::TokenSumTooHigh { .. }));
}

// --- Structural: zero outputs (Scala txNoOutputs, rule 101) ---

#[test]
fn reject_no_outputs() {
    // Scala rejects a zero-output tx in validateStateless (txNoOutputs). The
    // wire codec accepts an empty output vector, so without the guard it would
    // be accepted.
    let tx = Transaction {
        inputs: vec![make_input(1)],
        data_inputs: vec![],
        output_candidates: vec![], // zero outputs
    };
    let tx_bytes = serialize_tx(&tx);
    let utxo = TestUtxo(HashMap::new());
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };

    let err = validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx).unwrap_err();
    assert!(matches!(err, ValidationError::NoOutputs));
}

// --- Monetary: non-positive output token amount (Scala txPositiveAssets, 108) ---

#[test]
fn reject_zero_amount_output_token() {
    // Scala `txPositiveAssets` requires every output token amount > 0. A
    // 0-amount token satisfies conservation (0 <= input, or mint) so without
    // the rule-108 check it is accepted.
    let input_box = make_ergo_box(2_000_000_000, 1);
    let input_box_id = input_box.box_id().unwrap();
    let mut utxo_map = HashMap::new();
    utxo_map.insert(input_box_id, input_box);
    let utxo = TestUtxo(utxo_map);

    let output = ErgoBoxCandidate::new(
        2_000_000_000, // ERG conserved (only the token rule should fire)
        simple_tree(),
        100,
        vec![Token {
            token_id: input_box_id,
            amount: 0,
        }],
        AdditionalRegisters::empty(),
    )
    .unwrap();
    let tx = Transaction {
        inputs: vec![Input {
            box_id: input_box_id,
            spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
        }],
        data_inputs: vec![],
        output_candidates: vec![output],
    };
    let tx_bytes = serialize_tx(&tx);
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };

    let err = validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx).unwrap_err();
    assert!(matches!(
        err,
        ValidationError::NonPositiveTokenAmount {
            index: 0,
            amount: 0,
            ..
        }
    ));
}

// --- Cost accumulator: recording vs enforcing ---

#[test]
fn cost_recording_only_never_rejects() {
    let mut cost = CostAccumulator::recording_only();
    for _ in 0..1_000_000 {
        cost.add(JitCost::try_from_jit(1000).unwrap()).unwrap();
    }
    assert_eq!(cost.total(), JitCost::try_from_jit(1_000_000_000).unwrap());
}

#[test]
fn cost_enforcing_rejects_over_limit() {
    let mut cost = CostAccumulator::new(JitCost::try_from_jit(100).unwrap());
    cost.add(JitCost::try_from_jit(50).unwrap()).unwrap();
    cost.add(JitCost::try_from_jit(50).unwrap()).unwrap();
    let err = cost.add(JitCost::try_from_jit(1).unwrap()).unwrap_err();
    assert!(matches!(
        err,
        CostError::LimitExceeded {
            current: 101,
            limit: 100
        }
    ));
}

// --- Canonical encoding ---

#[test]
fn reject_trailing_bytes() {
    let tx = Transaction {
        inputs: vec![make_input(1)],
        data_inputs: vec![],
        output_candidates: vec![make_candidate(1_000_000_000)],
    };
    let mut tx_bytes = serialize_tx(&tx);
    tx_bytes.push(0xFF); // trailing garbage
    let utxo = TestUtxo(HashMap::new());
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };

    let err = validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx).unwrap_err();
    assert!(matches!(err, ValidationError::Deserialization(_)));
}

// --- Duplicate data inputs ---

#[test]
fn allow_duplicate_data_inputs() {
    // Duplicate data inputs are allowed per Scala consensus (read-only references).
    // Build a fully-resolvable transaction to prove it passes structural validation.
    let input_box = make_ergo_box(2_000_000_000, 1);
    let input_box_id = input_box.box_id().unwrap();
    let data_box = make_ergo_box(1_000_000_000, 2);
    let data_box_id = data_box.box_id().unwrap();

    let tx = Transaction {
        inputs: vec![Input {
            box_id: input_box_id,
            spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
        }],
        data_inputs: vec![
            DataInput {
                box_id: data_box_id,
            },
            DataInput {
                box_id: data_box_id,
            }, // duplicate — should be allowed
        ],
        // Match the 2 ERG input so ERG is strictly conserved.
        output_candidates: vec![make_candidate(2_000_000_000)],
    };
    let tx_bytes = serialize_tx(&tx);
    let mut utxo_map = HashMap::new();
    utxo_map.insert(input_box_id, input_box);
    utxo_map.insert(data_box_id, data_box);
    let utxo = TestUtxo(utxo_map);
    let mut cost = CostAccumulator::recording_only();
    let ctx = default_ctx();
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    let mut tx_cx = ergo_validation::TxValidationCtx {
        ctx: &ctx,
        params: &params,
        cost: &mut cost,
        last_headers: &[],
        rules: ergo_validation::TxValidationRules::default(),
    };

    // Transaction must pass validation — TrivialTrue script, valid monetary, duplicates allowed.
    validate_transaction(&tx_bytes, &utxo, &policy, &mut tx_cx)
        .expect("duplicate data inputs should be accepted");
}

#[test]
fn rule_110_limits_repeated_data_inputs_from_activation_on_both_routes() {
    use ergo_validation::tx::data_inputs::DATA_INPUTS_UNIQUENESS_HEIGHT;
    use ergo_validation::tx::validate_transaction_parsed;
    let input = make_ergo_box(1_000_000_000, 1);
    let data = make_ergo_box(1_000_000_000, 2);
    let params = ProtocolParams::mainnet_default();
    let policy = LocalPolicy::default_policy();
    for copies in [2, 3] {
        let tx = Transaction {
            inputs: vec![Input {
                box_id: input.box_id().unwrap(),
                spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
            }],
            data_inputs: vec![
                DataInput {
                    box_id: data.box_id().unwrap(),
                };
                copies
            ],
            output_candidates: vec![make_candidate(1_000_000_000)],
        };
        let view = TestUtxo(HashMap::from([
            (tx.inputs[0].box_id, input.clone()),
            (tx.data_inputs[0].box_id, data.clone()),
        ]));
        let bytes = serialize_tx(&tx);
        for height in [
            DATA_INPUTS_UNIQUENESS_HEIGHT - 1,
            DATA_INPUTS_UNIQUENESS_HEIGHT,
        ] {
            let mut ctx = default_ctx();
            ctx.height = height;
            for parsed in [false, true] {
                let mut cost = CostAccumulator::recording_only();
                let mut cx = ergo_validation::TxValidationCtx {
                    ctx: &ctx,
                    params: &params,
                    cost: &mut cost,
                    last_headers: &[],
                    rules: ergo_validation::TxValidationRules::default(),
                };
                let result = if parsed {
                    validate_transaction_parsed(
                        tx.clone(),
                        &bytes,
                        vec![input.clone()],
                        vec![data.clone(); copies],
                        false,
                        &mut cx,
                    )
                    .map(|_| ())
                } else {
                    validate_transaction(&bytes, &view, &policy, &mut cx).map(|_| ())
                };
                // One repeated data input stays valid; a second one is
                // rejected only from the activation height.
                if copies == 3 && height >= DATA_INPUTS_UNIQUENESS_HEIGHT {
                    assert!(
                        matches!(
                            result,
                            Err(ValidationError::DuplicateDataInputs {
                                count: 3,
                                distinct: 1
                            })
                        ),
                        "copies {copies}, height {height}, parsed {parsed}: {result:?}"
                    );
                } else {
                    assert!(
                        result.is_ok(),
                        "copies {copies}, height {height}, parsed {parsed}: {result:?}"
                    );
                }
            }
        }
    }
}
