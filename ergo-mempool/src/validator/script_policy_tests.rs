//! The pool declines a transaction over the local script policy without
//! penalising the sender.
//!
//! Transactions come from `runtime_sigma_depth_txs.json` and
//! `avl_deep_proof_txs.json` in `test-vectors/ergo-validation` (see the tests
//! of the same names in `ergo-validation/tests/it`).

use super::*;
use crate::admission::{AdmissionOutcome, RejectReason, TipContext};
use crate::types::{MempoolAction, MempoolConfig, TipPointer, TxSource};
use ergo_primitives::cost::{CostAccumulator, JitCost};
use ergo_primitives::reader::VlqReader;
use ergo_ser::transaction::read_transaction;
use ergo_validation::validate_transaction_parsed;
use ergo_validation::{ProtocolParams, TransactionContext, TxValidationCtx, TxValidationRules};
use std::time::Instant;

struct Boxes(ErgoBox);
impl UtxoView for Boxes {
    fn get_box(&self, id: &Digest32) -> Option<ErgoBox> {
        (self.0.box_id().unwrap() == *id).then(|| self.0.clone())
    }
}

/// Transaction bytes and its one input box from the sigma-depth fixture entry
/// `name`.
fn fixture(name: &str) -> (Boxes, Vec<u8>) {
    fixture_in("runtime_sigma_depth_txs.json", name)
}

/// The captured spend whose script verifies the AVL proof in context variable
/// 0, with that proof replaced by a well-formed one of `height` levels.
fn avl_fixture(height: usize) -> (Boxes, Vec<u8>) {
    let proof_constant = |height: usize| {
        // A left spine: leaf, `height` internal nodes, end of tree.
        let mut proof = vec![2u8, 0, 1];
        proof.extend([2, 1, 0].repeat(height));
        proof.extend([4, 0]);
        let mut w = ergo_primitives::writer::VlqWriter::new();
        w.put_u8(0x0E); // Coll[Byte]
        w.put_u32(proof.len() as u32);
        w.put_bytes(&proof);
        w.result()
    };
    let (boxes, tx) = fixture_in("avl_deep_proof_txs.json", "avl-deep-3000");
    let captured = proof_constant(3_000);
    let at = tx
        .windows(captured.len())
        .position(|w| w == captured)
        .expect("fixture carries the 3,000-level proof");
    let bytes = [
        &tx[..at],
        &proof_constant(height),
        &tx[at + captured.len()..],
    ]
    .concat();
    (boxes, bytes)
}

fn fixture_in(file: &str, name: &str) -> (Boxes, Vec<u8>) {
    let doc: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(format!("../test-vectors/ergo-validation/{file}")).unwrap(),
    )
    .unwrap();
    let entry = doc["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == name)
        .unwrap_or_else(|| panic!("fixture entry {name}"));
    let box_bytes = hex::decode(entry["input_boxes_hex"][0].as_str().unwrap()).unwrap();
    let input = ergo_ser::ergo_box::read_ergo_box(&mut VlqReader::new(&box_bytes)).unwrap();
    let tx = hex::decode(entry["tx_bytes_hex"].as_str().unwrap()).unwrap();
    (Boxes(input), tx)
}

/// The fixture's context: outputs are created at this height.
fn ctx() -> TransactionContext {
    TransactionContext {
        height: 1_950_000,
        activated_script_version: 3,
        pre_header_version: 4,
        ..super::tests::dummy_ctx()
    }
}

fn params() -> ProtocolParams {
    ProtocolParams {
        block_version: 4,
        ..ProtocolParams::mainnet_default()
    }
}

fn validate_in_pool(boxes: &Boxes, bytes: &[u8]) -> Result<Validated, ValidationErr> {
    validate_at(ctx(), boxes, bytes)
}

fn validate_at(
    ctx: TransactionContext,
    boxes: &Boxes,
    bytes: &[u8],
) -> Result<Validated, ValidationErr> {
    let params = params();
    let mut cost = CostAccumulator::new(JitCost::from_block_cost(1_000_000).unwrap());
    ErgoValidator.validate(
        bytes,
        boxes,
        boxes,
        &mut TxValidationCtx {
            ctx: &ctx,
            params: &params,
            cost: &mut cost,
            last_headers: &[],
            rules: TxValidationRules::default(),
        },
    )
}

#[test]
fn built_proposition_deeper_than_reader_bound_is_declined_without_peer_penalty() {
    for name in [
        "built-and-chain-111",
        "built-or-chain-2001",
        "final-and-chain-111",
    ] {
        assert_declined_without_peer_penalty(name, fixture(name));
    }
}

#[test]
fn avl_proof_taller_than_a_digest_can_describe_is_declined_without_peer_penalty() {
    let (boxes, bytes) = avl_fixture(255);
    validate_in_pool(&boxes, &bytes).expect("within the policy height");
    for height in [256, 3_000] {
        assert_declined_without_peer_penalty(&format!("avl-{height}"), avl_fixture(height));
    }
}

fn assert_declined_without_peer_penalty(name: &str, (boxes, bytes): (Boxes, Vec<u8>)) {
    assert_eq!(
        validate_in_pool(&boxes, &bytes).unwrap_err(),
        ValidationErr::ScriptPolicy,
        "{name}"
    );

    let ctx = ctx();
    let params = params();
    // The captured AVL transaction pays no fee.
    let config = MempoolConfig {
        min_relay_fee_nano_erg: 0,
        ..MempoolConfig::default()
    };
    let mut pool = crate::Mempool::new(config, Box::new(crate::weight::ByCost));
    let tip = TipContext {
        tip: TipPointer {
            height: 1_950_000,
            header_id: Digest32::from_bytes([0; 32]),
        },
        best_header_height: 1_950_000,
        best_full_block_height: 1_950_000,
        utxo: &boxes,
        tx_context: &ctx,
        params: &params,
        last_headers: &[],
        reemission: None,
    };
    let id = ErgoValidator.peek_fee(&bytes, 2).unwrap().tx_id;
    let peer = "127.0.0.1:1234".parse().unwrap();
    for _ in 0..2 {
        let (outcome, actions) = pool.process(
            &bytes,
            TxSource::Peer(peer),
            Instant::now(),
            &tip,
            &ErgoValidator,
        );
        assert!(
            matches!(
                outcome,
                AdmissionOutcome::Rejected {
                    reason: RejectReason::ValidationFailed {
                        kind: ValidationErr::ScriptPolicy
                    }
                }
            ),
            "{name}: {outcome:?}"
        );
        assert!(
            !actions.iter().any(|a| matches!(
                a,
                MempoolAction::Penalize { .. } | MempoolAction::BroadcastInv { .. }
            )),
            "{name}: {actions:?}"
        );
        assert_eq!(pool.size(), 0);
        // Cached for the delivering peer only: the decision depends on
        // the input proofs, which the id does not cover.
        assert!(pool.is_invalidated_from(&id, peer), "{name}");
        assert!(!pool.is_invalidated(&id), "{name}");
    }
}

// A decline, not an invalid transaction: the peer's per-block budget is
// charged the decline floor for each, so one peer can have only so many
// declined per block.
#[test]
fn script_policy_declines_are_charged_the_decline_floor() {
    let (boxes, bytes) = fixture("built-and-chain-111");
    let ctx = ctx();
    let params = params();
    let config = MempoolConfig::default();
    let declines = config.per_peer_cost_budget / crate::budget::MIN_DECLINED_TX_COST;
    let mut pool = crate::Mempool::new(config, Box::new(crate::weight::ByCost));
    let tip = TipContext {
        tip: TipPointer {
            height: 1_950_000,
            header_id: Digest32::from_bytes([0; 32]),
        },
        best_header_height: 1_950_000,
        best_full_block_height: 1_950_000,
        utxo: &boxes,
        tx_context: &ctx,
        params: &params,
        last_headers: &[],
        reemission: None,
    };
    let peer = "127.0.0.1:1234".parse().unwrap();
    let other = "127.0.0.2:1234".parse().unwrap();
    for n in 0..declines {
        assert!(!pool.peer_budget_spent(peer), "after {n} declines");
        let (outcome, _) = pool.process(
            &bytes,
            TxSource::Peer(peer),
            Instant::now(),
            &tip,
            &ErgoValidator,
        );
        assert!(
            matches!(
                outcome,
                AdmissionOutcome::Rejected {
                    reason: RejectReason::ValidationFailed {
                        kind: ValidationErr::ScriptPolicy
                    }
                }
            ),
            "{outcome:?}"
        );
    }
    assert!(pool.peer_budget_spent(peer));
    assert!(
        !pool.peer_budget_spent(other),
        "other peers keep their budget"
    );
}

// The decline is the pool's own: consensus validation of the same bytes, with
// no policy in force, accepts them.
#[test]
fn declined_transactions_are_valid_under_consensus_rules() {
    let (boxes, bytes) = avl_fixture(3_000);
    validate_by_consensus(&boxes, &bytes);
}

fn validate_by_consensus(boxes: &Boxes, bytes: &[u8]) {
    let ctx = ctx();
    let params = params();
    let mut cost = CostAccumulator::new(JitCost::from_block_cost(1_000_000).unwrap());
    let tx = read_transaction(&mut VlqReader::new(bytes)).unwrap();
    validate_transaction_parsed(
        tx,
        bytes,
        vec![boxes.0.clone()],
        vec![],
        false,
        &mut TxValidationCtx {
            ctx: &ctx,
            params: &params,
            cost: &mut cost,
            last_headers: &[],
            rules: TxValidationRules::default(),
        },
    )
    .unwrap();
}
