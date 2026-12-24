//! Deep AVL proofs fail closed through full transaction validation.
//!
//! Fixture `test-vectors/ergo-validation/avl_deep_proof_txs.json` holds two
//! captured transactions spending a box whose script is
//! `sigmaProp(!SELF.R4[AvlTree].get.contains(Coll(1), getVar[Coll[Byte]](0).get))`,
//! with context variable 0 a left-spine proof of 3,000 and 21,800 levels. The
//! tree digest does not match the proof, so `contains` is false and the spend
//! is valid whenever the proof can be verified at all. The 21,800-level entry
//! is rejected by the reference verdict captured with it.
//!
//! Each case runs in a child process on a thread with the node's validation
//! stack, so a stack overflow fails the case instead of aborting the test
//! binary.

use crate::santa_tx::{validate, NodeVerdict};
use crate::synthetic_block::{validate_both, MapUtxo, HEIGHT, VALUE};
use ergo_primitives::digest::ModifierId;
use ergo_primitives::reader::VlqReader;
use ergo_ser::decode_stack::DECODE_THREAD_STACK_BYTES;
use ergo_ser::ergo_box::{read_ergo_box, ErgoBox, ErgoBoxCandidate};
use ergo_ser::input::{ContextExtension, Input, SpendingProof};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{CollValue, SigmaValue};
use ergo_sigma::avl::MAX_SCRIPT_AVL_PROOF_HEIGHT;
use ergo_validation::context::ProtocolParams;
use ergo_validation::{LocalScriptPolicy, ScriptPolicyScope};
use serde_json::Value as J;

// ----- helpers -----

const CHILD_ENV: &str = "ERGO_VALIDATION_DEEP_AVL_CHILD";

fn fixture_entry(name: &str) -> J {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../test-vectors/ergo-validation/avl_deep_proof_txs.json"
    );
    let doc: J = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == name)
        .unwrap_or_else(|| panic!("fixture entry {name}"))
        .clone()
}

/// The left-spine proof the fixtures carry: keyLength 1, empty values.
fn spine_proof(depth: usize) -> Vec<u8> {
    let mut proof = vec![2u8, 0, 1];
    for _ in 0..depth {
        proof.extend_from_slice(&[2, 1, 0]);
    }
    proof.extend_from_slice(&[4, 0]);
    proof
}

fn vlq(mut n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (n & 0x7F) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// The 3,000-level fixture with its proof replaced by one of `depth` levels.
fn entry_with_depth(depth: usize) -> J {
    let mut entry = fixture_entry("avl-deep-3000");
    let tx = hex::decode(entry["tx_bytes_hex"].as_str().unwrap()).unwrap();
    let old = spine_proof(3_000);
    let mut old_value = vec![0x0E]; // Coll[Byte] constant
    old_value.extend(vlq(old.len()));
    old_value.extend_from_slice(&old);
    let at = tx
        .windows(old_value.len())
        .position(|w| w == old_value.as_slice())
        .expect("fixture carries the 3,000-level proof");
    let new = spine_proof(depth);
    let mut rebuilt = tx[..at].to_vec();
    rebuilt.push(0x0E);
    rebuilt.extend(vlq(new.len()));
    rebuilt.extend_from_slice(&new);
    rebuilt.extend_from_slice(&tx[at + old_value.len()..]);
    entry["tx_bytes_hex"] = J::String(hex::encode(rebuilt));
    entry
}

/// Run `body` on a validation-stack thread inside a child process that
/// re-runs only `test_path`; the parent passes once the child passed.
fn run_isolated(test_path: &str, body: fn()) {
    if std::env::var_os(CHILD_ENV).is_some() {
        std::thread::Builder::new()
            .stack_size(DECODE_THREAD_STACK_BYTES)
            .spawn(body)
            .expect("spawn validation-stack thread")
            .join()
            .expect("deep AVL proof case");
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([test_path, "--exact", "--test-threads=1", "--nocapture"])
        .env(CHILD_ENV, "1")
        .output()
        .expect("run child test process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "child run of {test_path} failed ({}):\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
    );
}

fn assert_accepted(entry: &J) {
    match validate(entry).expect("fixture setup") {
        NodeVerdict::Accept(_) => {}
        NodeVerdict::Reject(reason) => panic!("expected accept, got reject: {reason}"),
    }
}

fn assert_rejected_as_too_tall(entry: &J) {
    match validate(entry).expect("fixture setup") {
        NodeVerdict::Reject(reason) => assert!(
            reason.contains("taller than the script-level bound"),
            "expected a script error for the proof height, got: {reason}"
        ),
        NodeVerdict::Accept(cost) => panic!("expected reject, got accept at cost {cost}"),
    }
}

// ----- happy path -----

#[test]
fn deep_avl_proof_at_script_bound_is_verified() {
    assert_eq!(MAX_SCRIPT_AVL_PROOF_HEIGHT, 12_000);
    run_isolated(
        "avl_deep_proof::deep_avl_proof_at_script_bound_is_verified",
        || assert_accepted(&entry_with_depth(MAX_SCRIPT_AVL_PROOF_HEIGHT)),
    );
}

#[test]
fn moderate_depth_avl_proof_fixture_is_verified() {
    run_isolated(
        "avl_deep_proof::moderate_depth_avl_proof_fixture_is_verified",
        || assert_accepted(&fixture_entry("avl-deep-3000")),
    );
}

// ----- error paths -----

#[test]
fn deep_avl_proof_above_script_bound_fails_closed() {
    run_isolated(
        "avl_deep_proof::deep_avl_proof_above_script_bound_fails_closed",
        || assert_rejected_as_too_tall(&entry_with_depth(MAX_SCRIPT_AVL_PROOF_HEIGHT + 1)),
    );
}

#[test]
fn deep_avl_proof_fixture_fails_closed() {
    run_isolated(
        "avl_deep_proof::deep_avl_proof_fixture_fails_closed",
        || assert_rejected_as_too_tall(&fixture_entry("avl-deep-21800")),
    );
}

// ----- local policy -----

#[test]
fn local_policy_declines_proofs_taller_than_a_digest_can_describe() {
    run_isolated(
        "avl_deep_proof::local_policy_declines_proofs_taller_than_a_digest_can_describe",
        || {
            let _policy = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
            assert_accepted(&entry_with_depth(255));
            for depth in [256, 3_000, MAX_SCRIPT_AVL_PROOF_HEIGHT] {
                match validate(&entry_with_depth(depth)).expect("fixture setup") {
                    NodeVerdict::Reject(reason) => assert!(
                        reason.contains("script exceeds local policy")
                            && reason.contains(&format!(
                                "height {depth} exceeds the local policy maximum 255"
                            )),
                        "{depth}: {reason}"
                    ),
                    NodeVerdict::Accept(cost) => panic!("{depth}: accepted at cost {cost}"),
                }
            }
            // Above the consensus bound the script is invalid, not declined.
            assert_rejected_as_too_tall(&entry_with_depth(MAX_SCRIPT_AVL_PROOF_HEIGHT + 1));
            // The consensus scope block validation enters lifts the policy.
            let _consensus = ScriptPolicyScope::consensus();
            assert_accepted(&entry_with_depth(3_000));
        },
    );
}

/// Block validation accepts a transaction the local policy declines, on both
/// of its paths, even on a thread that has the policy entered.
#[test]
fn block_validation_accepts_a_proof_the_local_policy_declines() {
    let bytes = hex::decode(
        fixture_entry("avl-deep-3000")["input_boxes_hex"][0]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let captured = read_ergo_box(&mut VlqReader::new(&bytes))
        .unwrap()
        .candidate;
    let input = ErgoBox::new(
        ErgoBoxCandidate::new(
            VALUE,
            captured.ergo_tree().clone(),
            HEIGHT - 10,
            vec![],
            captured.additional_registers().clone(),
        )
        .unwrap(),
        ModifierId::from_bytes([7; 32]),
        0,
    );
    let box_id = input.box_id().unwrap();
    let mut extension = ContextExtension::empty();
    extension.values.insert(
        0,
        (
            SigmaType::SColl(Box::new(SigmaType::SByte)),
            SigmaValue::Coll(CollValue::Bytes(spine_proof(3_000))),
        ),
    );
    let mut spend = crate::synthetic_block::tx(vec![box_id], vec![], HEIGHT);
    spend.inputs = vec![Input {
        box_id,
        spending_proof: SpendingProof::new(vec![], extension).unwrap(),
    }];
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .stack_size(DECODE_THREAD_STACK_BYTES)
        .build()
        .unwrap();
    let results = pool.install(|| {
        let _local = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
        validate_both(
            vec![spend],
            &MapUtxo::of(&[&input]),
            2,
            &ProtocolParams::mainnet_default(),
        )
    });
    for result in results {
        assert!(result.is_ok(), "{result:?}");
    }
}
