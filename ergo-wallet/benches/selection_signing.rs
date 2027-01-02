//! Run with `cargo bench --locked -p ergo-wallet --bench selection_signing`.
//! Fixtures and sanity checks are outside the timed loops.
use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

use ergo_primitives::digest::{blake2b256, ADDigest, ModifierId};
use ergo_primitives::reader::VlqReader;
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::input::{ContextExtension, UnsignedInput};
use ergo_ser::pre_header::CandidatePreHeader;
use ergo_ser::register::AdditionalRegisters;
use ergo_ser::transaction::{bytes_to_sign, UnsignedTransaction};
use ergo_wallet::box_selector::{
    default::DefaultBoxSelector, BoxSelector, BoxSummary, SelectionTarget,
};
use ergo_wallet::proving::{hints::TransactionHintsBag, prover::Prover, secrets::SecretRegistry};
use ergo_wallet::tx_context::{BlockchainParameters, BlockchainStateContext, SigningContext};
use ergo_wallet::{ExtendedSecretKey, UnlockedMaster};

fn measure(name: &str, iterations: u32, mut run: impl FnMut()) {
    run();
    let mut times = [0.0; 7];
    for elapsed in &mut times {
        let start = Instant::now();
        for _ in 0..iterations {
            run();
        }
        *elapsed = start.elapsed().as_secs_f64() / f64::from(iterations);
    }
    times.sort_by(f64::total_cmp);
    println!("{name},{:.3},{:.0}", times[3] * 1e6, 1.0 / times[3]);
}

fn selection(n: usize, tokens: u8, iterations: u32) {
    let boxes: Vec<_> = (0..n)
        .map(|i| {
            let box_id = *blake2b256(&(i as u64).to_be_bytes()).as_bytes();
            BoxSummary {
                box_id,
                value: (1 + u64::from(box_id[0]) % 100) * 1_000_000,
                tokens: if tokens == 0 {
                    BTreeMap::new()
                } else {
                    BTreeMap::from([([box_id[1] % 32; 32], 1 + u64::from(box_id[2]) % 25)])
                },
            }
        })
        .collect();
    let target = SelectionTarget {
        erg_amount: 1_000_000_000,
        tokens: (0..tokens).map(|i| ([i; 32], 50)).collect(),
        min_change_value: 1_000_000,
    };
    let select = || {
        DefaultBoxSelector
            .select(black_box(&boxes), black_box(&target))
            .unwrap()
    };
    let result = select();
    assert!(!result.selected_ids.is_empty());
    assert!(result.selected_ids.len() <= 100);
    let mut value = 0;
    let mut balances = BTreeMap::new();
    for b in &boxes {
        if result.selected_ids.contains(&b.box_id) {
            value += b.value;
            for (&id, &amount) in &b.tokens {
                *balances.entry(id).or_insert(0u64) += amount;
            }
        }
    }
    assert_eq!(value, target.erg_amount + result.change_erg);
    for (id, amount) in &target.tokens {
        *balances.get_mut(id).unwrap() -= amount;
    }
    balances.retain(|_, n| *n != 0);
    assert_eq!(balances, result.change_tokens);
    measure(
        &format!("select_{n}_boxes_{tokens}_tokens"),
        iterations,
        || {
            black_box(select());
        },
    );
}

fn signing() {
    // Public, deterministic fixture key. Proof generation still uses the normal OS RNG.
    let master = UnlockedMaster::Modern(ExtendedSecretKey::derive_master_key(&[42; 32]).unwrap());
    let pk = master.master_pubkey().unwrap();
    let registry =
        SecretRegistry::from_master_key(&master, &BTreeMap::from([(0, (pk, vec![]))])).unwrap();
    let prover = Prover::new(
        registry,
        BlockchainParameters {
            max_block_cost: 8_000_000,
            input_cost: 2_000,
            data_input_cost: 100,
            output_cost: 100,
            token_access_cost: 100,
            interpreter_init_cost: 1_000,
            block_version: 4,
        },
    );
    let state = BlockchainStateContext {
        sigma_last_headers: vec![],
        sigma_pre_header: CandidatePreHeader {
            version: 4,
            parent_id: [0; 32],
            height: 100,
            timestamp: 0,
            n_bits: 0,
            votes: [0; 3].into(),
            miner_pubkey: pk,
        },
        previous_state_digest: ADDigest::from_bytes([0; 33]),
    };
    let script = ergo_ser::address::build_p2pk_tree_bytes(&pk).unwrap();
    let tree = ergo_ser::ergo_tree::read_ergo_tree(&mut VlqReader::new(&script)).unwrap();
    let mut candidate =
        ErgoBoxCandidate::new(1_000_000, tree, 1, vec![], AdditionalRegisters::empty()).unwrap();
    let boxes: Vec<_> = (0..64)
        .map(|index| ErgoBox::new(candidate.clone(), ModifierId::from_bytes([1; 32]), index))
        .collect();
    candidate.value *= boxes.len() as u64;
    let tx = UnsignedTransaction {
        inputs: boxes
            .iter()
            .map(|b| UnsignedInput {
                box_id: b.box_id().unwrap(),
                extension: ContextExtension::empty(),
            })
            .collect(),
        data_inputs: vec![],
        output_candidates: vec![candidate],
    };
    let hints = TransactionHintsBag::empty();
    let settings = ergo_sigma::evaluator::SigmaValidationSettings::default();
    let context = SigningContext {
        state_context: &state,
        header_ids: &[],
        validation_settings: &settings,
    };
    let reduce = || {
        prover
            .reduce_transaction(black_box(&tx), &boxes, &[], &context)
            .unwrap()
    };
    let reduced = reduce();
    let proposition = ergo_sigma::reduce::trivial_reduce(boxes[0].candidate.ergo_tree()).unwrap();
    assert_eq!(reduced.reduced_inputs.len(), boxes.len());
    assert!(reduced
        .reduced_inputs
        .iter()
        .all(|r| r.sigma == proposition));
    measure("reduce_64_p2pk", 512, || {
        black_box(reduce());
    });
    let sign = || {
        prover
            .sign(black_box(&tx), &boxes, &[], &state, &hints)
            .unwrap()
    };
    let signed = sign();
    assert_eq!(signed.inputs.len(), boxes.len());
    let message = bytes_to_sign(&signed).unwrap();
    for input in &signed.inputs {
        assert!(ergo_sigma::verify::verify_sigma_proof(
            &proposition,
            &input.spending_proof.proof,
            &message,
        )
        .unwrap());
    }
    measure("sign_64_p2pk", 16, || {
        black_box(sign());
    });
}

fn main() {
    println!("workload,median_us_per_op,ops_per_s");
    selection(32, 0, 20_000);
    selection(10_000, 0, 80);
    selection(10_000, 8, 50);
    signing();
}
