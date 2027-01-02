//! Run with `cargo test --locked --release -p ergo-mining --test it
//! benchmark_candidate_workloads -- --ignored --nocapture --test-threads=1`.
//! Set RAYON_NUM_THREADS for comparable block validation, MINING_SAMPLES to
//! change the sample count, and MINING_CASE to run one row in isolation.
//! The fixture uses a real committed snapshot, AVL prover and block validator.
//! The signed case uses captured mainnet P2PK spends. Synthetic families
//! use cheap sigmaProp(true) spends to isolate selection and assembly costs.

use super::*;
use ergo_mempool::{pool::Entry, types::TxSource};
use ergo_mining::candidate::{generate_candidate_with_failures_cancellable, PhaseTimings};
use ergo_mining::candidate_failures::CandidateFailures;
use ergo_mining::policy::BlockPolicy;
use ergo_mining::state_view::{CachedSnapshotView, CandidateProofCache, ProofCachingView};
use ergo_ser::input::DataInput;
use ergo_ser::transaction::{read_transaction, transaction_id, write_transaction};
use ergo_validation::{ReemissionRuleInputs, VotingSettings};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const EPOCH: u32 = 1843 * 1024;
const COUNT: usize = 512;
const SIGNED: usize = 125;
const FEE: u64 = 1_100_000;

fn spendable(index: u16, value: u64, tokens: Vec<Token>) -> ErgoBox {
    let tree = read_ergo_tree(&mut VlqReader::new(&[8, 2, 8, 0xd3])).unwrap();
    ErgoBox::new(
        ErgoBoxCandidate::new(value, tree, 0, tokens, AdditionalRegisters::empty()).unwrap(),
        ModifierId::from_bytes([0xcc; 32]),
        index,
    )
}

/// Independent roots or short families in child-first relay order. The last
/// spend reads a previously spent ancestor as a data input.
fn pool(height: u32, depth: usize, count: usize) -> (Vec<ErgoBox>, Vec<Entry>) {
    let fee = read_ergo_tree(&mut VlqReader::new(
        ergo_validation::MAINNET_FEE_PROPOSITION_BYTES,
    ))
    .unwrap();
    let mut roots = Vec::new();
    let mut entries = Vec::new();
    for family in 0..count / depth {
        let mut input = spendable(family as u16, 1_000_000_000, vec![]);
        roots.push(input.clone());
        let mut parents = vec![];
        let mut read = None;
        for level in 0..depth {
            let mut change = input.candidate.clone();
            change.value -= FEE;
            change.creation_height = height;
            let tx = Transaction {
                inputs: vec![Input {
                    box_id: input.box_id().unwrap(),
                    spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
                }],
                data_inputs: if level + 1 == depth {
                    read.map(|box_id| DataInput { box_id })
                        .into_iter()
                        .collect()
                } else {
                    vec![]
                },
                output_candidates: vec![
                    change,
                    ErgoBoxCandidate::new(
                        FEE,
                        fee.clone(),
                        height,
                        vec![],
                        AdditionalRegisters::empty(),
                    )
                    .unwrap(),
                ],
            };
            let mut writer = VlqWriter::new();
            write_transaction(&mut writer, &tx).unwrap();
            let size = writer.len() as u32;
            let id = transaction_id(&tx).unwrap();
            let outputs: Vec<_> = tx
                .output_candidates
                .into_iter()
                .enumerate()
                .map(|(i, out)| ErgoBox::new(out, id, i as u16))
                .collect();
            let ids: Vec<_> = outputs.iter().map(|b| b.box_id().unwrap()).collect();
            if level == 0 {
                read = Some(ids[0]);
            }
            input = outputs[0].clone();
            let tx_id = Digest32::from_bytes(*id.as_bytes());
            entries.push(
                Entry::new(
                    tx_id,
                    writer.result().into(),
                    vec![tx.inputs[0].box_id],
                    ids,
                    parents,
                    FEE,
                    1,
                    size,
                    12_300,
                    TxSource::Api,
                )
                .with_output_boxes(outputs),
            );
            parents = vec![tx_id];
        }
        entries[family * depth..].reverse();
    }
    (roots, entries)
}

/// Captured P2PK spends with their original witnesses, tokens and change.
/// A selected creator supplies its output in-block. Every other referenced
/// box goes in the committed state. Fixture I/O is outside the sample.
fn signed_pool() -> (Vec<ErgoBox>, Vec<Entry>) {
    #[derive(serde::Deserialize)]
    struct Capture {
        block_tx_bytes: String,
        header_bytes: String,
        parent_state_root: String,
        proof_bytes: String,
        to_lookup: Vec<String>,
        to_remove: Vec<String>,
        to_insert: Vec<Insertion>,
    }
    #[derive(serde::Deserialize)]
    struct Insertion {
        box_id: String,
        bytes: String,
    }
    fn decode<const N: usize>(value: &str) -> [u8; N] {
        hex::decode(value).unwrap().try_into().unwrap()
    }
    let mut available = std::collections::HashMap::<Digest32, (ErgoBox, bool)>::new();
    let mut roots = Vec::new();
    let mut entries = Vec::with_capacity(SIGNED);
    for height in 1_795_968..=1_796_160 {
        let file = format!(
            "{}/../test-vectors/mode5/ad_proofs_replay/{height}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let capture: Capture = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        let bytes = hex::decode(capture.block_tx_bytes).unwrap();
        let block =
            ergo_ser::block_transactions::read_block_transactions(&mut VlqReader::new(&bytes))
                .unwrap();
        let header_bytes = hex::decode(capture.header_bytes).unwrap();
        let header = ergo_ser::header::read_header(&mut VlqReader::new(&header_bytes)).unwrap();
        let modifier_id = compute_section_id(
            ergo_ser::modifier_id::TYPE_AD_PROOFS,
            block.header_id.as_bytes(),
            header.ad_proofs_root.as_bytes(),
        );
        let (_, inputs) = ergo_state::DigestProofVerifier::apply_block_resolving_boxes(
            modifier_id,
            &hex::decode(capture.proof_bytes).unwrap(),
            &header,
            &decode(&capture.parent_state_root),
            &capture
                .to_lookup
                .iter()
                .map(|id| decode(id))
                .collect::<Vec<_>>(),
            &capture
                .to_remove
                .iter()
                .map(|id| (decode(id), ()))
                .collect(),
            &capture
                .to_insert
                .iter()
                .map(|ins| (decode(&ins.box_id), hex::decode(&ins.bytes).unwrap()))
                .collect(),
        )
        .unwrap();
        for (id, bytes) in inputs {
            let b = ergo_validation::read_state_box(&bytes).unwrap();
            if b.candidate.ergo_tree_bytes().starts_with(&[0, 8, 0xcd]) {
                available
                    .entry(Digest32::from_bytes(id))
                    .or_insert((b, false));
            }
        }
        for tx in block.transactions {
            let id = transaction_id(&tx).unwrap();
            let fee: u64 = tx
                .output_candidates
                .iter()
                .filter(|out| {
                    out.ergo_tree_bytes() == ergo_validation::MAINNET_FEE_PROPOSITION_BYTES
                })
                .map(|out| out.value)
                .sum();
            let include = fee > 0
                && tx.data_inputs.is_empty()
                && tx.inputs.iter().all(|i| {
                    !i.spending_proof.proof.is_empty() && available.contains_key(&i.box_id)
                });
            let mut writer = VlqWriter::new();
            if include {
                write_transaction(&mut writer, &tx).unwrap();
            }
            let mut parents = Vec::new();
            for input in &tx.inputs {
                if let Some((b, parent)) = available.remove(&input.box_id) {
                    if include {
                        if parent {
                            parents.push(Digest32::from_bytes(*b.transaction_id.as_bytes()));
                        } else {
                            roots.push(b);
                        }
                    }
                }
            }
            let mut outputs = Vec::new();
            let mut ids = Vec::new();
            for (index, candidate) in tx.output_candidates.into_iter().enumerate() {
                let b = ErgoBox::new(candidate, id, index as u16);
                let box_id = b.box_id().unwrap();
                if b.candidate.ergo_tree_bytes().starts_with(&[0, 8, 0xcd]) {
                    available.insert(box_id, (b.clone(), include));
                }
                if include {
                    ids.push(box_id);
                    outputs.push(b);
                }
            }
            if include {
                let size = writer.len() as u32;
                entries.push(
                    Entry::new(
                        Digest32::from_bytes(*id.as_bytes()),
                        writer.result().into(),
                        tx.inputs.iter().map(|i| i.box_id).collect(),
                        ids,
                        parents,
                        fee,
                        1,
                        size,
                        15_000,
                        TxSource::Api,
                    )
                    .with_output_boxes(outputs),
                );
                if entries.len() == SIGNED {
                    return (roots, entries);
                }
            }
        }
    }
    panic!("only {} complete signed transactions", entries.len());
}

fn rent_boxes() -> Vec<ErgoBox> {
    (0..384)
        .map(|i| {
            // Recreated boxes and full consumption, including merged token IDs
            // and distinct payouts after height 1,885,000.
            let tokens = if i % 3 == 0 {
                vec![Token {
                    token_id: Digest32::from_bytes([(i % 29) as u8; 32]),
                    amount: 1,
                }]
            } else {
                vec![]
            };
            spendable(
                1000 + i,
                if i % 2 == 0 { 1_000_000_000 } else { 5_000_000 },
                tokens,
            )
        })
        .collect()
}

#[derive(Clone, Copy)]
struct Workload {
    name: &'static str,
    depth: usize,
    rent: bool,
    epoch: bool,
    requested: usize,
}

impl Workload {
    // Measured with the unmodified builder at 5947be58b. The parent
    // timestamp fixes the header timestamp for deterministic work hashes.
    // These are pooled count, claims, cost, section bytes and work message.
    fn expected(self) -> (u32, usize, u64, u64, &'static str) {
        match self.name {
            "minimal" => (
                0,
                0,
                13_266,
                461,
                "053b849ca84c58a5834279062bb320aaaae42ee39ae81423fb28449c66b603ca",
            ),
            "tip" => (
                512,
                0,
                7_347_014,
                102_419,
                "d6fae6947ae77728d9750a14cc7efccb0728c0661b3e8df0768722a161c18d0d",
            ),
            "signed" => (
                381,
                0,
                6_843_134,
                150_474,
                "276cd3c56d95882d01ca3c541a3b257c9207f392d89d63e6149a663ca958dd74",
            ),
            "refresh" | "update" => (
                512,
                0,
                7_359_814,
                106_515,
                "7fde2b0326a63814199c93d71ba59bc20217d72d62a49227682060f76eed08bc",
            ),
            "saturated" => (
                521,
                0,
                7_488_750,
                108_370,
                "fa7e010b0493759846e0cc8d73b067384926e860f465e6605d8a193e49fb6372",
            ),
            "size" => (
                386,
                0,
                5_554_310,
                80_417,
                "cafc4b526f100d715cdf4b5bf58b563537e2f86513ff06d827e5caf9c5d79e35",
            ),
            "rent" => (
                473,
                303,
                7_486_308,
                119_752,
                "e5feec876dfd41158793e633818f2c492655f35072f8cde81ca478fea18cd3b2",
            ),
            "epoch" => (
                471,
                214,
                7_491_114,
                116_656,
                "60b5ecdce2dff97630678e0c3bf9bad11f9ecf520f4eb7a891b705dad847654d",
            ),
            _ => unreachable!(),
        }
    }

    fn run(self, samples: usize) {
        let mut regime = Regime::mainnet_post_eip27();
        regime.parent_height = EPOCH + if self.epoch { 1023 } else { 13 };
        let spec = ergo_chain_spec::ChainSpec::mainnet();
        let rules = ReemissionRuleInputs::from_chain_spec(&spec, true).unwrap();
        let signed = self.name == "signed";
        let (mut inputs, mut entries) = pool(
            regime.candidate_height(),
            self.depth,
            match self.name {
                "signed" => 256,
                "saturated" => 2_048,
                _ => COUNT,
            },
        );
        if signed {
            let (more_inputs, signed_entries) = signed_pool();
            inputs.extend(more_inputs);
            entries.extend(signed_entries);
        }
        let all_fees: u64 = entries.iter().map(|entry| entry.fee).sum();
        let rent = if self.rent { rent_boxes() } else { vec![] };
        inputs.extend_from_slice(&rent);
        let mut voted = ergo_validation::scala_launch();
        voted.epoch_start_height = EPOCH;
        voted.max_block_cost = 8_000_000;
        if self.name == "size" {
            voted.max_block_size = 100_000;
        }
        voted.block_version = 4;
        voted.subblocks_per_block = Some(1);
        voted.activated_update.rules_to_disable = vec![215, 409];
        let (_dir, store, _) = synced_store_with_history(
            &regime,
            &inputs,
            ergo_validation::scala_launch(),
            Some(voted),
            |tip| pack_interlinks(&[ModifierId::from_bytes(*tip)]),
        );
        let snapshot = store.committed_snapshot().unwrap().unwrap();
        let requested: Vec<_> = entries
            .chunks_exact(self.depth)
            .flat_map(|family| family.iter().rev())
            .take(self.requested)
            .map(|e| read_transaction(&mut VlqReader::new(&e.bytes)).unwrap())
            .collect();
        let mut changed = entries.clone();
        changed.rotate_left(self.depth);
        let pools = [
            MempoolReadSnapshot::from_entries(entries),
            MempoolReadSnapshot::from_entries(changed),
        ];
        let policy = BlockPolicy {
            // Force a measured shrink of the mixed rent claim.
            rent_max_cost_basis_points: 1_500,
            ..Default::default()
        };
        let votes = BTreeMap::from([(3, 1_000_000)]);
        let mut base = None;
        let mut cache = CandidateProofCache::default();
        let mut failures = CandidateFailures::default();
        let mut times = Vec::with_capacity(samples);
        let mut messages = [None; 2];
        let mut summary = None;
        let minimal = self.name == "minimal";
        let (pooled, claims, cost, size, msg) = self.expected();
        let expected_messages = [
            hex::decode(msg).unwrap(),
            hex::decode("4d92a1f1487f4d11c0ddfddcbee7a41be6a6f1879529cc271bc873f05333fcb9")
                .unwrap(),
        ];
        let custom_fields = [([0xae, 0], vec![1; 33])];
        let chain = DifficultyParams::mainnet();
        let voting = VotingSettings::mainnet();
        for pass in 0..samples + 3 {
            let variant = if self.name == "update" { pass % 2 } else { 0 };
            let cold = self.name == "tip" || minimal;
            if cold {
                base = None;
                cache = CandidateProofCache::default();
                failures = CandidateFailures::default();
            }
            let view = CachedSnapshotView::new(&snapshot, &mut base);
            let cached = ProofCachingView::new(&view, snapshot.state_root(), &mut cache);
            let mut suspects = Vec::new();
            let start = Instant::now();
            let (candidate, work, timings) = generate_candidate_with_failures_cancellable(
                &cached,
                ergo_chain_spec::Network::Mainnet,
                if minimal {
                    BuildMode::Minimal
                } else {
                    BuildMode::Full
                },
                &pools[variant],
                &requested,
                &MINER_PK,
                &spec.monetary,
                regime.reemission.as_ref(),
                Some(&rules),
                &chain,
                &rent,
                &votes,
                &voting,
                &custom_fields,
                &mut suspects,
                &[],
                &policy,
                0,
                0,
                Some(&mut failures),
                &|| false,
            )
            .unwrap()
            .expect("nonempty candidate");
            let elapsed = start.elapsed();
            if pass >= 3 {
                times.push((elapsed, timings));
            }
            assert_eq!(
                cached.cache_hit(),
                Some(!cold && self.name != "update" && pass > 0)
            );
            assert!(suspects.is_empty());
            assert_eq!(candidate.observation.transactions[0].category, "emission");
            let selected = work.metrics.selected_transaction_count as usize;
            let users = selected + self.requested;
            assert_eq!(work.metrics.selected_transaction_count, pooled);
            assert_eq!(work.metrics.validation_cost, cost);
            assert_eq!(work.metrics.transactions_size_bytes, size);
            assert_eq!(work.msg.as_slice(), expected_messages[variant]);
            assert!(cost < work.metrics.max_block_cost - 500_000);
            assert!(size <= work.metrics.max_block_size_bytes);
            assert_eq!(
                work.metrics.fees_nano_erg,
                if signed { all_fees } else { users as u64 * FEE }
            );
            assert_eq!(
                work.proof.as_ref().map_or(0, |p| p.tx_proofs.len()),
                self.requested
            );
            assert_eq!(work.msg, *messages[variant].get_or_insert(work.msg));
            if pass == 0 {
                assert_candidate_metrics(
                    &candidate,
                    &work,
                    selected as u32,
                    work.metrics.fees_nano_erg,
                );
                assert_eq!(
                    candidate.extension_fields.iter().any(|(k, _)| k[0] == 0),
                    self.epoch
                );
                assert_eq!(
                    candidate.extension_fields.iter().any(|(k, _)| k[0] == 2),
                    self.epoch
                );
                let claimed = candidate
                    .observation
                    .transactions
                    .iter()
                    .find(|tx| tx.category == "rent")
                    .map_or(0, |tx| tx.resolved_inputs.len());
                assert_eq!(claimed, claims);
                if self.requested != 0 {
                    let expected = ergo_mining::candidate_proof::upcoming_transactions_proof(
                        &candidate.header,
                        &candidate.transactions,
                        &requested,
                    )
                    .unwrap();
                    assert_eq!(work.proof, expected);
                }
                summary = Some((work.metrics, claimed));
            }
        }
        report(self.name, &times, summary.unwrap(), messages);
    }
}

fn report(
    name: &str,
    samples: &[(Duration, PhaseTimings)],
    (metrics, claimed): (ergo_mining::work_message::CandidateMetrics, usize),
    messages: [Option<[u8; 32]>; 2],
) {
    if std::env::var_os("MINING_RAW").is_some() {
        for (elapsed, t) in samples {
            println!(
                "sample_us {name} {} {} {} {} {} {} {} {}",
                elapsed.as_micros(),
                t.setup.as_micros(),
                t.emission.as_micros(),
                t.rent.as_micros(),
                t.select.as_micros(),
                t.dryrun.as_micros(),
                t.roots.as_micros(),
                t.assembly.as_micros()
            );
        }
    }
    let percentile = |value: fn(&(Duration, PhaseTimings)) -> Duration, p: usize| {
        let mut durations: Vec<_> = samples.iter().map(value).collect();
        durations.sort_unstable();
        durations[(samples.len() * p).div_ceil(100) - 1].as_secs_f64() * 1_000.0
    };
    println!("case={name} n={} median_ms={:.3} p95_ms={:.3} setup_ms={:.3} rent_ms={:.3} select_ms={:.3} dryrun_ms={:.3} roots_ms={:.3} assembly_ms={:.3} selected={} claimed={claimed} cost={} bytes={} msg={} second={}",
        samples.len(), percentile(|t| t.0, 50), percentile(|t| t.0, 95),
        percentile(|t| t.1.setup, 50), percentile(|t| t.1.rent, 50), percentile(|t| t.1.select, 50),
        percentile(|t| t.1.dryrun, 50), percentile(|t| t.1.roots, 50), percentile(|t| t.1.assembly, 50),
        metrics.selected_transaction_count, metrics.validation_cost, metrics.transactions_size_bytes,
        hex::encode(messages[0].unwrap()), messages[1].map(hex::encode).unwrap_or_default());
}

// Keep the large chain and rent parity check in ordinary CI as well.
#[test]
fn full_candidate_with_chains_and_bounded_rent_matches_baseline() {
    Workload {
        name: "rent",
        depth: 4,
        rent: true,
        epoch: false,
        requested: 0,
    }
    .run(1);
}

#[test]
#[ignore = "release candidate generation benchmark"]
fn benchmark_candidate_workloads() {
    let samples: usize = std::env::var("MINING_SAMPLES").map_or(31, |n| n.parse().unwrap());
    assert!(samples > 0);
    let filter = std::env::var("MINING_CASE").ok();
    let independent = Workload {
        name: "tip",
        depth: 1,
        rent: false,
        epoch: false,
        requested: 0,
    };
    let chains = Workload {
        name: "refresh",
        depth: 4,
        ..independent
    };
    let mut ran = false;
    for case in [
        Workload {
            name: "minimal",
            ..independent
        },
        independent,
        Workload {
            name: "signed",
            ..chains
        },
        Workload {
            name: "update",
            ..chains
        },
        chains,
        Workload {
            name: "saturated",
            ..chains
        },
        Workload {
            name: "size",
            ..chains
        },
        Workload {
            name: "rent",
            rent: true,
            ..chains
        },
        Workload {
            name: "epoch",
            rent: true,
            epoch: true,
            requested: 16,
            ..chains
        },
    ] {
        if filter.as_ref().is_none_or(|f| f == case.name) {
            case.run(samples);
            ran = true;
        }
    }
    assert!(ran, "unknown MINING_CASE");
}
