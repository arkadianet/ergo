//! Run with `cargo bench --locked -p ergo-wallet-service --bench scanning`.
//! WALLET_BENCH selects one row for a fresh process RSS measurement.
//! In-memory redb still commits each block. The chain builds one page at a time.
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use ergo_primitives::digest::{blake2b256, ModifierId};
use ergo_primitives::reader::VlqReader;
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::register::AdditionalRegisters;
use ergo_ser::token::{Token, TokenId};
use ergo_wallet_service::wallet::utxo_scan::{
    publish_discovery, DiscoveryCoverage, DISCOVERY_STAGING,
};
use ergo_wallet_service::{
    BlocksSinceRequest, BlocksSinceResponse, ChainBlock, ChainClient, ChainClientError, ChainInput,
    ChainOutput, ChainSnapshot, ChainTransaction, CommittedTip, ForwardBlocks, OwnedBlockTxData,
    RedbWalletStore, ScanRegister, ScanRequest, ScanningPredicate, SubmitRequest, SubmitResponse,
    TrackedPubkeyMeta, UtxoLookup, WalletApplyPayload, WalletScanMatcher, WalletService,
    WalletStore,
};
use redb::{backends::InMemoryBackend, Database, ReadableTableMetadata};

const BLOCKS: u32 = 512;
const TXS: u32 = 32;
const OUTPUTS: u16 = 4;
const RULES: u16 = 32;

fn database() -> Arc<Database> {
    Arc::new(
        Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .unwrap(),
    )
}

fn id(height: u32, tx: u32) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..4].copy_from_slice(&height.to_be_bytes());
    bytes[4..8].copy_from_slice(&tx.to_be_bytes());
    bytes
}

fn script(pk: &[u8; 33]) -> Vec<u8> {
    ergo_ser::address::build_p2pk_tree_bytes(pk).unwrap()
}

fn candidate(pk: &[u8; 33]) -> ErgoBoxCandidate {
    let tree = ergo_ser::ergo_tree::read_ergo_tree(&mut VlqReader::new(&script(pk))).unwrap();
    ErgoBoxCandidate::new(
        1_000_000,
        tree,
        1,
        vec![Token {
            token_id: TokenId::from_bytes([1; 32]),
            amount: 1,
        }],
        AdditionalRegisters::empty(),
    )
    .unwrap()
}

struct Chain {
    owned: ErgoBoxCandidate,
    other: ErgoBoxCandidate,
}

impl Chain {
    fn output(&self, height: u32, tx: u32, index: u16) -> ChainOutput {
        let candidate = if tx == 0 && index == 0 {
            &self.owned
        } else {
            &self.other
        };
        let b = ErgoBox::new(
            candidate.clone(),
            ModifierId::from_bytes(id(height, tx)),
            index,
        );
        let bytes = b.bytes().unwrap();
        ChainOutput {
            box_id: *blake2b256(&bytes).as_bytes(),
            index,
            bytes,
        }
    }

    fn block(&self, height: u32) -> ChainBlock {
        let mut transactions = Vec::new();
        let mut input = id(height, TXS);
        for tx in 0..TXS {
            let outputs: Vec<_> = (0..OUTPUTS).map(|i| self.output(height, tx, i)).collect();
            let inputs = vec![ChainInput {
                box_id: input,
                index: 0,
            }];
            input = outputs[0].box_id;
            transactions.push(ChainTransaction {
                tx_id: id(height, tx),
                inputs,
                outputs,
                bytes: None,
            });
        }
        ChainBlock {
            block_id: id(height, 0),
            height,
            parent_id: id(height - 1, 0),
            header_bytes: vec![],
            transactions,
        }
    }
}

impl ChainClient for Chain {
    fn committed_tip(&self) -> Result<CommittedTip, ChainClientError> {
        Ok(CommittedTip::new(BLOCKS, id(BLOCKS, 0)))
    }
    fn blocks_since(
        &self,
        request: BlocksSinceRequest,
    ) -> Result<BlocksSinceResponse, ChainClientError> {
        let start = request.cursor.height;
        let blocks = (start + 1..=(start + request.limit).min(BLOCKS))
            .map(|h| self.block(h))
            .collect();
        Ok(BlocksSinceResponse::Forward(ForwardBlocks {
            tip: self.committed_tip()?,
            blocks,
        }))
    }
    fn snapshot(&self) -> Result<ChainSnapshot, ChainClientError> {
        unreachable!()
    }
    fn lookup_utxo(&self, _: [u8; 32], _: CommittedTip) -> Result<UtxoLookup, ChainClientError> {
        unreachable!()
    }
    fn submit(&self, _: SubmitRequest) -> Result<SubmitResponse, ChainClientError> {
        unreachable!()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rules {
    None,
    Exact,
    Mixed,
}

fn store(pk: [u8; 33], rules: Rules) -> RedbWalletStore {
    let store = RedbWalletStore::from_standalone_db(database()).unwrap();
    let mut write = store.begin_write().unwrap();
    write
        .insert_tracked_pubkey(
            0,
            pk,
            &TrackedPubkeyMeta {
                derivation_path: vec![],
                derivation_path_label: String::new(),
                added_at_height: 0,
            },
        )
        .unwrap();
    let count = if rules == Rules::None { 0 } else { RULES };
    for i in 0..count {
        let mut tree = script(&pk);
        if !(rules == Rules::Mixed && i == 2) {
            tree[4] ^= i as u8;
        }
        let mut value = vec![0x0e, tree.len() as u8];
        value.extend(tree);
        let equals = ScanningPredicate::Equals {
            register: ScanRegister::R1,
            value,
        };
        let asset = |n| ScanningPredicate::ContainsAsset { asset_id: [n; 32] };
        let tracking_rule = match (rules, i % 4) {
            (Rules::Mixed, 1) => asset(2 + i as u8),
            (Rules::Mixed, 2) => ScanningPredicate::And {
                args: vec![asset(1), equals],
            },
            (Rules::Mixed, 3) => ScanningPredicate::Or {
                args: vec![asset(2 + i as u8), equals],
            },
            _ => equals,
        };
        let scan_id = 11 + i;
        let scan = ScanRequest {
            scan_name: i.to_string(),
            tracking_rule,
            wallet_interaction: None,
            remove_offchain: None,
        }
        .into_scan(scan_id);
        write
            .put_scan(scan_id, serde_json::to_vec(&scan).unwrap(), scan_id)
            .unwrap();
    }
    write.commit().unwrap();
    store
}

fn measure(name: &str, boxes: u32, mut run: impl FnMut() -> f64) {
    run();
    let mut samples = [0.0; 5];
    for sample in &mut samples {
        *sample = run();
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "{name},{boxes},{:.3},{:.0}",
        samples[2] * 1000.0,
        f64::from(boxes) / samples[2]
    );
}

fn main() {
    let only = std::env::var("WALLET_BENCH").ok();
    assert!(
        matches!(
            only.as_deref(),
            None | Some("scan" | "live" | "rescan" | "rescan_rules" | "rescan_mixed" | "utxo")
        ),
        "unknown WALLET_BENCH workload"
    );
    let enabled = |name: &str| only.as_deref().is_none_or(|filter| filter == name);
    let pk = ergo_wallet::miner_pubkey_for_seed(&[42; 32]).unwrap();
    let other = ergo_wallet::miner_pubkey_for_seed(&[43; 32]).unwrap();
    let chain = Arc::new(Chain {
        owned: candidate(&pk),
        other: candidate(&other),
    });
    println!("workload,boxes,median_ms,boxes_per_s");
    if enabled("scan") {
        let matcher = WalletScanMatcher::from_store(&store(pk, Rules::Exact)).unwrap();
        let registry = matcher.registry();
        let page = chain.block(1);
        let boxes: Vec<_> = page
            .transactions
            .iter()
            .flat_map(|tx| &tx.outputs)
            .map(|o| {
                ergo_wallet_service::chain::read_chain_box(&o.bytes, &o.box_id)
                    .unwrap()
                    .unwrap()
            })
            .collect();
        const REPEATS: u32 = 1024;
        measure("scan", boxes.len() as u32 * REPEATS, || {
            let start = Instant::now();
            let mut hits = 0;
            for _ in 0..REPEATS {
                for b in &boxes {
                    hits += black_box(registry.matching_scan_ids(black_box(b))).len();
                }
            }
            let elapsed = start.elapsed().as_secs_f64();
            assert_eq!(hits, REPEATS as usize);
            elapsed
        });
    }
    if enabled("live") {
        let store = Arc::new(store(pk, Rules::None));
        let service = WalletService::new(store.clone(), chain.clone());
        // Predecode the node payloads so this measures only the wallet hooks.
        let payloads: Vec<_> = (1..=BLOCKS)
            .map(|height| {
                let block = service.convert_block(chain.block(height)).unwrap();
                let payload = WalletApplyPayload {
                    tracked_p2pk_trees: [script(&pk)].into(),
                    cached_pubkeys: [(0, pk)].into(),
                    block_txs_owned: block
                        .txs
                        .into_iter()
                        .map(|tx| OwnedBlockTxData {
                            tx_id: tx.tx_id,
                            inputs: tx.inputs,
                            outputs: tx.outputs,
                        })
                        .collect(),
                    scan_matches: vec![],
                    has_registered_scans: false,
                    allow_non_contiguous_wallet: false,
                };
                (height, block.block_id, payload)
            })
            .collect();
        measure("live", BLOCKS * TXS * u32::from(OUTPUTS), || {
            let mut write = store.begin_write().unwrap();
            write.prepare_rescan(0, false).unwrap();
            write.finish_rescan(0).unwrap();
            for (height, id, _) in &payloads {
                write.record_applied_header(*height, id).unwrap();
            }
            write.commit().unwrap();
            let start = Instant::now();
            for (height, id, payload) in &payloads {
                let mut write = store.begin_write().unwrap();
                write.apply_block(*height, id, black_box(payload)).unwrap();
                write.commit().unwrap();
            }
            let elapsed = start.elapsed().as_secs_f64();
            let read = store.read().unwrap();
            assert_eq!(read.scan_cursor().unwrap().unwrap().height, BLOCKS);
            assert!(!read.scan_invalidated().unwrap());
            assert_eq!(read.all_boxes().unwrap().len(), BLOCKS as usize);
            assert!(read.unspent_boxes().unwrap().is_empty());
            assert_eq!(read.all_transactions().unwrap().len(), 2 * BLOCKS as usize);
            elapsed
        });
    }
    for (name, rules) in [
        ("rescan", Rules::None),
        ("rescan_rules", Rules::Exact),
        ("rescan_mixed", Rules::Mixed),
    ] {
        if !enabled(name) {
            continue;
        }
        let store = Arc::new(store(pk, rules));
        let service = WalletService::new(store.clone(), chain.clone());
        measure(name, BLOCKS * TXS * u32::from(OUTPUTS), || {
            let start = Instant::now();
            let report = service.rescan_full().unwrap();
            let elapsed = start.elapsed().as_secs_f64();
            assert_eq!(report.blocks_processed, BLOCKS);
            assert!(report.completed);
            let read = store.read().unwrap();
            assert_eq!(read.all_boxes().unwrap().len(), BLOCKS as usize);
            assert!(read.unspent_boxes().unwrap().is_empty());
            assert_eq!(read.all_transactions().unwrap().len(), 2 * BLOCKS as usize);
            if rules != Rules::None {
                for i in 0..RULES {
                    let hit = i == 0 || (rules == Rules::Mixed && i == 2);
                    let rows = read.scan_boxes(11 + i).unwrap();
                    assert_eq!(rows.len(), if hit { BLOCKS as usize } else { 0 });
                    assert!(rows.iter().all(|row| matches!(
                        row.status,
                        ergo_wallet_service::wallet::types::ScanBoxStatus::Spent { .. }
                    )));
                }
            }
            elapsed
        });
    }
    if enabled("utxo") {
        const STAGED: u32 = 8192;
        let db = database();
        let coverage = DiscoveryCoverage {
            version: 1,
            anchor_height: STAGED,
            anchor_header_id: hex::encode(id(STAGED, 0)),
            state_root: String::new(),
            history_complete: false,
            matched_boxes: u64::from(STAGED),
            covered_pubkeys: vec![hex::encode(pk)],
        };
        measure("utxo", STAGED, || {
            let write = db.begin_write().unwrap();
            {
                let mut table = write.open_table(DISCOVERY_STAGING).unwrap();
                for height in 1..=STAGED {
                    let output = chain.output(height, 0, 0);
                    table.insert(output.box_id, output.bytes).unwrap();
                }
            }
            write.commit().unwrap();
            let start = Instant::now();
            publish_discovery(&db, &coverage).unwrap();
            let elapsed = start.elapsed().as_secs_f64();
            let read = redb::ReadableDatabase::begin_read(db.as_ref()).unwrap();
            let boxes = read
                .open_table(ergo_wallet_service::wallet::tables::WALLET_BOXES)
                .unwrap();
            assert_eq!(boxes.len().unwrap(), u64::from(STAGED));
            assert!(read
                .open_table(DISCOVERY_STAGING)
                .unwrap()
                .is_empty()
                .unwrap());
            for height in [1, STAGED] {
                let expected = chain.output(height, 0, 0);
                assert_eq!(
                    db.read()
                        .unwrap()
                        .box_bytes(&expected.box_id)
                        .unwrap()
                        .unwrap(),
                    expected.bytes
                );
            }
            elapsed
        });
    }
}
