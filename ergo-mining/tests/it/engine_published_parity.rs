//! Off-loop candidate engine seam test: the engine's contract is *relocation
//! equivalence* — building a candidate off the committed redb snapshot must
//! produce exactly the block the on-loop live-store build would have, and the
//! published cache must serve it with correct CAS / synced gating.
//!
//! Scope: this is a **self-consistency** proof between the two views of the
//! same builder, not an external-oracle consensus-validity check. The
//! candidate's mainnet validity is covered elsewhere — the emission tx against
//! captured mainnet vectors (`reemission`/`coinbase` tests), the difficulty
//! retarget against its own vectors, and the AVL dry-run `(state_root,
//! ADProofs)` against the live tree (`ergo-state` `committed_snapshot_parity`).
//! What is unique to the engine, and pinned here, is that relocating the build
//! off the action loop changes nothing about the produced block.
//!
//! Two properties are pinned, both against a synthetic-but-internally-
//! consistent chain built on a real `StateStore`:
//!
//! 1. **Off-loop == on-loop parity**: `generate_candidate` run against the
//!    live `StateStore` view and against the `CommittedSnapshot` view of the
//!    same committed tip produce byte-identical `(Candidate, WorkMessage)`.
//!    This is the headline guarantee the engine relies on — the off-loop
//!    snapshot build is the same block the on-loop build would have produced.
//!
//! 2. **Published path**: `engine::build_and_publish` against that store
//!    returns `BuildOutcome::Published`, and the work it caches is served back
//!    through `MiningHandle::cached_work_if_synced` matching the on-loop oracle.
//!    A follow-up build whose live tip has moved off the built parent is
//!    dropped (`BuildOutcome::DroppedStale`), proving the publish CAS.
//!
//! The chain is constructed so every read `generate_candidate` performs against
//! the parent tip resolves: a trivially-spendable emission box seeded into the
//! genesis UTXO set, a parent header carrying that box in its
//! BlockTransactions section, a parent Extension section with a valid
//! interlinks vector, and ten chained + indexed headers so the last-10 window
//! and the `synced(tip)` gate both hold. The candidate height is chosen on the
//! difficulty non-recalc path (parent reuses its own `n_bits`) and away from
//! any epoch / hard-fork boundary, so difficulty retarget needs only the
//! parent header.
//!
//! Both EIP-27 regimes are exercised via the `Regime` abstraction:
//! - **pre-EIP-27** (`reemission = None`, candidate height 15): the
//!   non-EIP-27 / public-testnet emission path (`build_pre_eip27_emission_tx`).
//! - **mainnet / post-EIP-27** (`reemission = Some(mainnet)`, candidate height
//!   777_300 — above the 777_217 activation, clear of epoch boundaries): the
//!   deployed mainnet path (`build_post_eip27_emission_tx`), where the seeded
//!   emission box carries the EIP-27 NFT + reemission stash and each block
//!   deducts the per-block reemission share to the miner. The post-activation
//!   chain is seeded directly at height 777_290..=777_299 (no sequential-height
//!   check in `apply_block_unchecked`), so no 777k-block replay is needed.

use ergo_crypto::difficulty::DifficultyParams;
use ergo_mempool::MempoolReadSnapshot;
use ergo_mining::candidate::{generate_candidate, BuildMode, Candidate};
use ergo_mining::emission_rules::MonetarySettings;
use ergo_mining::engine::{build_and_publish, BestTip, BuildIntent, BuildOutcome, BuildReason};
use ergo_mining::error::MiningError;
use ergo_mining::handle::MiningHandle;
use ergo_mining::reemission::ReemissionSettings;
use ergo_mining::work_message::WorkMessage;
use ergo_primitives::digest::{ADDigest, Digest32, ModifierId};
use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::autolykos::AutolykosSolution;
use ergo_ser::block_transactions::{write_block_transactions_with_version, BlockTransactions};
use ergo_ser::ergo_box::{write_ergo_box, ErgoBox, ErgoBoxCandidate};
use ergo_ser::ergo_tree::read_ergo_tree;
use ergo_ser::header::{serialize_header, Header};
use ergo_ser::input::{ContextExtension, Input, SpendingProof};
use ergo_ser::modifier_id::{compute_section_id, TYPE_BLOCK_TRANSACTIONS, TYPE_EXTENSION};
use ergo_ser::register::AdditionalRegisters;
use ergo_ser::token::Token;
use ergo_ser::transaction::Transaction;
use ergo_state::store::StateStore;
use ergo_validation::popow::algos::pack_interlinks;
use num_bigint::BigUint;
use std::sync::Arc;

mod candidate_workloads;

// ----- helpers -----

const MINER_PK: [u8; 33] = [0x02u8; 33];

/// Parent (tip) height. The candidate is built for `PARENT_HEIGHT + 1`.
/// 14 keeps the candidate at height 15: ≥10 (last-10 window holds), not a
/// multiple of 1024 (non-epoch), parent height 14 not a multiple of the 1024
/// epoch length (difficulty non-recalc → reuse parent `n_bits`), and far below
/// the v2 (417_792) / EIP-37 (844_673) mainnet boundaries.
const PARENT_HEIGHT: u32 = 14;

/// Parent (tip) height for the mainnet / post-EIP-27 regime. The candidate is
/// built for `EIP27_PARENT_HEIGHT + 1 = 777_300`, which is:
/// - above the EIP-27 activation height (777_217), so `generate_candidate`
///   takes the `build_post_eip27_emission_tx` branch;
/// - clear of the surrounding 1024-block epoch boundaries (777_216 and
///   778_240), so `is_epoch_boundary_mainnet` does not reject it;
/// - a non-recalc difficulty height (parent 777_299 is not a 1024-multiple),
///   so `next_n_bits` reuses the parent's `n_bits` from the single parent
///   header alone — same reasoning as `PARENT_HEIGHT`;
/// - below the EIP-37 boundary (844_673), so the 1024-block epoch length holds.
const EIP27_PARENT_HEIGHT: u32 = 777_299;

/// A compact-bits value that round-trips through decode→encode unchanged, so
/// the non-recalc difficulty path reproduces it verbatim as the candidate's
/// `n_bits`. Matches the value the `ergo-state` snapshot parity harness uses.
const N_BITS: u32 = 16_842_752;

/// Parent header timestamp, deliberately far in the future (≈ year 2100). The
/// candidate timestamp is `max(now_ms, parent.timestamp + 1)`; with a parent
/// timestamp this far ahead, the clamped-monotonic branch wins, so both the
/// on-loop and off-loop builds compute the IDENTICAL deterministic timestamp
/// (`parent.timestamp + 1`) instead of two different wall-clock reads. Without
/// this, the two builds run microseconds apart and their headers — hence
/// `work.msg` — would differ on the timestamp field alone.
///
/// This loses no seam coverage: the timestamp is view-INDEPENDENT (pure
/// wall-clock + the parent header timestamp, which both views read identically),
/// so the off-loop and on-loop builds can only ever differ on it by wall-clock
/// skew, never by which view produced it. Pinning it removes a spurious flake,
/// not a real divergence the parity assertion would otherwise catch.
const PARENT_TIMESTAMP: u64 = 4_100_000_000_000;

/// Emission box value: comfortably above both the per-block miner reward at a
/// fixed-rate-window height (67.5 ERG) and the structural min-value floor.
/// Also above the post-EIP-27 miner reward at h=777_300 (63 ERG), so the same
/// value seeds both regimes' emission boxes without underflow.
const EMISSION_BOX_VALUE: u64 = 73_000_000_000_000;

/// Reemission stash seeded into the post-EIP-27 emission box. The mainnet
/// fixture at h=777_217 carries 19_999_988_000_000_000 reemission tokens; any
/// amount comfortably above the 12-ERG per-block charge
/// (`reemission_for_height` at h=777_300) works, so we reuse the fixture's.
const EIP27_REEMISSION_STASH: u64 = 19_999_988_000_000_000;

/// Mining regime: which EIP-27 settings the build runs under, what parent
/// height the synthetic chain tips at, and which tokens the seeded emission
/// box carries. The two constructors mirror the deployed paths:
/// - `pre_eip27`: `reemission = None`, no emission-box tokens — the
///   non-EIP-27 / public-testnet path (`build_pre_eip27_emission_tx`).
/// - `mainnet_post_eip27`: `reemission = Some(mainnet)`, emission box carries
///   the NFT + reemission stash, parent above activation — the deployed
///   mainnet path (`build_post_eip27_emission_tx`).
struct Regime {
    parent_height: u32,
    reemission: Option<ReemissionSettings>,
    /// Tokens on the seeded emission box (`tx[0].output[0]` of the parent
    /// block). Empty for the pre-EIP-27 regime; `[NFT, reemission stash]` for
    /// post-EIP-27 (the 2-entry shape `build_post_eip27_emission_tx` requires).
    emission_tokens: Vec<Token>,
}

impl Regime {
    fn pre_eip27() -> Self {
        Self {
            parent_height: PARENT_HEIGHT,
            reemission: None,
            emission_tokens: Vec::new(),
        }
    }

    fn mainnet_post_eip27() -> Self {
        let reem = ReemissionSettings::mainnet();
        // NFT (amount 1) at index 0, reemission stash at index 1 — the
        // mainnet emission-box token layout (777_217 fixture output[0]).
        let emission_tokens = vec![
            Token {
                token_id: reem.emission_nft_id,
                amount: 1,
            },
            Token {
                token_id: reem.reemission_token_id,
                amount: EIP27_REEMISSION_STASH,
            },
        ];
        Self {
            parent_height: EIP27_PARENT_HEIGHT,
            reemission: Some(reem),
            emission_tokens,
        }
    }

    fn candidate_height(&self) -> u32 {
        self.parent_height + 1
    }
}

/// The emission tx that the parent block "applied": one input (the genesis
/// emission box id) and `output[0]` = the emission box the candidate will consume.
/// A second output keeps the shape close to a real coinbase but only
/// `output[0]` matters for emission-box discovery. `output[0]` carries the
/// regime's emission tokens (none pre-EIP-27; NFT + reemission stash for
/// post-EIP-27), so the candidate's post-activation emission tx finds the
/// 2-token box `build_post_eip27_emission_tx` requires.
fn parent_emission_tx(regime: &Regime) -> Transaction {
    let genesis: serde_json::Value = serde_json::from_str(
        ergo_chain_spec::GenesisParams::mainnet()
            .boxes_json
            .unwrap(),
    )
    .unwrap();
    let tree_bytes = hex::decode(genesis[0]["ergoTree"].as_str().unwrap()).unwrap();
    let tree = read_ergo_tree(&mut VlqReader::new(&tree_bytes)).unwrap();
    let input = Input {
        box_id: Digest32::from_bytes(
            hex::decode(genesis[0]["boxId"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ),
        spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty()).unwrap(),
    };
    let emission_out = ErgoBoxCandidate::from_trusted_raw_parts(
        EMISSION_BOX_VALUE,
        tree.clone(),
        tree_bytes.clone(),
        regime.parent_height,
        regime.emission_tokens.clone(),
        AdditionalRegisters::empty(),
        vec![0x00],
    );
    let miner_out = ErgoBoxCandidate::from_trusted_raw_parts(
        65_000_000_000,
        tree,
        tree_bytes,
        regime.parent_height,
        Vec::new(),
        AdditionalRegisters::empty(),
        vec![0x00],
    );
    Transaction {
        inputs: vec![input],
        data_inputs: Vec::new(),
        output_candidates: vec![emission_out, miner_out],
    }
}

/// Recover the emission box (`tx[0].output[0]`) exactly as
/// `lookup_emission_box_from_parent` reconstructs it: candidate +
/// `transaction_id = blake2b256(bytes_to_sign(tx))` + index 0.
fn emission_box_from(tx: &Transaction) -> ErgoBox {
    let bts = ergo_ser::transaction::bytes_to_sign(tx).expect("bytes_to_sign");
    let tx_id: ModifierId = ergo_primitives::digest::blake2b256(&bts).into();
    ErgoBox {
        candidate: tx.output_candidates[0].clone(),
        transaction_id: tx_id,
        index: 0,
    }
}

/// Header for `height`, chained to `parent_id`, carrying the supplied
/// committed `state_root` and the (caller-chosen) section digests used as
/// section-id key material.
fn header(
    height: u32,
    parent_id: ModifierId,
    state_root: ADDigest,
    transactions_root: Digest32,
    extension_root: Digest32,
) -> Header {
    Header {
        version: 2,
        parent_id,
        ad_proofs_root: Digest32::from_bytes([0u8; 32]),
        transactions_root,
        state_root,
        timestamp: PARENT_TIMESTAMP + height as u64,
        extension_root,
        n_bits: N_BITS,
        height,
        votes: [0u8; 3],
        unparsed_bytes: Vec::new(),
        solution: AutolykosSolution::V2 {
            pk: ergo_primitives::group_element::GroupElement::from(MINER_PK),
            nonce: [0u8; 8],
        },
    }
}

/// Serialize the parent's Extension section in the canonical Scala wire shape
/// `read_parent_extension_bytes` / `unpack_interlinks_from_extension` read —
/// the exact bytes `ergo_ser::extension::write_extension` emits and that
/// `store_mined_sections` / peer ingest persist (`[32-byte header_id][u16
/// n_fields]` then per field `[2-byte key][u8 val_len][val]`). The interlinks
/// keys come from `pack_interlinks`, which are exactly 2 bytes.
fn extension_section_bytes(header_id: &[u8; 32], fields: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    use ergo_ser::extension::{write_extension, Extension, ExtensionField};
    let ext = Extension {
        header_id: ModifierId::from_bytes(*header_id),
        fields: fields
            .iter()
            .map(|(k, v)| ExtensionField {
                key: <[u8; 2]>::try_from(k.as_slice()).expect("interlinks key is 2 bytes"),
                value: v.clone(),
            })
            .collect(),
    };
    let mut w = VlqWriter::new();
    write_extension(&mut w, &ext).expect("write extension");
    w.result()
}

/// A fully-wired store synced to `regime.parent_height`, returning the temp
/// dir guard, the store, and the tip (parent) header id.
///
/// Construction:
/// 1. Seed genesis with the regime's emission box keyed by its real `box_id`
///    so the candidate's input resolves against the committed UTXO set.
/// 2. Apply the ten heights `(parent_height - 9)..=parent_height` with empty
///    change-sets (the emission box stays in the set, committed root
///    unchanged), chaining + indexing the headers so the last-10 window and
///    `synced(tip)` hold. `apply_block_unchecked` sets `self.height = height`
///    directly with no `height == prev + 1` check, so the chain can be seeded
///    at an arbitrary base height (here 777_290) without applying 777k blocks.
/// 3. Store the parent's BlockTransactions section (carrying the emission tx)
///    and Extension section (a one-entry interlinks vector) under the
///    section-ids derived from the parent header's roots.
fn synced_store(regime: &Regime) -> (tempfile::TempDir, StateStore, [u8; 32]) {
    // Default parent extension: a single-entry interlinks vector (the
    // genesis-style `[parent_id]` set), built once the tip id is known.
    synced_store_with_parent_interlinks(regime, |tip| {
        pack_interlinks(&[ModifierId::from_bytes(*tip)])
    })
}

/// `synced_store` parameterized by the parent extension's interlinks fields.
/// `interlinks_fields(tip)` is given the parent (tip) header id and returns the
/// canonical-wire `(key, value)` pairs to seed into the parent Extension
/// section. The default `synced_store` seeds a one-entry interlinks vector; the
/// guard test seeds an empty one (no `0x01`-prefixed fields) to drive the
/// non-genesis-parent-without-interlinks path.
fn synced_store_with_parent_interlinks(
    regime: &Regime,
    interlinks_fields: impl Fn(&[u8; 32]) -> Vec<(Vec<u8>, Vec<u8>)>,
) -> (tempfile::TempDir, StateStore, [u8; 32]) {
    synced_store_with_inputs(regime, &[], interlinks_fields)
}

fn synced_store_with_inputs(
    regime: &Regime,
    extra_boxes: &[ErgoBox],
    interlinks_fields: impl Fn(&[u8; 32]) -> Vec<(Vec<u8>, Vec<u8>)>,
) -> (tempfile::TempDir, StateStore, [u8; 32]) {
    synced_store_with_launch(
        regime,
        extra_boxes,
        ergo_validation::scala_launch(),
        interlinks_fields,
    )
}

/// `synced_store_with_inputs` under explicit launch parameters, which stay
/// active at the parent height (the window has no epoch boundary).
fn synced_store_with_launch(
    regime: &Regime,
    extra_boxes: &[ErgoBox],
    launch: ergo_validation::ActiveProtocolParameters,
    interlinks_fields: impl Fn(&[u8; 32]) -> Vec<(Vec<u8>, Vec<u8>)>,
) -> (tempfile::TempDir, StateStore, [u8; 32]) {
    synced_store_with_history(regime, extra_boxes, launch, None, interlinks_fields)
}

/// Optionally seed a complete voting history from an explicit epoch row.
fn synced_store_with_history(
    regime: &Regime,
    extra_boxes: &[ErgoBox],
    launch: ergo_validation::ActiveProtocolParameters,
    voted: Option<ergo_validation::ActiveProtocolParameters>,
    interlinks_fields: impl Fn(&[u8; 32]) -> Vec<(Vec<u8>, Vec<u8>)>,
) -> (tempfile::TempDir, StateStore, [u8; 32]) {
    let dir = tempfile::tempdir().unwrap();
    let mut store =
        StateStore::open_with_launch_params(dir.path().join("state.redb").as_path(), launch)
            .unwrap();

    let mut em_tx = parent_emission_tx(regime);
    if voted.is_some() {
        // Exercise the emission branch of rule 123 (> 100,000 ERG).
        em_tx.output_candidates[0].value = 730_000_000_000_000;
    }
    let em_box = emission_box_from(&em_tx);
    let em_box_id = *em_box.box_id().expect("emission box id").as_bytes();
    let em_box_bytes = write_box_bytes(&em_box);

    let mut genesis_boxes = vec![(em_box_id, em_box_bytes)];
    genesis_boxes.extend(
        extra_boxes
            .iter()
            .map(|b| (*b.box_id().unwrap().as_bytes(), write_box_bytes(b))),
    );
    store.initialize_genesis(&genesis_boxes).unwrap();
    let committed_root = store.root_digest();

    // Parent header's roots are chosen freely (they only key the stored
    // sections); use distinct, non-zero digests so the two section-ids differ.
    let parent_tx_root = Digest32::from_bytes([0x77u8; 32]);
    let parent_ext_root = Digest32::from_bytes([0x55u8; 32]);

    let parent_height = regime.parent_height;
    let base_height = voted
        .as_ref()
        .map_or(parent_height - 9, |p| p.epoch_start_height);
    let mut parent_id: ModifierId = Digest32::from_bytes([0u8; 32]).into();
    let mut tip = [0u8; 32];
    for h in base_height..=parent_height {
        // Only the parent (top) header needs real section roots; the earlier
        // window headers just need to chain + index, so zeroed roots are fine.
        let mut hdr = if h == parent_height {
            header(
                h,
                parent_id,
                committed_root,
                parent_tx_root,
                parent_ext_root,
            )
        } else {
            header(
                h,
                parent_id,
                committed_root,
                Digest32::from_bytes([0u8; 32]),
                Digest32::from_bytes([0u8; 32]),
            )
        };
        if let Some(params) = &voted {
            hdr.version = params.block_version;
            hdr.votes = [3, 0, 0]; // approve a size increase next epoch
        }
        let (bytes, id) = serialize_header(&hdr).expect("serialize header");
        let id_bytes: [u8; 32] = *id.as_bytes();
        store.store_header(&id_bytes, &bytes).expect("store_header");
        if h == base_height {
            // Seed the best-header chain index for the window's base height
            // before applying it. The first `apply_block_unchecked` rewrites
            // HEADER_CHAIN_INDEX from the new tip down via HEADER_META parent
            // links; with the chain seeded at an arbitrary base (777_290) the
            // synthesized HEADER_META below the tip has a zero parent_id, so
            // without this seed the rewrite walk runs off the bottom and trips
            // `rewrite_best_chain_into_index: row missing during walk`. A
            // pre-seeded entry at the base makes the walk terminate on the
            // `already_matches` fork-point at `base_height` instead.
            store
                .test_force_put_header_chain_index(h, &id_bytes)
                .expect("seed header chain index at base height");
        }
        store
            .apply_block_unchecked_for_test_with_voted_params(
                h,
                &id_bytes,
                &committed_root,
                &[],
                voted
                    .as_ref()
                    .filter(|p| h == p.epoch_start_height)
                    .cloned(),
            )
            .expect("apply empty block");
        parent_id = id;
        tip = id_bytes;
    }

    // Parent BlockTransactions section (emission tx at index 0).
    let bt = BlockTransactions {
        header_id: ModifierId::from_bytes(tip),
        transactions: vec![em_tx],
    };
    let mut w = VlqWriter::new();
    write_block_transactions_with_version(&mut w, &bt, 2).expect("write block txs");
    let bt_section_id =
        compute_section_id(TYPE_BLOCK_TRANSACTIONS, &tip, parent_tx_root.as_bytes());
    store
        .store_block_section_typed(&bt_section_id, &w.result(), TYPE_BLOCK_TRANSACTIONS)
        .expect("store block-transactions section");

    // Parent Extension section, seeded with the caller-supplied interlinks
    // fields. The default `synced_store` seeds a single-entry interlinks vector
    // (non-empty so `update_interlinks` never hits its empty-vector assertion,
    // well-formed so `unpack_interlinks` accepts it); the guard test seeds an
    // empty set to exercise the non-genesis-parent-without-interlinks path.
    let interlinks = interlinks_fields(&tip);
    let ext_bytes = extension_section_bytes(&tip, &interlinks);
    let ext_section_id = compute_section_id(TYPE_EXTENSION, &tip, parent_ext_root.as_bytes());
    store
        .store_block_section_typed(&ext_section_id, &ext_bytes, TYPE_EXTENSION)
        .expect("store extension section");

    store
        .recover_emission_identity(&tip)
        .expect("recover synthetic parent identity");
    (dir, store, tip)
}

fn handle(regime: &Regime) -> MiningHandle {
    MiningHandle::new(
        MINER_PK,
        MonetarySettings::mainnet(),
        regime.reemission.clone(),
        DifficultyParams::mainnet(),
        ergo_validation::VotingSettings::mainnet(),
    )
}

/// Fixed publish-time wall-clock stamp for the published template's
/// `built_at_ms`, returned by the `now_ms` closure passed to
/// `build_and_publish`. The parity assertions never inspect it, so a constant
/// keeps the build deterministic.
const BUILT_AT_MS: u64 = 1_700_000_000_000;

fn build_intent(parent: [u8; 32], parent_height: u32) -> BuildIntent {
    BuildIntent {
        private_transactions: Arc::new(Vec::new()),
        operator_generation: 0,
        operator_owned: true,
        expected_parent: parent,
        expected_height: parent_height,
        mempool: Arc::new(MempoolReadSnapshot::empty()),
        miner_pk: MINER_PK,
        reason: BuildReason::Startup,
    }
}

fn write_box_bytes(b: &ErgoBox) -> Vec<u8> {
    let mut w = VlqWriter::new();
    write_ergo_box(&mut w, b).expect("serialize emission box");
    w.result()
}

/// Run the on-loop oracle build directly against the live `StateStore`, under
/// the regime's reemission settings.
fn on_loop_build(store: &StateStore, regime: &Regime) -> (Candidate, WorkMessage) {
    on_loop_build_with_fields(store, regime, &[])
}

/// `on_loop_build` with operator-configured custom extension fields threaded to
/// `generate_candidate` — the oracle for the engine-path propagation test.
fn on_loop_build_with_fields(
    store: &StateStore,
    regime: &Regime,
    custom_extension_fields: &[([u8; 2], Vec<u8>)],
) -> (Candidate, WorkMessage) {
    let (c, w, _timings) = generate_candidate(
        store,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        &MempoolReadSnapshot::empty(),
        &MINER_PK,
        &MonetarySettings::mainnet(),
        regime.reemission.as_ref(),
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        custom_extension_fields,
        &mut Vec::new(),
    )
    .expect("on-loop generate_candidate ok")
    .expect("on-loop candidate is Some");
    (c, w)
}

fn serialize_txs(txs: &[Transaction]) -> Vec<Vec<u8>> {
    txs.iter()
        .map(|tx| {
            let mut w = VlqWriter::new();
            ergo_ser::transaction::write_transaction(&mut w, tx).expect("serialize tx");
            w.result()
        })
        .collect()
}

fn assert_candidate_metrics(c: &Candidate, w: &WorkMessage, selected: u32, fees: u64) {
    let m = &w.metrics;
    assert_eq!(m.transaction_count as usize, c.transactions.len());
    assert_eq!(m.selected_transaction_count, selected);
    assert_eq!(m.fees_nano_erg, fees);
    let mut encoded = VlqWriter::new();
    write_block_transactions_with_version(
        &mut encoded,
        &BlockTransactions {
            header_id: ModifierId::from_bytes([0; 32]),
            transactions: c.transactions.clone(),
        },
        c.header.version,
    )
    .unwrap();
    assert_eq!(m.transactions_size_bytes, encoded.result().len() as u64);
    assert!(m.transactions_size_bytes <= m.max_block_size_bytes);
    assert!(m.validation_cost > 0 && m.validation_cost <= m.max_block_cost);
}

#[test]
fn candidate_metrics_describe_retained_transactions_and_collected_fees() {
    use ergo_mempool::{pool::Entry, types::TxSource};
    use ergo_ser::{
        ergo_tree::ErgoTree,
        opcode::Expr,
        sigma_type::SigmaType,
        sigma_value::{SigmaBoolean, SigmaValue},
    };
    let regime = Regime::pre_eip27();
    let tree = ErgoTree {
        version: 0,
        has_size: true,
        constant_segregation: false,
        reserved_header_bits: 0,
        has_deserialize: Default::default(),
        read_types: Default::default(),
        constants: vec![],
        body: Expr::Const {
            tpe: SigmaType::SSigmaProp,
            val: SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true).into()),
        },
    };
    let input = ErgoBox {
        candidate: ErgoBoxCandidate::new(
            100_000_000,
            tree.clone(),
            0,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap(),
        transaction_id: ModifierId::from_bytes([0xCC; 32]),
        index: 0,
    };
    let (_dir, store, _tip) =
        synced_store_with_inputs(&regime, std::slice::from_ref(&input), |tip| {
            pack_interlinks(&[ModifierId::from_bytes(*tip)])
        });
    let fee = 1_100_000;
    let fee_tree = read_ergo_tree(&mut VlqReader::new(
        ergo_mempool::validator::MAINNET_FEE_PROPOSITION_BYTES,
    ))
    .unwrap();
    let tx = Transaction {
        inputs: vec![Input {
            box_id: input.box_id().unwrap(),
            spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
        }],
        data_inputs: vec![],
        output_candidates: vec![
            ErgoBoxCandidate::new(
                100_000_000 - fee,
                tree,
                regime.parent_height + 1,
                vec![],
                AdditionalRegisters::empty(),
            )
            .unwrap(),
            ErgoBoxCandidate::new(
                fee,
                fee_tree,
                regime.parent_height + 1,
                vec![],
                AdditionalRegisters::empty(),
            )
            .unwrap(),
        ],
    };
    let raw = serialize_txs(std::slice::from_ref(&tx)).pop().unwrap();
    let entry = Entry {
        tx_id: Digest32::from_bytes([0xDD; 32]),
        size_bytes: raw.len() as u32,
        bytes: Arc::from(raw.into_boxed_slice()),
        inputs: vec![input.box_id().unwrap()],
        outputs: vec![],
        parents_in_pool: vec![],
        output_boxes: vec![].into(),
        // Deliberately stale admission metadata: the metric must use the final
        // fee transaction and fresh validation, not these cached values.
        fee: 999,
        weight: 999,
        cost: 1,
        source: TxSource::Api,
        created_at: std::time::Instant::now(),
        last_checked_at: std::time::Instant::now(),
    };
    let (empty_c, empty_w) = on_loop_build(&store, &regime);
    assert_candidate_metrics(&empty_c, &empty_w, 0, 0);
    let (c, w, _) = generate_candidate(
        &store,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        // The duplicate input conflicts with the first entry and must be
        // skipped; selected count must describe the template, not pool size.
        &MempoolReadSnapshot::from_entries(vec![entry.clone(), entry]),
        &MINER_PK,
        &MonetarySettings::mainnet(),
        None,
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .unwrap()
    .unwrap();
    assert_candidate_metrics(&c, &w, 1, fee);
    assert_eq!(
        w.metrics.transaction_count, 3,
        "emission, selected tx, fee collection"
    );
    assert!(w.metrics.validation_cost > empty_w.metrics.validation_cost + 1);
    assert!(w.metrics.transactions_size_bytes > empty_w.metrics.transactions_size_bytes);
}

/// A required transaction that fits the block but not together with the fee
/// transaction it needs is left out and reported; the candidate is still
/// built. A requested one refuses the candidate.
#[test]
fn required_transaction_without_room_for_the_fee_transaction_is_reported_not_fatal() {
    use ergo_mempool::{pool::Entry, types::TxSource};
    use ergo_mining::candidate::generate_candidate_with_transactions_cancellable;
    use ergo_ser::{
        ergo_tree::ErgoTree,
        opcode::Expr,
        sigma_type::SigmaType,
        sigma_value::{SigmaBoolean, SigmaValue},
    };
    const FEE: u64 = 1_100_000;
    let regime = Regime::pre_eip27();
    let tree = ErgoTree {
        version: 0,
        has_size: true,
        constant_segregation: false,
        reserved_header_bits: 0,
        has_deserialize: Default::default(),
        read_types: Default::default(),
        constants: vec![],
        body: Expr::Const {
            tpe: SigmaType::SSigmaProp,
            val: SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true).into()),
        },
    };
    let inputs: Vec<_> = (0..500u16)
        .map(|seed| {
            let mut id = [0xCE; 32];
            id[..2].copy_from_slice(&seed.to_be_bytes());
            ErgoBox {
                candidate: ErgoBoxCandidate::new(
                    100_000_000,
                    tree.clone(),
                    0,
                    vec![],
                    AdditionalRegisters::empty(),
                )
                .unwrap(),
                transaction_id: ModifierId::from_bytes(id),
                index: 0,
            }
        })
        .collect();
    let (_dir, store, _tip) = synced_store_with_inputs(&regime, &inputs, |tip| {
        pack_interlinks(&[ModifierId::from_bytes(*tip)])
    });
    let fee_tree = read_ergo_tree(&mut VlqReader::new(
        ergo_mempool::validator::MAINNET_FEE_PROPOSITION_BYTES,
    ))
    .unwrap();
    // Spend the first `n` boxes, paying FEE to the fee proposition.
    let spend = |n: usize, requested: bool| {
        let tx = Transaction {
            inputs: inputs[..n]
                .iter()
                .map(|b| Input {
                    box_id: b.box_id().unwrap(),
                    spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
                })
                .collect(),
            data_inputs: vec![],
            output_candidates: vec![
                ErgoBoxCandidate::new(
                    n as u64 * 100_000_000 - FEE,
                    tree.clone(),
                    regime.parent_height + 1,
                    vec![],
                    AdditionalRegisters::empty(),
                )
                .unwrap(),
                ErgoBoxCandidate::new(
                    FEE,
                    fee_tree.clone(),
                    regime.parent_height + 1,
                    vec![],
                    AdditionalRegisters::empty(),
                )
                .unwrap(),
            ],
        };
        let raw = serialize_txs(std::slice::from_ref(&tx)).pop().unwrap();
        let id = ergo_ser::transaction::transaction_id(&tx).unwrap();
        let entry = Entry {
            tx_id: Digest32::from_bytes(*id.as_bytes()),
            size_bytes: raw.len() as u32,
            bytes: Arc::from(raw.into_boxed_slice()),
            inputs: tx.inputs.iter().map(|i| i.box_id).collect(),
            outputs: vec![],
            parents_in_pool: vec![],
            output_boxes: vec![].into(),
            fee: FEE,
            weight: FEE,
            cost: 0,
            source: TxSource::Api,
            created_at: std::time::Instant::now(),
            last_checked_at: std::time::Instant::now(),
        };
        let policy = ergo_mining::policy::BlockPolicy {
            required_tx_ids: vec![hex::encode(id.as_bytes())],
            ..Default::default()
        };
        generate_candidate_with_transactions_cancellable(
            &store,
            ergo_chain_spec::Network::Mainnet,
            BuildMode::Full,
            &MempoolReadSnapshot::from_entries(vec![entry]),
            if requested {
                std::slice::from_ref(&tx)
            } else {
                &[]
            },
            &MINER_PK,
            &MonetarySettings::mainnet(),
            None,
            None,
            &DifficultyParams::mainnet(),
            &[],
            &std::collections::BTreeMap::new(),
            &ergo_validation::VotingSettings::mainnet(),
            &[],
            &mut Vec::new(),
            &[],
            &policy,
            0,
            0,
            &|| false,
        )
        .map(|built| (built.map(|(candidate, _, _)| candidate), id))
    };
    // Measure the emission, per-input and fee-transaction costs.
    let costs = |n: usize| {
        let candidate = spend(n, false).unwrap().0.unwrap();
        let cost = |category: &str| {
            candidate
                .observation
                .transactions
                .iter()
                .find(|t| t.category == category)
                .unwrap()
                .validation_cost
        };
        (cost("emission"), cost("public"), cost("fees"))
    };
    let requested = spend(1, true).unwrap().0.unwrap();
    assert_eq!(
        requested
            .observation
            .transactions
            .iter()
            .find(|tx| tx.category == "requested")
            .unwrap()
            .fee_nano_erg,
        FEE
    );
    let (emission, one, fees) = costs(1);
    let per_input = costs(2).1 - one;
    // The largest requirement that fits the budget by itself (launch cost limit
    // minus the safety gap and emission) leaves no room for its fee transaction.
    let budget = 1_000_000 - 150_000 - emission;
    let n = 1 + ((budget - one) / per_input) as usize;
    assert!(per_input < fees && n < inputs.len());

    let (candidate, id) = spend(n, false).expect("an unmet requirement never fails the build");
    let candidate = candidate.expect("the emission-only candidate is published");
    assert_eq!(candidate.transactions.len(), 1, "only the emission remains");
    let reasons: Vec<_> = candidate
        .observation
        .excluded
        .iter()
        .filter(|e| e.tx_id.as_bytes() == id.as_bytes())
        .map(|e| e.reason.as_str())
        .collect();
    assert_eq!(reasons, ["required_cost_budget"]);
    let error = spend(n, true).unwrap_err();
    assert!(
        matches!(error, MiningError::InvalidRequest(ref reason)
        if reason.ends_with("cost_budget")),
        "{error}"
    );
}

/// Fee outputs whose combined tokens cannot fit one miner box do not stop
/// the template from carrying user transactions: fee collection takes the
/// fee boxes that fit and leaves the rest unspent.
#[test]
fn candidate_keeps_user_transactions_when_fee_tokens_exceed_one_box() {
    use ergo_mempool::{pool::Entry, types::TxSource};
    use ergo_ser::{
        ergo_tree::ErgoTree,
        opcode::Expr,
        sigma_type::SigmaType,
        sigma_value::{SigmaBoolean, SigmaValue},
    };
    const TOKENS_PER_BOX: u8 = 100;
    const TOKEN_FEE: u64 = 2_000_000;
    const PLAIN_FEE: u64 = 1_100_000;
    let regime = Regime::pre_eip27();
    let tree = ErgoTree {
        version: 0,
        has_size: true,
        constant_segregation: false,
        reserved_header_bits: 0,
        has_deserialize: Default::default(),
        read_types: Default::default(),
        constants: vec![],
        body: Expr::Const {
            tpe: SigmaType::SSigmaProp,
            val: SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true).into()),
        },
    };
    let input_box = |seed: u8, tokens: Vec<Token>| ErgoBox {
        candidate: ErgoBoxCandidate::new(
            100_000_000,
            tree.clone(),
            0,
            tokens,
            AdditionalRegisters::empty(),
        )
        .unwrap(),
        transaction_id: ModifierId::from_bytes([seed; 32]),
        index: 0,
    };
    let distinct_tokens = |seed: u8| -> Vec<Token> {
        (0..TOKENS_PER_BOX)
            .map(|i| {
                let mut id = [seed; 32];
                id[0] = i;
                Token {
                    token_id: Digest32::from_bytes(id),
                    amount: 1,
                }
            })
            .collect()
    };
    // Three inputs of 100 distinct tokens each: together 300 token ids, more
    // than one box can carry.
    let token_inputs: Vec<ErgoBox> = (1..=3u8)
        .map(|seed| input_box(0xA0 + seed, distinct_tokens(seed)))
        .collect();
    let plain_input = input_box(0xB0, vec![]);
    let mut all_inputs = token_inputs.clone();
    all_inputs.push(plain_input.clone());
    let (_dir, store, _tip) = synced_store_with_inputs(&regime, &all_inputs, |tip| {
        pack_interlinks(&[ModifierId::from_bytes(*tip)])
    });
    let fee_tree = read_ergo_tree(&mut VlqReader::new(
        ergo_mempool::validator::MAINNET_FEE_PROPOSITION_BYTES,
    ))
    .unwrap();
    let height = regime.parent_height + 1;
    let output = |value: u64, tree: &ErgoTree, tokens: Vec<Token>| {
        ErgoBoxCandidate::new(
            value,
            tree.clone(),
            height,
            tokens,
            AdditionalRegisters::empty(),
        )
        .unwrap()
    };
    let spend = |inputs: &[ErgoBox], outputs: Vec<ErgoBoxCandidate>| Transaction {
        inputs: inputs
            .iter()
            .map(|b| Input {
                box_id: b.box_id().unwrap(),
                spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
            })
            .collect(),
        data_inputs: vec![],
        output_candidates: outputs,
    };
    // One fee output per token input, each carrying that input's tokens.
    let mut token_outputs = vec![output(3 * 100_000_000 - 3 * TOKEN_FEE, &tree, vec![])];
    token_outputs.extend(
        token_inputs
            .iter()
            .map(|b| output(TOKEN_FEE, &fee_tree, b.candidate.tokens.clone())),
    );
    let token_tx = spend(&token_inputs, token_outputs);
    let plain_tx = spend(
        std::slice::from_ref(&plain_input),
        vec![
            output(100_000_000 - PLAIN_FEE, &tree, vec![]),
            output(PLAIN_FEE, &fee_tree, vec![]),
        ],
    );
    let entry = |tx: &Transaction, fee: u64| {
        let raw = serialize_txs(std::slice::from_ref(tx)).pop().unwrap();
        let id = ergo_ser::transaction::transaction_id(tx).unwrap();
        Entry {
            tx_id: Digest32::from_bytes(*id.as_bytes()),
            size_bytes: raw.len() as u32,
            bytes: Arc::from(raw.into_boxed_slice()),
            inputs: tx.inputs.iter().map(|i| i.box_id).collect(),
            outputs: vec![],
            parents_in_pool: vec![],
            output_boxes: vec![].into(),
            fee,
            weight: fee,
            cost: 0,
            source: TxSource::Api,
            created_at: std::time::Instant::now(),
            last_checked_at: std::time::Instant::now(),
        }
    };
    let (candidate, work, _) = generate_candidate(
        &store,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        &MempoolReadSnapshot::from_entries(vec![
            entry(&token_tx, 3 * TOKEN_FEE),
            entry(&plain_tx, PLAIN_FEE),
        ]),
        &MINER_PK,
        &MonetarySettings::mainnet(),
        None,
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .expect("the build succeeds")
    .expect("a candidate is produced");

    assert!(
        candidate.observation.excluded.is_empty(),
        "no user transaction is dropped: {:?}",
        candidate.observation.excluded
    );
    assert_eq!(
        candidate.transactions.len(),
        4,
        "emission, both user transactions, fee collection"
    );
    let fee_tx = candidate.transactions.last().unwrap();
    let miner_box = &fee_tx.output_candidates[0];
    // The first token fee box and the plain fee box fit; the other two token
    // fee boxes stay uncollected.
    assert_eq!(fee_tx.inputs.len(), 2);
    assert_eq!(miner_box.value, TOKEN_FEE + PLAIN_FEE);
    assert_eq!(miner_box.tokens, token_inputs[0].candidate.tokens);

    // The fee reserve covers scripts and inputs. Token access adds cost
    // during final validation. At exact equality the strict ceiling must
    // trim the optional transaction, retaining the requested plain spend.
    let mut launch = ergo_validation::scala_launch();
    launch.max_block_cost = work.metrics.validation_cost.try_into().unwrap();
    assert!(launch.max_block_cost < 1_000_000); // zero safety gap
    let (_dir, limited, _) = synced_store_with_launch(&regime, &all_inputs, launch, |tip| {
        pack_interlinks(&[ModifierId::from_bytes(*tip)])
    });
    let build = |entries, requested: &[Transaction]| {
        ergo_mining::candidate::generate_candidate_with_transactions(
            &limited,
            ergo_chain_spec::Network::Mainnet,
            BuildMode::Full,
            &MempoolReadSnapshot::from_entries(entries),
            requested,
            &MINER_PK,
            &MonetarySettings::mainnet(),
            None,
            None,
            &DifficultyParams::mainnet(),
            &[],
            &std::collections::BTreeMap::new(),
            &ergo_validation::VotingSettings::mainnet(),
            &[],
            &mut Vec::new(),
        )
    };
    let prefix = std::slice::from_ref(&plain_tx);
    let optional = entry(&token_tx, 3 * TOKEN_FEE);
    let optional_id = optional.tx_id;
    let (trimmed, retained, _) = build(vec![optional], prefix).unwrap().unwrap();
    assert_eq!(trimmed.observation.excluded.len(), 1);
    let exclusion = &trimmed.observation.excluded[0];
    assert_eq!(exclusion.tx_id, optional_id);
    assert_eq!(exclusion.reason, "final_fee_or_section_budget");
    let (clean, expected, _) = build(vec![], prefix).unwrap().unwrap();
    assert_eq!(retained, expected);
    assert_eq!(retained.proof.as_ref().unwrap().tx_proofs.len(), 1);
    assert_candidate_metrics(&trimmed, &retained, 0, PLAIN_FEE);
    assert_eq!(trimmed.ad_proof_bytes, clean.ad_proof_bytes);
    assert_eq!(
        serialize_txs(&trimmed.transactions),
        serialize_txs(&clean.transactions)
    );

    // The same pair supplied as an atomic request cannot be shortened.
    assert!(matches!(
        build(vec![], &[plain_tx, token_tx]),
        Err(MiningError::InvalidRequest(reason)) if reason.contains("final fee")
    ));
}

// ----- happy path -----

#[test]
fn build_and_publish_resolves_rent_at_snapshot_height_when_enabled() {
    // When the handle has rent enabled, the injected resolver is called with
    // the snapshot and `snapshot.best_full_block_height() + 1` (the candidate
    // height). Capture the two arguments to assert the height invariant.
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store(&regime);

    let handle = handle(&regime).with_rent_config(true, 64);
    let intent = build_intent(tip, regime.parent_height);
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: true,
    });

    let captured: std::cell::Cell<Option<(u32, u32)>> = std::cell::Cell::new(None);
    let outcome = build_and_publish(
        &store.reader_handle(),
        &handle,
        &intent,
        BuildMode::Full,
        None,
        || BUILT_AT_MS,
        |snapshot, h| {
            captured.set(Some((snapshot.best_full_block_height(), h)));
            Vec::new()
        },
        &mut None,
    )
    .expect("build_and_publish ok");
    assert!(
        matches!(outcome, BuildOutcome::Published { .. }),
        "engine must publish a candidate for the committed synced tip, got {outcome:?}",
    );
    let (snap_h, given_h) = captured
        .get()
        .expect("resolver was called when rent is enabled");
    assert_eq!(
        given_h,
        snap_h + 1,
        "resolver receives snapshot height + 1 as the candidate height",
    );
}

#[test]
fn build_and_publish_skips_rent_resolver_when_disabled() {
    // When the handle has rent disabled (the default), the resolver closure
    // is never called.
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store(&regime);

    let handle = handle(&regime); // rent disabled by default
    let intent = build_intent(tip, regime.parent_height);
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: true,
    });

    let called: std::cell::Cell<bool> = std::cell::Cell::new(false);
    let outcome = build_and_publish(
        &store.reader_handle(),
        &handle,
        &intent,
        BuildMode::Full,
        None,
        || BUILT_AT_MS,
        |_, _| {
            called.set(true);
            Vec::new()
        },
        &mut None,
    )
    .expect("build_and_publish ok");
    assert!(
        matches!(outcome, BuildOutcome::Published { .. }),
        "engine must publish a candidate for the committed synced tip, got {outcome:?}",
    );
    assert!(
        !called.get(),
        "resolver must not be called when rent is disabled",
    );
}

#[test]
fn build_and_publish_publishes_and_serves_onloop_work() {
    publish_and_serve_under(&Regime::pre_eip27());
}

/// Mainnet / post-EIP-27 twin of `build_and_publish_publishes_and_serves_onloop_work`:
/// `reemission = Some(mainnet)` and a candidate height (777_300) above the
/// EIP-27 activation, so the published candidate carries the post-activation
/// emission tx (NFT + reemission-stash deduction). Guards the deployed publish
/// path, not just the pre-EIP-27 testnet one.
#[test]
fn build_and_publish_publishes_and_serves_onloop_work_post_eip27() {
    publish_and_serve_under(&Regime::mainnet_post_eip27());
}

/// Build-and-publish the candidate for `regime`'s synced tip, then assert the
/// engine published it and the served work matches the on-loop oracle
/// (`msg` + consensus-bearing `target` + height + pk).
fn publish_and_serve_under(regime: &Regime) {
    let (_dir, store, tip) = synced_store(regime);
    let oracle_w = on_loop_build(&store, regime).1;

    let handle = handle(regime);
    let intent = build_intent(tip, regime.parent_height);

    // The action loop maintains the authoritative tip on the handle; the engine
    // CAS-publishes against it. Set it to the synced tip the build will target
    // before invoking the engine.
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: true,
    });

    let outcome = build_and_publish(
        &store.reader_handle(),
        &handle,
        &intent,
        BuildMode::Full,
        None,
        || BUILT_AT_MS,
        |_, _| Vec::new(),
        &mut None,
    )
    .expect("build_and_publish ok");
    let timings = match outcome {
        BuildOutcome::Published { timings, .. } => timings,
        other => {
            panic!("engine must publish a candidate for the committed synced tip, got {other:?}",)
        }
    };
    // build_and_publish must PRESERVE the measured payload, not default it.
    // dryrun always executes real work so its Duration is provably non-zero.
    assert!(
        timings.dryrun > std::time::Duration::ZERO,
        "build_and_publish must thread non-zero dryrun timing through Published: {timings:?}",
    );

    // Serving then returns the published work, whose `msg` matches the
    // on-loop oracle.
    let served = handle
        .cached_work_if_synced()
        .expect("synced tip with a published candidate serves work");
    assert_eq!(
        served.msg, oracle_w.msg,
        "served work msg must equal the on-loop oracle's",
    );
    assert_eq!(
        served.target, oracle_w.target,
        "served work target must equal the on-loop oracle's",
    );
    assert_eq!(served.height, regime.candidate_height());
    assert_eq!(served.pk, MINER_PK);
    assert_eq!(
        served.metrics, oracle_w.metrics,
        "served metrics belong to the published template"
    );
}

/// handle → engine → candidate propagation of an operator-configured custom
/// extension field. Configures the field on the `MiningHandle`
/// ([`MiningHandle::with_extension_fields`]), runs the engine path
/// (`build_and_publish`), and proves the published candidate carries it: the
/// served work `msg` = `blake2b256(header-without-pow)` commits to
/// `extension_root` (hence the extension fields), so it must equal the on-loop
/// oracle built WITH the same field — whose candidate provably contains it —
/// and must DIFFER from a no-field build (the field is load-bearing).
#[test]
fn build_and_publish_threads_handle_custom_extension_field() {
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store(&regime);
    // Aegis-style commitment: key 0xAE00, 33-byte value (0x01 ‖ 32-byte id).
    let custom: ([u8; 2], Vec<u8>) = ([0xAE, 0x00], vec![0x01; 33]);

    // On-loop oracle WITH the field — its candidate carries it directly, and its
    // work.msg is the target the engine path must reproduce. Contrast against the
    // no-field on-loop msg so the equality below is provably caused by the field.
    let (oracle_candidate, oracle_work) =
        on_loop_build_with_fields(&store, &regime, std::slice::from_ref(&custom));
    assert!(
        oracle_candidate
            .extension_fields
            .contains(&(custom.0.to_vec(), custom.1.clone())),
        "on-loop candidate must carry the configured custom extension field",
    );
    let (_no_field_candidate, no_field_work) = on_loop_build(&store, &regime);
    assert_ne!(
        oracle_work.msg, no_field_work.msg,
        "the custom field must change the candidate's msg (else the test is vacuous)",
    );

    // Engine path: the field is configured on the HANDLE, which the engine
    // resolves per build (`resolve_extension_fields`) and threads into
    // `generate_candidate`.
    let handle = handle(&regime)
        .with_extension_fields(vec![ergo_mining::config::ExtensionFieldSource {
            key: custom.0,
            value: ergo_mining::config::ExtensionValueSource::Static(custom.1.clone()),
        }])
        .expect("valid custom extension field");
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: true,
    });
    let outcome = build_and_publish(
        &store.reader_handle(),
        &handle,
        &build_intent(tip, regime.parent_height),
        BuildMode::Full,
        None,
        || BUILT_AT_MS,
        |_, _| Vec::new(),
        &mut None,
    )
    .expect("build_and_publish ok");
    assert!(
        matches!(outcome, BuildOutcome::Published { .. }),
        "engine must publish a candidate for the synced tip, got {outcome:?}",
    );

    let served = handle
        .cached_work_if_synced()
        .expect("synced tip with a published candidate serves work");
    assert_eq!(
        served.msg, oracle_work.msg,
        "engine-published candidate must carry the handle's custom extension field",
    );
}

/// Phase-3 wiring oracle: the base-cache path (a `Some(&mut base)` slot) drives
/// the SAME published work as the uncached path through `build_and_publish`,
/// across a cold build (slot empty) then a hit build (slot primed for the same
/// committed tip). Proves the `CachedSnapshotView` seam is byte-faithful and
/// the worker-owned slot survives a request boundary without invalidating.
/// (The exhaustive cached-vs-uncached `(Candidate, WorkMessage)` surface
/// comparison and the flag-on e2e are Phase 4; this guards the wiring landed
/// here.)
#[test]
fn build_and_publish_base_cache_cold_then_hit_matches_uncached() {
    use ergo_state::store::DryRunBase;

    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store(&regime);

    // Uncached oracle: the served work the uncached (`None`) path publishes.
    let oracle_w = {
        let handle = handle(&regime);
        handle.set_best_tip(BestTip {
            parent_id: tip,
            chain_seq: 1,
            synced: true,
        });
        let out = build_and_publish(
            &store.reader_handle(),
            &handle,
            &build_intent(tip, regime.parent_height),
            BuildMode::Full,
            None,
            || BUILT_AT_MS,
            |_, _| Vec::new(),
            &mut None,
        )
        .expect("uncached build ok");
        assert!(matches!(out, BuildOutcome::Published { .. }));
        handle
            .cached_work_if_synced()
            .expect("uncached serves work")
    };

    // Cached path: one worker-owned slot across two same-tip builds. Cold build
    // hydrates + memoizes; hit build reuses the memoized base. Both must publish
    // work byte-identical to the uncached oracle.
    let mut base: Option<DryRunBase> = None;
    let handle = handle(&regime);
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: true,
    });

    for (pass_idx, pass) in ["cold", "hit"].iter().enumerate() {
        let mut disp = None;
        let out = build_and_publish(
            &store.reader_handle(),
            &handle,
            &build_intent(tip, regime.parent_height),
            BuildMode::Full,
            Some(&mut base),
            || BUILT_AT_MS,
            |_, _| Vec::new(),
            &mut disp,
        )
        .unwrap_or_else(|e| panic!("cached {pass} build err: {e:?}"));
        // First pass is a cold build (Rehydrated), second is a hit (Hit).
        let expected_disp = if pass_idx == 0 {
            ergo_state::store::BaseDisposition::Rehydrated
        } else {
            ergo_state::store::BaseDisposition::Hit
        };
        assert_eq!(
            disp,
            Some(expected_disp),
            "cached {pass}: disposition must be {expected_disp:?}",
        );
        assert!(
            matches!(out, BuildOutcome::Published { .. }),
            "cached {pass} build must publish, got {out:?}",
        );
        // The slot is populated and keyed to the committed tip after each build
        // (a successful build never poisons it).
        let b = base.as_ref().expect("base populated after a clean build");
        assert_eq!(
            b.tip_id(),
            tip,
            "cached {pass}: base keyed to the committed tip",
        );

        let served = handle
            .cached_work_if_synced()
            .expect("cached path serves work");
        assert_eq!(
            served.msg, oracle_w.msg,
            "cached {pass}: served msg must equal the uncached oracle",
        );
        assert_eq!(
            served.target, oracle_w.target,
            "cached {pass}: served target must equal the uncached oracle",
        );
        assert_eq!(served.height, oracle_w.height, "cached {pass}: height");
        assert_eq!(served.pk, oracle_w.pk, "cached {pass}: pk");
        assert_eq!(
            served.metrics, oracle_w.metrics,
            "cached {pass}: template metrics"
        );
    }
}

/// Every consensus-bearing surface a cached build emits, captured for a
/// bit-for-bit comparison against the uncached oracle: serialized header bytes,
/// the three header roots, the AVL proof bytes, the serialized transactions, and
/// the full work message (msg / target / height / pk).
#[derive(PartialEq, Eq, Debug)]
struct FullSurface {
    header_bytes: Vec<u8>,
    transactions_root: Digest32,
    state_root: ADDigest,
    extension_root: Digest32,
    ad_proof_bytes: Vec<u8>,
    extension_fields: Vec<(Vec<u8>, Vec<u8>)>,
    serialized_txs: Vec<Vec<u8>>,
    work_msg: [u8; 32],
    work_target: BigUint,
    work_height: u32,
    work_pk: [u8; 33],
    metrics: ergo_mining::work_message::CandidateMetrics,
}

impl FullSurface {
    fn capture(c: &Candidate, w: &WorkMessage) -> Self {
        Self {
            header_bytes: serialize_header(&c.header).expect("serialize header").0,
            transactions_root: c.header.transactions_root,
            state_root: c.header.state_root,
            extension_root: c.header.extension_root,
            ad_proof_bytes: c.ad_proof_bytes.clone(),
            extension_fields: c.extension_fields.clone(),
            serialized_txs: serialize_txs(&c.transactions),
            work_msg: w.msg,
            work_target: w.target.clone(),
            work_height: w.height,
            work_pk: w.pk,
            metrics: w.metrics.clone(),
        }
    }
}

/// Build the candidate off `view` under `regime` and capture its full surface.
fn build_full_surface<V: ergo_mining::state_view::CandidateStateView>(
    view: &V,
    regime: &Regime,
) -> FullSurface {
    build_full_surface_with_pool(view, regime, &MempoolReadSnapshot::empty())
}

fn build_full_surface_with_pool<V: ergo_mining::state_view::CandidateStateView>(
    view: &V,
    regime: &Regime,
    mempool: &MempoolReadSnapshot,
) -> FullSurface {
    let (c, w, _timings) = generate_candidate(
        view,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        mempool,
        &MINER_PK,
        &MonetarySettings::mainnet(),
        regime.reemission.as_ref(),
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .expect("generate_candidate ok")
    .expect("candidate is Some");
    FullSurface::capture(&c, &w)
}

/// Phase-4 headline: the cached dry-run path is byte-identical to the uncached
/// path across the FULL candidate surface, on both a cold build (base slot
/// empty → hydrate + memoize) and a hit build (base slot primed for the same
/// committed tip → reuse the memoized tree, no rehydrate). This is the
/// strongest in-process oracle that priming the per-tip AVL base changes
/// nothing about the produced block — every serialized byte the consensus
/// validator and the external miner see is identical.
///
/// Tip-advance (the cache key invalidating on a new committed tip, forcing a
/// cold rebuild that matches a fresh uncached build at the new tip) is NOT
/// driven here: this parity fixture seeds the parent's BlockTransactions +
/// Extension sections only for the single tip the candidate builds against, so
/// advancing the tip in-store cheaply is not possible without re-seeding those
/// sections for the new parent — out of proportion to what it would add. That
/// invalidation contract is pinned directly at the cache seam in
/// `ergo-state`'s `committed_snapshot_parity`
/// (`cached_tip_advance_rebuilds_and_matches`, `cached_reorg_same_height_rebuilds`)
/// and end-to-end through a booted node's persistent worker base in
/// `ergo-node`'s `mining_e2e` (`solve_and_submit_accepts_cache_built_blocks`,
/// which mines two successive blocks off one flag-on cache — a cold build then
/// a post-advance rebuild).
#[test]
fn cached_candidate_full_surface_matches_uncached_cold_and_hit() {
    use ergo_mining::state_view::CachedSnapshotView;
    use ergo_state::store::DryRunBase;

    let regime = Regime::pre_eip27();
    let (_dir, store, _tip) = synced_store(&regime);
    let snapshot = store
        .committed_snapshot()
        .expect("snapshot read")
        .expect("committed state present");

    // (a) Uncached oracle: the committed snapshot is itself a `CandidateStateView`
    //     whose dry-run hydrates a fresh prover every call (the pre-cache path).
    let uncached = build_full_surface(&snapshot, &regime);

    // Sanity: the surface is non-trivial, so the equalities below are real
    // comparisons, not empty-vector tautologies.
    assert!(
        !uncached.ad_proof_bytes.is_empty(),
        "uncached dry-run must emit non-empty AVL proof bytes",
    );
    assert!(
        !uncached.serialized_txs.is_empty(),
        "uncached build must carry the coinbase emission tx",
    );
    assert!(
        !uncached.extension_fields.is_empty(),
        "uncached build must carry interlinks extension fields",
    );

    // (b) Cached COLD: an empty base slot. The first cached build hydrates the
    //     pristine tree, memoizes it, and produces a candidate. Every surface
    //     bit must equal the uncached oracle.
    let mut base: Option<DryRunBase> = None;
    let cold_disp;
    let cold = {
        let view = CachedSnapshotView::new(&snapshot, &mut base);
        let surface = build_full_surface(&view, &regime);
        cold_disp = view.last_disposition();
        surface
    };
    assert_eq!(
        cold_disp,
        Some(ergo_state::store::BaseDisposition::Rehydrated),
        "cold build (empty slot) must report Rehydrated disposition",
    );
    assert_eq!(
        cold, uncached,
        "cached cold build must match the uncached oracle bit-for-bit across the full surface",
    );
    let cold_tip = base.as_ref().expect("cold build memoized a base").tip_id();
    assert_eq!(
        cold_tip,
        snapshot.best_full_block_id(),
        "memoized base is keyed to the committed tip",
    );

    // (c) Cached HIT: the slot is now primed for the same committed tip. A
    //     second cached build must reuse the memoized tree (no rehydrate) and
    //     still produce the identical full surface.
    let hit_disp;
    let hit = {
        let view = CachedSnapshotView::new(&snapshot, &mut base);
        let surface = build_full_surface(&view, &regime);
        hit_disp = view.last_disposition();
        surface
    };
    assert_eq!(
        hit_disp,
        Some(ergo_state::store::BaseDisposition::Hit),
        "hit build (primed slot) must report Hit disposition",
    );
    assert_eq!(
        hit, uncached,
        "cached hit build must match the uncached oracle bit-for-bit across the full surface",
    );
    assert_eq!(
        base.as_ref()
            .expect("hit build leaves the base populated")
            .tip_id(),
        cold_tip,
        "a same-tip hit leaves the base keyed to the same committed tip (no invalidation)",
    );
}

#[test]
fn generate_candidate_measures_phase_timings() {
    let regime = Regime::mainnet_post_eip27();
    let (_dir, store, _tip) = synced_store(&regime);
    let snapshot = store
        .reader_handle()
        .committed_snapshot()
        .expect("snapshot read")
        .expect("committed state present");
    let (_c, _w, timings) = generate_candidate(
        &snapshot,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        &MempoolReadSnapshot::empty(),
        &MINER_PK,
        &MonetarySettings::mainnet(),
        regime.reemission.as_ref(),
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .expect("generate_candidate ok")
    .expect("candidate is Some");

    // emission, dryrun, and roots always execute real multi-statement work,
    // so nanosecond-resolution Duration provably exceeds zero even on the
    // fast in-memory test store.
    assert!(
        timings.emission > std::time::Duration::ZERO,
        "emission phase must record non-zero elapsed time: {timings:?}",
    );
    assert!(
        timings.dryrun > std::time::Duration::ZERO,
        "dryrun phase must record non-zero elapsed time: {timings:?}",
    );
    assert!(
        timings.roots > std::time::Duration::ZERO,
        "roots phase must record non-zero elapsed time: {timings:?}",
    );

    // rent and select legitimately measure near-zero on an empty mempool /
    // no rent boxes — assert only a sane upper ceiling (60 s).
    let sixty_s = std::time::Duration::from_secs(60);
    assert!(timings.rent < sixty_s, "rent ceiling: {timings:?}");
    assert!(timings.select < sixty_s, "select ceiling: {timings:?}");
}

// ----- error paths -----

#[test]
fn build_and_publish_drops_when_live_tip_moved_off_built_parent() {
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store(&regime);

    let handle = handle(&regime);
    // The live tip the action loop maintains is a DIFFERENT parent than the
    // one the committed snapshot builds against. The build succeeds off the
    // committed tip, but the publish CAS rejects it because the live tip no
    // longer matches the parent the candidate was built for.
    handle.set_best_tip(BestTip {
        parent_id: [0x99u8; 32],
        chain_seq: 2,
        synced: true,
    });

    let intent = build_intent(tip, regime.parent_height);
    let outcome = build_and_publish(
        &store.reader_handle(),
        &handle,
        &intent,
        BuildMode::Full,
        None,
        || BUILT_AT_MS,
        |_, _| Vec::new(),
        &mut None,
    )
    .expect("build_and_publish ok");
    assert_eq!(
        outcome,
        BuildOutcome::DroppedStale,
        "a build whose live tip moved off the built parent must be dropped",
    );
    // Nothing was published, so serving (even at the live tip) yields nothing.
    assert_eq!(handle.cached_work_if_synced(), None);
}

#[test]
fn build_and_publish_gate_follows_the_handle_latch_not_the_snapshot() {
    // The engine's mining gate is the action loop's one-way "mining started"
    // latch (`BestTip::synced`), NOT a header-vs-full comparison read off the
    // committed snapshot. A fully caught-up store with the latch still closed
    // (the node is booting / doing IBD) must build nothing.
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store(&regime);

    let handle = handle(&regime);
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: false,
    });

    let intent = build_intent(tip, regime.parent_height);
    let outcome = build_and_publish(
        &store.reader_handle(),
        &handle,
        &intent,
        BuildMode::Full,
        None,
        || BUILT_AT_MS,
        |_, _| unreachable!("rent resolver must not run when the build is gated off"),
        &mut None,
    )
    .expect("build_and_publish ok");
    assert_eq!(outcome, BuildOutcome::NotSynced);
    assert_eq!(handle.cached_work_if_synced(), None);
}

#[test]
fn generate_candidate_non_genesis_parent_without_interlinks_errors_without_panicking() {
    // Seed a synced store whose non-genesis parent extension is canonical but
    // carries NO interlinks fields (a single non-`0x01`-prefixed system field).
    // `generate_candidate` must return the `parent_interlinks` decode error
    // rather than letting `update_interlinks` panic the engine task on its
    // empty-interlinks assertion. The test reaching this assertion at all (a
    // returned `Err`, not an unwind) is what proves the guard fires before the
    // panic.
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store_with_parent_interlinks(&regime, |_tip| {
        // One canonical field with a non-interlinks 2-byte key (`0x00..`), so
        // `unpack_interlinks` returns an empty vector for a non-genesis parent.
        vec![(vec![0x00, 0x01], vec![0xDE, 0xAD])]
    });
    assert_ne!(tip, [0u8; 32], "parent is non-genesis");

    let err = generate_candidate(
        &store,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        &MempoolReadSnapshot::empty(),
        &MINER_PK,
        &MonetarySettings::mainnet(),
        regime.reemission.as_ref(),
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .expect_err("non-genesis parent without interlinks must fail the build");

    match err {
        MiningError::Decode { op, .. } => assert_eq!(
            op, "parent_interlinks",
            "must be the parent-interlinks guard, not some other decode failure",
        ),
        other => panic!("expected parent_interlinks decode error, got {other:?}"),
    }
}

// ----- oracle parity -----
// On-loop is the reference path (itself validated against Scala/mainnet by the
// emission + difficulty + dry-run oracles elsewhere); the engine's contract is
// that its off-loop committed-snapshot build is byte-identical to it. This pins
// that contract — a self-consistency proof between the two views, not an
// external-oracle check.

/// Pins that `Minimal` and `Full` produce identical consensus surfaces when the
/// mempool is empty and there are no rent boxes to sweep. A Minimal build is
/// the strict emission-only prefix of a Full block; with nothing to enrich the
/// two pipelines must agree on every consensus-bearing output. This means the
/// Minimal template inherits the full-candidate parity suite's guarantees: all
/// the emission-tx, AVL dry-run, and interlinks oracle checks above hold for
/// the minimal template as well, so the fast first-publish does not sacrifice
/// correctness.
///
/// Node-level emission-only acceptance is exercised by the mining_e2e solve/
/// submit path. The empirical shape (accepted empty blocks on mainnet) is the
/// external oracle that anchors this; this test pins the internal invariant that
/// both modes converge to it on a quiet chain.
#[test]
fn minimal_build_equals_full_build_on_quiet_chain() {
    // Pre-EIP-27 regime: no reemission tokens, simplest coinbase path.
    let regime = Regime::pre_eip27();
    let (_dir, store, _tip) = synced_store(&regime);

    let snap = store
        .committed_snapshot()
        .expect("snapshot read")
        .expect("committed state present");

    // Minimal build: emission-only, no mempool, no rent.
    let (min_c, min_w, _) = generate_candidate(
        &snap,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Minimal,
        &MempoolReadSnapshot::empty(),
        &MINER_PK,
        &MonetarySettings::mainnet(),
        regime.reemission.as_ref(),
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .expect("minimal generate_candidate ok")
    .expect("minimal candidate is Some");

    // Full build: same snapshot, empty mempool, no rent — enrichment is a no-op.
    let (full_c, full_w, _) = generate_candidate(
        &snap,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        &MempoolReadSnapshot::empty(),
        &MINER_PK,
        &MonetarySettings::mainnet(),
        regime.reemission.as_ref(),
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .expect("full generate_candidate ok")
    .expect("full candidate is Some");

    assert_candidate_metrics(&min_c, &min_w, 0, 0);
    assert_candidate_metrics(&full_c, &full_w, 0, 0);
    assert_eq!(min_w.metrics, full_w.metrics);

    // Minimal must carry exactly the coinbase (emission) tx — the emission-only
    // prefix is the contract for a Minimal build. Full with an empty mempool
    // also carries only the coinbase, so both have exactly 1 transaction.
    assert_eq!(
        min_c.transactions.len(),
        1,
        "minimal candidate must carry exactly the coinbase emission tx",
    );
    assert_eq!(
        full_c.transactions.len(),
        1,
        "full candidate on a quiet chain must also carry exactly the coinbase emission tx",
    );

    // Consensus surfaces must agree between the two modes. The timestamp field
    // inside the header MAY differ if the two calls happen on different
    // wall-clock milliseconds — but this regime uses `PARENT_TIMESTAMP` far
    // in the future so the clamped-monotonic branch always wins and both calls
    // produce the identical deterministic timestamp (`parent.timestamp + 1`).
    // Explicit surface-by-surface assertions keep the contract legible.

    // Transaction vector (serialized bytes must be identical).
    assert_eq!(
        serialize_txs(&min_c.transactions),
        serialize_txs(&full_c.transactions),
        "serialized transactions must match between Minimal and Full on a quiet chain",
    );

    // Canonical roots embedded in the header.
    assert_eq!(
        min_c.header.transactions_root, full_c.header.transactions_root,
        "transactions_root must match between Minimal and Full",
    );
    assert_eq!(
        min_c.header.state_root, full_c.header.state_root,
        "state_root must match between Minimal and Full",
    );
    assert_eq!(
        min_c.header.extension_root, full_c.header.extension_root,
        "extension_root must match between Minimal and Full",
    );

    // AVL proof bytes.
    assert_eq!(
        min_c.ad_proof_bytes, full_c.ad_proof_bytes,
        "ad_proof_bytes must match between Minimal and Full",
    );

    // Work height (same pipeline, same candidate height).
    assert_eq!(
        min_c.header.height, full_c.header.height,
        "candidate height must match between Minimal and Full",
    );
}

/// Component B regression: a Minimal publish must NOT clobber the suspect slot a
/// prior Full build recorded but the loop hasn't drained. Only a Full build runs
/// mempool selection and owns the suspect set; a Minimal build (emission-only)
/// records nothing, so the pending Full suspects stay in the slot.
#[test]
fn minimal_publish_does_not_clobber_pending_full_suspects() {
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store(&regime);
    let handle = handle(&regime);
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: true,
    });

    // Stand in for a prior Full build's still-undrained suspects.
    let pending = vec![Digest32::from_bytes([0x7Au8; 32])];
    handle.record_suspects(pending.clone());

    let outcome = build_and_publish(
        &store.reader_handle(),
        &handle,
        &build_intent(tip, regime.parent_height),
        BuildMode::Minimal,
        None,
        || BUILT_AT_MS,
        |_, _| Vec::new(),
        &mut None,
    )
    .expect("build_and_publish ok");
    assert!(
        matches!(outcome, BuildOutcome::Published { .. }),
        "minimal build must publish, got {outcome:?}",
    );
    assert_eq!(
        handle.take_suspects(),
        pending,
        "a Minimal publish must leave a pending Full-build suspect set intact",
    );
}

/// Component B: a Full publish merges into the undrained suspect slot, even
/// with an empty mempool (no suspects), so an earlier build's report is kept;
/// the loop re-checks each id against the live tip.
#[test]
fn full_publish_merges_into_the_suspect_slot() {
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store(&regime);
    let handle = handle(&regime);
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: true,
    });

    // An undrained suspect set from an earlier build.
    let earlier = Digest32::from_bytes([0x7Au8; 32]);
    handle.record_suspects(vec![earlier]);

    let outcome = build_and_publish(
        &store.reader_handle(),
        &handle,
        &build_intent(tip, regime.parent_height),
        BuildMode::Full,
        None,
        || BUILT_AT_MS,
        |_, _| Vec::new(),
        &mut None,
    )
    .expect("build_and_publish ok");
    assert!(
        matches!(outcome, BuildOutcome::Published { .. }),
        "full build must publish, got {outcome:?}",
    );
    assert_eq!(
        handle.take_suspects(),
        vec![earlier],
        "a Full publish merges into the slot; the loop re-checks each id against the live tip",
    );
}

/// Mainnet / post-EIP-27 twin of `minimal_build_equals_full_build_on_quiet_chain`:
/// same assertions under `reemission = Some(mainnet)` and candidate height 777_300.
/// On mainnet (post-activation), both `Minimal` and `Full` with an empty mempool
/// must agree on every consensus-bearing surface — the fast first-publish never
/// sacrifices correctness on the deployed EIP-27 emission path.
#[test]
fn minimal_build_equals_full_build_on_quiet_chain_post_eip27() {
    let regime = Regime::mainnet_post_eip27();
    let (_dir, store, _tip) = synced_store(&regime);

    let snap = store
        .committed_snapshot()
        .expect("snapshot read")
        .expect("committed state present");

    // Minimal build: emission-only, no mempool, no rent.
    let (min_c, min_w, _) = generate_candidate(
        &snap,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Minimal,
        &MempoolReadSnapshot::empty(),
        &MINER_PK,
        &MonetarySettings::mainnet(),
        regime.reemission.as_ref(),
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .expect("minimal generate_candidate ok")
    .expect("minimal candidate is Some");

    // Full build: same snapshot, empty mempool, no rent — enrichment is a no-op.
    let (full_c, full_w, _) = generate_candidate(
        &snap,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        &MempoolReadSnapshot::empty(),
        &MINER_PK,
        &MonetarySettings::mainnet(),
        regime.reemission.as_ref(),
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .expect("full generate_candidate ok")
    .expect("full candidate is Some");

    assert_candidate_metrics(&min_c, &min_w, 0, 0);
    assert_candidate_metrics(&full_c, &full_w, 0, 0);
    assert_eq!(min_w.metrics, full_w.metrics);

    assert_eq!(
        min_c.transactions.len(),
        1,
        "minimal candidate must carry exactly the coinbase emission tx",
    );
    assert_eq!(
        full_c.transactions.len(),
        1,
        "full candidate on a quiet chain must also carry exactly the coinbase emission tx",
    );

    assert_eq!(
        serialize_txs(&min_c.transactions),
        serialize_txs(&full_c.transactions),
        "serialized transactions must match between Minimal and Full on a quiet chain",
    );
    assert_eq!(
        min_c.header.transactions_root, full_c.header.transactions_root,
        "transactions_root must match between Minimal and Full",
    );
    assert_eq!(
        min_c.header.state_root, full_c.header.state_root,
        "state_root must match between Minimal and Full",
    );
    assert_eq!(
        min_c.header.extension_root, full_c.header.extension_root,
        "extension_root must match between Minimal and Full",
    );
    assert_eq!(
        min_c.ad_proof_bytes, full_c.ad_proof_bytes,
        "ad_proof_bytes must match between Minimal and Full",
    );
    assert_eq!(
        min_c.header.height, full_c.header.height,
        "candidate height must match between Minimal and Full",
    );
}

#[test]
fn generate_candidate_offloop_snapshot_matches_onloop_store_byte_for_byte() {
    offloop_matches_onloop_under(&Regime::pre_eip27());
}

/// Mainnet / post-EIP-27 twin of the off-loop==on-loop parity test:
/// `reemission = Some(mainnet)` and candidate height 777_300, so both views
/// run the `build_post_eip27_emission_tx` branch (one-input emission tx,
/// per-block reemission-token deduction). A regression in post-EIP-27 emission
/// selection / token deduction / validation would diverge the two builds here
/// — the pre-EIP-27 variant cannot catch it.
#[test]
fn generate_candidate_offloop_snapshot_matches_onloop_post_eip27_byte_for_byte() {
    offloop_matches_onloop_under(&Regime::mainnet_post_eip27());
}

/// Build the candidate both on-loop (live `StateStore` view) and off-loop
/// (committed snapshot) under `regime`, and assert byte-for-byte parity across
/// the work message and the full candidate (header, AVL proof, extension,
/// serialized txs).
fn offloop_matches_onloop_under(regime: &Regime) {
    let (_dir, store, tip) = synced_store(regime);
    let monetary = MonetarySettings::mainnet();

    // On-loop oracle: build straight off the live StateStore view.
    let (oracle_c, oracle_w) = on_loop_build(&store, regime);

    // Off-loop: build off the single committed snapshot the engine uses.
    let snap = store
        .committed_snapshot()
        .expect("snapshot read")
        .expect("committed state present");
    let (snap_c, snap_w, _timings) = generate_candidate(
        &snap,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        &MempoolReadSnapshot::empty(),
        &MINER_PK,
        &MonetarySettings::mainnet(),
        regime.reemission.as_ref(),
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .expect("off-loop generate_candidate ok")
    .expect("off-loop candidate is Some");

    // The candidate must be built for our tip at parent_height + 1.
    assert_eq!(oracle_c.parent_id, tip, "oracle built against the tip");
    assert_eq!(oracle_c.header.height, regime.candidate_height());

    // The parity below is only meaningful if the build was non-trivial:
    // the coinbase (emission) tx is present, the AVL dry-run emitted a real
    // proof, and the interlinks-only extension carries a field. Guard against
    // a future change that silently turns these into empty-vector comparisons.
    assert!(
        !oracle_c.transactions.is_empty(),
        "candidate must carry the coinbase emission tx",
    );
    assert!(
        !oracle_c.ad_proof_bytes.is_empty(),
        "candidate dry-run must produce non-empty AVL proof bytes",
    );
    assert!(
        !oracle_c.extension_fields.is_empty(),
        "candidate extension must carry interlinks fields",
    );

    // Discriminating check that the post-EIP-27 branch actually ran (not the
    // pre-EIP-27 fallback): the coinbase tx's emission output keeps the
    // NFT + reduced reemission stash (2 tokens), and the miner output takes
    // the per-block reemission share (1 token of 12 ERG at h=777_300). A
    // regression that silently selected the pre-EIP-27 path would leave the
    // coinbase token-free and fail here before the parity asserts.
    if let Some(reem) = regime.reemission.as_ref() {
        let coinbase = &oracle_c.transactions[0];
        assert_eq!(
            coinbase.inputs.len(),
            1,
            "post-EIP-27 coinbase consumes exactly the emission box",
        );
        assert_eq!(
            coinbase.output_candidates[0].tokens.len(),
            2,
            "post-EIP-27 emission output keeps NFT + reduced reemission stash",
        );
        let reem_share = ergo_mining::reemission::reemission_for_height(
            regime.candidate_height(),
            &monetary,
            reem,
        );
        let miner_tokens = &coinbase.output_candidates[1].tokens;
        assert_eq!(
            miner_tokens.len(),
            1,
            "post-EIP-27 miner output takes one reemission-token entry",
        );
        assert_eq!(
            miner_tokens[0].token_id, reem.reemission_token_id,
            "miner reemission token id must match the chain spec",
        );
        assert_eq!(
            miner_tokens[0].amount, reem_share,
            "miner reemission share must equal reemission_for_height",
        );
    }

    // WorkMessage parity.
    assert_eq!(snap_w.msg, oracle_w.msg, "work msg must match");
    assert_eq!(snap_w.target, oracle_w.target, "work target must match");
    assert_eq!(snap_w.height, oracle_w.height, "work height must match");
    assert_eq!(snap_w.pk, oracle_w.pk, "work pk must match");

    // Candidate parity at the full-block level.
    assert_eq!(snap_c.parent_id, oracle_c.parent_id, "parent_id must match");
    assert_eq!(
        serialize_header(&snap_c.header).unwrap().0,
        serialize_header(&oracle_c.header).unwrap().0,
        "candidate header bytes must match",
    );
    assert_eq!(
        snap_c.ad_proof_bytes, oracle_c.ad_proof_bytes,
        "ad_proof_bytes must match",
    );
    assert_eq!(
        snap_c.extension_fields, oracle_c.extension_fields,
        "extension_fields must match",
    );
    assert_eq!(
        serialize_txs(&snap_c.transactions),
        serialize_txs(&oracle_c.transactions),
        "serialized candidate transactions must match",
    );
}

// ----- operator votes -----

#[test]
fn generated_candidate_emits_configured_param_votes() {
    // A configured voting target that moves a votable parameter must surface as
    // a non-neutral `header.votes` on the built candidate — the end-to-end wire
    // from `voting_targets` through `select_candidate_votes` into all three
    // vote-bearing sites (pre-header, tx-context pre-header, final header).
    let regime = Regime::pre_eip27();
    let (_dir, store, _tip) = synced_store(&regime);

    // Read the live active params the builder will see at the tip.
    let (active, _vs) = StateStore::tip_snapshot_params(&store);
    // storageFeeFactor (id 1) at genesis is the launch default, strictly below
    // its max, so an increase target casts exactly one `+1` param vote.
    assert!(
        active.storage_fee_factor < 2_500_000,
        "genesis storageFeeFactor must sit below its max to be increasable",
    );
    let mut targets = std::collections::BTreeMap::new();
    targets.insert(1u8, active.storage_fee_factor as i64 + 1);

    let (c, _w, _timings) = generate_candidate(
        &store,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        &MempoolReadSnapshot::empty(),
        &MINER_PK,
        &MonetarySettings::mainnet(),
        regime.reemission.as_ref(),
        None,
        &DifficultyParams::mainnet(),
        &[],
        &targets,
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .expect("generate_candidate ok")
    .expect("candidate is Some");

    assert_eq!(
        c.header.votes,
        [1, 0, 0],
        "an increase target on storageFeeFactor must cast a single +1 param vote",
    );
}

#[test]
fn generated_candidate_emits_neutral_votes_without_targets() {
    // No configured targets ⇒ the candidate votes neutral, byte-identical to the
    // pre-feature behaviour. Pins that the wiring defaults to non-voting.
    let regime = Regime::pre_eip27();
    let (_dir, store, _tip) = synced_store(&regime);

    let (c, _w, _timings) = generate_candidate(
        &store,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        &MempoolReadSnapshot::empty(),
        &MINER_PK,
        &MonetarySettings::mainnet(),
        regime.reemission.as_ref(),
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .expect("generate_candidate ok")
    .expect("candidate is Some");

    assert_eq!(
        c.header.votes,
        [0, 0, 0],
        "no configured targets must leave the candidate voting neutral",
    );
}

#[test]
fn engine_tip_change_during_rent_resolution_cancels_before_candidate_proof() {
    use ergo_mining::{engine::build_and_publish_cached, state_view::CandidateProofCache};

    let regime = Regime::pre_eip27();
    let (_directory, store, tip) = synced_store(&regime);
    let handle = handle(&regime).with_rent_config(true, 64);
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: true,
    });
    let mut base = None;
    let mut proof_cache = CandidateProofCache::default();
    let mut disposition = None;
    let outcome = build_and_publish_cached(
        &store.reader_handle(),
        &handle,
        &build_intent(tip, regime.parent_height),
        BuildMode::Full,
        Some(&mut base),
        &mut proof_cache,
        || BUILT_AT_MS,
        |_, _| {
            handle.set_best_tip(BestTip {
                parent_id: [0xEE; 32],
                chain_seq: 2,
                synced: true,
            });
            Vec::new()
        },
        &mut disposition,
    )
    .unwrap();
    assert!(matches!(outcome, BuildOutcome::DroppedStale));
    assert!(base.is_none(), "cancelled before any AVL base hydration");
    assert!(disposition.is_none());
    assert!(!handle.has_template_for_parent(&tip));
    assert!(handle.cached_work_if_synced().is_none());
}

#[test]
fn candidate_cancelled_after_completed_proof_preserves_pristine_base() {
    use ergo_mining::{candidate::generate_candidate_cancellable, state_view::CachedSnapshotView};

    let regime = Regime::pre_eip27();
    let (_directory, store, _tip) = synced_store(&regime);
    let snapshot = store.committed_snapshot().unwrap().unwrap();
    let expected = build_full_surface(&snapshot, &regime);
    let mut base = None;
    {
        let view = CachedSnapshotView::new(&snapshot, &mut base);
        // The disposition is written only after the entire underlying dry-run
        // (including proof generation and self-check) returns. Cancellation
        // therefore happens at the following checkpoint, never mid-operation.
        let should_cancel = || view.last_disposition().is_some();
        let result = generate_candidate_cancellable(
            &view,
            ergo_chain_spec::Network::Mainnet,
            BuildMode::Full,
            &MempoolReadSnapshot::empty(),
            &MINER_PK,
            &MonetarySettings::mainnet(),
            regime.reemission.as_ref(),
            None,
            &DifficultyParams::mainnet(),
            &[],
            &std::collections::BTreeMap::new(),
            &ergo_validation::VotingSettings::mainnet(),
            &[],
            &mut Vec::new(),
            &should_cancel,
        );
        assert!(matches!(result, Err(MiningError::BuildCancelled)));
        assert_eq!(
            view.last_disposition(),
            Some(ergo_state::store::BaseDisposition::Rehydrated)
        );
    }
    assert!(
        base.is_some(),
        "completed proof cleaned shared visited flags"
    );
    let view = CachedSnapshotView::new(&snapshot, &mut base);
    assert_eq!(build_full_surface(&view, &regime), expected);
    assert_eq!(
        view.last_disposition(),
        Some(ergo_state::store::BaseDisposition::Hit)
    );
}

/// `count` boxes and a pooled spend of each that pays its fee in one output.
fn fee_paying_pool(
    regime: &Regime,
    count: usize,
) -> (Vec<ErgoBox>, Vec<ergo_mempool::pool::Entry>) {
    use ergo_mempool::{pool::Entry, types::TxSource};
    use ergo_ser::transaction::transaction_id;

    const FEE: u64 = 1_100_000;
    let tree = read_ergo_tree(&mut VlqReader::new(&[0x08, 0x02, 0x08, 0xd3])).unwrap();
    let fee_tree = read_ergo_tree(&mut VlqReader::new(
        ergo_mempool::validator::MAINNET_FEE_PROPOSITION_BYTES,
    ))
    .unwrap();
    let output = |value, tree: &ergo_ser::ergo_tree::ErgoTree, height| {
        let empty = AdditionalRegisters::empty();
        ErgoBoxCandidate::new(value, tree.clone(), height, Vec::new(), empty).unwrap()
    };
    (0..count)
        .map(|index| {
            let input = ErgoBox {
                candidate: output(100_000_000, &tree, 0),
                transaction_id: ModifierId::from_bytes([0xCC; 32]),
                index: index as u16,
            };
            let height = regime.candidate_height();
            let tx = Transaction {
                inputs: vec![Input {
                    box_id: input.box_id().unwrap(),
                    spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty())
                        .unwrap(),
                }],
                data_inputs: Vec::new(),
                output_candidates: vec![
                    output(100_000_000 - FEE, &tree, height),
                    output(FEE, &fee_tree, height),
                ],
            };
            let bytes = serialize_txs(std::slice::from_ref(&tx)).pop().unwrap();
            let entry = Entry::new(
                Digest32::from_bytes(*transaction_id(&tx).unwrap().as_bytes()),
                Arc::from(bytes.clone()),
                vec![input.box_id().unwrap()],
                Vec::new(),
                Vec::new(),
                FEE,
                1,
                bytes.len() as u32,
                0,
                TxSource::Api,
            );
            (input, entry)
        })
        .unzip()
}

/// With more pooled work than a block holds, the block is full with its fee
/// transaction in it, and no transaction is taken out again for that.
#[test]
fn a_full_block_has_room_for_its_fee_transaction() {
    let regime = Regime::pre_eip27();
    let mut launch = ergo_validation::scala_launch();
    launch.max_block_cost = 400_000;
    let (inputs, entries) = fee_paying_pool(&regime, 40);
    let (_directory, store, _) = synced_store_with_launch(&regime, &inputs, launch, |tip| {
        pack_interlinks(&[ModifierId::from_bytes(*tip)])
    });
    let snapshot = store.committed_snapshot().unwrap().unwrap();
    let pool = MempoolReadSnapshot::from_entries(entries);
    let candidate = ergo_mining::candidate::generate_candidate_with_transactions(
        &snapshot,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        &pool,
        &[],
        &MINER_PK,
        &MonetarySettings::mainnet(),
        None,
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
    )
    .unwrap()
    .unwrap()
    .0;
    let observation = &candidate.observation;
    let cost: u64 = observation
        .transactions
        .iter()
        .map(|tx| tx.validation_cost)
        .sum();
    assert!(cost < 400_000 && cost > 380_000, "{cost}");
    let taken = observation
        .transactions
        .iter()
        .filter(|tx| tx.category == "public")
        .count();
    assert_eq!(observation.excluded.len(), 40 - taken);
    assert!(observation
        .excluded
        .iter()
        .all(|e| e.reason == "cost_budget"));
}

/// Warm synthetic engine benchmark: a fixed parent, fixed script-visible
/// timestamp, 32 independent fee-paying true-script transactions, and a
/// separately primed AVL base for each path. Timed regions include the engine
/// build and publish; solution inspection and byte-parity checks are excluded.
/// This measures repeated identical selection, not live mainnet workloads.
#[test]
#[ignore = "manual synthetic candidate-refresh benchmark"]
fn benchmark_same_parent_full_refresh_proof_reuse() {
    use ergo_mining::{
        engine::build_and_publish_cached, solution::SolutionOutcome,
        state_view::CandidateProofCache, work_message::MinerSolution,
    };

    const COUNT: usize = 32;
    const SAMPLES: usize = 31;
    let regime = Regime::pre_eip27();
    let (inputs, entries) = fee_paying_pool(&regime, COUNT);
    let (_directory, store, tip) = synced_store_with_inputs(&regime, &inputs, |tip| {
        pack_interlinks(&[ModifierId::from_bytes(*tip)])
    });
    let pool = MempoolReadSnapshot::from_entries(entries);
    let expected = {
        let snapshot = store.committed_snapshot().unwrap().unwrap();
        build_full_surface_with_pool(&snapshot, &regime, &pool)
    };
    assert_eq!(expected.metrics.selected_transaction_count, COUNT as u32);
    let mut intent = build_intent(tip, regime.parent_height);
    intent.mempool = Arc::new(pool);
    intent.reason = BuildReason::MempoolRefresh;
    let handles = [handle(&regime), handle(&regime)];
    for handle in &handles {
        handle.set_best_tip(BestTip {
            parent_id: tip,
            chain_seq: 1,
            synced: true,
        });
    }
    let reader = store.reader_handle();
    let mut bases = [None, None];
    let mut cache = CandidateProofCache::default();
    let mut samples = [Vec::new(), Vec::new()];
    for pass in 0..=SAMPLES {
        // Alternate order so neither path always benefits from running second.
        let order = if pass % 2 == 0 { [0, 1] } else { [1, 0] };
        for path in order {
            let started = std::time::Instant::now();
            let mut disposition = None;
            let outcome = if path == 0 {
                build_and_publish(
                    &reader,
                    &handles[path],
                    &intent,
                    BuildMode::Full,
                    Some(&mut bases[path]),
                    || BUILT_AT_MS,
                    |_, _| Vec::new(),
                    &mut disposition,
                )
            } else {
                build_and_publish_cached(
                    &reader,
                    &handles[path],
                    &intent,
                    BuildMode::Full,
                    Some(&mut bases[path]),
                    &mut cache,
                    || BUILT_AT_MS,
                    |_, _| Vec::new(),
                    &mut disposition,
                )
            }
            .unwrap();
            let elapsed = started.elapsed();
            let BuildOutcome::Published { timings, .. } = outcome else {
                panic!("benchmark build did not publish: {outcome:?}");
            };
            assert_eq!(timings.proof_reused, path == 1 && pass != 0);
            if pass > 0 {
                samples[path].push(elapsed);
            }
            let work = handles[path].cached_work_if_synced().unwrap();
            let SolutionOutcome::Accepted(block) = handles[path]
                .verify_solution(
                    &MinerSolution {
                        nonce: [0; 8],
                        pk: None,
                    },
                    &store,
                )
                .unwrap()
            else {
                panic!("difficulty-one fixture solution must expose published block");
            };
            assert_eq!(
                serialize_header(&block.header).unwrap().0,
                expected.header_bytes
            );
            assert_eq!(serialize_txs(&block.transactions), expected.serialized_txs);
            assert_eq!(block.header.state_root, expected.state_root);
            assert_eq!(block.ad_proof_bytes, expected.ad_proof_bytes);
            assert_eq!(block.extension_fields, expected.extension_fields);
            assert_eq!(work.msg, expected.work_msg);
            assert_eq!(work.metrics, expected.metrics);
        }
    }
    for (label, mut durations) in ["without proof reuse", "with proof reuse"]
        .into_iter()
        .zip(samples)
    {
        durations.sort_unstable();
        let median = durations[durations.len() / 2].as_secs_f64() * 1000.0;
        let p95 = durations[(durations.len() * 95).div_ceil(100) - 1].as_secs_f64() * 1000.0;
        eprintln!("{label}: median_ms={median:.3} p95_ms={p95:.3} samples={SAMPLES} txs={COUNT}");
    }
}

#[test]
fn requested_candidate_cancelled_during_input_resolution_produces_no_proof() {
    use ergo_mining::{
        candidate::generate_candidate_with_transactions_cancellable, state_view::CandidateStateView,
    };
    use ergo_ser::ergo_box::read_ergo_box;
    use ergo_ser::transaction::read_transaction;
    use ergo_state::store::StateError;
    use ergo_validation::{
        ActiveProtocolParameters, CheckedTransaction, ErgoValidationSettings, UtxoView,
    };
    use std::cell::Cell;

    struct WatchingView<'a> {
        store: &'a StateStore,
        watched_input: Digest32,
        cancelled: Cell<bool>,
        dry_runs: Cell<usize>,
    }
    impl UtxoView for WatchingView<'_> {
        fn get_box(&self, id: &Digest32) -> Option<ErgoBox> {
            let result = UtxoView::get_box(self.store, id);
            if *id == self.watched_input {
                // This is called from the supplied package's input resolution,
                // after emission validation and after package selection starts.
                self.cancelled.set(true);
            }
            result
        }
    }
    impl CandidateStateView for WatchingView<'_> {
        fn emission_identity(
            &self,
            tip: &[u8; 32],
        ) -> Result<Option<Option<Digest32>>, StateError> {
            CandidateStateView::emission_identity(self.store, tip)
        }
        fn best_full_block_id(&self) -> [u8; 32] {
            CandidateStateView::best_full_block_id(self.store)
        }
        fn best_full_block_height(&self) -> u32 {
            CandidateStateView::best_full_block_height(self.store)
        }
        fn get_header_bytes(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
            CandidateStateView::get_header_bytes(self.store, id)
        }
        fn header_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError> {
            CandidateStateView::header_id_at_height(self.store, height)
        }
        fn block_section(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
            CandidateStateView::block_section(self.store, id)
        }
        fn last_applied_chain_window_10(&self) -> Result<[Header; 10], StateError> {
            CandidateStateView::last_applied_chain_window_10(self.store)
        }
        fn tip_snapshot_params(
            &self,
        ) -> Result<(ActiveProtocolParameters, ErgoValidationSettings), StateError> {
            CandidateStateView::tip_snapshot_params(self.store)
        }
        fn candidate_dry_run(
            &self,
            checked: &[CheckedTransaction],
        ) -> Result<(ADDigest, Vec<u8>, [u8; 32]), StateError> {
            self.dry_runs.set(self.dry_runs.get() + 1);
            CandidateStateView::candidate_dry_run(self.store, checked)
        }
        fn mode2_trust_first_epoch_armed(&self) -> Result<bool, StateError> {
            CandidateStateView::mode2_trust_first_epoch_armed(self.store)
        }
    }

    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/mining/requested_transactions_scala_6_0_6.json"
    ))
    .unwrap();
    let input = read_ergo_box(&mut VlqReader::new(
        &hex::decode(fixture["input_box"].as_str().unwrap()).unwrap(),
    ))
    .unwrap();
    let requested: Vec<_> = fixture["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .take(2)
        .map(|tx| {
            read_transaction(&mut VlqReader::new(
                &hex::decode(tx.as_str().unwrap()).unwrap(),
            ))
            .unwrap()
        })
        .collect();
    let miner_key: [u8; 33] = hex::decode(fixture["miner_pk"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let regime = Regime::pre_eip27();
    let (_directory, store, tip) =
        synced_store_with_inputs(&regime, std::slice::from_ref(&input), |tip| {
            pack_interlinks(&[ModifierId::from_bytes(*tip)])
        });
    let view = WatchingView {
        store: &store,
        watched_input: input.box_id().unwrap(),
        cancelled: Cell::new(false),
        dry_runs: Cell::new(0),
    };
    let result = generate_candidate_with_transactions_cancellable(
        &view,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        &MempoolReadSnapshot::empty(),
        &requested,
        &miner_key,
        &MonetarySettings::mainnet(),
        None,
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
        &[],
        &ergo_mining::policy::BlockPolicy::default(),
        0,
        0,
        &|| view.cancelled.get(),
    );
    assert!(
        view.cancelled.get(),
        "supplied input resolution must have started"
    );
    assert!(matches!(result, Err(MiningError::BuildCancelled)));
    assert_eq!(
        view.dry_runs.get(),
        0,
        "cancelled package must not generate AVL evidence"
    );
    assert_eq!(store.chain_state().best_full_block_id, tip);
    assert!(UtxoView::get_box(&store, &input.box_id().unwrap()).is_some());

    // The cancelled attempt left no mutation behind; retrying on the unchanged
    // committed view produces both valid signed transactions and their proofs.
    let (_, work, _) = generate_candidate_with_transactions_cancellable(
        &store,
        ergo_chain_spec::Network::Mainnet,
        BuildMode::Full,
        &MempoolReadSnapshot::empty(),
        &requested,
        &miner_key,
        &MonetarySettings::mainnet(),
        None,
        None,
        &DifficultyParams::mainnet(),
        &[],
        &std::collections::BTreeMap::new(),
        &ergo_validation::VotingSettings::mainnet(),
        &[],
        &mut Vec::new(),
        &[],
        &ergo_mining::policy::BlockPolicy::default(),
        0,
        0,
        &|| false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(work.proof.unwrap().tx_proofs.len(), 2);
}

#[test]
fn requested_lender_jobs_skip_the_operator_storage_rent_sweep() {
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store(&regime);
    for operator_owned in [false, true] {
        let handle = handle(&regime).with_rent_config(true, 64);
        handle.set_best_tip(BestTip {
            parent_id: tip,
            chain_seq: 1,
            synced: true,
        });
        let mut intent = build_intent(tip, regime.parent_height);
        intent.reason = BuildReason::Requested;
        intent.operator_owned = operator_owned;
        let called = std::cell::Cell::new(false);
        let outcome = ergo_mining::engine::build_requested_and_publish_cached(
            &store.reader_handle(),
            &handle,
            &intent,
            &[],
            &[],
            &|| false,
            None,
            &mut ergo_mining::state_view::CandidateProofCache::default(),
            || BUILT_AT_MS,
            |_, _| {
                called.set(true);
                vec![]
            },
            &mut None,
        )
        .unwrap();
        let BuildOutcome::Published { template_seq, .. } = outcome else {
            panic!("{outcome:?}")
        };
        assert_eq!(
            called.get(),
            operator_owned,
            "rent resolver follows frozen ownership"
        );
        let template = handle
            .inspect_template(None, Some(template_seq))
            .unwrap()
            .template;
        assert_eq!(
            template.candidate.observation.operator_owned,
            operator_owned
        );
        assert!(template
            .candidate
            .observation
            .transactions
            .iter()
            .all(|tx| tx.category != "rent"));
    }
}

#[test]
fn requested_foreign_build_ignores_operator_generation_changes() {
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store(&regime);
    for operator_owned in [false, true] {
        let handle = handle(&regime);
        handle.set_best_tip(BestTip {
            parent_id: tip,
            chain_seq: 1,
            synced: true,
        });
        let mut intent = build_intent(tip, regime.parent_height);
        intent.reason = BuildReason::Requested;
        intent.operator_owned = operator_owned;
        handle.withdraw_private_transactions(&std::collections::HashSet::new(), true);
        let outcome = ergo_mining::engine::build_requested_and_publish_cached(
            &store.reader_handle(),
            &handle,
            &intent,
            &[],
            &[],
            &|| false,
            None,
            &mut ergo_mining::state_view::CandidateProofCache::default(),
            || BUILT_AT_MS,
            |_, _| vec![],
            &mut None,
        )
        .unwrap();
        if operator_owned {
            assert_eq!(outcome, BuildOutcome::DroppedStale);
        } else {
            assert!(
                matches!(outcome, BuildOutcome::Published { .. }),
                "{outcome:?}"
            );
        }
    }
}

#[test]
fn requested_parse_cancellation_is_a_stale_build() {
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store(&regime);
    let handle = handle(&regime);
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: true,
    });
    let mut intent = build_intent(tip, regime.parent_height);
    intent.reason = BuildReason::Requested;
    let checks = std::cell::Cell::new(0);
    let cancelled = || {
        checks.set(checks.get() + 1);
        checks.get() >= 2
    };
    let outcome = ergo_mining::engine::build_requested_and_publish_cached(
        &store.reader_handle(),
        &handle,
        &intent,
        &[vec![]],
        &[],
        &cancelled,
        None,
        &mut ergo_mining::state_view::CandidateProofCache::default(),
        || BUILT_AT_MS,
        |_, _| vec![],
        &mut None,
    )
    .unwrap();
    assert_eq!(outcome, BuildOutcome::DroppedStale);
    assert!(handle.inspect_history().is_empty());
}

#[test]
fn requested_worker_reuse_matches_frozen_ownership() {
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) = synced_store(&regime);
    let handle = handle(&regime);
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: true,
    });
    let mut intent = build_intent(tip, regime.parent_height);
    intent.reason = BuildReason::Requested;
    let mut sequences = Vec::new();
    for operator_owned in [false, true, false, true] {
        intent.operator_owned = operator_owned;
        let outcome = ergo_mining::engine::build_requested_and_publish_cached(
            &store.reader_handle(),
            &handle,
            &intent,
            &[],
            &[],
            &|| false,
            None,
            &mut ergo_mining::state_view::CandidateProofCache::default(),
            || BUILT_AT_MS,
            |_, _| vec![],
            &mut None,
        )
        .unwrap();
        let BuildOutcome::Published { template_seq, .. } = outcome else {
            panic!("{outcome:?}")
        };
        let job = handle.inspect_template(None, Some(template_seq)).unwrap();
        assert_eq!(
            job.template.candidate.observation.operator_owned,
            operator_owned
        );
        sequences.push(template_seq);
    }
    assert_ne!(sequences[0], sequences[1]);
    assert_eq!(sequences[0], sequences[2]);
    assert_eq!(sequences[1], sequences[3]);
}

#[test]
fn same_parent_rebuild_with_unchanged_content_keeps_the_served_template() {
    use ergo_mining::{engine::build_and_publish_cached, state_view::CandidateProofCache};

    let regime = Regime::pre_eip27();
    let (_directory, store, tip) = synced_store(&regime);
    let handle = handle(&regime);
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: true,
    });
    let mut intent = build_intent(tip, regime.parent_height);
    let mut sequences = Vec::new();
    for (reason, built_at) in [
        (BuildReason::Tip, BUILT_AT_MS),
        (BuildReason::MempoolRefresh, BUILT_AT_MS + 5_000),
        (BuildReason::MempoolRefresh, BUILT_AT_MS + 10_000),
    ] {
        intent.reason = reason;
        let outcome = build_and_publish_cached(
            &store.reader_handle(),
            &handle,
            &intent,
            BuildMode::Full,
            None,
            &mut CandidateProofCache::default(),
            move || built_at,
            |_, _| Vec::new(),
            &mut None,
        )
        .unwrap();
        let BuildOutcome::Published { template_seq, .. } = outcome else {
            panic!("{outcome:?}")
        };
        sequences.push(template_seq);
    }
    // Only the timestamp moved: the first template keeps being served and
    // the history holds one job.
    assert_eq!(sequences, [sequences[0]; 3]);
    assert_eq!(handle.inspect_history().len(), 1);
}

/// An input guarded by `sigmaProp(CONTEXT.minerPubKey == G)`, and a pooled
/// transaction spending it with id `id`. It passes under the mempool's
/// predicted context (generator point as miner key) and fails under a
/// candidate with any other key.
fn miner_key_spend(id: Digest32) -> (ErgoBox, ergo_mempool::pool::Entry) {
    miner_key_spend_from(id, 0xCE)
}

/// [`miner_key_spend`] with an input distinct for each `seed`.
fn miner_key_spend_from(id: Digest32, seed: u8) -> (ErgoBox, ergo_mempool::pool::Entry) {
    use ergo_mempool::{pool::Entry, types::TxSource};
    use ergo_ser::{
        ergo_tree::ErgoTree,
        opcode::{Expr, IrNode, Payload},
        sigma_type::SigmaType,
        sigma_value::{CollValue, SigmaValue, SECP256K1_GENERATOR},
    };
    let tree = ErgoTree {
        version: 0,
        has_size: true,
        constant_segregation: false,
        reserved_header_bits: 0,
        has_deserialize: Default::default(),
        read_types: Default::default(),
        constants: vec![],
        body: Expr::Op(IrNode {
            opcode: 0xD1,
            payload: Payload::One(Box::new(Expr::Op(IrNode {
                opcode: 0x93,
                payload: Payload::Two(
                    Box::new(Expr::Op(IrNode {
                        opcode: 0xAC,
                        payload: Payload::Zero,
                    })),
                    Box::new(Expr::Const {
                        tpe: SigmaType::coll(SigmaType::SByte),
                        val: SigmaValue::Coll(CollValue::Bytes(SECP256K1_GENERATOR.to_vec())),
                    }),
                ),
            }))),
        }),
    };
    let input = ErgoBox {
        candidate: ErgoBoxCandidate::new(
            100_000_000,
            tree.clone(),
            0,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap(),
        transaction_id: ModifierId::from_bytes([seed; 32]),
        index: 0,
    };
    let tx = Transaction {
        inputs: vec![Input {
            box_id: input.box_id().unwrap(),
            spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
        }],
        data_inputs: vec![],
        output_candidates: vec![ErgoBoxCandidate::new(
            100_000_000,
            tree,
            PARENT_HEIGHT + 1,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap()],
    };
    let raw = serialize_txs(std::slice::from_ref(&tx)).pop().unwrap();
    let entry = Entry {
        tx_id: id,
        size_bytes: raw.len() as u32,
        bytes: Arc::from(raw.into_boxed_slice()),
        inputs: vec![input.box_id().unwrap()],
        outputs: vec![],
        parents_in_pool: vec![],
        output_boxes: vec![].into(),
        fee: 0,
        weight: 0,
        cost: 1,
        source: TxSource::Api,
        created_at: std::time::Instant::now(),
        last_checked_at: std::time::Instant::now(),
    };
    (input, entry)
}

/// A synced store at `parent_height` holding `input`, with the handle's tip
/// moved to it, and a Full-build intent on it that sees `entry`.
fn parent_with_pooled(
    handle: &MiningHandle,
    parent_height: u32,
    input: &ErgoBox,
    entry: &ergo_mempool::pool::Entry,
) -> (tempfile::TempDir, StateStore, BuildIntent) {
    let regime = Regime {
        parent_height,
        ..Regime::pre_eip27()
    };
    let (dir, store, tip) = synced_store_with_inputs(&regime, std::slice::from_ref(input), |tip| {
        pack_interlinks(&[ModifierId::from_bytes(*tip)])
    });
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: u64::from(parent_height),
        synced: true,
    });
    let mut intent = build_intent(tip, parent_height);
    intent.mempool = Arc::new(MempoolReadSnapshot::from_entries(vec![entry.clone()]));
    (dir, store, intent)
}

fn publish_full(store: &StateStore, handle: &MiningHandle, intent: &BuildIntent) {
    let outcome = build_and_publish(
        &store.reader_handle(),
        handle,
        intent,
        BuildMode::Full,
        None,
        || BUILT_AT_MS,
        |_, _| Vec::new(),
        &mut None,
    )
    .unwrap();
    assert!(
        matches!(outcome, BuildOutcome::Published { .. }),
        "{outcome:?}"
    );
}

/// A pooled transaction that passes under the mempool's predicted context but
/// fails under this node's candidate context is validated once per parent:
/// the engine keeps the result on the handle, so a later Full build on the
/// same parent skips it and does not report it again.
#[test]
fn full_builds_on_one_parent_validate_a_candidate_context_failure_once() {
    let id = Digest32::from_bytes([0xDE; 32]);
    let (input, entry) = miner_key_spend(id);
    let handle = handle(&Regime::pre_eip27());
    let (_dir, store, mut intent) = parent_with_pooled(&handle, PARENT_HEIGHT, &input, &entry);
    for (reason, expected_suspects) in [
        (BuildReason::Startup, vec![id]),
        (BuildReason::MempoolRefresh, vec![]),
    ] {
        intent.reason = reason;
        publish_full(&store, &handle, &intent);
        assert_eq!(handle.take_suspects(), expected_suspects, "{reason:?}");
    }
    assert!(
        handle.take_candidate_evictions().is_empty(),
        "one parent is not enough"
    );
}

/// Full builds on consecutive parents, each failing the transaction under the
/// candidate context, queue its eviction on the handle at the third parent.
#[test]
fn full_builds_on_consecutive_parents_queue_the_eviction() {
    use ergo_mining::candidate_failures::CANDIDATE_FAILURE_EVICTION_HEIGHTS;
    let id = Digest32::from_bytes([0xDE; 32]);
    let (input, entry) = miner_key_spend(id);
    let handle = handle(&Regime::pre_eip27());
    for step in 0..CANDIDATE_FAILURE_EVICTION_HEIGHTS {
        assert!(handle.take_candidate_evictions().is_empty(), "step {step}");
        let (_dir, store, intent) =
            parent_with_pooled(&handle, PARENT_HEIGHT + step, &input, &entry);
        publish_full(&store, &handle, &intent);
        assert_eq!(handle.take_suspects(), vec![id], "step {step}");
    }
    assert_eq!(handle.take_candidate_evictions(), vec![id]);
}

/// A requested build under a reward key that is not this node's leaves the
/// kept results alone. Here the requested key is the generator point, under
/// which the transaction passes: it must neither reset the failure count nor
/// clear the per-parent skip of the node's own builds.
#[test]
fn requested_builds_under_another_key_leave_the_kept_results_alone() {
    use ergo_mining::candidate_failures::CANDIDATE_FAILURE_EVICTION_HEIGHTS;
    let id = Digest32::from_bytes([0xDE; 32]);
    let (input, entry) = miner_key_spend(id);
    let handle = handle(&Regime::pre_eip27());
    for step in 0..CANDIDATE_FAILURE_EVICTION_HEIGHTS {
        assert!(handle.take_candidate_evictions().is_empty(), "step {step}");
        let (_dir, store, mut intent) =
            parent_with_pooled(&handle, PARENT_HEIGHT + step, &input, &entry);
        publish_full(&store, &handle, &intent);
        assert_eq!(handle.take_suspects(), vec![id], "step {step}");

        let mut foreign = intent.clone();
        foreign.reason = BuildReason::Requested;
        foreign.operator_owned = false;
        foreign.miner_pk = ergo_ser::sigma_value::SECP256K1_GENERATOR;
        let outcome = ergo_mining::engine::build_requested_and_publish_cached(
            &store.reader_handle(),
            &handle,
            &foreign,
            &[],
            &[],
            &|| false,
            None,
            &mut ergo_mining::state_view::CandidateProofCache::default(),
            || BUILT_AT_MS,
            |_, _| vec![],
            &mut None,
        )
        .unwrap();
        let BuildOutcome::Published { template_seq, .. } = outcome else {
            panic!("{outcome:?}")
        };
        let job = handle.inspect_template(None, Some(template_seq)).unwrap();
        assert_eq!(
            job.template.candidate.observation.transactions.len(),
            2,
            "the transaction passes under the requested key: step {step}"
        );
        assert!(handle.take_suspects().is_empty(), "step {step}");

        // The node's own refresh on the same parent still skips it.
        intent.reason = BuildReason::MempoolRefresh;
        publish_full(&store, &handle, &intent);
        assert!(handle.take_suspects().is_empty(), "step {step}");
    }
    assert_eq!(handle.take_candidate_evictions(), vec![id]);
}

/// A Full build whose selection spends its budget for failed validations and
/// leaves transactions for a later build bumps the handle's count by one; the
/// node treats that like a pool change and schedules a same-parent refresh.
/// A build whose parent is no longer the live tip when it finishes does not
/// count, nor does one cancelled because the tip moved during selection.
#[test]
fn a_full_build_that_left_work_is_counted_while_its_parent_is_live() {
    use std::cell::Cell;
    // A maximum block cost of 200,000 holds the emission transaction, and
    // about sixteen failing validations spend the budget for them.
    const FAILING: u8 = 24;
    let mut launch = ergo_validation::scala_launch();
    launch.max_block_cost = 200_000;
    let spends: Vec<_> = (0..FAILING)
        .map(|n| miner_key_spend_from(Digest32::from_bytes([0xD0 ^ n; 32]), 0x40 + n))
        .collect();
    let inputs: Vec<_> = spends.iter().map(|(input, _)| input.clone()).collect();
    let entries: Vec<_> = spends.into_iter().map(|(_, entry)| entry).collect();

    // Each run uses a fresh handle and store, so the runs see the same
    // sequence of cancellation checks. `move_tip_at` moves the handle's tip
    // to another parent during that check.
    let run = |move_tip_at: Option<usize>| {
        let regime = Regime::pre_eip27();
        let (_dir, store, tip) =
            synced_store_with_launch(&regime, &inputs, launch.clone(), |tip| {
                pack_interlinks(&[ModifierId::from_bytes(*tip)])
            });
        let handle = handle(&regime);
        handle.set_best_tip(BestTip {
            parent_id: tip,
            chain_seq: 1,
            synced: true,
        });
        let mut intent = build_intent(tip, regime.parent_height);
        intent.reason = BuildReason::MempoolRefresh;
        intent.mempool = Arc::new(MempoolReadSnapshot::from_entries(entries.clone()));
        let checks = Cell::new(0usize);
        let cancelled = || {
            checks.set(checks.get() + 1);
            if Some(checks.get()) == move_tip_at {
                handle.set_best_tip(BestTip {
                    parent_id: [0xEE; 32],
                    chain_seq: 2,
                    synced: true,
                });
            }
            false
        };
        let outcome = ergo_mining::engine::build_requested_and_publish_cached(
            &store.reader_handle(),
            &handle,
            &intent,
            &[],
            &[],
            &cancelled,
            None,
            &mut ergo_mining::state_view::CandidateProofCache::default(),
            || BUILT_AT_MS,
            |_, _| vec![],
            &mut None,
        )
        .unwrap();
        // Once the tip has moved, a check stops before calling `cancelled`.
        (outcome, checks.get(), handle.builds_that_left_work())
    };

    let (outcome, checks, count) = run(None);
    assert!(
        matches!(outcome, BuildOutcome::Published { .. }),
        "{outcome:?}"
    );
    assert_eq!(count, 1, "the build left work on the live parent");

    // One check runs after the note, before publishing. The tip moves at the
    // check before it, the last one during candidate generation: generation
    // finishes, but the parent is no longer live when the build would note
    // the left work, and the check before publishing drops the build.
    let (outcome, _, count) = run(Some(checks - 1));
    assert!(matches!(outcome, BuildOutcome::DroppedStale), "{outcome:?}");
    assert_eq!(count, 0, "a build on a stale parent does not count");

    // The tip moves one check earlier: the last check during generation
    // cancels the build.
    let (outcome, _, count) = run(Some(checks - 2));
    assert!(matches!(outcome, BuildOutcome::DroppedStale), "{outcome:?}");
    assert_eq!(count, 0, "a cancelled build does not count");
}

/// A build dropped after its selection still reports the failures the kept
/// results make later builds on the parent skip, so the report is not lost
/// with the build: the failure is reported once across the dropped build and
/// its replacement. The checks tried are the first one, the last one before
/// publishing, and those a search tries to find the first check after the
/// failure is recorded, which end with that check and the one before it.
#[test]
fn a_dropped_build_still_reports_the_failures_later_builds_skip() {
    use std::cell::Cell;
    let id = Digest32::from_bytes([0xDE; 32]);
    let (input, entry) = miner_key_spend(id);
    let build = |handle: &MiningHandle,
                 store: &StateStore,
                 intent: &BuildIntent,
                 cancel_from: Option<usize>| {
        let checks = Cell::new(0usize);
        let cancelled = || {
            checks.set(checks.get() + 1);
            cancel_from.is_some_and(|from| checks.get() >= from)
        };
        let outcome = ergo_mining::engine::build_requested_and_publish_cached(
            &store.reader_handle(),
            handle,
            intent,
            &[],
            &[],
            &cancelled,
            None,
            &mut ergo_mining::state_view::CandidateProofCache::default(),
            || BUILT_AT_MS,
            |_, _| vec![],
            &mut None,
        )
        .unwrap();
        (outcome, checks.get())
    };
    let setup = || {
        let handle = handle(&Regime::pre_eip27());
        let (dir, store, mut intent) = parent_with_pooled(&handle, PARENT_HEIGHT, &input, &entry);
        intent.reason = BuildReason::MempoolRefresh;
        (handle, dir, store, intent)
    };

    let total = {
        let (handle, _dir, store, intent) = setup();
        let (outcome, checks) = build(&handle, &store, &intent, None);
        assert!(
            matches!(outcome, BuildOutcome::Published { .. }),
            "{outcome:?}"
        );
        assert_eq!(handle.take_suspects(), vec![id]);
        checks
    };
    // Drop a build at check `cancel_from`, then build again on the parent.
    // Returns whether the dropped build left the failure in the kept results:
    // the replacement then skips the transaction and runs fewer checks.
    let dropped_then_replaced = |cancel_from: usize| {
        let (handle, _dir, store, intent) = setup();
        let (outcome, _) = build(&handle, &store, &intent, Some(cancel_from));
        assert!(
            matches!(outcome, BuildOutcome::DroppedStale),
            "check {cancel_from}: {outcome:?}"
        );
        let (outcome, checks) = build(&handle, &store, &intent, None);
        assert!(
            matches!(outcome, BuildOutcome::Published { .. }),
            "check {cancel_from}: {outcome:?}"
        );
        assert_eq!(handle.take_suspects(), vec![id], "check {cancel_from}");
        checks < total
    };
    // Search for the first check after the failure is recorded; every check
    // tried is also a case. The search ends having tried both that check and
    // the one before it.
    assert!(!dropped_then_replaced(1));
    assert!(dropped_then_replaced(total));
    let (mut before, mut after) = (1, total);
    while after - before > 1 {
        let middle = before + (after - before) / 2;
        if dropped_then_replaced(middle) {
            after = middle;
        } else {
            before = middle;
        }
    }
    assert!(after < total, "the failure is recorded during generation");
}

/// A build reports a failure the kept results record right after selection,
/// and the rest of its suspects with the published candidate; each failure is
/// reported once. Here the node drains the suspects at every cancellation
/// check, so a second report would show. The second build, a same-parent
/// refresh with one new failing transaction, keeps the served template
/// (the block content is unchanged) and also reports its failure once.
#[test]
fn each_candidate_failure_is_reported_once_per_build() {
    use std::cell::RefCell;
    let first = Digest32::from_bytes([0xDE; 32]);
    let second = Digest32::from_bytes([0xDF; 32]);
    let (first_input, first_entry) = miner_key_spend_from(first, 0x51);
    let (second_input, second_entry) = miner_key_spend_from(second, 0x52);
    let regime = Regime::pre_eip27();
    let (_dir, store, tip) =
        synced_store_with_inputs(&regime, &[first_input, second_input], |tip| {
            pack_interlinks(&[ModifierId::from_bytes(*tip)])
        });
    let handle = handle(&regime);
    handle.set_best_tip(BestTip {
        parent_id: tip,
        chain_seq: 1,
        synced: true,
    });
    let mut intent = build_intent(tip, regime.parent_height);
    intent.reason = BuildReason::MempoolRefresh;
    let reported = RefCell::new(Vec::new());
    let drain = || {
        reported.borrow_mut().extend(handle.take_suspects());
        false
    };
    let mut sequences = Vec::new();
    for (pool, expected) in [
        (vec![first_entry.clone()], vec![first]),
        (vec![first_entry, second_entry], vec![second]),
    ] {
        intent.mempool = Arc::new(MempoolReadSnapshot::from_entries(pool));
        let outcome = ergo_mining::engine::build_requested_and_publish_cached(
            &store.reader_handle(),
            &handle,
            &intent,
            &[],
            &[],
            &drain,
            None,
            &mut ergo_mining::state_view::CandidateProofCache::default(),
            || BUILT_AT_MS,
            |_, _| vec![],
            &mut None,
        )
        .unwrap();
        let BuildOutcome::Published { template_seq, .. } = outcome else {
            panic!("{outcome:?}")
        };
        sequences.push(template_seq);
        drain();
        assert_eq!(reported.take(), expected);
    }
    assert_eq!(sequences[0], sequences[1], "the served template is kept");
}

/// A transaction whose eviction is queued and that passes a later build
/// before the node drains the queue is withdrawn from the queue. Here the
/// reward key changes to one under which the transaction passes.
#[test]
fn a_pass_withdraws_a_queued_candidate_eviction() {
    use ergo_mining::candidate_failures::CANDIDATE_FAILURE_EVICTION_HEIGHTS;
    let id = Digest32::from_bytes([0xDE; 32]);
    let (input, entry) = miner_key_spend(id);
    let handle = handle(&Regime::pre_eip27());
    let mut last = None;
    for step in 0..CANDIDATE_FAILURE_EVICTION_HEIGHTS {
        let (dir, store, intent) =
            parent_with_pooled(&handle, PARENT_HEIGHT + step, &input, &entry);
        publish_full(&store, &handle, &intent);
        last = Some((dir, store, intent));
    }
    assert_eq!(handle.queued_candidate_evictions(), vec![id]);
    let (_dir, store, mut intent) = last.unwrap();
    intent.miner_pk = ergo_ser::sigma_value::SECP256K1_GENERATOR;
    intent.reason = BuildReason::MempoolRefresh;
    publish_full(&store, &handle, &intent);
    assert!(handle.take_candidate_evictions().is_empty());
    let job = handle.inspect_template(None, None).unwrap();
    assert_eq!(
        job.template.candidate.observation.transactions.len(),
        2,
        "the transaction is in the candidate"
    );
}
