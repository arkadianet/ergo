//! Node-level end-to-end mining: boot a real `run_inner` node already at a
//! synced UTXO tip with trivial difficulty, then drive the full external-miner
//! path over raw HTTP — serve a candidate, CPU-solve it, submit the solution,
//! and watch the booted node's tip advance.
//!
//! This covers the seam no other test reaches. `ergo-mining`'s
//! `engine_published_parity` proves the synthetic chain drives
//! `generate_candidate` to `Published` at the `StateStore` level, and
//! `ergo-state`'s `committed_snapshot_parity` proves the off-loop snapshot
//! matches the on-loop store. Both stop below `run_inner`. The two genuinely
//! unexercised parts here are:
//!
//! 1. The synthetic chain surviving the node's **boot hydration** — boot
//!    rebuilds in-memory block context from HEADERS + HEADER_META and runs a
//!    HEADER_META backfill that walks the best-header chain back to height 1
//!    with no gaps, so the chain must be a full, contiguous height-1..=N chain
//!    whose stored header timestamps match the HEADER_META the test-apply path
//!    synthesizes — neither of which `engine_published_parity`'s window-only,
//!    far-future-timestamp seed satisfies (see `seed_synced_chain` /
//!    `meta_timestamp` for the two boot-hydration adaptations that were needed).
//! 2. The submit path's **authoritative re-verification** inside the action
//!    loop: `verify_solution` → `prepare_mined_block` → `process_header_cfg`,
//!    which re-runs PoW (`verify_pow_solution`, strict `hit >= target`
//!    rejection), re-derives `n_bits` off the parent epoch headers, and checks
//!    `height == parent + 1` before the executor's `AssembleBlock` applies and
//!    advances the tip.
//!
//! The chain mirrors `engine_published_parity::synced_store` for the candidate-
//! build inputs — a trivially-spendable emission box seeded into genesis, the
//! parent block's BlockTransactions + Extension sections, the last-10 window and
//! `synced(tip)` gate — but seeds the full height-1..=14 chain (boot needs it)
//! at a `block_version = 2` voted-params row (so the candidate's header version,
//! its Autolykos v2 PoW, and the v2 solution layout all agree — a v1 header
//! breaks the submit-path header decode). Height 15 (parent 14) keeps difficulty
//! on the non-recalc path (parent reuses its own `n_bits`) and clear of any
//! epoch / hard-fork boundary, so the submit-path `next_n_bits` re-derivation
//! off the synthetic parent returns the same trivial value the candidate
//! carries.
//!
//! Difficulty MUST be trivial (`n_bits = 0x01010000`, target = secp256k1
//! order): the submit path re-verifies PoW for real, so a single-threaded CPU
//! solve is only viable at difficulty 1, where the first nonce essentially
//! always satisfies `hit < target`.
//!
//! **Successive candidates against canonical-extension parents.** After the
//! mined block applies and the tip advances to N+1, the action loop signals the
//! engine to build the N+2 candidate. That build re-reads N+1's stored Extension
//! via `ergo_mining::candidate::unpack_interlinks_from_extension`, which decodes
//! the canonical `ergo_ser::extension::write_extension` layout (`[32-byte
//! header_id][u16 n_fields]` then per field `[2-byte key][u8 val_len][val]`) —
//! the same layout `store_mined_sections` and peer-block ingest (`ergo_sync::
//! block_proc`) persist. The parser recovers the full interlinks vector, so the
//! engine hands a non-empty vector to `update_interlinks` and builds the next
//! candidate for N+2. `engine_builds_second_candidate_after_block_applies`
//! pins this end-to-end: it solves + submits a block, then serves a candidate
//! for the new tip — exercising a build whose parent is a real applied block's
//! canonical extension.

use super::common;

use std::time::Duration;

use num_bigint::BigUint;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use ergo_crypto::autolykos::common::calc_n;
use ergo_crypto::autolykos::v2::hit_for_v2;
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
use ergo_ser::transaction::Transaction;
use ergo_state::store::StateStore;
use ergo_validation::popow::algos::pack_interlinks;

use common::{make_test_config, spawn_node};
use ergo_node::RunHandle;

// ----- chain-construction constants (mirroring engine_published_parity) -----

/// Compressed secp256k1 point used as the miner pubkey throughout. `0x02`-
/// prefixed all-`0x02` bytes is the same placeholder the reward/parity tests
/// use; it round-trips through `GroupElement::from` and header serialization.
const MINER_PK: [u8; 33] = [0x02u8; 33];

/// Parent (tip) height. The candidate is built for `PARENT_HEIGHT + 1 = 15`:
/// ≥ 10 so the last-10 window holds, not a 1024-multiple (non-epoch), parent
/// height 14 not a 1024-multiple (difficulty non-recalc → parent `n_bits`
/// reused), far below the v2 / EIP-37 boundaries.
const PARENT_HEIGHT: u32 = 14;

/// Candidate height the node mines.
const CANDIDATE_HEIGHT: u32 = PARENT_HEIGHT + 1;

/// Header version the synthetic chain (and thus the candidate) carries.
const HEADER_VERSION: u8 = 2;

/// Trivial compact-bits: difficulty 1, target = secp256k1 order. Round-trips
/// through decode→encode unchanged, so the non-recalc difficulty path
/// reproduces it verbatim as the candidate's `n_bits`, and the submit-path
/// `next_n_bits` re-derivation off the parent returns the same value. The first
/// nonce essentially always satisfies `hit < target` here.
const N_BITS: u32 = 0x01010000;

/// Emission-box value: comfortably above the per-block miner reward at a
/// fixed-rate-window height (67.5 ERG) and the structural min-value floor.
const EMISSION_BOX_VALUE: u64 = 73_000_000_000_000;

// ----- chain construction -----

/// The emission tx the parent block "applied": one input (the genesis emission
/// box id) and `output[0]` = the emission box the candidate will consume. A
/// second output keeps the coinbase shape close to real, but only `output[0]`
/// matters for emission-box discovery.
fn parent_emission_tx() -> Transaction {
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
        PARENT_HEIGHT,
        Vec::new(),
        AdditionalRegisters::empty(),
        vec![0x00],
    );
    let miner_out = ErgoBoxCandidate::from_trusted_raw_parts(
        65_000_000_000,
        tree,
        tree_bytes,
        PARENT_HEIGHT,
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
/// `lookup_emission_box_from_parent` reconstructs it.
fn emission_box_from(tx: &Transaction) -> ErgoBox {
    let bts = ergo_ser::transaction::bytes_to_sign(tx).expect("bytes_to_sign");
    let tx_id: ModifierId = ergo_primitives::digest::blake2b256(&bts).into();
    ErgoBox {
        candidate: tx.output_candidates[0].clone(),
        transaction_id: tx_id,
        index: 0,
    }
}

/// Header for `height`, chained to `parent_id`, carrying the committed
/// `state_root` and caller-chosen section digests. `timestamp` is supplied so
/// the parent sits near wall-clock now (see the module doc: keeps the candidate
/// timestamp inside the future-timestamp drift cap the submit path enforces).
fn header(
    height: u32,
    parent_id: ModifierId,
    state_root: ADDigest,
    transactions_root: Digest32,
    extension_root: Digest32,
    timestamp: u64,
) -> Header {
    Header {
        version: HEADER_VERSION,
        parent_id,
        ad_proofs_root: Digest32::from_bytes([0u8; 32]),
        transactions_root,
        state_root,
        timestamp,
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

fn write_box_bytes(b: &ErgoBox) -> Vec<u8> {
    let mut w = VlqWriter::new();
    write_ergo_box(&mut w, b).expect("serialize emission box");
    w.result()
}

/// HEADER_META timestamp the test-apply persist path stamps for height `h`
/// (`ergo-state` `persist.rs`: `1_700_000_000 + height`). The header bytes the
/// candidate build and the boot hydration read MUST carry this same value, or
/// boot's `hydrate_from_store` trips `MetaTimestampMismatch` comparing the
/// re-parsed header timestamp against the synthesized meta row. (It is a
/// seconds-magnitude value used as ms — i.e. ~1970 — so it stays comfortably in
/// the past: the candidate timestamp `max(now_ms, parent.ts + 1)` resolves to
/// wall-clock `now_ms`, monotonic above the parent and inside the
/// future-timestamp drift cap the submit path enforces.)
fn meta_timestamp(h: u32) -> u64 {
    1_700_000_000 + h as u64
}

/// Mainnet launch params with `block_version` bumped to 2 — the Autolykos-v2
/// header era. The seed store is opened with these so the height-0 voted-params
/// row (seeded by `reconcile_voted_params` from the launch params) reports
/// version 2, and the store's active params therefore report version 2 at every
/// tip below the first epoch boundary.
///
/// This matters because the candidate's header version is
/// `active_params.block_version`. With the stock launch row (block_version 1, a
/// v1-era default) the candidate builds a VERSION-1 header, whose Autolykos V1
/// solution layout (`pk + w + nonce + d`) does not match the V2 solution
/// `verify_solution` reconstructs (`pk + nonce`); the submit path then fails
/// decoding the re-serialized header (`process_header: UnexpectedEnd … needed
/// 33`, the missing `w` group element). A v2 active-params row aligns the
/// header version, the PoW (`hit_for_v2`), and the solution layout. The node's
/// own boot opens the same redb file with stock (v1) launch params, but
/// `reconcile_voted_params` only seeds the height-0 row when absent, so the
/// v2 row this writes survives. Only the version differs from the mainnet
/// launch default; every other field stays as the emission-tx validation
/// expects, and `epoch_start_height` stays 0 so it keys the height-0 row.
fn v2_launch_params() -> ergo_validation::ActiveProtocolParameters {
    let mut p = ergo_validation::scala_launch_mainnet();
    p.block_version = 2;
    p
}

/// Seed a synced chain into `db` exactly as `engine_published_parity::
/// synced_store`, but seeded from height 1 (boot hydration needs the full
/// chain) with header timestamps matching the test-apply HEADER_META stamp and
/// a `block_version = 2` height-0 voted-params row (see [`v2_launch_params`]).
/// The store is dropped before returning so the node can reopen the same redb
/// path. Returns the parent (tip) header id at `PARENT_HEIGHT`.
fn seed_synced_chain(db: &std::path::Path) -> [u8; 32] {
    seed_synced_chain_with_boxes(db, &[])
}

fn seed_synced_chain_with_boxes(db: &std::path::Path, extra_boxes: &[ErgoBox]) -> [u8; 32] {
    seed_synced_chain_with_version(db, extra_boxes, 2)
}

fn seed_synced_chain_with_version(
    db: &std::path::Path,
    extra_boxes: &[ErgoBox],
    block_version: u8,
) -> [u8; 32] {
    let mut params = v2_launch_params();
    params.block_version = block_version;
    let mut store = StateStore::open_with_launch_params(db, params).unwrap();

    let em_tx = parent_emission_tx();
    let em_box = emission_box_from(&em_tx);
    let em_box_id = *em_box.box_id().expect("emission box id").as_bytes();
    let em_box_bytes = write_box_bytes(&em_box);

    let mut genesis = vec![(em_box_id, em_box_bytes)];
    genesis.extend(
        extra_boxes
            .iter()
            .map(|b| (*b.box_id().unwrap().as_bytes(), write_box_bytes(b))),
    );
    store.initialize_genesis(&genesis).unwrap();
    let committed_root = store.root_digest();

    // Parent header roots are chosen freely (they only key the stored
    // sections); distinct non-zero digests so the two section-ids differ.
    let parent_tx_root = Digest32::from_bytes([0x77u8; 32]);
    let parent_ext_root = Digest32::from_bytes([0x55u8; 32]);

    // Seed the FULL header chain from height 1 — not just the last-10 window
    // `engine_published_parity` gets away with. The node's boot hydration runs a
    // HEADER_META backfill that walks `best_header` backward requiring strict
    // height continuity all the way to height 1 (no gaps); a window-only chain
    // starting at height 5 trips `backfill: row missing at expected height 4`.
    // (Ergo's header chain starts at height 1; genesis is the height-0 UTXO
    // seed, not a header-chain entry.) The last-10 window the candidate build
    // needs is the tail of this full chain.
    let mut parent_id: ModifierId = Digest32::from_bytes([0u8; 32]).into();
    let mut tip = [0u8; 32];
    for h in 1..=PARENT_HEIGHT {
        // Only the parent (top) header needs real section roots; the earlier
        // headers just need to chain + index, so zeroed roots are fine. The
        // timestamp MUST equal what the test-apply path writes into HEADER_META
        // (see `meta_timestamp`), or boot hydration rejects the chain.
        let ts = meta_timestamp(h);
        let hdr = if h == PARENT_HEIGHT {
            header(
                h,
                parent_id,
                committed_root,
                parent_tx_root,
                parent_ext_root,
                ts,
            )
        } else {
            header(
                h,
                parent_id,
                committed_root,
                Digest32::from_bytes([0u8; 32]),
                Digest32::from_bytes([0u8; 32]),
                ts,
            )
        };
        let (bytes, id) = serialize_header(&hdr).expect("serialize header");
        let id_bytes: [u8; 32] = *id.as_bytes();
        store.store_header(&id_bytes, &bytes).expect("store_header");
        if h == 1 {
            // Seed the best-header chain index at height 1 before the first
            // apply: the rewrite walk from the new tip down via HEADER_META
            // parent links terminates on the `already_matches` fork-point here
            // instead of running off the bottom past height 1.
            store
                .test_force_put_header_chain_index(h, &id_bytes)
                .expect("seed header chain index at height 1");
        }
        store
            .apply_block_unchecked_for_test(h, &id_bytes, &committed_root, &[])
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
    write_block_transactions_with_version(&mut w, &bt, HEADER_VERSION).expect("write block txs");
    let bt_section_id =
        compute_section_id(TYPE_BLOCK_TRANSACTIONS, &tip, parent_tx_root.as_bytes());
    store
        .store_block_section_typed(&bt_section_id, &w.result(), TYPE_BLOCK_TRANSACTIONS)
        .expect("store block-transactions section");

    // Parent Extension section: a single-entry interlinks vector — non-empty so
    // `update_interlinks` never hits its empty-vector assertion, well-formed so
    // `unpack_interlinks` accepts it.
    let interlinks_fields = pack_interlinks(&[ModifierId::from_bytes(tip)]);
    let ext_bytes = extension_section_bytes(&tip, &interlinks_fields);
    let ext_section_id = compute_section_id(TYPE_EXTENSION, &tip, parent_ext_root.as_bytes());
    store
        .store_block_section_typed(&ext_section_id, &ext_bytes, TYPE_EXTENSION)
        .expect("store extension section");

    // Drop the store so the node's `run_inner` can reopen the same redb file.
    drop(store);
    tip
}

// ----- boot harness -----

/// Pre-seed the data dir with a synced trivial-difficulty UTXO chain at
/// `PARENT_HEIGHT`, then boot a real node with mining enabled and a pinned
/// reward key. Returns the temp-dir guard (kept alive for the node's lifetime),
/// the live handle, and the parent (tip) header id at `PARENT_HEIGHT`. The node
/// boots already synced, so the off-loop engine primes a Startup candidate
/// build for `CANDIDATE_HEIGHT`.
async fn boot_synced_mining_node() -> (tempfile::TempDir, RunHandle, [u8; 32]) {
    boot_synced_mining_node_with_cache(false).await
}

/// `boot_synced_mining_node` parameterized by the `[mining] candidate_base_cache`
/// flag. The default-off path (`false`) is what all the existing tests boot; the
/// flag-on path (`true`) routes every candidate build through the worker's
/// persistent per-tip dry-run base (`solve_and_submit_accepts_cache_built_blocks`).
async fn boot_synced_mining_node_with_cache(
    candidate_base_cache: bool,
) -> (tempfile::TempDir, RunHandle, [u8; 32]) {
    boot_synced_mining_node_with_packages(candidate_base_cache, &[], false).await
}

async fn boot_synced_mining_node_with_packages(
    candidate_base_cache: bool,
    boxes: &[ErgoBox],
    legacy_mining: bool,
) -> (tempfile::TempDir, RunHandle, [u8; 32]) {
    boot_synced_mining_node_with_package_version(candidate_base_cache, boxes, legacy_mining, 2)
        .await
}

async fn boot_synced_mining_node_with_package_version(
    candidate_base_cache: bool,
    boxes: &[ErgoBox],
    legacy_mining: bool,
    block_version: u8,
) -> (tempfile::TempDir, RunHandle, [u8; 32]) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("state.redb");
    let parent_tip = if block_version == 2 && boxes.is_empty() {
        seed_synced_chain(&db)
    } else if block_version == 2 {
        seed_synced_chain_with_boxes(&db, boxes)
    } else {
        seed_synced_chain_with_version(&db, boxes, block_version)
    };

    let mut config = make_test_config(dir.path().to_path_buf());
    config.allow_unauthenticated_legacy_mining = legacy_mining;
    config.mining_config.enabled = true;
    config.mining_config.miner_public_key_hex = Some(hex::encode(MINER_PK));
    config.mining_config.candidate_base_cache = candidate_base_cache;
    // This node has no peers, so no block will ever arrive to trigger the
    // mining-started latch's `FullBlockApplied` precondition (Scala
    // `ErgoMiner.scala:172-174`) — and the seeded chain's timestamps are far in
    // the past anyway. That is exactly what Scala's `offlineGeneration`
    // (`ErgoApp.scala:212-216`) is for: a local chain that must produce the next
    // block itself. The height half of the gate still applies.
    config.mining_config.offline_generation = true;
    let handle = spawn_node(config).await;
    (dir, handle, parent_tip)
}

// ----- raw-HTTP helpers (no HTTP-client dev-dep; mimic submit_e2e) -----

/// A parsed HTTP response: status line code + body (everything past the blank
/// line). Sufficient for the small JSON payloads the mining routes return.
struct HttpResponse {
    status: u16,
    body: String,
}

/// Send one `Connection: close` request to `addr` and read the whole response.
/// `body` is `None` for GET, `Some(json)` for a JSON POST.
///
/// Every request carries the `api_key` matching the harness config's
/// Blake2b256("hello") hash: since `/mining/*` became api_key-gated
/// (audit M-2), unauthenticated calls get 403 before any handler runs.
/// Ungated routes ignore the header.
async fn http_request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> HttpResponse {
    http_request_with_key(addr, method, path, body, true).await
}

async fn http_request_with_key(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
    authenticated: bool,
) -> HttpResponse {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect to bound api port");
    let key_header = if authenticated {
        "api_key: hello\r\n"
    } else {
        ""
    };
    let req = match body {
        Some(b) => format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
             Content-Length: {len}\r\n{key_header}Connection: close\r\n\r\n{b}",
            len = b.len(),
        ),
        None => format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{key_header}Connection: close\r\n\r\n"
        ),
    };
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write request");
    stream.flush().await.expect("flush request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8_lossy(&raw).into_owned();

    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("no status code in HTTP response: {text:?}"));
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    HttpResponse { status, body }
}

/// Poll `GET /mining/candidate` until it returns 200, parsing the body as a
/// `WorkMessageJson`. The off-loop engine primes a Startup build at boot but
/// the publish lands a tick or two after `run_inner` returns, so poll briefly
/// (mirrors the submit_e2e poll cadence). Panics if no candidate appears within
/// the bound.
async fn poll_candidate(addr: std::net::SocketAddr) -> ergo_rest_json::mining::WorkMessageJson {
    for _ in 0..80 {
        let resp = http_request(addr, "GET", "/mining/candidate", None).await;
        if resp.status == 200 {
            return serde_json::from_str(&resp.body)
                .unwrap_or_else(|e| panic!("parse candidate body {:?}: {e}", resp.body));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no mining candidate served within ~4s");
}

/// Poll `GET /mining/candidate` until it serves a candidate whose height equals
/// `height`. After a block applies, the engine rebuilds and republishes for the
/// new tip, but the published template lags the tip advance by a tick or two, so
/// the served candidate may briefly still be the previous-height one. Poll until
/// the height catches up. Panics if no candidate at `height` appears in the bound.
async fn poll_candidate_at_height(
    addr: std::net::SocketAddr,
    height: u32,
) -> ergo_rest_json::mining::WorkMessageJson {
    for _ in 0..160 {
        let resp = http_request(addr, "GET", "/mining/candidate", None).await;
        if resp.status == 200 {
            let work: ergo_rest_json::mining::WorkMessageJson = serde_json::from_str(&resp.body)
                .unwrap_or_else(|e| panic!("parse candidate body {:?}: {e}", resp.body));
            if work.h == Some(height) {
                return work;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no mining candidate at height {height} served within ~8s");
}

/// CPU-solve a candidate at difficulty 1: find the first 8-byte nonce whose
/// Autolykos v2 hit is strictly below the target. Strict `<` (not `<=`) so the
/// solution also passes the submit path's authoritative re-verify
/// (`verify_pow_solution` rejects `hit >= target`). At `n_bits = 0x01010000`
/// the target is the secp256k1 order, so the very first nonce essentially
/// always wins — the loop is a guard, not real work.
fn solve(msg: &[u8; 32], height: u32, target: &BigUint) -> [u8; 8] {
    let n = calc_n(HEADER_VERSION, height);
    for nonce_u64 in 0u64.. {
        let nonce = nonce_u64.to_be_bytes();
        if &hit_for_v2(msg, &nonce, height, n) < target {
            return nonce;
        }
    }
    unreachable!("difficulty-1 target is always satisfiable by some 8-byte nonce");
}

/// Decode a candidate's 64-char hex `msg` into the 32-byte array the solver
/// hashes against.
fn msg_bytes(work: &ergo_rest_json::mining::WorkMessageJson) -> [u8; 32] {
    let raw = hex::decode(&work.msg).expect("candidate msg is hex");
    raw.as_slice()
        .try_into()
        .expect("candidate msg is 32 bytes")
}

/// Poll `handle.read.status().best_full_block_height` until it reaches
/// `target`. The read snapshot is republished on the action loop's ~1s sync
/// tick, so the in-process reader lags the live store by up to a tick — both at
/// boot (initial publish) and after a block applies. Returns `true` if `target`
/// was observed within the bound.
async fn poll_best_full_height(handle: &RunHandle, target: u32) -> bool {
    for _ in 0..160 {
        if handle.read.status().best_full_block_height == target {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

// ----- happy path -----

/// A booted synced mining node publishes a well-formed candidate for the next
/// height, served over real HTTP at the bound port. Pins the WorkMessage wire
/// shape an external miner consumes: 64-char hex `msg`, decimal `b`, height
/// `N+1`, the configured pubkey, and the pool-versioning extensions.
#[tokio::test]
async fn boots_synced_and_serves_a_candidate() {
    let (_dir, handle, _parent_tip) = boot_synced_mining_node().await;
    let addr = handle.api_addr.expect("api bound");

    let work = poll_candidate(addr).await;

    assert_eq!(work.msg.len(), 64, "msg is a 32-byte blake2b hex digest");
    assert!(
        hex::decode(&work.msg).is_ok(),
        "msg must be valid hex: {}",
        work.msg,
    );
    // `b` deserialized as a BigUint via the decimal-string serde — its presence
    // as a parsed value is the contract; pin it positive (difficulty-1 target).
    assert!(work.b > BigUint::from(0u8), "target b must be positive");
    assert_eq!(work.h, Some(CANDIDATE_HEIGHT), "candidate is for N+1");
    assert_eq!(
        work.pk,
        hex::encode(MINER_PK),
        "pk is the configured miner key"
    );
    // Pool-versioning extensions are always emitted by this node.
    assert!(
        work.proof.is_none(),
        "no mandatory-tx proof on a plain candidate"
    );
    let _ = work.template_seq; // present (u64, defaults 0)
    let _ = work.clean_jobs; // present (bool)

    handle.shutdown().await.expect("clean shutdown");
}

/// The headline: GET the candidate, CPU-solve it, POST the solution, and watch
/// the booted node's best-full tip advance from N to N+1. This drives the whole
/// authoritative submit path inside the action loop — `verify_solution` →
/// `prepare_mined_block` → `process_header_cfg` (PoW re-verify, `n_bits`
/// re-derivation off the synthetic parent, height check) →
/// `store_mined_sections` → `AssembleBlock`.
#[tokio::test]
async fn solve_and_submit_advances_the_tip() {
    let (_dir, handle, parent_tip) = boot_synced_mining_node().await;
    let addr = handle.api_addr.expect("api bound");

    // Sanity: the node booted at the synced parent tip (height N). The read
    // snapshot publishes on the first sync tick, so poll rather than read once.
    assert!(
        poll_best_full_height(&handle, PARENT_HEIGHT).await,
        "node must boot already synced at the seeded parent height {PARENT_HEIGHT}, \
         read snapshot shows {}",
        handle.read.status().best_full_block_height,
    );
    assert_eq!(
        handle.read.tip().best_full_block.header_id,
        hex::encode(parent_tip),
        "booted tip id must be the seeded parent",
    );

    let work = poll_candidate(addr).await;
    assert_eq!(work.h, Some(CANDIDATE_HEIGHT));

    let nonce = solve(&msg_bytes(&work), CANDIDATE_HEIGHT, &work.b);

    // Post the solution — `n` is the only required field; `pk` is omitted so the
    // node injects the candidate's miner pubkey (Scala accept-time inject).
    let solution_body = format!(r#"{{"n":"{}"}}"#, hex::encode(nonce));
    let resp = http_request(addr, "POST", "/mining/solution", Some(&solution_body)).await;
    assert_eq!(
        resp.status, 200,
        "solution must be accepted (200); body: {}",
        resp.body,
    );

    // The mined block applies inside the action loop; the read snapshot
    // republishes on the next sync tick (~1s cadence). Poll until the tip
    // advances by exactly one.
    assert!(
        poll_best_full_height(&handle, CANDIDATE_HEIGHT).await,
        "best-full tip did not advance to N+1 ({CANDIDATE_HEIGHT}) after submit; \
         stuck at height {}",
        handle.read.status().best_full_block_height,
    );

    // The advance is genuine, not a transient mis-read: the new best-full tip
    // is a real, distinct block id (the mined block at N+1), and the read
    // snapshot's height/id agree on it. This is the full solve → submit →
    // verify_solution → prepare_mined_block → process_header_cfg →
    // store_mined_sections → AssembleBlock path having landed a block through
    // a booted node.
    let new_tip = handle.read.tip();
    assert_eq!(
        new_tip.best_full_block.height, CANDIDATE_HEIGHT,
        "tip ref height must be N+1",
    );
    assert_ne!(
        new_tip.best_full_block.header_id,
        hex::encode(parent_tip),
        "the new tip must be a different block than the seeded parent",
    );
    assert_eq!(
        new_tip.best_full_block.parent_id,
        hex::encode(parent_tip),
        "the mined block's parent must be the seeded tip — it built directly on N",
    );

    handle.shutdown().await.expect("clean shutdown");
}

/// Flag-on (`[mining] candidate_base_cache = true`) end-to-end: the full
/// consensus validator is the strongest oracle for cache-built blocks. Boot a
/// node with the per-tip dry-run base cache enabled, then mine TWO successive
/// blocks through the real solve → submit → `verify_solution` →
/// `prepare_mined_block` → `process_header_cfg` → `store_mined_sections` path:
///
///   - The N+1 block is built off a COLD base (the worker's slot is empty at
///     boot, so the first candidate hydrates + memoizes the pristine tree).
///   - After it applies and the tip advances to N+1, the worker's persistent
///     base is keyed to the OLD tip (N). The N+2 candidate build finds a
///     1-block-old stale base and attempts a single-step advance
///     (`try_advance_base`) — replaying N+1's UTXO changes through the cached
///     prover and verifying the resulting digest. On success the build takes the
///     `Advanced` path (fast reuse); on failure it falls back to full rehydrate.
///     Either way the produced block is consensus-valid, which is what this test
///     pins: the N+2 block is accepted (200) regardless of which sub-path ran.
///
/// Both blocks being accepted (200) and applied proves the cache produces
/// consensus-valid blocks on both the cold and post-advance paths, through a
/// booted node, with the cache flag actually flipped on (the other eight
/// `mining_e2e` tests all boot default-off). The byte-identity of cached vs
/// uncached candidates is pinned in-process by `ergo-mining`'s
/// `cached_candidate_full_surface_matches_uncached_cold_and_hit`; this is
/// the node-level acceptance oracle that the bytes the cache emits are not just
/// equal to the uncached path but independently consensus-valid.
#[tokio::test]
async fn solve_and_submit_accepts_cache_built_blocks() {
    let (_dir, handle, parent_tip) = boot_synced_mining_node_with_cache(true).await;
    let addr = handle.api_addr.expect("api bound");

    // Boot synced at N.
    assert!(
        poll_best_full_height(&handle, PARENT_HEIGHT).await,
        "node must boot synced at the seeded parent height {PARENT_HEIGHT}",
    );
    assert_eq!(
        handle.read.tip().best_full_block.header_id,
        hex::encode(parent_tip),
        "booted tip id must be the seeded parent",
    );

    // First block (N+1), built off a COLD base (worker slot empty at boot).
    let first = poll_candidate(addr).await;
    assert_eq!(
        first.h,
        Some(CANDIDATE_HEIGHT),
        "first candidate is for N+1"
    );
    let nonce = solve(&msg_bytes(&first), CANDIDATE_HEIGHT, &first.b);
    let resp = http_request(
        addr,
        "POST",
        "/mining/solution",
        Some(&format!(r#"{{"n":"{}"}}"#, hex::encode(nonce))),
    )
    .await;
    assert_eq!(
        resp.status, 200,
        "cache-built N+1 block must be accepted (200); body: {}",
        resp.body,
    );
    assert!(
        poll_best_full_height(&handle, CANDIDATE_HEIGHT).await,
        "best-full tip did not advance to N+1 ({CANDIDATE_HEIGHT}) after the cache-built submit",
    );

    // Second block (N+2). The worker's persistent base is keyed to N; the N+2
    // build attempts a single-step advance (try_advance_base) and takes either
    // the Advanced or cold-fallback path. Solve + submit it too: a second
    // accepted block (200) proves both paths produce consensus-valid blocks.
    let second_height = CANDIDATE_HEIGHT + 1;
    let second = poll_candidate_at_height(addr, second_height).await;
    assert_eq!(
        second.h,
        Some(second_height),
        "engine must publish a candidate for the new tip (N+2) off the rebuilt base",
    );
    assert_ne!(
        second.msg, first.msg,
        "the N+2 candidate's work message must differ from the N+1 candidate's",
    );
    let nonce2 = solve(&msg_bytes(&second), second_height, &second.b);
    let resp2 = http_request(
        addr,
        "POST",
        "/mining/solution",
        Some(&format!(r#"{{"n":"{}"}}"#, hex::encode(nonce2))),
    )
    .await;
    assert_eq!(
        resp2.status, 200,
        "cache-built (post-advance) N+2 block must be accepted (200); body: {}",
        resp2.body,
    );
    assert!(
        poll_best_full_height(&handle, second_height).await,
        "best-full tip did not advance to N+2 ({second_height}) after the second cache-built submit",
    );

    let new_tip = handle.read.tip();
    assert_eq!(
        new_tip.best_full_block.height, second_height,
        "tip ref height must be N+2 after two cache-built blocks",
    );

    handle.shutdown().await.expect("clean shutdown");
}

/// After a mined block applies and the tip advances N → N+1, the off-loop engine
/// builds the NEXT candidate against the just-applied block's parent — reading
/// N+1's canonical `write_extension` Extension via
/// `unpack_interlinks_from_extension`, recovering its interlinks vector, and
/// publishing a candidate for N+2. This pins the successive-candidate path
/// end-to-end: the second build's parent is a real applied block whose extension
/// went through the canonical writer, the exact scenario the candidate engine
/// must read back. A candidate for N+2 (with a distinct `msg` from the N+1
/// candidate) is the regression guard.
#[tokio::test]
async fn engine_builds_second_candidate_after_block_applies() {
    let (_dir, handle, _parent_tip) = boot_synced_mining_node().await;
    let addr = handle.api_addr.expect("api bound");

    // Boot synced at N, serve + solve + submit the N+1 candidate.
    assert!(
        poll_best_full_height(&handle, PARENT_HEIGHT).await,
        "node must boot synced at the seeded parent height {PARENT_HEIGHT}",
    );
    let first = poll_candidate(addr).await;
    assert_eq!(
        first.h,
        Some(CANDIDATE_HEIGHT),
        "first candidate is for N+1"
    );

    let nonce = solve(&msg_bytes(&first), CANDIDATE_HEIGHT, &first.b);
    let solution_body = format!(r#"{{"n":"{}"}}"#, hex::encode(nonce));
    let resp = http_request(addr, "POST", "/mining/solution", Some(&solution_body)).await;
    assert_eq!(
        resp.status, 200,
        "solution must be accepted (200); body: {}",
        resp.body,
    );

    // Tip advances to N+1.
    assert!(
        poll_best_full_height(&handle, CANDIDATE_HEIGHT).await,
        "best-full tip did not advance to N+1 ({CANDIDATE_HEIGHT}) after submit; \
         stuck at height {}",
        handle.read.status().best_full_block_height,
    );

    // The headline guard: the engine builds a SECOND candidate for the new tip.
    // This build reads the just-applied N+1 block's Extension section — written
    // by `store_mined_sections` via the canonical `write_extension` — back through
    // `unpack_interlinks_from_extension`. Before the parser matched the canonical
    // layout the recovered interlinks were empty and `update_interlinks` panicked
    // the engine task; now the parser recovers the full vector and the build
    // succeeds. Poll until the served candidate targets N+2.
    let second_height = CANDIDATE_HEIGHT + 1;
    let second = poll_candidate_at_height(addr, second_height).await;
    assert_eq!(
        second.h,
        Some(second_height),
        "engine must publish a candidate for the NEW tip (N+2)",
    );
    assert_eq!(
        second.pk,
        hex::encode(MINER_PK),
        "second candidate is for the configured miner key",
    );
    assert_ne!(
        second.msg, first.msg,
        "the N+2 candidate's work message must differ from the N+1 candidate's \
         (distinct parent / height)",
    );

    handle.shutdown().await.expect("clean shutdown");
}

/// §4.2 regression guard: after a block applies, the candidate for the NEW
/// tip must become servable promptly (the minimal publish), not after a
/// full enrichment pass. The bound is generous for CI; the property pinned
/// is "serving resumes without an unbounded gap".
#[tokio::test]
async fn new_tip_candidate_serves_promptly_after_block_apply() {
    let (_dir, handle, _parent_tip) = boot_synced_mining_node().await;
    let addr = handle.api_addr.expect("api bound");

    // Boot synced at N; serve the N+1 candidate.
    assert!(
        poll_best_full_height(&handle, PARENT_HEIGHT).await,
        "node must boot synced at the seeded parent height {PARENT_HEIGHT}",
    );
    let work = poll_candidate(addr).await;
    let h0 = work.h.expect("candidate carries a height");
    assert_eq!(h0, CANDIDATE_HEIGHT, "boot candidate is for N+1");

    // Solve + submit the N+1 block.
    let nonce = solve(&msg_bytes(&work), h0, &work.b);
    let solution_body = format!(r#"{{"n":"{}"}}"#, hex::encode(nonce));
    let resp = http_request(addr, "POST", "/mining/solution", Some(&solution_body)).await;
    assert_eq!(
        resp.status, 200,
        "solution must be accepted (200); body: {}",
        resp.body,
    );

    // The tip advances; time how long until the N+2 candidate appears.
    let started = std::time::Instant::now();
    let next_work = poll_candidate_at_height(addr, h0 + 1).await;
    let elapsed = started.elapsed();

    assert_eq!(
        next_work.h,
        Some(h0 + 1),
        "served candidate must be for the new tip (N+2)",
    );
    // Below poll_candidate_at_height's own ~8s panic bound, so this assertion
    // (not the helper's panic) is what fails on a slow publish.
    assert!(
        elapsed < Duration::from_secs(6),
        "new-tip candidate must become servable within 6s of submit; took {elapsed:?}",
    );

    handle.shutdown().await.expect("clean shutdown");
}

/// `GET /mining/candidate?longpoll=<msg>` semantics, end-to-end through a booted
/// node over real HTTP:
///   - a value that does NOT match the current template returns immediately
///     (the client is already behind, gets the current template at once);
///   - a value that DOES match parks (does not return promptly) until the
///     bounded `LONGPOLL_TIMEOUT` elapses, then returns the current template.
///
/// Both arms thread the `longpoll` query parameter from axum → bridge → action
/// loop and back, which is the production longpoll plumbing.
///
/// What this does NOT assert: that the longpoll wakes with a *different* msg on
/// a fresh publish. The only way to publish a fresh template here is to advance
/// the tip (mine a block) or mutate the mempool; the end-to-end post-apply
/// republish is pinned separately by
/// `engine_builds_second_candidate_after_block_applies`. The wake-on-serve-change
/// and wake-on-channel-close mechanisms are covered at the bridge level in
/// `ergo-node::mining_bridge` (`candidate_longpoll_matching_value_wakes_on_serve_change`,
/// `candidate_longpoll_wakes_on_channel_close`); `shutdown_with_a_parked_longpoll_drains`
/// below pins the channel-close wake end-to-end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn longpoll_parks_on_match_and_returns_current_immediately_on_mismatch() {
    let (_dir, handle, _parent_tip) = boot_synced_mining_node().await;
    let addr = handle.api_addr.expect("api bound");

    let work = poll_candidate(addr).await;
    let held_msg = work.msg.clone();

    // Mismatch arm: a longpoll value that is not the current template returns
    // the current template right away (no parking).
    let mismatch = tokio::time::timeout(
        Duration::from_secs(2),
        http_request(addr, "GET", "/mining/candidate?longpoll=deadbeef", None),
    )
    .await
    .expect("non-matching longpoll must return without parking");
    assert_eq!(
        mismatch.status, 200,
        "mismatch longpoll body: {}",
        mismatch.body
    );
    let got: ergo_rest_json::mining::WorkMessageJson =
        serde_json::from_str(&mismatch.body).expect("parse mismatch candidate");
    assert_eq!(
        got.msg, held_msg,
        "a non-matching longpoll returns the CURRENT template immediately",
    );

    // Match arm: a longpoll on the current template parks. With a quiet chain
    // (no publish) it must NOT return before a short delay, proving it is
    // genuinely blocked — then it returns the current template once the bound
    // (30s in production) elapses. We don't wait the full 30s; we only prove it
    // parked past a window far longer than the ~immediate mismatch return.
    let held_for_task = held_msg.clone();
    let parked = tokio::spawn(async move {
        let path = format!("/mining/candidate?longpoll={held_for_task}");
        http_request(addr, "GET", &path, None).await
    });
    // The parked request must still be pending after 1s (it would have returned
    // in milliseconds if it weren't blocking on the matching value).
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !parked.is_finished(),
        "a longpoll on the current template must park, not return immediately",
    );
    // It is parked on the 30s bound; we don't wait it out. Shutdown wakes it via
    // the channel-close path (the dedicated coverage for that is the next test),
    // so abort the prober and let the node stop cleanly.
    parked.abort();
    let _ = parked.await;

    handle.shutdown().await.expect("clean shutdown");
}

// ----- graceful shutdown -----

/// A `?longpoll=` request parked at shutdown must drain promptly: the action
/// loop drops the mining-request receiver on shutdown, which resolves the
/// bridge's `tx.closed()` and wakes the parked longpoll, so `shutdown()`
/// completes well under the 30s longpoll bound rather than hanging on it. The
/// bridge-level mechanism is unit-tested in `mining_bridge.rs`
/// (`candidate_longpoll_wakes_on_channel_close`); this pins it end-to-end
/// through a booted node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_with_a_parked_longpoll_drains() {
    let (_dir, handle, _parent_tip) = boot_synced_mining_node().await;
    let addr = handle.api_addr.expect("api bound");

    let work = poll_candidate(addr).await;
    let held_msg = work.msg.clone();

    // Park a longpoll on the current template (matching msg → it blocks).
    let longpoll = tokio::spawn(async move {
        let path = format!("/mining/candidate?longpoll={held_msg}");
        http_request(addr, "GET", &path, None).await
    });

    // Let it park, then shut down. The longpoll is sitting on `tx.closed()` /
    // the serve watch; shutdown drops the mining receiver and wakes it.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let shutdown_started = std::time::Instant::now();
    handle.shutdown().await.expect("clean shutdown");
    let elapsed = shutdown_started.elapsed();
    assert!(
        elapsed < Duration::from_secs(20),
        "shutdown must not block on the parked longpoll's 30s bound; took {elapsed:?}",
    );

    // The longpoll itself unblocks too (it re-fetches against the now-closed
    // channel → Unavailable / 503, or returns the last template) rather than
    // hanging until the 30s bound.
    let resp = tokio::time::timeout(Duration::from_secs(5), longpoll)
        .await
        .expect("parked longpoll must drain at shutdown, not hang")
        .expect("longpoll task");
    assert!(
        resp.status == 503 || resp.status == 200,
        "a longpoll drained at shutdown returns 503 (shutting down) or a final 200, got {}",
        resp.status,
    );
}

/// The StateStore at the node's data-dir db path must be reopenable
/// immediately after a clean `shutdown()` — no `DatabaseAlreadyOpen`. This
/// pins the shutdown-join contract: `shutdown()` only returns once the
/// build-worker thread has fully exited and its `Arc<Database>` read snapshot
/// has dropped, so a subsequent `StateStore::open` on the same path always
/// succeeds.
///
/// Regression guard for the `spawn_blocking` timeout defect: the old bounded
/// join let `shutdown()` return while the worker still held a live
/// `Arc<Database>` refcount; the next `StateStore::open` (or node restart)
/// then hit `redb::DatabaseAlreadyOpen`.
#[tokio::test]
async fn store_reopens_after_clean_shutdown() {
    let (dir, handle, _parent_tip) = boot_synced_mining_node().await;
    let addr = handle.api_addr.expect("api bound");
    let db_path = dir.path().join("state.redb");

    // Ensure the engine actually ran at least one build before we shut down —
    // that way the worker thread was alive and held a read snapshot, which is
    // precisely what the old code left dangling.
    let _work = poll_candidate(addr).await;

    // Clean shutdown — must complete with the worker quiescent.
    handle.shutdown().await.expect("clean shutdown");

    // The key assertion: reopen the same redb file. If the worker's
    // Arc<Database> is still live this panics with DatabaseAlreadyOpen.
    let reopened = StateStore::open(&db_path).expect(
        "StateStore must be reopenable immediately after shutdown (no DatabaseAlreadyOpen)",
    );

    // Release the handle so Windows can clean up the tempdir.
    drop(reopened);
}

/// `/info` reports `isMining = true` on a node booted with mining enabled.
/// Pins the snapshot plumbing from `mining_enabled` (NodeState) through
/// `SnapshotParts` → `NodeSnapshot` → `ScalaCompatBridge::info()` → the
/// wire response.
#[tokio::test]
async fn info_reports_is_mining_true_on_a_mining_node() {
    let (_dir, handle, _parent_tip) = boot_synced_mining_node().await;
    let addr = handle.api_addr.expect("api bound");

    // Poll /info until isMining flips true: the boot-empty snapshot serves
    // `false` until the action loop publishes its first real snapshot, so
    // breaking on the first parseable value would assert against the
    // placeholder, not the plumbing under test.
    let mut is_mining = false;
    for _ in 0..80 {
        let resp = http_request(addr, "GET", "/info", None).await;
        if resp.status == 200 {
            let v: serde_json::Value = serde_json::from_str(&resp.body).expect("parse /info body");
            if v.get("isMining").and_then(|x| x.as_bool()) == Some(true) {
                is_mining = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert!(
        is_mining,
        "/info.isMining must be true on a mining-enabled node",
    );

    handle.shutdown().await.expect("clean shutdown");
}

/// Drive Lithos's actual request shape with independently signed Scala
/// transactions. The input script checks the candidate's miner key; the child
/// spends the parent's in-block output and both intentionally pay no fee.
#[tokio::test]
async fn lithos_requested_package_proves_and_applies_with_lender_key() {
    for cache_enabled in [false, true] {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/mining/requested_transactions_scala_6_0_6.json"
        ))
        .unwrap();
        let boxes: Vec<_> = ["input_box", "independent_input_box"]
            .iter()
            .map(|name| {
                let bytes = hex::decode(fixture[name].as_str().unwrap()).unwrap();
                ergo_ser::ergo_box::read_ergo_box(&mut VlqReader::new(&bytes)).unwrap()
            })
            .collect();
        let (_dir, handle, parent_tip) =
            boot_synced_mining_node_with_packages(cache_enabled, &boxes, true).await;
        let addr = handle.api_addr.unwrap();
        let solo = poll_candidate(addr).await;
        assert_eq!(solo.pk, hex::encode(MINER_PK));
        let txs = fixture["transactions_json"].as_array().unwrap();
        let package = txs
            .iter()
            .take(2)
            .map(|tx| tx.as_str().unwrap())
            .collect::<Vec<_>>()
            .join(",");
        let body = format!(
            r#"{{"txs":[{package}],"pk":"{}"}}"#,
            fixture["miner_pk"].as_str().unwrap()
        );
        let unauthorized = http_request_with_key(
            addr,
            "POST",
            "/mining/candidateWithTxsAndPk",
            Some(&body),
            false,
        )
        .await;
        assert_eq!(
            unauthorized.status, 403,
            "insertion remains privileged in compatibility mode"
        );
        let response =
            http_request(addr, "POST", "/mining/candidateWithTxsAndPk", Some(&body)).await;
        assert_eq!(response.status, 200, "{}", response.body);
        let work: ergo_rest_json::mining::WorkMessageJson =
            serde_json::from_str(&response.body).unwrap();
        assert_eq!(work.pk, fixture["miner_pk"].as_str().unwrap());
        for _ in 0..20 {
            let repeat =
                http_request(addr, "POST", "/mining/candidateWithTxsAndPk", Some(&body)).await;
            assert_eq!(repeat.status, 200, "{}", repeat.body);
            let repeat: ergo_rest_json::mining::WorkMessageJson =
                serde_json::from_str(&repeat.body).unwrap();
            assert_eq!(repeat.template_seq, work.template_seq);
            assert_eq!(repeat.msg, work.msg);
        }

        assert_eq!(work.h, Some(CANDIDATE_HEIGHT));
        let details = http_request(
            addr,
            "GET",
            &format!(
                "/api/v1/mining/candidate-details?msg={}&template_seq={}",
                work.msg, work.template_seq
            ),
            None,
        )
        .await;
        assert_eq!(details.status, 200, "{}", details.body);
        let details: ergo_rest_json::mining_inspection::CandidateDetailsJson =
            serde_json::from_str(&details.body).unwrap();
        assert_eq!(details.build_reason, "Requested");
        assert_eq!(
            details
                .transactions
                .iter()
                .map(|tx| tx.category.as_str())
                .collect::<Vec<_>>(),
            ["emission", "requested", "requested"]
        );
        assert!(details.rewards.emission_nano_erg.parse::<u64>().unwrap() > 0);
        let proof = work
            .proof
            .as_ref()
            .expect("Lithos requires membership proofs");
        assert_eq!(proof.tx_proofs.len(), 2);
        let preimage = hex::decode(&proof.msg_preimage).unwrap();
        assert_eq!(
            hex::encode(ergo_primitives::digest::blake2b256(&preimage).as_bytes()),
            work.msg
        );
        // Decode the pre-PoW header using the actual solution layout and verify
        // membership against its committed transactionsRoot, like Lithos does.
        let mut header_bytes = preimage;
        header_bytes.extend(hex::decode(&work.pk).unwrap());
        header_bytes.extend([0u8; 8]);
        let header = ergo_ser::header::read_header(&mut VlqReader::new(&header_bytes)).unwrap();
        assert_eq!(header.parent_id.as_bytes(), &parent_tip);
        for (proof, raw_tx) in proof
            .tx_proofs
            .iter()
            .zip(fixture["transactions"].as_array().unwrap())
        {
            let bytes = hex::decode(raw_tx.as_str().unwrap()).unwrap();
            let tx = ergo_ser::transaction::read_transaction(&mut VlqReader::new(&bytes)).unwrap();
            assert_eq!(
                proof.leaf,
                hex::encode(
                    ergo_ser::transaction::transaction_id(&tx)
                        .unwrap()
                        .as_bytes()
                )
            );
            let decoded = ergo_crypto::merkle::MerkleProofRaw {
                leaf_data: hex::decode(&proof.leaf).unwrap(),
                levels: proof
                    .levels
                    .iter()
                    .map(|level| {
                        let bytes = hex::decode(level).unwrap();
                        (bytes[1..].to_vec(), bytes[0])
                    })
                    .collect(),
            };
            assert!(ergo_crypto::merkle::merkle_proof_verify(
                &decoded,
                header.transactions_root.as_bytes()
            ));
        }
        // A new request using the same transactions and another valid key must
        // validate them anew. The miner-key-sensitive genesis cannot be proven.
        let wrong = format!(
            r#"{{"txs":[{package}],"pk":"{}"}}"#,
            fixture["wrong_miner_pk"].as_str().unwrap()
        );
        let response =
            http_request(addr, "POST", "/mining/candidateWithTxsAndPk", Some(&wrong)).await;
        assert_eq!(response.status, 400, "{}", response.body);
        assert!(response.body.contains("consensus_validation_failed"));
        let fallback = http_request_with_key(addr, "GET", "/mining/candidate", None, false).await;
        assert_eq!(fallback.status, 200);
        let fallback: ergo_rest_json::mining::WorkMessageJson =
            serde_json::from_str(&fallback.body).unwrap();
        assert_eq!(
            fallback.pk, solo.pk,
            "solo fallback never pays the previous lender"
        );
        assert!(fallback.proof.is_none());
        let nonce = solve(&msg_bytes(&work), CANDIDATE_HEIGHT, &work.b);
        let solution = format!(r#"{{"pk":"{}","n":"{}"}}"#, work.pk, hex::encode(nonce));
        // Current Lithos submits solutions without credentials. Its explicit
        // key must select the retained requested job, despite subsequent builds.
        let result =
            http_request_with_key(addr, "POST", "/mining/solution", Some(&solution), false).await;
        assert_eq!(result.status, 200, "{}", result.body);
        assert!(poll_best_full_height(&handle, CANDIDATE_HEIGHT).await);
        let history = http_request(addr, "GET", "/api/v1/mining/history", None).await;
        assert_eq!(history.status, 200, "{}", history.body);
        let history: ergo_rest_json::mining_inspection::MiningHistoryJson =
            serde_json::from_str(&history.body).unwrap();
        assert_eq!(
            history.retention,
            ergo_mining::handle::MAX_ORDINARY_TEMPLATES
                + ergo_mining::handle::MAX_REQUESTED_TEMPLATES
        );
        let accepted = history
            .outcomes
            .iter()
            .find(|outcome| {
                outcome.outcome == "accepted" && outcome.msg.as_ref() == Some(&work.msg)
            })
            .unwrap();
        assert_eq!(accepted.template_seq, Some(work.template_seq));
        assert!(
            accepted.accounting.is_none(),
            "lender rewards are not operator earnings"
        );
        let next = poll_candidate_at_height(addr, CANDIDATE_HEIGHT + 1).await;
        assert_eq!(next.pk, solo.pk);
        let stale =
            http_request_with_key(addr, "POST", "/mining/solution", Some(&solution), false).await;
        assert_eq!(stale.status, 400, "{}", stale.body);
        assert!(stale.body.contains("stale_candidate"));
        handle.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn requested_transactions_using_operator_key_accept_nonce_only_solution() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/mining/requested_transactions_scala_6_0_6.json"
    ))
    .unwrap();
    let bytes = hex::decode(fixture["independent_input_box"].as_str().unwrap()).unwrap();
    let input = ergo_ser::ergo_box::read_ergo_box(&mut VlqReader::new(&bytes)).unwrap();
    let (_dir, handle, _) = boot_synced_mining_node_with_packages(false, &[input], false).await;
    let addr = handle.api_addr.unwrap();
    poll_candidate(addr).await;
    let raw_json = fixture["transactions_json"][3].as_str().unwrap();
    let response = http_request(
        addr,
        "POST",
        "/mining/candidateWithTxs",
        Some(&format!("[{raw_json}]")),
    )
    .await;
    assert_eq!(response.status, 200, "{}", response.body);
    let work: ergo_rest_json::mining::WorkMessageJson =
        serde_json::from_str(&response.body).unwrap();
    assert_eq!(work.pk, hex::encode(MINER_PK));
    assert_eq!(work.proof.as_ref().unwrap().tx_proofs.len(), 1);
    let nonce = solve(&msg_bytes(&work), CANDIDATE_HEIGHT, &work.b);
    let solution = format!(r#"{{"n":"{}"}}"#, hex::encode(nonce));
    let response = http_request(addr, "POST", "/mining/solution", Some(&solution)).await;
    assert_eq!(response.status, 200, "{}", response.body);
    assert!(poll_best_full_height(&handle, CANDIDATE_HEIGHT).await);
    let bytes = hex::decode(fixture["transactions"][3].as_str().unwrap()).unwrap();
    let tx = ergo_ser::transaction::read_transaction(&mut VlqReader::new(&bytes)).unwrap();
    let output = ErgoBox {
        candidate: tx.output_candidates[0].clone(),
        transaction_id: ergo_ser::transaction::transaction_id(&tx).unwrap(),
        index: 0,
    };
    let output_response = http_request(
        addr,
        "GET",
        &format!(
            "/utxo/byId/{}",
            hex::encode(output.box_id().unwrap().as_bytes())
        ),
        None,
    )
    .await;
    assert_eq!(
        output_response.status, 200,
        "the requested transaction must have applied: {}",
        output_response.body
    );
    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn requested_private_work_isolated_from_lenders_and_withdrawn_on_cancel() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/mining/requested_transactions_scala_6_0_6.json"
    ))
    .unwrap();
    let bytes = hex::decode(fixture["independent_input_box"].as_str().unwrap()).unwrap();
    let input = ergo_ser::ergo_box::read_ergo_box(&mut VlqReader::new(&bytes)).unwrap();
    let (_dir, handle, _) = boot_synced_mining_node_with_packages(false, &[input], true).await;
    let addr = handle.api_addr.unwrap();
    poll_candidate(addr).await;
    let admission = http_request(
        addr,
        "POST",
        "/api/v1/mining/private-transactions",
        Some(
            &serde_json::json!({"signed_transaction_hex":fixture["transactions"][3], "options":{}})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(admission.status, 200, "{}", admission.body);
    let entry: ergo_api::mining::PrivateTransactionEntry =
        serde_json::from_str(&admission.body).unwrap();
    let foreign_body = serde_json::json!({"txs":[], "pk":fixture["miner_pk"]}).to_string();
    let foreign = http_request(
        addr,
        "POST",
        "/mining/candidateWithTxsAndPk",
        Some(&foreign_body),
    )
    .await;
    assert_eq!(foreign.status, 200, "{}", foreign.body);
    let foreign: ergo_rest_json::mining::WorkMessageJson =
        serde_json::from_str(&foreign.body).unwrap();
    let details = http_request(
        addr,
        "GET",
        &format!(
            "/api/v1/mining/candidate-details?template_seq={}",
            foreign.template_seq
        ),
        None,
    )
    .await;
    assert_eq!(details.status, 200, "{}", details.body);
    let details: ergo_rest_json::mining_inspection::CandidateDetailsJson =
        serde_json::from_str(&details.body).unwrap();
    assert!(
        details.transactions.iter().all(|tx| tx.id != entry.tx_id),
        "lender received private bytes"
    );
    let injection = format!(
        r#"{{"txs":[{}],"pk":"{}"}}"#,
        fixture["transactions_json"][3].as_str().unwrap(),
        foreign.pk
    );
    let refused = http_request(
        addr,
        "POST",
        "/mining/candidateWithTxsAndPk",
        Some(&injection),
    )
    .await;
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert!(refused.body.contains("requires the operator miner key"));
    // Explicitly request the private member, proving it retains its private
    // category even when it is included in the requested prefix.
    let own = http_request(
        addr,
        "POST",
        "/mining/candidateWithTxs",
        Some(&format!(
            "[{}]",
            fixture["transactions_json"][3].as_str().unwrap()
        )),
    )
    .await;
    assert_eq!(own.status, 200, "{}", own.body);
    let own: ergo_rest_json::mining::WorkMessageJson = serde_json::from_str(&own.body).unwrap();
    let details = http_request(
        addr,
        "GET",
        &format!(
            "/api/v1/mining/candidate-details?template_seq={}",
            own.template_seq
        ),
        None,
    )
    .await;
    let details: ergo_rest_json::mining_inspection::CandidateDetailsJson =
        serde_json::from_str(&details.body).unwrap();
    assert_eq!(
        details
            .transactions
            .iter()
            .find(|tx| tx.id == entry.tx_id)
            .unwrap()
            .category,
        "private"
    );
    let cancelled = http_request(
        addr,
        "POST",
        &format!("/api/v1/mining/private-transactions/{}/cancel", entry.tx_id),
        Some("{}"),
    )
    .await;
    assert_eq!(cancelled.status, 200, "{}", cancelled.body);
    let details = http_request(
        addr,
        "GET",
        &format!(
            "/api/v1/mining/candidate-details?template_seq={}",
            own.template_seq
        ),
        None,
    )
    .await;
    let details: ergo_rest_json::mining_inspection::CandidateDetailsJson =
        serde_json::from_str(&details.body).unwrap();
    assert_eq!(details.status, "withdrawn");
    let nonce = solve(&msg_bytes(&own), CANDIDATE_HEIGHT, &own.b);
    let rejected = http_request(
        addr,
        "POST",
        "/mining/solution",
        Some(&format!(r#"{{"n":"{}"}}"#, hex::encode(nonce))),
    )
    .await;
    // Difficulty one lets this nonce also solve unrelated operator work.
    // A successful submission must apply that work without the cancelled tx.
    assert_eq!(rejected.status, 200, "{}", rejected.body);
    assert!(poll_best_full_height(&handle, CANDIDATE_HEIGHT).await);
    let raw = hex::decode(fixture["transactions"][3].as_str().unwrap()).unwrap();
    let tx = ergo_ser::transaction::read_transaction(&mut VlqReader::new(&raw)).unwrap();
    let output = ErgoBox {
        candidate: tx.output_candidates[0].clone(),
        transaction_id: ergo_ser::transaction::transaction_id(&tx).unwrap(),
        index: 0,
    };
    let absent = http_request(
        addr,
        "GET",
        &format!(
            "/utxo/byId/{}",
            hex::encode(output.box_id().unwrap().as_bytes())
        ),
        None,
    )
    .await;
    assert_eq!(
        absent.status, 404,
        "cancelled private tx was applied: {}",
        absent.body
    );
    let details = http_request(
        addr,
        "GET",
        &format!(
            "/api/v1/mining/candidate-details?template_seq={}",
            foreign.template_seq
        ),
        None,
    )
    .await;
    let details: ergo_rest_json::mining_inspection::CandidateDetailsJson =
        serde_json::from_str(&details.body).unwrap();
    assert_ne!(
        details.status, "withdrawn",
        "unrelated lender work survives cancellation"
    );
    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn requested_output_tree_versions_are_checked_against_the_v4_chain() {
    use ergo_ser::{
        ergo_tree::ErgoTree,
        opcode::Expr,
        sigma_type::SigmaType,
        sigma_value::{SigmaBoolean, SigmaValue},
    };
    for cache in [false, true] {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/mining/requested_transactions_scala_6_0_6.json"
        ))
        .unwrap();
        let bytes = hex::decode(fixture["independent_input_box"].as_str().unwrap()).unwrap();
        let mut input = ergo_ser::ergo_box::read_ergo_box(&mut VlqReader::new(&bytes)).unwrap();
        let true_tree = ErgoTree {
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
        input.candidate = ErgoBoxCandidate::new(
            1_000_000_000,
            true_tree,
            15,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap();
        let (_dir, handle, _) = boot_synced_mining_node_with_package_version(
            cache,
            std::slice::from_ref(&input),
            false,
            4,
        )
        .await;
        let addr = handle.api_addr.unwrap();
        poll_candidate(addr).await;
        // A v0 output can contain an SBox constant with a future-version tree.
        // DTO decoding and the ambient version-one reader both accept it.
        let mut nested_tree = input.candidate.ergo_tree().clone();
        nested_tree.version = 5;
        nested_tree.has_size = true;
        let nested_box = ErgoBox {
            candidate: ErgoBoxCandidate::new(
                1_000_000_000,
                nested_tree,
                15,
                vec![],
                AdditionalRegisters::empty(),
            )
            .unwrap(),
            transaction_id: ModifierId::from_bytes([0; 32]),
            index: 0,
        };
        let tree = ErgoTree {
            version: 0,
            has_size: true,
            constant_segregation: true,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![(
                SigmaType::SBox,
                SigmaValue::OpaqueBoxBytes(write_box_bytes(&nested_box)),
            )],
            body: Expr::Const {
                tpe: SigmaType::SSigmaProp,
                val: SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true).into()),
            },
        };
        let tx = Transaction {
            inputs: vec![Input {
                box_id: input.box_id().unwrap(),
                spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![ErgoBoxCandidate::new(
                1_000_000_000,
                tree,
                15,
                vec![],
                AdditionalRegisters::empty(),
            )
            .unwrap()],
        };
        let mut json: serde_json::Value =
            serde_json::from_str(fixture["transactions_json"][3].as_str().unwrap()).unwrap();
        json["inputs"][0]["boxId"] =
            serde_json::json!(hex::encode(input.box_id().unwrap().as_bytes()));
        json["inputs"][0]["spendingProof"]["proofBytes"] = serde_json::json!("");
        let mut good_json = json.clone();
        good_json["outputs"][0]["ergoTree"] =
            serde_json::json!(hex::encode(input.candidate.ergo_tree_bytes()));
        json["outputs"][0]["ergoTree"] =
            serde_json::json!(hex::encode(tx.output_candidates[0].ergo_tree_bytes()));
        let request: ergo_rest_json::ScalaTransactionInput =
            serde_json::from_value(json.clone()).unwrap();
        let wire = ergo_rest_json::decode_scala_transaction(&request).unwrap();
        assert!(ergo_ser::transaction::read_transaction(&mut VlqReader::new(&wire)).is_ok());
        let rejected = http_request(
            addr,
            "POST",
            "/mining/candidateWithTxs",
            Some(&serde_json::to_string(&vec![json]).unwrap()),
        )
        .await;
        assert_eq!(rejected.status, 400, "{}", rejected.body);
        // A subsequent valid request still builds and applies a v4 block.
        let work = http_request(
            addr,
            "POST",
            "/mining/candidateWithTxs",
            Some(&serde_json::to_string(&vec![good_json]).unwrap()),
        )
        .await;
        assert_eq!(work.status, 200, "{}", work.body);
        let work: ergo_rest_json::mining::WorkMessageJson =
            serde_json::from_str(&work.body).unwrap();
        let details = http_request(
            addr,
            "GET",
            &format!(
                "/api/v1/mining/candidate-details?template_seq={}",
                work.template_seq
            ),
            None,
        )
        .await;
        let details: ergo_rest_json::mining_inspection::CandidateDetailsJson =
            serde_json::from_str(&details.body).unwrap();
        let transactions: Vec<_> = details
            .transactions
            .iter()
            .map(|tx| {
                let bytes = hex::decode(&tx.bytes).unwrap();
                ergo_ser::transaction::read_transaction(
                    &mut VlqReader::new(&bytes).with_activated_script_version(3),
                )
                .unwrap()
            })
            .collect();
        let mut writer = VlqWriter::new();
        write_block_transactions_with_version(
            &mut writer,
            &BlockTransactions {
                header_id: ModifierId::from_bytes([0; 32]),
                transactions,
            },
            4,
        )
        .unwrap();
        let bytes = writer.result();
        let mut reader = VlqReader::new(&bytes);
        let parsed = ergo_ser::block_transactions::read_block_transactions(&mut reader).unwrap();
        assert!(reader.is_empty());
        assert_eq!(parsed.transactions.len(), 2);
        let nonce = solve(&msg_bytes(&work), CANDIDATE_HEIGHT, &work.b);
        let submitted = http_request(
            addr,
            "POST",
            "/mining/solution",
            Some(&format!(r#"{{"n":"{}"}}"#, hex::encode(nonce))),
        )
        .await;
        assert_eq!(submitted.status, 200, "{}", submitted.body);
        assert!(poll_best_full_height(&handle, CANDIDATE_HEIGHT).await);
        handle.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn requested_signed_extensions_preserve_order_through_http_and_applied_block() {
    use ergo_ser::{
        sigma_type::SigmaType,
        sigma_value::{SigmaBoolean, SigmaValue},
    };
    use ergo_wallet::proving::{
        hints::HintsBag, node_position::NodePosition, randomness::OsRngBackend,
        schnorr::prove_schnorr,
    };
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/mining/requested_transactions_scala_6_0_6.json"
    ))
    .unwrap();
    let input = ergo_ser::ergo_box::read_ergo_box(&mut VlqReader::new(
        &hex::decode(fixture["independent_input_box"].as_str().unwrap()).unwrap(),
    ))
    .unwrap();
    let mut tx = ergo_ser::transaction::read_transaction(&mut VlqReader::new(
        &hex::decode(fixture["transactions"][3].as_str().unwrap()).unwrap(),
    ))
    .unwrap();
    let original_proof = hex::encode(&tx.inputs[0].spending_proof.proof);
    let mut extension = tx.inputs[0].spending_proof.extension().clone();
    for key in [5, 3, 8] {
        extension
            .values
            .insert(key, (SigmaType::SInt, SigmaValue::Int(key as i32)));
    }
    tx.inputs[0].spending_proof = SpendingProof::new(vec![], extension).unwrap();
    let pk: [u8; 33] = hex::decode(fixture["miner_pk"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let proposition = SigmaBoolean::ProveDlog(pk.into());
    let message = ergo_ser::transaction::bytes_to_sign(&tx).unwrap();
    let proof = prove_schnorr(
        &proposition,
        &k256::Scalar::ONE,
        &message,
        &HintsBag::empty(),
        NodePosition::crypto_tree_prefix(),
        &mut OsRngBackend,
    )
    .unwrap();
    tx.inputs[0].spending_proof.proof = proof.clone();
    let mut sorted = tx.clone();
    let mut sorted_extension = sorted.inputs[0].spending_proof.extension().clone();
    sorted_extension.values.sort_keys();
    sorted.inputs[0].spending_proof = SpendingProof::new(proof.clone(), sorted_extension).unwrap();
    assert!(
        !ergo_sigma::verify::verify_sigma_proof(
            &proposition,
            &proof,
            &ergo_ser::transaction::bytes_to_sign(&sorted).unwrap()
        )
        .unwrap(),
        "the signature discriminates sorted extensions"
    );
    let body = format!(
        "[{}]",
        fixture["transactions_json"][3]
            .as_str()
            .unwrap()
            .replace(&original_proof, &hex::encode(&proof))
            .replace(
                "\"extension\":{}",
                "\"extension\":{\"5\":\"040a\",\"3\":\"0406\",\"8\":\"0410\"}"
            )
    );
    let id = ergo_ser::transaction::transaction_id(&tx).unwrap();
    for cache_enabled in [false, true] {
        let (_dir, handle, _) = boot_synced_mining_node_with_packages(
            cache_enabled,
            std::slice::from_ref(&input),
            true,
        )
        .await;
        let addr = handle.api_addr.unwrap();
        poll_candidate(addr).await;
        let response = http_request(addr, "POST", "/mining/candidateWithTxs", Some(&body)).await;
        assert_eq!(response.status, 200, "{}", response.body);
        let work: ergo_rest_json::mining::WorkMessageJson =
            serde_json::from_str(&response.body).unwrap();
        assert_eq!(
            work.proof.as_ref().unwrap().tx_proofs[0].leaf,
            hex::encode(id.as_bytes())
        );
        let nonce = solve(&msg_bytes(&work), CANDIDATE_HEIGHT, &work.b);
        let solution = format!(r#"{{"n":"{}"}}"#, hex::encode(nonce));
        let response = http_request(addr, "POST", "/mining/solution", Some(&solution)).await;
        assert_eq!(response.status, 200, "{}", response.body);
        assert!(poll_best_full_height(&handle, CANDIDATE_HEIGHT).await);
        let block_id = handle.read.tip().best_full_block.header_id;
        let block = http_request(
            addr,
            "GET",
            &format!("/blocks/{block_id}/transactions"),
            None,
        )
        .await;
        assert_eq!(block.status, 200, "{}", block.body);
        let block: ergo_rest_json::ScalaBlockTransactions =
            serde_json::from_str(&block.body).unwrap();
        let included = block
            .transactions
            .iter()
            .find(|tx| tx.id == hex::encode(id.as_bytes()))
            .unwrap();
        assert_eq!(
            included.inputs[0]
                .spending_proof
                .extension
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["5", "3", "8"]
        );
        assert_eq!(
            included.inputs[0].spending_proof.proof_bytes,
            hex::encode(&proof)
        );
        handle.shutdown().await.unwrap();
    }
}
