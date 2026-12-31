//! Route-level integration tests for the second v1 group: `boxes/*` +
//! `tokens/*` + `addresses/*` reads.
//!
//! Convention-lock tests: the honest `indexer_disabled` / `_syncing` /
//! `_halted` gating (v1 mounts unconditionally, never a bare 404 for a disabled
//! subsystem), the `{items, page}` collection envelope, the canonical typed
//! `invalid_*` reasons, and pages that a new block does not move.
//! Handlers are driven via `oneshot`. Successful missing-data reads use
//! a real empty store; storeless handles model only syncing/halted gating.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use ergo_api::traits::{MempoolView, NodeReadState, NoopMempoolView};
use ergo_api::types::{
    ApiFullBlockRef, ApiHeaderRef, ApiHealth, ApiInfo, ApiMempoolSummary, ApiMempoolTransaction,
    ApiMempoolTransactions, ApiPeer, ApiStatus, ApiSyncStatus, ApiTip, ApiWeightFunction,
    HealthStatus, SyncStateLabel,
};
use ergo_api::v1::{v1_router, V1State};
use ergo_indexer::{IndexerHaltReason, IndexerHandle, IndexerStatus};
use ergo_indexer_types::IndexerQuery;
use ergo_ser::address::NetworkPrefix;
use tower::ServiceExt;

const HEIGHT: u32 = 700_000;
const HEX_64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// A real 33-byte compressed pubkey, for deriving a valid mainnet address.
const PK: &str = "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2";

fn mainnet_address() -> String {
    let pk = hex::decode(PK).unwrap();
    ergo_ser::address::encode_p2pk_from_pubkey(NetworkPrefix::Mainnet, &pk).unwrap()
}

// ----- indexer handles ----------------------------------------------------

fn empty_index() -> (tempfile::TempDir, Arc<dyn IndexerQuery>) {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = ergo_indexer::IndexerStore::open(&dir.path().join("index.redb")).unwrap();
    let handle = IndexerHandle::with_store(store, HEIGHT as u64);
    handle.set_status(IndexerStatus::CaughtUp);
    (dir, Arc::new(handle))
}
fn syncing() -> Arc<dyn IndexerQuery> {
    Arc::new(IndexerHandle::syncing(HEIGHT as u64 - 100))
}
fn halted() -> Arc<dyn IndexerQuery> {
    Arc::new(IndexerHandle::halted(IndexerHaltReason::DbCorruption))
}

// ----- harness ------------------------------------------------------------

fn app(indexer: Option<Arc<dyn IndexerQuery>>) -> Router {
    app_with(
        indexer,
        None,
        Arc::new(NoopMempoolView::new()),
        Default::default(),
    )
}

fn app_with(
    indexer: Option<Arc<dyn IndexerQuery>>,
    chain: Option<Arc<dyn ergo_api::compat::NodeChainQuery>>,
    mempool: Arc<dyn MempoolView>,
    limits: ergo_api::resource_limits::ApiResourceLimits,
) -> Router {
    let state = V1State {
        chain_params: None,
        blocking: ergo_api::v1::BlockingReads::new(Default::default()).unwrap(),
        read: Arc::new(StubRead),
        chain,
        indexer,
        submit: None,
        wallet_chain: None,
        tx_builder: None,
        mempool,
        mempool_depth: Arc::new(ergo_api::v1::MempoolDepthRing::new()),
        emission: None,
        realtime: None,
        resource_limits: Arc::new(std::sync::RwLock::new(limits)),
        network: NetworkPrefix::Mainnet,
    };
    let governor =
        ergo_api::v1::governor::Governor::new(Default::default()).expect("valid governor config");
    v1_router(state, governor)
}

async fn send(
    app: Router,
    method: Method,
    uri: &str,
    body: Body,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(body)
        .unwrap();
    // Loopback → governor-exempt, so tests never flake on rate limits.
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));
    let resp = app.oneshot(request).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, value)
}

async fn get(indexer: Option<Arc<dyn IndexerQuery>>, uri: &str) -> (StatusCode, serde_json::Value) {
    send(app(indexer), Method::GET, uri, Body::empty()).await
}

fn reason(v: &serde_json::Value) -> &str {
    v["error"]["reason"].as_str().unwrap_or("<none>")
}

fn assert_page_envelope(body: &serde_json::Value) {
    assert!(body["items"].is_array(), "items must be an array: {body}");
    for key in ["limit", "next_cursor", "has_more"] {
        assert!(
            body["page"].get(key).is_some(),
            "page missing {key}: {body}"
        );
    }
}

// ----- gating -------------------------------------------------------------

#[tokio::test]
async fn boxes_without_indexer_are_indexer_disabled_not_bare_404() {
    let (status, body) = get(None, &format!("/api/v1/boxes/{HEX_64}")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(reason(&body), "indexer_disabled");
}

#[tokio::test]
async fn boxes_while_syncing_is_indexer_syncing() {
    // The canonical `Reason` enum (G2 primitive) classes the subsystem-off
    // `indexer_syncing` as 409 CONFLICT, not 503 — the enum is the binding
    // contract (`ergo-api/src/v1/error.rs`), overriding the prose fragment.
    let (status, body) = get(Some(syncing()), &format!("/api/v1/boxes/{HEX_64}")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(reason(&body), "indexer_syncing");
}

#[tokio::test]
async fn boxes_while_halted_is_indexer_halted() {
    let (status, body) = get(Some(halted()), &format!("/api/v1/boxes/{HEX_64}")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(reason(&body), "indexer_halted");
}

// ----- boxes/{id} ---------------------------------------------------------

#[tokio::test]
async fn box_by_id_unknown_is_box_not_found() {
    let (_dir, indexer) = empty_index();
    let (status, body) = get(Some(indexer), &format!("/api/v1/boxes/{HEX_64}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(reason(&body), "box_not_found");
}

#[tokio::test]
async fn box_by_id_malformed_is_invalid_box_id() {
    let (_directory, indexer) = empty_index();
    let (status, body) = get(Some(indexer.clone()), "/api/v1/boxes/NOTHEX").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&body), "invalid_box_id");
}

// ----- boxes/by-address (+ collection envelope + input validation) --------

#[tokio::test]
async fn boxes_by_address_empty_is_collection_envelope() {
    let (_directory, indexer) = empty_index();
    let (status, body) = get(
        Some(indexer.clone()),
        &format!("/api/v1/boxes/by-address/{}", mainnet_address()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_page_envelope(&body);
    assert_eq!(body["items"].as_array().unwrap().len(), 0);
    assert_eq!(body["page"]["has_more"], serde_json::json!(false));
    assert!(body["page"]["next_cursor"].is_null());
    assert_eq!(body["page"]["limit"].as_u64(), Some(20)); // group default
}

#[tokio::test]
async fn boxes_by_address_invalid_address_is_invalid_address() {
    let (_directory, indexer) = empty_index();
    let (status, body) = get(
        Some(indexer.clone()),
        "/api/v1/boxes/by-address/not-an-address",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&body), "invalid_address");
}

#[tokio::test]
async fn boxes_by_address_bad_order_is_invalid_sort_direction() {
    let (_directory, indexer) = empty_index();
    let (status, body) = get(
        Some(indexer.clone()),
        &format!(
            "/api/v1/boxes/by-address/{}?order=sideways",
            mainnet_address()
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&body), "invalid_sort_direction");
}

#[tokio::test]
async fn boxes_by_address_tampered_cursor_is_invalid_cursor() {
    let (_directory, indexer) = empty_index();
    let (status, body) = get(
        Some(indexer.clone()),
        &format!(
            "/api/v1/boxes/by-address/{}?cursor=!!!bad",
            mainnet_address()
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&body), "invalid_cursor");
}

// ----- boxes/by-ergo-tree -------------------------------------------------

#[tokio::test]
async fn boxes_by_ergo_tree_bad_hex_is_invalid_ergo_tree() {
    let (_directory, indexer) = empty_index();
    let (status, body) = send(
        app(Some(indexer.clone())),
        Method::POST,
        "/api/v1/boxes/by-ergo-tree",
        Body::from(serde_json::json!({ "ergo_tree": "zzzz" }).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&body), "invalid_ergo_tree");
}

// ----- boxes/by-template + by-token empty-parity + range ------------------

#[tokio::test]
async fn boxes_by_template_unknown_is_empty_page_not_404() {
    let (_directory, indexer) = empty_index();
    let (status, body) = get(
        Some(indexer.clone()),
        &format!("/api/v1/boxes/by-template/{HEX_64}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_page_envelope(&body);
    assert_eq!(body["items"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn boxes_by_token_unknown_is_empty_page_not_404() {
    let (_directory, indexer) = empty_index();
    let (status, body) = get(
        Some(indexer.clone()),
        &format!("/api/v1/boxes/by-token/{HEX_64}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_page_envelope(&body);
}

// ----- tokens -------------------------------------------------------------

#[tokio::test]
async fn token_by_id_unknown_is_token_not_found() {
    let (_dir, indexer) = empty_index();
    let (status, body) = get(Some(indexer), &format!("/api/v1/tokens/{HEX_64}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(reason(&body), "token_not_found");
}

#[tokio::test]
async fn token_by_id_malformed_is_invalid_token_id() {
    let (_directory, indexer) = empty_index();
    let (status, body) = get(Some(indexer.clone()), "/api/v1/tokens/NOTHEX").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&body), "invalid_token_id");
}

// ----- addresses ----------------------------------------------------------

#[tokio::test]
async fn address_balance_shape_uses_value_leaf_and_dual_scopes() {
    let (_directory, indexer) = empty_index();
    let (status, body) = get(
        Some(indexer.clone()),
        &format!("/api/v1/addresses/{}/balance", mainnet_address()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["address"], serde_json::json!(mainnet_address()));
    // nanoERG leaf is `value` (glossary C.2), a string; both scopes present.
    assert_eq!(body["confirmed"]["value"], serde_json::json!("0"));
    assert!(body["confirmed"]["assets"].is_array());
    assert!(body["unconfirmed"].get("value").is_some());
    assert!(body.get("nanoErgs").is_none());
}

#[tokio::test]
async fn address_transactions_is_collection_envelope() {
    let (_directory, indexer) = empty_index();
    let (status, body) = get(
        Some(indexer.clone()),
        &format!("/api/v1/addresses/{}/transactions", mainnet_address()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_page_envelope(&body);
}

// ----- semantic decode / protocol registry (§4.3) -------------------------

// SigmaUSD v2 identifying tokens (grounded vs mainnet token metadata).
const SIGUSD_BANK_NFT: &str = "7d672d1def471720ca5782fd6473e47e796d9ac0c138d9911346f118b2f6d9d9";

#[tokio::test]
async fn boxes_decode_sigmausd_structured_box_populates_state() {
    // The route path (`POST /boxes/decode`) drives the same decode seam as
    // `boxes/{id}?decode=true`. Synthetic SigmaUSD bank body (verified token +
    // register layout; numbers chosen) → decoded contract state.
    let body = serde_json::json!({
        "ergo_tree": "0008cd02a7955281885bf0f0ca4a48678848c4a9d301d5cabd2d3428f77c2b1d9761b6e6",
        "value": "1402000000000000",
        "assets": [
            { "token_id": SIGUSD_BANK_NFT, "amount": "1" },
            { "token_id": "03faf2cb329f2e90d6d23b58d91bbb6c046aa143261cc21f52fbe2824bfcbf04", "amount": "9000000000" }
        ],
        // R4 = SLong(1200345), R5 = SLong(9930021) — real zig-zag VLQ encoding.
        "registers": { "R4": "05b2c39201", "R5": "05ca94bc09" }
    });
    let (status, resp) = send(
        app(None),
        Method::POST,
        "/api/v1/boxes/decode",
        Body::from(body.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "resp: {resp}");
    let contract = &resp["decoded"]["contract"];
    assert_eq!(contract["protocol_id"], "sigmausd");
    assert_eq!(contract["matched_by"], "identifying_token");
    assert_eq!(contract["confidence"], "exact");
    assert_eq!(contract["state"]["reserve_nanoerg"], "1402000000000000");
    assert_eq!(contract["state"]["circulating_sigusd"], "1200345");
    assert_eq!(contract["state"]["oracle_derived_price_available"], false);
}

#[tokio::test]
async fn boxes_decode_unrecognized_box_is_honest_null_contract() {
    let body = serde_json::json!({
        "ergo_tree": "0008cd02a7955281885bf0f0ca4a48678848c4a9d301d5cabd2d3428f77c2b1d9761b6e6",
        "value": "1000000",
        "assets": [],
        "registers": {}
    });
    let (status, resp) = send(
        app(None),
        Method::POST,
        "/api/v1/boxes/decode",
        Body::from(body.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(resp["decoded"]["contract"].is_null());
    assert!(resp["decoded"]["registers"].is_object());
}

// ----- stub read state ----------------------------------------------------

struct StubRead;
impl NodeReadState for StubRead {
    fn info(&self) -> ApiInfo {
        ApiInfo {
            agent_name: String::new(),
            node_name: String::new(),
            network: String::new(),
            version: String::new(),
            started_at_unix_ms: 0,
            uptime_seconds: 0,
            target_block_interval_ms: 120_000,
        }
    }
    fn status(&self) -> ApiStatus {
        ApiStatus {
            sync_state: SyncStateLabel::AtTip,
            best_header_height: HEIGHT,
            best_full_block_height: HEIGHT,
            ..Default::default()
        }
    }
    fn tip(&self) -> ApiTip {
        ApiTip {
            best_header: ApiHeaderRef {
                height: 0,
                header_id: String::new(),
                parent_id: String::new(),
                timestamp_unix_ms: 0,
                n_bits: 0,
                difficulty: String::new(),
            },
            best_full_block: ApiFullBlockRef {
                height: 0,
                header_id: String::new(),
                parent_id: String::new(),
                timestamp_unix_ms: 0,
                state_root_avl: String::new(),
                n_bits: 0,
                difficulty: String::new(),
            },
            headers_ahead_of_full_blocks: 0,
        }
    }
    fn sync(&self) -> ApiSyncStatus {
        ApiSyncStatus {
            headers_chain_synced: true,
            best_header_height: HEIGHT,
            best_full_block_height: HEIGHT,
            gap: 0,
            download_window: 0,
            pending_blocks: 0,
            recovery_done: true,
        }
    }
    fn peers(&self) -> Vec<ApiPeer> {
        Vec::new()
    }
    fn mempool_summary(&self) -> ApiMempoolSummary {
        ApiMempoolSummary {
            size: 0,
            total_bytes: 0,
            capacity_count: 0,
            capacity_bytes: 0,
            revalidation_pending: 0,
        }
    }
    fn mempool_transactions(&self) -> ApiMempoolTransactions {
        ApiMempoolTransactions {
            transactions: Vec::new(),
            weight_function: ApiWeightFunction::Cost,
        }
    }
    fn mempool_transaction(&self, _tx_id_hex: &str) -> Option<ApiMempoolTransaction> {
        None
    }
    fn health(&self) -> ApiHealth {
        ApiHealth {
            status: HealthStatus::Ok,
            behind: 0,
            last_progress_age_ms: 0,
            peer_count: 0,
        }
    }
}

// ----- extractor rejections stay in the v1 envelope (CodeRabbit #171 #2) ---

#[tokio::test]
async fn malformed_query_param_is_v1_invalid_params_envelope() {
    let (_directory, indexer) = empty_index();
    // `limit=abc` fails V1Query extraction; the failure must render the v1
    // envelope, not axum's default plain-text 400.
    let (status, body) = get(
        Some(indexer.clone()),
        &format!("/api/v1/boxes/by-token/{HEX_64}?limit=abc"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&body), "invalid_params");
}

#[tokio::test]
async fn malformed_json_body_is_v1_bad_request_envelope() {
    let (_directory, indexer) = empty_index();
    // A body that isn't valid JSON fails V1Json extraction on the POST
    // by-ergo-tree route; the failure must render the v1 envelope.
    let (status, body) = send(
        app(Some(indexer.clone())),
        Method::POST,
        "/api/v1/boxes/by-ergo-tree",
        Body::from("{ not json"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&body), "bad_request");
}

// ----- paging -------------------------------------------------------------

/// Boxes with one token at the test's address, one transaction each.
fn payments(count: u8, first: u8) -> Vec<ergo_ser::transaction::Transaction> {
    use ergo_ser::ergo_box::ErgoBoxCandidate;
    let script =
        ergo_ser::address::decode_address_to_tree_bytes(&mainnet_address(), NetworkPrefix::Mainnet)
            .unwrap();
    let tree =
        ergo_ser::ergo_tree::read_ergo_tree(&mut ergo_primitives::reader::VlqReader::new(&script))
            .unwrap();
    let token = ergo_ser::token::Token {
        token_id: ergo_primitives::digest::Digest32::from_bytes([1; 32]),
        amount: 5,
    };
    (first..first + count)
        .map(|n| ergo_ser::transaction::Transaction {
            inputs: vec![spend(ergo_primitives::digest::Digest32::from_bytes(
                [n; 32],
            ))],
            data_inputs: vec![],
            output_candidates: vec![ErgoBoxCandidate::new(
                1_000_000 + u64::from(n),
                tree.clone(),
                1,
                vec![token.clone()],
                ergo_ser::register::AdditionalRegisters::empty(),
            )
            .unwrap()],
        })
        .collect()
}

fn spend(box_id: ergo_indexer_types::BoxId) -> ergo_ser::input::Input {
    use ergo_ser::input::{ContextExtension, Input, SpendingProof};
    Input {
        box_id,
        spending_proof: SpendingProof::new(vec![1], ContextExtension::empty()).unwrap(),
    }
}

fn only_output(tx: &ergo_ser::transaction::Transaction) -> ergo_indexer_types::BoxId {
    let made = ergo_ser::ergo_box::ErgoBox {
        candidate: tx.output_candidates[0].clone(),
        transaction_id: ergo_ser::transaction::transaction_id(tx).unwrap(),
        index: 0,
    };
    made.box_id().unwrap()
}

/// A block between two pages adds boxes in front of the list and spends one
/// that was still to come: nothing is shown twice and nothing is left out.
#[tokio::test]
async fn a_new_block_does_not_move_the_next_page() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = ergo_indexer::IndexerStore::open(&dir.path().join("index.redb")).unwrap();
    let handle = IndexerHandle::with_store(store, HEIGHT as u64);
    handle.set_status(IndexerStatus::CaughtUp);
    let index: Arc<dyn IndexerQuery> = Arc::new(handle.clone());
    let apply = |meta: &ergo_indexer::IndexerMeta, height: i32, txs: &[_]| {
        let block = ergo_indexer::IndexerBlock {
            height,
            header_id: ergo_primitives::digest::Digest32::from_bytes([height as u8; 32]),
            transactions: txs,
        };
        ergo_indexer::apply_block(&handle.store().unwrap(), meta, &block).unwrap()
    };
    let older = payments(6, 1);
    let ids: Vec<String> = older
        .iter()
        .map(|tx| hex::encode(only_output(tx).as_bytes()))
        .collect();
    let meta = apply(&ergo_indexer::IndexerMeta::empty(), 1, &older);

    let address = mainnet_address();
    let token = "01".repeat(32);
    let lists = [
        (format!("by-address/{address}?limit=2"), [&ids[3], &ids[2]]),
        (format!("by-token/{token}?limit=2"), [&ids[3], &ids[2]]),
        (
            format!("by-address/{address}?limit=2&state=unspent"),
            [&ids[2], &ids[1]],
        ),
        (
            format!("by-token/{token}?limit=2&state=unspent"),
            [&ids[2], &ids[1]],
        ),
    ];
    let shown = |body: &serde_json::Value| -> Vec<String> {
        let items = body["items"].as_array().unwrap().iter();
        items
            .map(|b| b["box_id"].as_str().unwrap().to_owned())
            .collect()
    };
    let mut cursors = Vec::new();
    for (list, _) in &lists {
        let (status, body) = get(Some(index.clone()), &format!("/api/v1/boxes/{list}")).await;
        assert_eq!(status, StatusCode::OK, "{list} {body}");
        assert_eq!(shown(&body), [ids[5].as_str(), ids[4].as_str()], "{list}");
        cursors.push(body["page"]["next_cursor"].as_str().unwrap().to_owned());
    }
    let mut newer = payments(1, 11);
    newer[0].inputs = vec![spend(only_output(&older[3]))];
    let more = payments(2, 12)
        .into_iter()
        .flat_map(|tx| tx.output_candidates);
    newer[0].output_candidates.extend(more);
    apply(&meta, 2, &newer);
    for ((list, expected), cursor) in lists.iter().zip(&cursors) {
        let uri = format!("/api/v1/boxes/{list}&cursor={cursor}");
        let (status, body) = get(Some(index.clone()), &uri).await;
        assert_eq!(status, StatusCode::OK, "{list} {body}");
        assert_eq!(shown(&body), expected.map(String::as_str), "{list}");
    }
}

struct PoolOf(std::collections::HashMap<ergo_indexer_types::BoxId, ergo_ser::ergo_box::ErgoBox>);
impl MempoolView for PoolOf {
    fn is_spent_by_pool(&self, _: &ergo_indexer_types::BoxId) -> bool {
        false
    }
    fn pool_spending_tx(&self, _: &ergo_indexer_types::BoxId) -> Option<ergo_indexer_types::TxId> {
        None
    }
    fn pool_outputs(
        &self,
    ) -> Arc<std::collections::HashMap<ergo_indexer_types::BoxId, ergo_ser::ergo_box::ErgoBox>>
    {
        Arc::new(self.0.clone())
    }
}

/// The pool fills the page, so the confirmed boxes, all spent and more than may
/// be scanned, are not asked. The page after them says that it is too much.
#[tokio::test]
async fn a_page_full_of_pool_boxes_needs_no_scan() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = ergo_indexer::IndexerStore::open(&dir.path().join("index.redb")).unwrap();
    let handle = IndexerHandle::with_store(store, HEIGHT as u64);
    handle.set_status(IndexerStatus::CaughtUp);
    let created = payments(6, 1);
    let mut spending = payments(1, 11);
    spending[0].inputs = created.iter().map(|tx| spend(only_output(tx))).collect();
    spending[0].output_candidates[0] = ergo_ser::ergo_box::ErgoBoxCandidate::new(
        1_000_000,
        ergo_ser::ergo_tree::read_ergo_tree(&mut ergo_primitives::reader::VlqReader::new(
            &hex::decode("10010101d17300").unwrap(),
        ))
        .unwrap(),
        1,
        vec![],
        ergo_ser::register::AdditionalRegisters::empty(),
    )
    .unwrap();
    let mut meta = ergo_indexer::IndexerMeta::empty();
    for (height, transactions) in [(1, &created), (2, &spending)] {
        let block = ergo_indexer::IndexerBlock {
            height,
            header_id: ergo_primitives::digest::Digest32::from_bytes([height as u8; 32]),
            transactions,
        };
        meta = ergo_indexer::apply_block(&handle.store().unwrap(), &meta, &block).unwrap();
    }
    let pool = payments(3, 21).into_iter().map(|tx| {
        let id = only_output(&tx);
        let made = ergo_ser::ergo_box::ErgoBox {
            candidate: tx.output_candidates[0].clone(),
            transaction_id: ergo_ser::transaction::transaction_id(&tx).unwrap(),
            index: 0,
        };
        (id, made)
    });
    let limits = ergo_api::resource_limits::ApiResourceLimits {
        max_filtered_scan_rows: 1,
        ..Default::default()
    };
    let app = app_with(
        Some(Arc::new(handle)),
        None,
        Arc::new(PoolOf(pool.collect())),
        limits,
    );
    let uri = format!(
        "/api/v1/boxes/by-address/{}?state=unspent&include_unconfirmed=true&limit=",
        mainnet_address()
    );
    for (limit, expected) in [
        (2, StatusCode::OK),
        (3, StatusCode::OK),
        (4, StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let (status, body) = send(
            app.clone(),
            Method::GET,
            &format!("{uri}{limit}"),
            Body::empty(),
        )
        .await;
        assert_eq!(status, expected, "{limit} {body}");
        if status == StatusCode::OK {
            assert_eq!(body["items"].as_array().unwrap().len(), limit);
            assert_eq!(body["page"]["has_more"], true);
        }
    }
}

/// The chain after block `02..` at height 2 was replaced by `09..`.
struct ReorganizedChain;
impl ergo_api::compat::NodeChainQuery for ReorganizedChain {
    fn applied_chain_at_heights(
        &self,
        heights: &[u32],
    ) -> Result<
        Option<ergo_rest_json::mining_inspection::MiningAppliedChainJson>,
        ergo_api::compat::ChainReadError,
    > {
        use ergo_rest_json::mining_inspection::{MiningAppliedChainJson, MiningChainTipJson};
        let id = |height| match height {
            1 => Some("01".repeat(32)),
            2 => Some("09".repeat(32)),
            _ => None,
        };
        Ok(Some(MiningAppliedChainJson {
            tip: MiningChainTipJson {
                height: 2,
                block_id: "09".repeat(32),
            },
            blocks: heights
                .iter()
                .map(|height| (*height, id(*height)))
                .collect(),
        }))
    }
    fn info(&self) -> ergo_api::compat::types::ScalaInfo {
        unreachable!()
    }
    fn header_ids_at_height(&self, _: u32) -> Vec<String> {
        Vec::new()
    }
    fn full_block_by_id(&self, _: &str) -> Option<ergo_rest_json::types::ScalaFullBlock> {
        None
    }
    fn header_by_id(&self, id: &str) -> Option<ergo_api::compat::types::ScalaHeader> {
        assert_eq!(id, "02".repeat(32));
        Some(ergo_api::compat::types::ScalaHeader {
            parent_id: "01".repeat(32),
            ..crate::v1_light_stats_diag_routes::scala_header(2)
        })
    }
}

/// What the index holds of a replaced block is no answer: neither the boxes it
/// created, nor that it spent one. Boxes it did not touch are.
#[tokio::test]
async fn an_index_at_a_replaced_block_asks_for_patience() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = ergo_indexer::IndexerStore::open(&dir.path().join("index.redb")).unwrap();
    let handle = IndexerHandle::with_store(store, HEIGHT as u64);
    handle.set_status(IndexerStatus::CaughtUp);
    let created = payments(2, 1);
    let mut replaced = payments(1, 11);
    replaced[0].inputs = vec![spend(only_output(&created[1]))];
    let mut meta = ergo_indexer::IndexerMeta::empty();
    for (height, transactions) in [(1, &created), (2, &replaced)] {
        let block = ergo_indexer::IndexerBlock {
            height,
            header_id: ergo_primitives::digest::Digest32::from_bytes([height as u8; 32]),
            transactions,
        };
        meta = ergo_indexer::apply_block(&handle.store().unwrap(), &meta, &block).unwrap();
    }
    let app = app_with(
        Some(Arc::new(handle)),
        Some(Arc::new(ReorganizedChain)),
        Arc::new(NoopMempoolView::new()),
        Default::default(),
    );
    let id = |tx| hex::encode(only_output(tx).as_bytes());
    let address = mainnet_address();
    for (path, expected) in [
        (format!("boxes/{}", id(&created[0])), StatusCode::OK),
        (
            format!("boxes/{}", id(&created[1])),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            format!("boxes/{}", id(&replaced[0])),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            format!("boxes/by-address/{address}"),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            format!("boxes/by-address/{address}?state=unspent"),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            format!("addresses/{address}/balance"),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            format!("addresses/{address}/transactions"),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            format!("tokens/{}/holders", "01".repeat(32)),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let uri = format!("/api/v1/{path}");
        let (status, body) = send(app.clone(), Method::GET, &uri, Body::empty()).await;
        assert_eq!(status, expected, "{path} {body}");
        if status != StatusCode::OK {
            assert_eq!(reason(&body), "overloaded", "{path}");
        }
    }
}
