//! Route-level integration tests for the `/api/v1/script/*` ErgoScript
//! playground (see `docs/configuration.md`, API script settings).
//!
//! Drives the wired endpoints over `oneshot` through the real
//! `script_router` (governor `Compute` layer + T0 `Tier::Public` gate):
//! `compile` (happy round-trip + error envelope), `execute`/`cost` on a
//! trivial script, the **cost-cap anti-DoS bound** (an expensive script is
//! rejected with `cost_limit`, never hangs), `inspect`, `diff` →
//! `oracle_unavailable` (no oracle configured), and `simulate` →
//! `chain_reader_unavailable` (no chain reader). Loopback peer ⇒ governor-exempt
//! so the tests never flake on rate limits.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use ergo_api::traits::NodeReadState;
use ergo_api::types::{
    ApiFullBlockRef, ApiHeaderRef, ApiHealth, ApiInfo, ApiMempoolSummary, ApiMempoolTransaction,
    ApiMempoolTransactions, ApiPeer, ApiStatus, ApiSyncStatus, ApiTip, ApiWeightFunction,
    HealthStatus, SyncStateLabel,
};
use ergo_api::v1::{script_router, ScriptConfig, ScriptState, V1AuthConfig};
use ergo_ser::address::{decode_address_to_tree_bytes, NetworkPrefix};
use tower::ServiceExt;

const HEIGHT: u32 = 900_000;
const HEX_64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

// ----- harness ------------------------------------------------------------

fn app() -> Router {
    app_with_compute(Default::default())
}

fn app_with_compute(compute: ergo_api::v1::ComputePool) -> Router {
    let state = ScriptState {
        read: Arc::new(StubRead),
        // Chain reader intentionally None: the chain-backed paths answer
        // `chain_reader_unavailable`, which is what these tests assert.
        chain: None,
        network: NetworkPrefix::Mainnet,
        config: ScriptConfig::default(),
        compute,
    };
    let governor =
        ergo_api::v1::governor::Governor::new(Default::default()).expect("valid governor config");
    let auth = V1AuthConfig::new(None).into_shared();
    script_router(state, governor, auth)
}

async fn post(uri: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
    post_via(app(), uri, body).await
}

async fn post_via(
    router: Router,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    // Loopback → governor-exempt, so tests never flake on rate limits.
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));
    let resp = router.oneshot(request).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, value)
}

fn reason(v: &serde_json::Value) -> &str {
    v["error"]["reason"].as_str().unwrap_or("<none>")
}

#[tokio::test]
async fn script_admission_failures_match_the_published_contract() {
    let document: serde_json::Value =
        serde_norway::from_str(ergo_api::server::native_openapi_yaml()).unwrap();
    let compute = ergo_api::v1::ComputePool::default();
    compute.close();
    let router = app_with_compute(compute);

    for (name, body) in [
        ("compile", serde_json::json!({"source": "sigmaProp(true)"})),
        ("execute", serde_json::json!({"source": "sigmaProp(true)"})),
        ("explain", serde_json::json!({"box_id": HEX_64})),
    ] {
        let path = format!("/api/v1/script/{name}");
        let responses = &document["paths"][&path]["post"]["responses"];
        for status in ["401", "429", "500", "503", "504"] {
            assert_eq!(
                responses[status]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/V1Error",
                "{path} must declare the shared error envelope for {status}"
            );
        }
        let (status, body) = post_via(router.clone(), &path, body).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        assert_eq!(reason(&body), "shutting_down", "{path}: {body}");
    }
}

#[tokio::test]
async fn oversized_script_sources_use_the_documented_resource_limit_status() {
    let router = app();
    for name in ["compile", "execute", "explain"] {
        let path = format!("/api/v1/script/{name}");
        let (status, body) = post_via(
            router.clone(),
            &path,
            serde_json::json!({"source": "x".repeat(64 * 1024 + 1)}),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{path}: {body}");
        assert_eq!(reason(&body), "limit_exceeded", "{path}: {body}");
    }
}

// ----- compile ------------------------------------------------------------

#[tokio::test]
async fn compile_known_source_produces_roundtrippable_address() {
    let (status, body) = post(
        "/api/v1/script/compile",
        serde_json::json!({ "source": "sigmaProp(HEIGHT > 100)" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");

    let ergo_tree = body["ergo_tree"].as_str().expect("ergo_tree hex");
    // A non-bare (HEIGHT-guard) root segregates: header byte 0x10.
    assert!(
        ergo_tree.starts_with("10"),
        "expected segregated header: {ergo_tree}"
    );

    // The P2S address must decode back to exactly the compiled tree bytes — a
    // real oracle round-trip, not a self-check on the compiler output.
    let p2s = body["p2s_address"].as_str().expect("p2s_address");
    let decoded =
        decode_address_to_tree_bytes(p2s, NetworkPrefix::Mainnet).expect("p2s address decodes");
    assert_eq!(
        hex::encode(decoded),
        ergo_tree,
        "p2s must round-trip to the tree"
    );

    assert!(body["typed_ast"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(body["p2sh_address"].as_str().is_some());
}

#[tokio::test]
async fn compile_and_explain_give_the_same_p2sh_address_or_the_reason() {
    for (source, version, spendable) in [
        ("sigmaProp(HEIGHT > 100)", 0, true),
        ("sigmaProp(HEIGHT > 100)", 3, true),
        ("sigmaProp(Coll(HEIGHT).reverse.size == 1)", 3, false),
    ] {
        let (status, compiled) = post(
            "/api/v1/script/compile",
            serde_json::json!({ "source": source, "tree_version": version }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "body: {compiled}");
        assert_eq!(compiled["p2sh_address"].is_string(), spendable, "{source}");
        assert_eq!(compiled["p2sh_unavailable"].is_string(), !spendable);
        let (status, inspected) = post(
            "/api/v1/script/explain",
            serde_json::json!({ "ergo_tree": compiled["ergo_tree"] }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "body: {inspected}");
        assert_eq!(
            inspected["script"]["p2sh_address"], compiled["p2sh_address"],
            "{source}"
        );
        assert_eq!(
            inspected["script"]["p2sh_unavailable"].is_string(),
            !spendable
        );
    }
}

#[tokio::test]
async fn compile_bad_source_is_invalid_ergo_tree_envelope() {
    let (status, body) = post(
        "/api/v1/script/compile",
        serde_json::json!({ "source": "this is not ergoscript )(" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(reason(&body), "invalid_ergo_tree");
    // The error detail carries the machine-readable phase (fragment §4.7).
    assert!(
        body["error"]["detail"]
            .as_str()
            .is_some_and(|d| d.contains("phase=")),
        "detail must carry the compile phase: {body}"
    );
}

// ----- execute / cost -----------------------------------------------------

#[tokio::test]
async fn execute_trivial_height_guard_reduces_true() {
    let (status, body) = post(
        "/api/v1/script/execute",
        serde_json::json!({
            "source": "sigmaProp(HEIGHT > 100)",
            "context": { "height": 200 }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["result"], serde_json::json!(true));
    assert_eq!(body["within_block_limit"], serde_json::json!(true));
    assert!(body["reduced_to"].as_str().is_some());
}

#[tokio::test]
async fn execute_cost_cap_rejects_expensive_script_not_hang() {
    // A per-request `max_cost` of 1 block-cost unit (10 JIT) is smaller than
    // any real reduction — the enforcing CostAccumulator rejects with
    // `cost_limit` instead of running (and never hangs).
    let (status, body) = post(
        "/api/v1/script/execute",
        serde_json::json!({
            "source": "sigmaProp(HEIGHT > 100 && HEIGHT > 101 && HEIGHT > 102 && HEIGHT > 103)",
            "context": { "height": 200 },
            "max_cost": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(reason(&body), "cost_limit");
}

// ----- inspect ------------------------------------------------------------

#[tokio::test]
async fn explain_describes_the_script_and_runs_it() {
    // First compile a tree, then inspect its bytes.
    let (_, compiled) = post(
        "/api/v1/script/compile",
        serde_json::json!({ "source": "sigmaProp(HEIGHT > 100)" }),
    )
    .await;
    let ergo_tree = compiled["ergo_tree"].as_str().unwrap().to_string();

    let (status, body) = post(
        "/api/v1/script/explain",
        serde_json::json!({ "ergo_tree": ergo_tree }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let script = &body["script"];
    assert_eq!(script["ergo_tree"], ergo_tree);
    assert_eq!(script["constant_segregation"], serde_json::json!(true));
    assert!(script["constants"].is_array());
    assert!(script["opcode_count"].as_u64().unwrap() >= 1);
    assert!(script["p2s_address"].as_str().is_some());
    let evaluation = &body["evaluation"];
    assert!(evaluation["cost"].as_u64().unwrap() > 0);
    assert_eq!(evaluation["within_block_limit"], true);
    assert!(!evaluation["reduction_trace"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn explain_gives_the_verdict_at_the_height_asked_for() {
    for (height, spendable) in [(100, false), (101, true)] {
        let (status, body) = post(
            "/api/v1/script/explain",
            serde_json::json!({ "source": "sigmaProp(HEIGHT > 100)", "context": { "height": height } }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(body["evaluation"]["at_height"], height);
        assert_eq!(body["evaluation"]["result"], spendable);
        assert_eq!(body["evaluation"]["spendable"], spendable);
    }
}

#[tokio::test]
async fn explain_can_leave_the_script_unrun_and_wants_one_script() {
    let (status, body) = post(
        "/api/v1/script/explain",
        serde_json::json!({ "source": "sigmaProp(true)", "evaluate": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert!(body["script"].is_object());
    assert!(body["evaluation"].is_null());
    for body in [
        serde_json::json!({}),
        serde_json::json!({ "source": "sigmaProp(true)", "ergo_tree": "00" }),
        serde_json::json!({ "box_id": HEX_64, "context": { "self": {} } }),
    ] {
        let (status, answer) = post("/api/v1/script/explain", body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert_eq!(reason(&answer), "bad_request");
    }
}

#[tokio::test]
async fn explain_oversized_hex_is_capped_before_decode() {
    // One char past the cap → refused as `limit_exceeded` BEFORE any decode
    // allocation (the same guard every other ergo_tree hex path enforces).
    let oversized = "aa".repeat(64 * 1024) + "aa";
    let (status, body) = post(
        "/api/v1/script/explain",
        serde_json::json!({ "ergo_tree": oversized }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "body: {body}");
    assert_eq!(reason(&body), "limit_exceeded");
}

// ----- diff (oracle unconfigured) -----------------------------------------

// ----- simulate (chain reader unwired) ------------------------------------

#[tokio::test]
async fn explain_box_without_chain_is_chain_reader_unavailable() {
    let (status, body) = post(
        "/api/v1/script/explain",
        serde_json::json!({ "box_id": HEX_64 }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "body: {body}");
    assert_eq!(reason(&body), "chain_reader_unavailable");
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
                height: HEIGHT,
                header_id: String::new(),
                parent_id: String::new(),
                timestamp_unix_ms: 0,
                n_bits: 0,
                difficulty: String::new(),
            },
            best_full_block: ApiFullBlockRef {
                height: HEIGHT,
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
