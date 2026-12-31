//! Route-level tests for the `light/*`, `stats/*`, and `diagnostics` groups
//! with convention-lock coverage: exact
//! snake_case field names, the `{items, page}` series envelope, the canonical
//! error `reason`s, honest `*_unavailable` / `*_disabled` gating, the O2
//! membership-proof dual mount, and the diagnostics signals over a stub
//! node-state (including the `unknown` gaps that must NOT read as a fake green).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use ergo_api::compat::types::ScalaMerkleProof;
use ergo_api::compat::NodeChainQuery;
use ergo_api::emission::{EmissionInfoJson, EmissionSchedule};
use ergo_api::traits::{MempoolView, NodeReadState, NoopMempoolView};
use ergo_api::types::{
    ApiFullBlockRef, ApiHeaderRef, ApiHealth, ApiIdentity, ApiInfo, ApiMempoolSummary,
    ApiMempoolTransaction, ApiMempoolTransactions, ApiPeer, ApiPeerDirection, ApiPeerState,
    ApiStatus, ApiSyncStatus, ApiTip, ApiWeightFunction, HealthStatus, SyncStateLabel,
};
use ergo_api::v1::{v1_router, MempoolDepthRing, V1State};
use ergo_rest_json::types::{
    ScalaBatchMerkleProof, ScalaBatchProofElement, ScalaBatchProofIndex, ScalaBlockTransactions,
    ScalaHeader, ScalaNipopowProof, ScalaOutput, ScalaPopowHeader, ScalaPowSolutions,
    ScalaTransaction,
};
use ergo_ser::address::NetworkPrefix;
use tower::ServiceExt;

// ----- fixtures -----------------------------------------------------------

const SELF_HEIGHT: u32 = 100;
const MINER_PK: &str = "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2";

fn id(n: u32) -> String {
    format!("{n:064x}")
}

pub(crate) fn scala_header(height: u32) -> ScalaHeader {
    ScalaHeader {
        extension_id: id(0xe1),
        difficulty: "1200000".to_string(),
        votes: "000000".to_string(),
        timestamp: 1_700_000_000_000 + u64::from(height) * 120_000,
        size: 200,
        unparsed_bytes: String::new(),
        state_root: id(0x57),
        height,
        n_bits: 83_886_080,
        version: 3,
        id: id(height),
        ad_proofs_root: id(0xad),
        transactions_root: id(0x77),
        extension_hash: id(0xe2),
        pow_solutions: ScalaPowSolutions {
            pk: MINER_PK.to_string(),
            w: "03".to_string() + &"00".repeat(32),
            n: "0000000000000000".to_string(),
            d: serde_json::json!(0),
        },
        ad_proofs_id: id(0xa1),
        transactions_id: id(0x77),
        parent_id: id(height.saturating_sub(1)),
    }
}

fn scala_popow_header(height: u32) -> ScalaPopowHeader {
    ScalaPopowHeader {
        header: scala_header(height),
        interlinks: vec![id(0), id(1)],
        interlinks_proof: ScalaBatchMerkleProof {
            indices: vec![ScalaBatchProofIndex {
                index: 0,
                digest: id(0xdd),
            }],
            // First a real sibling, then the odd-trailing empty sibling.
            proofs: vec![
                ScalaBatchProofElement {
                    digest: id(0xbb),
                    side: 0,
                },
                ScalaBatchProofElement {
                    digest: String::new(),
                    side: 1,
                },
            ],
        },
    }
}

// ----- stub node-read -----------------------------------------------------

#[derive(Clone)]
struct StubRead {
    peers: Vec<ApiPeer>,
    self_full: u32,
    self_header: u32,
    gap: u32,
    progress_age_ms: u64,
    health: HealthStatus,
    mining: bool,
    nipopow_bootstrap: bool,
    pool_txs: Vec<ApiMempoolTransaction>,
}

impl Default for StubRead {
    fn default() -> Self {
        StubRead {
            peers: Vec::new(),
            self_full: SELF_HEIGHT,
            self_header: SELF_HEIGHT,
            gap: 0,
            progress_age_ms: 1_000,
            health: HealthStatus::Ok,
            mining: false,
            nipopow_bootstrap: true,
            pool_txs: Vec::new(),
        }
    }
}

fn peer(
    direction: ApiPeerDirection,
    state: ApiPeerState,
    score: i32,
    height: Option<u32>,
) -> ApiPeer {
    ApiPeer {
        addr: "1.2.3.4:9030".to_string(),
        direction,
        state,
        score,
        agent: None,
        node_name: None,
        version: None,
        sync_version: String::new(),
        connected_seconds: 10,
        last_seen_seconds: 5,
        bytes_in: None,
        bytes_out: None,
        peer_height: height,
        rest_api_url: None,
        declared_address: None,
        details: None,
        network: None,
    }
}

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
            peer_count: self.peers.len() as u32,
            best_header_height: self.self_header,
            best_full_block_height: self.self_full,
            headers_ahead_of_full_blocks: self.gap,
            ..Default::default()
        }
    }
    fn tip(&self) -> ApiTip {
        ApiTip {
            best_header: ApiHeaderRef {
                height: self.self_header,
                header_id: String::new(),
                parent_id: String::new(),
                timestamp_unix_ms: 0,
                n_bits: 0,
                difficulty: String::new(),
            },
            best_full_block: ApiFullBlockRef {
                height: self.self_full,
                header_id: String::new(),
                parent_id: String::new(),
                timestamp_unix_ms: 0,
                state_root_avl: String::new(),
                n_bits: 0,
                difficulty: String::new(),
            },
            headers_ahead_of_full_blocks: self.gap,
        }
    }
    fn sync(&self) -> ApiSyncStatus {
        ApiSyncStatus {
            headers_chain_synced: true,
            best_header_height: self.self_header,
            best_full_block_height: self.self_full,
            gap: self.gap,
            download_window: 256,
            pending_blocks: 0,
            recovery_done: true,
        }
    }
    fn peers(&self) -> Vec<ApiPeer> {
        self.peers.clone()
    }
    fn mempool_summary(&self) -> ApiMempoolSummary {
        ApiMempoolSummary {
            size: self.pool_txs.len() as u32,
            total_bytes: 2_048,
            capacity_count: 2_000,
            capacity_bytes: 100_000_000,
            revalidation_pending: 0,
        }
    }
    fn mempool_transactions(&self) -> ApiMempoolTransactions {
        ApiMempoolTransactions {
            transactions: self.pool_txs.clone(),
            weight_function: ApiWeightFunction::Cost,
        }
    }
    fn mempool_transaction(&self, _tx_id_hex: &str) -> Option<ApiMempoolTransaction> {
        None
    }
    fn health(&self) -> ApiHealth {
        ApiHealth {
            status: self.health,
            behind: 0,
            last_progress_age_ms: self.progress_age_ms,
            peer_count: self.peers.len() as u32,
        }
    }
    fn identity(&self) -> ApiIdentity {
        ApiIdentity {
            mining: self.mining,
            nipopow_bootstrap: self.nipopow_bootstrap,
            ..ApiIdentity::default()
        }
    }
}

// ----- stub chain ---------------------------------------------------------

#[derive(Default)]
struct StubChain {
    proof: Option<Result<ScalaNipopowProof, String>>,
    popow_headers: bool,
    slice: bool,
    merkle: bool,
    block_txs: bool,
}

const FEE_TREE: &str = "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304";

fn scala_fee_output(value: u64) -> ScalaOutput {
    ScalaOutput {
        box_id: id(0x0b),
        value,
        ergo_tree: FEE_TREE.to_string(),
        assets: Vec::new(),
        creation_height: 1,
        additional_registers: std::collections::BTreeMap::new(),
        transaction_id: id(0x77),
        index: 0,
    }
}

impl NodeChainQuery for StubChain {
    fn info(&self) -> ergo_api::compat::types::ScalaInfo {
        unreachable!("chain.info() is not on these read paths")
    }
    fn header_ids_at_height(&self, height: u32) -> Vec<String> {
        vec![id(height)]
    }
    fn header_by_id(&self, id: &str) -> Option<ScalaHeader> {
        let height = u32::from_str_radix(id, 16).unwrap();
        self.slice.then(|| scala_header(height))
    }
    fn full_block_by_id(
        &self,
        _header_id_hex: &str,
    ) -> Option<ergo_rest_json::types::ScalaFullBlock> {
        None
    }
    fn nipopow_proof(
        &self,
        _m: u32,
        _k: u32,
        _header_id_hex: Option<&str>,
    ) -> Result<ScalaNipopowProof, String> {
        match &self.proof {
            Some(Ok(p)) => Ok(p.clone()),
            Some(Err(e)) => Err(e.clone()),
            None => Err("nipopow proving unavailable on this bridge".to_string()),
        }
    }
    fn nipopow_header_at_height(&self, height: u32) -> Option<ScalaPopowHeader> {
        (self.popow_headers && height <= SELF_HEIGHT).then(|| scala_popow_header(height))
    }
    fn chain_slice(&self, from_height: u32, to_height: u32) -> Vec<ScalaHeader> {
        if !self.slice {
            return Vec::new();
        }
        // Honour the trait contract: the lower bound is EXCLUSIVE (Scala
        // `chainSlice` parity). An inclusive stub hid a v1 stats off-by-one.
        (from_height.saturating_add(1)..=to_height)
            .filter(|h| *h <= SELF_HEIGHT)
            .map(scala_header)
            .collect()
    }
    fn proof_for_tx(&self, _header_id_hex: &str, _tx_id_hex: &str) -> Option<ScalaMerkleProof> {
        self.merkle.then(|| ScalaMerkleProof {
            leaf_data: id(42),
            levels: vec![("11".to_string(), 0), ("22".to_string(), 1)],
        })
    }
    fn block_transactions_by_id(&self, header_id_hex: &str) -> Option<ScalaBlockTransactions> {
        self.block_txs.then(|| ScalaBlockTransactions {
            header_id: header_id_hex.to_string(),
            transactions: vec![ScalaTransaction {
                id: id(0x77),
                inputs: Vec::new(),
                data_inputs: Vec::new(),
                // One output paying a 1_000_000 nanoERG fee over a 200-byte tx.
                outputs: vec![scala_fee_output(1_000_000)],
                size: 200,
            }],
            block_version: 3,
            size: 300,
        })
    }
}

// ----- stub emission ------------------------------------------------------

struct StubEmission;
impl EmissionSchedule for StubEmission {
    fn emission_info_at(&self, height: u32) -> EmissionInfoJson {
        EmissionInfoJson {
            height,
            miner_reward: 15_000_000_000,
            total_coins_issued: 97_000_000_000_000_000 + u64::from(height),
            total_remain_coins: 100_000,
            reemitted: 0,
        }
    }
}

// ----- harness ------------------------------------------------------------

#[derive(Default)]
struct Deps {
    read: Option<StubRead>,
    chain: Option<StubChain>,
    emission: bool,
}

fn app(deps: Deps) -> Router {
    let read: Arc<dyn NodeReadState> = Arc::new(deps.read.unwrap_or_default());
    let chain: Option<Arc<dyn NodeChainQuery>> = match deps.chain {
        Some(c) => Some(Arc::new(c)),
        None => Some(Arc::new(StubChain::default())),
    };
    let mempool: Arc<dyn MempoolView> = Arc::new(NoopMempoolView::new());
    let emission: Option<Arc<dyn EmissionSchedule>> = deps.emission.then(|| {
        let e: Arc<dyn EmissionSchedule> = Arc::new(StubEmission);
        e
    });
    let state = V1State {
        chain_params: None,
        blocking: ergo_api::v1::BlockingReads::new(Default::default()).unwrap(),
        read,
        chain,
        indexer: None,
        submit: None,
        wallet_chain: None,
        tx_builder: None,
        mempool,
        mempool_depth: Arc::new(MempoolDepthRing::new()),
        emission,
        realtime: None,
        resource_limits: Default::default(),
        network: NetworkPrefix::Mainnet,
    };
    let governor =
        ergo_api::v1::governor::Governor::new(Default::default()).expect("valid governor config");
    v1_router(state, governor)
}

async fn get(deps: Deps, uri: &str) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));
    let resp = app(deps).oneshot(request).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, value)
}

fn reason(v: &serde_json::Value) -> &str {
    v["error"]["reason"].as_str().unwrap_or("<none>")
}

// ===== light/* ============================================================

// ===== stats/* ============================================================

#[tokio::test]
async fn stats_supply_series_shape() {
    let deps = Deps {
        chain: Some(StubChain {
            slice: true,
            ..StubChain::default()
        }),
        emission: true,
        ..Deps::default()
    };
    let (status, body) = get(deps, "/api/v1/stats/supply?from_height=1&limit=3").await;
    assert_eq!(status, StatusCode::OK);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["height"], 1);
    assert!(items[0]["emitted"].is_string());
    assert!(items[0]["remaining"].is_string());
    assert!(items[0]["block_reward"].is_string());
    // timestamps come from the header fold (chain_slice).
    assert!(items[0]["timestamp_unix_ms"].is_number());
    assert!(items[0]["timestamp_iso"].is_string());
    assert_eq!(body["page"]["limit"], 3);
}

#[tokio::test]
async fn stats_supply_without_emission_is_state_unavailable() {
    let (status, body) = get(Deps::default(), "/api/v1/stats/supply").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reason(&body), "state_unavailable");
}

#[tokio::test]
async fn stats_supply_projects_forward() {
    let deps = Deps {
        emission: true,
        ..Deps::default()
    };
    let (status, body) = get(
        deps,
        "/api/v1/stats/supply?from_height=100&to_height=104&step=2",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 3); // 100, 102, 104
    assert_eq!(items[0]["height"], 100);
    assert_eq!(items[1]["height"], 102);
    // The tip of this node is at 100: what follows is the schedule's.
    assert_eq!(items[0]["projected"], false);
    assert_eq!(items[1]["projected"], true);
    assert!(items[1]["timestamp_unix_ms"].is_null());
}

#[tokio::test]
async fn stats_supply_cursor_round_trips() {
    let deps = || Deps {
        emission: true,
        ..Deps::default()
    };
    // Page 1: limit 2 of the 100..=104 step-2 walk → 100, 102 + a cursor.
    let (status, body) = get(
        deps(),
        "/api/v1/stats/supply?from_height=100&to_height=104&step=2&limit=2",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"].as_array().unwrap().len(), 2);
    assert_eq!(body["page"]["has_more"], serde_json::json!(true));
    let cur = body["page"]["next_cursor"].as_str().unwrap().to_string();

    // Page 2: the handler's own cursor round-trips (supersedes from_height).
    let uri = format!("/api/v1/stats/supply?to_height=104&step=2&limit=2&cursor={cur}");
    let (status, body) = get(deps(), &uri).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["height"], 104);
    assert_eq!(body["page"]["has_more"], serde_json::json!(false));
    assert!(body["page"]["next_cursor"].is_null());
}

#[tokio::test]
async fn stats_supply_saturated_walk_terminates_without_duplicates() {
    let deps = Deps {
        emission: true,
        ..Deps::default()
    };
    // A step that saturates at u32::MAX must not repeat the height or mint a
    // cursor that never terminates.
    let (status, body) = get(
        deps,
        "/api/v1/stats/supply?from_height=4294967290&to_height=4294967295&step=3&limit=50",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let heights: Vec<u64> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["height"].as_u64().unwrap())
        .collect();
    assert_eq!(heights, vec![4294967290, 4294967293]);
    assert_eq!(body["page"]["has_more"], serde_json::json!(false));
    assert!(body["page"]["next_cursor"].is_null());
}

#[tokio::test]
async fn stats_difficulty_series_shape_with_hashrate() {
    let deps = Deps {
        chain: Some(StubChain {
            slice: true,
            ..StubChain::default()
        }),
        ..Deps::default()
    };
    let (status, body) = get(deps, "/api/v1/stats/difficulty?from_height=1&limit=2").await;
    assert_eq!(status, StatusCode::OK);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(
        items[0]["height"], 1,
        "the first requested height is included"
    );
    assert!(items[0]["difficulty"].is_string());
    assert!(items[0]["hashrate"].is_string());
    assert!(items[0]["n_bits"].is_number());
    // hashrate = difficulty(1_200_000) / 120s = 10000.
    assert_eq!(items[0]["hashrate"], "10000");
}

// ===== diagnostics ========================================================

#[tokio::test]
async fn diagnostics_composite_has_every_signal() {
    let (status, body) = get(Deps::default(), "/api/v1/diagnostics").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["verdict"].is_string());
    for k in ["chain_position", "fork_risk", "tip_health", "peer_quality"] {
        assert!(body[k].is_object(), "missing signal {k}");
    }
    assert!(body["generated_at_unix_ms"].is_number());
}

#[tokio::test]
async fn diagnostics_chain_position_ahead_suspicious_is_the_lone_fork_tell() {
    // Self at 100, every peer at 90 → self leads every peer → ahead_suspicious.
    let read = StubRead {
        peers: vec![
            peer(
                ApiPeerDirection::Outbound,
                ApiPeerState::Active,
                0,
                Some(90),
            ),
            peer(
                ApiPeerDirection::Outbound,
                ApiPeerState::Active,
                0,
                Some(88),
            ),
        ],
        ..StubRead::default()
    };
    let deps = Deps {
        read: Some(read),
        ..Deps::default()
    };
    let (status, body) = get(deps, "/api/v1/diagnostics").await;
    assert_eq!(status, StatusCode::OK);
    let body = &body["chain_position"];
    assert_eq!(body["status"], "ahead_suspicious");
    assert_eq!(body["lead"], 10);
    assert_eq!(body["max_peer_height"], 90);
    // The un-plumbed sustained-window latch is surfaced honestly, not hidden.
    assert!(body["unknown"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s.as_str().unwrap().contains("sustained_window")));
}

#[tokio::test]
async fn diagnostics_fork_risk_forking_when_mining_and_ahead() {
    let read = StubRead {
        mining: true,
        peers: vec![peer(
            ApiPeerDirection::Outbound,
            ApiPeerState::Active,
            0,
            Some(90),
        )],
        ..StubRead::default()
    };
    let deps = Deps {
        read: Some(read),
        ..Deps::default()
    };
    let (status, body) = get(deps, "/api/v1/diagnostics").await;
    assert_eq!(status, StatusCode::OK);
    let body = &body["fork_risk"];
    assert_eq!(body["lone_producer"], true);
    assert_eq!(body["status"], "forking");
    // self_mined_fraction is honestly null (reward pk not at the API layer).
    assert!(body["self_mined_fraction_pct"].is_null());
}

#[tokio::test]
async fn diagnostics_tip_health_stuck_when_gap_and_stale() {
    let read = StubRead {
        gap: 5,
        progress_age_ms: 200_000,
        ..StubRead::default()
    };
    let deps = Deps {
        read: Some(read),
        ..Deps::default()
    };
    let (status, body) = get(deps, "/api/v1/diagnostics").await;
    assert_eq!(status, StatusCode::OK);
    let body = &body["tip_health"];
    assert_eq!(body["status"], "stuck");
    assert_eq!(body["gap"], 5);
    assert_eq!(body["stall_threshold_ms"], 120_000);
    // delivery failure rate is honestly null (counters not plumbed here).
    assert!(body["delivery_failure_rate_pct"].is_null());
}

#[tokio::test]
async fn diagnostics_peer_quality_thin_below_outbound_floor() {
    let read = StubRead {
        peers: vec![peer(
            ApiPeerDirection::Outbound,
            ApiPeerState::Active,
            0,
            Some(100),
        )],
        ..StubRead::default()
    };
    let deps = Deps {
        read: Some(read),
        ..Deps::default()
    };
    let (status, body) = get(deps, "/api/v1/diagnostics").await;
    assert_eq!(status, StatusCode::OK);
    let body = &body["peer_quality"];
    assert_eq!(body["summary"]["status"], "thin");
    assert_eq!(body["summary"]["min_outbound_healthy"], false);
    assert!(body["summary"]["banned_count"].is_null());
    assert!(body["worst_peers"].is_array());
}

#[tokio::test]
async fn stats_fees_series_shape() {
    let deps = Deps {
        chain: Some(StubChain {
            slice: true,
            block_txs: true,
            ..StubChain::default()
        }),
        ..Deps::default()
    };
    let (status, body) = get(deps, "/api/v1/stats/fees?from_height=1&limit=2").await;
    assert_eq!(status, StatusCode::OK);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(
        items[0]["height"], 1,
        "the first requested height is included"
    );
    assert_eq!(items[0]["tx_count"], 1);
    assert_eq!(items[0]["total_fee"], "1000000");
    // 1_000_000 / 200 bytes = 5000 nanoERG/byte across all percentiles.
    assert_eq!(items[0]["fee_per_byte_median"], "5000");
    assert!(items[0]["fee_per_byte_p10"].is_string());
    assert!(items[0]["fee_per_byte_p90"].is_string());
    assert!(items[0]["min_fee"].is_string());
}

#[tokio::test]
async fn stats_supply_refuses_contradicting_queries() {
    for (query, expected) in [
        ("step=0", "invalid_params"),
        ("step=2&resolution=day", "invalid_params"),
        ("from_height=9&to_height=3", "invalid_range"),
        ("until=3", "invalid_params"),
    ] {
        let deps = Deps {
            emission: true,
            ..Deps::default()
        };
        let (status, body) = get(deps, &format!("/api/v1/stats/supply?{query}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(reason(&body), expected, "{query}");
    }
}

/// Without a start a series ends at the tip, also when its points are a day
/// apart.
#[tokio::test]
async fn a_series_with_a_resolution_ends_at_the_tip() {
    let tip = 700_000;
    for path in ["difficulty", "fees", "supply"] {
        for (resolution, stride) in [("hour", 30), ("day", 720)] {
            let deps = Deps {
                chain: Some(StubChain {
                    slice: true,
                    block_txs: true,
                    ..Default::default()
                }),
                read: Some(StubRead {
                    self_full: tip,
                    ..Default::default()
                }),
                emission: true,
            };
            let uri = format!("/api/v1/stats/{path}?resolution={resolution}");
            let (status, body) = get(deps, &uri).await;
            assert_eq!(status, StatusCode::OK, "{uri} {body}");
            let items = body["items"].as_array().unwrap();
            let heights: Vec<u64> = items
                .iter()
                .map(|i| i["height"].as_u64().unwrap())
                .collect();
            assert_eq!(heights.last(), Some(&u64::from(tip)), "{uri}");
            assert_eq!(heights.len(), 720, "{uri}");
            assert!(heights.windows(2).all(|w| w[1] - w[0] == stride), "{uri}");
            assert_eq!(body["page"]["has_more"], false, "{uri}");
        }
    }
}

/// Points with a distance between them are looked up one by one, so a page
/// holds fewer of them.
#[tokio::test]
async fn a_sparse_series_has_a_smaller_page() {
    let deps = Deps {
        emission: true,
        ..Default::default()
    };
    let uri = "/api/v1/stats/supply?from_height=1&to_height=400000&step=2&limit=16384";
    let (status, body) = get(deps, uri).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"].as_array().unwrap().len(), 1_024);
    assert_eq!(body["page"]["limit"], 1_024);
    assert_eq!(body["page"]["has_more"], true);
}
