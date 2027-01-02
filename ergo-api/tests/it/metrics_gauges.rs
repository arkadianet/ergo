use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ergo_api::server::{router_with_mempool_and_security, ServerCtx};
use ergo_api::traits::NodeReadState;
use ergo_api::types::{
    ApiBlockReplyCounters, ApiHealth, ApiInfo, ApiMempoolSummary, ApiMempoolTransaction,
    ApiMempoolTransactions, ApiPeer, ApiStatus, ApiSyncGauges, ApiSyncStatus, ApiTip,
};
use ergo_api::NoopNodeAdmin;
use ergo_ser::address::NetworkPrefix;
use tower::ServiceExt;

/// Stub read view: `/metrics` reads only `info`, `status`,
/// `mempool_summary`, and `sync_gauges`.
struct MetricsReadState;

impl NodeReadState for MetricsReadState {
    fn info(&self) -> ApiInfo {
        ApiInfo {
            agent_name: "ergo-rust-test".to_owned(),
            node_name: "metrics-gauge-test".to_owned(),
            network: "mainnet".to_owned(),
            version: "test".to_owned(),
            started_at_unix_ms: 0,
            uptime_seconds: 0,
            target_block_interval_ms: 120_000,
        }
    }
    fn status(&self) -> ApiStatus {
        ApiStatus::default()
    }
    fn sync_gauges(&self) -> ApiSyncGauges {
        ApiSyncGauges {
            block_replies_in: ApiBlockReplyCounters {
                wire_bytes: 51732,
                saved_bytes: 8078,
                compressed: 3,
                plain: 5,
            },
            block_replies_out: ApiBlockReplyCounters {
                wire_bytes: 21236,
                saved_bytes: 3015,
                compressed: 2,
                plain: 1,
            },
            ..Default::default()
        }
    }
    fn tip(&self) -> ApiTip {
        unreachable!()
    }
    fn sync(&self) -> ApiSyncStatus {
        unreachable!()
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
        unreachable!()
    }
    fn mempool_transaction(&self, _tx_id_hex: &str) -> Option<ApiMempoolTransaction> {
        None
    }
    fn health(&self) -> ApiHealth {
        unreachable!()
    }
}

fn app() -> axum::Router {
    let ctx = ServerCtx {
        read: Arc::new(MetricsReadState),
        compat: None,
        submit: None,
        wallet_chain: None,
        indexer: None,
        mempool: Arc::new(ergo_api::NoopMempoolView::new()),
        network: NetworkPrefix::Mainnet,
        chain_params: None,
        mining: None,
        private_queue: None,
        emission: None,
        emission_scripts: None,
        utxo_reads_supported: true,
        local_reverse_proxy: false,
        services: Arc::new(ergo_api::ApiServices::new()),
        script_config: Default::default(),
        block_batch: Default::default(),
    };
    router_with_mempool_and_security(ctx, Some(Arc::new(NoopNodeAdmin)), None)
}

#[tokio::test]
async fn metrics_renders_subsystem_gauge_series() {
    let resp = app()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    // The handler must render zero gauges too. Distinct reply counters
    // catch swapped directions and wrong names.
    let zeros = ApiSyncGauges::default();
    assert_eq!(zeros.dl_late_acceptable, 0);

    for series in [
        "ergo_dl_inflight 0",
        "ergo_dl_peers_inflight 0",
        "ergo_dl_received 0",
        "ergo_dl_late_acceptable 0",
        "ergo_dl_recently_released 0",
        "ergo_orphan_groups 0",
        "ergo_orphan_headers 0",
        "ergo_bans 0",
        "ergo_known_addrs 0",
        "ergo_p2p_block_reply_wire_bytes_total{direction=\"in\"} 51732",
        "ergo_p2p_block_reply_wire_bytes_total{direction=\"out\"} 21236",
        "ergo_p2p_block_reply_saved_bytes_total{direction=\"in\"} 8078",
        "ergo_p2p_block_reply_saved_bytes_total{direction=\"out\"} 3015",
        "ergo_p2p_block_reply_compressed_total{direction=\"in\"} 3",
        "ergo_p2p_block_reply_compressed_total{direction=\"out\"} 2",
        "ergo_p2p_block_reply_plain_total{direction=\"in\"} 5",
        "ergo_p2p_block_reply_plain_total{direction=\"out\"} 1",
        "ergo_solutions_accepted_total 0",
        "ergo_solutions_invalid_pow_total 0",
        "ergo_solutions_stale_parent_total 0",
        "ergo_rss_kb 0",
        // Storage gauges render even when the probes are absent (stub
        // status): absence → 0, documented in each HELP line.
        "ergo_state_db_bytes 0",
        "ergo_index_db_bytes 0",
        "ergo_disk_free_bytes 0",
        "ergo_disk_total_bytes 0",
    ] {
        assert!(
            text.contains(series),
            "/metrics must render `{series}`\n--- body ---\n{text}"
        );
    }
}
