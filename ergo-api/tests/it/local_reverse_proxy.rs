use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use ergo_api::auth::ApiSecurity;
use ergo_api::server::{router_with_mempool_and_security, ServerCtx};
use ergo_api::traits::{NodeReadState, NoopMempoolView};
use ergo_api::types::{
    ApiHealth, ApiInfo, ApiMempoolSummary, ApiMempoolTransaction, ApiMempoolTransactions, ApiPeer,
    ApiStatus, ApiSyncStatus, ApiTip,
};
use ergo_ser::address::NetworkPrefix;
use tower::ServiceExt;

// ----- helpers -----

struct UnusedReadState;

impl NodeReadState for UnusedReadState {
    fn info(&self) -> ApiInfo {
        unreachable!()
    }

    fn status(&self) -> ApiStatus {
        unreachable!()
    }

    fn tip(&self) -> ApiTip {
        unreachable!()
    }

    fn sync(&self) -> ApiSyncStatus {
        unreachable!()
    }

    fn peers(&self) -> Vec<ApiPeer> {
        unreachable!()
    }

    fn mempool_summary(&self) -> ApiMempoolSummary {
        unreachable!()
    }

    fn mempool_transactions(&self) -> ApiMempoolTransactions {
        unreachable!()
    }

    fn mempool_transaction(&self, _tx_id_hex: &str) -> Option<ApiMempoolTransaction> {
        unreachable!()
    }

    fn health(&self) -> ApiHealth {
        unreachable!()
    }
}

fn app(local_reverse_proxy: bool) -> axum::Router {
    let ctx = ServerCtx {
        wallet_chain: None,
        read: Arc::new(UnusedReadState),
        compat: None,
        submit: None,
        indexer: None,
        mempool: Arc::new(NoopMempoolView::new()),
        network: NetworkPrefix::Mainnet,
        chain_params: None,
        mining: Some(Arc::new(ergo_api::NoopNodeMining)),
        private_queue: None,
        emission: None,
        emission_scripts: None,
        utxo_reads_supported: true,
        local_reverse_proxy,
        services: Arc::new(ergo_api::ApiServices::new()),
        script_config: Default::default(),
        block_batch: Default::default(),
    };
    let security = Arc::new(
        ApiSecurity::new(
            "324dcf027dd4a30a932c441f365a25e86b173defa4b8e58948253471b81b72cf".to_string(),
        )
        .expect("valid api key hash"),
    );
    router_with_mempool_and_security(ctx, None, Some(security))
}

fn request(peer: SocketAddr, forwarded_for: &str) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/script/compile")
        .header("content-type", "application/json")
        .header("x-forwarded-for", forwarded_for)
        .body(Body::from("{}"))
        .expect("request");
    request.extensions_mut().insert(ConnectInfo(peer));
    request
}

async fn statuses(app: axum::Router, peer: SocketAddr, forwarded_for: &str) -> Vec<StatusCode> {
    let mut statuses = Vec::new();
    // Compute costs 10 tokens against burst 40: 128 requests exceed the
    // burst by a wide margin even if a loaded test runner permits refill.
    for _ in 0..128 {
        statuses.push(
            app.clone()
                .oneshot(request(peer, forwarded_for))
                .await
                .expect("router response")
                .status(),
        );
    }
    statuses
}

// ----- happy path -----

#[tokio::test]
async fn production_router_local_reverse_proxy_limits_loopback() {
    let peer = SocketAddr::from(([127, 0, 0, 1], 40_000));
    let proxied = statuses(app(true), peer, "203.0.113.7").await;
    assert!(proxied.contains(&StatusCode::TOO_MANY_REQUESTS));

    let direct = statuses(app(false), peer, "203.0.113.7").await;
    assert!(!direct.contains(&StatusCode::TOO_MANY_REQUESTS));
}

#[tokio::test]
async fn compat_routes_share_a_budget_per_client_and_mining_has_none() {
    const REMOTE: [u8; 4] = [203, 0, 113, 7];
    const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
    let count_refused = |ip: [u8; 4],
                         behind_proxy: bool,
                         path: &'static str,
                         key: Option<&'static str>| async move {
        let peer = SocketAddr::from((ip, 40_000));
        let app = app(behind_proxy);
        let mut refused = 0;
        // The burst is 1,000 tokens; this leaves room for refill on a slow runner.
        for _ in 0..4_000 {
            let mut request = Request::builder().uri(path).body(Body::empty()).unwrap();
            request.extensions_mut().insert(ConnectInfo(peer));
            if let Some(key) = key {
                request
                    .headers_mut()
                    .insert("api_key", key.parse().unwrap());
            }
            let status = app.clone().oneshot(request).await.unwrap().status();
            refused += usize::from(status == StatusCode::TOO_MANY_REQUESTS);
        }
        refused
    };
    let seed = "/utils/seed";
    assert!(count_refused(REMOTE, false, seed, None).await > 0);
    assert_eq!(count_refused(REMOTE, false, seed, Some("hello")).await, 0);
    let mining = "/mining/rewardAddress";
    assert_eq!(count_refused(REMOTE, false, mining, None).await, 0);
    // The clients of a local proxy cannot be told apart, so they are not
    // charged as one.
    for behind_proxy in [false, true] {
        assert_eq!(count_refused(LOOPBACK, behind_proxy, seed, None).await, 0);
    }
}

// ----- error paths -----

/// Every read of `UnusedReadState` panics.
#[tokio::test]
async fn handler_panic_answers_500_without_its_message() {
    for (path, v1) in [("/api/v1/node/sync", true), ("/metrics", false)] {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        let response = app(false).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        if v1 {
            assert_eq!(body["error"]["reason"], "internal_error");
        } else {
            assert_eq!(body["reason"], "internal-error");
        }
        assert!(!body.to_string().contains("unreachable"), "{body}");
    }
}

#[tokio::test]
async fn production_router_remote_peer_spoofing_loopback_is_rate_limited() {
    let peer = SocketAddr::from(([203, 0, 113, 7], 40_000));
    for local_reverse_proxy in [false, true] {
        let responses = statuses(app(local_reverse_proxy), peer, "127.0.0.1").await;
        assert!(responses.contains(&StatusCode::TOO_MANY_REQUESTS));
    }
}
