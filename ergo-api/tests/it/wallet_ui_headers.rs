//! Security-header regression for the dashboard SPA static surface.
//!
//! The dashboard at `/` renders operator data and takes the API key, so the
//! page and its files carry a strict CSP and `Referrer-Policy: no-referrer`.
//! The page itself is not stored (`no-store`, a bfcache mitigation). Its
//! scripts and stylesheets are the same for every reader: a browser keeps them
//! and asks whether they changed. The self-hosted fonts keep their immutable
//! cache. None of this may leak onto the CDN-backed `/swagger*` pages, whose
//! scripts `default-src 'self'` would block.

use std::io::Read;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use ergo_api::server::{router_with_mempool_and_security, ServerCtx};
use ergo_api::traits::{NodeReadState, NoopMempoolView};
use ergo_api::types::{
    ApiHealth, ApiInfo, ApiMempoolSummary, ApiMempoolTransaction, ApiMempoolTransactions, ApiPeer,
    ApiStatus, ApiSyncStatus, ApiTip,
};
use ergo_ser::address::NetworkPrefix;
use tower::ServiceExt;

// ----- helpers -----

const EXPECTED_CSP: &str =
    "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'";

/// `NodeReadState` stub whose methods panic if reached. The routes this
/// test exercises — the static SPA assets (`/`, CSS/JS, font) and
/// `/swagger/native` — never touch the read surface; a call here would be a
/// routing regression we want surfaced loudly.
struct UnusedReadState;

impl NodeReadState for UnusedReadState {
    fn info(&self) -> ApiInfo {
        unreachable!("wallet-ui header test never hits the read surface")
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

fn app() -> axum::Router {
    let ctx = ServerCtx {
        read: Arc::new(UnusedReadState),
        compat: None,
        submit: None,
        wallet_chain: None,
        indexer: None,
        mempool: Arc::new(NoopMempoolView::new()),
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
    // Security gate is irrelevant to these header assertions; `None`
    // keeps the static routes reachable without a key.
    router_with_mempool_and_security(ctx, None, None)
}

fn get(path: &str) -> Request<Body> {
    Request::builder().uri(path).body(Body::empty()).unwrap()
}

fn header_str(resp: &axum::response::Response, name: header::HeaderName) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned())
}

async fn assert_security_headers(path: &str, cache_control: &str) {
    let resp = app().oneshot(get(path)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{path} should serve 200");
    for (name, expected) in [
        (header::CONTENT_SECURITY_POLICY, EXPECTED_CSP),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, cache_control),
    ] {
        assert_eq!(
            header_str(&resp, name.clone()).as_deref(),
            Some(expected),
            "{path} {name}"
        );
    }
}

fn get_with(path: &str, name: header::HeaderName, value: &str) -> Request<Body> {
    Request::builder()
        .uri(path)
        .header(name, value)
        .body(Body::empty())
        .unwrap()
}

// ----- happy path -----

#[tokio::test]
async fn the_page_is_never_stored() {
    for path in ["/", "/index.html"] {
        assert_security_headers(path, "no-store, no-cache, must-revalidate").await;
        let resp = app().oneshot(get(path)).await.unwrap();
        assert_eq!(
            header_str(&resp, header::PRAGMA).as_deref(),
            Some("no-cache")
        );
        assert!(header_str(&resp, header::ETAG).is_none());
    }
}

#[tokio::test]
async fn scripts_and_stylesheets_are_revalidated() {
    for path in [
        "/tokens.css",
        "/js/app.js",
        "/js/activity.js",
        "/js/activity-model.js",
        "/js/explorer.js",
        "/js/chart.js",
    ] {
        assert_security_headers(path, "no-cache").await;
        let resp = app().oneshot(get(path)).await.unwrap();
        let tag = header_str(&resp, header::ETAG).expect("entity tag");

        let same = app()
            .oneshot(get_with(path, header::IF_NONE_MATCH, &tag))
            .await
            .unwrap();
        assert_eq!(same.status(), StatusCode::NOT_MODIFIED, "{path}");
        assert_eq!(header_str(&same, header::ETAG), Some(tag));
        assert_eq!(
            header_str(&same, header::VARY).as_deref(),
            Some("accept-encoding")
        );
        assert_eq!(
            header_str(&same, header::CONTENT_SECURITY_POLICY).as_deref(),
            Some(EXPECTED_CSP)
        );
        assert!(to_bytes(same.into_body(), 1).await.unwrap().is_empty());

        let old = app()
            .oneshot(get_with(path, header::IF_NONE_MATCH, "W/\"0123\""))
            .await
            .unwrap();
        assert_eq!(old.status(), StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn files_are_compressed_only_for_a_client_that_asks() {
    for path in ["/", "/js/overview.js", "/dashboard.css"] {
        let plain = app().oneshot(get(path)).await.unwrap();
        assert!(header_str(&plain, header::CONTENT_ENCODING).is_none());
        assert_eq!(
            header_str(&plain, header::VARY).as_deref(),
            Some("accept-encoding")
        );
        let plain = to_bytes(plain.into_body(), usize::MAX).await.unwrap();

        let packed = app()
            .oneshot(get_with(path, header::ACCEPT_ENCODING, "gzip, deflate"))
            .await
            .unwrap();
        assert_eq!(
            header_str(&packed, header::CONTENT_ENCODING).as_deref(),
            Some("gzip"),
            "{path}"
        );
        let packed = to_bytes(packed.into_body(), usize::MAX).await.unwrap();
        assert!(packed.len() * 2 < plain.len(), "{path}");
        let mut unpacked = Vec::new();
        flate2::read::GzDecoder::new(&packed[..])
            .read_to_end(&mut unpacked)
            .unwrap();
        assert_eq!(unpacked, plain, "{path}");
    }
}

/// Fonts are inert public binaries: they carry the CSP + Referrer-Policy like
/// every SPA asset, but keep the handler's immutable cache — no-store on a
/// 352 KB font would force a refetch on every reload for zero secrecy gain.
async fn assert_font_headers(path: &str) {
    let resp = app().oneshot(get(path)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{path} should serve 200");
    assert_eq!(
        header_str(&resp, header::CONTENT_SECURITY_POLICY).as_deref(),
        Some(EXPECTED_CSP),
        "{path} CSP mismatch"
    );
    assert_eq!(
        header_str(&resp, header::CACHE_CONTROL).as_deref(),
        Some("public, max-age=31536000, immutable"),
        "{path} must keep the immutable font cache"
    );
    assert_eq!(
        header_str(&resp, header::REFERRER_POLICY).as_deref(),
        Some("no-referrer"),
        "{path} Referrer-Policy mismatch"
    );
}

#[tokio::test]
async fn web_font_carries_csp_and_immutable_cache() {
    assert_font_headers("/fonts/jetbrains-mono.woff2").await;
}

#[tokio::test]
async fn inter_font_carries_csp_and_immutable_cache() {
    assert_font_headers("/fonts/inter-variable.woff2").await;
}

// ----- scope isolation -----

#[tokio::test]
async fn swagger_native_does_not_carry_strict_csp() {
    // The native Swagger page loads Swagger-UI from a CDN; the strict
    // `default-src 'self'` CSP must stay off it.
    let resp = app().oneshot(get("/swagger/native")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        header_str(&resp, header::CONTENT_SECURITY_POLICY).is_none(),
        "/swagger/native must not carry the strict Content-Security-Policy header"
    );
}
