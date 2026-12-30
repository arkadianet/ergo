//! How large a request body may be, by route.
//!
//! Handlers read a body whole, and JSON takes more memory than its text. Most
//! routes take an id, an address or a short list; those that take transactions,
//! blocks, scripts or long id lists keep the framework's default. A route with
//! a limit of its own sets it further in.

use axum::extract::{DefaultBodyLimit, Request};
use axum::middleware::Next;
use axum::response::Response;

/// Limit of an ordinary route: 256 KiB.
pub(super) const ORDINARY_BODY_BYTES: usize = 256 * 1024;

/// Limit of the [`LARGE_BODY_ROUTES`]: 2 MiB, axum's default.
pub(super) const LARGE_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Routes, and all below them, that take transactions, blocks, scripts or as
/// many header ids as `[api] max_blocks_per_request` allows.
const LARGE_BODY_ROUTES: [&str; 11] = [
    "/transactions",
    "/blocks",
    "/blockchain/block",
    "/mining",
    "/api/v1/transactions",
    "/api/v1/mempool",
    "/api/v1/chain",
    "/api/v1/mining",
    "/api/v1/script",
    "/api/v1/batch",
    "/api/v1/boxes/decode",
];

/// Reads of the pool, which take an id, a script or a few registers.
const POOL_READS: &str = "/transactions/unconfirmed";

fn is_at_or_below(path: &str, route: &str) -> bool {
    path.strip_prefix(route)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn body_limit(path: &str) -> usize {
    let large = !is_at_or_below(path, POOL_READS)
        && LARGE_BODY_ROUTES
            .iter()
            .any(|route| is_at_or_below(path, route));
    if large {
        LARGE_BODY_BYTES
    } else {
        ORDINARY_BODY_BYTES
    }
}

/// Middleware: apply the limit of the requested route.
pub(super) async fn limit_body(mut request: Request, next: Next) -> Response {
    DefaultBodyLimit::max(body_limit(request.uri().path())).apply(&mut request);
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::routing::post;
    use tower::ServiceExt;

    #[tokio::test]
    async fn a_body_may_be_as_large_as_its_route_allows() {
        let length = || post(|body: String| async move { body.len().to_string() });
        let own = length().layer(DefaultBodyLimit::max(3 * 1024 * 1024));
        let app = axum::Router::new()
            .route("/blockchain/tokens", length())
            .route("/blocks", length())
            .route("/blocks/headerIds", length())
            .route("/transactions/unconfirmed/byErgoTree", length())
            .route("/api/v1/chain/spending-context", own)
            .layer(axum::middleware::from_fn(limit_body));
        for (path, limit) in [
            ("/blockchain/tokens", ORDINARY_BODY_BYTES),
            ("/blocks", LARGE_BODY_BYTES),
            ("/blocks/headerIds", LARGE_BODY_BYTES),
            ("/transactions/unconfirmed/byErgoTree", ORDINARY_BODY_BYTES),
            ("/api/v1/chain/spending-context", 3 * 1024 * 1024),
        ] {
            for (size, expected) in [
                (limit, StatusCode::OK),
                (limit + 1, StatusCode::PAYLOAD_TOO_LARGE),
            ] {
                let request = Request::post(path).body(Body::from(vec![b'x'; size]));
                let response = app.clone().oneshot(request.unwrap()).await.unwrap();
                assert_eq!(response.status(), expected, "{path} {size}");
            }
        }
    }

    #[test]
    fn a_route_is_large_by_whole_segments() {
        for (path, limit) in [
            ("/transactions", LARGE_BODY_BYTES),
            ("/transactions/bytes", LARGE_BODY_BYTES),
            ("/transactionsx", ORDINARY_BODY_BYTES),
            ("/blockchain/block/byHeaderIds", LARGE_BODY_BYTES),
            ("/blockchain/box/unspent/byAddress", ORDINARY_BODY_BYTES),
            ("/api/v1/transactions/submit", LARGE_BODY_BYTES),
            ("/api/v1/boxes/by-ergo-tree", ORDINARY_BODY_BYTES),
            ("/mining/candidateWithTxs", LARGE_BODY_BYTES),
            ("/utxo/withPool/byIds", ORDINARY_BODY_BYTES),
            ("/", ORDINARY_BODY_BYTES),
        ] {
            assert_eq!(body_limit(path), limit, "{path}");
        }
    }
}
