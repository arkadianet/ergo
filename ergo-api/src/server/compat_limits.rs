//! Per-client budget and read lanes of the Scala-compatible routes.
//!
//! Every request pays for its route class, and a read that returns many rows
//! pays for the rows it asks for. The budget is separate from the one of
//! `/api/v1`, so traffic here cannot use up the calls of a wallet daemon.
//! Loopback clients are exempt under the same rule as there, and so is a
//! request that carries a configured API credential. `/mining/*` and the other
//! key-gated routes do not pass through here.
//!
//! Reads whose cost grows with the request, and every other indexer lookup,
//! run in a bounded pool of blocking threads instead of on the async workers.

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, MatchedPath, Query, RawPathParams, Request, State};
use axum::http::{header::RETRY_AFTER, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, RequestExt};

use super::route_registry::FamilyRouter;
use crate::auth::ApiSecurity;
use crate::v1::{BlockingReads, Governor, ReadLane, RouteClass};

/// Rows covered by one token on top of the route's own weight. A row is about
/// one kilobyte of JSON: a header, a box or a token.
const ROWS_PER_TOKEN: f64 = 64.0;
/// A full block or a resolved transaction weighs this many rows.
const ROWS_PER_BLOCK: u64 = 64;
const ROWS_PER_TX: u64 = 8;
/// The page cap of these routes; larger requests are refused by the handler.
const MAX_ROWS: u64 = 16_384;
/// Shortest encoding of one id in a JSON array: 64 hex digits, two quotes and
/// a comma.
const JSON_ID_BYTES: usize = 67;

#[derive(Clone)]
pub(super) struct CompatLimits {
    pub governor: Arc<Governor>,
    pub reads: BlockingReads,
    pub security: Option<Arc<ApiSecurity>>,
    /// Height of the best header.
    pub header_tip: Arc<dyn Fn() -> u32 + Send + Sync>,
}

impl CompatLimits {
    /// Put every route already in `router` behind the budget and its lane.
    pub(super) fn apply(&self, router: FamilyRouter) -> FamilyRouter {
        router.route_layer(axum::middleware::from_fn_with_state(self.clone(), limit))
    }

    fn exempt(&self, req: &Request) -> bool {
        self.governor.exempt_loopback(req)
            || self
                .security
                .as_ref()
                .is_some_and(|security| security.request_carries_known_key(req))
    }
}

/// What one request costs and where it runs.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Plan {
    class: RouteClass,
    rows: u64,
    /// Rows per id of a JSON id array in the body.
    rows_per_body_id: u64,
    lane: Option<ReadLane>,
}

/// `header_tip` is called only for a route whose cost depends on it.
fn plan(route: &str, params: &Params, header_tip: impl FnOnce() -> u32) -> Plan {
    use RouteClass::{CheapRead, Compute, HeavyRead};
    let plan = |class, rows, lane| Plan {
        class,
        rows,
        rows_per_body_id: 0,
        lane,
    };
    let scan = |rows| plan(HeavyRead, rows, Some(ReadLane::Scan));
    let by_ids = |rows_per_body_id, lane| Plan {
        rows_per_body_id,
        ..plan(HeavyRead, 0, Some(lane))
    };
    let point = plan(CheapRead, 0, Some(ReadLane::Point));
    match route {
        "/blocks" => scan(params.rows(50)),
        "/blocks/lastHeaders/{count}" => scan(params.number("count").unwrap_or(0).max(0) as u64),
        "/blocks/chainSlice" => {
            let from = params.number("fromHeight").unwrap_or(1).max(0);
            let to = params.number("toHeight").unwrap_or(MAX_ROWS as i64);
            // An upper height without a header reads down from the tip.
            let tip = i64::from(header_tip());
            let top = if (1..=tip).contains(&to) { to } else { tip };
            scan((top.saturating_sub(from).max(0) as u64 + 1).min(MAX_ROWS))
        }
        "/blocks/headerIds" | "/blockchain/block/byHeaderIds" => {
            by_ids(ROWS_PER_BLOCK, ReadLane::Scan)
        }
        "/blockchain/tokens" | "/utxo/withPool/byIds" => by_ids(1, ReadLane::Point),
        // The path to a box and its bytes, both in hex.
        "/utxo/getBoxesBinaryProof" => by_ids(2, ReadLane::Scan),
        "/blocks/{header_id}"
        | "/blocks/{header_id}/transactions"
        | "/blocks/modifier/{modifier_id}" => plan(HeavyRead, 0, Some(ReadLane::Point)),
        "/nipopow/proof/{m}/{k}" | "/nipopow/proof/{m}/{k}/{header_id}" => plan(
            HeavyRead,
            params.number("m").unwrap_or(0).clamp(0, 1_000) as u64 * 50,
            Some(ReadLane::Scan),
        ),
        "/transactions"
        | "/transactions/bytes"
        | "/transactions/check"
        | "/transactions/checkBytes"
        | "/script/p2sAddress"
        | "/script/p2shAddress" => plan(Compute, 0, None),
        "/transactions/unconfirmed" => scan(params.rows(50)),
        "/transactions/unconfirmed/transactionIds"
        | "/transactions/unconfirmed/byTransactionIds"
        | "/transactions/unconfirmed/byErgoTree"
        | "/transactions/unconfirmed/byBoxId"
        | "/transactions/unconfirmed/byTokenId"
        | "/transactions/unconfirmed/byRegisters"
        // Each reads the outputs of the whole pool.
        | "/transactions/unconfirmed/outputs/byErgoTree"
        | "/transactions/unconfirmed/outputs/byTokenId/{token_id}"
        | "/transactions/unconfirmed/outputs/byRegisters" => scan(0),
        "/transactions/getFee" | "/transactions/waitTime" | "/transactions/poolHistogram" => point,
        "/blockchain/block/byHeaderId/{header_id}" => scan(ROWS_PER_BLOCK),
        "/blockchain/indexedHeight" | "/api/v1/indexer/status" => plan(CheapRead, 0, None),
        _ if route.starts_with("/blockchain/storageRent/") => scan(params.rows(100)),
        _ if route.starts_with("/blockchain/transaction/byAddress") => {
            scan(params.rows(5) * ROWS_PER_TX)
        }
        _ if route.starts_with("/blockchain/box/unspent/")
            || route.starts_with("/blockchain/box/byAddress")
            || route.starts_with("/blockchain/box/byErgoTree")
            || route.starts_with("/blockchain/box/byTemplateHash")
            || route.starts_with("/blockchain/box/byTokenId")
            || route.starts_with("/blockchain/") && route.ends_with("/range") =>
        {
            scan(params.rows(5))
        }
        // Lookups in the index, the chain and the state.
        _ if route.starts_with("/blockchain/")
            || route.starts_with("/blocks/")
            || route.starts_with("/utxo/") =>
        {
            point
        }
        _ => plan(CheapRead, 0, None),
    }
}

/// Path and query parameters, decoded as the handlers see them.
#[derive(Default)]
struct Params(Vec<(String, String)>);

impl Params {
    async fn of(req: &mut Request) -> Self {
        let mut params = Vec::new();
        if let Ok(path) = req.extract_parts::<RawPathParams>().await {
            params.extend(path.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        }
        if let Ok(Query(query)) = Query::<Vec<(String, String)>>::try_from_uri(req.uri()) {
            params.extend(query);
        }
        Self(params)
    }

    /// `None` when absent or malformed: the handler answers the latter with an
    /// error, or falls back to its default.
    fn number(&self, name: &str) -> Option<i64> {
        let (_, value) = self.0.iter().find(|(key, _)| key == name)?;
        value.parse().ok()
    }

    fn rows(&self, default: i64) -> u64 {
        let limit = self.number("limit").unwrap_or(default);
        (limit.max(0) as u64).min(MAX_ROWS)
    }
}

async fn limit(State(limits): State<CompatLimits>, mut req: Request, next: Next) -> Response {
    let params = Params::of(&mut req).await;
    let route = req.extensions().get::<MatchedPath>();
    let plan = plan(route.map_or("", MatchedPath::as_str), &params, || {
        (limits.header_tip)()
    });
    let payer = if limits.exempt(&req) {
        None
    } else {
        Some(crate::v1::governor::client_key(&req))
    };
    let charge = |rows: u64| -> Result<(), Box<Response>> {
        let Some(ip) = payer else { return Ok(()) };
        // One request never costs more than a full bucket, so a client that
        // waits is served.
        let cost = limits.governor.class_weight(plan.class) + rows as f64 / ROWS_PER_TOKEN;
        limits
            .governor
            .try_charge(ip, cost.min(limits.governor.burst()))
            .map_err(|retry_after| Box::new(rate_limited(retry_after)))
    };
    // An id array is charged once, when its length is known: charging the
    // call first and the ids later could ask for more than a full bucket.
    let charged_by_body = plan.rows_per_body_id > 0;
    if !charged_by_body {
        if let Err(response) = charge(plan.rows) {
            return *response;
        }
    }
    let Some(lane) = plan.lane else {
        return next.run(req).await;
    };
    // Take the body before a lane slot, so a slow upload does not hold one.
    let (parts, body) = req.into_parts();
    let body = match Bytes::from_request(Request::from_parts(parts.clone(), body), &()).await {
        Ok(body) => body,
        Err(rejection) => return rejection.into_response(),
    };
    if charged_by_body {
        let ids = (body.len() / JSON_ID_BYTES) as u64;
        if let Err(response) = charge(ids * plan.rows_per_body_id) {
            return *response;
        }
    }
    let req = Request::from_parts(parts, Body::from(body));
    let runtime = tokio::runtime::Handle::current();
    let span = tracing::Span::current();
    limits
        .reads
        .try_run(lane, move || {
            // These handlers do not wait for anything once the body is here.
            span.in_scope(|| runtime.block_on(next.run(req)))
        })
        .await
        .unwrap_or_else(|refusal| lane_refusal(&refusal))
}

fn error(status: StatusCode, reason: &str, detail: &str) -> Response {
    (
        status,
        Json(serde_json::json!({
            "error": status.as_u16(),
            "reason": reason,
            "detail": detail,
        })),
    )
        .into_response()
}

fn with_retry_after(mut response: Response, secs: u64) -> Response {
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(secs));
    response
}

fn rate_limited(retry_after: u64) -> Response {
    let detail = format!("per-client request budget used up; retry after {retry_after}s");
    with_retry_after(
        error(StatusCode::TOO_MANY_REQUESTS, "rate-limited", &detail),
        retry_after,
    )
}

/// The pool answers in the `/api/v1` error shape; restate it in the shape of
/// these routes.
fn lane_refusal(refusal: &Response) -> Response {
    match refusal.status() {
        StatusCode::GATEWAY_TIMEOUT => error(
            StatusCode::GATEWAY_TIMEOUT,
            "timeout",
            "the read took too long; request fewer rows",
        ),
        StatusCode::SERVICE_UNAVAILABLE => with_retry_after(
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "overloaded",
                "too many reads are running; retry shortly",
            ),
            1,
        ),
        _ => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "the read could not be completed",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::API_KEY_HEADER;

    fn plan_for(route: &str, params: &[(&str, &str)]) -> Plan {
        let owned = params.iter().map(|(k, v)| (k.to_string(), v.to_string()));
        plan(route, &Params(owned.collect()), || 1_000_000)
    }

    #[test]
    fn large_reads_cost_the_rows_they_ask_for() {
        for (route, params, rows) in [
            ("/blocks/lastHeaders/{count}", vec![("count", "10")], 10),
            ("/blocks/chainSlice", vec![], 16_384),
            (
                "/blocks/chainSlice",
                vec![("fromHeight", "101"), ("toHeight", "200")],
                100,
            ),
            ("/blocks/chainSlice", vec![("toHeight", "-1")], 16_384),
            (
                "/blocks/chainSlice",
                vec![("fromHeight", "0"), ("toHeight", "0")],
                16_384,
            ),
            // Past the tip of 1,000,000 the slice ends at the tip.
            (
                "/blocks/chainSlice",
                vec![("fromHeight", "999991"), ("toHeight", "1000100")],
                10,
            ),
            (
                "/blocks/chainSlice",
                vec![("toHeight", "9223372036854775807")],
                16_384,
            ),
            ("/blocks", vec![("limit", "99999999")], 16_384),
            (
                "/blockchain/box/unspent/byAddress/{address}",
                vec![("address", "9x"), ("offset", "3"), ("limit", "500")],
                500,
            ),
            (
                "/blockchain/transaction/byAddress",
                vec![("limit", "50")],
                400,
            ),
            ("/blockchain/storageRent/eligibleAt/{height}", vec![], 100),
        ] {
            let plan = plan_for(route, &params);
            assert_eq!(plan.rows, rows, "{route} {params:?}");
            assert_eq!(plan.class, RouteClass::HeavyRead, "{route}");
            assert!(matches!(plan.lane, Some(ReadLane::Scan)), "{route}");
        }
    }

    #[test]
    fn scans_of_the_pool_are_no_cheap_reads() {
        for route in [
            "/transactions/unconfirmed/byErgoTree",
            "/transactions/unconfirmed/outputs/byErgoTree",
            "/transactions/unconfirmed/outputs/byTokenId/{token_id}",
            "/transactions/unconfirmed/outputs/byRegisters",
        ] {
            let plan = plan_for(route, &[]);
            assert_eq!(plan.class, RouteClass::HeavyRead, "{route}");
            assert!(matches!(plan.lane, Some(ReadLane::Scan)), "{route}");
        }
        let one = plan_for("/transactions/unconfirmed/outputs/byBoxId/{box_id}", &[]);
        assert_eq!(one.class, RouteClass::CheapRead);
    }

    #[test]
    fn constant_work_reads_are_cheap() {
        for route in ["/info", "/peers/all", "/utils/seed"] {
            let plan = plan_for(route, &[]);
            assert_eq!((plan.class, plan.rows), (RouteClass::CheapRead, 0));
            assert!(plan.lane.is_none(), "{route}");
        }
        // What reads the database does so on a blocking thread, cheap or not.
        for route in [
            "/blocks/at/{height}",
            "/blocks/{header_id}",
            "/blocks/{header_id}/transactions",
            "/blocks/{header_id}/proofFor/{tx_id}",
            "/blocks/modifier/{modifier_id}",
            "/utxo/byId/{box_id}",
            "/transactions/getFee",
        ] {
            let plan = plan_for(route, &[]);
            assert!(matches!(plan.lane, Some(ReadLane::Point)), "{route}");
        }
        let lookup = plan_for("/blockchain/box/byId/{box_id}", &[("box_id", "ab")]);
        assert_eq!(lookup.class, RouteClass::CheapRead);
        assert!(matches!(lookup.lane, Some(ReadLane::Point)));
    }

    fn limited_app(security: Option<ApiSecurity>) -> axum::Router {
        limited_app_refilling(security, 1e-6)
    }

    fn limited_app_refilling(
        security: Option<ApiSecurity>,
        compat_refill_per_sec: f64,
    ) -> axum::Router {
        use axum::routing::{get, post};
        let limits = CompatLimits {
            governor: Governor::new(
                crate::operator_control::ApiLimits {
                    compat_refill_per_sec,
                    ..Default::default()
                }
                .compat_governor_config(false),
            )
            .unwrap(),
            reads: BlockingReads::for_compat(),
            security: security.map(Arc::new),
            header_tip: Arc::new(|| 1_000_000),
        };
        let thread = || format!("{:?}", std::thread::current().id());
        let router = axum::Router::new()
            .route("/blocks/chainSlice", get(move || async move { thread() }))
            .route("/info", get(move || async move { thread() }))
            .route(
                "/blocks/lastHeaders/{count}",
                get(
                    |axum::extract::Path(count): axum::extract::Path<u32>| async move {
                        count.to_string()
                    },
                ),
            )
            .route(
                "/blockchain/block/byHeaderIds",
                post(|ids: Json<Vec<String>>| async move { ids.len().to_string() }),
            );
        let routes =
            FamilyRouter::new(crate::api_family::ApiFamily::Scala).merge_documented(router, []);
        limits.apply(routes).into_parts().1
    }

    async fn call(app: &axum::Router, peer: [u8; 4], request: Request) -> Response {
        use tower::ServiceExt;
        let mut request = request;
        let peer = std::net::SocketAddr::from((peer, 4_000));
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
        app.clone().oneshot(request).await.unwrap()
    }

    fn get_request(uri: &str) -> Request {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    async fn text(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    const REMOTE: [u8; 4] = [203, 0, 113, 7];
    const LOCAL: [u8; 4] = [127, 0, 0, 1];

    #[tokio::test]
    async fn remote_client_pays_per_row_and_is_told_when_to_retry() {
        let app = limited_app(None);
        // 1,000 tokens admit three slices of 4 + 16,384 / 64 tokens.
        for _ in 0..3 {
            let response = call(&app, REMOTE, get_request("/blocks/chainSlice")).await;
            assert_eq!(response.status(), StatusCode::OK);
        }
        let refused = call(&app, REMOTE, get_request("/blocks/chainSlice")).await;
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(refused.headers().contains_key(RETRY_AFTER));
        let body: serde_json::Value = serde_json::from_str(&text(refused).await).unwrap();
        assert_eq!(body["error"], 429);
        assert_eq!(body["reason"], "rate-limited");
        // What is left still buys small reads, and another client is unaffected.
        let small = call(&app, REMOTE, get_request("/info")).await;
        assert_eq!(small.status(), StatusCode::OK);
        let other = call(&app, [203, 0, 113, 8], get_request("/blocks/chainSlice")).await;
        assert_eq!(other.status(), StatusCode::OK);
        for _ in 0..20 {
            let local = call(&app, LOCAL, get_request("/blocks/chainSlice")).await;
            assert_eq!(local.status(), StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn percent_encoding_does_not_hide_the_rows() {
        for uri in [
            "/blocks/lastHeaders/1638%34",
            "/blocks/chainSlice?%66romHeight=1&%74oHeight=1638%34",
        ] {
            let app = limited_app(None);
            for _ in 0..3 {
                let response = call(&app, REMOTE, get_request(uri)).await;
                assert_eq!(response.status(), StatusCode::OK, "{uri}");
            }
            let refused = call(&app, REMOTE, get_request(uri)).await;
            assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS, "{uri}");
        }
    }

    #[tokio::test]
    async fn configured_credential_is_not_charged_but_a_wrong_one_is() {
        let security = ApiSecurity::new(ApiSecurity::hash_key(b"master")).unwrap();
        let app = limited_app(Some(security));
        let with_key = |key: &str| {
            let mut request = get_request("/blocks/chainSlice");
            request
                .headers_mut()
                .insert(API_KEY_HEADER, key.parse().unwrap());
            request
        };
        for _ in 0..10 {
            let response = call(&app, REMOTE, with_key("master")).await;
            assert_eq!(response.status(), StatusCode::OK);
        }
        let mut statuses = Vec::new();
        for _ in 0..4 {
            statuses.push(call(&app, REMOTE, with_key("wrong")).await.status());
        }
        assert_eq!(statuses[3], StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn ids_in_a_body_are_charged_and_the_body_reaches_the_handler() {
        let app = limited_app(None);
        let ids: Vec<String> = (0..600).map(|n| format!("{n:064x}")).collect();
        let post = || {
            Request::post("/blockchain/block/byHeaderIds")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&ids).unwrap()))
                .unwrap()
        };
        // Each block costs one token on top of the call's four.
        let first = call(&app, REMOTE, post()).await;
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(text(first).await, "600");
        let second = call(&app, REMOTE, post()).await;
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn a_box_proof_costs_by_the_ids_it_proves() {
        let plan = plan_for("/utxo/getBoxesBinaryProof", &[]);
        assert_eq!(plan.class, RouteClass::HeavyRead);
        assert_eq!(plan.rows_per_body_id, 2);
        assert!(matches!(plan.lane, Some(ReadLane::Scan)));
    }

    #[tokio::test]
    async fn a_full_size_block_batch_fits_a_full_bucket() {
        let max = crate::batch_ids::DEFAULT_MAX_BLOCKS_PER_REQUEST;
        let post = |ids: usize| {
            let ids: Vec<String> = (0..ids).map(|n| format!("{n:064x}")).collect();
            Request::post("/blockchain/block/byHeaderIds")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&ids).unwrap()))
                .unwrap()
        };
        let app = limited_app(None);
        // Also a batch above the bucket size, for operators who raise the cap.
        for (peer, ids) in [([203, 0, 113, 9], max), ([203, 0, 113, 10], 3 * max)] {
            let response = call(&app, peer, post(ids)).await;
            assert_eq!(response.status(), StatusCode::OK, "{ids} ids");
        }

        // A refused batch is served after the time the refusal names.
        let app = limited_app_refilling(None, 1_000.0);
        let first = call(&app, REMOTE, post(max)).await;
        assert_eq!(first.status(), StatusCode::OK);
        let refused = call(&app, REMOTE, post(max)).await;
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        let wait: u64 = refused.headers()[RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        let retried = call(&app, REMOTE, post(max)).await;
        assert_eq!(retried.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn large_reads_leave_the_async_workers() {
        let app = limited_app(None);
        // This runtime has one worker: the thread of the test.
        let worker = format!("{:?}", std::thread::current().id());
        let info = call(&app, LOCAL, get_request("/info")).await;
        assert_eq!(text(info).await, worker);
        let slice = call(&app, LOCAL, get_request("/blocks/chainSlice")).await;
        assert_ne!(text(slice).await, worker);
    }

    #[tokio::test]
    async fn closed_pool_answers_in_the_shape_of_these_routes() {
        let limits = CompatLimits {
            governor: Governor::new(Default::default()).unwrap(),
            reads: BlockingReads::for_compat(),
            security: None,
            header_tip: Arc::new(|| 1_000_000),
        };
        limits.reads.close();
        let router = axum::Router::new().route(
            "/blocks/chainSlice",
            axum::routing::get(|| async { "unreachable" }),
        );
        let routes =
            FamilyRouter::new(crate::api_family::ApiFamily::Scala).merge_documented(router, []);
        let app = limits.apply(routes).into_parts().1;
        let response = call(&app, LOCAL, get_request("/blocks/chainSlice")).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: serde_json::Value = serde_json::from_str(&text(response).await).unwrap();
        assert_eq!(body["error"], 503);
    }
}
