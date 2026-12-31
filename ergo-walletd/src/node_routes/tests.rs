use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::to_bytes;
use axum::response::Redirect;
use axum::routing::{any, get as on_get};
use serde_json::Value;
use tower::ServiceExt;

use super::*;

const NODE_OPERATIONS: &str =
    include_str!("../../../ergo-api/tests/fixtures/api_family_scala_operations.txt");

/// Operations of the node that a client has to send to the node itself.
const REFUSED: [&str; 9] = [
    // Mining belongs to whoever runs the node and has its credential.
    "get /mining/candidate",
    "post /mining/candidateWithTxs",
    "post /mining/candidateWithTxsAndPk",
    "get /mining/rewardAddress",
    "get /mining/rewardPublicKey",
    "post /mining/solution",
    // These control the node.
    "post /node/shutdown",
    "post /peers/connect",
    // No application sends blocks, and one takes long to check.
    "post /blocks",
];

async fn serve(router: Router) -> Url {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Url::parse(&format!("http://{address}/")).unwrap()
}

fn daemon_with(node: &Url, limits: Limits) -> Router {
    let own = Router::new()
        .route("/wallet/status", on_get(|| async { "own" }))
        .route("/transactions/{id}", on_get(|| async { "own" }))
        .fallback(|| async { (StatusCode::NOT_FOUND, "own") });
    NodeRoutes::new(node.clone(), None, limits)
        .unwrap()
        .in_front_of(own)
}

fn daemon(node: &Url) -> Router {
    daemon_with(node, Limits::default())
}

fn quick() -> Limits {
    Limits {
        parallel: 1,
        slot_wait: Duration::from_millis(50),
        total: Duration::from_millis(400),
        ..Default::default()
    }
}

fn request(method: Method, uri: &str, body: Body) -> Request {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:3033")
        .body(body)
        .unwrap()
}

async fn ask(daemon: &Router, request: Request) -> Response {
    daemon.clone().oneshot(request).await.unwrap()
}

async fn text(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn assert_refused(response: Response, refusal: Refusal) {
    assert_eq!(response.status(), refusal.status);
    let body: Value = serde_json::from_str(&text(response).await).unwrap();
    assert_eq!(body["error"], refusal.status.as_u16());
    assert_eq!(body["reason"], refusal.reason);
    assert_eq!(body["detail"], refusal.detail);
}

/// A body whose length nobody knows beforehand.
fn unmeasured(pieces: Vec<Vec<u8>>) -> Body {
    let (send, receive) = mpsc::channel(pieces.len() + 1);
    for piece in pieces {
        send.try_send(Piece::Data(piece.into())).ok().unwrap();
    }
    send.try_send(Piece::End).ok().unwrap();
    Body::new(Answer {
        pieces: receive,
        left: None,
        complete: false,
    })
}

fn with_values(template: &str) -> String {
    let segments = template.split('/').map(|segment| {
        if segment.starts_with('{') {
            "1a"
        } else {
            segment
        }
    });
    segments.collect::<Vec<_>>().join("/")
}

#[test]
fn every_scala_operation_of_the_node_is_decided() {
    let listed: BTreeSet<String> = PASSED_ON
        .iter()
        .map(|route| format!("{} {}", route.method.as_str().to_lowercase(), route.path))
        .collect();
    assert_eq!(
        listed.len(),
        PASSED_ON.len(),
        "an operation is listed twice"
    );
    let mut undecided = Vec::new();
    for operation in NODE_OPERATIONS.lines() {
        let (method, template) = operation.split_once(' ').unwrap();
        let method: Method = method.to_uppercase().parse().unwrap();
        let path = with_values(template);
        let refused = REFUSED.contains(&operation);
        assert_eq!(
            find(&method, &path).is_some(),
            listed.contains(operation),
            "{operation}"
        );
        if [listed.contains(operation), refused, is_own(&path)] == [false; 3] {
            undecided.push(operation);
        }
        assert!(!(refused && listed.contains(operation)), "{operation}");
    }
    assert!(
        undecided.is_empty(),
        "list these in PASSED_ON or REFUSED: {undecided:?}"
    );
    let known: BTreeSet<_> = NODE_OPERATIONS.lines().collect();
    for operation in listed.iter().map(String::as_str).chain(REFUSED) {
        assert!(known.contains(operation), "the node has no {operation}");
    }
}

#[test]
fn the_daemon_keeps_its_own_routes() {
    let wallet = include_str!("../../tests/fixtures/wallet_operations.txt")
        .lines()
        .map(|operation| operation.split_once(' ').unwrap());
    let reads = crate::api::READ_ROUTE_INVENTORY
        .iter()
        .map(|path| ("get", *path));
    let lifecycle = crate::lifecycle_api::LIFECYCLE_ROUTE_INVENTORY
        .iter()
        .copied();
    // What the wallet page loads.
    let page = include_str!("../full_api/ui/index.html")
        .split(['"', '\''])
        .filter(|text| text.starts_with('/') && text.len() > 1)
        .map(|path| ("get", path));
    assert!(page.clone().count() >= 3);
    let others = [("get", "/"), ("get", "/wallet/"), ("get", "/fonts/a.woff2")];
    for (method, template) in wallet
        .chain(reads)
        .chain(lifecycle)
        .chain(page)
        .chain(others)
    {
        let path = with_values(template);
        let method: Method = method.to_uppercase().parse().unwrap();
        assert!(is_own(&path), "{method} {path}");
        assert!(find(&method, &path).is_none(), "{method} {path}");
    }
}

#[tokio::test]
async fn an_answer_arrives_as_the_node_gave_it() {
    let node = serve(Router::new().fallback(|request: Request| async move {
        let line = format!("{} {}", request.method(), request.uri());
        let body = to_bytes(request.into_body(), usize::MAX).await.unwrap();
        (
            StatusCode::IM_A_TEAPOT,
            [(header::CONTENT_TYPE, "text/x-node")],
            format!("{line} {}", String::from_utf8_lossy(&body)),
        )
    }))
    .await;
    let response = ask(
        &daemon(&node),
        request(
            Method::GET,
            "/blocks/chainSlice?fromHeight=1&toHeight=%32",
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::IM_A_TEAPOT);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "text/x-node");
    let line = "GET /blocks/chainSlice?fromHeight=1&toHeight=%32 ";
    assert_eq!(text(response).await, line);

    // Below a node_url with a path of its own.
    let below = daemon(&node.join("ergo").unwrap());
    let response = ask(
        &below,
        request(
            Method::POST,
            "/transactions",
            unmeasured(vec![b"{}".into()]),
        ),
    )
    .await;
    assert_eq!(text(response).await, "POST /ergo/transactions {}");
}

#[tokio::test]
async fn credentials_stay_at_the_daemon_and_cookies_at_the_node() {
    let node = serve(Router::new().fallback(|headers: HeaderMap| async move {
        let names: BTreeSet<_> = headers.keys().map(|name| name.to_string()).collect();
        let answer = [
            ("set-cookie", "a=b"),
            ("access-control-allow-origin", "*"),
            ("x-node", "1"),
            ("content-type", "text/html"),
            ("retry-after", "7"),
        ];
        (answer, names.into_iter().collect::<Vec<_>>().join(" "))
    }))
    .await;
    let mut request = request(Method::POST, "/transactions/check", Body::from("{}"));
    for name in [
        "api_key",
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "x-forwarded-for",
        "x-http-method-override",
        "referer",
        "user-agent",
        "te",
        "accept",
        "content-type",
    ] {
        request
            .headers_mut()
            .insert(name, HeaderValue::from_static("secret"));
    }
    let response = ask(&daemon(&node), request).await;
    let names: BTreeSet<_> = response.headers().keys().map(HeaderName::as_str).collect();
    let expected = BTreeSet::from([
        "content-security-policy",
        "content-type",
        "cross-origin-resource-policy",
        "retry-after",
        "x-content-type-options",
    ]);
    assert_eq!(names, expected);
    // The answer shares its origin with the wallet page.
    let policy = &response.headers()[header::CONTENT_SECURITY_POLICY];
    assert!(policy.to_str().unwrap().contains("sandbox"));
    assert_eq!(
        text(response).await,
        "accept content-length content-type host"
    );
}

#[tokio::test]
async fn only_listed_operations_in_plain_form_reach_the_node() {
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    let node = serve(Router::new().fallback(move || {
        count.fetch_add(1, Ordering::SeqCst);
        async { "node" }
    }))
    .await;
    let daemon = daemon(&node);
    for operation in REFUSED.into_iter().chain([
        "get /node/shutdown",
        "post /info",
        "delete /blocks/1a",
        "options /info",
        "head /info",
        "get /transactions/unconfirmed/1a",
        "get /swagger",
        "get /api-docs/openapi.yaml",
        "get /panel",
        "get /dashboard",
        "get /api/v2/info",
        "get /infox",
        "get /info/1",
        "get /walletx",
        "connect /info",
    ]) {
        let (method, path) = operation.split_once(' ').unwrap();
        let method: Method = method.to_uppercase().parse().unwrap();
        let response = ask(&daemon, request(method.clone(), path, Body::empty())).await;
        if method == Method::HEAD {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        } else {
            assert_refused(response, Refusal::NOT_PASSED_ON).await;
        }
    }
    for path in [
        "//info",
        "/info/",
        "/info//",
        "/./info",
        "/info/.",
        "/blocks/../mining/candidate",
        "/blocks/%2e%2e/mining/candidate",
        "/blocks/..%2fmining%2fcandidate",
        "/blocks%2Fat%2F1",
        "/%69nfo",
        "/blocks/1a%00",
        "/blocks/1a;x=1",
        "/blocks/at/1@evil.example",
        "/blocks/a:b",
        "/blocks/a\\b",
        "//evil.example/info",
        "http://evil.example/info",
        "http://127.0.0.1:3033/info",
    ] {
        let Ok(uri) = path.parse::<Uri>() else {
            assert_eq!(path, "/blocks/a\\b", "refused by the HTTP library");
            continue;
        };
        let mut request = request(Method::GET, "/", Body::empty());
        *request.uri_mut() = uri;
        assert_refused(ask(&daemon, request).await, Refusal::BAD_PATH).await;
    }
    // What starts as the daemon's own stays there.
    for path in [
        "/wallet/../info",
        "/wallet/%2e%2e/info",
        "/scan/..%2finfo",
        "/api/v1/node/info",
        "/api/v1/../../info",
        "/js/../info",
    ] {
        let response = ask(&daemon, request(Method::GET, path, Body::empty())).await;
        assert_eq!(text(response).await, "own", "{path}");
    }
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    for path in ["/info", "/transactions/getFee?waitTime=1&txSize=100"] {
        let response = ask(&daemon, request(Method::GET, path, Body::empty())).await;
        assert_eq!(text(response).await, "node", "{path}");
    }
    assert_eq!(seen.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn pages_of_other_sites_are_refused() {
    let node = serve(Router::new().fallback(|| async { "node" })).await;
    let daemon = daemon(&node);
    for (name, value, allowed) in [
        ("origin", "http://127.0.0.1:3033", true),
        ("origin", "https://127.0.0.1:3033", true),
        ("origin", "http://127.0.0.1:8080", false),
        ("origin", "http://evil.example", false),
        ("origin", "null", false),
        ("sec-fetch-site", "same-origin", true),
        ("sec-fetch-site", "none", true),
        ("sec-fetch-site", "same-site", false),
        ("sec-fetch-site", "cross-site", false),
    ] {
        let mut request = request(Method::POST, "/transactions", Body::from("{}"));
        request
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
        let response = ask(&daemon, request).await;
        if allowed {
            assert_eq!(text(response).await, "node", "{name}: {value}");
        } else {
            assert_refused(response, Refusal::ANOTHER_SITE).await;
        }
    }
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    let elsewhere = serve(Router::new().fallback(move || {
        count.fetch_add(1, Ordering::SeqCst);
        async { "elsewhere" }
    }))
    .await;
    let node = serve(
        Router::new().fallback(move || async move { Redirect::temporary(elsewhere.as_str()) }),
    )
    .await;
    let response = ask(&daemon(&node), request(Method::GET, "/info", Body::empty())).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(!response.headers().contains_key(header::LOCATION));
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_request_body_is_cut_off_at_the_limit() {
    let node = serve(
        Router::new()
            .fallback(|body: Bytes| async move { body.len().to_string() })
            .layer(axum::extract::DefaultBodyLimit::disable()),
    )
    .await;
    let daemon = daemon(&node);
    for (path, limit) in [("/transactions", LARGE), ("/utils/address", ORDINARY)] {
        let measured = |size| Body::from(vec![b'x'; size]);
        let chunked =
            |size: usize| unmeasured(vec![vec![b'x'; size / 2], vec![b'x'; size.div_ceil(2)]]);
        for body in [measured(limit), chunked(limit)] {
            let response = ask(&daemon, request(Method::POST, path, body)).await;
            assert_eq!(text(response).await, limit.to_string());
        }
        for body in [measured(limit + 1), chunked(limit + 1)] {
            let response = ask(&daemon, request(Method::POST, path, body)).await;
            assert_refused(response, Refusal::body_too_large(limit)).await;
        }
    }
}

#[tokio::test]
async fn an_answer_is_limited_in_size() {
    let node = serve(
        Router::new()
            .route("/info", on_get(|| async { "x".repeat(1001) }))
            .route("/blocks", on_get(|| async { "x".repeat(1000) }))
            .route(
                "/utxo/genesis",
                on_get(|| async { unmeasured(vec![vec![b'x'; 900], vec![b'x'; 101]]) }),
            ),
    )
    .await;
    let limits = Limits {
        answer_bytes: 1000,
        ..Default::default()
    };
    let daemon = daemon_with(&node, limits);
    let read = |path| ask(&daemon, request(Method::GET, path, Body::empty()));
    assert_refused(read("/info").await, Refusal::ANSWER_TOO_LARGE).await;
    assert_eq!(text(read("/blocks").await).await.len(), 1000);
    // Its length shows only on the way: the client must not take it for whole.
    let cut = read("/utxo/genesis").await;
    assert_eq!(cut.status(), StatusCode::OK);
    assert!(to_bytes(cut.into_body(), usize::MAX).await.is_err());
}

#[tokio::test]
async fn slow_requests_end_and_never_hold_up_the_wallet() {
    let node = serve(
        Router::new()
            .route("/info", on_get(std::future::pending::<&str>))
            .route("/blocks", on_get(|| async { "x".repeat(4 * 1024 * 1024) }))
            .route("/utxo/genesis", on_get(|| async { "node" })),
    )
    .await;
    let daemon = daemon_with(&node, quick());
    let read = |path| ask(&daemon, request(Method::GET, path, Body::empty()));

    // The one slot is taken by a node that never answers.
    let started = Instant::now();
    let silent = read("/info");
    let others = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(text(read("/wallet/status").await).await, "own");
        let busy = read("/utxo/genesis").await;
        assert_eq!(busy.headers()[header::RETRY_AFTER], "1");
        assert_refused(busy, Refusal::BUSY).await;
        assert!(started.elapsed() < quick().total);
    };
    let (silent, ()) = tokio::join!(silent, others);
    assert_refused(silent, Refusal::TOO_SLOW).await;
    assert_eq!(text(read("/utxo/genesis").await).await, "node");

    // And by a client that does not read its answer.
    let unread = read("/blocks").await;
    assert_refused(read("/utxo/genesis").await, Refusal::BUSY).await;
    tokio::time::sleep(quick().total).await;
    assert_eq!(text(read("/utxo/genesis").await).await, "node");
    assert!(to_bytes(unread.into_body(), usize::MAX).await.is_err());

    // A client that goes away frees the slot at once.
    drop(read("/blocks").await);
    assert_eq!(text(read("/utxo/genesis").await).await, "node");
}

#[tokio::test]
async fn a_node_that_is_down_is_a_503() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let node = Url::parse(&format!("http://{}", closed.local_addr().unwrap())).unwrap();
    drop(closed);
    let daemon = daemon(&node);
    let read = |path| ask(&daemon, request(Method::GET, path, Body::empty()));
    assert_refused(read("/info").await, Refusal::UNREACHABLE).await;
    assert_eq!(text(read("/wallet/status").await).await, "own");

    // One that hangs up without an answer may still have the transaction.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move {
        loop {
            drop(listener.accept().await);
        }
    });
    let daemon = daemon_with(&node, quick());
    let send = request(Method::POST, "/transactions", Body::from("{}"));
    assert_refused(ask(&daemon, send).await, Refusal::NO_ANSWER).await;
}

#[tokio::test]
async fn a_head_answer_has_a_status_and_no_body() {
    let node = serve(Router::new().route(
        "/transactions/unconfirmed/{id}",
        any(|| async { StatusCode::NOT_FOUND }),
    ))
    .await;
    let response = ask(
        &daemon(&node),
        request(Method::HEAD, "/transactions/unconfirmed/1a", Body::empty()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(text(response).await, "");
}
