//! The native addresses are exactly the documented list, and an address that
//! is not on it answers like any unknown one.

use std::collections::BTreeSet;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ergo_api::server::{native_openapi, openapi_operations, router, RouteOperation};
use ergo_ser::address::NetworkPrefix;
use tower::ServiceExt;

use crate::openapi_native_runtime_mount::read;

/// `method path` of every native operation, one per line.
const LIST: &str = include_str!("../fixtures/native_operations.txt");

fn served() -> BTreeSet<String> {
    openapi_operations(&native_openapi().unwrap())
        .into_iter()
        .map(|RouteOperation { path, method }| format!("{method} {path}"))
        .collect()
}

#[test]
fn the_native_addresses_are_exactly_the_list() {
    let listed: BTreeSet<String> = LIST.lines().map(str::to_string).collect();
    let addresses: BTreeSet<&str> = LIST
        .lines()
        .map(|line| line.split_once(' ').unwrap().1)
        .collect();
    assert_eq!(
        addresses.len(),
        87,
        "the list has {} addresses",
        addresses.len()
    );
    assert_eq!(
        served(),
        listed,
        "the served operations differ from the list"
    );
}

#[tokio::test]
async fn an_address_of_0_18_answers_like_any_unknown_one() {
    let app = router(read(), None, None, None, NetworkPrefix::Mainnet);
    for path in [
        "/api/v1/chain/tip",
        "/api/v1/batch",
        "/api/v1/tokens",
        "/api/v1/addresses/9f/boxes",
        "/api/v1/not-an-address",
    ] {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
}
