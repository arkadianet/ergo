//! What became of every native address of 0.18: it is still served, or it
//! answers `410` and says where the question is answered now.

use std::collections::BTreeSet;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use ergo_api::server::{native_openapi, openapi_operations, router, RouteOperation};
use ergo_api::v1::retired::{Fate, RETIRED, STILL_SERVED};
use ergo_ser::address::NetworkPrefix;
use tower::ServiceExt;

use crate::openapi_native_runtime_mount::read;

/// `method path` of every documented native operation of 0.18.3.
const BEFORE: &str = include_str!("../fixtures/native_operations_0_18.txt");

fn template(path: &str) -> String {
    path.split('/')
        .map(|part| if part.starts_with('{') { "{}" } else { part })
        .collect::<Vec<_>>()
        .join("/")
}

/// The native operations now, `{name}` segments made equal.
fn served() -> BTreeSet<(String, String)> {
    openapi_operations(&native_openapi().unwrap())
        .into_iter()
        .map(|RouteOperation { path, method }| (template(&path), method))
        .collect()
}

fn retired(method: &str, path: &str) -> Option<Fate> {
    let path = path.strip_prefix("/api/v1").unwrap();
    let entry = |wanted: Option<&str>| {
        RETIRED
            .iter()
            .find(|r| template(r.path) == template(path) && r.method == wanted)
    };
    entry(Some(&method.to_uppercase()))
        .or_else(|| entry(None))
        .map(|r| r.fate)
}

async fn ask(app: &Router, method: &str, path: &str) -> (StatusCode, serde_json::Value) {
    let id = "ab".repeat(32);
    let uri: String = path
        .split('/')
        .map(|part| if part.starts_with('{') { &id } else { part })
        .collect::<Vec<_>>()
        .join("/");
    let request = Request::builder()
        .method(Method::from_bytes(method.to_uppercase().as_bytes()).unwrap())
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

#[tokio::test]
async fn every_former_address_is_served_or_says_where_it_went() {
    let app = router(read(), None, None, None, NetworkPrefix::Mainnet);
    let served = served();
    for line in BEFORE.lines() {
        let (method, path) = line.split_once(' ').unwrap();
        let still = served.contains(&(template(path), method.to_string()));
        let Some(fate) = retired(method, path) else {
            assert!(still, "{line} is neither served nor in the table");
            continue;
        };
        if STILL_SERVED.contains(&path.strip_prefix("/api/v1").unwrap()) {
            assert!(still, "{line} is gone: take it out of STILL_SERVED");
            continue;
        }
        assert!(!still, "{line} is served and in the table");
        let (status, body) = ask(&app, method, path).await;
        assert_eq!(status, StatusCode::GONE, "{line}: {body}");
        let error = &body["error"];
        assert!(!error["detail"].as_str().unwrap().is_empty(), "{line}");
        match fate {
            Fate::Moved(new) => {
                assert_eq!(error["reason"], "moved", "{line}");
                assert_eq!(error["use"], new, "{line}");
            }
            Fate::Removed(why) => {
                assert_eq!(error["reason"], "removed", "{line}");
                assert_eq!(error["detail"], why, "{line}");
                assert!(error.get("use").is_none(), "{line}");
            }
        }
    }
}

#[test]
fn every_table_entry_is_a_former_address_and_names_a_served_one() {
    let before: BTreeSet<_> = BEFORE
        .lines()
        .map(|line| template(line.split_once(' ').unwrap().1))
        .collect();
    let served: BTreeSet<_> = served().into_iter().map(|(path, _)| path).collect();
    for retired in RETIRED {
        let path = format!("/api/v1{}", retired.path);
        assert!(before.contains(&template(&path)), "{path} never existed");
        if let Fate::Moved(new) = retired.fate {
            let new = new.split('?').next().unwrap();
            assert!(
                served.contains(&template(new)),
                "{path} leads to {new}, which is not served"
            );
        }
    }
}

#[test]
fn the_documentation_lists_every_retired_address() {
    let docs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs");
    let page = std::fs::read_to_string(docs.join("native-api.md")).unwrap();
    for retired in RETIRED {
        let method = retired.method.map(|m| format!("{m} ")).unwrap_or_default();
        let now = match retired.fate {
            Fate::Moved(new) => format!("`{}`", new.strip_prefix("/api/v1").unwrap()),
            Fate::Removed(why) => format!("removed: {why}"),
        };
        let row = format!("| `{method}{}` | {now} |", retired.path);
        assert!(page.contains(&row), "docs/native-api.md lacks: {row}");
    }
}
