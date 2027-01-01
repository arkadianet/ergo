//! `POST /utxo/getBoxesBinaryProof` and `POST /api/v1/boxes/proofs`.

use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Request, StatusCode};
use ergo_api::batch_ids::MAX_BOX_PROOF_IDS;
use ergo_api::compat::traits::BoxProof;
use ergo_api::compat::types::ScalaInfo;
use ergo_api::compat::{ChainReadError, NodeChainQuery};
use ergo_rest_json::types::ScalaFullBlock;
use ergo_ser::address::NetworkPrefix;
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::blocks_at_parity::StubCompat;
use crate::openapi_native_runtime_mount::read;

const SCALA: &str = "/utxo/getBoxesBinaryProof";
const NATIVE: &str = "/api/v1/boxes/proofs";
const HEADER: &str = "x-ergo-header-id";

/// Boxes with an even first byte are there. Notes the ids it is asked for.
#[derive(Default)]
struct Chain {
    asked: Mutex<Vec<[u8; 32]>>,
    answer: Option<Result<Option<BoxProof>, ChainReadError>>,
}

impl NodeChainQuery for Chain {
    fn info(&self) -> ScalaInfo {
        StubCompat.info()
    }
    fn header_ids_at_height(&self, _height: u32) -> Vec<String> {
        Vec::new()
    }
    fn full_block_by_id(&self, _header_id_hex: &str) -> Option<ScalaFullBlock> {
        None
    }
    fn prove_boxes(&self, box_ids: &[[u8; 32]]) -> Result<Option<BoxProof>, ChainReadError> {
        *self.asked.lock().unwrap() = box_ids.to_vec();
        self.answer.clone().unwrap_or_else(|| {
            Ok(Some(BoxProof {
                header_id: [0xab; 32],
                height: 7,
                state_root: [0xcd; 33],
                proof: vec![3, 0, 0xff, 4],
                present: box_ids.iter().map(|id| id[0] % 2 == 0).collect(),
            }))
        })
    }
}

async fn post(chain: Arc<Chain>, path: &str, body: &str) -> (StatusCode, HeaderMap, Value) {
    let app = ergo_api::server::router(read(), Some(chain), None, None, NetworkPrefix::Mainnet);
    let request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, 1 << 20).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (parts.status, parts.headers, value)
}

fn hex_id(byte: u8) -> String {
    hex::encode([byte; 32])
}

#[tokio::test]
async fn get_boxes_binary_proof_is_public_with_a_configured_api_key() {
    let chain = Arc::new(Chain::default());
    let mut ctx = crate::openapi_native_runtime_mount::ctx(None);
    ctx.compat = Some(chain.clone());
    let app = ergo_api::server::router_with_mempool_and_security(
        ctx,
        None,
        Some(crate::auth::security()),
    );
    // Check the same router enforces the key on a protected route.
    let protected = Request::get("/wallet/status").body(Body::empty()).unwrap();
    let denied = app.clone().oneshot(protected).await.unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let request = Request::post(SCALA)
        .header("content-type", "application/json")
        .body(Body::from(json!([hex_id(2)]).to_string()))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[HEADER], hex_id(0xab).as_str());
    let proof = to_bytes(response.into_body(), 1024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<String>(&proof).unwrap(),
        "0300ff04"
    );
    assert_eq!(*chain.asked.lock().unwrap(), [[2; 32]]);
}

#[tokio::test]
async fn the_scala_answer_is_the_proof_and_a_header_names_the_block() {
    let chain = Arc::new(Chain::default());
    let ids = json!([hex_id(3), hex_id(2).to_uppercase(), hex_id(3)]).to_string();
    let (status, headers, body) = post(chain.clone(), SCALA, &ids).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "0300ff04");
    assert_eq!(headers[HEADER], hex_id(0xab).as_str());
    // In the order of the request, and repeated ids stay.
    assert_eq!(*chain.asked.lock().unwrap(), [[3; 32], [2; 32], [3; 32]]);

    let (status, _, body) = post(chain, SCALA, "[]").await;
    assert_eq!((status, body), (StatusCode::OK, json!("0300ff04")));
}

#[tokio::test]
async fn the_native_answer_names_the_state_and_each_box() {
    let chain = Arc::new(Chain::default());
    let ids = json!({ "box_ids": [hex_id(3), hex_id(2), hex_id(3)] }).to_string();
    let (status, _, body) = post(chain, NATIVE, &ids).await;
    assert_eq!(status, StatusCode::OK);
    let expected = json!({
        "header_id": hex_id(0xab),
        "height": 7,
        "state_root": "cd".repeat(33),
        "proof": "0300ff04",
        "boxes": [
            { "box_id": hex_id(3), "present": false },
            { "box_id": hex_id(2), "present": true },
            { "box_id": hex_id(3), "present": false },
        ],
    });
    assert_eq!(body, expected);
}

#[tokio::test]
async fn a_list_that_cannot_be_proved_is_refused() {
    let long = vec![hex_id(2); MAX_BOX_PROOF_IDS + 1];
    let full = &long[1..];
    let mut lists = vec![
        json!([hex_id(2), "ab"]),
        json!([hex_id(2), "zz".repeat(32)]),
        json!(["00".repeat(32)]),
        json!(["ff".repeat(32)]),
        json!([7]),
        json!("text"),
        json!(long),
    ];
    for list in lists.drain(..) {
        let chain = Arc::new(Chain::default());
        let (status, _, body) = post(chain.clone(), SCALA, &list.to_string()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{list}");
        assert_eq!(body["reason"], "bad-request", "{list}");
        let native = json!({ "box_ids": list }).to_string();
        let (status, _, body) = post(chain.clone(), NATIVE, &native).await;
        assert!(status.is_client_error(), "{list}: {status}");
        assert!(body["error"]["reason"].is_string(), "{list}: {body}");
        assert!(chain.asked.lock().unwrap().is_empty(), "{list}");
    }
    let (status, _, _) = post(Arc::default(), SCALA, "[").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = post(Arc::default(), SCALA, &json!(full).to_string()).await;
    assert_eq!(status, StatusCode::OK);
    let native = json!({ "box_ids": full }).to_string();
    assert_eq!(
        post(Arc::default(), NATIVE, &native).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_proof_over_the_read_limit_is_not_a_transient_outage() {
    let chain = Arc::new(Chain {
        answer: Some(Err(ChainReadError::BoxProofReadLimit)),
        ..Default::default()
    });
    let ids = json!([hex_id(1)]);
    for (path, request) in [(SCALA, ids.clone()), (NATIVE, json!({ "box_ids": ids }))] {
        let (status, headers, body) = post(chain.clone(), path, &request.to_string()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!headers.contains_key("retry-after"));
        assert!(!headers.contains_key(HEADER));
        assert!(!body.to_string().contains("retry"));
        if path == SCALA {
            assert_eq!(body["error"], 422);
            assert_eq!(body["reason"], "box-proof-read-limit");
        } else {
            assert_eq!(body["error"]["reason"], "box_proof_read_limit");
        }
    }
}

#[tokio::test]
async fn without_a_readable_state_the_answer_is_503() {
    for answer in [Ok(None), Err(ChainReadError::Unavailable("disk".into()))] {
        let chain = Arc::new(Chain {
            answer: Some(answer),
            ..Default::default()
        });
        let (status, headers, body) = post(chain.clone(), SCALA, "[]").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["reason"], "state-unavailable");
        assert!(!headers.contains_key(HEADER));
        let (status, _, _) = post(chain, NATIVE, r#"{"box_ids":[]}"#).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }
}
