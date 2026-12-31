use std::sync::Mutex;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::body::read_body;
use super::*;
use crate::auth::ApiSecurity;

// ----- helpers -----

const TREE: &str = "0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

/// A block's transactions as `GET /blocks/{id}/transactions` answers them.
fn block() -> Vec<Value> {
    let text = std::fs::read_to_string("../test-vectors/mainnet/block_836113.json").unwrap();
    let block: Value = serde_json::from_str(&text).unwrap();
    block["blockTransactions"]["transactions"]
        .as_array()
        .unwrap()
        .clone()
}

fn small() -> Value {
    json!({
        "inputs": [{"boxId": "01".repeat(32), "spendingProof": {"proofBytes": "aabb", "extension": {}}}],
        "dataInputs": [],
        "outputs": [{
            "value": 1_000_000_000u64,
            "ergoTree": TREE,
            "creationHeight": 100,
            "assets": [{"tokenId": "02".repeat(32), "amount": 7}],
            "additionalRegisters": {"R4": "0500"},
        }],
    })
}

fn read(body: &Value) -> Result<body::ReadBody, String> {
    read_body(&serde_json::to_vec(body).unwrap())
}

fn refusal(change: impl FnOnce(&mut Value)) -> String {
    let mut body = small();
    change(&mut body);
    read(&body).unwrap_err()
}

struct Stub {
    asked: Mutex<Vec<TxCheckRequest>>,
    answer: Result<(), TxCheckError>,
}

impl NodeTxCheck for Stub {
    fn check(&self, request: TxCheckRequest) -> Result<TxCheckReport, TxCheckError> {
        self.asked.lock().unwrap().push(request);
        self.answer.clone().map(|()| TxCheckReport {
            valid: Some(true),
            tx_id: "ab".repeat(32),
            signed: true,
            height: 5,
            size_bytes: 1,
            fee: "0".into(),
            cost: None,
            cost_limit: 9,
            balance: TxCheckBalance {
                complete: true,
                erg: TxCheckErg {
                    input: "1".into(),
                    output: "1".into(),
                },
                tokens: vec![],
            },
            inputs: vec![],
            problems: vec![],
            pool: TxCheckPool {
                accepted: Some(true),
                problems: vec![],
            },
            notes: vec![],
            truncated: false,
        })
    }
}

async fn post_to(
    stub: Option<Arc<Stub>>,
    path: &str,
    body: impl Into<Body>,
) -> (StatusCode, Value) {
    post_with(ScriptConfig::default(), None, stub, path, body).await
}

async fn post_with(
    limits: ScriptConfig,
    key: Option<&str>,
    stub: Option<Arc<Stub>>,
    path: &str,
    body: impl Into<Body>,
) -> (StatusCode, Value) {
    let security = ApiSecurity::new(ApiSecurity::hash_key(b"hello")).unwrap();
    let router = tx_check_router(
        TxCheckState {
            node: stub.map(|stub| stub as Arc<dyn NodeTxCheck>),
            compute: ComputePool::default(),
            limits,
        },
        Governor::new(Default::default()).unwrap(),
        V1AuthConfig::new(Some(Arc::new(security))).into_shared(),
    );
    let mut request = Request::post(path).header("content-type", "application/json");
    if let Some(key) = key {
        request = request.header(crate::auth::API_KEY_HEADER, key);
    }
    let request = request.body(body.into()).unwrap();
    let response = router.oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

fn stub(answer: Result<(), TxCheckError>) -> Arc<Stub> {
    Arc::new(Stub {
        asked: Mutex::default(),
        answer,
    })
}

// ----- access -----

/// The body can bring boxes with scripts of its own, so the setting that closes
/// `script/*` to the public closes this route too.
#[tokio::test]
async fn the_key_of_the_script_routes_is_asked_here_too() {
    let path = "/api/v1/transactions/check";
    let closed = ScriptConfig {
        require_api_key: true,
        ..ScriptConfig::default()
    };
    for (limits, key, expected) in [
        (ScriptConfig::default(), None, StatusCode::OK),
        (closed.clone(), None, StatusCode::UNAUTHORIZED),
        (closed.clone(), Some("wrong"), StatusCode::UNAUTHORIZED),
        (closed, Some("hello"), StatusCode::OK),
    ] {
        let node = stub(Ok(()));
        let (status, body) =
            post_with(limits, key, Some(node.clone()), path, small().to_string()).await;
        assert_eq!(status, expected, "{key:?} {body}");
        assert_eq!(node.asked.lock().unwrap().len() == 1, expected.is_success());
    }
}

// ----- bodies -----

/// The node's own JSON, with ids and sizes, gives the bytes with that id.
#[test]
fn the_json_of_a_block_is_read() {
    let all = block();
    assert!(all.len() > 30);
    for tx in &all {
        let read = read(tx).unwrap();
        let mut reader = ergo_primitives::reader::VlqReader::new(&read.bytes);
        let parsed = ergo_ser::transaction::read_transaction(&mut reader).unwrap();
        let message = ergo_ser::transaction::bytes_to_sign(&parsed).unwrap();
        let id = hex::encode(ergo_primitives::digest::blake2b256(&message).as_bytes());
        assert_eq!(tx["id"], id);
        assert_eq!(read.claimed_id, Some(id));
        assert_eq!(tx["size"], read.bytes.len());
        assert!(read.notes.is_empty(), "{:?}", read.notes);
    }
}

#[test]
fn shapes_of_the_same_transaction() {
    let expected = read(&small()).unwrap().bytes;

    let mut strings = small();
    strings["outputs"][0]["value"] = json!("1000000000");
    strings["outputs"][0]["assets"][0]["amount"] = json!("7");
    strings["outputs"][0]["creationHeight"] = json!("100");
    strings["id"] = json!("ff");
    strings["size"] = json!(1);
    assert_eq!(read(&strings).unwrap().bytes, expected);

    let mut explorer = small();
    explorer["outputs"][0]["additionalRegisters"]["R4"] =
        json!({"serializedValue": "0500", "sigmaType": "SLong", "renderedValue": "0"});
    explorer["outputs"][0]["address"] = json!("9x");
    explorer.as_object_mut().unwrap().remove("dataInputs");
    assert_eq!(read(&explorer).unwrap().bytes, expected);

    let bytes = json!({"bytes": hex::encode(&expected)});
    assert_eq!(read(&bytes).unwrap().bytes, expected);

    // Unsigned: the variables sit at the input.
    let mut unsigned = small();
    unsigned["inputs"][0] = json!({"boxId": "01".repeat(32), "extension": {"3": "0500"}});
    let mut signed = small();
    signed["inputs"][0]["spendingProof"] = json!({"proofBytes": "", "extension": {"3": "0500"}});
    assert_eq!(read(&unsigned).unwrap().bytes, read(&signed).unwrap().bytes);
}

/// An EIP-12 input carries its box; the box counts only under its own id.
#[test]
fn boxes_in_the_inputs() {
    let output = block()[1]["outputs"][0].clone();
    let mut body = small();
    let mut input = output.clone();
    input["extension"] = json!({});
    body["inputs"][0] = input;
    let found = read(&body).unwrap();
    let id = output["boxId"].as_str().unwrap();
    assert_eq!(found.boxes.len(), 1);
    assert_eq!(
        hex::encode(
            found
                .boxes
                .values()
                .next()
                .unwrap()
                .box_id()
                .unwrap()
                .as_bytes()
        ),
        id
    );
    assert!(found.notes.is_empty());

    body["inputs"][0]["value"] = json!("5");
    let found = read(&body).unwrap();
    assert!(found.boxes.is_empty());
    assert!(found.notes[0].starts_with("inputs[0]: the box data does not belong to this boxId"));
}

/// Submission takes them, so the check does.
#[test]
fn amounts_in_exact_decimal_form() {
    let expected = read(&small()).unwrap().bytes;
    let text = serde_json::to_string(&small()).unwrap();
    for written in ["1e9", "\"1e9\"", "1000000000.0", "\"10000000.00E+2\""] {
        let body = text.replace("\"value\":1000000000", &format!("\"value\":{written}"));
        assert_ne!(body, text);
        assert_eq!(read_body(body.as_bytes()).unwrap().bytes, expected);
        let body = text.replace("\"amount\":7", "\"amount\":0.7e1");
        assert_eq!(read_body(body.as_bytes()).unwrap().bytes, expected);
    }
}

/// An existing box can hold a script that no new output may: this one, of
/// version 5, is in block 545,684. Its data must still fit its id.
#[test]
fn an_existing_box_with_a_script_of_a_later_version() {
    let mut body = small();
    let mut spent = small()["outputs"][0].take();
    spent["ergoTree"] = json!("cd07021a8e6f59fd4a");
    spent["transactionId"] = json!("03".repeat(32));
    spent["index"] = json!(0);
    spent["boxId"] = json!("01".repeat(32));
    body["inputs"][0] = spent;
    let found = read(&body).unwrap();
    assert!(found.boxes.is_empty(), "another id");
    let (_, id) = found.notes[0].split_once("its id is ").unwrap();
    body["inputs"][0]["boxId"] = json!(&id[..64]);
    let found = read(&body).unwrap();
    assert_eq!((found.boxes.len(), found.notes.len()), (1, 0));
    let held = found.boxes.values().next().unwrap();
    assert_eq!(
        hex::encode(held.candidate.ergo_tree_bytes()),
        "cd07021a8e6f59fd4a"
    );
}

/// Extension entries keep the order they are written in: the bytes, and with
/// them the signature, depend on it.
#[test]
fn variables_keep_their_order() {
    let body = |variables: &str| {
        let text = serde_json::to_string(&small()).unwrap();
        read_body(text.replace("\"extension\":{}", variables).as_bytes())
            .unwrap()
            .bytes
    };
    let up = body(r#""extension":{"1":"0502","2":"0504"}"#);
    let down = body(r#""extension":{"2":"0504","1":"0502"}"#);
    assert_ne!(up, down);
}

#[test]
fn a_malformed_body_names_the_place() {
    let cut = "a".repeat(63);
    for (found, expected) in [
        (
            refusal(|b| b["outputs"][0]["assets"][0]["tokenId"] = json!(cut)),
            "outputs[0].assets[0].tokenId: 63 characters, expected 64",
        ),
        (
            refusal(|b| b["inputs"][0]["boxId"] = json!("zz".repeat(32))),
            "inputs[0].boxId: 'z' at character 0 is no hex digit",
        ),
        (
            refusal(|b| b["inputs"][0]["boxId"] = json!(null)),
            "inputs[0].boxId: missing",
        ),
        (
            refusal(|b| b["inputs"][0]["spendingProof"]["proofBytes"] = json!("abc")),
            "inputs[0].spendingProof.proofBytes: 3 hex digits, expected an even number",
        ),
        (
            refusal(|b| b["inputs"][0]["spendingProof"]["extension"] = json!({"300": "0500"})),
            "inputs[0].spendingProof.extension[\"300\"]: the key is not a number from 0 to 127",
        ),
        (
            refusal(|b| b["outputs"][0]["value"] = json!(1.5)),
            "outputs[0].value: a number with a fraction or out of range, expected a whole number",
        ),
        (
            refusal(|b| b["outputs"][0]["value"] = json!("15e-1")),
            "outputs[0].value: \"15e-1\" is not a whole number",
        ),
        (
            refusal(|b| b["outputs"][0]["value"] = json!(-1)),
            "outputs[0].value: -1 is negative",
        ),
        (
            refusal(|b| b["outputs"][0]["value"] = json!(u64::MAX)),
            "outputs[0].value: 18446744073709551615 is larger than 9223372036854775807",
        ),
        (
            refusal(|b| b["outputs"][0]["assets"] = json!({})),
            "outputs[0].assets: an object, expected an array",
        ),
        (
            refusal(|b| b["outputs"][0]["additionalRegisters"] = json!({"R3": "0500"})),
            "outputs[0].additionalRegisters.R3: a box has only the registers R4 to R9",
        ),
        (
            refusal(|b| b["dataInputs"] = json!([{"boxId": 5}])),
            "dataInputs[0].boxId: a number, expected a string",
        ),
        (
            refusal(|b| *b = json!([])),
            "the body is an array, expected a transaction as JSON object",
        ),
        (refusal(|b| *b = json!({"id": "x"})), "inputs: missing"),
        (
            refusal(|b| *b = json!({"bytes": "0"})),
            "bytes: 1 hex digits, expected an even number",
        ),
    ] {
        assert_eq!(found, expected);
    }
    // The decoders behind the shape name the place as well.
    let tree = refusal(|b| b["outputs"][0]["ergoTree"] = json!("0008"));
    assert!(tree.starts_with("outputs[0].ergoTree"), "{tree}");
    let register = refusal(|b| b["outputs"][0]["additionalRegisters"] = json!({"R4": "05"}));
    assert!(
        register.starts_with("outputs[0]") && register.contains("R4"),
        "{register}"
    );
    let variable = refusal(|b| b["inputs"][0]["spendingProof"]["extension"] = json!({"1": "05"}));
    assert!(
        variable.starts_with("inputs[0].spendingProof.extension[1]"),
        "{variable}"
    );
    assert!(read_body(b"{\"inputs\": [,")
        .unwrap_err()
        .contains("line 1 column 13"));
    assert!(read_body(b" ").unwrap_err().contains("empty"));
    let deep = "[".repeat(100_000);
    assert!(read_body(deep.as_bytes())
        .unwrap_err()
        .contains("recursion"));
}

#[test]
fn a_misspelt_field_is_noted() {
    let mut body = small();
    body["outputs"][0]["asets"] = json!([]);
    assert_eq!(
        read(&body).unwrap().notes,
        ["outputs[0].asets was ignored: no such field is known"]
    );
}

// ----- the route -----

#[tokio::test]
async fn the_node_is_asked_within_the_limits_of_scripts() {
    let stub = stub(Ok(()));
    let mut body = small();
    body["id"] = json!("cd".repeat(32));
    let uri = "/api/v1/transactions/check?mempool=false&signed=true";
    let (status, answer) = post_to(Some(stub.clone()), uri, body.to_string()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["valid"], true);
    // The id in the body is not that of the transaction.
    assert!(answer["notes"][0]
        .as_str()
        .unwrap()
        .contains("has the id abab"));
    let asked = stub.asked.lock().unwrap();
    assert!(!asked[0].use_mempool);
    assert_eq!(asked[0].signed, Some(true));
    assert_eq!(asked[0].max_cost, crate::v1::script::DEFAULT_MAX_COST);
    assert_eq!(
        asked[0].max_eval_bytes,
        crate::v1::script::DEFAULT_MAX_EVAL_BYTES
    );
}

#[tokio::test]
async fn refusals() {
    let path = "/api/v1/transactions/check";
    let body = small().to_string();
    let too_large = json!({"bytes": "00".repeat(MAX_TRANSACTION_BYTES + 1)}).to_string();
    // Axum's own limit of 2 MiB holds without the server's body limit.
    let body_too_large = "x".repeat(2 * 1024 * 1024 + 1);
    for (node, uri, body, status, reason) in [
        (None, path, body.clone(), 409, "submit_disabled"),
        (Some(Ok(())), path, "{}".to_owned(), 400, "deserialize"),
        (Some(Ok(())), path, too_large, 413, "intent_too_large"),
        (Some(Ok(())), path, body_too_large, 413, "body_too_large"),
        (
            Some(Err(TxCheckError::Unavailable("why".into()))),
            path,
            body.clone(),
            503,
            "node_not_ready",
        ),
        (
            Some(Err(TxCheckError::Unreadable("bytes: x".into()))),
            path,
            body.clone(),
            400,
            "deserialize",
        ),
        (
            Some(Err(TxCheckError::Internal)),
            path,
            body.clone(),
            500,
            "internal_error",
        ),
    ] {
        let (found, answer) = post_to(node.map(stub), uri, body).await;
        assert_eq!(found.as_u16(), status, "{answer}");
        assert_eq!(answer["error"]["reason"], reason);
        assert_ne!(answer["error"]["detail"], "");
    }
    let (status, _) = post_to(Some(stub(Ok(()))), &format!("{path}?mempol=false"), body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ----- the size of an answer -----

/// A report with `count` problems of each of three kinds, every text `text`.
fn long_report(count: usize, text: &str) -> TxCheckReport {
    let Ok(mut report) = stub(Ok(())).check(TxCheckRequest {
        bytes: vec![],
        boxes: HashMap::new(),
        signed: None,
        use_mempool: true,
        max_cost: 1,
        max_eval_bytes: 1,
        deadline: Instant::now(),
    }) else {
        panic!("a report")
    };
    let text = text.to_owned();
    let condition = TxCheckCondition {
        text: text.clone(),
        condition: text.clone(),
        values: vec![
            TxCheckValue {
                expression: text.clone(),
                value: text.clone(),
            };
            15
        ],
        path: vec![text.clone(); 15],
        error: Some(text.clone()),
    };
    let problems = ["a", "b", "c"].into_iter().flat_map(|code| {
        let problem = TxCheckProblem {
            code,
            input: Some(1),
            data_input: None,
            output: None,
            message: text.clone(),
            details: json!({"reason": text, "wrong": vec![text.clone(); 15]}),
            explanation: Some(TxCheckExplanation {
                available: true,
                conditions: vec![condition.clone(); 15],
                note: Some(text.clone()),
            }),
        };
        vec![problem; count]
    });
    report.problems = problems.collect();
    report.pool.problems = report.problems.clone();
    report.notes = vec![text.clone(); 30];
    report
}

/// Whatever a node reports, the answer has a largest size, and it keeps the
/// verdict and one problem of every kind as long as they fit.
#[test]
fn an_answer_has_a_largest_size() {
    for (count, text) in [
        (1, "short".to_owned()),
        (40, "x".repeat(5_000)),
        (40, "\u{1}\u{1F600}".repeat(2_000)),
        (100, "y".repeat(300)),
    ] {
        let report = long_report(count, &text);
        let json = report.into_json();
        assert!(json.len() <= MAX_ANSWER_BYTES, "{}", json.len());
        let answer: Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(answer["valid"], true);
        assert_eq!(answer["truncated"], count > 1);
        for list in [&answer["problems"], &answer["pool"]["problems"]] {
            let codes: std::collections::BTreeSet<_> = list
                .as_array()
                .unwrap()
                .iter()
                .map(|problem| problem["code"].as_str().unwrap())
                .collect();
            assert_eq!(codes.len(), 3, "{count} {}", json.len());
        }
        let message = answer["problems"][0]["message"].as_str().unwrap();
        assert!(message.len() <= 1_000 && message.ends_with('…') == (text.len() > 1_000));
    }
}

#[tokio::test]
async fn the_route_cuts_its_answer() {
    struct Long;
    impl NodeTxCheck for Long {
        fn check(&self, _: TxCheckRequest) -> Result<TxCheckReport, TxCheckError> {
            Ok(long_report(40, &"x".repeat(5_000)))
        }
    }
    let state = TxCheckState {
        node: Some(Arc::new(Long)),
        compute: ComputePool::default(),
        limits: ScriptConfig::default(),
    };
    let router = tx_check_router(
        state,
        Governor::new(Default::default()).unwrap(),
        V1AuthConfig::new(None).into_shared(),
    );
    let request = Request::post("/api/v1/transactions/check")
        .body(Body::from(small().to_string()))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.headers()["content-type"], "application/json");
    let body = to_bytes(response.into_body(), MAX_ANSWER_BYTES).await;
    let answer: Value = serde_json::from_slice(&body.unwrap()).unwrap();
    assert_eq!(answer["truncated"], true);
}
