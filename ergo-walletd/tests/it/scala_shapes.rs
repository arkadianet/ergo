//! Every `/wallet/*` and `/scan/*` operation against the shape of the Scala
//! node 6.0.9 (`WalletApiRoute`, `ScanApiRoute` and their codecs), over the real
//! node API. An operation that is not in the tables fails the test.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use ergo_primitives::digest::ModifierId;
use ergo_ser::ergo_box::{serialize_ergo_box, ErgoBox};
use reqwest::blocking::Client;
use reqwest::Method;
use serde_json::{json, Value};

use super::one_address::{funding, node, node_with_pool, start, Node, FUNDS, TOKENS};
use super::seed_daemon_boot::{request, RunningDaemon, LOCAL_KEY, PASSWORD};
use super::spending_context::{first_output, phrase_key, transaction, PHRASE};
use super::support::PATIENCE;

/// One request and the answer Scala gives. In `answer`, `"<id>"` stands for 32
/// bytes as hex, `"<hex>"` for any, `"<int>"` for a whole number and `"<str>"`
/// for a string, `"<any>"` for anything; the rest is literal, and an object has exactly these
/// members.
struct Case {
    method: &'static str,
    /// As in `fixtures/wallet_operations.txt`, then the values of its
    /// parameters and its query.
    path: &'static str,
    values: &'static str,
    body: Value,
    status: u16,
    answer: Value,
    /// Name under which later bodies can use the answer, as `"$name"`.
    keep: &'static str,
}

fn get(path: &'static str, answer: Value) -> Case {
    Case {
        method: "get",
        path,
        values: "",
        body: Value::Null,
        status: 200,
        answer,
        keep: "",
    }
}

fn post(path: &'static str, body: Value, answer: Value) -> Case {
    Case {
        method: "post",
        body,
        ..get(path, answer)
    }
}

impl Case {
    fn with(self, values: &'static str) -> Self {
        Self { values, ..self }
    }
    fn keep(self, keep: &'static str) -> Self {
        Self { keep, ..self }
    }
    /// Refused, with Scala's error body and the daemon's cause as `code`.
    fn refused(self, status: u16, reason: &str, code: &str) -> Self {
        let answer = json!({"error": status, "reason": reason, "detail": "<str>", "code": code});
        Self {
            status,
            answer,
            ..self
        }
    }
}

fn describe(path: &str, expected: &Value, actual: &Value, wrong: &mut Vec<String>) {
    let hex = |bytes: Option<usize>| {
        actual.as_str().is_some_and(|text| {
            let decoded = hex::decode(text).ok();
            decoded.is_some_and(|decoded| bytes.is_none_or(|bytes| decoded.len() == bytes))
        })
    };
    let fits = match (expected, actual) {
        (Value::Object(expected), Value::Object(actual)) => {
            for name in expected
                .keys()
                .chain(actual.keys())
                .collect::<BTreeSet<_>>()
            {
                let path = format!("{path}.{name}");
                match (expected.get(name), actual.get(name)) {
                    (Some(expected), Some(actual)) => describe(&path, expected, actual, wrong),
                    (Some(_), None) => wrong.push(format!("{path} is missing")),
                    _ => wrong.push(format!("{path} is not in Scala's answer")),
                }
            }
            return;
        }
        (Value::Array(expected), Value::Array(actual)) if expected.len() == actual.len() => {
            for (index, (expected, actual)) in expected.iter().zip(actual).enumerate() {
                describe(&format!("{path}[{index}]"), expected, actual, wrong);
            }
            return;
        }
        (Value::String(kind), _) if kind == "<id>" => hex(Some(32)),
        (Value::String(kind), _) if kind == "<hex>" => hex(None),
        (Value::String(kind), _) if kind == "<int>" => actual.is_u64(),
        (Value::String(kind), _) if kind == "<str>" => actual.is_string(),
        (Value::String(kind), _) if kind == "<any>" => true,
        _ => expected == actual,
    };
    if !fits {
        wrong.push(format!("{path}: expected {expected}, got {actual}"));
    }
}

/// Put kept answers in the place of `"$name"` and `"$name.member"`.
fn fill(body: &Value, kept: &BTreeMap<&str, Value>) -> Value {
    match body {
        Value::String(name) if name.starts_with('$') => {
            let mut parts = name[1..].split('.');
            let kept = &kept[parts.next().unwrap()];
            parts
                .fold(kept, |value, part| match part.parse::<usize>() {
                    Ok(index) => &value[index],
                    Err(_) => &value[part],
                })
                .clone()
        }
        Value::Object(members) => members
            .iter()
            .map(|(name, value)| (name.clone(), fill(value, kept)))
            .collect::<serde_json::Map<_, _>>()
            .into(),
        Value::Array(items) => items.iter().map(|item| fill(item, kept)).collect(),
        other => other.clone(),
    }
}

struct Wallet {
    client: Client,
    daemon: RunningDaemon,
    kept: BTreeMap<&'static str, Value>,
    seen: BTreeSet<String>,
}

impl Wallet {
    fn call(&self, method: &str, path: &str, key: Option<&str>, body: &Value) -> (u16, Value) {
        let method: Method = method.to_uppercase().parse().unwrap();
        let body = (!body.is_null()).then(|| fill(body, &self.kept));
        let answer = request(&self.client, &self.daemon.url, method, path, key, body).unwrap();
        let status = answer.status().as_u16();
        let bytes = answer.bytes().unwrap();
        let body = serde_json::from_slice(&bytes);
        (
            status,
            body.unwrap_or_else(|_| panic!("{path}: no JSON in {bytes:?}")),
        )
    }

    fn check(&mut self, cases: Vec<Case>) {
        for case in cases {
            let mut values = case.values.split_inclusive(['/', '?']).peekable();
            let mut path = String::new();
            for segment in case.path.split('/').skip(1) {
                let value = segment.starts_with('{').then(|| values.next()).flatten();
                path.push('/');
                path.push_str(value.map_or(segment, |value| value.trim_end_matches(['/', '?'])));
            }
            if let Some(query) = case.values.split_once('?').map(|(_, query)| query) {
                path.push('?');
                path.push_str(query);
            }
            let operation = format!("{} {}", case.method, case.path);
            let (status, body) = self.call(case.method, &path, Some(LOCAL_KEY), &case.body);
            assert_eq!(status, case.status, "{operation} {}: {body}", case.values);
            let mut wrong = Vec::new();
            describe("$", &case.answer, &body, &mut wrong);
            assert!(wrong.is_empty(), "{operation} {}: {wrong:#?}", case.values);
            if !case.keep.is_empty() {
                self.kept.insert(case.keep, body);
            }
            if case.status == 200 {
                self.seen.insert(operation);
            }
        }
    }

    fn wait_for_scan(&self) {
        let deadline = Instant::now() + PATIENCE;
        while self
            .call("get", "/wallet/balances", Some(LOCAL_KEY), &Value::Null)
            .1["balance"]
            != FUNDS
        {
            assert!(Instant::now() < deadline, "the wallet found no funds");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

fn with_wallet(node: &Node, run: impl FnOnce(&mut Wallet)) -> BTreeSet<String> {
    let dir = tempfile::tempdir().unwrap();
    let client = Client::builder().timeout(PATIENCE).build().unwrap();
    let mut wallet = Wallet {
        daemon: start(dir.path(), &node.api.url(), "", &client),
        client,
        kept: BTreeMap::new(),
        seen: BTreeSet::new(),
    };
    run(&mut wallet);
    wallet.daemon.stop();
    wallet.seen
}

fn restored() -> Vec<Case> {
    let phrase = json!({"pass": PASSWORD, "mnemonic": PHRASE, "mnemonicPass": null,
                        "usePre1627KeyDerivation": false});
    vec![
        post("/wallet/restore", phrase, json!("OK")),
        post("/wallet/unlock", json!({"pass": PASSWORD}), json!("OK")),
    ]
}

/// A box as `inputsRaw` and `dataInputsRaw` take it.
fn raw(ergo_box: &ErgoBox) -> String {
    hex::encode(serialize_ergo_box(ergo_box).unwrap())
}

/// The one box of the wallet.
fn wallet_funds() -> ErgoBox {
    first_output(&funding())
}

fn issue() -> Value {
    json!({"amount": 50, "name": "T", "description": "test", "decimals": 2,
           "ergValue": 2_000_000})
}

fn dlog() -> Value {
    json!({"op": -51, "h": hex::encode(phrase_key())})
}

#[test]
fn every_operation_answers_in_the_shape_of_the_scala_node() {
    let mut seen = BTreeSet::new();
    let dirs = [(); 2].map(|()| tempfile::tempdir().unwrap());

    let quiet = node(dirs[0].path());
    seen.extend(with_wallet(&quiet, |wallet| {
        let init = || json!({"pass": PASSWORD, "mnemonicPass": null});
        wallet.check(vec![
            get(
                "/wallet/status",
                json!({"isInitialized": false, "isUnlocked": false, "changeAddress": "",
                       "walletHeight": "<int>", "error": ""}),
            ),
            post("/wallet/unlock", json!({"pass": "x"}), Value::Null).refused(
                400,
                "bad.request",
                "wallet_uninitialized",
            ),
            post("/wallet/init", init(), json!({"mnemonic": "<str>"})),
            post("/wallet/init", init(), Value::Null).refused(400, "bad.request", "wallet_exists"),
            post("/wallet/unlock", json!({"pass": "x"}), Value::Null).refused(
                400,
                "bad.request",
                "wrong_password",
            ),
            post("/wallet/unlock", json!({}), Value::Null).refused(
                400,
                "bad.request",
                "bad_request",
            ),
        ]);
        for key in [None, Some("another key")] {
            let (status, body) = wallet.call("get", "/scan/listAll", key, &Value::Null);
            assert_eq!(status, 403);
            assert_eq!(body["reason"], "forbidden");
            assert_eq!(body["error"], 403);
        }
    }));

    seen.extend(with_wallet(&quiet, |wallet| {
        wallet.check(restored());
        wallet.wait_for_scan();
        wallet.check(vec![
            get("/wallet/addresses", json!(["<str>"])).keep("addresses")
        ]);
        let payment = json!([{"address": "$addresses.0", "value": 10_000_000, "assets": null}]);
        wallet.check(vec![
            post("/wallet/payment/send", payment.clone(), json!("<id>")),
            // The one box is spent now.
            post("/wallet/payment/send", payment, Value::Null).refused(
                400,
                "bad.request",
                "insufficient_funds",
            ),
        ]);
    }));

    // Issuing with the box given as bytes, up to the node.
    seen.extend(with_wallet(&quiet, |wallet| {
        wallet.check(restored());
        wallet.wait_for_scan();
        wallet.check(vec![post(
            "/wallet/transaction/send",
            json!({"requests": [issue()], "fee": 1_000_000, "inputsRaw": [raw(&wallet_funds())]}),
            json!("<id>"),
        )]);
    }));

    let busy = node_with_pool(dirs[1].path(), vec![transaction()]);
    seen.extend(with_wallet(&busy, |wallet| {
        wallet.check(restored());
        wallet.wait_for_scan();
        reads(wallet);
        scans(wallet);
        sending(wallet);
        lifecycle(wallet);
    }));

    let all: BTreeSet<String> = include_str!("../fixtures/wallet_operations.txt")
        .lines()
        .filter(|line| line.contains(" /wallet/") || line.contains(" /scan/"))
        .map(str::to_owned)
        .collect();
    // Never served, see `lifecycle`.
    seen.insert("post /wallet/getPrivateKey".into());
    assert_eq!(seen, all, "an operation without a case, or an unknown one");
}

fn token() -> String {
    "31".repeat(32)
}

fn plain_box() -> Value {
    json!({
        "boxId": "<id>", "value": FUNDS, "ergoTree": "<hex>",
        "assets": [{"tokenId": token(), "amount": TOKENS}],
        "creationHeight": 1, "additionalRegisters": {}, "transactionId": "<id>", "index": 0,
    })
}

fn wallet_box(scans: &[u16]) -> Value {
    json!({
        "spent": false, "onchain": true, "creationOutIndex": 0, "inclusionHeight": 1,
        "spendingHeight": null, "scans": scans, "box": plain_box(),
        "creationTransaction": "<id>", "spendingTransaction": null, "confirmationsNum": 1,
        "address": "<str>",
    })
}

/// A transaction of a listing with one input and one output.
fn listed(value: u64, assets: Value, height: u32, scans: &[u16], confirmations: u32) -> Value {
    json!({
        "id": "<id>",
        "inputs": [{"boxId": "<id>", "spendingProof": {"proofBytes": "", "extension": {}}}],
        "dataInputs": [],
        "outputs": [{
            "boxId": "<id>", "value": value, "ergoTree": "<hex>", "address": "<str>",
            "assets": assets, "creationHeight": 1, "additionalRegisters": {},
        }],
        "size": "<int>", "inclusionHeight": height, "scans": scans,
        "numConfirmations": confirmations,
    })
}

fn reads(wallet: &mut Wallet) {
    let balances = || json!({"height": 2, "balance": FUNDS, "assets": {token(): TOKENS}});
    let funding = || {
        let assets = json!([{"tokenId": token(), "amount": TOKENS}]);
        listed(FUNDS, assets, 1, &[10], 1)
    };
    let check = json!({"mnemonic": PHRASE, "mnemonicPass": null});
    wallet.check(vec![
        post("/wallet/check", check, json!({"matched": true})),
        get("/wallet/addresses", json!(["<str>"])).keep("addresses"),
        get("/wallet/balances", balances()),
        get("/wallet/balances/withUnconfirmed", balances()),
        get("/wallet/boxes", json!([wallet_box(&[10])])),
        get("/wallet/boxes/unspent", json!([wallet_box(&[10])])).keep("boxes"),
        get("/wallet/boxes/unspent", json!([])).with("?minConfirmations=2"),
        get("/wallet/boxes/unspent", json!([wallet_box(&[10])])).with("?minConfirmations=-1"),
        get("/wallet/boxes", Value::Null)
            .with("?limit=2501")
            .refused(400, "bad.request", "bad_request"),
        post(
            "/wallet/boxes/collect",
            json!({"targetBalance": 10_000_000, "targetAssets": {token(): 400}}),
            json!({
                "boxes": [plain_box()],
                "changeBoxes": [{"value": FUNDS - 10_000_000, "tokens": {token(): TOKENS - 400}}],
            }),
        ),
        post(
            "/wallet/boxes/collect",
            json!({"targetBalance": FUNDS * 2, "targetAssets": {}}),
            Value::Null,
        )
        .refused(404, "not-found", "insufficient_funds"),
        get("/wallet/transactions", json!([funding()])).keep("transactions"),
        get("/wallet/transactions", json!([])).with("?minConfirmations=2"),
        get("/wallet/transactions", json!([funding()])).with("?minConfirmations=-1"),
        get("/wallet/transactionsByScanId/{scanId}", json!([funding()])).with("10"),
        get("/wallet/transactionsByScanId/{scanId}", json!([])).with("9"),
        get("/wallet/transactionsByScanId/{scanId}", Value::Null)
            .with("many")
            .refused(400, "bad.request", "bad_request"),
        get("/wallet/transactionById", Value::Null).refused(404, "not-found", "bad_request"),
        get("/wallet/transactionById", Value::Null)
            .with("?id=11")
            .refused(400, "bad.request", "bad_request"),
        get("/wallet/transactionById", Value::Null)
            .with("?id=1111111111111111111111111111111111111111111111111111111111111111")
            .refused(404, "not-found", "tx_not_found"),
    ]);
    let id = wallet.kept["transactions"][0]["id"].as_str().unwrap();
    let known: &'static str = Box::leak(format!("?id={id}").into_boxed_str());
    wallet.check(vec![
        get("/wallet/transactionById", funding()).with(known),
        get("/wallet/status", {
            json!({"isInitialized": true, "isUnlocked": true, "changeAddress": "<str>",
                   "walletHeight": 2, "error": ""})
        }),
    ]);
}

fn scans(wallet: &mut Wallet) {
    let rule = || json!({"predicate": "containsAsset", "assetId": "77".repeat(32)});
    let pool_tree = "0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let pool_address = ergo_ser::address::encode_address_from_tree_bytes(
        ergo_ser::address::NetworkPrefix::Mainnet,
        &hex::decode(pool_tree).unwrap(),
    )
    .unwrap();
    let tracked = || json!({"scanId": 11, "boxId": "$boxes.0.box.boxId"});
    wallet.check(vec![
        post(
            "/scan/register",
            json!({"scanName": "tokens", "trackingRule": rule()}),
            json!({"scanId": 11}),
        ),
        post(
            "/scan/register",
            json!({"scanName": "tokens", "trackingRule": {"predicate": "none"}}),
            Value::Null,
        )
        .refused(400, "bad.request", "bad_request"),
        post("/scan/p2sRule", json!(pool_address), json!({"scanId": 12})),
        get(
            "/scan/listAll",
            json!([
                {"scanId": 11, "scanName": "tokens", "trackingRule": rule(),
                 "walletInteraction": "shared", "removeOffchain": true},
                {"scanId": 12, "scanName": pool_address,
                 "trackingRule": {"predicate": "equals", "register": "R1", "value": "<hex>"},
                 "walletInteraction": "off", "removeOffchain": true},
            ]),
        ),
        post(
            "/scan/addBox",
            json!({"scanIds": [11], "box": "$boxes.0.box"}),
            json!("<id>"),
        ),
        get(
            "/scan/unspentBoxes/{scanId}",
            json!([wallet_box(&[10, 11])]),
        )
        .with("11"),
        get(
            "/scan/unspentBoxes/{scanId}",
            json!([wallet_box(&[10, 11])]),
        )
        .with("10"),
        get("/scan/spentBoxes/{scanId}", json!([])).with("11"),
        // The output of the pool transaction.
        get(
            "/scan/unspentBoxes/{scanId}",
            json!([{
                "spent": false, "onchain": false, "creationOutIndex": 0,
                "inclusionHeight": null, "spendingHeight": null, "scans": [12],
                "box": {
                    "boxId": "<id>", "value": 10_000_000, "ergoTree": pool_tree, "assets": [],
                    "creationHeight": 1, "additionalRegisters": {}, "transactionId": "<id>",
                    "index": 0,
                },
                "creationTransaction": "<id>", "spendingTransaction": null,
                "confirmationsNum": null, "address": pool_address,
            }]),
        )
        .with("12?minConfirmations=-1"),
        get("/wallet/transactionsByScanId/{scanId}", json!([])).with("12"),
        get(
            "/wallet/transactionsByScanId/{scanId}",
            json!([listed(10_000_000, json!([]), 2, &[12], 0)]),
        )
        .with("12?includeUnconfirmed=true"),
        post(
            "/scan/stopTracking",
            tracked(),
            json!({"scanId": 11, "boxId": "<id>"}),
        ),
        post("/scan/stopTracking", tracked(), Value::Null).refused(
            400,
            "bad.request",
            "bad_request",
        ),
        post(
            "/scan/deregister",
            json!({"scanId": 11}),
            json!({"scanId": 11}),
        ),
        post("/scan/deregister", json!({"scanId": 11}), Value::Null).refused(
            400,
            "bad.request",
            "bad_request",
        ),
    ]);
}

/// A transaction of the wallet: its box in, `outputs` boxes out.
fn built(signed: bool, outputs: usize) -> Value {
    let output = json!({
        "boxId": "<id>", "value": "<int>", "ergoTree": "<hex>", "assets": "<any>",
        "creationHeight": 2, "additionalRegisters": "<any>", "transactionId": "<id>",
        "index": "<int>",
    });
    let mut tx = json!({
        "id": "<id>",
        "inputs": [{"boxId": "<id>", "extension": {}}],
        "dataInputs": [],
        "outputs": vec![output; outputs],
    });
    if signed {
        tx["inputs"] = json!([{
            "boxId": "<id>",
            "spendingProof": {"proofBytes": "<hex>", "extension": {}},
        }]);
        tx["size"] = json!("<int>");
    }
    tx
}

fn sending(wallet: &mut Wallet) {
    let payment = |fee: u64| {
        json!({
            "requests": [{"address": "$addresses.0", "value": 10_000_000,
                          "assets": [{"tokenId": token(), "amount": 10}]}],
            "fee": fee, "inputsRaw": [], "dataInputsRaw": null,
        })
    };
    let burning = || json!({"assetsToBurn": [{"tokenId": token(), "amount": 1}]});
    let issued = json!({"requests": [issue()], "fee": 1_000_000});
    let burn = json!({"requests": [burning()], "fee": 1_000_000});
    // The wallet's box and, as data input, the output of the pool transaction.
    let both = json!({
        "requests": [issue(), burning()],
        "fee": 1_000_000,
        "inputsRaw": [raw(&wallet_funds())],
        "dataInputsRaw": [raw(&first_output(&transaction()))],
    });
    let with_data = |signed| {
        let mut tx = built(signed, 3);
        tx["dataInputs"] = json!([{"boxId": "<id>"}]);
        tx
    };
    let commitment = |kind: &str| json!({"hint": kind, "pubkey": dlog(), "position": "<str>", "type": "dlog", "a": "<hex>"});
    let mut own = commitment("cmtWithSecret");
    own["secret"] = json!("<str>");
    let hints =
        || json!({"secretHints": {"0": [own]}, "publicHints": {"0": [commitment("cmtReal")]}});
    let proof = json!({"hint": "proofReal", "challenge": "<hex>", "pubkey": dlog(),
                       "proof": "<hex>", "position": "<str>"});
    let extracted = || {
        json!({"secretHints": {"0": []},
               "publicHints": {"0": [commitment("cmtReal"), proof]}})
    };
    let extraction = json!({"tx": "$signed", "real": [dlog()], "simulated": []});
    let mut foreign = wallet_funds();
    foreign.transaction_id = ModifierId::from_bytes([0x77; 32]);
    foreign.candidate.tokens.clear();
    let output = &foreign.candidate;
    let elsewhere = &json!({
        "inputs": [{"boxId": hex::encode(foreign.box_id().unwrap().as_bytes()), "extension": {}}],
        "dataInputs": [],
        "outputs": [{
            "value": output.value, "ergoTree": hex::encode(output.ergo_tree_bytes()),
            "assets": [], "creationHeight": 2, "additionalRegisters": {},
        }],
    });
    wallet.check(vec![
        post(
            "/wallet/transaction/generateUnsigned",
            payment(1_000_000),
            built(false, 3),
        )
        .keep("unsigned"),
        post(
            "/wallet/transaction/sign",
            json!({"tx": "$unsigned", "secrets": {"dlog": [], "dht": []}}),
            built(true, 3),
        )
        .keep("signed"),
        post(
            "/wallet/generateCommitments",
            json!({"tx": "$unsigned", "secrets": {}}),
            hints(),
        )
        .keep("hints"),
        post(
            "/wallet/transaction/sign",
            json!({"tx": "$unsigned", "secrets": {}, "hints": "$hints", "inputsRaw": null}),
            built(true, 3),
        ),
        post("/wallet/extractHints", extraction, extracted()),
        // A box that neither the chain nor the pool has, as `foreign`.
        post(
            "/wallet/generateCommitments",
            json!({"tx": elsewhere, "secrets": {}}),
            Value::Null,
        )
        .refused(400, "bad.request", "box_not_found"),
        post(
            "/wallet/generateCommitments",
            json!({"tx": elsewhere, "secrets": {}, "inputsRaw": [raw(&foreign)],
                   "dataInputsRaw": []}),
            hints(),
        )
        .keep("foreignHints"),
        post(
            "/wallet/generateCommitments",
            json!({"tx": elsewhere, "secrets": {}, "inputsRaw": [raw(&wallet_funds())]}),
            Value::Null,
        )
        .refused(400, "bad.request", "bad_request"),
        post(
            "/wallet/transaction/sign",
            json!({"tx": elsewhere, "secrets": {}, "hints": "$foreignHints",
                   "inputsRaw": [raw(&foreign)], "dataInputsRaw": []}),
            built(true, 1),
        )
        .keep("foreignSigned"),
        post(
            "/wallet/extractHints",
            json!({"tx": "$foreignSigned", "real": [dlog()], "simulated": [],
                   "inputsRaw": [raw(&foreign)], "dataInputsRaw": []}),
            extracted(),
        ),
        post("/wallet/transaction/sign", json!({"tx": {}}), Value::Null).refused(
            400,
            "bad.request",
            "bad_request",
        ),
        post(
            "/wallet/transaction/generate",
            payment(1_000_000),
            built(true, 3),
        ),
        post("/wallet/transaction/generate", issued, built(true, 3)).keep("issue"),
        post(
            "/wallet/transaction/generate",
            both.clone(),
            with_data(true),
        ),
        post(
            "/wallet/transaction/generateUnsigned",
            both,
            with_data(false),
        )
        .keep("both"),
        post(
            "/wallet/transaction/generate",
            json!({"requests": [burning()], "inputsRaw": ["00ff"]}),
            Value::Null,
        )
        .refused(400, "bad.request", "bad_request"),
        post(
            "/wallet/transaction/generateUnsigned",
            burn,
            built(false, 2),
        )
        .keep("burn"),
        post(
            "/wallet/transaction/generate",
            json!({"requests": [{"address": "nobody", "value": 1}]}),
            Value::Null,
        )
        .refused(400, "bad.request", "bad_request"),
        post(
            "/wallet/transaction/send",
            payment(1_100_000),
            json!("<id>"),
        ),
    ]);
    let kept = &wallet.kept;
    // The proof extraction found is that of the transaction, and an id does not
    // depend on proofs.
    assert_eq!(kept["signed"]["id"], kept["unsigned"]["id"]);
    let issued = &kept["issue"]["outputs"][0];
    assert_eq!(issued["value"], 2_000_000);
    assert_eq!(issued["assets"][0]["amount"], 50);
    assert_eq!(
        issued["assets"][0]["tokenId"],
        kept["issue"]["inputs"][0]["boxId"]
    );
    assert_eq!(issued["additionalRegisters"].as_object().unwrap().len(), 3);
    let both = &kept["both"];
    let id = |ergo_box: ErgoBox| json!(hex::encode(ergo_box.box_id().unwrap().as_bytes()));
    assert_eq!(both["inputs"][0]["boxId"], id(wallet_funds()));
    assert_eq!(
        both["dataInputs"][0]["boxId"],
        id(first_output(&transaction()))
    );
    let tokens = kept["burn"]["outputs"].as_array().unwrap().iter();
    let left = tokens.filter_map(|output| output["assets"][0]["amount"].as_u64());
    assert_eq!(left.sum::<u64>(), TOKENS - 1);
}

fn lifecycle(wallet: &mut Wallet) {
    wallet.check(vec![
        post(
            "/wallet/updateChangeAddress",
            json!({"address": "$addresses.0"}),
            json!({}),
        ),
        post(
            "/wallet/updateChangeAddress",
            json!({"address": "nobody"}),
            Value::Null,
        )
        .refused(400, "bad.request", "change_address_untracked"),
        // Private keys stay in the daemon.
        post(
            "/wallet/getPrivateKey",
            json!({"address": "$addresses.0"}),
            Value::Null,
        )
        .refused(403, "forbidden", "forbidden"),
        get(
            "/wallet/deriveNextKey",
            json!({"derivationPath": "<str>", "address": "<str>"}),
        ),
        post(
            "/wallet/deriveKey",
            json!({"derivationPath": "m/44'/429'/0'/0/7"}),
            json!({"address": "<str>"}),
        ),
        get("/wallet/lock", json!({})),
        post("/wallet/check", json!({"mnemonic": PHRASE}), Value::Null).refused(
            400,
            "bad.request",
            "wallet_locked",
        ),
        post("/wallet/rescan", json!({"fromHeight": 0}), json!("OK")),
    ]);
}
