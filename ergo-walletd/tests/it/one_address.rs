//! `[api] serve_node_api`: an application that knows only the daemon's address
//! uses the real node's Scala-compatible routes and the wallet.

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ergo_api::auth::ApiSecurity;
use ergo_node::api_bridge::{ScalaCompatBridge, ScalaCompatStatic};
use ergo_node::node::wallet_bridge::{InProcessChainClient, WalletChainAdapter};
use ergo_node::snapshot::SnapshotPublisher;
use ergo_primitives::reader::VlqReader;
use ergo_ser::ergo_box::serialize_ergo_box;
use ergo_ser::ergo_tree::read_ergo_tree;
use ergo_ser::transaction::{read_transaction, transaction_id, Transaction};
use ergo_state::store::StateStore;
use ergo_walletd::config::Network;
use ergo_walletd::node_routes::PASSED_ON;
use ergo_walletd::prepare;
use reqwest::blocking::Client;
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

use super::node_api::{serve_node_router, NodeApi, NODE_API_KEY};
use super::seed_daemon_boot::{
    free_address, json_body, load, request, write_config, RunningDaemon, LOCAL_KEY, PASSWORD,
};
use super::spending_context::{
    apply_block, first_output, phrase_key, publication, transaction, SnapshotRead, VerifyingSubmit,
    PHRASE,
};
use super::support::PATIENCE;

pub(super) const FUNDS: u64 = 100_000_000;

/// Path and `api_key` of every request the node saw.
type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

/// Amount of the token in the same box.
pub(super) const TOKENS: u64 = 1_000;

pub(super) struct Node {
    pub(super) api: NodeApi,
    submitted: Arc<VerifyingSubmit>,
    seen: Seen,
    /// The block that pays the test wallet.
    block: String,
}

/// The transaction of block 1, which pays the first key of [`PHRASE`].
pub(super) fn funding() -> Transaction {
    let mut tree = vec![0x00, 0x08, 0xcd];
    tree.extend(phrase_key());
    let mut funding = transaction();
    funding.output_candidates = vec![ergo_ser::ergo_box::ErgoBoxCandidate::new(
        FUNDS,
        read_ergo_tree(&mut VlqReader::new(&tree)).unwrap(),
        1,
        // Issued by this transaction, so it has the id of the first input.
        vec![ergo_ser::token::Token {
            token_id: ergo_ser::token::TokenId::from_bytes(*funding.inputs[0].box_id.as_bytes()),
            amount: TOKENS,
        }],
        ergo_ser::register::AdditionalRegisters::empty(),
    )
    .unwrap()];
    funding
}

/// The node's whole API over a real store.
pub(super) fn node(dir: &Path) -> Node {
    node_with_pool(dir, Vec::new())
}

pub(super) fn node_with_pool(dir: &Path, transactions: Vec<Transaction>) -> Node {
    let funding = funding();
    let funds = first_output(&funding);
    let box_id = *funds.box_id().unwrap().as_bytes();
    let mut store = StateStore::open(&dir.join("state.redb")).unwrap();
    store
        .initialize_genesis(&[(box_id, serialize_ergo_box(&funds).unwrap())])
        .unwrap();
    let block = apply_block(&mut store, 1, [0; 32], vec![funding]);
    apply_block(&mut store, 2, block, vec![transaction()]);

    let mut snapshot = publication(&store, &transaction(), 1);
    let transactions = transactions.iter().map(|tx| {
        let id = *transaction_id(tx).unwrap().as_bytes();
        let mut bytes = ergo_primitives::writer::VlqWriter::new();
        ergo_ser::transaction::write_transaction(&mut bytes, tx).unwrap();
        let bytes: Arc<[u8]> = Arc::from(bytes.result());
        (ergo_primitives::digest::Digest32::from_bytes(id), bytes)
    });
    snapshot.pool_full_txs = Arc::new(transactions.collect());
    let pool = SnapshotPublisher::new(snapshot.info.clone(), Instant::now(), Default::default());
    let pool = pool.handle();
    pool.store(Arc::new(snapshot));
    let submitted = Arc::new(VerifyingSubmit {
        pk: phrase_key(),
        input: box_id,
        signed: Default::default(),
    });
    let chain = InProcessChainClient::from_chain_reader(
        store.reader_handle(),
        submitted.clone(),
        false,
        None,
    )
    .with_spending_context(pool.clone(), 1_000_000, 90_000, None);
    let spec = ergo_chain_spec::ChainSpec::mainnet();
    let compat = ScalaCompatBridge::new(
        pool.clone(),
        ScalaCompatStatic {
            name: "one-address".into(),
            app_version: "test".into(),
            network: "mainnet".into(),
            state_type: ergo_node::config::StateType::Utxo,
            voting_length: 1024,
            launch_time_unix_ms: 0,
            rest_api_url: None,
            min_relay_fee_nano_erg: 1_000_000,
        },
        store.reader_handle(),
        spec.difficulty.clone(),
    );
    let context = ergo_api::ServerCtx {
        read: Arc::new(SnapshotRead(pool)),
        compat: Some(compat.into_dyn()),
        submit: Some(submitted.clone()),
        wallet_chain: Some(WalletChainAdapter::new(Arc::new(chain)).into_dyn()),
        indexer: None,
        mempool: Arc::new(ergo_api::NoopMempoolView::new()),
        network: Network::Mainnet.prefix(),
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
    let security = ApiSecurity::new(ApiSecurity::hash_key(NODE_API_KEY)).unwrap();
    let router =
        ergo_api::server::router_with_mempool_and_security(context, None, Some(Arc::new(security)));
    let seen = Seen::default();
    let log = seen.clone();
    let router = router.layer(axum::middleware::from_fn(
        move |mut request: axum::extract::Request, next: axum::middleware::Next| {
            let key = request.headers().get("api_key");
            let key = key.map(|key| key.to_str().unwrap().to_owned());
            log.lock()
                .unwrap()
                .push((request.uri().path().to_owned(), key));
            // As the node's own listener does; loopback clients have no budget.
            let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 40_000));
            request
                .extensions_mut()
                .insert(axum::extract::ConnectInfo(peer));
            next.run(request)
        },
    ));
    Node {
        api: serve_node_router(router),
        submitted,
        seen,
        block: hex::encode(block),
    }
}

pub(super) fn start(dir: &Path, node_url: &str, api: &str, client: &Client) -> RunningDaemon {
    let address = free_address();
    let config = write_config(dir, &dir.join("data"), "seed", node_url, address);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&config)
        .unwrap();
    writeln!(file, "\n[api]\n{api}").unwrap();
    RunningDaemon::start(prepare(load(&config)).unwrap(), address, client)
}

/// An application with one base URL. It sends its `api_key` with every request,
/// as many written for the Scala node do.
struct Application {
    client: Client,
    base: String,
}

impl Application {
    fn call(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let answer = request(
            &self.client,
            &self.base,
            method,
            path,
            Some(LOCAL_KEY),
            body,
        );
        let answer = answer.unwrap();
        let status = answer.status();
        // Unlocking answers without a body.
        let body = match answer.bytes().unwrap() {
            bytes if bytes.is_empty() => Value::Null,
            bytes => serde_json::from_slice(&bytes).unwrap(),
        };
        assert_eq!(status, StatusCode::OK, "{path} {body}");
        body
    }
    fn get(&self, path: &str) -> Value {
        self.call(Method::GET, path, None)
    }
    fn post(&self, path: &str, body: Value) -> Value {
        self.call(Method::POST, path, Some(body))
    }
}

#[test]
fn an_application_needs_only_the_daemons_address() {
    let (node_dir, dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let node = node(node_dir.path());
    let client = Client::builder().timeout(PATIENCE).build().unwrap();
    let daemon = start(
        dir.path(),
        &node.api.url(),
        "serve_node_api = true",
        &client,
    );
    let application = Application {
        client: client.clone(),
        base: daemon.url.clone(),
    };

    // Before there is a wallet: the node's answers, word for word.
    let header = application.get(&format!("/blocks/{}/header", node.block));
    assert_eq!(header["height"], 1);
    let path = format!("/blocks/{}/transactions", node.block);
    let transactions = application.get(&path);
    let passed = request(&client, &daemon.url, Method::GET, &path, None, None).unwrap();
    let direct = request(&client, &node.api.url(), Method::GET, &path, None, None).unwrap();
    for name in ["content-type", "content-length"] {
        assert_eq!(passed.headers()[name], direct.headers()[name]);
    }
    assert_eq!(transactions, json_body(direct));
    assert_eq!(
        transactions["transactions"][0]["outputs"][0]["value"],
        FUNDS
    );
    assert_eq!(application.get("/info")["name"], "one-address");

    application.post(
        "/wallet/restore",
        json!({"pass": PASSWORD, "mnemonic": PHRASE, "mnemonicPass": "",
               "usePre1627KeyDerivation": false}),
    );
    application.post("/wallet/unlock", json!({"pass": PASSWORD}));
    let deadline = Instant::now() + PATIENCE;
    // Refused until the wallet has read the blocks again after the restore.
    let balances = || {
        let path = "/wallet/balances";
        let answer = request(
            &client,
            &daemon.url,
            Method::GET,
            path,
            Some(LOCAL_KEY),
            None,
        );
        let answer = answer.unwrap();
        let status = answer.status();
        let body: Value = serde_json::from_slice(&answer.bytes().unwrap()).unwrap();
        assert!(
            status == StatusCode::OK || body["code"] == "scan_invalidated",
            "{status} {body}"
        );
        body
    };
    while balances()["balance"] != FUNDS {
        assert!(Instant::now() < deadline, "the wallet found no funds");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    // Signed by the wallet, sent like any other transaction.
    let address = application.get("/wallet/addresses")[0].clone();
    let signed = application.post(
        "/wallet/transaction/generate",
        json!({"requests": [{"address": address, "value": 10_000_000}], "fee": 1_000_000}),
    );
    assert!(node.submitted.signed.lock().unwrap().is_empty());
    let id = application.post("/transactions", signed.clone());
    let sent = node.submitted.signed.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    let sent = read_transaction(&mut VlqReader::new(&sent[0])).unwrap();
    assert_eq!(id, hex::encode(transaction_id(&sent).unwrap().as_bytes()));
    assert_eq!(id, signed["id"]);

    // The node's operator routes stay closed, with the daemon's credential and
    // with the node's.
    let node_key = std::str::from_utf8(NODE_API_KEY).unwrap();
    for key in [LOCAL_KEY, node_key] {
        for path in ["/node/shutdown", "/peers/connect", "/blocks"] {
            let refused = request(&client, &daemon.url, Method::POST, path, Some(key), None);
            let refused = refused.unwrap();
            assert_eq!(refused.status(), StatusCode::FORBIDDEN);
            let body: Value = serde_json::from_slice(&refused.bytes().unwrap()).unwrap();
            assert_eq!(body["reason"], "not-passed-on");
        }
    }
    // The host guard comes first, as for the wallet's routes.
    let rebound = client
        .get(format!("{}/info", daemon.url))
        .header("host", "evil.example:3033")
        .send()
        .unwrap();
    assert_eq!(rebound.status(), StatusCode::FORBIDDEN);

    // The daemon's key for the node goes with its own requests only, and the
    // application's key nowhere.
    let mut passed_on = 0;
    for (path, key) in node.seen.lock().unwrap().iter() {
        assert_ne!(key.as_deref(), Some(LOCAL_KEY), "{path}");
        if ["/info", "/blocks/", "/transactions"]
            .iter()
            .any(|asked| path.starts_with(asked))
        {
            assert_eq!(key, &None, "{path}");
            passed_on += 1;
        }
    }
    assert_eq!(passed_on, 6);

    let url = daemon.url.clone();
    drop(node);
    let down = request(&client, &url, Method::GET, "/info", None, None).unwrap();
    assert_eq!(down.status(), StatusCode::SERVICE_UNAVAILABLE);
    let down: Value = serde_json::from_slice(&down.bytes().unwrap()).unwrap();
    assert_eq!(down["error"], 503);
    assert_eq!(application.get("/wallet/status")["isUnlocked"], true);
    daemon.stop();
}

#[test]
fn without_the_setting_nothing_is_passed_on() {
    let (node_dir, dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let node = node(node_dir.path());
    let client = Client::builder().timeout(PATIENCE).build().unwrap();
    let daemon = start(dir.path(), &node.api.url(), "", &client);
    for (key, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(LOCAL_KEY), StatusCode::NOT_FOUND),
    ] {
        for path in ["/info", "/blocks/at/1", "/node/shutdown"] {
            let answer = request(&client, &daemon.url, Method::GET, path, key, None).unwrap();
            assert_eq!(answer.status(), status, "{path}");
        }
    }
    let seen = node.seen.lock().unwrap();
    assert!(seen.iter().all(|(path, _)| path.starts_with("/api/v1/")));
    daemon.stop();
}

/// The limits the daemon applies are those of the node.
#[test]
fn request_bodies_have_the_nodes_limits() {
    let node_dir = tempfile::tempdir().unwrap();
    let node = node(node_dir.path());
    let client = Client::builder().timeout(PATIENCE).build().unwrap();
    let mut checked = 0;
    for route in PASSED_ON
        .iter()
        .filter(|route| route.method == Method::POST)
    {
        // Not mounted without the extra index.
        if route.path.starts_with("/blockchain/") {
            continue;
        }
        for (size, too_large) in [(route.body_limit, false), (route.body_limit + 1, true)] {
            let url = format!("{}{}", node.api.url().trim_end_matches('/'), route.path);
            let answer = client
                .post(url)
                .header("content-type", "application/json")
                .body(" ".repeat(size))
                .send()
                .unwrap();
            assert_ne!(answer.status(), StatusCode::NOT_FOUND, "{}", route.path);
            assert_eq!(
                answer.status() == StatusCode::PAYLOAD_TOO_LARGE,
                too_large,
                "{} {size}",
                route.path
            );
        }
        checked += 1;
    }
    assert!(checked > 10);
}
