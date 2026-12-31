//! Check the daemon against the documented embedded wallet/scan inventory,
//! and drive real hosted commands instead of response-only route stubs.
use crate::support::FakeChain;
use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    Router,
};
use ergo_wallet_protocol::WalletAdminError;
use ergo_wallet_service::engine::{
    MempoolOverlay, NoopMempoolOverlay, TxSubmitError, TxSubmitter, WalletEngineConfig,
};
use ergo_wallet_service::{ChainClient, CommittedTip, RedbWalletStore, WalletService, WalletStore};
use ergo_walletd::{
    api::{router, seed_router, ApiContext},
    config::{ApiKey, Network},
    engine_chain::LifecycleChainAccess,
    host::{SpendingCapabilities, SpendingPreparation, WalletHost},
    tip::CachedNodeTip,
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;
use tower::ServiceExt;

const KEY: &str = "local-wallet-transport-test-key";
const PASSWORD: &str = "local-wallet-secret-marker";
const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

#[derive(Default)]
struct DisabledQueue {
    prepared: AtomicBool,
    fail_refresh: AtomicBool,
    fail_withdrawal: AtomicBool,
    queued: AtomicBool,
}
impl SpendingPreparation for DisabledQueue {
    fn refresh(&self) -> Result<WalletEngineConfig, WalletAdminError> {
        if self.fail_refresh.load(Ordering::SeqCst) {
            return Err(WalletAdminError::NodeUnavailable(
                "private transport detail".into(),
            ));
        }
        self.prepared.store(true, Ordering::SeqCst);
        Ok(WalletEngineConfig {
            network: Network::Testnet.prefix(),
            expose_private_keys: false,
            reemission: None,
            min_relay_fee_nano_erg: 1_000_000,
            max_tx_size_bytes: 90_000,
        })
    }
}
#[async_trait::async_trait]
impl TxSubmitter for DisabledQueue {
    async fn submit_transaction(&self, _: Vec<u8>) -> Result<String, TxSubmitError> {
        unreachable!("cancellation must not submit a transaction")
    }
    async fn private_transaction_status(
        &self,
        tx_id: String,
    ) -> Result<Option<ergo_wallet_protocol::mining::PrivateTransactionEntry>, TxSubmitError> {
        if !self.prepared.load(Ordering::SeqCst) {
            return Err(TxSubmitError {
                reason: "private_mining_unavailable".into(),
                detail: None,
            });
        }
        Ok(self.queued.load(Ordering::SeqCst).then(|| {
            ergo_wallet_protocol::mining::PrivateTransactionEntry {
                tx_id,
                state: "queued".into(),
                reason: None,
                created_at_ms: 0,
                expires_at_ms: None,
                expires_at_height: None,
                priority: 0,
                label: None,
                input_ids: vec![hex::encode([0x45; 32])],
                fee_nano_erg: "0".into(),
                size_bytes: 1,
                validation_cost: 0,
                mined_block_id: None,
                mined_height: None,
            }
        }))
    }
    async fn cancel_private_transaction(&self, _: String) -> Result<(), TxSubmitError> {
        assert!(self.prepared.load(Ordering::SeqCst));
        if self.fail_withdrawal.load(Ordering::SeqCst) {
            return Err(TxSubmitError {
                reason: "node_rpc_failed".into(),
                detail: None,
            });
        }
        self.queued.store(false, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn job_cancellation_refreshes_disabled_queue_and_keeps_inputs_reserved_until_withdrawal() {
    use ergo_wallet_protocol::native::dto::{WalletJobRequest, WalletJobState, WalletJobTask};
    use ergo_wallet_service::engine::jobs;
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn WalletStore> =
        Arc::new(RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap());
    let mut job = jobs::create(
        store.as_ref(),
        WalletJobRequest {
            label: "previously admitted private work".into(),
            task: WalletJobTask::Renew {
                box_ids: vec![hex::encode([0x45; 32])],
            },
            not_before_height: 1,
            expires_at_height: 20,
            max_attempts: 1,
        },
    )
    .unwrap();
    job.state = WalletJobState::Queued;
    job.tx_id = Some(hex::encode([0x46; 32]));
    jobs::save(
        store.as_ref(),
        job.id.parse().unwrap(),
        &jobs::Record {
            job: job.clone(),
            signed_hex: Some("aa".into()),
            last_attempt_height: Some(1),
        },
    )
    .unwrap();
    let queue = Arc::new(DisabledQueue::default());
    queue.queued.store(true, Ordering::SeqCst);
    queue.fail_refresh.store(true, Ordering::SeqCst);
    queue.fail_withdrawal.store(true, Ordering::SeqCst);
    let chain = FakeChain::new(CommittedTip::new(8, [8; 32]));
    let context = context(store.clone(), chain.clone());
    let host = WalletHost::with_spending(
        store.clone(),
        context.service.clone(),
        SpendingCapabilities {
            chain: Arc::new(LifecycleChainAccess::new(store.clone(), chain)),
            preparation: queue.clone(),
            submitter: queue.clone(),
            mempool: Arc::new(NoopMempoolOverlay::new()),
        },
        dir.path(),
        Network::Testnet,
    )
    .unwrap();
    let app = seed_router(context, host, ApiKey::from_test(KEY.as_bytes().to_vec()));
    let path = format!("/api/v1/wallet/mining-jobs/{}/cancel", job.id);

    let (status, body) = request(&app, "POST", &path, Some(KEY), "{}").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["reason"], "node_unavailable");
    assert!(!body.to_string().contains("private transport detail"));
    assert!(queue.queued.load(Ordering::SeqCst));
    assert!(jobs::reserved_inputs(store.as_ref())
        .unwrap()
        .contains(&[0x45; 32]));

    queue.fail_refresh.store(false, Ordering::SeqCst);
    let (status, body) = request(&app, "POST", &path, Some(KEY), "{}").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["reason"], "node_unavailable");
    assert!(queue.queued.load(Ordering::SeqCst));
    assert!(jobs::reserved_inputs(store.as_ref())
        .unwrap()
        .contains(&[0x45; 32]));
    assert_eq!(
        jobs::list(store.as_ref()).unwrap().items[0].state,
        WalletJobState::Queued
    );

    queue.fail_withdrawal.store(false, Ordering::SeqCst);
    let (status, body) = request(&app, "POST", &path, Some(KEY), "{}").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "cancelled");
    assert!(!queue.queued.load(Ordering::SeqCst));
    assert!(!jobs::reserved_inputs(store.as_ref())
        .unwrap()
        .contains(&[0x45; 32]));
}

#[derive(Default)]
struct SpendingSpy {
    refreshes: AtomicUsize,
    submissions: AtomicUsize,
}
impl SpendingPreparation for SpendingSpy {
    fn refresh(&self) -> Result<WalletEngineConfig, WalletAdminError> {
        self.refreshes.fetch_add(1, Ordering::SeqCst);
        Ok(WalletEngineConfig {
            network: Network::Testnet.prefix(),
            expose_private_keys: false,
            reemission: None,
            min_relay_fee_nano_erg: 1_000_000,
            max_tx_size_bytes: 8 * 1024 * 1024,
        })
    }
}
#[async_trait::async_trait]
impl TxSubmitter for SpendingSpy {
    async fn submit_transaction(&self, _: Vec<u8>) -> Result<String, TxSubmitError> {
        self.submissions.fetch_add(1, Ordering::SeqCst);
        Err(TxSubmitError {
            reason: "test_submission_rejected".into(),
            detail: None,
        })
    }
}
fn context(store: Arc<dyn WalletStore>, chain: Arc<dyn ChainClient>) -> ApiContext {
    ApiContext {
        service: Arc::new(WalletService::new(store, chain.clone())),
        network: Network::Testnet,
        tip: Arc::new(CachedNodeTip::new(chain)),
        tip_max_age: ApiContext::default_tip_max_age(Duration::from_secs(15)),
    }
}
fn app(dir: &tempfile::TempDir) -> (Router, Arc<SpendingSpy>, Arc<dyn WalletStore>) {
    app_with(dir, false)
}
fn app_with(
    dir: &tempfile::TempDir,
    message_signing: bool,
) -> (Router, Arc<SpendingSpy>, Arc<dyn WalletStore>) {
    app_with_mempool(dir, message_signing, Arc::new(NoopMempoolOverlay::new()))
}
fn app_with_mempool(
    dir: &tempfile::TempDir,
    message_signing: bool,
    mempool: Arc<dyn MempoolOverlay>,
) -> (Router, Arc<SpendingSpy>, Arc<dyn WalletStore>) {
    let (app, spy, store, _) = app_with_tip(dir, message_signing, mempool);
    (app, spy, store)
}

fn app_with_tip(
    dir: &tempfile::TempDir,
    message_signing: bool,
    mempool: Arc<dyn MempoolOverlay>,
) -> (
    Router,
    Arc<SpendingSpy>,
    Arc<dyn WalletStore>,
    Arc<CachedNodeTip>,
) {
    let store: Arc<dyn WalletStore> = Arc::new(
        RedbWalletStore::open_standalone(dir.path().join("wallet.redb"))
            .unwrap()
            .rebuild_history_on_key_additions(),
    );
    let chain = FakeChain::new(CommittedTip::new(8, [8; 32]));
    let context = context(store.clone(), chain.clone());
    let spy = Arc::new(SpendingSpy::default());
    let host = WalletHost::with_spending(
        store.clone(),
        context.service.clone(),
        SpendingCapabilities {
            chain: Arc::new(LifecycleChainAccess::new(store.clone(), chain)),
            preparation: spy.clone(),
            submitter: spy.clone(),
            mempool,
        },
        dir.path(),
        Network::Testnet,
    )
    .unwrap();
    if message_signing {
        host.allow_message_signing();
    }
    let tip = context.tip.clone();
    (
        seed_router(context, host, ApiKey::from_test(KEY.as_bytes().to_vec())),
        spy,
        store,
        tip,
    )
}

/// While the sync does not get through to the node, both statuses say why.
#[tokio::test]
async fn the_status_names_what_keeps_the_sync_from_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _, store, tip) = app_with_tip(&dir, false, Arc::new(NoopMempoolOverlay::new()));
    let status = async || {
        let (_, native) = request(&app, "GET", "/status", Some(KEY), "").await;
        let (_, scala) = request(&app, "GET", "/wallet/status", Some(KEY), "").await;
        (native["sync"].clone(), scala["error"].clone())
    };
    let set = |state: ergo_wallet_service::RescanState| {
        let mut write = store.begin_write().unwrap();
        write.set_scan_invalidated(false).unwrap();
        write.set_rescan_state(&state).unwrap();
        write.commit().unwrap();
    };
    set(ergo_wallet_service::RescanState::Idle);
    assert_eq!(status().await.1, "");
    tip.note_fault(Some("node returned HTTP 500".into()));
    let (native, scala) = status().await;
    let expected = json!({"type": "unavailable", "detail": "node returned HTTP 500"});
    assert_eq!(native, expected);
    assert_eq!(scala, "node returned HTTP 500");
    // A pass that runs is past it, and one that stopped has its own reason.
    set(ergo_wallet_service::RescanState::Running { from_height: 1 });
    assert_eq!(
        status().await,
        (json!({"type": "syncing"}), json!("rescan_running"))
    );
    let reason = "contradiction".to_string();
    set(ergo_wallet_service::RescanState::Failed { height: 1, reason });
    let failed = (
        json!({"type": "failed"}),
        json!("rescan_failed: contradiction"),
    );
    assert_eq!(status().await, failed);
}

async fn request(
    app: &Router,
    method: &str,
    path: &str,
    key: Option<&str>,
    body: &str,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(key) = key {
        builder = builder.header("api_key", key);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("JSON error or response")
        },
    )
}
/// The native and Scala wallet operations the daemon serves: the wallet,
/// scan, account, PSBT and private-queue routes the node's API documented
/// before it stopped hosting a wallet.
const WALLET_OPERATIONS: &str = include_str!("../fixtures/wallet_operations.txt");

fn operation_paths() -> Vec<(String, String)> {
    WALLET_OPERATIONS
        .lines()
        .filter_map(|line| {
            let (method, path) = line.split_once(' ')?;
            let mut path = path.to_owned();
            for id in ["{scan_id}", "{scanId}"] {
                path = path.replace(id, "1000");
            }
            for id in ["{box_id}", "{boxId}", "{txId}", "{tx_id}"] {
                path = path.replace(id, &"11".repeat(32));
            }
            path = path
                .replace("{job_id}", "not-a-job")
                .replace("{account_id}", "account-id")
                .replace("{psbt_id}", "psbt-id");
            if path == "/wallet/transactionById" {
                path.push_str(&format!("?id={}", "11".repeat(32)));
            }
            Some((method.to_ascii_uppercase(), path))
        })
        .collect()
}

/// A wallet that scanned to height 8, with one transaction each at heights 3, 7
/// and 8.
fn app_with_transactions(dir: &tempfile::TempDir) -> Router {
    app_with_rows(dir, Arc::new(NoopMempoolOverlay::new()), |_| {}).0
}

/// The same wallet with further rows, over a pool.
fn app_with_rows(
    dir: &tempfile::TempDir,
    mempool: Arc<dyn MempoolOverlay>,
    more: impl FnOnce(&redb::WriteTransaction),
) -> (Router, Arc<dyn WalletStore>) {
    use ergo_wallet_service::wallet::tables::{wallet_tx_key, WALLET_TXS};
    let path = dir.path().join("wallet.redb");
    drop(RedbWalletStore::open_standalone(&path).unwrap());
    let db = redb::Database::open(&path).unwrap();
    let write = db.begin_write().unwrap();
    for height in [3, 7, 8] {
        let row = ergo_wallet_service::WalletTransaction {
            tx_id: crate::support::small_transaction_id(height),
            block_height: height,
            block_id: [0; 32],
            wallet_outputs: vec![[1; 32]],
            wallet_inputs: vec![],
        };
        write
            .open_table(WALLET_TXS)
            .unwrap()
            .insert(
                wallet_tx_key(row.block_height, &row.tx_id),
                bincode::serialize(&row).unwrap(),
            )
            .unwrap();
    }
    more(&write);
    write.commit().unwrap();
    drop(db);
    let (app, _, store) = app_with_mempool(dir, false, mempool);
    // The start of the host left the scan marked as invalid at height 0.
    let mut write = store.begin_write().unwrap();
    write.set_scan_invalidated(false).unwrap();
    write.set_scan_cursor(8, Some(&[8; 32])).unwrap();
    write.commit().unwrap();
    (app, store)
}

#[tokio::test]
async fn compat_transaction_lists_filter_by_height_or_confirmations() {
    let dir = tempfile::tempdir().unwrap();
    let app = app_with_transactions(&dir);
    for list in ["/wallet/transactions", "/wallet/transactionsByScanId/10"] {
        for (query, expected) in [
            ("", vec![3, 7, 8]),
            // A transaction in the newest scanned block has no confirmations.
            ("?minConfirmations=0", vec![3, 7, 8]),
            ("?minConfirmations=-1", vec![3, 7, 8]),
            ("?minConfirmations=1", vec![3, 7]),
            ("?minConfirmations=2", vec![3]),
            ("?minConfirmations=9", vec![]),
            ("?maxConfirmations=1", vec![7, 8]),
            ("?minConfirmations=1&maxConfirmations=1", vec![7]),
            ("?minInclusionHeight=7", vec![7, 8]),
            ("?maxInclusionHeight=7", vec![3, 7]),
            ("?minInclusionHeight=4&maxInclusionHeight=7", vec![7]),
            (
                "?minConfirmations=1&maxConfirmations=2147483647",
                vec![3, 7],
            ),
        ] {
            let path = format!("{list}{query}");
            let (status, body) = request(&app, "GET", &path, Some(KEY), "").await;
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            let listed: Vec<_> = body
                .as_array()
                .unwrap()
                .iter()
                .rev()
                .map(|tx| tx["inclusionHeight"].as_u64().unwrap())
                .collect();
            assert_eq!(listed, expected, "{path}");
        }
        for query in [
            "?minConfirmations=1&minInclusionHeight=1",
            "?maxConfirmations=5&maxInclusionHeight=5",
            "?maxConfirmations=-1",
            "?minConfirmations=many",
        ] {
            let path = format!("{list}{query}");
            let (status, _) = request(&app, "GET", &path, Some(KEY), "").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        }
        // The page is taken from the filtered list.
        let path = format!("{list}?minConfirmations=1&offset=1&limit=1");
        let (_, body) = request(&app, "GET", &path, Some(KEY), "").await;
        assert_eq!(body.as_array().unwrap().len(), 1);
        assert_eq!(body[0]["inclusionHeight"], 3);
        assert_eq!(body[0]["numConfirmations"], 5);
    }
}

/// The row of a transaction of the block at `height` that `scans` matched.
fn put_scan_transaction(write: &redb::WriteTransaction, height: u32, scans: &[u16]) {
    use ergo_wallet_service::wallet::tables::{wallet_tx_key, WALLET_SCAN_TXS};
    let row = ergo_wallet_service::ScanTxRecord {
        tx_id: crate::support::small_transaction_id(height),
        block_height: height,
        block_id: [0; 32],
        scan_ids: scans.to_vec(),
        created: vec![],
        spent: vec![],
    };
    write
        .open_table(WALLET_SCAN_TXS)
        .unwrap()
        .insert(
            wallet_tx_key(height, &row.tx_id),
            bincode::serialize(&row).unwrap(),
        )
        .unwrap();
}

/// Register the scan 11, for outputs with the script of [`small_transaction`]
/// ([`crate::node_api::small_transaction`]).
async fn register_scan(app: &Router) {
    let tree = crate::node_api::small_transaction(1).output_candidates[0]
        .ergo_tree_bytes()
        .to_vec();
    let mut value = vec![0x0e, tree.len() as u8];
    value.extend(tree);
    let rule = json!({"predicate": "equals", "register": "R1", "value": hex::encode(value)});
    let body = json!({"scanName": "s", "trackingRule": rule}).to_string();
    let (status, body) = request(app, "POST", "/scan/register", Some(KEY), &body).await;
    assert_eq!((status, &body["scanId"]), (StatusCode::OK, &json!(11)));
}

/// Each transaction's scans are looked up by its key. The rows of the others are
/// not read: one that cannot be read is at a height nobody asks for.
#[tokio::test]
async fn listed_transactions_do_not_read_every_scan_row() {
    use ergo_wallet_service::wallet::tables::{wallet_tx_key, WALLET_SCAN_TXS};
    let dir = tempfile::tempdir().unwrap();
    let (app, _) = app_with_rows(&dir, Arc::new(NoopMempoolOverlay::new()), |write| {
        // Scan 12 is not registered.
        put_scan_transaction(write, 7, &[11, 12]);
        put_scan_transaction(write, 5, &[11]);
        put_scan_transaction(write, 6, &[12]);
        let mut table = write.open_table(WALLET_SCAN_TXS).unwrap();
        let key = wallet_tx_key(2, &[0xee; 32]);
        table.insert(key, vec![0xff]).unwrap();
    });
    register_scan(&app).await;
    let (status, body) = request(&app, "GET", "/wallet/transactions", Some(KEY), "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let scans: Vec<_> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|tx| &tx["scans"])
        .collect();
    assert_eq!(scans, [&json!([10]), &json!([10, 11]), &json!([10])]);
    for (height, expected) in [
        (7, Some(json!([10, 11]))),
        (5, Some(json!([11]))),
        (6, None),
    ] {
        let id = hex::encode(crate::support::small_transaction_id(height));
        let path = format!("/wallet/transactionById?id={id}");
        let (status, body) = request(&app, "GET", &path, Some(KEY), "").await;
        match expected {
            Some(expected) => assert_eq!(body["scans"], expected, "{height}: {body}"),
            None => assert_eq!(status, StatusCode::NOT_FOUND, "{body}"),
        }
    }
}

/// A pool of [`small_transaction`](crate::node_api::small_transaction)s, by the
/// height each has as its number.
struct PoolOf(Vec<u32>, Option<CommittedTip>);

impl MempoolOverlay for PoolOf {
    fn is_spent_by_pool(&self, _: &ergo_primitives::digest::Digest32) -> bool {
        false
    }
    fn pool_spending_tx(
        &self,
        _: &ergo_primitives::digest::Digest32,
    ) -> Option<ergo_primitives::digest::Digest32> {
        None
    }
    fn pool_outputs(
        &self,
    ) -> Arc<
        std::collections::HashMap<ergo_primitives::digest::Digest32, ergo_ser::ergo_box::ErgoBox>,
    > {
        let outputs = self.0.iter().map(|number| {
            let ergo_box = ergo_ser::ergo_box::ErgoBox {
                candidate: crate::node_api::small_transaction(*number)
                    .output_candidates
                    .remove(0),
                transaction_id: ergo_primitives::digest::ModifierId::from_bytes(
                    crate::support::small_transaction_id(*number),
                ),
                index: 0,
            };
            (ergo_box.box_id().unwrap(), ergo_box)
        });
        Arc::new(outputs.collect())
    }
    fn listed_at(&self) -> Option<CommittedTip> {
        self.1.clone()
    }
    fn pool_transaction(&self, id: &ergo_primitives::digest::Digest32) -> Option<Arc<[u8]>> {
        let is_it =
            |number: &&u32| crate::support::small_transaction_id(**number) == *id.as_bytes();
        let transaction = crate::node_api::small_transaction(*self.0.iter().find(is_it)?);
        let mut bytes = ergo_primitives::writer::VlqWriter::new();
        ergo_ser::transaction::write_transaction(&mut bytes, &transaction).unwrap();
        Some(Arc::from(bytes.result()))
    }
}

/// The pool's transactions come from the pool that was read for the listing, not
/// from a further request to the node, which this chain refuses as a node does
/// whose pool is too large. A page is one of the confirmed and the pool's
/// together: no page is longer than `limit`, and none repeats another.
#[tokio::test]
async fn a_scan_listing_with_pool_transactions_is_paged_as_one_list() {
    let dir = tempfile::tempdir().unwrap();
    // This scan has 7 in a block already, and only another one has 5.
    let tip = CommittedTip::new(8, [8; 32]);
    let pool = Arc::new(PoolOf(vec![5, 7, 20, 21], Some(tip)));
    let (app, _) = app_with_rows(&dir, pool, |write| {
        put_scan_transaction(write, 3, &[11]);
        put_scan_transaction(write, 5, &[12]);
        put_scan_transaction(write, 7, &[11, 12]);
    });
    register_scan(&app).await;
    let list = async |query: String| {
        let path = format!("/wallet/transactionsByScanId/11?{query}");
        let (status, body) = request(&app, "GET", &path, Some(KEY), "").await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        let Value::Array(transactions) = body else {
            panic!("{path}: {body}")
        };
        transactions
    };
    let all = list("includeUnconfirmed=true".into()).await;
    let confirmations: Vec<_> = all.iter().map(|tx| &tx["numConfirmations"]).collect();
    assert_eq!(confirmations, [5, 1, 0, 0, 0]);
    let id = |tx: &Value| tx["id"].as_str().unwrap().to_owned();
    let ids: std::collections::BTreeSet<_> = all.iter().map(id).collect();
    let expected = [3, 5, 7, 20, 21].map(crate::support::small_transaction_id);
    assert_eq!(ids, expected.map(hex::encode).into());

    for limit in 1..=6 {
        let mut joined = Vec::new();
        for offset in (0..7).step_by(limit) {
            let query = format!("includeUnconfirmed=true&offset={offset}&limit={limit}");
            let page = list(query).await;
            assert!(page.len() <= limit);
            joined.extend(page);
        }
        assert_eq!(joined, all, "pages of {limit}");
    }
    assert_eq!(list("limit=9".into()).await.len(), 2);

    // The pool's are newer than any block: a bound for the oldest keeps them.
    for (filter, expected) in [
        ("minConfirmations=0", &[5, 1, 0, 0, 0][..]),
        ("minConfirmations=1", &[5, 1]),
        ("minConfirmations=2", &[5]),
        ("maxConfirmations=1", &[1, 0, 0, 0]),
        ("minInclusionHeight=4", &[1, 0, 0, 0]),
        ("maxInclusionHeight=9", &[5, 1, 0, 0, 0]),
        ("maxInclusionHeight=8", &[5, 1]),
    ] {
        let listed = list(format!("includeUnconfirmed=true&{filter}")).await;
        let confirmations: Vec<_> = listed.iter().map(|tx| &tx["numConfirmations"]).collect();
        assert_eq!(confirmations, expected, "{filter}");
    }
}

/// The pool belongs to one block. While the wallet has not read it, a transaction
/// confirmed there is in neither list, so the listing waits.
#[tokio::test(start_paused = true)]
async fn a_scan_listing_with_pool_transactions_is_that_of_one_block() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Arc::new(PoolOf(vec![20], Some(CommittedTip::new(9, [9; 32]))));
    let (app, store) = app_with_rows(&dir, pool, |write| put_scan_transaction(write, 7, &[11]));
    register_scan(&app).await;
    let path = "/wallet/transactionsByScanId/11?includeUnconfirmed=true";
    let (status, body) = request(&app, "GET", path, Some(KEY), "").await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(body["code"], "stale_chain_tip", "{body}");

    let listing = tokio::spawn({
        let app = app.clone();
        async move { request(&app, "GET", path, Some(KEY), "").await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    assert!(!listing.is_finished());
    let mut write = store.begin_write().unwrap();
    write.set_scan_cursor(9, Some(&[9; 32])).unwrap();
    write.commit().unwrap();
    let (status, body) = listing.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[0]["numConfirmations"], 2);
    assert_eq!(body[1]["inclusionHeight"], 9);
}

#[tokio::test]
async fn native_and_compat_inventory_is_mounted_and_auth_precedes_payload_parsing() {
    let dir = tempfile::tempdir().unwrap();
    let (app, spy, _) = app(&dir);
    let operations = operation_paths();
    assert!(
        operations.len() >= 70,
        "the documented wallet inventory must be exercised"
    );
    for (method, path) in operations {
        for key in [None, Some("outbound-node-only-key")] {
            let (status, body) = request(&app, &method, &path, key, "{secret-not-json").await;
            if path.starts_with("/api/v1/") {
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
                assert_eq!(body, json!({"reason":"unauthorized"}));
            } else {
                assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
                assert_eq!(body["code"], "unauthorized");
            }
        }
        // Authenticate the same operation too: a nonexistent route can also
        // reject at the outer middleware, so its authorized surface matters.
        let (status, body) = request(&app, &method, &path, Some(KEY), "{secret-not-json").await;
        assert_ne!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
        if status == StatusCode::NOT_FOUND {
            assert!(
                body["reason"].is_string() || body["error"]["reason"].is_string(),
                "a mounted lookup returns a typed absence: {method} {path}"
            );
        }
        assert!(
            !body.to_string().contains("secret-not-json"),
            "{method} {path}"
        );
    }
    assert_eq!(spy.submissions.load(Ordering::SeqCst), 0);
    assert!(!dir.path().join("wallet").exists());
}

#[tokio::test]
async fn collection_parse_errors_preserve_v1_envelopes_redaction_and_authentication_order() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _, _) = app(&dir);
    for (method, path, body, reason) in [
        (
            "POST",
            "/api/v1/scan/scans",
            "{private-collection-marker",
            "bad_request",
        ),
        (
            "POST",
            "/api/v1/accounts/watch",
            r#"{"address":"private-collection-marker","unknownSecret":"private-collection-marker"}"#,
            "bad_request",
        ),
        (
            "POST",
            "/api/v1/accounts/private-key",
            r#"{"address":"private-collection-marker","acknowledge":"private-collection-marker"}"#,
            "bad_request",
        ),
        (
            "GET",
            "/api/v1/scan/scans?limit=private-collection-marker",
            "",
            "invalid_params",
        ),
        (
            "GET",
            "/api/v1/accounts/watch?limit=private-collection-marker",
            "",
            "invalid_params",
        ),
        (
            "GET",
            "/api/v1/scan/scans/1000/unspent?min_confirmations=private-collection-marker",
            "",
            "invalid_params",
        ),
    ] {
        for key in [None, Some("wrong-local-key")] {
            let (status, response) = request(&app, method, path, key, body).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{method} {path}: {response}"
            );
            assert_eq!(response["reason"], "unauthorized");
        }
        let (status, response) = request(&app, method, path, Some(KEY), body).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{method} {path}: {response}"
        );
        assert_eq!(response["error"]["reason"], reason);
        assert!(response["error"]["message"].is_string());
        assert!(response["error"]["detail"].is_string());
        assert!(response.get("reason").is_none());
        assert!(!response.to_string().contains("private-collection-marker"));
    }
    let oversized = "private-collection-marker".repeat(1024);
    let (status, response) = request(
        &app,
        "POST",
        "/api/v1/accounts/private-key",
        Some(KEY),
        &oversized,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response["error"]["reason"], "bad_request");
    assert!(!response.to_string().contains("private-collection-marker"));

    for content_type in [None, Some("text/plain")] {
        for key in [None, Some(KEY)] {
            let mut builder = Request::builder()
                .method("POST")
                .uri("/api/v1/accounts/watch");
            if let Some(content_type) = content_type {
                builder = builder.header(header::CONTENT_TYPE, content_type);
            }
            if let Some(key) = key {
                builder = builder.header("api_key", key);
            }
            let response = app
                .clone()
                .oneshot(
                    builder
                        .body(Body::from(r#"{"address":"private-collection-marker"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(
                response.status(),
                if key.is_some() {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::UNAUTHORIZED
                }
            );
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let response: Value = serde_json::from_slice(&bytes).unwrap();
            if key.is_some() {
                assert_eq!(response["error"]["reason"], "bad_request");
                assert_eq!(response["error"]["message"], "request body is malformed");
            } else {
                assert_eq!(response["reason"], "unauthorized");
            }
            assert!(!response.to_string().contains("private-collection-marker"));
        }
    }

    let (status, response) = request(
        &app,
        "GET",
        "/api/v1/scan/scans?cursor=invalid",
        Some(KEY),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response["error"]["reason"], "invalid_cursor");
    let (status, response) = request(
        &app,
        "POST",
        "/api/v1/wallet/init",
        Some(KEY),
        "{private-collection-marker",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response["reason"], "bad_request");
    assert!(response.get("error").is_none());
}

#[tokio::test]
async fn locked_wallet_send_uses_the_engine_and_never_submits() {
    let dir = tempfile::tempdir().unwrap();
    let (app, spy, store) = app(&dir);
    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/wallet/restore",
        Some(KEY),
        &json!({"mnemonic":MNEMONIC,"pass":PASSWORD,"derivation":{"type":"eip3"}}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // The fixture has no historical wallet activity. Mark its scan valid so
    // the command reaches the engine's lock gate, rather than the scan gate.
    store.persist_scan_invalidation(false).unwrap();
    let (status,body) = request(&app,"POST","/api/v1/wallet/transactions/send",Some(KEY),&json!({"type":"intent","intent":{"outputs":[{"type":"payment","address":"recipient-not-used-while-locked","value":"1000000"}]}}).to_string()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["reason"], "wallet_locked");
    let (status, body) = request(
        &app,
        "POST",
        "/wallet/payment/send",
        Some(KEY),
        &json!([{"address":"recipient-not-used-while-locked","value":1000000}]).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "wallet_locked");
    assert_eq!(spy.refreshes.load(Ordering::SeqCst), 2);
    assert_eq!(spy.submissions.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn transaction_bodies_have_a_larger_bound_and_private_export_stays_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _, _) = app(&dir);
    let padded = format!("{}{{}}", " ".repeat(20 * 1024));
    let (status, body) = request(
        &app,
        "POST",
        "/api/v1/wallet/transactions/sign",
        Some(KEY),
        &padded,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["reason"], "bad_request");
    let (status, _) = request(&app, "POST", "/wallet/unlock", Some(KEY), &padded).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let oversized = " ".repeat(ergo_walletd::full_api::MAX_WALLET_BODY_BYTES + 1);
    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/wallet/transactions/sign",
        Some(KEY),
        &oversized,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let (status, body) = request(
        &app,
        "POST",
        "/wallet/getPrivateKey",
        Some(KEY),
        r#"{"address":"not-used-while-disabled"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["reason"], "forbidden");
}

#[tokio::test]
async fn wallet_shell_is_public_but_every_wallet_operation_is_private() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _, _) = app(&dir);
    for path in [
        "/",
        "/wallet",
        "/wallet/",
        "/js/wallet-app.js",
        "/js/wallet.js",
        "/js/auth.js",
        "/js/api-client.js",
        "/js/format.js",
        "/js/table.js",
        "/js/token-meta.js",
        "/js/settings.js",
        "/js/wallet-builder.js",
        "/js/wallet-transaction.js",
        "/js/wallet-private.js",
        "/js/wallet-maintenance.js",
        "/tokens.css",
        "/components.css",
        "/dashboard.css",
        "/fonts/inter-variable.woff2",
        "/fonts/jetbrains-mono.woff2",
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            response.headers()[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff"
        );
        assert!(response.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        if path.starts_with("/js/") {
            // A script the daemon does not serve would leave the page blank.
            let source = std::str::from_utf8(&bytes).unwrap();
            for import in source.split("from './").skip(1) {
                let name = import.split('\'').next().unwrap();
                let uri = format!("/js/{name}");
                let request = Request::builder().uri(&uri).body(Body::empty());
                let imported = app.clone().oneshot(request.unwrap()).await.unwrap();
                assert_eq!(imported.status(), StatusCode::OK, "{path} imports {uri}");
            }
        }
        if path == "/js/auth.js" {
            let source = std::str::from_utf8(&bytes).unwrap();
            assert!(source.contains("status === 403) && reason === 'unauthorized'"));
            assert!(source.contains("local_api_key_file"));
            assert!(source.contains("ergo.walletd.apikey"));
            assert!(source.contains("wallet operations"));
            assert!(!source.contains("features (logs"));
            assert!(source.contains("wallet-api-key</code> beside the config"));
            assert!(source.contains("not the node’s api_key"));
            assert!(source.contains("invalid: 'Invalid wallet-api-key'"));
            assert!(source.contains("paste the wallet daemon’s wallet-api-key"));
            assert!(!source.contains("This is not the wallet password."));
        }
        if path.starts_with("/js/wallet") {
            // The explorer is a page of the node's dashboard, not of the daemon.
            let source = std::str::from_utf8(&bytes).unwrap();
            assert!(!source.contains("#explorer/"), "{path}");
        }
        if path == "/js/wallet.js" {
            let source = std::str::from_utf8(&bytes).unwrap();
            assert!(source.contains("Your wallet daemon"));
            assert!(source.contains("sent solely to this wallet daemon"));
            assert!(!source.contains("wallet built into this node"));
            assert!(!source.contains("YOUR NODE WALLET"));
            assert!(source
                .contains("Authorize with the contents of the <code>wallet-api-key</code> file"));
            assert!(!source.contains("Keys remain on your node"));
            // A sealed daemon must offer the unlock form, not a reconnect loop.
            assert!(source.contains("res.data?.sealed"));
        }
        if path == "/js/wallet-transaction.js" {
            let source = std::str::from_utf8(&bytes).unwrap();
            assert!(source.contains("stop both the node and wallet daemon"));
            assert!(source
                .contains("ergo-node wallet-scan-utxo NODE_DATA --wallet-data-dir WALLET_DATA"));
            assert!(!source.contains("wallet-scan-utxo with your data directory"));
        }
    }
    let (status, _) = request(&app, "GET", "/wallet/status", None, "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn default_watch_router_never_mounts_seed_ui_or_wallet_commands() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap());
    let chain = FakeChain::new(CommittedTip::new(8, [8; 32]));
    let watch = router(context(store, chain));
    for (method, path) in [
        (Method::GET, "/"),
        (Method::GET, "/wallet/status"),
        (Method::POST, "/wallet/unlock"),
        (Method::POST, "/api/v1/wallet/transactions/send"),
        (Method::POST, "/api/v1/mining/private-transactions"),
    ] {
        let response = watch
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("api_key", KEY)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            matches!(
                response.status(),
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            ),
            "{path}"
        );
    }
    assert!(!dir.path().join("wallet").exists());
}

#[tokio::test]
async fn unavailable_private_queue_and_future_account_routes_return_typed_errors() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _, _) = app(&dir);
    let (status, body) = request(
        &app,
        "GET",
        "/api/v1/mining/private-transactions",
        Some(KEY),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"reason":"private_mining_unavailable"}));
    for path in ["/api/v1/accounts", "/api/v1/transactions-psbt/example"] {
        let (status, body) = request(&app, "GET", path, Some(KEY), "").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"]["reason"], "route_unavailable");
    }
}

#[tokio::test]
async fn status_and_confirmed_balance_reuse_the_first_node_refresh() {
    let dir = tempfile::tempdir().unwrap();
    let (app, spy, store) = app(&dir);
    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/wallet/restore",
        Some(KEY),
        &json!({"mnemonic":MNEMONIC,"pass":PASSWORD,"derivation":{"type":"eip3"}}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    store.persist_scan_invalidation(false).unwrap();
    for path in [
        "/api/v1/wallet/status",
        "/api/v1/wallet/status",
        "/api/v1/wallet/balance",
        "/api/v1/wallet/balance",
    ] {
        let (status, body) = request(&app, "GET", path, Some(KEY), "").await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
    assert_eq!(
        spy.refreshes.load(Ordering::SeqCst),
        1,
        "only the first read fetches the node's spending context"
    );
    // Unconfirmed balances need the mempool, so they always refresh.
    let (status, body) = request(
        &app,
        "GET",
        "/api/v1/wallet/balance?includeUnconfirmed=true",
        Some(KEY),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(spy.refreshes.load(Ordering::SeqCst), 2);
}

/// An empty pool read that lists only part of the node's pool.
struct PartialPool;
impl MempoolOverlay for PartialPool {
    fn is_spent_by_pool(&self, _: &ergo_primitives::digest::Digest32) -> bool {
        false
    }
    fn pool_spending_tx(
        &self,
        _: &ergo_primitives::digest::Digest32,
    ) -> Option<ergo_primitives::digest::Digest32> {
        None
    }
    fn pool_outputs(
        &self,
    ) -> Arc<
        std::collections::HashMap<ergo_primitives::digest::Digest32, ergo_ser::ergo_box::ErgoBox>,
    > {
        Arc::default()
    }
    fn pool_complete(&self) -> bool {
        false
    }
}

/// The unconfirmed delta says when the pool read is partial, so an
/// incoming amount of `"0"` is not taken as complete. A complete read and a
/// confirmed-only balance are unchanged.
#[tokio::test]
async fn unconfirmed_balance_marks_a_partial_pool_read() {
    for (complete, mempool) in [
        (
            true,
            Arc::new(NoopMempoolOverlay::new()) as Arc<dyn MempoolOverlay>,
        ),
        (false, Arc::new(PartialPool) as Arc<dyn MempoolOverlay>),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (app, _, store) = app_with_mempool(&dir, false, mempool);
        let (status, _) = request(
            &app,
            "POST",
            "/api/v1/wallet/restore",
            Some(KEY),
            &json!({"mnemonic":MNEMONIC,"pass":PASSWORD,"derivation":{"type":"eip3"}}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        store.persist_scan_invalidation(false).unwrap();
        let (status, body) = request(
            &app,
            "GET",
            "/api/v1/wallet/balance?includeUnconfirmed=true",
            Some(KEY),
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["unconfirmed"]["incomingNanoErg"], "0", "{body}");
        if complete {
            assert!(
                body["unconfirmed"].get("mempoolComplete").is_none(),
                "{body}"
            );
        } else {
            assert_eq!(
                body["unconfirmed"]["mempoolComplete"],
                json!(false),
                "{body}"
            );
        }
        let (status, body) = request(&app, "GET", "/api/v1/wallet/balance", Some(KEY), "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["unconfirmed"], Value::Null, "{body}");
    }
}

/// The compat unconfirmed balance has no field to mark a partial pool read,
/// so it answers unavailable while the pool listing is partial, as it did
/// when the node's context was over budget. A complete read and the
/// confirmed balance are unchanged.
#[tokio::test]
async fn compat_unconfirmed_balance_is_unavailable_while_the_pool_read_is_partial() {
    for (complete, mempool) in [
        (
            true,
            Arc::new(NoopMempoolOverlay::new()) as Arc<dyn MempoolOverlay>,
        ),
        (false, Arc::new(PartialPool) as Arc<dyn MempoolOverlay>),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (app, _, store) = app_with_mempool(&dir, false, mempool);
        let (status, _) = request(
            &app,
            "POST",
            "/api/v1/wallet/restore",
            Some(KEY),
            &json!({"mnemonic":MNEMONIC,"pass":PASSWORD,"derivation":{"type":"eip3"}}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        store.persist_scan_invalidation(false).unwrap();
        let (status, body) = request(
            &app,
            "GET",
            "/wallet/balances/withUnconfirmed",
            Some(KEY),
            "",
        )
        .await;
        if complete {
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["balance"], json!(0), "{body}");
        } else {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert_eq!(
                body,
                json!({"error": 503, "reason": "service.unavailable", "detail": null,
                       "code": "node_unavailable"}),
                "{body}"
            );
        }
        let (status, body) = request(&app, "GET", "/wallet/balances", Some(KEY), "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

/// The Rosen Intents reference sample quote (testnet, 384 bytes).
fn rosen_quote() -> Vec<u8> {
    let mut b = b"rosen-intents/quote".to_vec();
    b.extend_from_slice(&[1, 0x10]);
    b.extend_from_slice(&[0x11; 32]);
    b.push(0);
    b.extend_from_slice(&100_000_000u64.to_be_bytes());
    b.extend_from_slice(&1_793_000_000_000u64.to_be_bytes());
    for fill in [0x22, 0x33, 0x44] {
        b.extend_from_slice(&[fill; 32]);
    }
    b.extend_from_slice(&100_000_000u64.to_be_bytes());
    b.extend_from_slice(&290_000_000_000u64.to_be_bytes());
    b.extend_from_slice(&15u16.to_be_bytes());
    b.extend_from_slice(&[0x55; 32]);
    b.extend_from_slice(&1u64.to_be_bytes());
    for s in ["ethereum", "0x11", "0xdac1", "monero", "4AdU", "native"] {
        b.extend_from_slice(&(s.len() as u16).to_be_bytes());
        b.extend_from_slice(s.as_bytes());
    }
    b
}

fn maker_message() -> Value {
    json!({"vaultBoxId": "01".repeat(32), "side": 0, "priceNum": 1005, "priceDen": 2000,
           "minIn": 1000, "maxIn": 1_000_000_000, "expiryHeight": 1_200_010, "execFee": 1_000_000})
}

fn hex_n<const N: usize>(v: &Value) -> [u8; N] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[tokio::test]
async fn message_signing_is_off_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _, _) = app(&dir);
    let body = json!({"scheme": "kadia-maker-quote-v1", "key": {"path": "m/44'/429'/0'/0/0"},
                      "message": maker_message(), "allowSpendKey": true});
    let (status, body) = request(
        &app,
        "POST",
        "/api/v1/wallet/messages/sign",
        Some(KEY),
        &body.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["reason"], "sensitive_op_disabled");
    assert!(body["detail"].as_str().unwrap().contains("message_signing"));
}

#[tokio::test]
async fn message_signing_signs_named_schemes_with_tracked_keys_only() {
    use ergo_wallet_service::engine::message_sign::{
        verify_maker_quote, verify_rosen_quote, MakerQuote, SchnorrSig,
    };
    const SIGN: &str = "/api/v1/wallet/messages/sign";
    let dir = tempfile::tempdir().unwrap();
    let (app, spy, _) = app_with(&dir, true);
    let sign = |body: Value| {
        let app = app.clone();
        async move { request(&app, "POST", SIGN, Some(KEY), &body.to_string()).await }
    };
    let maker = |key: Value, allow: bool| json!({"scheme": "kadia-maker-quote-v1", "key": key, "message": maker_message(), "allowSpendKey": allow});
    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/wallet/restore",
        Some(KEY),
        &json!({"mnemonic":MNEMONIC,"pass":PASSWORD,"derivation":{"type":"eip3"}}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Locked.
    let (status, body) = sign(maker(json!({"path": "m/44'/429'/0'/0/0"}), true)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "wallet_locked");
    // An unknown scheme is refused before any key is touched, even locked.
    let (status, body) =
        sign(json!({"scheme": "raw", "key": {"path": "m"}, "message": "00"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["detail"]
        .as_str()
        .unwrap()
        .contains("unknown signing scheme"));

    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/wallet/unlock",
        Some(KEY),
        &json!({"pass": PASSWORD}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, addresses) = request(&app, "GET", "/api/v1/wallet/addresses", Some(KEY), "").await;
    let first = addresses["items"][0]["address"]
        .as_str()
        .unwrap()
        .to_owned();

    // The first key holds the funds: refused without allowSpendKey.
    let (status, body) = sign(maker(json!({"address": first}), false)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body["detail"].as_str().unwrap().contains("allowSpendKey"));
    let (status, body) = sign(maker(json!({"address": first}), true)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["address"], first);
    let quote = MakerQuote {
        vault_box_id: [1; 32],
        side: 0,
        price_num: 1005,
        price_den: 2000,
        min_in: 1000,
        max_in: 1_000_000_000,
        expiry_height: 1_200_010,
        exec_fee: 1_000_000,
    };
    let q: [u8; 33] = hex_n(&body["publicKey"]);
    let sig = SchnorrSig {
        a: hex_n(&body["a"]),
        z: hex_n(&body["z"]),
    };
    assert!(verify_maker_quote(&q, &quote, &sig));
    assert_eq!(body["signedMessage"], hex::encode(quote.message()));
    let mut moved = quote;
    moved.vault_box_id = [2; 32];
    assert!(!verify_maker_quote(&q, &moved, &sig));

    // A separate derived key signs without the flag, named by its path.
    let (status, body) = request(
        &app,
        "POST",
        "/wallet/deriveKey",
        Some(KEY),
        &json!({"derivationPath": "m/44'/429'/0'/0/1", "fresh": true}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let quote_key = body["address"].as_str().unwrap().to_owned();
    let path = json!({"path": "m/44'/429'/0'/0/1"});
    let rosen = rosen_quote();
    let (status, body) = sign(json!({"scheme": "rosen-intents-quote-v1", "key": path,
        "message": {"quote": hex::encode(&rosen)}}))
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["address"], quote_key);
    let q2: [u8; 33] = hex_n(&body["publicKey"]);
    assert_ne!(q2, q, "a different key from the first address");
    let h: [u8; 32] = hex_n(&body["signedMessage"]);
    let sig: [u8; 65] = hex_n(&body["signature"]);
    let sig = SchnorrSig {
        a: sig[..33].try_into().unwrap(),
        z: sig[33..].try_into().unwrap(),
    };
    assert!(verify_rosen_quote(&q2, &h, &sig));
    assert!(!verify_rosen_quote(&q, &h, &sig), "the wrong key");

    // A bare hash, a quote with another domain, a mainnet quote: refused.
    let mut domain = rosen.clone();
    domain[0] ^= 1;
    let mut mainnet = rosen.clone();
    mainnet[20] = 0;
    for bad in [h.to_vec(), domain, mainnet] {
        let (status, body) = sign(json!({"scheme": "rosen-intents-quote-v1", "key": path,
            "message": {"quote": hex::encode(bad)}}))
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    // A maker message with an unknown field, or of the other scheme.
    let mut extra = maker_message();
    extra["raw"] = json!("00");
    for (scheme, message) in [
        ("kadia-maker-quote-v1", extra),
        (
            "kadia-maker-quote-v1",
            json!({"quote": hex::encode(&rosen)}),
        ),
    ] {
        let (status, body) = sign(json!({"scheme": scheme, "key": path, "message": message})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    // Keys the wallet does not track, and ambiguous key selectors.
    let (status, body) = sign(maker(json!({"path": "m/44'/429'/0'/0/7"}), true)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    // The secp256k1 generator: a valid key no wallet derives.
    let generator: [u8; 33] =
        hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap()
            .try_into()
            .unwrap();
    let stranger =
        ergo_wallet::address::pubkey_to_p2pk_address(&generator, Network::Testnet.prefix())
            .unwrap();
    let (status, body) = sign(maker(json!({"address": stranger}), true)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = sign(maker(
        json!({"address": first, "path": "m/44'/429'/0'/0/1"}),
        true,
    ))
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // Locked again: refused.
    let (status, _) = request(&app, "POST", "/api/v1/wallet/lock", Some(KEY), "").await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = sign(json!({"scheme": "rosen-intents-quote-v1", "key": path,
        "message": {"quote": hex::encode(&rosen)}}))
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(spy.submissions.load(Ordering::SeqCst), 0);
}
