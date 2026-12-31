//! Real node chain routes and the daemon's owned spending adapters.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use ergo_api::types::{ApiInfo, ApiWeightFunction, SubmitError, SubmitMode};
use ergo_node::node::wallet_bridge::InProcessChainClient;
use ergo_node::snapshot::{NodeSnapshot, SnapshotHandle, SnapshotPublisher};
use ergo_primitives::digest::{Digest32, ModifierId};
use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::autolykos::AutolykosSolution;
use ergo_ser::block_transactions::{write_block_transactions, BlockTransactions};
use ergo_ser::ergo_box::{serialize_ergo_box, ErgoBox, ErgoBoxCandidate};
use ergo_ser::ergo_tree::read_ergo_tree;
use ergo_ser::header::{serialize_header, Header};
use ergo_ser::input::{ContextExtension, Input, SpendingProof};
use ergo_ser::modifier_id::{compute_section_id, TYPE_BLOCK_TRANSACTIONS};
use ergo_ser::register::AdditionalRegisters;
use ergo_ser::transaction::{read_transaction, transaction_id, write_transaction, Transaction};
use ergo_state::store::StateStore;
use ergo_wallet_protocol::chain as wire;
use ergo_wallet_service::engine::{
    ChainAccessError, MempoolOverlay, TxSubmitter, WalletChainAccess,
};
use ergo_wallet_service::{ChainClient, ChainClientError, CommittedTip, RedbWalletStore};
use ergo_walletd::chain_http::HttpChainClient;
use ergo_walletd::config::{ApiKey, Network};
use ergo_walletd::host::SpendingPreparation;
use ergo_walletd::spending::RemoteSpendingAccess;

use super::node_api::{serve_node_client_with_governor, NODE_API_KEY};

fn serve_node_client(client: Arc<dyn ChainClient>) -> super::node_api::NodeApi {
    serve_node_client_with_governor(
        client,
        ergo_api::v1::GovernorConfig {
            burst: 10_000.0,
            refill_per_sec: 10_000.0,
            ..Default::default()
        },
    )
}

pub(super) struct SnapshotRead(pub(super) SnapshotHandle);
impl ergo_api::NodeReadState for SnapshotRead {
    fn info(&self) -> ergo_api::types::ApiInfo {
        self.0.load().info.clone()
    }
    fn status(&self) -> ergo_api::types::ApiStatus {
        self.0.load().status.clone()
    }
    fn tip(&self) -> ergo_api::types::ApiTip {
        self.0.load().tip.clone()
    }
    fn sync(&self) -> ergo_api::types::ApiSyncStatus {
        self.0.load().sync.clone()
    }
    fn peers(&self) -> Vec<ergo_api::types::ApiPeer> {
        self.0.load().peers.clone()
    }
    fn mempool_summary(&self) -> ergo_api::types::ApiMempoolSummary {
        self.0.load().mempool.clone()
    }
    fn mempool_transactions(&self) -> ergo_api::types::ApiMempoolTransactions {
        (*self.0.load().mempool_transactions).clone()
    }
    fn mempool_transaction(&self, _: &str) -> Option<ergo_api::types::ApiMempoolTransaction> {
        None
    }
    fn health(&self) -> ergo_api::types::ApiHealth {
        self.0.load().health.clone()
    }
}

fn serve_node_with_stored_queue(
    client: Arc<dyn ChainClient>,
    snapshot: SnapshotHandle,
    queue: Arc<ergo_mining::private_queue::PrivateTransactionQueue>,
) -> super::node_api::NodeApi {
    let auth = Arc::new(
        ergo_api::auth::ApiSecurity::new(ergo_api::auth::ApiSecurity::hash_key(NODE_API_KEY))
            .unwrap(),
    );
    let auth = ergo_api::v1::V1AuthConfig::new(Some(auth)).into_shared();
    let governor = ergo_api::v1::Governor::new(ergo_api::v1::GovernorConfig {
        burst: 10_000.0,
        refill_per_sec: 10_000.0,
        ..Default::default()
    })
    .unwrap();
    let chain = ergo_node::node::wallet_bridge::WalletChainAdapter::new(client).into_dyn();
    let router = ergo_api::v1::wallet_chain_router(
        ergo_api::v1::WalletChainState::with_chain(chain),
        governor.clone(),
        auth.clone(),
    );
    let operator = ergo_api::v1::operator::operator_router(
        ergo_api::v1::operator::OperatorState {
            blocking: ergo_api::v1::BlockingReads::new(Default::default()).unwrap(),
            read: Arc::new(SnapshotRead(snapshot)),
            chain: None,
            admin: None,
            mining: None,
            private_queue: Some(Arc::new(
                ergo_node::node::wallet_bridge::StoredPrivateQueueBridge::new(queue),
            )),
            network: Network::Mainnet.prefix(),
        },
        governor,
        auth,
    );
    super::node_api::serve_node_router(router.merge(operator))
}

pub(super) const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const LOCAL_KEY: &str = "daemon-spending-local-credential";

pub(super) fn phrase_key() -> [u8; 33] {
    let mnemonic = ergo_wallet::mnemonic::Mnemonic::import(PHRASE).unwrap();
    let seed = mnemonic.to_seed("");
    let master =
        ergo_wallet::extended_key::ExtendedSecretKey::derive_master_key(&seed[..]).unwrap();
    master
        .derive_at_path(&ergo_wallet::derivation::DerivationPath::eip3_first_address())
        .unwrap()
        .public_key()
        .compressed_bytes()
}

pub(super) struct VerifyingSubmit {
    pub(super) pk: [u8; 33],
    pub(super) input: [u8; 32],
    pub(super) signed: std::sync::Mutex<Vec<Vec<u8>>>,
}

#[async_trait::async_trait]
impl ergo_api::NodeSubmit for VerifyingSubmit {
    async fn submit_transaction(
        &self,
        bytes: Vec<u8>,
        _mode: SubmitMode,
    ) -> Result<String, SubmitError> {
        let tx = read_transaction(&mut VlqReader::new(&bytes)).unwrap();
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.inputs[0].box_id.as_bytes(), &self.input);
        assert!(!tx.inputs[0].spending_proof.proof.is_empty());
        assert!(ergo_sigma::verify::verify_sigma_proof(
            &ergo_ser::sigma_value::SigmaBoolean::ProveDlog(
                ergo_primitives::group_element::GroupElement::from(self.pk)
            ),
            &tx.inputs[0].spending_proof.proof,
            &ergo_ser::transaction::bytes_to_sign(&tx).unwrap()
        )
        .unwrap());
        self.signed.lock().unwrap().push(bytes);
        Ok(hex::encode(transaction_id(&tx).unwrap().as_bytes()))
    }
    async fn submit_transaction_json(
        &self,
        input: ergo_api::compat::types::ScalaTransactionInput,
        mode: SubmitMode,
    ) -> Result<String, SubmitError> {
        let bytes = ergo_node::api_bridge::decode_scala_transaction(&input).unwrap();
        self.submit_transaction(bytes, mode).await
    }
}

/// The reference engine only builds; it never submits.
struct BuildOnly;

#[async_trait::async_trait]
impl ergo_wallet_service::engine::TxSubmitter for BuildOnly {
    async fn submit_transaction(
        &self,
        _: Vec<u8>,
    ) -> Result<String, ergo_wallet_service::engine::TxSubmitError> {
        panic!("the reference engine must not submit")
    }
}

/// The node's snapshot pool as the engine's mempool overlay.
struct PoolOverlay(Arc<dyn ergo_api::MempoolView>);

impl ergo_wallet_service::engine::MempoolOverlay for PoolOverlay {
    fn is_spent_by_pool(&self, box_id: &Digest32) -> bool {
        self.0.is_spent_by_pool(box_id)
    }

    fn pool_spending_tx(&self, box_id: &Digest32) -> Option<Digest32> {
        self.0.pool_spending_tx(box_id)
    }

    fn pool_outputs(&self) -> Arc<std::collections::HashMap<Digest32, ErgoBox>> {
        self.0.pool_outputs()
    }

    fn box_snapshot(
        &self,
        committed_ids: &[Digest32],
    ) -> ergo_wallet_service::engine::mempool::MempoolBoxSnapshot {
        let snapshot = self.0.box_snapshot(committed_ids);
        ergo_wallet_service::engine::mempool::MempoolBoxSnapshot {
            outputs: snapshot.outputs,
            spent_box_ids: snapshot.spent_box_ids,
            complete: true,
        }
    }
}

async fn daemon_request(
    app: &axum::Router,
    path: &str,
    body: serde_json::Value,
) -> (axum::http::StatusCode, serde_json::Value) {
    use tower::ServiceExt;
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(path)
                .header("api_key", LOCAL_KEY)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn fund_wallet(wallet: &dyn ergo_wallet_service::WalletStore, input: &ErgoBox, tip: [u8; 32]) {
    use ergo_wallet_service::wallet::types::OwnedBlockOutput;
    let keys = wallet
        .read()
        .unwrap()
        .tracked_pubkeys_with_paths()
        .unwrap()
        .into_iter()
        .map(|(index, pk, _)| (index, pk))
        .collect::<std::collections::BTreeMap<_, _>>();
    let trees = keys
        .values()
        .map(|pk| {
            let mut tree = vec![0x00, 0x08, 0xcd];
            tree.extend(pk);
            tree
        })
        .collect();
    let block = ergo_wallet_service::wallet::scan::RescanBlock {
        block_id: tip,
        txs: vec![ergo_wallet_service::wallet::scan::RescanTx {
            tx_id: *input.transaction_id.as_bytes(),
            inputs: Vec::new(),
            outputs: vec![OwnedBlockOutput {
                box_id: *input.box_id().unwrap().as_bytes(),
                output_index: input.index,
                ergo_tree_bytes: input.candidate.ergo_tree_bytes().to_vec(),
                value: input.candidate.value,
                assets: Vec::new(),
                miner_reward_pubkey: None,
                box_bytes: serialize_ergo_box(input).unwrap(),
            }],
        }],
    };
    let mut write = wallet.begin_write().unwrap();
    write
        .apply_rescan_block(1, &trees, &keys, &block, None)
        .unwrap();
    write.finish_rescan(0).unwrap();
    write.commit().unwrap();
    assert_eq!(
        wallet.read().unwrap().unspent_boxes().unwrap().len(),
        1,
        "funding payload must add the tracked input"
    );
}

pub(super) fn transaction() -> Transaction {
    let tree = read_ergo_tree(&mut VlqReader::new(
        &hex::decode("0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap(),
    ))
    .unwrap();
    Transaction {
        inputs: vec![Input {
            box_id: Digest32::from_bytes([0x31; 32]),
            spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty()).unwrap(),
        }],
        data_inputs: Vec::new(),
        output_candidates: vec![ErgoBoxCandidate::new(
            10_000_000,
            tree,
            1,
            Vec::new(),
            AdditionalRegisters::empty(),
        )
        .unwrap()],
    }
}

fn bytes(tx: &Transaction) -> Vec<u8> {
    let mut w = VlqWriter::new();
    write_transaction(&mut w, tx).unwrap();
    w.result()
}

fn apply_empty_block(store: &mut StateStore, height: u32, parent: [u8; 32]) -> [u8; 32] {
    apply_block(store, height, parent, vec![transaction()])
}

/// Apply a block that lists `transactions`. The state stays as it is.
pub(super) fn apply_block(
    store: &mut StateStore,
    height: u32,
    parent: [u8; 32],
    transactions: Vec<Transaction>,
) -> [u8; 32] {
    let miner: [u8; 33] =
        hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap()
            .try_into()
            .unwrap();
    let header = Header {
        version: 2,
        parent_id: ModifierId::from_bytes(parent),
        ad_proofs_root: Digest32::from_bytes([0; 32]),
        transactions_root: crate::support::transactions_root(&transactions),
        state_root: store.root_digest(),
        timestamp: 1_000_000 + u64::from(height),
        extension_root: Digest32::from_bytes([0; 32]),
        n_bits: 16842752,
        height,
        votes: [0; 3],
        unparsed_bytes: Vec::new(),
        solution: AutolykosSolution::V2 {
            pk: ergo_primitives::group_element::GroupElement::from(miner),
            nonce: [height as u8; 8],
        },
    };
    let (header_bytes, id) = serialize_header(&header).unwrap();
    store.store_header(id.as_bytes(), &header_bytes).unwrap();
    let mut writer = VlqWriter::new();
    write_block_transactions(
        &mut writer,
        &BlockTransactions {
            header_id: id,
            transactions,
        },
    )
    .unwrap();
    let section = compute_section_id(
        TYPE_BLOCK_TRANSACTIONS,
        id.as_bytes(),
        header.transactions_root.as_bytes(),
    );
    store
        .store_block_section(&section, &writer.result())
        .unwrap();
    let root = store.root_digest();
    store
        .apply_block_unchecked_for_test(height, id.as_bytes(), &root, &[])
        .unwrap();
    *id.as_bytes()
}

pub(super) fn publication(store: &StateStore, tx: &Transaction, sequence: u64) -> NodeSnapshot {
    let info = ApiInfo {
        agent_name: "test".into(),
        node_name: "test".into(),
        network: "mainnet".into(),
        version: "test".into(),
        started_at_unix_ms: 0,
        uptime_seconds: 0,
        target_block_interval_ms: 120_000,
    };
    let mut snapshot = NodeSnapshot::empty(info, ApiWeightFunction::default());
    let (height, id) = store.reader_handle().committed_tip().unwrap().unwrap();
    snapshot.publication_sequence = sequence;
    snapshot.tip.best_full_block.height = height;
    snapshot.tip.best_full_block.header_id = hex::encode(id);
    snapshot.pool_full_txs = Arc::new(vec![(
        Digest32::from_bytes(*transaction_id(tx).unwrap().as_bytes()),
        Arc::from(bytes(tx)),
    )]);
    snapshot
}

fn published(store: &StateStore, tx: &Transaction) -> SnapshotHandle {
    let snapshot = publication(store, tx, 1);
    let publisher = SnapshotPublisher::new(
        snapshot.info.clone(),
        Instant::now(),
        ApiWeightFunction::default(),
    );
    let handle = publisher.handle();
    handle.store(Arc::new(snapshot));
    handle
}

fn client(url: &str) -> Arc<HttpChainClient> {
    Arc::new(
        HttpChainClient::new(
            reqwest::Url::parse(url).unwrap(),
            ApiKey::from_test(NODE_API_KEY.to_vec()),
        )
        .unwrap(),
    )
}

struct TypedSubmit;
#[async_trait::async_trait]
impl ergo_api::NodeSubmit for TypedSubmit {
    async fn submit_transaction(
        &self,
        bytes: Vec<u8>,
        _mode: SubmitMode,
    ) -> Result<String, SubmitError> {
        let tx = read_transaction(&mut VlqReader::new(&bytes)).unwrap();
        if tx.inputs[0].spending_proof.proof.is_empty() {
            return Err(SubmitError {
                reason: "unresolved_input".into(),
                detail: Some("missing committed input".into()),
            });
        }
        Ok(hex::encode(transaction_id(&tx).unwrap().as_bytes()))
    }
    async fn submit_transaction_json(
        &self,
        _input: ergo_api::compat::types::ScalaTransactionInput,
        _mode: SubmitMode,
    ) -> Result<String, SubmitError> {
        Err(SubmitError {
            reason: "unsupported".into(),
            detail: None,
        })
    }
}

#[test]
fn real_node_owned_spending_context_authenticates_pool_params_rules_and_inputs() {
    let node_dir = tempfile::tempdir().unwrap();
    let wallet_dir = tempfile::tempdir().unwrap();
    let tx = transaction();
    let committed_box = ErgoBox::new(
        tx.output_candidates[0].clone(),
        ModifierId::from_bytes([0x61; 32]),
        0,
    );
    let id = *committed_box.box_id().unwrap().as_bytes();
    let mut store = StateStore::open(&node_dir.path().join("state.redb")).unwrap();
    store
        .initialize_genesis(&[(id, serialize_ergo_box(&committed_box).unwrap())])
        .unwrap();
    let tip = apply_empty_block(&mut store, 1, [0; 32]);
    let pool = published(&store, &tx);
    let rules = ergo_validation::ReemissionRuleInputs::from_chain_spec(
        &ergo_chain_spec::ChainSpec::mainnet(),
        true,
    )
    .unwrap();
    let provider = InProcessChainClient::from_chain_reader(
        store.reader_handle(),
        Arc::new(TypedSubmit),
        false,
        Some(rules.clone()),
    )
    .with_spending_context(pool.clone(), 2_500_000, 55_000, None);
    let node = serve_node_client(Arc::new(provider));
    let http = client(&node.url());
    let wallet =
        Arc::new(RedbWalletStore::open_standalone(wallet_dir.path().join("wallet.redb")).unwrap());
    let remote = RemoteSpendingAccess::new(wallet, http.clone(), Network::Mainnet);
    let config = remote.refresh().unwrap();
    assert_eq!(config.min_relay_fee_nano_erg, 2_500_000);
    assert_eq!(config.max_tx_size_bytes, 55_000);
    assert_eq!(config.reemission, Some(rules));
    let view = remote.signing_view().unwrap();
    assert_eq!(view.tip(), CommittedTip::new(1, tip));
    assert_eq!(
        view.state_context().previous_state_digest,
        store.root_digest()
    );
    assert_eq!(
        view.active_params(),
        &store
            .reader_handle()
            .committed_snapshot()
            .unwrap()
            .unwrap()
            .active_params()
            .unwrap()
    );
    assert_eq!(view.lookup_utxo(&id).unwrap(), Some(committed_box));
    let pool_tx_id = Digest32::from_bytes(*transaction_id(&tx).unwrap().as_bytes());
    assert_eq!(
        remote.pool_spending_tx(&tx.inputs[0].box_id),
        Some(pool_tx_id)
    );
    assert_eq!(remote.pool_outputs().len(), 1);
    assert!(!remote.is_pruned());
    assert!(!remote.private_mining_configured());
    assert!(remote.read_block_at_supported().unwrap());
    assert_eq!(remote.read_block_at(1).unwrap().unwrap().txs.len(), 1);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let rejection = runtime
        .block_on(remote.submit_transaction(bytes(&tx)))
        .unwrap_err();
    assert_eq!(rejection.reason, "unresolved_input");
    assert_eq!(rejection.detail.as_deref(), Some("missing committed input"));

    let mut invalid = publication(&store, &tx, 2);
    invalid.tip.best_full_block.header_id = "ab".repeat(32);
    pool.store(Arc::new(invalid));
    assert!(remote.refresh().is_err());
    assert!(matches!(
        remote.signing_view(),
        Err(ChainAccessError::Unsupported)
    ));
    // Previously returned views remain owned, and do not get rewritten by a refresh.
    assert_eq!(view.tip(), CommittedTip::new(1, tip));
    let new_tip = apply_empty_block(&mut store, 2, tip);
    let stale = view.lookup_utxo(&id);
    assert!(
        matches!(stale, Err(ChainAccessError::StaleTip { .. })),
        "{stale:?}"
    );
    assert!(matches!(
        http.block_at(1, CommittedTip::new(1, tip)),
        Err(ChainClientError::Conflict)
    ));
    assert!(matches!(
        http.admit_transaction(wire::SubmitRequest {
            transaction: hex::encode(bytes(&tx)),
            snapshot_id: Some(hex::encode(tip))
        }),
        Err(ChainClientError::Conflict)
    ));
    assert_ne!(new_tip, tip);
    store
        .test_force_set_minimal_full_block_height_unsafe(2)
        .unwrap();
    assert_eq!(
        http.block_at(1, CommittedTip::new(2, new_tip)).unwrap_err(),
        ChainClientError::HistoryPruned {
            minimum_height: Some(2)
        }
    );
}

#[test]
fn real_spending_context_requires_operator_auth_and_declines_network_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let wallet_dir = tempfile::tempdir().unwrap();
    let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
    store.initialize_genesis(&[]).unwrap();
    apply_empty_block(&mut store, 1, [0; 32]);
    let tx = transaction();
    let provider = InProcessChainClient::from_chain_reader(
        store.reader_handle(),
        None::<Arc<dyn ergo_api::NodeSubmit>>,
        false,
        None,
    )
    .with_spending_context(published(&store, &tx), 1_000_000, 90_000, None);
    let node = serve_node_client(Arc::new(provider));
    let bad = HttpChainClient::new(
        reqwest::Url::parse(&node.url()).unwrap(),
        ApiKey::from_test(b"wrong-key".to_vec()),
    )
    .unwrap();
    assert_eq!(
        bad.spending_context().unwrap_err(),
        ChainClientError::Unauthorized
    );
    let wallet =
        Arc::new(RedbWalletStore::open_standalone(wallet_dir.path().join("wallet.redb")).unwrap());
    let remote = RemoteSpendingAccess::new(wallet, client(&node.url()), Network::Testnet);
    assert!(remote.refresh().is_err());
    assert!(matches!(
        remote.signing_view(),
        Err(ChainAccessError::Unsupported)
    ));
}

#[test]
fn context_response_retains_its_admission_until_body_is_dropped() {
    use tower::ServiceExt;
    let dir = tempfile::tempdir().unwrap();
    let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
    store.initialize_genesis(&[]).unwrap();
    apply_empty_block(&mut store, 1, [0; 32]);
    let tx = transaction();
    let provider = Arc::new(
        InProcessChainClient::from_chain_reader(
            store.reader_handle(),
            None::<Arc<dyn ergo_api::NodeSubmit>>,
            false,
            None,
        )
        .with_spending_context(published(&store, &tx), 1_000_000, 90_000, None),
    );
    let chain = ergo_node::node::wallet_bridge::WalletChainAdapter::new(provider).into_dyn();
    let auth = Arc::new(
        ergo_api::auth::ApiSecurity::new(ergo_api::auth::ApiSecurity::hash_key(NODE_API_KEY))
            .unwrap(),
    );
    let app = ergo_api::v1::wallet_chain_router(
        ergo_api::v1::WalletChainState::with_chain(chain),
        ergo_api::v1::Governor::new(ergo_api::v1::GovernorConfig {
            burst: 10_000.0,
            ..Default::default()
        })
        .unwrap(),
        ergo_api::v1::V1AuthConfig::new(Some(auth)).into_shared(),
    );
    let request = || {
        axum::http::Request::builder()
            .uri("/api/v1/wallet-sync/spending-context")
            .header("api_key", std::str::from_utf8(NODE_API_KEY).unwrap())
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let first = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(first.status(), axum::http::StatusCode::OK);
        let rejected = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(
            rejected.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        // The request form is refused before its body is read: a malformed
        // body gets the in-flight 503, not the 400 that parsing gives.
        let malformed = || {
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/v1/wallet-sync/spending-context")
                .header("api_key", std::str::from_utf8(NODE_API_KEY).unwrap())
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{"))
                .unwrap()
        };
        let waiting = app.clone().oneshot(malformed()).await.unwrap();
        assert_eq!(
            waiting.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        // Merely returning the Response does not release the full-pool budget.
        drop(first);
        let parsed = app.clone().oneshot(malformed()).await.unwrap();
        assert_eq!(parsed.status(), axum::http::StatusCode::BAD_REQUEST);
        let next = app.oneshot(request()).await.unwrap();
        assert_eq!(next.status(), axum::http::StatusCode::OK);
    });
}

#[test]
fn daemon_and_in_process_engine_build_same_transaction_and_remote_send_verifies_proofs() {
    use ergo_wallet_service::engine::{
        RescanCoordinator, WalletEngine, WalletEngineConfig, WalletEngineParts,
    };
    use ergo_wallet_service::{WalletService, WalletStore};
    use ergo_walletd::host::{SpendingCapabilities, WalletHost};
    let node_dir = tempfile::tempdir().unwrap();
    let wallet_dir = tempfile::tempdir().unwrap();
    let reference_dir = tempfile::tempdir().unwrap();
    let pk = phrase_key();
    let mut tree = vec![0x00, 0x08, 0xcd];
    tree.extend(pk);
    let tree = read_ergo_tree(&mut VlqReader::new(&tree)).unwrap();
    let input = ErgoBox::new(
        ErgoBoxCandidate::new(
            100_000_000,
            tree,
            0,
            Vec::new(),
            AdditionalRegisters::empty(),
        )
        .unwrap(),
        ModifierId::from_bytes([0x62; 32]),
        0,
    );
    let input_id = *input.box_id().unwrap().as_bytes();
    let mut node_store = StateStore::open(&node_dir.path().join("state.redb")).unwrap();
    node_store
        .initialize_genesis(&[(input_id, serialize_ergo_box(&input).unwrap())])
        .unwrap();
    let tip = apply_empty_block(&mut node_store, 1, [0; 32]);
    let mut snapshot = publication(&node_store, &transaction(), 1);
    snapshot.pool_full_txs = Arc::new(Vec::new());
    let publisher = SnapshotPublisher::new(
        snapshot.info.clone(),
        Instant::now(),
        ApiWeightFunction::default(),
    );
    let pool = publisher.handle();
    pool.store(Arc::new(snapshot));
    let submitter = Arc::new(VerifyingSubmit {
        pk,
        input: input_id,
        signed: Default::default(),
    });
    let queue_path = node_dir.path().join("private-queue.json");
    let private_queue =
        Arc::new(ergo_mining::private_queue::PrivateTransactionQueue::open(&queue_path).unwrap());
    let mut rules = ergo_validation::ReemissionRuleInputs::from_chain_spec(
        &ergo_chain_spec::ChainSpec::mainnet(),
        true,
    )
    .unwrap();
    rules.activation_height = 0;
    let provider = InProcessChainClient::from_chain_reader(
        node_store.reader_handle(),
        submitter.clone(),
        false,
        Some(rules.clone()),
    )
    .with_spending_context(pool.clone(), 1_000_000, 90_000, Some(private_queue.clone()));
    let node =
        serve_node_with_stored_queue(Arc::new(provider), pool.clone(), private_queue.clone());
    let http = client(&node.url());
    let wallet: Arc<dyn WalletStore> = Arc::new(
        RedbWalletStore::open_standalone(wallet_dir.path().join("wallet.redb"))
            .unwrap()
            .rebuild_history_on_key_additions(),
    );
    let service = Arc::new(WalletService::new(wallet.clone(), http.clone()));
    let remote = Arc::new(RemoteSpendingAccess::new(
        wallet.clone(),
        http.clone(),
        Network::Mainnet,
    ));
    let host = WalletHost::with_spending(
        wallet.clone(),
        service.clone(),
        SpendingCapabilities {
            chain: remote.clone(),
            preparation: remote.clone(),
            submitter: remote.clone(),
            mempool: remote.clone(),
        },
        wallet_dir.path(),
        Network::Mainnet,
    )
    .unwrap();
    let context = ergo_walletd::api::ApiContext {
        service,
        network: Network::Mainnet,
        tip: Arc::new(ergo_walletd::tip::CachedNodeTip::new(http)),
        tip_max_age: std::time::Duration::from_secs(60),
    };
    let app = ergo_walletd::full_api::seed_router(
        context,
        host.clone(),
        ApiKey::from_test(LOCAL_KEY.as_bytes().to_vec()),
    );
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let status = runtime.block_on(host.native_status()).unwrap();
    assert_eq!(
        status.rescan,
        ergo_wallet_protocol::native::dto::RescanStateDto::Idle
    );
    assert_eq!(status.tip_height, 1);
    assert!(status.eip27_active);
    assert!(matches!(
        remote.signing_view(),
        Err(ChainAccessError::Unsupported)
    ));
    runtime
        .block_on(host.restore(PHRASE.into(), "".into(), "correct-password".into(), false))
        .unwrap();
    runtime
        .block_on(host.unlock("correct-password".into()))
        .unwrap();
    fund_wallet(wallet.as_ref(), &input, tip);

    // The reference engine owns separate encrypted secrets but the same
    // persisted public state, and reads the node's chain and pool in process.
    let mut secret = ergo_wallet::storage::SecretStorage::open(reference_dir.path().join("wallet"));
    secret
        .restore(PHRASE, "", "correct-password", false)
        .unwrap();
    let mut state = ergo_wallet_service::state::WalletState::empty(false);
    let hydration = ergo_wallet_service::wallet::hydration::HydrationSnapshot::load(
        wallet.read().unwrap().as_ref(),
    )
    .unwrap();
    state
        .hydrate_from_reader(&hydration, Network::Mainnet.prefix())
        .unwrap();
    let chain = Arc::new(
        ergo_node::node::wallet_bridge::ChainStateAccessorImpl::chain_only(
            node_store.reader_handle(),
            false,
            Some(rules.clone()),
        ),
    );
    let reference_pool = ergo_node::api_bridge::SnapshotMempoolView::new(pool.clone()).into_dyn();
    let mut reference = WalletEngine::new(WalletEngineParts {
        storage: Arc::new(parking_lot::RwLock::new(secret)),
        state: Arc::new(parking_lot::RwLock::new(state)),
        store: wallet.clone(),
        chain: Arc::new(ergo_wallet_service::engine::StoreCursorChain::new(
            chain,
            wallet.clone(),
        )),
        config: WalletEngineConfig {
            network: Network::Mainnet.prefix(),
            expose_private_keys: false,
            reemission: Some(rules),
            min_relay_fee_nano_erg: 1_000_000,
            max_tx_size_bytes: 90_000,
        },
        submitter: Arc::new(BuildOnly),
        mempool: Arc::new(PoolOverlay(reference_pool)),
        service: None,
        rescan: Arc::new(RescanCoordinator::new()),
    });
    reference.unlock("correct-password".into()).unwrap();
    assert_eq!(wallet.read().unwrap().unspent_boxes().unwrap().len(), 1);
    let address =
        ergo_wallet::address::pubkey_to_p2pk_address(&pk, Network::Mainnet.prefix()).unwrap();
    let intent = serde_json::json!({"outputs":[{"type":"payment","address":address,"value":"10000000"}],"fee":"1000000"});
    let reference_build = reference
        .native_build_transaction(serde_json::from_value(intent.clone()).unwrap())
        .unwrap();
    let (status, build) = runtime.block_on(daemon_request(
        &app,
        "/api/v1/wallet/transactions/build",
        intent.clone(),
    ));
    assert_eq!(status, axum::http::StatusCode::OK, "{build}");
    let daemon_build: ergo_wallet_protocol::native::dto::BuildTxResponse =
        serde_json::from_value(build).unwrap();
    assert_eq!(daemon_build, reference_build);
    let (status, signed) = runtime.block_on(daemon_request(
        &app,
        "/api/v1/wallet/transactions/sign",
        serde_json::json!({"unsignedTransaction":daemon_build.unsigned_transaction}),
    ));
    assert_eq!(status, axum::http::StatusCode::OK, "{signed}");
    let signed: ergo_wallet_protocol::native::dto::SignTxResponse =
        serde_json::from_value(signed).unwrap();
    let (status, sent) = runtime.block_on(daemon_request(
        &app,
        "/api/v1/wallet/transactions/send",
        serde_json::json!({"type":"signed","signedTransaction":signed.signed_transaction}),
    ));
    assert_eq!(status, axum::http::StatusCode::OK, "{sent}");
    assert_eq!(sent["txId"], signed.tx_id);
    assert_eq!(submitter.signed.lock().unwrap().len(), 1);
    // The node has accepted it but not published its pool since: a further
    // payment must not spend the same box, on either route.
    let payment = serde_json::json!([{"address": address, "value": 10_000_000}]);
    let refused_while_pending = || {
        for (path, body) in [
            (
                "/api/v1/wallet/transactions/send",
                serde_json::json!({"type":"intent","intent":intent.clone()}),
            ),
            ("/wallet/payment/send", payment.clone()),
        ] {
            let (status, body) = runtime.block_on(daemon_request(&app, path, body));
            // The Scala-compatible route has Scala's status, and the cause in
            // `code`.
            let (refused, cause) = match path.starts_with("/api/v1/") {
                true => (axum::http::StatusCode::UNPROCESSABLE_ENTITY, "reason"),
                false => (axum::http::StatusCode::BAD_REQUEST, "code"),
            };
            assert_eq!(status, refused, "{body}");
            assert_eq!(body[cause], "insufficient_funds");
        }
    };
    refused_while_pending();
    assert_eq!(submitter.signed.lock().unwrap().len(), 1);
    // The same once the published pool shows the transaction. When it has left
    // the pool unconfirmed, the box is free again.
    let publish_and_drop_last = |sequence: u64| {
        let last = submitter.signed.lock().unwrap().last().unwrap().clone();
        let last = read_transaction(&mut VlqReader::new(&last)).unwrap();
        pool.store(Arc::new(publication(&node_store, &last, sequence)));
        refused_while_pending();
        let mut emptied = publication(&node_store, &last, sequence + 1);
        emptied.pool_full_txs = Arc::new(Vec::new());
        pool.store(Arc::new(emptied));
    };
    publish_and_drop_last(2);
    let (status, sent) = runtime.block_on(daemon_request(
        &app,
        "/api/v1/wallet/transactions/send",
        serde_json::json!({"type":"intent","intent":intent.clone()}),
    ));
    assert_eq!(status, axum::http::StatusCode::OK, "{sent}");
    assert_eq!(submitter.signed.lock().unwrap().len(), 2);
    publish_and_drop_last(4);
    assert_eq!(submitter.signed.lock().unwrap().len(), 2);

    let mut conflicting = transaction();
    conflicting.inputs[0].box_id = Digest32::from_bytes(input_id);
    let reserved_bytes = bytes(&conflicting);
    let reserved = ergo_mempool::Entry::new(
        Digest32::from_bytes(*transaction_id(&conflicting).unwrap().as_bytes()),
        Arc::from(reserved_bytes.clone()),
        vec![Digest32::from_bytes(input_id)],
        Vec::new(),
        Vec::new(),
        0,
        0,
        reserved_bytes.len() as u32,
        0,
        ergo_mempool::TxSource::Wallet,
    );
    let before_revision = private_queue.reservation_snapshot().0;
    let private = private_queue
        .admit(&reserved, Default::default(), 0, 1)
        .unwrap();
    let record = ergo_wallet_service::engine::jobs::Record {
        job: ergo_wallet_protocol::native::dto::WalletJob {
            id: "1".into(),
            request: ergo_wallet_protocol::native::dto::WalletJobRequest {
                label: "queued owner-approved renewal".into(),
                task: ergo_wallet_protocol::native::dto::WalletJobTask::Renew {
                    box_ids: vec![hex::encode(input_id)],
                },
                not_before_height: 1,
                expires_at_height: 100,
                max_attempts: 1,
            },
            state: ergo_wallet_protocol::native::dto::WalletJobState::Queued,
            created_at_ms: 0,
            updated_at_ms: 0,
            attempts: 1,
            tx_id: Some(private.tx_id.clone()),
            detail: None,
        },
        signed_hex: Some(hex::encode(reserved_bytes)),
        last_attempt_height: Some(1),
    };
    ergo_wallet_service::engine::jobs::save(wallet.as_ref(), 1, &record).unwrap();
    let queue_view = client(&node.url()).spending_context().unwrap();
    // Disabling candidate construction does not release queued reservations.
    assert!(!queue_view.private_mining_configured);
    assert_eq!(
        queue_view.private_reserved_inputs,
        vec![hex::encode(input_id)]
    );
    assert!(queue_view.private_queue_revision.unwrap() > before_revision);
    let (status, refusal) = runtime.block_on(daemon_request(
        &app,
        "/api/v1/wallet/transactions/build",
        intent.clone(),
    ));
    assert_ne!(status, axum::http::StatusCode::OK, "{refusal}");
    // A withdrawal which cannot be persisted must leave both the daemon's
    // public job journal and the remote queue's reservations intact.
    std::fs::remove_file(&queue_path).unwrap();
    std::fs::create_dir(&queue_path).unwrap();
    let (status, refusal) = runtime.block_on(daemon_request(
        &app,
        "/api/v1/wallet/mining-jobs/1/cancel",
        serde_json::json!({}),
    ));
    assert_ne!(status, axum::http::StatusCode::OK, "{refusal}");
    assert_eq!(
        private_queue.reservation_snapshot().1,
        std::collections::BTreeSet::from([input_id])
    );
    assert_eq!(
        ergo_wallet_service::engine::jobs::reserved_inputs(wallet.as_ref()).unwrap(),
        std::collections::BTreeSet::from([input_id])
    );
    assert_eq!(
        ergo_wallet_service::engine::jobs::list(wallet.as_ref())
            .unwrap()
            .items[0]
            .state,
        ergo_wallet_protocol::native::dto::WalletJobState::Queued
    );
    std::fs::remove_dir(&queue_path).unwrap();
    let (status, cancelled) = runtime.block_on(daemon_request(
        &app,
        "/api/v1/wallet/mining-jobs/1/cancel",
        serde_json::json!({}),
    ));
    assert_eq!(status, axum::http::StatusCode::OK, "{cancelled}");
    assert!(private_queue.reservation_snapshot().1.is_empty());
    assert!(
        ergo_wallet_service::engine::jobs::reserved_inputs(wallet.as_ref())
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        ergo_wallet_service::engine::jobs::list(wallet.as_ref())
            .unwrap()
            .items[0]
            .state,
        ergo_wallet_protocol::native::dto::WalletJobState::Cancelled
    );
    let (status, available) = runtime.block_on(daemon_request(
        &app,
        "/api/v1/wallet/transactions/build",
        intent.clone(),
    ));
    assert_eq!(status, axum::http::StatusCode::OK, "{available}");
    let mut snapshot = publication(&node_store, &conflicting, 6);
    // The pool transaction's output pays another key, so there are no alternate funds.
    snapshot.pool_outputs = Arc::new(std::collections::HashMap::new());
    pool.store(Arc::new(snapshot));
    let (status, refusal) = runtime.block_on(daemon_request(
        &app,
        "/api/v1/wallet/transactions/build",
        intent,
    ));
    assert_ne!(status, axum::http::StatusCode::OK, "{refusal}");
    assert_eq!(submitter.signed.lock().unwrap().len(), 2);
    runtime.block_on(host.shutdown()).unwrap();
    let restarted_http = client(&node.url());
    let restarted_service = Arc::new(WalletService::new(wallet.clone(), restarted_http.clone()));
    let restarted_remote = Arc::new(RemoteSpendingAccess::new(
        wallet.clone(),
        restarted_http,
        Network::Mainnet,
    ));
    let restarted = WalletHost::with_spending(
        wallet,
        restarted_service,
        SpendingCapabilities {
            chain: restarted_remote.clone(),
            preparation: restarted_remote.clone(),
            submitter: restarted_remote.clone(),
            mempool: restarted_remote.clone(),
        },
        wallet_dir.path(),
        Network::Mainnet,
    )
    .unwrap();
    let status = runtime.block_on(restarted.native_status()).unwrap();
    assert!(status.locked);
    assert_eq!(
        status.rescan,
        ergo_wallet_protocol::native::dto::RescanStateDto::Idle
    );
    assert_eq!(status.tip_height, 1);
    assert!(status.eip27_active);
    assert!(matches!(
        restarted_remote.signing_view(),
        Err(ChainAccessError::Unsupported)
    ));
    runtime.block_on(restarted.shutdown()).unwrap();
}

#[test]
fn node_refuses_oversized_spending_context_before_hex_encoding_pool() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
    store.initialize_genesis(&[]).unwrap();
    apply_empty_block(&mut store, 1, [0; 32]);
    let tx = transaction();
    let mut snapshot = publication(&store, &tx, 1);
    // Deliberately opaque bytes: a context must reject its wire budget before
    // allocating a hex string or trying to transport the pool to the daemon.
    snapshot.pool_full_txs = Arc::new(vec![(
        Digest32::from_bytes([0x7b; 32]),
        Arc::from(vec![0; wire::MAX_SPENDING_CONTEXT_BYTES / 2]),
    )]);
    let publisher = SnapshotPublisher::new(
        snapshot.info.clone(),
        Instant::now(),
        ApiWeightFunction::default(),
    );
    let pool = publisher.handle();
    pool.store(Arc::new(snapshot));
    let provider = InProcessChainClient::from_chain_reader(
        store.reader_handle(),
        None::<Arc<dyn ergo_api::NodeSubmit>>,
        false,
        None,
    )
    .with_spending_context(pool, 1_000_000, 90_000, None);
    let error = provider.spending_context().unwrap_err();
    assert!(
        matches!(error, ChainClientError::SpendingContextOverBudget(ref detail) if detail.contains("8 MiB wire budget"))
    );
    let node = serve_node_client(Arc::new(provider));
    assert!(matches!(
        client(&node.url()).spending_context(),
        Err(ChainClientError::SpendingContextOverBudget(_))
    ));
}

const GENERATOR_TREE: &str =
    "0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn spend(input: Digest32, tree: &[u8]) -> Transaction {
    let tree = read_ergo_tree(&mut VlqReader::new(tree)).unwrap();
    Transaction {
        inputs: vec![Input {
            box_id: input,
            spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty()).unwrap(),
        }],
        data_inputs: Vec::new(),
        output_candidates: vec![ErgoBoxCandidate::new(
            10_000_000,
            tree,
            1,
            Vec::new(),
            AdditionalRegisters::empty(),
        )
        .unwrap()],
    }
}

fn tx_id(tx: &Transaction) -> Digest32 {
    Digest32::from_bytes(*transaction_id(tx).unwrap().as_bytes())
}

pub(super) fn first_output(tx: &Transaction) -> ErgoBox {
    ErgoBox::new(
        tx.output_candidates[0].clone(),
        ModifierId::from_bytes(*tx_id(tx).as_bytes()),
        0,
    )
}

fn output_id(tx: &Transaction) -> Digest32 {
    Digest32::from_bytes(*first_output(tx).box_id().unwrap().as_bytes())
}

/// The same transaction in an encoding the node reads but does not write.
fn received_encoding(tx: &Transaction) -> Vec<u8> {
    let canonical = bytes(tx);
    assert_eq!(canonical[0], 0x01);
    let mut received = vec![0x81, 0x00];
    received.extend_from_slice(&canonical[1..]);
    received
}

/// A publication whose pool lists `entries` (transaction and received bytes)
/// in order after an optional unreadable filler, with input and output
/// overlays derived from the transactions as the mempool derives them.
fn pool_publication(
    store: &StateStore,
    filler: Option<usize>,
    entries: &[(&Transaction, Vec<u8>)],
) -> SnapshotHandle {
    let mut snapshot = publication(store, &transaction(), 1);
    let mut full = Vec::new();
    if let Some(len) = filler {
        full.push((Digest32::from_bytes([0x7b; 32]), Arc::from(vec![0u8; len])));
    }
    let mut inputs = std::collections::HashMap::new();
    let mut outputs = std::collections::HashMap::new();
    for (tx, received) in entries {
        full.push((tx_id(tx), Arc::from(received.clone())));
        for input in &tx.inputs {
            inputs.insert(input.box_id, tx_id(tx));
        }
        outputs.insert(output_id(tx), first_output(tx));
    }
    snapshot.pool_full_txs = Arc::new(full);
    snapshot.pool_inputs = Arc::new(inputs);
    snapshot.pool_outputs = Arc::new(outputs);
    let publisher = SnapshotPublisher::new(
        snapshot.info.clone(),
        Instant::now(),
        ApiWeightFunction::default(),
    );
    let handle = publisher.handle();
    handle.store(Arc::new(snapshot));
    handle
}

fn spending_node(store: &StateStore, pool: SnapshotHandle) -> InProcessChainClient {
    InProcessChainClient::from_chain_reader(
        store.reader_handle(),
        None::<Arc<dyn ergo_api::NodeSubmit>>,
        false,
        None,
    )
    .with_spending_context(pool, 1_000_000, 90_000, None)
}

fn raw_context(url: &str, request: Option<&wire::SpendingContextRequest>) -> serde_json::Value {
    let http = reqwest::blocking::Client::new();
    let url = format!("{url}api/v1/wallet-sync/spending-context");
    let builder = match request {
        Some(request) => http.post(url).json(request),
        None => http.get(url),
    };
    let response = builder
        .header("api_key", std::str::from_utf8(NODE_API_KEY).unwrap())
        .send()
        .unwrap();
    assert!(response.status().is_success(), "{}", response.status());
    response.json().unwrap()
}

/// Spending-context requests a node received, by method.
#[derive(Default)]
struct MethodCounts {
    gets: AtomicUsize,
    posts: AtomicUsize,
}

impl MethodCounts {
    fn seen(&self) -> (usize, usize) {
        (
            self.gets.load(Ordering::SeqCst),
            self.posts.load(Ordering::SeqCst),
        )
    }
}

async fn count_spending_requests(
    axum::extract::State(counts): axum::extract::State<Arc<MethodCounts>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if request.uri().path() == "/api/v1/wallet-sync/spending-context" {
        let counter = match *request.method() {
            axum::http::Method::GET => Some(&counts.gets),
            axum::http::Method::POST => Some(&counts.posts),
            _ => None,
        };
        if let Some(counter) = counter {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    }
    next.run(request).await
}

fn counted(router: axum::Router) -> (super::node_api::NodeApi, Arc<MethodCounts>) {
    let counts = Arc::new(MethodCounts::default());
    let router = router.layer(axum::middleware::from_fn_with_state(
        counts.clone(),
        count_spending_requests,
    ));
    (super::node_api::serve_node_router(router), counts)
}

/// The real chain router over `chain_client`, counting the spending-context
/// requests it receives.
fn serve_counted_node(
    chain_client: Arc<dyn ChainClient>,
) -> (super::node_api::NodeApi, Arc<MethodCounts>) {
    let keys = Arc::new(
        ergo_api::auth::ApiSecurity::new(ergo_api::auth::ApiSecurity::hash_key(NODE_API_KEY))
            .unwrap(),
    );
    let governor = ergo_api::v1::Governor::new(ergo_api::v1::GovernorConfig {
        burst: 10_000.0,
        refill_per_sec: 10_000.0,
        ..Default::default()
    })
    .unwrap();
    let chain = ergo_node::node::wallet_bridge::WalletChainAdapter::new(chain_client).into_dyn();
    counted(ergo_api::v1::wallet_chain_router(
        ergo_api::v1::WalletChainState::with_chain(chain),
        governor,
        ergo_api::v1::V1AuthConfig::new(Some(keys)).into_shared(),
    ))
}

/// The node lists a pool transaction in its own encoding even when the pool
/// holds it as received in another encoding; a daemon that compares each
/// entry with its own writer accepts the context. Without the node's
/// re-encoding the listed bytes are the received ones. A pool that fits is
/// read with one `GET` and no `POST`.
#[test]
fn node_lists_pool_transactions_in_its_own_encoding() {
    let dir = tempfile::tempdir().unwrap();
    let wallet_dir = tempfile::tempdir().unwrap();
    let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
    store.initialize_genesis(&[]).unwrap();
    apply_empty_block(&mut store, 1, [0; 32]);
    let tx = transaction();
    let received = received_encoding(&tx);
    assert_ne!(received, bytes(&tx));
    let pool = pool_publication(&store, None, &[(&tx, received)]);
    let provider = Arc::new(spending_node(&store, pool));
    for _ in 0..2 {
        // The second capture reuses the cached encoding.
        let context = provider.spending_context().unwrap();
        assert_eq!(context.mempool_transactions, vec![hex::encode(bytes(&tx))]);
        assert!(context.mempool_complete);
    }
    let listed =
        hex::decode(&provider.spending_context().unwrap().mempool_transactions[0]).unwrap();
    let mut rewritten = VlqWriter::new();
    ergo_ser::transaction::write_transaction_preserving_extension_encodings(
        &mut rewritten,
        &read_transaction(&mut VlqReader::new(&listed)).unwrap(),
    )
    .unwrap();
    assert_eq!(rewritten.result(), listed, "a strict daemon accepts it");

    let (node, counts) = serve_counted_node(provider);
    let wallet =
        Arc::new(RedbWalletStore::open_standalone(wallet_dir.path().join("wallet.redb")).unwrap());
    let remote = RemoteSpendingAccess::new(wallet, client(&node.url()), Network::Mainnet);
    remote.refresh().unwrap();
    assert_eq!(counts.seen(), (1, 0), "GET only");
    assert_eq!(remote.mempool_complete(), Some(true));
    assert!(remote.signing_view().unwrap().pool_complete());
    assert!(MempoolOverlay::pool_complete(&remote));
    assert_eq!(
        remote.pool_spending_tx(&tx.inputs[0].box_id),
        Some(tx_id(&tx))
    );
    assert!(remote.pool_outputs().contains_key(&output_id(&tx)));
}

const SCAN_TREE: &str = "0008cd02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

/// A pool over the wire budget: `GET` stays unavailable as before, while a
/// request naming the wallet's boxes and trees lists the transactions that
/// spend a named box, pay a named tree, or spend their outputs, in pool order,
/// marked incomplete. The daemon asks with `GET`, then sends its unspent
/// boxes, tracked trees, scan boxes and exact scan trees.
#[test]
fn over_budget_pool_lists_the_transactions_relevant_to_the_request() {
    use ergo_wallet_service::scan::{Scan, ScanRegister, ScanningPredicate, WalletInteraction};
    use ergo_wallet_service::WalletStore;
    let dir = tempfile::tempdir().unwrap();
    let wallet_dir = tempfile::tempdir().unwrap();
    let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
    store.initialize_genesis(&[]).unwrap();
    let tip = apply_empty_block(&mut store, 1, [0; 32]);

    let pk = phrase_key();
    let wallet_tree = ergo_ser::address::build_p2pk_tree_bytes(&pk).unwrap();
    let other_tree = hex::decode(GENERATOR_TREE).unwrap();
    let scan_tree = hex::decode(SCAN_TREE).unwrap();
    let wallet_box = first_output(&spend(Digest32::from_bytes([0x21; 32]), &wallet_tree));
    let wallet_box_id = Digest32::from_bytes(*wallet_box.box_id().unwrap().as_bytes());
    let scan_box_id = Digest32::from_bytes([0x61; 32]);

    let spends_wallet_box = spend(wallet_box_id, &other_tree);
    let spends_its_output = spend(output_id(&spends_wallet_box), &other_tree);
    let pays_wallet = spend(Digest32::from_bytes([0x41; 32]), &wallet_tree);
    let unrelated = spend(Digest32::from_bytes([0x51; 32]), &other_tree);
    let pays_scan = spend(Digest32::from_bytes([0x71; 32]), &scan_tree);
    let spends_scan_box = spend(scan_box_id, &other_tree);
    let pool = pool_publication(
        &store,
        Some(wire::MAX_SPENDING_CONTEXT_BYTES / 2),
        &[
            (&unrelated, bytes(&unrelated)),
            (&spends_wallet_box, received_encoding(&spends_wallet_box)),
            (&pays_wallet, bytes(&pays_wallet)),
            (&spends_its_output, bytes(&spends_its_output)),
            (&pays_scan, bytes(&pays_scan)),
            (&spends_scan_box, bytes(&spends_scan_box)),
        ],
    );
    let provider = Arc::new(spending_node(&store, pool));
    assert!(matches!(
        provider.spending_context(),
        Err(ChainClientError::SpendingContextOverBudget(ref detail)) if detail.contains("8 MiB wire budget")
    ));
    let request = wire::SpendingContextRequest {
        relevant_box_ids: vec![hex::encode(wallet_box_id.as_bytes())],
        relevant_trees: vec![hex::encode(&wallet_tree)],
        ..Default::default()
    };
    let context = provider.spending_context_for(&request).unwrap();
    assert!(!context.mempool_complete);
    assert_eq!(
        context.mempool_transactions,
        [&spends_wallet_box, &pays_wallet, &spends_its_output]
            .map(|tx| hex::encode(bytes(tx)))
            .to_vec()
    );
    // Hints that match nothing still give a context, with no pool listed.
    let none = provider
        .spending_context_for(&wire::SpendingContextRequest::default())
        .unwrap();
    assert!(none.mempool_transactions.is_empty());
    assert!(!none.mempool_complete);

    let (node, counts) = serve_counted_node(provider);
    assert!(matches!(
        client(&node.url()).spending_context(),
        Err(ChainClientError::SpendingContextOverBudget(_))
    ));
    // Older daemons see the same 503; the reason names the budget.
    let refused = reqwest::blocking::Client::new()
        .get(format!("{}api/v1/wallet-sync/spending-context", node.url()))
        .header("api_key", std::str::from_utf8(NODE_API_KEY).unwrap())
        .send()
        .unwrap();
    assert_eq!(refused.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let refused: serde_json::Value = refused.json().unwrap();
    assert_eq!(
        refused["error"]["reason"],
        wire::SPENDING_CONTEXT_OVER_BUDGET_REASON
    );
    let raw = raw_context(&node.url(), Some(&request));
    assert_eq!(raw["mempoolComplete"], serde_json::json!(false));

    let wallet: Arc<dyn WalletStore> =
        Arc::new(RedbWalletStore::open_standalone(wallet_dir.path().join("wallet.redb")).unwrap());
    let mut write = wallet.begin_write().unwrap();
    write
        .insert_tracked_pubkey_keep_history(
            0,
            pk,
            &ergo_wallet_service::wallet::types::TrackedPubkeyMeta {
                derivation_path: Vec::new(),
                derivation_path_label: String::new(),
                added_at_height: 0,
            },
        )
        .unwrap();
    write.set_scan_cursor(0, None).unwrap();
    // A watch-style scan: `equals(R1, <tree>)`, tracking one unspent box.
    let mut rule_value = vec![0x0e, scan_tree.len() as u8];
    rule_value.extend_from_slice(&scan_tree);
    let scan = Scan {
        scan_id: 11,
        scan_name: "watch".into(),
        tracking_rule: ScanningPredicate::Equals {
            register: ScanRegister::R1,
            value: rule_value,
        },
        wallet_interaction: WalletInteraction::Off,
        remove_offchain: true,
    };
    write
        .put_scan(11, serde_json::to_vec(&scan).unwrap(), 11)
        .unwrap();
    write
        .replace_scan_box(&[11], *scan_box_id.as_bytes(), 1, 0, vec![0; 8])
        .unwrap();
    write.commit().unwrap();
    fund_wallet(wallet.as_ref(), &wallet_box, tip);
    let before = counts.seen();
    let remote = RemoteSpendingAccess::new(wallet, client(&node.url()), Network::Mainnet);
    remote.refresh().unwrap();
    assert_eq!(
        counts.seen(),
        (before.0 + 1, before.1 + 1),
        "one GET, then one POST"
    );
    assert_eq!(remote.mempool_complete(), Some(false));
    assert!(!remote.signing_view().unwrap().pool_complete());
    // Balance reads see the partial listing through the pool overlay.
    assert!(!MempoolOverlay::pool_complete(&remote));
    assert_eq!(
        remote.pool_spending_tx(&wallet_box_id),
        Some(tx_id(&spends_wallet_box))
    );
    assert!(remote.is_spent_by_pool(&output_id(&spends_wallet_box)));
    assert_eq!(
        remote.pool_spending_tx(&scan_box_id),
        Some(tx_id(&spends_scan_box))
    );
    let outputs = remote.pool_outputs();
    assert_eq!(outputs.len(), 5);
    assert!(outputs.contains_key(&output_id(&pays_wallet)));
    assert!(outputs.contains_key(&output_id(&spends_its_output)));
    assert!(outputs.contains_key(&output_id(&pays_scan)));
    assert!(!outputs.contains_key(&output_id(&unrelated)));
    assert!(!remote.is_spent_by_pool(&unrelated.inputs[0].box_id));
}

/// A complete context has the fields it always had, from either form, so a
/// daemon that refuses unknown fields still reads it.
#[test]
fn complete_contexts_omit_the_completeness_field() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
    store.initialize_genesis(&[]).unwrap();
    apply_empty_block(&mut store, 1, [0; 32]);
    let tx = transaction();
    let pool = pool_publication(&store, None, &[(&tx, bytes(&tx))]);
    let node = serve_node_client(Arc::new(spending_node(&store, pool)));
    let get = raw_context(&node.url(), None);
    let post = raw_context(
        &node.url(),
        Some(&wire::SpendingContextRequest {
            relevant_box_ids: vec!["ab".repeat(32)],
            ..Default::default()
        }),
    );
    for context in [&get, &post] {
        assert!(context.get("mempoolComplete").is_none(), "{context}");
        assert_eq!(context["mempoolTransactions"].as_array().unwrap().len(), 1);
    }
    let keys = |value: &serde_json::Value| {
        value
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(&get), keys(&post));
}

/// A JSON request body naming `count` valid box ids, padded with whitespace
/// to `len` bytes when given.
fn box_id_body(count: usize, len: Option<usize>) -> String {
    let ids = (0..count)
        .map(|index| format!("\"{index:064x}\""))
        .collect::<Vec<_>>()
        .join(",");
    let mut body = format!(r#"{{"relevantBoxIds":[{ids}]"#);
    if let Some(len) = len {
        assert!(body.len() < len);
        body.push_str(&" ".repeat(len - body.len() - 1));
    }
    body.push('}');
    body
}

/// The request body limit is the protocol's 4 MiB, above the HTTP layer's
/// 2 MB default: a valid body of about 3 MiB is served, one byte over the
/// limit is refused, and so are malformed entries.
#[test]
fn node_reads_request_bodies_up_to_the_limit_and_refuses_malformed_ones() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
    store.initialize_genesis(&[]).unwrap();
    apply_empty_block(&mut store, 1, [0; 32]);
    let tx = transaction();
    let pool = pool_publication(&store, None, &[(&tx, bytes(&tx))]);
    let node = serve_node_client(Arc::new(spending_node(&store, pool)));
    let http = reqwest::blocking::Client::new();
    let url = format!("{}api/v1/wallet-sync/spending-context", node.url());
    let key = std::str::from_utf8(NODE_API_KEY).unwrap();
    let post = |body: String| {
        http.post(&url)
            .header("api_key", key)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .unwrap()
            .status()
    };

    let large = box_id_body(3 * 1024 * 1024 / 67, None);
    assert!(large.len() > 3_000_000, "{}", large.len());
    assert_eq!(post(large), reqwest::StatusCode::OK);
    let entries = (wire::MAX_SPENDING_CONTEXT_REQUEST_BYTES - 32) / 67;
    let over = box_id_body(entries, Some(wire::MAX_SPENDING_CONTEXT_REQUEST_BYTES + 1));
    assert_eq!(over.len(), wire::MAX_SPENDING_CONTEXT_REQUEST_BYTES + 1);
    assert_eq!(post(over), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
    let at_limit = box_id_body(entries, Some(wire::MAX_SPENDING_CONTEXT_REQUEST_BYTES));
    assert_eq!(post(at_limit), reqwest::StatusCode::OK);

    for body in [
        serde_json::json!({"relevantBoxIds": ["AB".repeat(32)]}).to_string(),
        serde_json::json!({"relevantTrees": ["0"]}).to_string(),
        serde_json::json!({"unknown": []}).to_string(),
    ] {
        assert_eq!(post(body), reqwest::StatusCode::BAD_REQUEST);
    }
    let unauthenticated = http
        .post(&url)
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .unwrap();
    assert_eq!(unauthenticated.status(), reqwest::StatusCode::UNAUTHORIZED);
}

const WALLET_SCOPED_KEY: &[u8] = b"walletd-spending-context-scoped-key";

/// What the mock node's `GET` answers.
#[derive(Clone, Copy)]
enum GetAnswer {
    /// `503` naming the over-budget reason.
    OverBudget,
    /// `503` naming another reason.
    Overloaded,
    /// `503` with no body.
    Bare,
}

/// A node without the request form, as a daemon sees it: the `GET` route
/// alone behind the chain router's auth gate (a `route_layer`, as
/// `wallet_chain_router` mounts it), with a wallet-scoped credential, and a
/// pool over the budget so the `GET` is refused. `post_status`, when set,
/// is what a proxy in front answers every `POST` with.
fn node_without_request_form(
    ledger: &std::path::Path,
    post_status: Option<axum::http::StatusCode>,
) -> (super::node_api::NodeApi, Arc<MethodCounts>) {
    node_with_get_answer(ledger, GetAnswer::OverBudget, post_status)
}

fn node_with_get_answer(
    ledger: &std::path::Path,
    get_answer: GetAnswer,
    post_status: Option<axum::http::StatusCode>,
) -> (super::node_api::NodeApi, Arc<MethodCounts>) {
    use ergo_api::auth::{ApiSecurity, CredentialScope, ScopedCredentialConfig};
    let keys = ApiSecurity::new(ApiSecurity::hash_key(NODE_API_KEY))
        .unwrap()
        .with_credentials(
            vec![ScopedCredentialConfig {
                id: "wallet".into(),
                hash: ApiSecurity::hash_key(WALLET_SCOPED_KEY),
                scopes: vec![CredentialScope::Wallet],
                revoked: false,
            }],
            ledger.to_path_buf(),
        )
        .unwrap();
    let auth = ergo_api::v1::V1AuthConfig::new(Some(Arc::new(keys))).into_shared();
    let mut router = axum::Router::new()
        .route(
            "/api/v1/wallet-sync/spending-context",
            axum::routing::get(move || async move {
                use ergo_api::v1::{v1_error, Reason};
                match get_answer {
                    GetAnswer::OverBudget => v1_error(
                        Reason::SpendingContextOverBudget,
                        "the spending context does not fit its wire budget",
                        "",
                    ),
                    GetAnswer::Overloaded => {
                        v1_error(Reason::Overloaded, "the node is overloaded", "")
                    }
                    GetAnswer::Bare => axum::response::IntoResponse::into_response(
                        axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    ),
                }
            }),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            auth.state(ergo_api::v1::Tier::Operator),
            ergo_api::v1::auth::require_tier,
        ));
    if let Some(status) = post_status {
        router = router.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| async move {
                if request.method() == axum::http::Method::POST {
                    return axum::response::IntoResponse::into_response(status);
                }
                next.run(request).await
            },
        ));
    }
    counted(router)
}

fn scoped_client(url: &str) -> Arc<HttpChainClient> {
    Arc::new(
        HttpChainClient::new(
            reqwest::Url::parse(url).unwrap(),
            ApiKey::from_test(WALLET_SCOPED_KEY.to_vec()),
        )
        .unwrap(),
    )
}

/// A node without the request form answers the `POST` with `405` before its
/// auth gate, even for a wallet-scoped key (or a proxy answers `404`). The
/// refresh keeps the `GET` answer, and the daemon does not send the request
/// again while it remembers. A proxy's `413` also leaves the `GET` answer and
/// pauses the request for a shorter time; any other `POST` failure leaves the
/// `GET` answer and is tried again next time.
#[test]
fn daemon_keeps_the_get_answer_when_the_request_form_fails() {
    let dir = tempfile::tempdir().unwrap();
    let wallet_dir = tempfile::tempdir().unwrap();
    for (case, post_status, remembered) in [
        ("405", None, true),
        ("404", Some(axum::http::StatusCode::NOT_FOUND), true),
        ("413", Some(axum::http::StatusCode::PAYLOAD_TOO_LARGE), true),
        (
            "500",
            Some(axum::http::StatusCode::INTERNAL_SERVER_ERROR),
            false,
        ),
    ] {
        let (node, counts) =
            node_without_request_form(&dir.path().join(format!("ledger-{case}")), post_status);
        let raw = reqwest::blocking::Client::new()
            .post(format!("{}api/v1/wallet-sync/spending-context", node.url()))
            .header("api_key", std::str::from_utf8(WALLET_SCOPED_KEY).unwrap())
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .unwrap();
        assert_eq!(
            raw.status().as_u16(),
            post_status.map_or(405, |status| status.as_u16()),
            "{case}"
        );
        let before = counts.seen();

        let http = scoped_client(&node.url());
        let wallet = Arc::new(
            RedbWalletStore::open_standalone(wallet_dir.path().join(format!("wallet-{case}.redb")))
                .unwrap(),
        );
        let remote = RemoteSpendingAccess::new(wallet, http.clone(), Network::Mainnet);
        for attempt in 1..=2 {
            let error = remote.refresh().unwrap_err();
            assert!(
                matches!(
                    error,
                    ergo_wallet_protocol::WalletAdminError::NodeUnavailable(ref detail)
                        if detail == "node signing context unavailable"
                ),
                "{case}: {error}"
            );
            let posts = if remembered { 1 } else { attempt };
            assert_eq!(
                counts.seen(),
                (before.0 + attempt, before.1 + posts),
                "{case} attempt {attempt}"
            );
        }
        assert_eq!(http.spending_request_paused(), remembered, "{case}");
    }
}

/// The daemon sends its hints only after the node names the over-budget
/// reason. Any other `503`, such as a response already in flight or a pool
/// not yet on the signing tip, keeps the `GET` answer and sends nothing.
/// Without that check every refused `GET` is followed by a `POST`.
#[test]
fn daemon_posts_only_after_an_over_budget_answer() {
    let dir = tempfile::tempdir().unwrap();
    let wallet_dir = tempfile::tempdir().unwrap();
    for (case, answer, posts) in [
        ("over budget", GetAnswer::OverBudget, 1),
        ("overloaded", GetAnswer::Overloaded, 0),
        ("bare", GetAnswer::Bare, 0),
    ] {
        let (node, counts) = node_with_get_answer(
            &dir.path().join(format!("ledger-{case}")),
            answer,
            Some(axum::http::StatusCode::SERVICE_UNAVAILABLE),
        );
        let http = scoped_client(&node.url());
        let expected = match answer {
            GetAnswer::OverBudget => "over budget",
            _ => "unavailable",
        };
        let got = match http.spending_context() {
            Err(ChainClientError::SpendingContextOverBudget(_)) => "over budget",
            Err(ChainClientError::Unavailable(_)) => "unavailable",
            other => panic!("{case}: {other:?}"),
        };
        assert_eq!(got, expected, "{case}");
        let wallet = Arc::new(
            RedbWalletStore::open_standalone(wallet_dir.path().join(format!("wallet-{case}.redb")))
                .unwrap(),
        );
        let remote = RemoteSpendingAccess::new(wallet, http, Network::Mainnet);
        let error = remote.refresh().unwrap_err();
        assert!(
            matches!(
                error,
                ergo_wallet_protocol::WalletAdminError::NodeUnavailable(ref detail)
                    if detail == "node signing context unavailable"
            ),
            "{case}: {error}"
        );
        assert_eq!(counts.seen(), (2, posts), "{case}");
    }
}

/// A large request to a node without the form either gets the `405` or has
/// its connection reset while the body is still being sent, depending on
/// connection timing. Either answer pauses the request, and the refresh
/// keeps the `GET` answer without sending the body again.
#[test]
fn a_large_request_to_a_node_without_the_form_keeps_the_get_answer() {
    let dir = tempfile::tempdir().unwrap();
    let wallet_dir = tempfile::tempdir().unwrap();
    let (node, counts) = node_without_request_form(&dir.path().join("ledger"), None);
    let request = wire::SpendingContextRequest {
        relevant_box_ids: (0..16_000).map(|index| format!("{index:064x}")).collect(),
        ..Default::default()
    };
    assert!(serde_json::to_vec(&request).unwrap().len() > 1024 * 1024);
    let http = scoped_client(&node.url());
    let answer = http.spending_context_for(&request);
    assert!(
        matches!(
            answer,
            Err(ChainClientError::Unsupported | ChainClientError::Transport(_))
        ),
        "{answer:?}"
    );
    assert!(http.spending_request_paused());

    let wallet =
        Arc::new(RedbWalletStore::open_standalone(wallet_dir.path().join("wallet.redb")).unwrap());
    let remote = RemoteSpendingAccess::new(wallet, http, Network::Mainnet);
    let before = counts.seen();
    let error = remote.refresh().unwrap_err();
    assert!(
        matches!(
            error,
            ergo_wallet_protocol::WalletAdminError::NodeUnavailable(ref detail)
                if detail == "node signing context unavailable"
        ),
        "{error}"
    );
    assert_eq!(counts.seen(), (before.0 + 1, before.1), "GET only");
}

/// A request whose connection fails is paused for a few minutes, so the
/// body is not sent on every command; while paused nothing is sent.
#[test]
fn a_request_whose_connection_fails_is_paused() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let http = client(&format!("http://127.0.0.1:{port}/"));
    let request = wire::SpendingContextRequest::default();
    assert!(!http.spending_request_paused());
    assert!(matches!(
        http.spending_context_for(&request),
        Err(ChainClientError::Transport(_))
    ));
    assert!(http.spending_request_paused());
    assert!(matches!(
        http.spending_context_for(&request),
        Err(ChainClientError::Unsupported)
    ));
}
