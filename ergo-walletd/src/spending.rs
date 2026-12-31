//! Owned remote signing inputs shared by chain, mempool and admission adapters.
//! The host refreshes once while holding its writer gate. A failed refresh
//! clears the prior view; engine calls never fall back to stale or empty data.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ergo_primitives::digest::{ADDigest, Digest32, ModifierId};
use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::header::Header;
use ergo_ser::transaction::{
    read_transaction, read_transaction_of_any_version, transaction_id,
    write_transaction_preserving_extension_encodings, Transaction,
};
use ergo_validation::{
    ActiveProtocolParameters, EmissionRuleInputs, ErgoValidationSettings,
    ErgoValidationSettingsUpdate, ProtocolParams, ReemissionRuleInputs,
};
use ergo_wallet::tx_context::{BlockchainParameters, BlockchainStateContext};
use ergo_wallet_protocol::{chain as wire, mining, WalletAdminError};
use ergo_wallet_service::engine::mempool::MempoolBoxSnapshot;
use ergo_wallet_service::engine::{
    ChainAccessError, MempoolOverlay, SigningView, TxSubmitError, TxSubmitter, WalletChainAccess,
    WalletEngineConfig,
};
use ergo_wallet_service::wallet::scan::{OwnedBlockOutput, RescanBlock, RescanReadError, RescanTx};
use ergo_wallet_service::{ChainClient, ChainClientError, CommittedTip, WalletStore};
use parking_lot::{Mutex, RwLock};
use reqwest::StatusCode;
use serde::Deserialize;

use crate::chain_http::{
    ask_patiently, chain_box, decode_hex, decode_id, neutral_tip, rpc_status_error, HttpChainClient,
};
use crate::config::Network;
use crate::host::SpendingPreparation;
use crate::tip::PROBE_TIMEOUT;

const RPC_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a rescan waits for one block while the node limits its requests.
const BLOCK_PATIENCE: Duration = Duration::from_secs(30);

struct OwnedContext {
    tip: CommittedTip,
    headers: Vec<Header>,
    header_ids: Vec<[u8; 32]>,
    state: BlockchainStateContext,
    /// The block after the tip as the node's mempool admits against it,
    /// derived here from the same headers and parameters.
    candidate: Option<ergo_wallet_service::engine::MempoolCandidate>,
    active: ActiveProtocolParameters,
    signing: BlockchainParameters,
    protocol: ProtocolParams,
    reemission: Option<ReemissionRuleInputs>,
    outputs: Arc<HashMap<Digest32, ErgoBox>>,
    inputs: HashMap<Digest32, Digest32>,
    /// The bytes of the transactions behind `outputs` and `inputs`.
    transactions: HashMap<Digest32, Arc<[u8]>>,
    /// False when the node's pool was over the wire budget and it listed only
    /// the transactions relevant to this wallet's hints. The overlay then
    /// still has every pool spend of the wallet's own boxes (confirmed,
    /// immature, and its unconfirmed outputs). Other pool outputs to its keys
    /// and scan matches come in connected groups of relevant pool
    /// transactions, each listed as a whole or left out together when it did
    /// not fit. Unrelated pool outputs are absent.
    mempool_complete: bool,
    private_inputs: BTreeSet<[u8; 32]>,
    private_configured: bool,
    private_queue_available: bool,
    pruned: bool,
    min_relay_fee: u64,
    max_tx_size: usize,
}

#[derive(Clone)]
pub struct RemoteSpendingAccess {
    store: Arc<dyn WalletStore>,
    chain: Arc<HttpChainClient>,
    network: Network,
    context: Arc<RwLock<Option<Arc<OwnedContext>>>>,
    /// The node's pruning state at the last successful refresh. It survives
    /// `finish`, so status reads between spending commands need no new fetch.
    last_pruned: Arc<RwLock<Option<bool>>>,
    /// Transactions the node accepted that its published pool may not show yet.
    sent: Arc<Mutex<SentTransactions>>,
}

/// The node publishes its pool about once a second, later while it applies a
/// block. A payment prepared in between would not see the one just sent and
/// would spend the same boxes. An accepted transaction therefore counts as part
/// of the pool until the pool shows it, or another one that spends one of its
/// boxes, or for [`Self::HOLD`].
#[derive(Default)]
struct SentTransactions(Vec<SentTransaction>);

struct SentTransaction {
    at: Instant,
    id: Digest32,
    bytes: Arc<[u8]>,
    spends: Vec<Digest32>,
    creates: Vec<(Digest32, ErgoBox)>,
}

impl SentTransactions {
    const HOLD: Duration = Duration::from_secs(10);

    fn remember(&mut self, tx: Transaction, bytes: Arc<[u8]>) {
        let Ok(id) = transaction_id(&tx) else { return };
        let spends: Vec<_> = tx.inputs.iter().map(|input| input.box_id).collect();
        let Ok(creates) = created_boxes(id, tx.output_candidates) else {
            return;
        };
        // It took the place of any earlier one that spends the same box.
        self.0
            .retain(|sent| !sent.spends.iter().any(|id| spends.contains(id)));
        self.0.push(SentTransaction {
            at: Instant::now(),
            id: Digest32::from_bytes(*id.as_bytes()),
            bytes,
            spends,
            creates,
        });
    }

    /// Add what the pool, given by its spent and its created boxes, does not
    /// show.
    fn add_to(
        &mut self,
        inputs: &mut HashMap<Digest32, Digest32>,
        outputs: &mut Arc<HashMap<Digest32, ErgoBox>>,
        transactions: &mut HashMap<Digest32, Arc<[u8]>>,
    ) {
        if self.0.is_empty() {
            return;
        }
        let shown: HashSet<Digest32> = inputs.values().copied().collect();
        self.0.retain(|sent| {
            sent.at.elapsed() < Self::HOLD
                && !shown.contains(&sent.id)
                && !sent.spends.iter().any(|id| inputs.contains_key(id))
        });
        let outputs = Arc::make_mut(outputs);
        for sent in &self.0 {
            inputs.extend(sent.spends.iter().map(|id| (*id, sent.id)));
            outputs.extend(sent.creates.iter().cloned());
            transactions.insert(sent.id, sent.bytes.clone());
        }
    }
}

impl RemoteSpendingAccess {
    pub fn new(store: Arc<dyn WalletStore>, chain: Arc<HttpChainClient>, network: Network) -> Self {
        Self {
            store,
            chain,
            network,
            context: Arc::new(RwLock::new(None)),
            last_pruned: Arc::new(RwLock::new(None)),
            sent: Arc::default(),
        }
    }

    fn context(&self) -> Result<Arc<OwnedContext>, ChainAccessError> {
        self.context
            .read()
            .clone()
            .ok_or(ChainAccessError::Unsupported)
    }

    /// Whether the current context lists the node's whole pool; `None` when
    /// no context is held.
    pub fn mempool_complete(&self) -> Option<bool> {
        self.context
            .read()
            .as_ref()
            .map(|context| context.mempool_complete)
    }

    /// What this wallet tracks, for a node whose pool is over the wire budget;
    /// see [`spending_hints`]. `None` when the store cannot be read.
    fn relevance_hints(&self) -> Option<wire::SpendingContextRequest> {
        match tracked_for_hints(self.store.as_ref()) {
            Ok(tracked) => spending_hints(tracked, wire::MAX_SPENDING_CONTEXT_REQUEST_BYTES),
            Err(error) => {
                tracing::warn!(%error, "spending context hints could not be read");
                None
            }
        }
    }

    /// The node's spending context. The plain `GET` comes first and reads
    /// nothing from the store. Only when the node answers that the context
    /// is over its wire budget does the daemon build its hints and `POST`
    /// them, unless that request is paused after the node showed it has no
    /// such form or the connection failed. When the `POST` fails, the `GET`
    /// answer stands.
    fn fetch_context(&self) -> Result<wire::SpendingContext, ChainClientError> {
        let over_budget = match self.chain.spending_context() {
            Err(error @ ChainClientError::SpendingContextOverBudget(_)) => error,
            answered => return answered,
        };
        if self.chain.spending_request_paused() {
            return Err(over_budget);
        }
        let Some(request) = self.relevance_hints() else {
            return Err(over_budget);
        };
        match self.chain.spending_context_for(&request) {
            Ok(context) => Ok(context),
            Err(error @ ChainClientError::ShuttingDown(_)) => Err(error),
            Err(ChainClientError::Unsupported) => Err(over_budget),
            Err(
                error @ (ChainClientError::Unavailable(_)
                | ChainClientError::Overloaded { .. }
                | ChainClientError::SpendingContextOverBudget(_)),
            ) => {
                tracing::debug!(
                    %error,
                    "spending context request naming this wallet's boxes was not answered"
                );
                Err(over_budget)
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    "spending context request naming this wallet's boxes failed"
                );
                Err(over_budget)
            }
        }
    }

    fn node_tip(&self) -> Result<CommittedTip, ChainAccessError> {
        self.chain
            .committed_tip_within(PROBE_TIMEOUT)
            .map_err(chain_error)
    }

    async fn private_rpc<T: serde::de::DeserializeOwned + Send + 'static>(
        &self,
        method: reqwest::Method,
        path: String,
        body: Option<serde_json::Value>,
    ) -> Result<T, TxSubmitError> {
        if !self
            .context
            .read()
            .as_ref()
            .is_some_and(|context| context.private_queue_available)
        {
            return Err(submit_error("private_mining_unavailable"));
        }
        let chain = self.chain.clone();
        tokio::task::spawn_blocking(move || {
            let (status, bytes) = chain
                .rpc(method, &path, body, RPC_TIMEOUT)
                .map_err(submit_chain_error)?;
            if !status.is_success() {
                return Err(private_queue_error(status, &bytes));
            }
            serde_json::from_slice(&bytes).map_err(|_| submit_error("invalid_node_response"))
        })
        .await
        .map_err(|_| submit_error("node_rpc_worker_failed"))?
    }
}

impl SpendingPreparation for RemoteSpendingAccess {
    fn refresh(&self) -> Result<WalletEngineConfig, WalletAdminError> {
        *self.context.write() = None;
        let wire = self.fetch_context().map_err(preparation_error)?;
        let mut context = decode_context(wire, self.network)
            .map_err(|error| WalletAdminError::Internal(error.to_string()))?;
        self.sent.lock().add_to(
            &mut context.inputs,
            &mut context.outputs,
            &mut context.transactions,
        );
        let context = Arc::new(context);
        if !context.mempool_complete {
            tracing::info!(
                listed_outputs = context.outputs.len(),
                "the node's pool is over the spending context budget; it listed only the pool transactions relevant to this wallet"
            );
        }
        let config = WalletEngineConfig {
            network: self.network.prefix(),
            expose_private_keys: false,
            reemission: context.reemission.clone(),
            min_relay_fee_nano_erg: context.min_relay_fee,
            max_tx_size_bytes: context.max_tx_size,
        };
        *self.last_pruned.write() = Some(context.pruned);
        *self.context.write() = Some(context);
        Ok(config)
    }
    fn finish(&self) {
        *self.context.write() = None;
    }
}

fn preparation_error(error: ChainClientError) -> WalletAdminError {
    match error {
        ChainClientError::Conflict | ChainClientError::StaleTip { .. } => {
            WalletAdminError::StaleChainTip(
                "the committed node tip changed; retry the operation".into(),
            )
        }
        ChainClientError::ShuttingDown(_) => WalletAdminError::ShuttingDown,
        ChainClientError::Unauthorized => {
            WalletAdminError::NodeUnavailable("node operator authentication rejected".into())
        }
        ChainClientError::Timeout(_) => {
            WalletAdminError::NodeUnavailable("node signing context timed out".into())
        }
        ChainClientError::VersionMismatch => WalletAdminError::NodeUnavailable(error.to_string()),
        ChainClientError::Unsupported | ChainClientError::UnsupportedHistory { .. } => {
            WalletAdminError::NodeUnavailable("node spending capability unavailable".into())
        }
        ChainClientError::Unavailable(_)
        | ChainClientError::NotReady(_)
        | ChainClientError::SpendingContextOverBudget(_)
        | ChainClientError::Overloaded { .. }
        | ChainClientError::Transport(_)
        | ChainClientError::HistoryPruned { .. } => {
            WalletAdminError::NodeUnavailable("node signing context unavailable".into())
        }
        ChainClientError::Protocol(_)
        | ChainClientError::PageTooLarge { .. }
        | ChainClientError::Failure(_) => {
            WalletAdminError::Internal("invalid node spending context".into())
        }
    }
}

impl WalletChainAccess for RemoteSpendingAccess {
    fn wallet_scan_height(&self) -> Result<u32, ChainAccessError> {
        self.store
            .read()
            .and_then(|read| read.scan_cursor())
            .map(|cursor| cursor.map_or(0, |cursor| cursor.height))
            .map_err(|error| ChainAccessError::State(error.to_string()))
    }
    fn tip_height(&self) -> Result<u32, ChainAccessError> {
        let height = self
            .context
            .read()
            .as_ref()
            .map(|context| context.tip.height);
        match height {
            Some(height) => Ok(height),
            None => self.node_tip().map(|tip| tip.height),
        }
    }
    fn is_pruned(&self) -> bool {
        match self.context.read().as_ref() {
            Some(ctx) => ctx.pruned,
            // No pinned context: use the last refresh, else assume pruned.
            None => self.last_pruned.read().unwrap_or(true),
        }
    }
    fn reserved_wallet_inputs(&self) -> Result<BTreeSet<[u8; 32]>, WalletAdminError> {
        self.context()
            .map(|ctx| ctx.private_inputs.clone())
            .map_err(|e| WalletAdminError::Internal(e.to_string()))
    }
    fn reemission_rules_owned(&self) -> Option<ReemissionRuleInputs> {
        self.context
            .read()
            .as_ref()
            .and_then(|ctx| ctx.reemission.clone())
    }
    fn read_block_at_supported(&self) -> Result<bool, RescanReadError> {
        let tip = self.node_tip().map_err(|e| RescanReadError::Corrupt {
            height: 0,
            reason: e.to_string(),
        })?;
        if tip.height == 0 {
            return Ok(true);
        }
        let until = Instant::now() + BLOCK_PATIENCE;
        ask_patiently(until, || self.chain.block_at(1, tip.clone()))
            .map(|_| true)
            .map_err(|source| RescanReadError::Chain { height: 1, source })
    }
    fn read_block_at(&self, height: u32) -> Result<Option<RescanBlock>, RescanReadError> {
        let tip = self.node_tip().map_err(|e| RescanReadError::Corrupt {
            height,
            reason: e.to_string(),
        })?;
        let until = Instant::now() + BLOCK_PATIENCE;
        let block = ask_patiently(until, || self.chain.block_at(height, tip.clone()))
            .map_err(|source| RescanReadError::Chain { height, source })?;
        let txs = block
            .transactions
            .into_iter()
            .map(|tx| {
                let outputs = tx
                    .outputs
                    .into_iter()
                    .filter_map(|output| {
                        let parsed = match chain_box(&output.bytes, &output.box_id, "rescan output")
                        {
                            Ok(parsed) => parsed?,
                            Err(source) => {
                                return Some(Err(RescanReadError::Chain { height, source }))
                            }
                        };
                        Some(Ok(OwnedBlockOutput {
                            box_id: output.box_id,
                            output_index: output.index,
                            ergo_tree_bytes: parsed.candidate.ergo_tree_bytes().to_vec(),
                            value: parsed.candidate.value,
                            assets: parsed
                                .candidate
                                .tokens
                                .iter()
                                .map(|token| (*token.token_id.as_bytes(), token.amount))
                                .collect(),
                            miner_reward_pubkey: ergo_wallet::proving::extract_miner_reward_pubkey(
                                parsed.candidate.ergo_tree_bytes(),
                            ),
                            box_bytes: output.bytes,
                        }))
                    })
                    .collect::<Result<Vec<_>, RescanReadError>>()?;
                Ok(RescanTx {
                    tx_id: tx.tx_id,
                    inputs: tx.inputs.into_iter().map(|input| input.box_id).collect(),
                    outputs,
                })
            })
            .collect::<Result<Vec<_>, RescanReadError>>()?;
        Ok(Some(RescanBlock {
            block_id: block.block_id,
            txs,
        }))
    }
    fn signing_view(&self) -> Result<Box<dyn SigningView>, ChainAccessError> {
        Ok(Box::new(RemoteSigningView {
            context: self.context()?,
            chain: self.chain.clone(),
        }))
    }
    fn committed_tip(&self) -> Result<Option<CommittedTip>, ChainAccessError> {
        self.node_tip().map(Some)
    }
    fn build_signing_context(&self) -> Result<BlockchainStateContext, ChainAccessError> {
        Ok(self.context()?.state.clone())
    }
    fn build_signing_params(&self) -> Result<BlockchainParameters, ChainAccessError> {
        Ok(self.context()?.signing.clone())
    }
    fn build_protocol_params(&self) -> Result<ProtocolParams, ChainAccessError> {
        Ok(self.context()?.protocol.clone())
    }
    fn lookup_utxo(&self, id: &[u8; 32]) -> Result<Option<ErgoBox>, ChainAccessError> {
        RemoteSigningView {
            context: self.context()?,
            chain: self.chain.clone(),
        }
        .lookup_utxo(id)
    }
}

struct RemoteSigningView {
    context: Arc<OwnedContext>,
    chain: Arc<HttpChainClient>,
}
impl SigningView for RemoteSigningView {
    fn intended_candidate_context(&self) -> Option<ergo_wallet::tx_context::SigningContext<'_>> {
        self.context
            .candidate
            .as_ref()
            .map(|candidate| candidate.signing_context(&self.context.protocol.validation_settings))
    }
    fn tip(&self) -> CommittedTip {
        self.context.tip.clone()
    }
    fn headers(&self) -> &[Header] {
        &self.context.headers
    }
    fn header_ids(&self) -> &[[u8; 32]] {
        &self.context.header_ids
    }
    fn state_context(&self) -> &BlockchainStateContext {
        &self.context.state
    }
    fn active_params(&self) -> &ActiveProtocolParameters {
        &self.context.active
    }
    fn signing_params(&self) -> &BlockchainParameters {
        &self.context.signing
    }
    fn protocol_params(&self) -> &ProtocolParams {
        &self.context.protocol
    }
    fn reemission_rules(&self) -> Option<&ReemissionRuleInputs> {
        self.context.reemission.as_ref()
    }
    fn lookup_utxo(&self, id: &[u8; 32]) -> Result<Option<ErgoBox>, ChainAccessError> {
        let response = self
            .chain
            .lookup_utxo(*id, self.context.tip.clone())
            .map_err(chain_error)?;
        match response.utxo {
            Some(utxo) => chain_box(&utxo.bytes, id, "signing input").map_err(chain_error),
            None => Ok(None),
        }
    }
    fn pool_complete(&self) -> bool {
        self.context.mempool_complete
    }
}

impl MempoolOverlay for RemoteSpendingAccess {
    fn is_spent_by_pool(&self, id: &Digest32) -> bool {
        self.context
            .read()
            .as_ref()
            .is_some_and(|ctx| ctx.inputs.contains_key(id))
    }
    fn pool_spending_tx(&self, id: &Digest32) -> Option<Digest32> {
        self.context
            .read()
            .as_ref()
            .and_then(|ctx| ctx.inputs.get(id).copied())
    }
    fn listed_at(&self) -> Option<CommittedTip> {
        self.context.read().as_ref().map(|ctx| ctx.tip.clone())
    }
    fn pool_transaction(&self, id: &Digest32) -> Option<Arc<[u8]>> {
        let context = self.context.read();
        context.as_ref()?.transactions.get(id).cloned()
    }
    fn pool_outputs(&self) -> Arc<HashMap<Digest32, ErgoBox>> {
        self.context
            .read()
            .as_ref()
            .map(|ctx| ctx.outputs.clone())
            .unwrap_or_default()
    }
    fn pool_complete(&self) -> bool {
        self.context
            .read()
            .as_ref()
            .is_none_or(|ctx| ctx.mempool_complete)
    }
    fn box_snapshot(&self, _ids: &[Digest32]) -> MempoolBoxSnapshot {
        match self.context.read().as_ref() {
            Some(ctx) => MempoolBoxSnapshot {
                outputs: ctx.outputs.clone(),
                spent_box_ids: ctx.inputs.keys().copied().collect(),
                complete: ctx.mempool_complete,
            },
            None => MempoolBoxSnapshot {
                outputs: Arc::default(),
                spent_box_ids: HashSet::new(),
                complete: true,
            },
        }
    }
}

#[async_trait]
impl TxSubmitter for RemoteSpendingAccess {
    async fn submit_transaction(&self, bytes: Vec<u8>) -> Result<String, TxSubmitError> {
        let context = self
            .context()
            .map_err(|_| submit_error("signing_context_unavailable"))?;
        let chain = self.chain.clone();
        let (expected, transaction) = outgoing_transaction(&bytes, context.active.block_version)
            .map_err(|_| submit_error("unreadable_transaction"))?;
        let bytes: Arc<[u8]> = Arc::from(bytes);
        let sent = bytes.clone();
        let response = tokio::task::spawn_blocking(move || {
            chain.admit_transaction(wire::SubmitRequest {
                transaction: hex::encode(bytes),
                snapshot_id: Some(hex::encode(context.tip.header_id)),
            })
        })
        .await
        .map_err(|_| submit_error("node_rpc_worker_failed"))?
        .map_err(submit_chain_error)?;
        match response {
            wire::AdmissionResponse::Accepted { tx_id }
            | wire::AdmissionResponse::Duplicate { tx_id } => {
                if tx_id != expected {
                    return Err(submit_error("invalid_node_transaction_id"));
                }
                self.sent.lock().remember(transaction, sent);
                Ok(tx_id)
            }
            wire::AdmissionResponse::Rejected { reason, detail } => {
                Err(TxSubmitError { reason, detail })
            }
        }
    }
    fn private_mining_configured(&self) -> bool {
        self.context
            .read()
            .as_ref()
            .is_some_and(|ctx| ctx.private_configured)
    }
    async fn submit_private_transaction(
        &self,
        bytes: Vec<u8>,
        options: mining::PrivateTransactionOptions,
    ) -> Result<String, TxSubmitError> {
        if !self.private_mining_configured() {
            return Err(submit_error("private_mining_unavailable"));
        }
        let block_version = self
            .context()
            .map_err(|_| submit_error("signing_context_unavailable"))?
            .active
            .block_version;
        let (expected, _) = outgoing_transaction(&bytes, block_version)
            .map_err(|_| submit_error("unreadable_transaction"))?;
        let entry: mining::PrivateTransactionEntry = self.private_rpc(reqwest::Method::POST,
            "api/v1/mining/private-transactions".into(), Some(serde_json::json!({"signed_transaction_hex": hex::encode(bytes), "options": options}))).await?;
        if entry.tx_id != expected {
            return Err(submit_error("invalid_node_transaction_id"));
        }
        Ok(entry.tx_id)
    }
    async fn private_transactions(
        &self,
    ) -> Result<Vec<mining::PrivateTransactionEntry>, TxSubmitError> {
        #[derive(Deserialize)]
        struct Entries {
            items: Vec<mining::PrivateTransactionEntry>,
        }
        let entries: Entries = self
            .private_rpc(
                reqwest::Method::GET,
                "api/v1/mining/private-transactions".into(),
                None,
            )
            .await?;
        for entry in &entries.items {
            decode_id(&entry.tx_id, "private transaction id").map_err(submit_chain_error)?;
        }
        Ok(entries.items)
    }
    async fn cancel_private_transaction(&self, id: String) -> Result<(), TxSubmitError> {
        decode_id(&id, "private transaction id").map_err(submit_chain_error)?;
        let entry: mining::PrivateTransactionEntry = self
            .private_rpc(
                reqwest::Method::POST,
                format!("api/v1/mining/private-transactions/{id}/cancel"),
                None,
            )
            .await?;
        if entry.tx_id != id {
            return Err(submit_error("invalid_node_transaction_id"));
        }
        Ok(())
    }
}

/// What a wallet tracks, as a spending context request names it.
#[derive(Default)]
struct TrackedForHints {
    /// The wallet's unspent boxes, confirmed or immature.
    wallet_boxes: Vec<[u8; 32]>,
    /// Pay-to-public-key trees of tracked keys: the trees of the wallet's
    /// own unconfirmed outputs.
    key_trees: BTreeSet<Vec<u8>>,
    /// The exact trees of scan rules, watch-only accounts included.
    scan_trees: BTreeSet<Vec<u8>>,
    /// Unspent boxes tracked by scans and watch-only accounts.
    scan_boxes: Vec<[u8; 32]>,
}

fn tracked_for_hints(store: &dyn WalletStore) -> Result<TrackedForHints, String> {
    use ergo_wallet_service::wallet::types::{BoxStatus, ScanBoxStatus};
    let read = store.read().map_err(|error| error.to_string())?;
    let mut tracked = TrackedForHints::default();
    for record in read.all_boxes().map_err(|error| error.to_string())? {
        if !matches!(record.status, BoxStatus::Spent { .. }) {
            tracked.wallet_boxes.push(record.box_id);
        }
    }
    for (_, pubkey, _) in read
        .tracked_pubkeys_with_paths()
        .map_err(|error| error.to_string())?
    {
        if let Ok(tree) = ergo_ser::address::build_p2pk_tree_bytes(&pubkey) {
            tracked.key_trees.insert(tree);
        }
    }
    let registry = read.scan_registry().map_err(|error| error.to_string())?;
    for stored in registry.scans {
        if let Ok(scan) = serde_json::from_slice::<ergo_wallet_service::scan::Scan>(&stored.json) {
            tracked.scan_trees.extend(scan.tracking_rule.exact_trees());
        }
        for record in read
            .scan_boxes(stored.id)
            .map_err(|error| error.to_string())?
        {
            if record.status == ScanBoxStatus::Unspent {
                tracked.scan_boxes.push(record.box_id);
            }
        }
    }
    Ok(tracked)
}

/// The request naming what the wallet tracks, within `limit` bytes of JSON.
///
/// The wallet's own unspent boxes and its key trees come first and must all
/// fit: the node must list every pool spend of them, and a box or tree left
/// out could have its pool spend go unlisted, so it would look unspent. When
/// they do not fit there is no request, and the context stays unavailable as
/// it was. Scan trees and scan boxes follow while they fit; the node lists
/// the pool transactions they match in connected groups, each as a whole or
/// left out together when it does not fit.
fn spending_hints(tracked: TrackedForHints, limit: usize) -> Option<wire::SpendingContextRequest> {
    // JSON for the four field names and the object; each entry adds its
    // quotes and a separator.
    let mut remaining = limit.checked_sub(128)?;
    let mut fits = |hex: &str| match remaining.checked_sub(hex.len() + 3) {
        Some(rest) => {
            remaining = rest;
            true
        }
        None => false,
    };
    let usable =
        |tree: &Vec<u8>| !tree.is_empty() && tree.len() <= wire::MAX_SPENDING_HINT_TREE_BYTES;
    let mut request = wire::SpendingContextRequest::default();
    let wallet_boxes = tracked.wallet_boxes.len();
    let mut named = HashSet::with_capacity(wallet_boxes);
    let own_boxes = tracked
        .wallet_boxes
        .into_iter()
        .filter(|id| named.insert(*id))
        .map(|id| (hex::encode(id), false));
    let own_trees = tracked
        .key_trees
        .iter()
        .filter(|tree| usable(tree))
        .map(|tree| (hex::encode(tree), true));
    for (entry, is_tree) in own_boxes.chain(own_trees) {
        if !fits(&entry) {
            tracing::warn!(
                boxes = wallet_boxes,
                keys = tracked.key_trees.len(),
                "this wallet's unspent box ids and key trees do not fit the spending context request; the node's pool is listed only when it fits its wire budget"
            );
            return None;
        }
        if is_tree {
            request.relevant_trees.push(entry);
        } else {
            request.relevant_box_ids.push(entry);
        }
    }
    let mut omitted = 0usize;
    for tree in &tracked.scan_trees {
        if !usable(tree) || tracked.key_trees.contains(tree) {
            continue;
        }
        let tree = hex::encode(tree);
        if fits(&tree) {
            request.relevant_scan_trees.push(tree);
        } else {
            omitted += 1;
        }
    }
    for id in tracked.scan_boxes {
        if !named.insert(id) {
            continue;
        }
        let id = hex::encode(id);
        if fits(&id) {
            request.relevant_scan_box_ids.push(id);
        } else {
            omitted += 1;
        }
    }
    if omitted > 0 {
        tracing::warn!(
            omitted,
            "spending context request leaves out some scan boxes or trees; their pool matches are listed only when the node's pool fits its wire budget"
        );
    }
    Some(request)
}

fn chain_error(error: ChainClientError) -> ChainAccessError {
    match error {
        ChainClientError::StaleTip { expected, actual } => {
            ChainAccessError::StaleTip { expected, actual }
        }
        ChainClientError::Unsupported => ChainAccessError::Unsupported,
        error => ChainAccessError::State(error.to_string()),
    }
}
fn submit_error(reason: &str) -> TxSubmitError {
    TxSubmitError {
        reason: reason.into(),
        detail: None,
    }
}
/// Why the node refused a request about its private transactions: the reason in
/// its answer, unless the node itself is the reason.
fn private_queue_error(status: StatusCode, body: &[u8]) -> TxSubmitError {
    #[derive(Deserialize)]
    struct Failure {
        error: FailureInner,
    }
    #[derive(Deserialize)]
    struct FailureInner {
        reason: String,
    }
    // A refusal by the node's rate limit says nothing about the transaction, and
    // the queue answers nothing with `404`: that one is not from the node.
    let of_node = status.is_server_error()
        || matches!(
            status,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::NOT_FOUND
        );
    match serde_json::from_slice::<Failure>(body) {
        Ok(Failure { error }) if !of_node && is_reason(&error.reason) => {
            submit_error(&error.reason)
        }
        _ => submit_chain_error(rpc_status_error(status)),
    }
}

fn is_reason(text: &str) -> bool {
    (1..=64).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

fn submit_chain_error(error: ChainClientError) -> TxSubmitError {
    let reason = match error {
        ChainClientError::Unauthorized => "unauthorized",
        ChainClientError::Conflict | ChainClientError::StaleTip { .. } => "stale_chain_tip",
        ChainClientError::Timeout(_) => "timeout",
        ChainClientError::Overloaded { .. } => "overloaded",
        ChainClientError::ShuttingDown(_) => "shutting_down",
        _ => "node_rpc_failed",
    };
    submit_error(reason)
}
fn protocol_error(message: &str) -> ChainClientError {
    ChainClientError::Protocol(message.into())
}
/// The transaction in `bytes` and the id the node gives it. Refuses bytes this
/// daemon would write differently.
fn outgoing_transaction(
    bytes: &[u8],
    block_version: u8,
) -> Result<(String, Transaction), ChainClientError> {
    let tx = read_versioned_transaction(bytes, block_version)?;
    let mut writer = VlqWriter::new();
    write_transaction_preserving_extension_encodings(&mut writer, &tx)
        .map_err(|_| protocol_error("transaction cannot be canonicalized"))?;
    if writer.result() != bytes {
        return Err(protocol_error("transaction is noncanonical"));
    }
    let id = transaction_id(&tx).map_err(|_| protocol_error("transaction id failed"))?;
    Ok((hex::encode(id.as_bytes()), tx))
}

/// The outputs of a transaction with this id, by box id.
fn created_boxes(
    tx_id: ModifierId,
    candidates: Vec<ErgoBoxCandidate>,
) -> Result<Vec<(Digest32, ErgoBox)>, ChainClientError> {
    candidates
        .into_iter()
        .enumerate()
        .map(|(index, candidate)| {
            let ergo_box = ErgoBox {
                candidate,
                transaction_id: tx_id,
                index: u16::try_from(index)
                    .map_err(|_| protocol_error("pool output index overflow"))?,
            };
            let id = ergo_box
                .box_id()
                .map_err(|_| protocol_error("pool box id failed"))?;
            Ok((Digest32::from_bytes(*id.as_bytes()), ergo_box))
        })
        .collect()
}

/// Read a transaction under the script version the node admits it under.
fn read_versioned_transaction(
    bytes: &[u8],
    block_version: u8,
) -> Result<Transaction, ChainClientError> {
    let version = ergo_validation::derive_activated_script_version(block_version);
    let mut reader = VlqReader::new(bytes).with_activated_script_version(version);
    let (tx, size) = match read_transaction(&mut reader) {
        Ok(tx) => (tx, reader.position()),
        Err(_) => read_transaction_of_any_version(bytes)
            .map_err(|_| protocol_error("transaction does not decode"))?,
    };
    if size != bytes.len() {
        return Err(protocol_error("transaction has trailing bytes"));
    }
    Ok(tx)
}

fn decode_update(hex: &str) -> Result<ErgoValidationSettingsUpdate, ChainClientError> {
    let update =
        ErgoValidationSettingsUpdate::deserialize_exact(&decode_hex(hex, "validation settings")?)
            .map_err(|_| protocol_error("invalid validation settings codec"))?;
    update
        .validate_sigma_status_ids()
        .map_err(|_| protocol_error("unsupported validation settings"))?;
    Ok(update)
}

fn decode_context(
    wire: wire::SpendingContext,
    network: Network,
) -> Result<OwnedContext, ChainClientError> {
    if wire.version != wire::SPENDING_CONTEXT_VERSION || wire.network != network.as_str() {
        return Err(protocol_error(
            "spending context version or network mismatch",
        ));
    }
    let tip = neutral_tip(wire.tip)?;
    if wire.headers.is_empty()
        || wire.headers.len() > 10
        || wire.headers.len() < tip.height.min(10) as usize
        || wire.mempool_sequence == 0
        || wire.max_tx_size_bytes == 0
    {
        return Err(protocol_error("spending context is incomplete"));
    }
    let mut headers = Vec::new();
    let mut header_ids = Vec::new();
    for encoded in wire.headers {
        let header = ergo_wallet_service::ChainHeader {
            height: encoded.height,
            header_id: decode_id(&encoded.header_id, "header id")?,
            parent_id: decode_id(&encoded.parent_id, "parent id")?,
            timestamp_unix_ms: encoded.timestamp_unix_ms,
            header_bytes: decode_hex(&encoded.header_bytes, "header bytes")?,
        };
        let decoded = header
            .authenticate()
            .map_err(|_| protocol_error("spending header authentication failed"))?;
        header_ids.push(header.header_id);
        headers.push(decoded);
    }
    if header_ids[0] != tip.header_id || headers[0].height != tip.height {
        return Err(protocol_error("spending header window has wrong tip"));
    }
    for i in 1..headers.len() {
        if headers[i - 1].parent_id.as_bytes() != &header_ids[i]
            || headers[i].height.checked_add(1) != Some(headers[i - 1].height)
        {
            return Err(protocol_error("spending header window is discontinuous"));
        }
    }
    let pre = wire.pre_header;
    let miner: [u8; 33] = decode_hex(&pre.miner_pubkey, "preheader miner")?
        .try_into()
        .map_err(|_| protocol_error("invalid preheader miner length"))?;
    if decode_id(&pre.parent_id, "preheader parent")? != tip.header_id
        || tip.height.checked_add(1) != Some(pre.height)
        || pre.version != headers[0].version
        || headers[0].timestamp.checked_add(1) != Some(pre.timestamp)
        || pre.n_bits != headers[0].n_bits
        || pre.votes != [0; 3]
        || miner != *headers[0].solution.pk().as_bytes()
    {
        return Err(protocol_error(
            "synthetic preheader does not match committed tip",
        ));
    }
    let digest: [u8; 33] = decode_hex(&wire.previous_state_digest, "state digest")?
        .try_into()
        .map_err(|_| protocol_error("invalid state digest length"))?;
    if digest != *headers[0].state_root.as_bytes() {
        return Err(protocol_error("state digest does not match tip header"));
    }
    let p = wire.parameters;
    if p.missing_core_parameters & !0x01ff != 0 {
        return Err(protocol_error(
            "active parameter missing-field mask is invalid",
        ));
    }
    let active = ActiveProtocolParameters {
        missing_core_parameters: p.missing_core_parameters,
        epoch_start_height: p.epoch_start_height,
        block_version: p.block_version,
        storage_fee_factor: p.storage_fee_factor,
        min_value_per_byte: p.min_value_per_byte,
        max_block_size: p.max_block_size,
        max_block_cost: p.max_block_cost,
        token_access_cost: p.token_access_cost,
        input_cost: p.input_cost,
        data_input_cost: p.data_input_cost,
        output_cost: p.output_cost,
        subblocks_per_block: p.subblocks_per_block,
        extra: p.extra,
        proposed_update: decode_update(&p.proposed_update)?,
        activated_update: decode_update(&p.activated_update)?,
        announced_settings: p
            .announced_settings
            .as_deref()
            .map(decode_update)
            .transpose()?,
    };
    active
        .validate()
        .map_err(|_| protocol_error("invalid active spending parameters"))?;
    if active.epoch_start_height > tip.height {
        return Err(protocol_error("active parameters begin above tip"));
    }
    let settings = ErgoValidationSettings {
        update_from_initial: decode_update(&wire.validation_settings)?,
    };
    let protocol = ProtocolParams::from_active_with_settings(&active, &settings);
    let signing = BlockchainParameters {
        max_block_cost: active.max_block_cost as u64,
        input_cost: active.input_cost as u64,
        data_input_cost: active.data_input_cost as u64,
        output_cost: active.output_cost as u64,
        token_access_cost: active.token_access_cost as u64,
        interpreter_init_cost: ergo_validation::INTERPRETER_INIT_COST,
        block_version: active.block_version,
    };
    let reemission = wire
        .reemission
        .map(|r| -> Result<ReemissionRuleInputs, ChainClientError> {
            Ok(ReemissionRuleInputs {
                check_rules: r.check_rules,
                activation_height: r.activation_height,
                reemission_token_id: decode_id(&r.reemission_token_id, "reemission token")?,
                pay_to_reemission_tree: decode_hex(&r.pay_to_reemission_tree, "reemission tree")?,
                emission: r
                    .emission
                    .map(|e| -> Result<EmissionRuleInputs, ChainClientError> {
                        let m = e.monetary;
                        if m.epoch_length == 0 {
                            return Err(protocol_error("emission epoch length is zero"));
                        }
                        Ok(EmissionRuleInputs {
                            emission_nft_id: decode_id(&e.emission_nft_id, "emission NFT")?,
                            emission_tree: decode_hex(&e.emission_tree, "emission tree")?,
                            monetary: ergo_chain_spec::MonetaryParams {
                                fixed_rate: m.fixed_rate,
                                fixed_rate_period: m.fixed_rate_period,
                                epoch_length: m.epoch_length,
                                one_epoch_reduction: m.one_epoch_reduction,
                                founders_initial_reward: m.founders_initial_reward,
                                miner_reward_delay: m.miner_reward_delay,
                            },
                        })
                    })
                    .transpose()?,
            })
        })
        .transpose()?;
    let mut outputs = HashMap::new();
    let mut inputs = HashMap::new();
    let mut transactions = HashMap::new();
    for encoded in wire.mempool_transactions {
        let bytes = decode_hex(&encoded, "pool transaction")?;
        let tx = read_versioned_transaction(&bytes, active.block_version)?;
        // The node admits a transaction whose encoding differs from its own
        // writer's: ids and signatures commit to the signed bytes, not the
        // wire form. Inputs, outputs and ids come from the parsed transaction,
        // so the encoding the node sends does not change the overlay.
        let tx_id =
            transaction_id(&tx).map_err(|_| protocol_error("pool transaction id failed"))?;
        let digest = Digest32::from_bytes(*tx_id.as_bytes());
        if transactions.insert(digest, Arc::from(bytes)).is_some() {
            return Err(protocol_error("duplicate pool transaction"));
        }
        for input in tx.inputs {
            if inputs
                .insert(Digest32::from_bytes(*input.box_id.as_bytes()), digest)
                .is_some()
            {
                return Err(protocol_error("conflicting pool inputs"));
            }
        }
        for (id, ergo_box) in created_boxes(tx_id, tx.output_candidates)? {
            if outputs.insert(id, ergo_box).is_some() {
                return Err(protocol_error("duplicate pool output"));
            }
        }
    }
    let private_inputs = wire
        .private_reserved_inputs
        .iter()
        .map(|id| decode_id(id, "private reservation"))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if private_inputs.len() != wire.private_reserved_inputs.len()
        || (wire.private_queue_revision.is_none()
            && (!private_inputs.is_empty() || wire.private_mining_configured))
    {
        return Err(protocol_error(
            "private queue reservation snapshot is inconsistent",
        ));
    }
    // The node validates mempool admission against this same prediction.
    let candidate = ergo_wallet_service::engine::MempoolCandidate::new(
        &headers,
        &header_ids,
        ADDigest::from_bytes(digest),
        active.block_version,
    );
    Ok(OwnedContext {
        tip,
        header_ids,
        candidate,
        state: BlockchainStateContext {
            sigma_last_headers: headers.clone(),
            sigma_pre_header: ergo_validation::pre_header::CandidatePreHeader {
                version: pre.version,
                parent_id: decode_id(&pre.parent_id, "preheader parent")?,
                height: pre.height,
                timestamp: pre.timestamp,
                n_bits: pre.n_bits,
                votes: pre.votes.into(),
                miner_pubkey: miner,
            },
            previous_state_digest: ADDigest::from_bytes(digest),
        },
        headers,
        active,
        signing,
        protocol,
        reemission,
        outputs: Arc::new(outputs),
        inputs,
        transactions,
        mempool_complete: wire.mempool_complete,
        private_inputs,
        private_configured: wire.private_mining_configured,
        private_queue_available: wire.private_queue_revision.is_some(),
        // A snapshot-bootstrap node can retain no genesis history even while
        // its configured pruning flag is false. Unknown coverage also cannot
        // authorize a full replay; current UTXO/signing data stays usable.
        pruned: wire.pruned || wire.minimum_history_height.is_none_or(|height| height > 1),
        min_relay_fee: wire.min_relay_fee_nano_erg,
        max_tx_size: wire.max_tx_size_bytes as usize,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context_fixture() -> wire::SpendingContext {
        let miner: [u8; 33] =
            hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap()
                .try_into()
                .unwrap();
        let header = Header {
            version: 2,
            parent_id: ergo_primitives::digest::ModifierId::from_bytes([0; 32]),
            ad_proofs_root: Digest32::from_bytes([0; 32]),
            transactions_root: Digest32::from_bytes([0; 32]),
            state_root: ADDigest::from_bytes([0; 33]),
            timestamp: 1_000_001,
            extension_root: Digest32::from_bytes([0; 32]),
            n_bits: 16842752,
            height: 1,
            votes: [0; 3],
            unparsed_bytes: Vec::new(),
            solution: ergo_ser::autolykos::AutolykosSolution::V2 {
                pk: ergo_primitives::group_element::GroupElement::from(miner),
                nonce: [0; 8],
            },
        };
        let (bytes, id) = ergo_ser::header::serialize_header(&header).unwrap();
        let p = ergo_validation::scala_launch();
        wire::SpendingContext {
            version: wire::SPENDING_CONTEXT_VERSION,
            network: "mainnet".into(),
            tip: wire::ChainTip {
                height: 1,
                header_id: hex::encode(id.as_bytes()),
            },
            headers: vec![wire::ChainHeader {
                height: 1,
                header_id: hex::encode(id.as_bytes()),
                parent_id: "00".repeat(32),
                timestamp_unix_ms: header.timestamp,
                header_bytes: hex::encode(bytes),
            }],
            pre_header: wire::SpendingPreHeader {
                version: header.version,
                parent_id: hex::encode(id.as_bytes()),
                height: 2,
                timestamp: header.timestamp + 1,
                n_bits: header.n_bits,
                votes: [0; 3],
                miner_pubkey: hex::encode(miner),
            },
            pre_header_source: wire::SpendingPreHeaderSource::SyntheticCommittedTip,
            previous_state_digest: hex::encode(header.state_root.as_bytes()),
            parameters: wire::SpendingParameters {
                missing_core_parameters: p.missing_core_parameters,
                epoch_start_height: p.epoch_start_height,
                block_version: p.block_version,
                storage_fee_factor: p.storage_fee_factor,
                min_value_per_byte: p.min_value_per_byte,
                max_block_size: p.max_block_size,
                max_block_cost: p.max_block_cost,
                token_access_cost: p.token_access_cost,
                input_cost: p.input_cost,
                data_input_cost: p.data_input_cost,
                output_cost: p.output_cost,
                subblocks_per_block: p.subblocks_per_block,
                extra: p.extra,
                proposed_update: hex::encode(p.proposed_update.serialize()),
                activated_update: hex::encode(p.activated_update.serialize()),
                announced_settings: None,
            },
            validation_settings: hex::encode(ErgoValidationSettingsUpdate::empty().serialize()),
            reemission: None,
            pruned: false,
            minimum_history_height: Some(0),
            min_relay_fee_nano_erg: 1_000_000,
            max_tx_size_bytes: 90_000,
            mempool_sequence: 1,
            mempool_transactions: Vec::new(),
            mempool_complete: true,
            private_mining_configured: false,
            private_queue_revision: None,
            private_reserved_inputs: Vec::new(),
        }
    }

    /// The node's rate limit is not a fault of the transaction.
    #[test]
    fn the_nodes_rate_limit_is_no_refusal_of_a_private_transaction() {
        let reason = |status, reason: &str| {
            let body = serde_json::json!({"error": {"reason": reason}}).to_string();
            private_queue_error(status, body.as_bytes()).reason
        };
        let limited = StatusCode::TOO_MANY_REQUESTS;
        assert_eq!(reason(limited, "rate_limited"), "overloaded");
        assert_eq!(
            reason(StatusCode::BAD_REQUEST, "fee_too_low"),
            "fee_too_low"
        );
        assert_eq!(reason(StatusCode::BAD_REQUEST, "No <b>"), "node_rpc_failed");
        assert_eq!(
            reason(StatusCode::NOT_FOUND, "not_found"),
            "node_rpc_failed"
        );
    }

    #[test]
    fn pruning_requires_known_genesis_history_even_without_configured_pruning() {
        let fixture = context_fixture();
        let baseline = decode_context(fixture.clone(), Network::Mainnet).unwrap();
        for (configured, minimum, expected) in [
            (false, None, true),
            (false, Some(0), false),
            (false, Some(1), false),
            (false, Some(2), true),
            (true, Some(0), true),
            (true, Some(1), true),
        ] {
            let mut wire = fixture.clone();
            wire.pruned = configured;
            wire.minimum_history_height = minimum;
            let context = decode_context(wire, Network::Mainnet).unwrap();
            assert_eq!(
                context.pruned, expected,
                "configured={configured}, minimum={minimum:?}"
            );
            // Restricted replay coverage does not erase the authenticated
            // current state, adopted parameters or pinned signing context.
            assert_eq!(context.tip, baseline.tip);
            assert_eq!(
                context.state.previous_state_digest,
                baseline.state.previous_state_digest
            );
            assert_eq!(
                context.state.sigma_pre_header.height,
                baseline.state.sigma_pre_header.height
            );
            assert_eq!(context.header_ids, baseline.header_ids);
            assert_eq!(context.active, baseline.active);
        }
    }

    fn pool_transaction() -> ergo_ser::transaction::Transaction {
        use ergo_ser::input::{ContextExtension, Input, SpendingProof};
        let tree = ergo_ser::ergo_tree::read_ergo_tree(&mut VlqReader::new(
            &hex::decode(
                "0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            )
            .unwrap(),
        ))
        .unwrap();
        ergo_ser::transaction::Transaction {
            inputs: vec![Input {
                box_id: Digest32::from_bytes([0x31; 32]),
                spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty()).unwrap(),
            }],
            data_inputs: Vec::new(),
            output_candidates: vec![ergo_ser::ergo_box::ErgoBoxCandidate::new(
                10_000_000,
                tree,
                1,
                Vec::new(),
                ergo_ser::register::AdditionalRegisters::empty(),
            )
            .unwrap()],
        }
    }

    /// A pool entry whose encoding differs from walletd's writer is the same
    /// transaction: same id, inputs and output boxes. It fails the context
    /// without the parsed-transaction overlay.
    #[test]
    fn differently_encoded_pool_transaction_decodes_to_the_same_overlay() {
        let tx = pool_transaction();
        let mut writer = VlqWriter::new();
        write_transaction_preserving_extension_encodings(&mut writer, &tx).unwrap();
        let canonical = writer.result();
        assert_eq!(canonical[0], 0x01, "one input");
        let mut received = vec![0x81, 0x00];
        received.extend_from_slice(&canonical[1..]);
        let reread = read_transaction(&mut VlqReader::new(&received)).unwrap();
        assert_eq!(
            transaction_id(&reread).unwrap(),
            transaction_id(&tx).unwrap()
        );

        let decode = |bytes: &[u8]| {
            let mut wire = context_fixture();
            wire.mempool_transactions = vec![hex::encode(bytes)];
            decode_context(wire, Network::Mainnet).unwrap()
        };
        let expected = decode(&canonical);
        let context = decode(&received);
        assert_eq!(context.inputs, expected.inputs);
        assert_eq!(context.outputs, expected.outputs);
        let tx_id = Digest32::from_bytes(*transaction_id(&tx).unwrap().as_bytes());
        assert_eq!(
            context.inputs.get(&Digest32::from_bytes([0x31; 32])),
            Some(&tx_id)
        );
        assert_eq!(context.outputs.len(), 1);
        assert_eq!(context.transactions[&tx_id][..], received[..]);
        assert!(context.mempool_complete);

        // Structural checks still hold for differently encoded entries.
        let mut trailing = context_fixture();
        let mut with_trailing = received.clone();
        with_trailing.push(0);
        trailing.mempool_transactions = vec![hex::encode(with_trailing)];
        assert!(decode_context(trailing, Network::Mainnet).is_err());
        let mut duplicate = context_fixture();
        duplicate.mempool_transactions = vec![hex::encode(&canonical), hex::encode(&received)];
        assert!(decode_context(duplicate, Network::Mainnet).is_err());
    }

    #[test]
    fn a_sent_transaction_counts_until_the_pool_shows_it() {
        let id = |byte: u8| Digest32::from_bytes([byte; 32]);
        let spending = |byte: u8| {
            let mut tx = pool_transaction();
            tx.inputs[0].box_id = id(byte);
            tx
        };
        let tx_id =
            |tx: &Transaction| Digest32::from_bytes(*transaction_id(tx).unwrap().as_bytes());
        let (first, second) = (spending(0x10), spending(0x20));
        let bytes = |byte: u8| Arc::<[u8]>::from([byte]);
        let mut sent = SentTransactions::default();
        // Another transaction took the place of this one in the pool.
        sent.remember(spending(0x30), bytes(1));
        sent.remember(first.clone(), bytes(1));
        sent.remember(second.clone(), bytes(1));
        let mut inputs = HashMap::from([(id(0x30), id(3))]);
        let mut outputs = Arc::default();
        let mut transactions = HashMap::new();
        sent.add_to(&mut inputs, &mut outputs, &mut transactions);
        // Each output has the bytes of its transaction, also here.
        assert_eq!(transactions.len(), 2);
        assert_eq!(transactions[&tx_id(&first)], bytes(1));
        assert_eq!(inputs.len(), 3);
        assert_eq!(inputs[&id(0x10)], tx_id(&first));
        assert_eq!(outputs.len(), 2);
        // The pool shows the first one now, and from then on speaks for it.
        let mut shown = HashMap::from([(id(0x10), tx_id(&first))]);
        sent.add_to(&mut shown, &mut Arc::default(), &mut HashMap::new());
        assert_eq!(shown[&id(0x20)], tx_id(&second));
        let mut inputs = HashMap::new();
        let mut outputs = Arc::default();
        sent.add_to(&mut inputs, &mut outputs, &mut HashMap::new());
        assert_eq!(inputs, HashMap::from([(id(0x20), tx_id(&second))]));
        assert_eq!(outputs.len(), 1);
        // The same transaction, or one that replaces it, is held once.
        sent.remember(second.clone(), bytes(1));
        assert_eq!(sent.0.len(), 1);
        // The second never appears.
        sent.0[0].at = Instant::now()
            .checked_sub(SentTransactions::HOLD)
            .expect("the machine has been up for longer");
        let mut later = HashMap::new();
        sent.add_to(&mut later, &mut Arc::default(), &mut HashMap::new());
        assert!(later.is_empty());
    }

    fn tracked(
        wallet: &[u8],
        key_trees: &[&[u8]],
        scan_trees: &[&[u8]],
        scans: &[u8],
    ) -> TrackedForHints {
        TrackedForHints {
            wallet_boxes: wallet.iter().map(|byte| [*byte; 32]).collect(),
            key_trees: key_trees.iter().map(|tree| tree.to_vec()).collect(),
            scan_trees: scan_trees.iter().map(|tree| tree.to_vec()).collect(),
            scan_boxes: scans.iter().map(|byte| [*byte; 32]).collect(),
        }
    }

    /// JSON bytes the request takes for `ids` box ids and trees of the given
    /// byte lengths, as [`spending_hints`] counts them.
    fn hint_bytes(ids: usize, trees: &[usize]) -> usize {
        128 + ids * 67 + trees.iter().map(|len| len * 2 + 3).sum::<usize>()
    }

    /// The wallet's boxes and key trees go in the fields the node must list
    /// every pool spend of; scan trees and scan boxes go in the scan fields.
    #[test]
    fn hints_name_own_boxes_and_keys_then_scan_trees_and_boxes() {
        let request = spending_hints(
            tracked(
                &[1, 2],
                &[&[0x10, 0x01], &[]],
                &[&[0x10, 0x01], &[0x20]],
                &[2, 3],
            ),
            wire::MAX_SPENDING_CONTEXT_REQUEST_BYTES,
        )
        .unwrap();
        // Empty trees are skipped; a scan box or tree the wallet already
        // names as its own is named once, as its own.
        assert_eq!(
            request.relevant_box_ids,
            ["01", "02"].map(|byte| byte.repeat(32)).to_vec()
        );
        assert_eq!(request.relevant_trees, vec!["1001".to_string()]);
        assert_eq!(request.relevant_scan_trees, vec!["20".to_string()]);
        assert_eq!(request.relevant_scan_box_ids, vec!["03".repeat(32)]);
        assert!(request.validate().is_ok());
        assert!(serde_json::to_vec(&request).unwrap().len() <= hint_bytes(3, &[2, 1]));

        // A tree larger than a box can hold is never named.
        let oversized = vec![0u8; wire::MAX_SPENDING_HINT_TREE_BYTES + 1];
        let request = spending_hints(
            tracked(&[], &[&oversized], &[&oversized], &[]),
            wire::MAX_SPENDING_CONTEXT_REQUEST_BYTES,
        )
        .unwrap();
        assert!(request.relevant_trees.is_empty());
        assert!(request.relevant_scan_trees.is_empty());
    }

    /// Scan trees and boxes are left out when space runs out, but the
    /// wallet's own boxes and key trees must all fit or there is no request.
    #[test]
    fn hints_need_every_own_entry_and_take_scan_entries_while_they_fit() {
        let all = || tracked(&[1, 2], &[&[0x10]], &[&[0x20]], &[3, 4]);
        let request = spending_hints(all(), hint_bytes(3, &[1, 1])).unwrap();
        assert_eq!(request.relevant_box_ids.len(), 2);
        assert_eq!(request.relevant_trees.len(), 1);
        assert_eq!(request.relevant_scan_trees.len(), 1);
        assert_eq!(request.relevant_scan_box_ids.len(), 1);
        let request = spending_hints(all(), hint_bytes(2, &[1])).unwrap();
        assert_eq!(request.relevant_box_ids.len(), 2);
        assert_eq!(request.relevant_trees.len(), 1);
        assert!(request.relevant_scan_trees.is_empty());
        assert!(request.relevant_scan_box_ids.is_empty());
        assert!(spending_hints(all(), hint_bytes(2, &[1]) - 1).is_none());
        assert!(spending_hints(tracked(&[1, 2], &[], &[], &[]), hint_bytes(2, &[]) - 1).is_none());
    }

    #[test]
    fn incomplete_pool_listing_is_recorded() {
        let mut wire = context_fixture();
        wire.mempool_complete = false;
        assert!(
            !decode_context(wire, Network::Mainnet)
                .unwrap()
                .mempool_complete
        );
    }

    /// #684: walletd derives the node's mempool prediction from the headers
    /// and parameters it receives, so contracts are signed against the
    /// context the node admits with, while the wire's synthetic successor
    /// (the tip's miner, zero votes) is kept as received.
    #[test]
    fn decoded_context_carries_the_mempool_candidate() {
        let context = decode_context(context_fixture(), Network::Mainnet).unwrap();
        let candidate = context.candidate.as_ref().expect("a tip gives a candidate");
        let signing = candidate.signing_context(&context.protocol.validation_settings);
        let expected = ergo_validation::TransactionContext::mempool_upcoming(
            &context.headers[0],
            &context.header_ids[0],
            context.active.block_version,
        );
        let pre = &signing.state_context.sigma_pre_header;
        assert_eq!(pre.height, expected.height);
        assert_eq!(pre.parent_id, expected.pre_header_parent_id);
        assert_eq!(pre.timestamp, expected.pre_header_timestamp);
        assert_eq!(u64::from(pre.n_bits), expected.pre_header_n_bits);
        assert_eq!(pre.version, expected.pre_header_version);
        assert_eq!(pre.votes, ergo_ser::pre_header::PreHeaderVotes::Empty);
        assert_eq!(pre.miner_pubkey, expected.miner_pubkey);
        assert_eq!(signing.header_ids, context.header_ids.as_slice());
        assert_eq!(
            signing.state_context.previous_state_digest,
            context.state.previous_state_digest
        );
        assert_eq!(context.state.sigma_pre_header.votes, [0; 3].into());
    }
}
