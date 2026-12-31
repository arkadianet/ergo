//! Wallet engine: the transport-neutral wallet orchestration shared by the
//! embedded node wallet and (in phase 3) the standalone wallet daemon.
//!
//! [`WalletEngine`] owns the wallet's secret storage, in-memory state, wallet
//! store and service-level seams, and exposes one method per wallet command
//! (lifecycle, reads, build / sign / send, reward sweep, multi-sig, key
//! derivation, `/scan/*`, rescan). Every method returns
//! `Result<_, WalletAdminError>`; methods are synchronous except the ones
//! that await submission, and the ones that change wallet state take
//! `&mut self`. The embedding process owns transport and task scheduling:
//! the node's single writer task owns the engine, calls these methods in
//! command order, and spawns a [`RescanJob`] on a blocking thread.
//!
//! The engine depends only on service-level seams, never on a node runtime:
//!
//! - [`chain`] — [`WalletChainAccess`] / [`SigningView`]: committed chain
//!   reads for signing, self-verify and rescan replay.
//! - [`mempool`] — [`MempoolOverlay`]: the pool reads behind the
//!   unconfirmed overlays and the reward sweep.
//! - [`submit`] — [`TxSubmitter`]: async submission with a typed
//!   [`TxSubmitError`].
//! - [`rescan`] — [`RescanCoordinator`]: per-wallet rescan fence flags and
//!   transition lock, and its rollback [`WalletRescanGuard`].
//! - [`config`] — [`WalletEngineConfig`]: network, operator flags, EIP-27
//!   rules and admission limits.
//!
//! Wallet logic modules:
//!
//! - `admin` — status, init / restore, unlock / lock, seed check, change
//!   address, and the failed-attempt budget.
//! - `reads` — compat and native balance / address / box / transaction
//!   reads.
//! - `build` — the shared burn-aware unsigned-tx builder + native
//!   `boxes/select` / `transactions/build`.
//! - `sign` — native `transactions/sign` + `transactions/send`, and the
//!   shared sign/self-verify/serialize building blocks.
//! - `send` — `PaymentSend` / `TransactionGenerate*` / `TransactionSign` /
//!   `TransactionSend` / `BoxesCollect` and the native send commands.
//! - `sweep` — the "retrieve matured mining rewards" sweep.
//! - `dto` — box/tx status strings, wallet-row → wire-entry projections,
//!   pagination.
//! - `multisig` — input/data-input resolution + `generateCommitments` /
//!   `extractHints`.
//! - `hints_codec` — `TransactionHintsBag` ↔ `TxHintsBagDto` JSON converters.
//! - `keys` — `deriveKey` / `deriveNextKey` / `getPrivateKey` and the
//!   unlock-time key derivation ([`WalletBootService`]).
//! - `scan` — the `/scan/*` registry, tracked-box reads and writes, and the
//!   rescan scan matcher.

use std::sync::Arc;

use ergo_wallet::storage::SecretStorage;
use parking_lot::RwLock;

use crate::runtime::WalletService;
use crate::state::WalletState;
use crate::wallet::WalletStore;

mod admin;
mod build;
pub mod chain;
pub mod config;
mod dto;
mod hints_codec;
pub mod jobs;
mod keys;
pub mod mempool;
pub mod message_sign;
mod multisig;
mod nonce_custody;
mod nonce_vault;
mod reads;
pub mod rescan;
mod scan;
pub use scan::ScanListing;
mod scan_guard;
mod send;
mod sign;
pub mod submit;
mod sweep;

pub use admin::{AttemptJournal, AttemptRecord, StatusReader, UnlockThrottle};
pub use chain::{
    map_chain_error, ChainAccessError, MempoolCandidate, SigningView, StoreCursorChain,
    WalletChainAccess,
};
pub use config::WalletEngineConfig;
pub use keys::{warn_of_other_key_files, WalletBootService};
pub use mempool::{MempoolOverlay, NoopMempoolOverlay};
pub use nonce_custody::{NonceBinding, NonceCustody, NonceRefusal, NONCE_HANDLE_PREFIX};
pub use rescan::{
    recover_interrupted_rescan, BeginRescanError, RescanCoordinator, RescanJob, WalletRescanGuard,
};
pub use send::named_boxes;
pub(crate) use submit::map_send_error;
pub use submit::{map_submit_error, TxSubmitError, TxSubmitter};

/// Everything a [`WalletEngine`] is built from.
pub struct WalletEngineParts {
    /// Encrypted seed storage (locked / unlocked master key).
    pub storage: Arc<RwLock<SecretStorage>>,
    /// In-memory wallet projection.
    pub state: Arc<RwLock<WalletState>>,
    /// The persistent wallet store.
    pub store: Arc<dyn WalletStore>,
    /// Committed chain reads for signing, self-verify and rescan replay.
    pub chain: Arc<dyn WalletChainAccess>,
    pub config: WalletEngineConfig,
    /// Signed-transaction submission.
    pub submitter: Arc<dyn TxSubmitter>,
    /// Pool reads for the unconfirmed overlays and the reward sweep.
    pub mempool: Arc<dyn MempoolOverlay>,
    /// Runtime-backed reads and rescans when present; the store directly
    /// otherwise.
    pub service: Option<Arc<WalletService>>,
    /// The wallet's rescan coordinator.
    pub rescan: Arc<RescanCoordinator>,
}

/// The wallet orchestration core: one method per wallet command.
///
/// Single writer, enforced by the borrow checker: every command that writes
/// the secret storage, the in-memory state or the wallet store, claims a
/// rescan, or updates a failed-attempt budget takes `&mut self`, so it never
/// runs alongside any other command on the same engine. Read-only commands
/// take `&self`. The node's writer task owns its engine by value and runs
/// commands one at a time in arrival order. Locks are taken at the
/// granularity each command always used.
pub struct WalletEngine {
    storage: Arc<RwLock<SecretStorage>>,
    state: Arc<RwLock<WalletState>>,
    store: Arc<dyn WalletStore>,
    chain: Arc<dyn WalletChainAccess>,
    config: WalletEngineConfig,
    submitter: Arc<dyn TxSubmitter>,
    mempool: Arc<dyn MempoolOverlay>,
    service: Option<Arc<WalletService>>,
    rescan: Arc<RescanCoordinator>,
    /// Failed-attempt budget for `unlock` (see [`admin::AttemptLimiter`]).
    unlock_limiter: admin::AttemptLimiter,
    /// Failed-attempt budget for the seed `check` oracle.
    check_limiter: admin::AttemptLimiter,
    /// Where multisig nonces are kept (see [`NonceCustody`]). Always the
    /// engine's own vault unless the host opts into the caller form.
    nonce_custody: Option<Arc<dyn NonceCustody>>,
    /// Whether `config` came from a node refresh. The initial config carries no
    /// re-emission rules, so reads that depend on them must not run before one.
    spending_config_known: bool,
}

impl WalletEngine {
    pub fn mining_jobs(
        &self,
    ) -> Result<ergo_wallet_protocol::WalletJobs, ergo_wallet_protocol::WalletAdminError> {
        jobs::list(self.store.as_ref())
    }
    pub async fn create_mining_job(
        &mut self,
        request: ergo_wallet_protocol::WalletJobRequest,
    ) -> Result<ergo_wallet_protocol::WalletJob, ergo_wallet_protocol::WalletAdminError> {
        jobs::create_owned(self, request).await
    }
    pub async fn cancel_mining_job(
        &mut self,
        id: &str,
    ) -> Result<ergo_wallet_protocol::WalletJob, ergo_wallet_protocol::WalletAdminError> {
        jobs::cancel(self, id).await
    }
    pub fn recover_mining_jobs(&mut self) -> Result<(), ergo_wallet_protocol::WalletAdminError> {
        jobs::recover_preparing(self.store.as_ref())
    }
    pub async fn tick_mining_jobs(&mut self) -> Result<(), ergo_wallet_protocol::WalletAdminError> {
        jobs::tick(self).await
    }

    pub fn new(parts: WalletEngineParts) -> Self {
        let WalletEngineParts {
            storage,
            state,
            store,
            chain,
            config,
            submitter,
            mempool,
            service,
            rescan,
        } = parts;
        Self {
            storage,
            state,
            store,
            chain,
            config,
            submitter,
            mempool,
            service,
            rescan,
            unlock_limiter: admin::AttemptLimiter::new(),
            check_limiter: admin::AttemptLimiter::new(),
            nonce_custody: Some(Arc::new(nonce_vault::NonceVault::default())),
            spending_config_known: false,
        }
    }

    /// Keep multisig nonces in `custody` instead of the engine's default
    /// in-memory vault. Custody means `generateCommitments` returns
    /// single-use handles instead of secret nonces, signing resolves them and
    /// refuses a caller-supplied nonce for a wallet key, and [`Self::lock`]
    /// wipes every held nonce.
    pub fn set_nonce_custody(&mut self, custody: Arc<dyn NonceCustody>) {
        self.nonce_custody = Some(custody);
    }

    /// Opt into the Scala wire form (`multisig_nonces = "caller"`):
    /// `generateCommitments` returns the secret nonces to the caller, who hands
    /// them back when signing. Anyone who sees a nonce together with the final
    /// signature can recover the signing key, so a host enables this only
    /// when its operator asked for it. Any nonce already held is wiped.
    pub fn allow_caller_nonces(&mut self) {
        if let Some(custody) = self.nonce_custody.take() {
            custody.clear();
        }
    }

    /// Seal `key` into the keystore that the next `init` or `restore`
    /// creates, so the host can encrypt its database before a wallet exists.
    pub fn set_new_wallet_data_key(&mut self, key: [u8; 32]) {
        self.storage.write().set_new_wallet_data_key(key);
    }

    /// Name the key the host opened the wallet database with. Of several key
    /// files, unlock then uses the one that holds it.
    pub fn set_database_key(&mut self, key: [u8; 32]) {
        self.storage.write().set_database_key(key);
    }

    /// Unlock with this key file, which the host chose among several.
    pub fn use_key_file(
        &mut self,
        path: std::path::PathBuf,
    ) -> Result<(), ergo_wallet::error::WalletError> {
        self.storage.write().use_key_file(path)
    }

    /// Persist the unlock failed-attempt budget through `journal`, so a
    /// host restart neither resets it nor ends a pending lockout.
    pub fn set_unlock_attempt_journal(&mut self, journal: Arc<dyn admin::AttemptJournal>) {
        self.unlock_limiter = admin::AttemptLimiter::with_journal(journal, admin::unix_now());
    }

    /// The wallet's rescan coordinator (fence flags + transition lock).
    pub fn rescan_coordinator(&self) -> &Arc<RescanCoordinator> {
        &self.rescan
    }

    pub fn config(&self) -> &WalletEngineConfig {
        &self.config
    }

    /// Refresh admission and consensus rules from the same frozen context
    /// used by this command's chain and mempool adapters. Operator privileges
    /// and the selected network remain properties of the owning process.
    pub fn refresh_spending_config(&mut self, mut config: WalletEngineConfig) {
        config.network = self.config.network;
        config.expose_private_keys = self.config.expose_private_keys;
        self.config = config;
        self.spending_config_known = true;
    }

    /// True once a node refresh has supplied the spending config (re-emission
    /// rules, fee floor, size limit). Those values are fixed per network, so
    /// reads that only need them may reuse the last refresh.
    pub fn spending_config_known(&self) -> bool {
        self.spending_config_known
    }

    /// Refuse commands that consume scan results while the durable history
    /// is invalidated. Status, recovery, keys and registry administration stay
    /// available independently of wallet history.
    fn require_valid_scan(&self) -> Result<(), ergo_wallet_protocol::WalletAdminError> {
        scan_guard::require_valid_scan(self.store.as_ref())
    }

    /// Whether the wallet is locked (no in-memory master key). Native
    /// build/select require an unlocked wallet and map `Locked` →
    /// `409 wallet_locked`.
    fn is_locked(&self) -> bool {
        self.storage.read().unlocked().is_none()
    }
}
