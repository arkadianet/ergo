//! Sealed start: the daemon holds no key until a password (or passphrase)
//! releases the wallet database key, and only then opens `wallet.redb`.
//!
//! States, for both modes:
//! - **Sealed**: after start, before the first unseal. No key is in memory,
//!   the database is not opened and nothing syncs. The local API serves
//!   lifecycle status, unseal/unlock and seal; everything else is
//!   `503 wallet_sealed`.
//! - **Unsealed**: the database key is held by the encrypted backend, so sync,
//!   balances, history and job following run. A seed wallet may still be
//!   locked: auto-lock wipes only the spending key.
//!
//! Seed wallets keep the database key sealed in the keystore under the wallet
//! password. Watch-only wallets keep it in `data-key.json`, sealed under an
//! operator passphrase. `[security] unseal_key_file` (for example a systemd
//! `LoadCredentialEncrypted=` credential bound to the TPM) unseals at start
//! without a password; that copy of the key is only as strong as its
//! storage.
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ergo_wallet::error::WalletError;
use ergo_wallet::storage::{Fit, OpenedKeyFile, SecretStorage, TrackedKey};
use ergo_wallet_protocol::{WalletAdminError, WalletErrorSurface};
use ergo_wallet_service::engine::UnlockThrottle;
use ergo_wallet_service::{RedbWalletStore, WalletService};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::chain_http::HttpChainClient;
use crate::config::{ApiKey, Config, ConfigError, WalletMode};
use crate::encrypted_db::{self, DataKey, EncryptedDbError};
use crate::host::{FileAttemptJournal, SpendingCapabilities, WalletHost, UNLOCK_ATTEMPTS_FILE};
use crate::scala_error::ScalaError;
use crate::spending::RemoteSpendingAccess;
use crate::sync::{StandaloneSyncer, SyncConfig};
use crate::tip::CachedNodeTip;
use crate::DaemonError;

/// Watch-only database key file, sealed under the operator passphrase.
pub const WATCH_KEY_FILE: &str = "data-key.json";
const WALLET_DB: &str = "wallet.redb";
const MAX_SECRET_BODY: usize = 16 * 1024;

/// The services that exist once the database is open.
#[derive(Clone)]
pub struct Opened {
    pub(crate) service: Arc<WalletService>,
    pub(crate) syncer: Arc<StandaloneSyncer>,
    pub(crate) host: Option<WalletHost>,
}

/// Everything needed to open the database, kept while sealed.
pub(crate) struct OpenContext {
    pub(crate) config: Config,
    /// `None` only for daemons assembled already open (tests).
    pub(crate) chain: Option<Arc<HttpChainClient>>,
    pub(crate) tip: Arc<CachedNodeTip>,
}

fn secret_dir(config: &Config) -> PathBuf {
    config.data_dir.join("wallet")
}

fn store_error(error: impl std::fmt::Display) -> DaemonError {
    DaemonError::Server(format!("wallet database: {error}"))
}

/// Open `wallet.redb` with `key`, creating it when absent and encrypting a
/// cleartext database in place (verified copy, then atomic rename).
fn open_database(data_dir: &Path, key: &DataKey) -> Result<redb::Database, DaemonError> {
    let path = data_dir.join(WALLET_DB);
    let pending = data_dir.join(format!("{WALLET_DB}.encrypting"));
    if pending.exists() {
        // An interrupted conversion; its source is still complete.
        std::fs::remove_file(&pending)?;
    }
    match encrypted_db::open_database(&path, key) {
        Err(EncryptedDbError::Cleartext) => {
            encrypted_db::encrypt_file(&path, &pending, key).map_err(store_error)?;
            std::fs::rename(&pending, &path)?;
            #[cfg(unix)]
            std::fs::File::open(data_dir)?.sync_all()?;
            tracing::info!(
                "wallet database encrypted; its former cleartext blocks may remain on disk until overwritten"
            );
            encrypted_db::open_database(&path, key).map_err(store_error)
        }
        Err(EncryptedDbError::WrongKey) => Err(DaemonError::Server(
            "wallet.redb is encrypted with a different key than this wallet's".to_string(),
        )),
        other => other.map_err(store_error),
    }
}

/// The wallet whose database [`open`] opens.
pub(crate) enum Wallet {
    /// None yet; a later `init` or `restore` seals the key into its keystore.
    New,
    /// The one with this key file.
    KeyFile(PathBuf),
    /// Opened without a password: unlock finds the key file.
    Existing,
}

/// Build the services over the database opened with `key`.
pub(crate) fn open(
    context: &OpenContext,
    key: &DataKey,
    wallet: Wallet,
) -> Result<Opened, DaemonError> {
    let config = &context.config;
    let chain = context
        .chain
        .clone()
        .ok_or_else(|| DaemonError::Server("no node client to open the wallet with".into()))?;
    let db = open_database(&config.data_dir, key)?;
    let mut store = RedbWalletStore::from_standalone_db(Arc::new(db))?;
    if config.mode == WalletMode::Seed {
        store = store.rebuild_history_on_key_additions();
    }
    let store = Arc::new(store);
    if config.mode == WalletMode::WatchOnly {
        let path = config.descriptor_file.as_deref().ok_or_else(|| {
            ConfigError::Invalid("watch_only mode requires descriptor_file".into())
        })?;
        let descriptors = crate::descriptor::parse_file(path, config.network)?;
        crate::descriptor::import(store.as_ref(), &descriptors)?;
    }
    let service = Arc::new(WalletService::new(store.clone(), chain.clone()));
    let host = if config.mode == WalletMode::Seed {
        let spending = Arc::new(RemoteSpendingAccess::new(
            store.clone(),
            chain,
            config.network,
        ));
        let host = WalletHost::with_spending(
            store.clone(),
            service.clone(),
            SpendingCapabilities {
                chain: spending.clone(),
                preparation: spending.clone(),
                submitter: spending.clone(),
                mempool: spending,
            },
            &config.data_dir,
            config.network,
        )?;
        match wallet {
            Wallet::New => host.set_new_wallet_data_key(key),
            Wallet::KeyFile(path) => host
                .use_key_file(path)
                .map_err(crate::host::HostError::from)?,
            Wallet::Existing => host.set_database_key(key),
        }
        if config.multisig_nonces == crate::config::NonceHolder::Caller {
            host.allow_caller_nonces();
        }
        if config.message_signing {
            host.allow_message_signing();
        }
        Some(host)
    } else {
        None
    };
    let syncer = Arc::new(
        StandaloneSyncer::new(
            service.clone(),
            SyncConfig {
                batch: config.sync_batch,
                page: config.blocks_page,
                ..SyncConfig::default()
            },
            context.tip.clone(),
        )
        .with_network(config.network.prefix()),
    );
    Ok(Opened {
        service,
        syncer,
        host,
    })
}

/// How the daemon starts.
pub(crate) enum Start {
    /// Unsealed at start: an unseal key file, or a seed directory with no
    /// wallet yet (its fresh database key is sealed by `init`/`restore`).
    Open(Opened),
    /// Waiting for a password or passphrase.
    Sealed,
}

/// Decide the start state, opening the database when no secret is needed.
pub(crate) fn start(context: &OpenContext) -> Result<Start, DaemonError> {
    let config = &context.config;
    if let Some(path) = &config.unseal_key_file {
        let key = read_unseal_key_file(path)?;
        let wallet = if config.mode == WalletMode::Seed && !keystore_exists(config)? {
            Wallet::New
        } else {
            Wallet::Existing
        };
        return open(context, &key, wallet).map(Start::Open);
    }
    if config.mode == WalletMode::Seed && !keystore_exists(config)? {
        // No wallet yet. Set any existing database aside: an encrypted one is
        // unreadable without a keystore, and a cleartext one must stay
        // readable rather than be encrypted under a key that only a later
        // `init` or `restore` would persist (a keystore moved or hidden by
        // mistake would otherwise lose its wallet's history).
        let path = config.data_dir.join(WALLET_DB);
        if path.exists() {
            let aside = config.data_dir.join(format!(
                "{WALLET_DB}.orphaned-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |elapsed| elapsed.as_secs())
            ));
            if is_cleartext(&path)? {
                tracing::warn!(
                    aside = %aside.display(),
                    "cleartext wallet.redb without a keystore set aside unchanged; restore \
                     the keystore and move it back to keep its history"
                );
            } else {
                tracing::warn!(
                    aside = %aside.display(),
                    "encrypted wallet.redb without a keystore cannot be opened; set aside"
                );
            }
            std::fs::rename(&path, &aside)?;
        }
        return open(context, &DataKey::generate(), Wallet::New).map(Start::Open);
    }
    Ok(Start::Sealed)
}

fn keystore_exists(config: &Config) -> Result<bool, DaemonError> {
    match SecretStorage::find_secret_file(&secret_dir(config)) {
        Ok(_) => Ok(true),
        Err(WalletError::WalletUninitialized) => Ok(false),
        Err(error) => Err(crate::host::HostError::from(error).into()),
    }
}

/// Open the key file that belongs to the wallet database, and name the others
/// in the log. An encrypted database belongs to the file that holds its key. A
/// cleartext one, from before databases were encrypted, belongs to a file whose
/// seed derives its keys. Without a database it is the first file, by name,
/// that `secret` opens.
fn choose_key_file(config: &Config, secret: &str) -> Result<OpenedKeyFile, WalletError> {
    let database = config.data_dir.join(WALLET_DB);
    let unusable = |error: &dyn std::fmt::Display| {
        WalletError::SecretFile(format!("wallet database: {error}"))
    };
    // Rows of a cleartext database, read once.
    let mut tracked: Option<Vec<TrackedKey>> = None;
    let choice = SecretStorage::choose_key_file(&secret_dir(config), secret, |file| {
        if !database.exists() {
            return Ok(Fit::Sure);
        }
        if !is_cleartext(&database).map_err(|error| unusable(&error))? {
            return Ok(match file.data_key() {
                Some(key) => {
                    let key = DataKey::from_bytes(*key);
                    match encrypted_db::EncryptedBackend::open(&database, &key) {
                        Err(EncryptedDbError::WrongKey) => Fit::No,
                        // Any other failure is reported when it is opened.
                        _ => Fit::Sure,
                    }
                }
                None => Fit::No,
            });
        }
        if tracked.is_none() {
            tracked = Some(cleartext_keys(&database).map_err(|error| unusable(&error))?);
        }
        Ok(if !file.derives(tracked.as_deref().unwrap_or_default())? {
            Fit::No
        } else if file.data_key().is_some() {
            Fit::Sure
        } else {
            Fit::Possible
        })
    })?;
    ergo_wallet_service::engine::warn_of_other_key_files(&choice);
    Ok(choice.file)
}

/// The public keys a cleartext wallet database has derived, with their paths.
fn cleartext_keys(path: &Path) -> Result<Vec<TrackedKey>, DaemonError> {
    use ergo_wallet_service::WalletStore;
    let database = redb::Database::open(path).map_err(store_error)?;
    let store = RedbWalletStore::from_standalone_db(Arc::new(database))?;
    let rows = store.read()?.tracked_pubkeys_with_paths()?;
    Ok(rows.into_iter().map(|(_, key, path)| (key, path)).collect())
}

fn is_cleartext(path: &Path) -> Result<bool, DaemonError> {
    let mut prefix = [0u8; 4];
    use std::io::Read;
    let read = std::fs::File::open(path)?.read(&mut prefix)?;
    Ok(read == 4 && &prefix == b"redb")
}

/// Recover the database key with the wallet password (seed) or passphrase
/// (watch-only), for `ergo-walletd export-unseal-key`. Never creates a key.
pub fn export_unseal_key(config: &Config, secret: &str) -> Result<DataKey, DaemonError> {
    match config.mode {
        WalletMode::Seed => match choose_key_file(config, secret) {
            Ok(file) => file
                .data_key()
                .map(|key| DataKey::from_bytes(*key))
                .ok_or_else(|| {
                    DaemonError::Server(
                        "the wallet has no database key yet; unlock it once in the daemon first"
                            .into(),
                    )
                }),
            Err(WalletError::Decryption) => Err(DaemonError::Server("wrong password".into())),
            Err(error) => Err(crate::host::HostError::from(error).into()),
        },
        WalletMode::WatchOnly => {
            if !config.data_dir.join(WATCH_KEY_FILE).exists() {
                return Err(DaemonError::Server(
                    "the wallet has no database key yet; unseal it once in the daemon first".into(),
                ));
            }
            watch_data_key(&config.data_dir, secret).map_err(|error| match error {
                WalletAdminError::WrongPassword => DaemonError::Server("wrong passphrase".into()),
                other => DaemonError::Server(other.to_string()),
            })
        }
    }
}

/// The wallet's first EIP-3 public key, for `[mining] miner_reward_address`:
/// read from the database when the wallet has derived it, otherwise derived
/// from the seed. Needs the password (or watch-only passphrase).
pub fn reward_key(config: &Config, secret: &str) -> Result<[u8; 33], DaemonError> {
    use ergo_wallet_service::WalletStore;
    let from_database = |key: &DataKey| -> Result<Option<[u8; 33]>, DaemonError> {
        let path = config.data_dir.join(WALLET_DB);
        if !path.exists() {
            return Ok(None);
        }
        let db = encrypted_db::open_database(&path, key).map_err(store_error)?;
        let store = RedbWalletStore::from_standalone_db(Arc::new(db))?;
        match store.read()?.resolve_reward_key()? {
            ergo_wallet_service::RewardKeyResolution::Ready(key) => Ok(Some(key)),
            ergo_wallet_service::RewardKeyResolution::Pending => Ok(None),
            ergo_wallet_service::RewardKeyResolution::Corrupt => Err(DaemonError::Server(
                "the wallet's tracked keys are inconsistent".into(),
            )),
        }
    };
    if let Ok(key) = export_unseal_key(config, secret) {
        if let Some(found) = from_database(&key)? {
            return Ok(found);
        }
    }
    if config.mode == WalletMode::WatchOnly {
        return Err(DaemonError::Server(
            "no first-address key among the watched descriptors".into(),
        ));
    }
    let refused = |error: WalletError| match error {
        WalletError::Decryption => DaemonError::Server("wrong password".into()),
        other => crate::host::HostError::from(other).into(),
    };
    let file = choose_key_file(config, secret).map_err(refused)?;
    let mut storage = SecretStorage::open(secret_dir(config));
    storage
        .use_key_file(file.path().to_path_buf())
        .and_then(|()| storage.unlock(secret))
        .map_err(refused)?;
    let unlocked = storage
        .unlocked()
        .ok_or_else(|| DaemonError::Server("the wallet did not unlock".into()))?;
    unlocked
        .master
        .derive_pubkey_at_path(&ergo_wallet::DerivationPath::eip3_first_address())
        .map_err(|error| DaemonError::Server(error.to_string()))
}

/// Read a raw 32-byte database key, hex-encoded, from an owner-only file.
pub fn read_unseal_key_file(path: &Path) -> Result<DataKey, DaemonError> {
    let text = crate::config::read_api_key(path)?;
    let bytes =
        Zeroizing::new(hex::decode(text.expose()).map_err(|_| {
            ConfigError::Invalid("unseal_key_file must hold 64 hex characters".into())
        })?);
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| ConfigError::Invalid("unseal_key_file must hold 64 hex characters".into()))?;
    Ok(DataKey::from_bytes(key))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchKeyFile {
    version: u32,
    kdf: ergo_wallet::storage::KdfV2,
    iv: String,
    #[serde(rename = "cipherText")]
    cipher_text: String,
}

fn watch_key_aad(
    params: ergo_wallet::encryption::Argon2idParams,
    salt: &[u8],
    iv: &[u8; 12],
) -> Vec<u8> {
    let mut aad = b"ergo-walletd watch data key v1\0".to_vec();
    aad.extend_from_slice(&params.memory_kib.to_be_bytes());
    aad.extend_from_slice(&params.iterations.to_be_bytes());
    aad.extend_from_slice(&params.parallelism.to_be_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(iv);
    aad
}

/// Unwrap the watch-only database key, or create it on the first unseal.
fn watch_data_key(data_dir: &Path, passphrase: &str) -> Result<DataKey, WalletAdminError> {
    let internal = |error: String| WalletAdminError::Internal(error);
    let path = data_dir.join(WATCH_KEY_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => {
            let file: WatchKeyFile =
                serde_json::from_slice(&bytes).map_err(|error| internal(error.to_string()))?;
            if file.version != 1 || file.kdf.algorithm != "argon2id" {
                return Err(internal("unsupported data-key.json".into()));
            }
            let params = ergo_wallet::encryption::Argon2idParams {
                memory_kib: file.kdf.memory_kib,
                iterations: file.kdf.iterations,
                parallelism: file.kdf.parallelism,
            };
            let salt = hex::decode(&file.kdf.salt).map_err(|error| internal(error.to_string()))?;
            let iv: [u8; 12] = hex::decode(&file.iv)
                .ok()
                .and_then(|iv| iv.try_into().ok())
                .ok_or_else(|| internal("data-key.json iv".into()))?;
            let sealed =
                hex::decode(&file.cipher_text).map_err(|error| internal(error.to_string()))?;
            let kek =
                ergo_wallet::encryption::derive_key_argon2id(passphrase.as_bytes(), &salt, params)
                    .map_err(|error| internal(error.to_string()))?;
            let plain = ergo_wallet::encryption::open(
                &kek,
                &iv,
                &sealed,
                &watch_key_aad(params, &salt, &iv),
            )
            .map_err(|_| WalletAdminError::WrongPassword)?;
            let key: [u8; 32] = plain
                .as_slice()
                .try_into()
                .map_err(|_| internal("data-key.json key length".into()))?;
            Ok(DataKey::from_bytes(key))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if passphrase.chars().count() < 12 {
                return Err(WalletAdminError::BadRequest(
                    "a watch-only passphrase needs at least 12 characters".into(),
                ));
            }
            let key = DataKey::generate();
            let params = ergo_wallet::storage::new_keystore_kdf();
            let mut salt = [0u8; 32];
            let mut iv = [0u8; 12];
            rand::Rng::fill_bytes(
                &mut rand::rand_core::UnwrapErr(rand::rngs::SysRng),
                &mut salt,
            );
            rand::Rng::fill_bytes(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng), &mut iv);
            let kek =
                ergo_wallet::encryption::derive_key_argon2id(passphrase.as_bytes(), &salt, params)
                    .map_err(|error| internal(error.to_string()))?;
            let sealed = ergo_wallet::encryption::seal(
                &kek,
                &iv,
                key.expose(),
                &watch_key_aad(params, &salt, &iv),
            )
            .map_err(|error| internal(error.to_string()))?;
            let file = WatchKeyFile {
                version: 1,
                kdf: ergo_wallet::storage::KdfV2 {
                    algorithm: "argon2id".into(),
                    memory_kib: params.memory_kib,
                    iterations: params.iterations,
                    parallelism: params.parallelism,
                    salt: hex::encode(salt),
                },
                iv: hex::encode(iv),
                cipher_text: hex::encode(sealed),
            };
            write_private_new(
                &path,
                &serde_json::to_vec_pretty(&file).expect("serializable"),
            )
            .map_err(|error| internal(error.to_string()))?;
            Ok(key)
        }
        Err(error) => Err(internal(error.to_string())),
    }
}

/// Create an owner-only file durably; never replaces an existing one.
fn write_private_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut pending = tempfile::Builder::new()
        .prefix(".data-key-")
        .tempfile_in(dir)?;
    pending.write_all(bytes)?;
    pending.as_file().sync_all()?;
    pending
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Shared state of a sealed daemon's API.
/// Installs the unsealed API before an unseal request is answered.
pub(crate) type RouterInstaller = Box<dyn Fn(&Opened) + Send + Sync>;

pub(crate) struct Gate {
    context: OpenContext,
    installer: std::sync::OnceLock<RouterInstaller>,
    opened: tokio::sync::Mutex<Option<Opened>>,
    throttle: parking_lot::Mutex<UnlockThrottle>,
    unsealed: tokio::sync::mpsc::UnboundedSender<Opened>,
    seal: tokio::sync::watch::Sender<bool>,
}

impl Gate {
    pub(crate) fn new(
        context: OpenContext,
        opened: Option<Opened>,
        unsealed: tokio::sync::mpsc::UnboundedSender<Opened>,
        seal: tokio::sync::watch::Sender<bool>,
    ) -> Arc<Self> {
        let journal = Arc::new(FileAttemptJournal(
            context.config.data_dir.join(UNLOCK_ATTEMPTS_FILE),
        ));
        Arc::new(Self {
            context,
            installer: std::sync::OnceLock::new(),
            opened: tokio::sync::Mutex::new(opened),
            throttle: parking_lot::Mutex::new(UnlockThrottle::new(journal)),
            unsealed,
            seal,
        })
    }

    /// Set how an unseal installs the unsealed API. Set once, before serving.
    pub(crate) fn set_installer(&self, installer: RouterInstaller) {
        let _ = self.installer.set(installer);
    }

    /// Release the database key with `secret` and open the database, unless
    /// already open. Returns the opened services.
    pub(crate) async fn unseal(
        self: &Arc<Self>,
        secret: Zeroizing<String>,
    ) -> Result<Opened, WalletAdminError> {
        let mut guard = self.opened.lock().await;
        if let Some(opened) = guard.as_ref() {
            return Ok(opened.clone());
        }
        self.throttle.lock().check()?;
        let gate = self.clone();
        let opened = tokio::task::spawn_blocking(move || gate.unseal_blocking(&secret))
            .await
            .map_err(|error| WalletAdminError::Internal(error.to_string()))?;
        match &opened {
            Ok(_) => self.throttle.lock().record_success(),
            Err(WalletAdminError::WrongPassword) => {
                self.throttle.lock().record_failure();
                tracing::warn!("wallet unseal failed: wrong password");
            }
            Err(_) => {}
        }
        let opened = opened?;
        // Serve the unsealed API before this request is answered, so a
        // request that follows the response never sees the sealed router.
        if let Some(install) = self.installer.get() {
            install(&opened);
        }
        *guard = Some(opened.clone());
        let _ = self.unsealed.send(opened.clone());
        tracing::info!("wallet database unsealed");
        Ok(opened)
    }

    fn unseal_blocking(&self, secret: &str) -> Result<Opened, WalletAdminError> {
        let internal = |error: DaemonError| WalletAdminError::Internal(error.to_string());
        let config = &self.context.config;
        let (key, wallet) = match config.mode {
            WalletMode::WatchOnly => (watch_data_key(&config.data_dir, secret)?, Wallet::Existing),
            WalletMode::Seed => {
                let map = |error: WalletError| match error {
                    WalletError::Decryption => WalletAdminError::WrongPassword,
                    WalletError::WalletUninitialized => WalletAdminError::Uninitialized,
                    other => WalletAdminError::Internal(other.to_string()),
                };
                let file = choose_key_file(config, secret).map_err(map)?;
                let path = file.path().to_path_buf();
                let key = match file.data_key() {
                    Some(key) => DataKey::from_bytes(*key),
                    None => {
                        // First unseal of a wallet created before database
                        // encryption: seal a key first, so a crash can leave
                        // a cleartext database but never an unreadable one.
                        let key = DataKey::generate();
                        SecretStorage::install_data_key_in(&path, secret, key.expose())
                            .map_err(map)?;
                        key
                    }
                };
                (key, Wallet::KeyFile(path))
            }
        };
        open(&self.context, &key, wallet).map_err(internal)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretBody {
    pass: String,
}

/// `{initialized, locked, sealed}` while sealed.
#[derive(Serialize)]
struct SealedStatus {
    initialized: bool,
    locked: bool,
    sealed: bool,
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn native_error(error: &WalletAdminError) -> Response {
    let mapped = WalletErrorSurface::NativeV1.map(error);
    let status = StatusCode::from_u16(mapped.status).expect("protocol status is valid");
    let detail = (!status.is_server_error())
        .then_some(mapped.detail)
        .flatten();
    no_store(
        (
            status,
            Json(serde_json::json!({"reason": mapped.reason, "detail": detail})),
        )
            .into_response(),
    )
}

fn sealed_response() -> Response {
    no_store(
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"reason": "wallet_sealed", "detail": "unseal or unlock the wallet first"})),
        )
            .into_response(),
    )
}

fn parse_secret(body: &[u8]) -> Result<Zeroizing<String>, Response> {
    let body = Zeroizing::new(body.to_vec());
    serde_json::from_slice::<SecretBody>(&body)
        .map(|body| Zeroizing::new(body.pass))
        .map_err(|_| {
            no_store(
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"reason": "bad_request", "detail": "expected {\"pass\": string}"})),
                )
                    .into_response(),
            )
        })
}

async fn status(State(gate): State<Arc<Gate>>) -> Response {
    let config = &gate.context.config;
    let initialized = match config.mode {
        WalletMode::Seed => keystore_exists(config).unwrap_or(true),
        WalletMode::WatchOnly => config.data_dir.join(WATCH_KEY_FILE).exists(),
    };
    no_store(
        Json(SealedStatus {
            initialized,
            locked: true,
            sealed: true,
        })
        .into_response(),
    )
}

/// Unseal, then (seed mode) unlock the engine with the same password.
async fn unlock_with(gate: &Arc<Gate>, secret: Zeroizing<String>) -> Result<(), WalletAdminError> {
    let opened = gate.unseal(secret.clone()).await?;
    match opened.host {
        Some(host) => host.unlock(secret.to_string()).await,
        None => Ok(()),
    }
}

async fn unlock_native(State(gate): State<Arc<Gate>>, body: axum::body::Bytes) -> Response {
    let secret = match parse_secret(&body) {
        Ok(secret) => secret,
        Err(response) => return response,
    };
    match unlock_with(&gate, secret).await {
        Ok(()) => no_store(StatusCode::OK.into_response()),
        Err(error) => native_error(&error),
    }
}

async fn unlock_scala(State(gate): State<Arc<Gate>>, body: axum::body::Bytes) -> Response {
    let Ok(secret) = parse_secret(&body) else {
        return ScalaError::bad_request("expected {\"pass\": string}").into_response();
    };
    match unlock_with(&gate, secret).await {
        Ok(()) => no_store(Json("OK").into_response()),
        Err(error) => ScalaError::from(error).into_response(),
    }
}

/// `/wallet/status` of a sealed daemon: an initialized, locked wallet, so an
/// application goes on to unlock it. `sealed` is an addition.
async fn status_scala() -> Response {
    no_store(
        Json(serde_json::json!({
            "isInitialized": true,
            "isUnlocked": false,
            "changeAddress": "",
            "walletHeight": 0,
            "error": "",
            "sealed": true,
        }))
        .into_response(),
    )
}

/// Unseal without unlocking: sync resumes, spending stays locked.
async fn unseal(State(gate): State<Arc<Gate>>, body: axum::body::Bytes) -> Response {
    let secret = match parse_secret(&body) {
        Ok(secret) => secret,
        Err(response) => return response,
    };
    match gate.unseal(secret).await {
        Ok(_) => no_store(StatusCode::OK.into_response()),
        Err(error) => native_error(&error),
    }
}

async fn seal(State(gate): State<Arc<Gate>>) -> Response {
    tracing::info!("wallet seal requested; stopping the daemon");
    let _ = gate.seal.send(true);
    no_store(StatusCode::ACCEPTED.into_response())
}

async fn sealed_fallback(uri: axum::http::Uri) -> Response {
    if ScalaError::applies_to(uri.path()) {
        let detail = "The wallet is sealed since the daemon started; unlock it first";
        return ScalaError::new(StatusCode::SERVICE_UNAVAILABLE, "wallet_sealed", detail)
            .into_response();
    }
    sealed_response()
}

/// Authenticated routes served while sealed.
pub(crate) fn sealed_router(gate: Arc<Gate>, key: ApiKey) -> Router {
    let secret_routes = Router::new()
        .route("/api/v1/wallet/unseal", post(unseal))
        .route("/api/v1/wallet/unlock", post(unlock_native))
        .route("/wallet/unlock", post(unlock_scala))
        .layer(DefaultBodyLimit::max(MAX_SECRET_BODY));
    let scala_status = Router::new()
        .route("/wallet/status", get(status_scala))
        .layer(axum::middleware::from_fn_with_state(
            key.clone(),
            crate::lifecycle_api::authenticate,
        ));
    let api = Router::new()
        .route("/api/v1/wallet/lifecycle/status", get(status))
        .route("/api/v1/wallet/seal", post(seal))
        .merge(secret_routes)
        .fallback(sealed_fallback)
        .with_state(gate.clone())
        .layer(axum::middleware::from_fn_with_state(
            key,
            crate::lifecycle_api::authenticate,
        ));
    if gate.context.config.mode == WalletMode::Seed {
        let api = api.merge(scala_status);
        crate::full_api::ui::router().merge(api)
    } else {
        api
    }
}

/// The authenticated `seal` route, merged into the unsealed routers.
pub(crate) fn seal_router(gate: Arc<Gate>, key: ApiKey) -> Router {
    Router::new()
        .route("/api/v1/wallet/seal", post(seal))
        .with_state(gate)
        .layer(axum::middleware::from_fn_with_state(
            key,
            crate::lifecycle_api::authenticate,
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_key_file_is_created_once_and_needs_its_passphrase() {
        ergo_wallet::storage::use_fast_keystore_kdf_for_tests();
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            watch_data_key(dir.path(), "short"),
            Err(WalletAdminError::BadRequest(_))
        ));
        let key = watch_data_key(dir.path(), "a long watch passphrase").unwrap();
        assert_eq!(
            watch_data_key(dir.path(), "a long watch passphrase")
                .unwrap()
                .expose(),
            key.expose()
        );
        assert_eq!(
            watch_data_key(dir.path(), "another long passphrase").unwrap_err(),
            WalletAdminError::WrongPassword
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(WATCH_KEY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
    }

    #[test]
    fn cleartext_database_is_encrypted_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(WALLET_DB);
        drop(RedbWalletStore::open_standalone(&path).unwrap());
        assert!(is_cleartext(&path).unwrap());
        let key = DataKey::generate();
        drop(open_database(dir.path(), &key).unwrap());
        assert!(!is_cleartext(&path).unwrap());
        assert!(!dir.path().join(format!("{WALLET_DB}.encrypting")).exists());
        drop(open_database(dir.path(), &key).unwrap());
        assert!(matches!(
            open_database(dir.path(), &DataKey::generate()),
            Err(DaemonError::Server(message)) if message.contains("different key")
        ));
    }

    fn seed_config(data_dir: &Path) -> Config {
        let root = data_dir.parent().unwrap();
        Config {
            mode: WalletMode::Seed,
            network: crate::config::Network::Testnet,
            data_dir: data_dir.to_path_buf(),
            node_url: "http://127.0.0.1:9/".parse().unwrap(),
            api_key_file: root.join("node-key"),
            descriptor_file: None,
            local_api_key_file: root.join("local-key"),
            node_ca_file: None,
            sync_interval: std::time::Duration::from_secs(60),
            shutdown_timeout: std::time::Duration::from_secs(1),
            sync_batch: 1,
            blocks_page: 1,
            unix_socket: None,
            tcp_fallback: Some("127.0.0.1:0".parse().unwrap()),
            allowed_hosts: Vec::new(),
            lock_policy: crate::config::LockPolicy::default(),
            lock_memory: false,
            unseal_key_file: None,
            multisig_nonces: crate::config::NonceHolder::Daemon,
            message_signing: false,
            serve_node_api: false,
        }
    }

    /// A database from before they were encrypted belongs to the key file whose
    /// seed derives its keys. Without a database the first by name is used.
    #[test]
    fn a_cleartext_database_belongs_to_the_file_that_derives_its_keys() {
        use ergo_wallet_service::WalletStore;
        ergo_wallet::storage::use_fast_keystore_kdf_for_tests();
        let root = tempfile::tempdir().unwrap();
        let config = seed_config(&root.path().join("data"));
        std::fs::create_dir_all(secret_dir(&config)).unwrap();
        let key_file = |name: &str, phrase: &str| {
            let dir = root.path().join(name);
            let mut storage = SecretStorage::open(dir.clone());
            storage.restore(phrase, "", "pw", false).unwrap();
            storage.unlock("pw").unwrap();
            let path = SecretStorage::find_secret_file(&dir).unwrap();
            std::fs::copy(path, secret_dir(&config).join(format!("{name}.json"))).unwrap();
            let master = &storage.unlocked().unwrap().master;
            let first = ergo_wallet::DerivationPath::eip3_first_address();
            master.derive_pubkey_at_path(&first).unwrap()
        };
        key_file(
            "a",
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        );
        let key = key_file(
            "b",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        );
        let chosen = || {
            let file = choose_key_file(&config, "pw").unwrap();
            file.path().file_name().unwrap().to_owned()
        };
        assert_eq!(chosen(), "a.json");

        let store = RedbWalletStore::open_standalone(config.data_dir.join(WALLET_DB)).unwrap();
        let mut write = store.begin_write().unwrap();
        let path = ergo_wallet::DerivationPath::eip3_first_address();
        write
            .insert_tracked_pubkey(
                0,
                key,
                &ergo_wallet_service::wallet::types::TrackedPubkeyMeta {
                    derivation_path: path.components().to_vec(),
                    derivation_path_label: path.to_string(),
                    added_at_height: 0,
                },
            )
            .unwrap();
        write.commit().unwrap();
        drop(store);
        assert!(is_cleartext(&config.data_dir.join(WALLET_DB)).unwrap());
        assert_eq!(chosen(), "b.json");
        assert!(matches!(
            choose_key_file(&config, "wrong"),
            Err(WalletError::Decryption)
        ));
    }

    /// A seed directory whose keystore is missing keeps a cleartext database
    /// readable: it is set aside unchanged, not encrypted under a key nothing
    /// persists.
    #[test]
    fn a_cleartext_database_without_a_keystore_is_set_aside_unchanged() {
        let root = tempfile::tempdir().unwrap();
        let data_dir = root.path().join("data");
        std::fs::create_dir(&data_dir).unwrap();
        std::fs::write(data_dir.join("wallet-mode"), b"seed\n").unwrap();
        let path = data_dir.join(WALLET_DB);
        drop(RedbWalletStore::open_standalone(&path).unwrap());
        let before = std::fs::read(&path).unwrap();
        let config = seed_config(&data_dir);
        let daemon = crate::prepare(crate::config::LoadedConfig {
            config,
            api_key: crate::config::ApiKey::from_test(b"node".to_vec()),
            local_api_key: crate::config::ApiKey::from_test(b"local".to_vec()),
        })
        .unwrap();
        assert!(
            !daemon.is_sealed(),
            "a seed directory without a wallet starts open"
        );
        drop(daemon);
        let aside: Vec<_> = std::fs::read_dir(&data_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("wallet.redb.orphaned-")
            })
            .collect();
        assert_eq!(aside.len(), 1);
        assert_eq!(std::fs::read(&aside[0]).unwrap(), before);
        assert!(
            !is_cleartext(&path).unwrap(),
            "a fresh database replaced it"
        );
    }
}
