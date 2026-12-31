#![allow(clippy::result_large_err)]

pub mod adopt;
pub mod api;
pub mod chain_http;
pub mod config;
pub mod descriptor;
pub use ergo_wallet_service::encrypted_db;
pub mod engine_chain;
pub mod full_api;
pub mod hardening;
pub mod host;
mod host_guard;
pub mod lifecycle_api;
pub mod migration;
pub mod node_routes;
pub mod onboard;
mod ownership;
mod scala_error;
pub mod seal;
#[cfg(unix)]
pub mod socket;
pub mod spending;
#[cfg(test)]
mod supervision_tests;
pub mod sync;
pub mod tip;

use std::sync::Arc;

#[cfg(unix)]
use hyper_util::rt::{TokioExecutor, TokioIo};
#[cfg(unix)]
use hyper_util::server::conn::auto::Builder;
#[cfg(unix)]
use hyper_util::service::TowerToHyperService;
use thiserror::Error;
use tokio::net::TcpListener;
#[cfg(unix)]
use tower::ServiceExt;

use crate::api::ApiContext;
use crate::chain_http::HttpChainClient;
use crate::config::{ApiKey, Config, ConfigError, LoadedConfig, WalletMode};
use crate::host::WalletHost;
use crate::sync::{StandaloneSyncer, SyncError};
use crate::tip::CachedNodeTip;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error(transparent)]
    Config(#[from] config::ConfigError),
    #[error(transparent)]
    Descriptor(#[from] descriptor::DescriptorError),
    #[error(transparent)]
    WalletStore(#[from] ergo_wallet_service::WalletStoreError),
    #[error(transparent)]
    Host(#[from] host::HostError),
    #[error(transparent)]
    Chain(#[from] ergo_wallet_service::ChainClientError),
    #[error(transparent)]
    Sync(#[from] SyncError),
    #[error("daemon I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("local API server failure: {0}")]
    Server(String),
    #[cfg(unix)]
    #[error("local API socket failure: {0}")]
    Socket(#[from] socket::SocketError),
}

/// Everything the daemon needs, built by the **blocking** half of startup.
///
/// Split out of [`run`] on purpose. `reqwest::blocking`'s client creates a
/// private Tokio runtime inside `ClientBuilder::build` and drops it with the
/// client, and Tokio refuses to drop a runtime on a thread that is inside an
/// async context — so building the chain client from inside an `async fn`
/// (or under `#[tokio::main]`) panics at startup. [`prepare`] performs every
/// blocking construction step, and the binary calls it *before* it creates the
/// daemon's own runtime. From there on the client is an ordinary value: the
/// sync loop drives it from `spawn_blocking`, and the read API only touches the
/// cached tip.
pub struct Daemon {
    context: seal::OpenContext,
    opened: Option<seal::Opened>,
    local_api_key: ApiKey,
    /// Set with `[api] serve_node_api`.
    node_routes: Option<node_routes::NodeRoutes>,
}

impl Daemon {
    /// True when the daemon starts sealed and waits for a password.
    pub fn is_sealed(&self) -> bool {
        self.opened.is_none()
    }
}

/// A daemon assembled already open, with its parts exposed (tests).
#[cfg(test)]
pub(crate) struct TestDaemon {
    pub(crate) config: Config,
    pub(crate) service: Arc<ergo_wallet_service::WalletService>,
    pub(crate) syncer: Arc<StandaloneSyncer>,
    pub(crate) tip: Arc<CachedNodeTip>,
    pub(crate) host: Option<WalletHost>,
    pub(crate) local_api_key: ApiKey,
}

#[cfg(test)]
impl From<TestDaemon> for Daemon {
    fn from(parts: TestDaemon) -> Self {
        Self {
            context: seal::OpenContext {
                config: parts.config,
                chain: None,
                tip: parts.tip,
            },
            opened: Some(seal::Opened {
                service: parts.service,
                syncer: parts.syncer,
                host: parts.host,
            }),
            local_api_key: parts.local_api_key,
            node_routes: None,
        }
    }
}

pub use ergo_ser::decode_stack::DECODE_THREAD_STACK_BYTES;

/// The daemon's runtime. Its worker and blocking threads read transactions and
/// evaluate scripts, so they have the same stack as the node's.
pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(DECODE_THREAD_STACK_BYTES)
        .build()
}

/// Blocking startup half. **Call this from outside any Tokio runtime** — see
/// [`Daemon`] for why.
pub fn prepare(config: LoadedConfig) -> Result<Daemon, DaemonError> {
    if config.local_api_key.expose().is_empty()
        || bool::from(config.local_api_key.ct_eq(&config.api_key))
    {
        return Err(ConfigError::Invalid(
            "the local API requires its own credential, different from the node credential".into(),
        )
        .into());
    }
    if config.config.mode == WalletMode::Seed && config.config.descriptor_file.is_some() {
        return Err(
            ConfigError::Invalid("seed mode does not accept descriptor_file".into()).into(),
        );
    }
    if config.config.mode == WalletMode::Seed
        && config.config.multisig_nonces == config::NonceHolder::Caller
    {
        tracing::warn!(
            "[security] multisig_nonces = \"caller\": generateCommitments returns secret nonces \
             and transaction/sign accepts them; a nonce seen with its signature, or used twice, \
             reveals the signing key"
        );
    }
    ownership::claim(&config.config.data_dir, config.config.mode)?;
    ownership::claim_network(&config.config.data_dir, config.config.network)?;
    let roots = config
        .config
        .node_ca_file
        .as_deref()
        .map(config::read_ca_file)
        .transpose()?;
    let node_routes = config
        .config
        .serve_node_api
        .then(|| {
            node_routes::NodeRoutes::new(
                config.config.node_url.clone(),
                roots.clone(),
                Default::default(),
            )
        })
        .transpose()
        .map_err(|error| DaemonError::Server(error.to_string()))?;
    let chain = Arc::new(match roots {
        Some(roots) => HttpChainClient::with_trusted_roots(
            config.config.node_url.clone(),
            config.api_key.clone(),
            roots,
        )?,
        None => HttpChainClient::new(config.config.node_url.clone(), config.api_key.clone())?,
    });
    let tip = Arc::new(CachedNodeTip::new(chain.clone()));
    let context = seal::OpenContext {
        config: config.config,
        chain: Some(chain),
        tip,
    };
    let opened = match seal::start(&context)? {
        seal::Start::Open(opened) => Some(opened),
        seal::Start::Sealed => {
            tracing::info!("wallet database sealed; unlock (seed) or unseal (watch-only) to start");
            None
        }
    };
    Ok(Daemon {
        context,
        opened,
        local_api_key: config.local_api_key,
        node_routes,
    })
}

/// Async startup half: bind the local API, run the blocking sync loop on
/// the blocking pool, and supervise both until a signal arrives.
pub async fn run(daemon: Daemon) -> Result<(), DaemonError> {
    run_until(daemon, shutdown_signal()).await
}

/// [`run`], with the shutdown trigger supplied by the caller.
///
/// Production uses `shutdown_signal` (SIGINT / SIGTERM); a test needs a
/// programmatic trigger, because raising a real signal would take the whole
/// harness down with the daemon. `shutdown` takes over the `run_listeners`
/// select arm, so the rest of the supervision path — the blocking sync worker,
/// the listener join set, and the socket guard cleanup — is identical to
/// production. `POST /api/v1/wallet/seal` also ends the run.
pub async fn run_until<F>(daemon: Daemon, shutdown: F) -> Result<(), DaemonError>
where
    F: std::future::Future<Output = Result<(), DaemonError>>,
{
    run_listeners(daemon, shutdown).await
}

type CurrentRouter = Arc<parking_lot::RwLock<axum::Router>>;

/// Forward to the router of the current state: sealed, then unsealed.
async fn dispatch(
    axum::extract::State(current): axum::extract::State<CurrentRouter>,
    request: axum::extract::Request,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let router = current.read().clone();
    match tower::ServiceExt::oneshot(router, request).await {
        Ok(response) => response,
        Err(never) => match never {},
    }
    .into_response()
}

fn unsealed_router(
    config: &Config,
    tip: &Arc<CachedNodeTip>,
    opened: &seal::Opened,
    gate: &Arc<seal::Gate>,
    key: &ApiKey,
) -> axum::Router {
    let context = ApiContext {
        service: opened.service.clone(),
        network: config.network,
        tip: tip.clone(),
        tip_max_age: ApiContext::default_tip_max_age(config.sync_interval),
    };
    let router = match &opened.host {
        Some(host) => api::seed_router(context, host.clone(), key.clone()),
        None => api::watch_router(context, key.clone()),
    };
    router.merge(seal::seal_router(gate.clone(), key.clone()))
}

async fn run_listeners<F>(daemon: Daemon, shutdown: F) -> Result<(), DaemonError>
where
    F: std::future::Future<Output = Result<(), DaemonError>>,
{
    let Daemon {
        context,
        opened,
        local_api_key,
        node_routes,
    } = daemon;
    let config = context.config.clone();
    let tip = context.tip.clone();
    let (unsealed_tx, mut unsealed_rx) = tokio::sync::mpsc::unbounded_channel();
    let (seal_tx, mut seal_rx) = tokio::sync::watch::channel(false);
    let gate = seal::Gate::new(context, opened.clone(), unsealed_tx, seal_tx);
    let current: CurrentRouter = Arc::new(parking_lot::RwLock::new(match &opened {
        Some(opened) => unsealed_router(&config, &tip, opened, &gate, &local_api_key),
        None => seal::sealed_router(gate.clone(), local_api_key.clone()),
    }));
    {
        // Weak references: the router owns the gate, so strong ones would
        // form a cycle that keeps the database open after shutdown.
        let (current, config, tip, key) = (
            Arc::downgrade(&current),
            config.clone(),
            tip.clone(),
            local_api_key.clone(),
        );
        let weak = Arc::downgrade(&gate);
        gate.set_installer(Box::new(move |opened| {
            if let (Some(gate), Some(current)) = (weak.upgrade(), current.upgrade()) {
                *current.write() = unsealed_router(&config, &tip, opened, &gate, &key);
            }
        }));
    }
    let router = axum::Router::new()
        .fallback(dispatch)
        .with_state(current.clone());
    let router = match node_routes {
        Some(node) => node.in_front_of(router),
        None => router,
    };
    let (api_shutdown_tx, api_shutdown_rx) = tokio::sync::watch::channel(());
    let mut listeners = tokio::task::JoinSet::new();
    let tcp_listener = if let Some(address) = config.tcp_fallback {
        tracing::info!(%address, "wallet API listening on loopback TCP");
        Some(TcpListener::bind(address).await?)
    } else {
        None
    };
    #[cfg(unix)]
    let mut unix_guard = None;
    #[cfg(unix)]
    let unix_listener = if let Some(path) = config.unix_socket.clone() {
        let (listener, guard) = crate::socket::bind_restricted(&path)?;
        unix_guard = Some(guard);
        tracing::info!(path = %path.display(), "wallet API listening on Unix socket");
        Some(listener)
    } else {
        None
    };
    if let Some(listener) = tcp_listener {
        let allowed =
            host_guard::AllowedHosts::for_listener(listener.local_addr()?, &config.allowed_hosts);
        let tcp_router = router.clone().layer(axum::middleware::from_fn_with_state(
            Arc::new(allowed),
            host_guard::require_allowed_host,
        ));
        let shutdown = api_shutdown_rx.clone();
        listeners.spawn(async move {
            axum::serve(listener, tcp_router)
                .with_graceful_shutdown(listener_shutdown(shutdown))
                .await
                .map_err(|error| DaemonError::Server(error.to_string()))
        });
    }
    #[cfg(unix)]
    if let Some(listener) = unix_listener {
        listeners.spawn(serve_unix(listener, router, api_shutdown_rx));
    }
    if listeners.is_empty() {
        return Err(DaemonError::Server(
            "no local API listener configured".to_string(),
        ));
    }
    tokio::pin!(shutdown);
    let opened = match opened {
        Some(opened) => Ok(Some(opened)),
        None => tokio::select! {
            result = &mut shutdown => result.map(|()| None),
            _ = seal_rx.changed() => Ok(None),
            Some(opened) = unsealed_rx.recv() => Ok(Some(opened)),
            Some(result) = listeners.join_next() => {
                Err(match result {
                    Ok(Ok(())) => DaemonError::Server("local API listener stopped".to_string()),
                    Ok(Err(error)) => error,
                    Err(error) => DaemonError::Server(error.to_string()),
                })
            }
        },
    };
    let result = match opened {
        Err(error) => Err(error),
        Ok(None) => {
            let _ = api_shutdown_tx.send(());
            let deadline = tokio::time::Instant::now() + config.shutdown_timeout;
            if tokio::time::timeout_at(deadline, async {
                while listeners.join_next().await.is_some() {}
            })
            .await
            .is_err()
            {
                listeners.shutdown().await;
            }
            Ok(())
        }
        Ok(Some(opened)) => {
            let sealed = async move {
                tokio::select! {
                    result = shutdown => result,
                    _ = seal_rx.changed() => Ok(()),
                }
            };
            supervise_sync(
                opened.syncer,
                &config,
                opened.host,
                Some(api_shutdown_tx),
                listeners,
                sealed,
            )
            .await
        }
    };
    #[cfg(unix)]
    if let Some(mut guard) = unix_guard {
        guard.cleanup();
    }
    result
}

/// How long the sync waits after `faults` passes in a row that did not get
/// through: the interval, doubled each time up to two minutes.
fn wait_after(faults: u32, interval: std::time::Duration) -> std::time::Duration {
    const LONGEST: std::time::Duration = std::time::Duration::from_secs(120);
    let doubled = interval.saturating_mul(1 << faults.saturating_sub(1).min(16));
    doubled.min(LONGEST.max(interval))
}

async fn supervise_sync<F>(
    syncer: Arc<StandaloneSyncer>,
    config: &Config,
    host: Option<WalletHost>,
    api_shutdown: Option<tokio::sync::watch::Sender<()>>,
    mut listeners: tokio::task::JoinSet<Result<(), DaemonError>>,
    shutdown: F,
) -> Result<(), DaemonError>
where
    F: std::future::Future<Output = Result<(), DaemonError>>,
{
    let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel::<()>();
    let interval = config.sync_interval;
    let worker_syncer = syncer.clone();
    let worker_host = host.clone();
    let (jobs_shutdown, mut jobs_stopped) = tokio::sync::watch::channel(());
    let mut jobs = tokio::task::JoinSet::new();
    if let Some(host) = host.clone() {
        let lock_policy = config.lock_policy;
        jobs.spawn(async move {
            let mut ticks = tokio::time::interval(std::time::Duration::from_secs(2));
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = jobs_stopped.changed() => return,
                    _ = ticks.tick() => {
                        match host.enforce_lock_policy(lock_policy).await {
                            Ok(_) => {}
                            Err(ergo_wallet_protocol::WalletAdminError::ShuttingDown) => return,
                            Err(error) => tracing::warn!(%error, "automatic wallet lock deferred"),
                        }
                        match host.tick_mining_jobs().await {
                            Ok(()) => {}
                            Err(ergo_wallet_protocol::WalletAdminError::ShuttingDown) => return,
                            Err(error) => tracing::warn!(%error, "wallet mining job poll deferred"),
                        }
                    }
                }
            }
        });
    }
    let mut worker = tokio::task::spawn_blocking(move || {
        let syncer = worker_syncer;
        let mut terminal_tracking = None;
        let mut faults = 0;
        loop {
            if syncer.is_cancelled() {
                return;
            }
            let pass = match &worker_host {
                Some(host) => host.sync_once_with_recovery(&syncer, &mut terminal_tracking),
                // No host (descriptor mode): nothing tracked means nothing to
                // match, so the daemon idles instead of following the chain.
                None => match syncer.has_tracking() {
                    Ok(true) => syncer.sync_once().map(Some),
                    Ok(false) => Ok(None),
                    Err(error) => Err(error),
                },
            };
            match pass {
                Ok(Some(report)) => {
                    faults = 0;
                    tracing::info!(
                        wallet_height = report.wallet_height,
                        blocks_processed = report.blocks_processed,
                        completed = report.completed,
                        "wallet sync completed"
                    );
                    if !report.completed {
                        continue;
                    }
                }
                Ok(None) => faults = 0,
                Err(SyncError::Cancelled) => return,
                Err(error) if error.retryable() => {
                    faults += 1;
                    tracing::warn!(
                        %error,
                        next_in_secs = wait_after(faults, interval).as_secs(),
                        "the wallet sync did not get through to the node; trying again"
                    );
                }
                Err(error) => {
                    tracing::error!(%error, "wallet sync stopped; inspect /status for the terminal failure");
                    if worker_host.is_none() {
                        return;
                    }
                    // Park instead of repeatedly retrying a terminal error.
                    // The host captured this pass's tracked rows under the
                    // writer. Only an actual key/history reset requests a
                    // new replay; stale failure metadata cannot do so.
                }
            }
            match shutdown_rx.recv_timeout(wait_after(faults, interval)) {
                Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    });
    tokio::pin!(shutdown);
    let mut worker_finished = false;
    let result = loop {
        tokio::select! {
            result = &mut shutdown => break result,
            Some(result) = jobs.join_next(), if !jobs.is_empty() => {
                break Err(DaemonError::Server(match result {
                    Ok(()) => "wallet mining job worker stopped".to_string(),
                    Err(error) => format!("wallet mining job worker failed: {error}"),
                }));
            }
            Some(result) = listeners.join_next(), if !listeners.is_empty() => {
                break match result {
                    Ok(Ok(())) => Err(DaemonError::Server("local API listener stopped".to_string())),
                    Ok(Err(error)) => Err(error),
                    Err(error) => Err(DaemonError::Server(error.to_string())),
                };
            }
            result = &mut worker, if !worker_finished => {
                worker_finished = true;
                if let Err(error) = result {
                    break Err(DaemonError::Server(format!("wallet sync task failed: {error}")));
                }
                // A recorded terminal sync failure leaves authenticated
                // status available; a worker panic shuts the daemon down.
            }
        }
    };
    if let Some(host) = &host {
        host.begin_shutdown();
    }
    syncer.cancel();
    let _ = jobs_shutdown.send(());
    drop(shutdown_tx);
    let deadline = tokio::time::Instant::now() + config.shutdown_timeout;
    if let Some(shutdown) = api_shutdown {
        let _ = shutdown.send(());
        if tokio::time::timeout_at(deadline, async {
            while listeners.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            listeners.shutdown().await;
        }
    } else {
        listeners.shutdown().await;
    }
    if !worker_finished && tokio::time::timeout_at(deadline, worker).await.is_err() {
        tracing::warn!("wallet sync request did not finish before the shutdown timeout");
    }
    if tokio::time::timeout_at(deadline, async {
        while jobs.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        jobs.shutdown().await;
    }
    if let Some(host) = host {
        match tokio::time::timeout_at(deadline, host.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(DaemonError::Server(error.to_string())),
            Err(_) => {
                // spawn_blocking drains and locks the engine even if this
                // supervisor's bounded wait expires.
                tracing::warn!("wallet commands did not drain before the shutdown timeout");
            }
        }
    }
    result
}

#[cfg(unix)]
async fn serve_unix(
    listener: tokio::net::UnixListener,
    router: axum::Router,
    mut shutdown: tokio::sync::watch::Receiver<()>,
) -> Result<(), DaemonError> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (stream, _) = tokio::select! {
            _ = shutdown.changed() => {
                connections.shutdown().await;
                return Ok(());
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            result = listener.accept() => result.map_err(|error| DaemonError::Server(error.to_string()))?,
        };
        let service =
            router
                .clone()
                .map_request(|request: hyper::Request<hyper::body::Incoming>| {
                    request.map(axum::body::Body::new)
                });
        let service = TowerToHyperService::new(service);
        connections.spawn(async move {
            let _ = Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(stream), service)
                .await;
        });
    }
}

async fn listener_shutdown(mut shutdown: tokio::sync::watch::Receiver<()>) {
    let _ = shutdown.changed().await;
}

/// SIGINT / SIGTERM, mapped to a future that completes when either arrives. A
/// failure to install the handler is reported through the future's output so
/// `run` can exit non-zero instead of running unkillably.
async fn shutdown_signal() -> Result<(), DaemonError> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .map_err(|error| DaemonError::Server(error.to_string()))?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result.map_err(|error| DaemonError::Server(error.to_string()))
            }
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        {
            let mut stop = tokio::signal::windows::ctrl_break()
                .map_err(|error| DaemonError::Server(error.to_string()))?;
            tokio::select! {
                result = tokio::signal::ctrl_c() => result.map_err(|error| DaemonError::Server(error.to_string())),
                _ = stop.recv() => Ok(()),
            }
        }
        #[cfg(not(windows))]
        tokio::signal::ctrl_c()
            .await
            .map_err(|error| DaemonError::Server(error.to_string()))
    }
}

/// Log to stdout, with color codes only when it is a terminal and `NO_COLOR`
/// is unset or empty.
pub fn init_logging() {
    use std::io::IsTerminal;
    let color = std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty());
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_ansi(color)
        .with_env_filter(filter)
        .try_init();
}

#[cfg(all(test, unix))]
mod review_tests {
    use super::*;
    use crate::engine_chain::LifecycleChainAccess;
    use crate::sync::SyncConfig;
    use ergo_wallet_service::{
        BlocksSinceRequest, BlocksSinceResponse, ChainBlock, ChainClient, ChainClientError,
        ChainSnapshot, CommittedTip, ForwardBlocksSince, SubmitRequest, SubmitResponse, UtxoLookup,
    };
    use ergo_wallet_service::{RedbWalletStore, WalletService};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    struct TestChain {
        entered: AtomicBool,
        released: (Mutex<bool>, Condvar),
        block: bool,
        release_on_cancel: bool,
        panic_on_blocks: AtomicBool,
        /// Whether every request for the tip fails, and how many there were.
        faulty: AtomicBool,
        asked: std::sync::atomic::AtomicU32,
    }

    impl TestChain {
        fn new(block: bool) -> Arc<Self> {
            Arc::new(Self {
                entered: AtomicBool::new(false),
                released: (Mutex::new(false), Condvar::new()),
                block,
                release_on_cancel: true,
                panic_on_blocks: AtomicBool::new(false),
                faulty: AtomicBool::new(false),
                asked: Default::default(),
            })
        }
    }

    impl ChainClient for TestChain {
        fn cancel(&self) {
            if self.release_on_cancel {
                *self.released.0.lock().unwrap() = true;
                self.released.1.notify_all();
            }
        }
        fn committed_tip(&self) -> Result<CommittedTip, ChainClientError> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if self.faulty.load(Ordering::SeqCst) {
                return Err(ChainClientError::Unavailable(
                    "node returned HTTP 500".into(),
                ));
            }
            Ok(CommittedTip::new(3, [3; 32]))
        }
        fn snapshot(&self) -> Result<ChainSnapshot, ChainClientError> {
            Err(ChainClientError::Unsupported)
        }
        fn blocks_since(
            &self,
            request: BlocksSinceRequest,
        ) -> Result<BlocksSinceResponse, ChainClientError> {
            assert!(
                !self.panic_on_blocks.load(Ordering::SeqCst),
                "test sync worker panic"
            );
            self.entered.store(true, Ordering::SeqCst);
            if self.block {
                let mut released = self.released.0.lock().unwrap();
                while !*released {
                    released = self.released.1.wait(released).unwrap();
                }
            }
            let height = request.cursor.height + 1;
            Ok(BlocksSinceResponse::Forward(ForwardBlocksSince {
                tip: self.committed_tip()?,
                blocks: vec![ChainBlock {
                    height,
                    block_id: [height as u8; 32],
                    parent_id: request.cursor.header_id,
                    header_bytes: Vec::new(),
                    transactions: vec![],
                }],
            }))
        }
        fn lookup_utxo(
            &self,
            _: [u8; 32],
            _: CommittedTip,
        ) -> Result<UtxoLookup, ChainClientError> {
            Err(ChainClientError::Unsupported)
        }
        fn submit(&self, _: SubmitRequest) -> Result<SubmitResponse, ChainClientError> {
            Err(ChainClientError::Unsupported)
        }
    }

    fn daemon(dir: &tempfile::TempDir, chain: Arc<TestChain>) -> TestDaemon {
        let store =
            Arc::new(RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap());
        let tip = Arc::new(CachedNodeTip::new(chain.clone()));
        let service = Arc::new(WalletService::new(store, chain));
        let syncer = Arc::new(StandaloneSyncer::new(
            service.clone(),
            SyncConfig {
                batch: 1,
                page: 1,
                ..SyncConfig::default()
            },
            tip.clone(),
        ));
        TestDaemon {
            config: Config {
                mode: WalletMode::WatchOnly,
                network: config::Network::Mainnet,
                data_dir: dir.path().to_owned(),
                node_url: "http://127.0.0.1:9053/".parse().unwrap(),
                api_key_file: dir.path().join("key"),
                descriptor_file: Some(dir.path().join("descriptor")),
                local_api_key_file: dir.path().join("local-key"),
                node_ca_file: None,
                sync_interval: Duration::from_secs(60),
                shutdown_timeout: Duration::from_millis(500),
                sync_batch: 1,
                blocks_page: 1,
                unix_socket: Some(dir.path().join("wallet.sock")),
                tcp_fallback: None,
                allowed_hosts: Vec::new(),
                lock_policy: config::LockPolicy::default(),
                lock_memory: false,
                unseal_key_file: None,
                multisig_nonces: crate::config::NonceHolder::Daemon,
                message_signing: false,
                serve_node_api: false,
            },
            service,
            syncer,
            tip,
            host: None,
            local_api_key: ApiKey::from_test(b"local".to_vec()),
        }
    }

    /// A watch-only daemon with one tracked key: a daemon with nothing tracked
    /// idles, so a test that needs passes to run must give it something.
    fn tracked_daemon(dir: &tempfile::TempDir, chain: Arc<TestChain>) -> TestDaemon {
        let daemon = daemon(dir, chain);
        let mut write = daemon.service.store().begin_write().unwrap();
        write
            .insert_tracked_pubkey(
                0,
                [2; 33],
                &ergo_wallet_service::TrackedPubkeyMeta {
                    derivation_path: Vec::new(),
                    derivation_path_label: String::new(),
                    added_at_height: 0,
                },
            )
            .unwrap();
        write.commit().unwrap();
        daemon
    }

    async fn run_without_binding<F>(daemon: TestDaemon, shutdown: F) -> Result<(), DaemonError>
    where
        F: std::future::Future<Output = Result<(), DaemonError>>,
    {
        let mut listeners = tokio::task::JoinSet::new();
        listeners.spawn(std::future::pending::<Result<(), DaemonError>>());
        supervise_sync(
            daemon.syncer,
            &daemon.config,
            daemon.host,
            None,
            listeners,
            shutdown,
        )
        .await
    }

    #[tokio::test]
    async fn run_until_cancels_blocked_pass_within_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let chain = TestChain::new(true);
        let daemon = tracked_daemon(&dir, chain.clone());
        let service = daemon.service.clone();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_until(daemon.into(), async {
            shutdown_rx.await.unwrap();
            Ok(())
        }));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !chain.entered.load(Ordering::SeqCst) {
                assert!(
                    !task.is_finished(),
                    "daemon stopped before the fake request"
                );
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        let started = std::time::Instant::now();
        shutdown_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(
            service
                .store()
                .read()
                .unwrap()
                .scan_cursor()
                .unwrap()
                .unwrap()
                .height,
            0
        );
    }

    #[tokio::test]
    async fn shutdown_cancels_blocked_pass_within_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let chain = TestChain::new(true);
        let daemon = tracked_daemon(&dir, chain.clone());
        let service = daemon.service.clone();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_without_binding(daemon, async {
            shutdown_rx.await.unwrap();
            Ok(())
        }));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !chain.entered.load(Ordering::SeqCst) {
                assert!(
                    !task.is_finished(),
                    "daemon stopped before the fake request"
                );
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        let started = std::time::Instant::now();
        shutdown_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(
            service
                .store()
                .read()
                .unwrap()
                .scan_cursor()
                .unwrap()
                .unwrap()
                .height,
            0
        );
    }

    #[tokio::test]
    async fn shutdown_timeout_bounds_an_uncooperative_request() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(TestChain {
            entered: AtomicBool::new(false),
            released: (Mutex::new(false), Condvar::new()),
            block: true,
            release_on_cancel: false,
            panic_on_blocks: AtomicBool::new(false),
            faulty: AtomicBool::new(false),
            asked: Default::default(),
        });
        let mut daemon = tracked_daemon(&dir, chain.clone());
        daemon.config.shutdown_timeout = Duration::from_millis(25);
        let syncer = daemon.syncer.clone();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_without_binding(daemon, async {
            shutdown_rx.await.unwrap();
            Ok(())
        }));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !chain.entered.load(Ordering::SeqCst) {
                assert!(
                    !task.is_finished(),
                    "daemon stopped before the fake request"
                );
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        shutdown_tx.send(()).unwrap();
        let result = tokio::time::timeout(Duration::from_millis(250), task).await;
        // Release the fake even if the timeout assertion below fails.
        *chain.released.0.lock().unwrap() = true;
        chain.released.1.notify_all();
        result.unwrap().unwrap().unwrap();
        assert!(syncer.is_cancelled());
    }

    #[test]
    fn cancelled_request_does_not_commit_returned_block() {
        let dir = tempfile::tempdir().unwrap();
        let chain = TestChain::new(true);
        let daemon = tracked_daemon(&dir, chain.clone());
        let syncer = daemon.syncer.clone();
        let worker = std::thread::spawn(move || syncer.sync_once());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !chain.entered.load(Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        daemon.syncer.cancel();
        assert!(matches!(worker.join().unwrap(), Err(SyncError::Cancelled)));
        assert_eq!(
            daemon
                .service
                .store()
                .read()
                .unwrap()
                .scan_cursor()
                .unwrap()
                .unwrap()
                .height,
            0
        );
    }

    /// A node that fails for ever is asked ever less often, and one that comes
    /// back is followed again.
    #[tokio::test]
    async fn a_faulty_node_is_asked_with_growing_waits() {
        let interval = Duration::from_secs(15);
        let waits: Vec<_> = (0..7).map(|n| wait_after(n, interval).as_secs()).collect();
        assert_eq!(waits, [15, 15, 30, 60, 120, 120, 120]);
        assert_eq!(wait_after(u32::MAX, interval).as_secs(), 120);
        assert_eq!(wait_after(9, Duration::from_secs(600)).as_secs(), 600);

        let dir = tempfile::tempdir().unwrap();
        let chain = TestChain::new(false);
        chain.faulty.store(true, Ordering::SeqCst);
        let mut daemon = tracked_daemon(&dir, chain.clone());
        daemon.config.sync_interval = Duration::from_millis(5);
        daemon.syncer = Arc::new(StandaloneSyncer::new(
            daemon.service.clone(),
            SyncConfig {
                retry_delay: Duration::ZERO,
                ..SyncConfig::default()
            },
            daemon.tip.clone(),
        ));
        let (service, tip) = (daemon.service.clone(), daemon.tip.clone());
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_without_binding(daemon, async {
            shutdown_rx.await.unwrap();
            Ok(())
        }));
        tokio::time::sleep(Duration::from_millis(600)).await;
        // Passes at 0, 5, 15, 35, 75, 155 and 315 ms, each with three retries.
        let asked = chain.asked.load(Ordering::SeqCst);
        assert!((1..=7 * 4).contains(&asked), "asked {asked} times");
        assert!(tip.fault().unwrap().contains("HTTP 500"));

        chain.faulty.store(false, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(5), async {
            while tip.fault().is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let state = service.store().read().unwrap().rescan_state().unwrap();
        assert_eq!(state, ergo_wallet_service::RescanState::Idle);
        shutdown_tx.send(()).unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unfinished_pass_continues_without_waiting_for_sync_interval() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = tracked_daemon(&dir, TestChain::new(false));
        let service = daemon.service.clone();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_without_binding(daemon, async {
            shutdown_rx.await.unwrap();
            Ok(())
        }));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                assert!(!task.is_finished(), "daemon stopped before catching up");
                if service
                    .store()
                    .read()
                    .unwrap()
                    .scan_cursor()
                    .unwrap()
                    .is_some_and(|cursor| cursor.height == 3)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        shutdown_tx.send(()).unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_daemon_with_nothing_tracked_never_asks_the_node_for_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let chain = TestChain::new(false);
        let daemon = daemon(&dir, chain.clone());
        let service = daemon.service.clone();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_without_binding(daemon, async {
            shutdown_rx.await.unwrap();
            Ok(())
        }));
        // The first pass runs at once; a second would wait out the interval.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!chain.entered.load(Ordering::SeqCst));
        assert!(service
            .store()
            .read()
            .unwrap()
            .scan_cursor()
            .unwrap()
            .is_none());
        shutdown_tx.send(()).unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn sync_worker_panic_stops_seed_admission_and_cancels_sync() {
        let dir = tempfile::tempdir().unwrap();
        let chain = TestChain::new(false);
        chain.panic_on_blocks.store(true, Ordering::SeqCst);
        let mut daemon = daemon(&dir, chain.clone());
        let host = WalletHost::new(
            daemon.service.store().clone(),
            daemon.service.clone(),
            Arc::new(LifecycleChainAccess::new(
                daemon.service.store().clone(),
                chain,
            )),
            dir.path(),
            config::Network::Mainnet,
        )
        .unwrap();
        host.init("pass".into(), String::new(), 12).await.unwrap();
        host.unlock("pass".into()).await.unwrap();
        daemon.host = Some(host.clone());
        let syncer = daemon.syncer.clone();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            run_without_binding(daemon, std::future::pending()),
        )
        .await
        .unwrap();
        assert!(
            matches!(result, Err(DaemonError::Server(message)) if message.contains("wallet sync task failed"))
        );
        assert!(syncer.is_cancelled());
        assert!(matches!(
            host.status().await,
            Err(ergo_wallet_protocol::WalletAdminError::ShuttingDown)
        ));
    }
}
