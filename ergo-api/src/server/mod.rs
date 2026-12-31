//! HTTP server: axum router, handlers, asset serving.
//!
//! Local-only by default. Binding beyond loopback requires
//! `[api] public_bind = true`. Privileged routes always carry the shared
//! API-key gate: a configured hash checks the client key, while an absent
//! hash denies access with setup guidance. Public routes remain open.
//!
//! Entry points come in two tiers. The positional convenience builders
//! (`serve_on`, `serve`, `router`) hardwire a
//! `NoopMempoolView` with privileged routes closed — they let tests
//! stand up a router without assembling a full `ServerCtx`. Production
//! goes through the explicit builder
//! (`serve_on_with_mempool_and_security` /
//! `router_with_mempool_and_security`), which takes the
//! `Option<ApiSecurity>` gate as a required argument, never defaulted, so
//! enabling auth is a conscious decision at every call site rather than a
//! fallthrough.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tracing::info;

use axum::{
    extract::{MatchedPath, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{from_fn, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use tokio::task::JoinHandle;
use tower_http::classify::ServerErrorsFailureClass;
use tower_http::trace::TraceLayer;

use crate::blockchain::BlockchainState;
use crate::compat::handlers::{
    utxo_box_by_id_handler as scala_utxo_box_by_id_handler,
    utxo_box_bytes_by_id_handler as scala_utxo_box_bytes_by_id_handler,
    utxo_genesis_handler as scala_utxo_genesis_handler,
    utxo_with_pool_box_by_id_handler as scala_utxo_with_pool_box_by_id_handler,
    utxo_with_pool_box_bytes_by_id_handler as scala_utxo_with_pool_box_bytes_by_id_handler,
    utxo_with_pool_boxes_by_ids_handler as scala_utxo_with_pool_boxes_by_ids_handler,
};
use crate::compat::traits::NodeChainQuery;
use crate::traits::{
    ChainParamsView, MempoolView, NodeAdmin, NodeReadState, NodeSubmit, NoopMempoolView,
    WalletChain,
};
use crate::web::{
    JS_API_CLIENT, JS_APP, JS_AUTH, JS_CHAIN_ACTIVITY, JS_CHART, JS_EXPLORER, JS_FEE_STATS,
    JS_FORMAT, JS_MEMPOOL, JS_MINERS, JS_MINING, JS_MINING_INSPECTOR, JS_MINING_POLICY,
    JS_MINING_REWARD, JS_MINING_WORK, JS_MOVED_WALLET, JS_NODE_GUIDANCE, JS_OVERVIEW, JS_PEERS,
    JS_ROUTER, JS_SETTINGS, JS_SPARKLINE, JS_STORAGE_RENT, JS_SYNC_RINGS, JS_TABLE, JS_TOKEN_META,
    JS_VOTING, JS_WORKSPACE_SEARCH, JS_WS_CLIENT,
};
use ergo_indexer_types::IndexerQuery;
use ergo_ser::address::NetworkPrefix;

mod assets;
mod body_limit;
mod compat_limits;
mod delivery;
mod handlers;
mod http;
mod openapi;
mod route_registry;
mod rust_api;
mod scala_api;
mod services;
mod shared;
pub use http::HttpLimits;
pub use services::ApiServices;

pub use openapi::{
    established_openapi_operations, legacy_rust_openapi, merge_openapi_checked,
    native_openapi_yaml, openapi_operations, rust_openapi, rust_openapi_json, rust_openapi_yaml,
    scala_openapi_operations, scala_openapi_yaml, v1_openapi_fragment, OpenApiMergeError,
    RouteOperation,
};
pub(crate) use openapi::{serialize_openapi_yaml, NativeOpenApi};
pub use route_registry::ApiRouteInventory;
pub(crate) use shared::{map_submit_error, submit_via_node};

use assets::{
    components_css, dashboard_css, index, inter_variable_woff2, jetbrains_mono_woff2, js,
    openapi_native_json, openapi_native_yaml, openapi_rust_json, openapi_rust_yaml,
    openapi_scala_yaml, openapi_v1_json, openapi_v1_yaml_handler, openapi_yaml, swagger,
    swagger_native, swagger_v1, tokens_css,
};
use handlers::metrics_handler;

/// Bundle of router/server dependencies threaded through every entry
/// point on this module.
///
/// `read`, `compat`, `submit`, `indexer` and `network` are required by
/// every route. `mempool` is required for the unconfirmed overlay
/// (`/blockchain/balance`, `/blockchain/box/unspent/*`); the
/// no-overlay variants ([`serve_on`], [`serve`], [`router`])
/// construct a [`NoopMempoolView`] internally and route through this
/// same struct.
#[derive(Clone)]
pub struct ServerCtx {
    pub read: Arc<dyn NodeReadState>,
    pub compat: Option<Arc<dyn NodeChainQuery>>,
    pub submit: Option<Arc<dyn NodeSubmit>>,
    pub wallet_chain: Option<Arc<dyn WalletChain>>,
    pub indexer: Option<Arc<dyn IndexerQuery>>,
    pub mempool: Arc<dyn MempoolView>,
    pub network: NetworkPrefix,
    /// Read-side voted-protocol parameter view used by the storage-rent
    /// eligibility endpoint. `None` ⇒ that route is not mounted; every
    /// other `/blockchain/*` route is unaffected.
    pub chain_params: Option<Arc<dyn ChainParamsView>>,
    /// `/mining/*` endpoints (external-miner candidate fetch + solution
    /// submission). `None` ⇒ those routes are not mounted; the rest of
    /// the API is unaffected. The integrator mounts a real handle when
    /// `[mining].enabled = true`.
    pub mining: Option<Arc<dyn crate::mining::NodeMining>>,
    /// Optional durable private queue retained with mining disabled. Operator
    /// list/cancel routes use it without enabling candidate or import routes.
    pub private_queue: Option<Arc<dyn crate::mining::NodeMining>>,
    /// Scala-compat `/emission/at/{height}` schedule view. `None` ⇒ the
    /// route is not mounted (404). Production always wires it — the
    /// schedule is static per-network math, valid in every node mode.
    /// Public by Scala parity: never touched by the `api_key` gate.
    pub emission: Option<Arc<dyn crate::emission::EmissionSchedule>>,
    /// Scala-compat `/emission/scripts` — the three emission-related
    /// contracts as pre-rendered P2S addresses. `None` ⇒ 404 (chain
    /// specs without verified script constants, i.e. testnet/dev
    /// pending an oracle capture). Public like the rest of `/emission`.
    pub emission_scripts: Option<Arc<crate::emission::EmissionScriptsJson>>,
    /// Whether the node's state backend retains UTXO box bytes. When
    /// `true` (default — Mode 1 UTXO backend), the seven `/utxo/*`
    /// routes mount the real handlers. When `false` (Mode 5 digest
    /// backend), the routes are replaced with a `503 Service
    /// Unavailable` carrying Scala's "lookup not supported in this
    /// state type" body — the rest of the API remains available.
    /// The integrator sets this from the resolved `state_type`.
    pub utxo_reads_supported: bool,
    /// Declare a loopback reverse proxy so peer sockets receive no loopback
    /// rate-limit exemption and use the remote Admin policy (warn-and-allow
    /// in production). Forwarded headers never determine client identity.
    pub local_reverse_proxy: bool,
    /// Services owned by this node, shared by router rebuilds.
    pub services: Arc<ApiServices>,
    /// Resolved production configuration for every native script endpoint.
    pub script_config: crate::v1::ScriptConfig,
    /// Distinct-id cap and response budget for the full-block batch routes.
    pub block_batch: crate::batch_ids::BlockBatchLimits,
}

/// Bind a TCP listener for the API server without starting axum.
///
/// Splits the bind step out of [`serve`] so callers that need to know
/// the actual bound address before constructing dependent state (e.g.
/// the Scala-compat `rest_api_url` field) can resolve `:0` to a real
/// port first, build their bridges with that address, then hand the
/// listener to [`serve_on`] to start serving.
pub async fn bind(addr: SocketAddr) -> std::io::Result<(SocketAddr, tokio::net::TcpListener)> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let actual = listener.local_addr()?;
    Ok((actual, listener))
}

/// Start serving on a pre-bound `listener`. Spawns the axum task and
/// returns its join handle.
///
/// Shutdown contract: when `shutdown_rx` resolves (or its sender is
/// dropped), axum stops accepting new connections and waits for
/// in-flight request handlers to complete naturally — `submit` /
/// `check` handlers waiting on the action loop's oneshot reply get
/// the chance to surface a structured `503 shutting_down` JSON body
/// (the `RecvError` path in `api_bridge.rs`) instead of the abrupt
/// TCP RST that `JoinHandle::abort()` produces. Pair this with the
/// action loop's shutdown so the loop stays alive long enough to
/// reply to in-flight handlers (typical drain: well under
/// `SUBMIT_TIMEOUT`). The pairing here is the difference between
/// "graceful drain with structured 503" and "TCP RST mid-flight".
///
/// Pair with [`bind`] when the bound address must be observed before
/// constructing router state. For the simple case where the caller
/// doesn't need the resolved address up front, use [`serve`].
#[allow(clippy::too_many_arguments)]
pub fn serve_on(
    read: Arc<dyn NodeReadState>,
    compat: Option<Arc<dyn NodeChainQuery>>,
    submit: Option<Arc<dyn NodeSubmit>>,
    indexer: Option<Arc<dyn IndexerQuery>>,
    network: NetworkPrefix,
    utxo_reads_supported: bool,
    listener: tokio::net::TcpListener,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> JoinHandle<()> {
    let ctx = ServerCtx {
        read,
        compat,
        submit,
        wallet_chain: None,
        indexer,
        mempool: Arc::new(NoopMempoolView::new()),
        network,
        chain_params: None,
        mining: None,
        private_queue: None,
        emission: None,
        emission_scripts: None,
        utxo_reads_supported,
        local_reverse_proxy: false,
        services: Arc::new(crate::ApiServices::new()),
        script_config: Default::default(),
        block_batch: Default::default(),
    };
    serve_on_with_mempool(ctx, listener, shutdown_rx, None)
}

/// Variant of [`serve_on`] that accepts a snapshot-backed
/// [`MempoolView`] so the P5 unconfirmed overlay (`/blockchain/balance`,
/// `/blockchain/box/unspent/*` `includeUnconfirmed` /
/// `excludeMempoolSpent`) can read pool state without going through the
/// node's main loop. Production code uses this entry point;
/// [`serve_on`] keeps the legacy positional signature for the test
/// callers that don't need the overlay.
///
/// Privileged routes are closed (`security = None`). For production, use
/// [`serve_on_with_mempool_and_security`] directly.
pub fn serve_on_with_mempool(
    ctx: ServerCtx,
    listener: tokio::net::TcpListener,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    admin: Option<Arc<dyn NodeAdmin>>,
) -> JoinHandle<()> {
    // Test entry point: privileged routes closed. Production uses
    // [`serve_on_with_mempool_and_security`] directly.
    serve_on_with_mempool_and_security(ctx, listener, shutdown_rx, admin, None)
}

/// Full-featured server entry point: mempool overlay + `NodeAdmin` +
/// explicit `Option<Arc<ApiSecurity>>`.
///
/// Production passes `Some(operator_security)` when a hash is configured,
/// or `None` to keep privileged routes closed. Public routes stay available.
pub fn serve_on_with_mempool_and_security(
    ctx: ServerCtx,
    listener: tokio::net::TcpListener,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    admin: Option<Arc<dyn NodeAdmin>>,
    security: Option<Arc<crate::auth::ApiSecurity>>,
) -> JoinHandle<()> {
    serve_on_with_mempool_and_security_and_hosts(ctx, listener, shutdown_rx, admin, security, &[])
}

/// Variant of [`serve_on_with_mempool_and_security`] that
/// also takes the operator's `[api] allowed_hosts` list, threaded into
/// the [`crate::host_guard`] middleware layered around the whole
/// router (including the 404 fallback) — see that module's docs for
/// the DNS-rebinding threat model and the loopback-vs-public
/// enforcement split. `allowed_hosts` empty + a loopback bind still
/// enforces the built-in defaults (`localhost`, `127.0.0.1`, `::1`,
/// the literal bind address); empty + a non-loopback bind disables the
/// guard entirely, matching the module docs.
///
/// Production (`ergo-node`) calls this entry point directly with the
/// resolved `[api] allowed_hosts`; every other `serve_on*` variant
/// forwards an empty list here.
#[allow(clippy::too_many_arguments)]
pub fn serve_on_with_mempool_and_security_and_hosts(
    ctx: ServerCtx,
    listener: tokio::net::TcpListener,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    admin: Option<Arc<dyn NodeAdmin>>,
    security: Option<Arc<crate::auth::ApiSecurity>>,
    allowed_hosts: &[String],
) -> JoinHandle<()> {
    serve_on_with_mempool_and_security_and_hosts_and_wallet_moved(
        ctx,
        listener,
        shutdown_rx,
        admin,
        security,
        allowed_hosts,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn serve_on_with_mempool_and_security_and_hosts_and_wallet_moved(
    ctx: ServerCtx,
    listener: tokio::net::TcpListener,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    admin: Option<Arc<dyn NodeAdmin>>,
    security: Option<Arc<crate::auth::ApiSecurity>>,
    allowed_hosts: &[String],
    wallet_moved: Option<&str>,
) -> JoinHandle<()> {
    let bind_addr = listener.local_addr().ok();
    // v1 boot-warn: loudly flag a network-reachable T1/T2 surface under
    // a weak/default (or absent) api_key. Called once here, right after the
    // bind address is known and before serving — the documented startup seam.
    if let Some(addr) = bind_addr {
        crate::v1::warn_startup_posture(security.as_deref(), addr);
    }
    let services = ctx.services.clone();
    let worker_read = ctx.read.clone();
    let app = router_with_mempool_and_wallet_moved(ctx, admin, security, wallet_moved);
    // Host-header allowlist: the outermost layer, added after the router
    // is fully assembled (with its own `TraceLayer` / `spa_security_headers`
    // layers already attached), so it runs first on every request —
    // including ones that would otherwise 404 — and before any of that
    // work. Only wired when the bind address is known; an unresolved
    // listener address (should not happen for a live TCP listener) skips
    // the guard rather than panicking at boot.
    //
    // Built once here (rather than inside the layer closure) so its
    // resolved `enforce` flag and allowlist contents can be logged
    // right next to "api listening" (P1-2) — an operator staring at an
    // unexpected 421 after a config change (or a reverse-proxy upgrade
    // that starts forwarding its own hostname) can read the effective
    // posture straight from the boot log instead of re-deriving it
    // from `[api] allowed_hosts` by hand.
    let host_allowlist =
        bind_addr.map(|addr| Arc::new(crate::host_guard::HostAllowlist::new(addr, allowed_hosts)));
    let app = match &host_allowlist {
        Some(allowlist) => {
            let origin_hosts = allowlist.clone();
            app.layer(axum::middleware::from_fn(
                move |mut req: axum::extract::Request, next: axum::middleware::Next| {
                    let origin_hosts = origin_hosts.clone();
                    async move {
                        req.extensions_mut().insert(origin_hosts);
                        next.run(req).await
                    }
                },
            ))
            .layer(axum::middleware::from_fn_with_state(
                allowlist.clone(),
                crate::host_guard::require_allowed_host,
            ))
        }
        None => app,
    };
    let actual = bind_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| "<unknown>".to_string());
    match &host_allowlist {
        Some(allowlist) => {
            info!(
                addr = %actual,
                host_guard_enforced = allowlist.is_enforced(),
                host_guard_allowlist = %allowlist.describe().join(", "),
                "api listening",
            );
        }
        None => {
            info!(addr = %actual, "api listening");
        }
    }
    tokio::spawn(async move {
        let workers = services.start(worker_read);
        // Each request carries `ConnectInfo<SocketAddr>`, so the governors and
        // the auth tier see the real peer address for per-IP limits and the
        // loopback exemption (v1 `client_ip`).
        http::serve(listener, app, services.http_limits(), async move {
            // RecvError → caller dropped the sender, also a shutdown
            // signal. Either way, we exit the accept loop and let
            // in-flight handlers complete.
            let _ = shutdown_rx.await;
        })
        .await;
        services.shutdown_blocking().await;
        if let Some(workers) = workers {
            workers.shutdown().await;
        }
    })
}

/// Convenience: bind + serve in one call. Returns the actually-bound
/// socket address (resolves `:0` to a kernel-assigned port) and the
/// join handle of the background task.
///
/// `compat` is optional. When provided, the Scala-compatible surface is
/// mounted at bare paths (e.g. `/info`) alongside the operator dashboard
/// at `/api/v1/*`. The two surfaces share the same listener but use
/// distinct state and DTOs.
///
/// `submit` is optional. When `Some`, the submission routes
/// (`POST /api/v1/mempool/{submit,check}`, `POST /transactions[/bytes]
/// [/check[Bytes]]`, `POST /blocks`, plus
/// `GET /api/v1/mempool/transactions/{tx_id}`) are mounted. `None`
/// keeps the API read-only — in production the node always passes
/// `Some(_)` (matching Scala's unconditional route registration); the
/// option stays for test fixtures that drive the read-side router
/// without a submit bridge.
///
/// `shutdown_rx` triggers axum's graceful drain. See [`serve_on`] for
/// the contract.
#[allow(clippy::too_many_arguments)]
pub async fn serve(
    read: Arc<dyn NodeReadState>,
    compat: Option<Arc<dyn NodeChainQuery>>,
    submit: Option<Arc<dyn NodeSubmit>>,
    indexer: Option<Arc<dyn IndexerQuery>>,
    network: NetworkPrefix,
    utxo_reads_supported: bool,
    addr: SocketAddr,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let (actual, listener) = bind(addr).await?;
    let handle = serve_on(
        read,
        compat,
        submit,
        indexer,
        network,
        utxo_reads_supported,
        listener,
        shutdown_rx,
    );
    Ok((actual, handle))
}

/// Handler mounted in place of the seven live `/utxo/*` Scala-compat
/// handlers whenever the node's state backend does not retain UTXO
/// box bytes. Returns `503 Service Unavailable` with a JSON body
/// describing the limitation. Mounted by
/// [`router_with_mempool_and_security`] when
/// `ServerCtx::utxo_reads_supported = false`.
///
/// The body shape is `[derived]` — locally authored to be
/// operator-actionable. No Scala oracle pin exists for the
/// `/utxo/*` envelope under `stateType=Digest` yet; a later phase
/// can tighten this against a captured Scala response.
async fn utxo_lookup_unsupported_in_digest_mode() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": 503,
            "reason": "Lookup is not supported for stateType=digest",
            "detail": "/utxo/* routes require the UTXO box store; the node's state backend retains only authenticated digests"
        })),
    )
        .into_response()
}

/// `GET /utxo/getSnapshotsInfo` — Scala `UtxoApiRoute.getSnapshotsInfo`
/// serves the locally-stored UTXO snapshot set. This build's serve side
/// caches at most one snapshot (rebuilt at each 52,224-block boundary,
/// in-memory only — empty at boot and on digest backends); the same
/// view answers the P2P `SnapshotsInfo` message, so REST and wire can
/// never disagree — the property Scala gets by reading one SnapshotsDb
/// from both paths. Value-identical to Scala's envelope
/// (`{"availableManifests": {height: manifestHex}}`).
async fn scala_utxo_snapshots_info_handler(
    State(chain): State<Arc<dyn NodeChainQuery>>,
) -> Json<serde_json::Value> {
    let manifests: serde_json::Map<String, serde_json::Value> = chain
        .snapshots_info()
        .into_iter()
        .map(|(h, id)| (h.to_string(), serde_json::Value::String(id)))
        .collect();
    Json(serde_json::json!({ "availableManifests": manifests }))
}

/// Build the Scala-compat `/utxo/*` subtree, typed to match the
/// surrounding Scala-compat router's state. When the state backend
/// retains UTXO box bytes (Mode 1), mount the seven live handlers.
/// When it does not (Mode 5 digest backend), mount the same
/// path+method shapes with the 503 handler, which takes no state and
/// so sits in the same `Router<Arc<dyn NodeChainQuery>>` shape and
/// merges cleanly into the parent without rebinding state.
fn scala_utxo_subtree(utxo_reads_supported: bool) -> Router<Arc<dyn NodeChainQuery>> {
    if utxo_reads_supported {
        Router::new()
            .route("/utxo/genesis", get(scala_utxo_genesis_handler))
            .route("/utxo/byId/{box_id}", get(scala_utxo_box_by_id_handler))
            .route(
                "/utxo/byIdBinary/{box_id}",
                get(scala_utxo_box_bytes_by_id_handler),
            )
            .route(
                "/utxo/withPool/byId/{box_id}",
                get(scala_utxo_with_pool_box_by_id_handler),
            )
            .route(
                "/utxo/withPool/byIdBinary/{box_id}",
                get(scala_utxo_with_pool_box_bytes_by_id_handler),
            )
            .route(
                "/utxo/withPool/byIds",
                post(scala_utxo_with_pool_boxes_by_ids_handler),
            )
            .route(
                "/utxo/getSnapshotsInfo",
                get(scala_utxo_snapshots_info_handler),
            )
    } else {
        // Mount the SAME seven path+method shapes the live router
        // mounts, but with the 503 handler. This keeps Scala-compat
        // behavior intact for the surface that doesn't exist under
        // the digest backend — unknown paths still get axum's
        // default 404 and wrong methods get 405, instead of being
        // swallowed by an over-broad wildcard.
        Router::new()
            .route("/utxo/genesis", get(utxo_lookup_unsupported_in_digest_mode))
            .route(
                "/utxo/byId/{box_id}",
                get(utxo_lookup_unsupported_in_digest_mode),
            )
            .route(
                "/utxo/byIdBinary/{box_id}",
                get(utxo_lookup_unsupported_in_digest_mode),
            )
            .route(
                "/utxo/withPool/byId/{box_id}",
                get(utxo_lookup_unsupported_in_digest_mode),
            )
            .route(
                "/utxo/withPool/byIdBinary/{box_id}",
                get(utxo_lookup_unsupported_in_digest_mode),
            )
            .route(
                "/utxo/withPool/byIds",
                post(utxo_lookup_unsupported_in_digest_mode),
            )
            // getSnapshotsInfo needs no box store, but the digest arm
            // keeps the whole /utxo surface on one posture. Known Scala
            // oracle (derivable from source): digest state is not a
            // UtxoSetSnapshotPersistence, so Scala 404s here — the
            // blanket 503 is the pre-existing documented divergence.
            .route(
                "/utxo/getSnapshotsInfo",
                get(utxo_lookup_unsupported_in_digest_mode),
            )
    }
}

/// Build the merged operator + Scala-compat router.
///
/// Exposed (`pub`) so integration tests can exercise the routing layout
/// without binding a TCP listener. Production code goes through
/// [`serve_on_with_mempool`] and reaches
/// the router via [`router_with_mempool`]; this entry point installs
/// [`NoopMempoolView`] for tests that don't care about the P5 overlay.
///
/// `/utxo/*` routes mount in their Mode 1 (UTXO backend) shape; callers
/// that need the Mode 5 digest-backend 503 shape construct a
/// [`ServerCtx`] directly and call [`router_with_mempool`] or
/// [`router_with_mempool_and_security`] with
/// `utxo_reads_supported: false`. Production goes through those
/// ServerCtx-direct paths via `ergo-node`'s boot dispatch, which
/// derives the field from the resolved `state_type`.
pub fn router(
    read: Arc<dyn NodeReadState>,
    compat: Option<Arc<dyn NodeChainQuery>>,
    submit: Option<Arc<dyn NodeSubmit>>,
    indexer: Option<Arc<dyn IndexerQuery>>,
    network: NetworkPrefix,
) -> Router {
    let ctx = ServerCtx {
        read,
        compat,
        submit,
        wallet_chain: None,
        indexer,
        mempool: Arc::new(NoopMempoolView::new()),
        network,
        chain_params: None,
        mining: None,
        private_queue: None,
        emission: None,
        emission_scripts: None,
        utxo_reads_supported: true,
        local_reverse_proxy: false,
        services: Arc::new(crate::ApiServices::new()),
        script_config: Default::default(),
        block_batch: Default::default(),
    };
    router_with_mempool_and_security(ctx, None, None)
}

/// Variant of [`router`] that installs a snapshot-backed
/// [`MempoolView`] in [`BlockchainState`]. Production code calls this
/// (via [`serve_on_with_mempool`]); tests that need to drive the
/// unconfirmed overlay (balance, unspent boxes) call this directly with
/// a fixture view.
///
/// Test-only entry point — calls the security-aware builder with
/// `security = None`. Production uses [`router_with_mempool_and_security`]
/// directly.
pub fn router_with_mempool(ctx: ServerCtx, admin: Option<Arc<dyn NodeAdmin>>) -> Router {
    router_with_mempool_and_security(ctx, admin, None)
}

fn make_http_span(request: &Request) -> tracing::Span {
    static HTTP_REQ_SEQ: AtomicU64 = AtomicU64::new(0);
    let req_id = HTTP_REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or("<unmatched>");
    tracing::info_span!(
        "http",
        req_id,
        method = %request.method(),
        path,
    )
}

fn log_http_response_failure(class: ServerErrorsFailureClass, latency: std::time::Duration) {
    let latency_ms = latency.as_millis() as u64;
    let status = match class {
        ServerErrorsFailureClass::StatusCode(code) => Some(code),
        _ => None,
    };
    let classification = class.to_string();
    if status == Some(StatusCode::SERVICE_UNAVAILABLE) {
        tracing::debug!(
            event = "api_response_failure",
            subsystem = "api",
            component = "http_server",
            operation = "serve_response",
            status = status.map(|code| code.as_u16()).unwrap_or_default(),
            status_available = status.is_some(),
            classification,
            latency_ms,
            "API response unavailable",
        );
    } else {
        tracing::error!(
            event = "api_response_failure",
            subsystem = "api",
            component = "http_server",
            operation = "serve_response",
            status = status.map(|code| code.as_u16()).unwrap_or_default(),
            status_available = status.is_some(),
            classification,
            latency_ms,
            "API response failed",
        );
    }
}

/// Full-featured router builder: mempool overlay + explicit
/// `Option<Arc<ApiSecurity>>` gate. When `security` is `Some`, the retired
/// `/wallet/*` subtree and both `/node/shutdown` aliases are wrapped
/// with [`crate::auth::require_api_key`] **before** they merge into the
/// public router — public routes (`/info`, `/blocks/*`, `/peers/*`,
/// `/transactions*`, `/utils/*`) stay unauthenticated. There is no
/// convenience wrapper that hides the security parameter; callers
/// must pass an explicit `Option` so the auth decision is local to
/// every call site rather than a default fallthrough.
pub fn router_with_mempool_and_security(
    ctx: ServerCtx,
    admin: Option<Arc<dyn NodeAdmin>>,
    security: Option<Arc<crate::auth::ApiSecurity>>,
) -> Router {
    router_with_mempool_and_security_and_inventory(ctx, admin, security).0
}

pub fn router_with_mempool_and_wallet_moved(
    ctx: ServerCtx,
    admin: Option<Arc<dyn NodeAdmin>>,
    security: Option<Arc<crate::auth::ApiSecurity>>,
    wallet_moved: Option<&str>,
) -> Router {
    router_with_mempool_and_security_and_inventory_and_wallet_moved(
        ctx,
        admin,
        security,
        wallet_moved,
    )
    .0
}

pub fn router_with_mempool_and_security_and_inventory(
    ctx: ServerCtx,
    admin: Option<Arc<dyn NodeAdmin>>,
    security: Option<Arc<crate::auth::ApiSecurity>>,
) -> (Router, ApiRouteInventory) {
    router_with_mempool_and_security_and_inventory_and_wallet_moved(ctx, admin, security, None)
}

fn router_with_mempool_and_security_and_inventory_and_wallet_moved(
    ctx: ServerCtx,
    admin: Option<Arc<dyn NodeAdmin>>,
    security: Option<Arc<crate::auth::ApiSecurity>>,
    wallet_moved: Option<&str>,
) -> (Router, ApiRouteInventory) {
    let mut inventory = ApiRouteInventory::default();
    let ServerCtx {
        read,
        compat,
        submit,
        wallet_chain,
        indexer,
        mempool,
        network,
        chain_params,
        mining,
        private_queue,
        emission,
        emission_scripts,
        utxo_reads_supported,
        local_reverse_proxy,
        services,
        script_config,
        block_batch,
    } = ctx;
    let resource_limits = services.resource_limits.clone();
    let mining = mining.map(crate::mining::bounded_mining_handle);
    // Native `/api/v1/*` product-API route group inputs (chain/* + transactions/*
    // reads). Cloned up front because the compat / submit handles are moved into
    // the Scala-compat match further down; the v1 group mounts unconditionally
    // and gates inside each handler on the honest `*_unavailable` / `*_disabled`
    // reason.
    let v1_read = read.clone();
    let v1_chain = compat.clone();
    let v1_indexer = indexer.clone();
    // Per-height emission schedule for the `stats/*` supply series.
    let v1_emission = emission.clone();
    let v1_submit = submit.clone();
    let v1_wallet_chain = wallet_chain.clone();
    let v1_mempool = mempool.clone();
    // Same up-front-clone rationale for the `script/*` group: `compat` is
    // moved into the Scala-compat `match` further down, so the chain reader for
    // `simulate`/`explain` box lookups (and the tip-height reader) are captured
    // here before that move.
    let v1_script_read = read.clone();
    let v1_script_chain = compat.clone();
    // Operator/control group inputs (`node/*`, `network/*`, `mining/*`,
    // `voting/*`). Cloned up front because `admin` / `mining` are moved into
    // the Scala-compat mounts further down; the group mounts unconditionally
    // and gates inside each handler on the honest `*_unavailable` reason.
    let operator_governor = admin.as_ref().and_then(|control| control.api_governor());
    let compat_governor = admin
        .as_ref()
        .and_then(|control| control.compat_api_governor());
    let v1_op_read = read.clone();
    let v1_op_chain = compat.clone();
    let v1_op_admin = admin.clone();
    let v1_op_mining = mining.clone();
    let allow_legacy_mining = security
        .as_ref()
        .is_some_and(|s| s.allow_unauthenticated_legacy_mining());
    let operator: Router = Router::new()
        .route("/", get(index))
        .route("/index.html", get(index))
        .route("/tokens.css", get(tokens_css))
        .route("/components.css", get(components_css))
        .route("/dashboard.css", get(dashboard_css))
        .route("/fonts/jetbrains-mono.woff2", get(jetbrains_mono_woff2))
        .route("/fonts/inter-variable.woff2", get(inter_variable_woff2))
        .route("/js/app.js", get(|| async { js(JS_APP) }))
        .route(
            "/js/activity.js",
            get(|| async { js(crate::web::JS_ACTIVITY) }),
        )
        .route(
            "/js/activity-model.js",
            get(|| async { js(crate::web::JS_ACTIVITY_MODEL) }),
        )
        .route("/js/api-client.js", get(|| async { js(JS_API_CLIENT) }))
        .route("/js/auth.js", get(|| async { js(JS_AUTH) }))
        .route(
            "/js/capabilities.js",
            get(|| async { js(crate::web::JS_CAPABILITIES) }),
        )
        .route("/js/format.js", get(|| async { js(JS_FORMAT) }))
        .route("/js/fee-stats.js", get(|| async { js(JS_FEE_STATS) }))
        .route("/js/router.js", get(|| async { js(JS_ROUTER) }))
        .route("/js/settings.js", get(|| async { js(JS_SETTINGS) }))
        .route("/js/table.js", get(|| async { js(JS_TABLE) }))
        .route("/js/sparkline.js", get(|| async { js(JS_SPARKLINE) }))
        .route("/js/chart.js", get(|| async { js(JS_CHART) }))
        .route("/js/overview.js", get(|| async { js(JS_OVERVIEW) }))
        .route(
            "/js/chain-activity.js",
            get(|| async { js(JS_CHAIN_ACTIVITY) }),
        )
        .route(
            "/js/node-guidance.js",
            get(|| async { js(JS_NODE_GUIDANCE) }),
        )
        .route("/js/sync-rings.js", get(|| async { js(JS_SYNC_RINGS) }))
        .route("/js/storage-rent.js", get(|| async { js(JS_STORAGE_RENT) }))
        .route(
            "/js/workspace-search.js",
            get(|| async { js(JS_WORKSPACE_SEARCH) }),
        )
        .route("/js/explorer.js", get(|| async { js(JS_EXPLORER) }))
        .route("/js/token-meta.js", get(|| async { js(JS_TOKEN_META) }))
        .route(
            "/js/transaction-source.js",
            get(|| async { js(crate::web::JS_TRANSACTION_SOURCE) }),
        )
        .route("/js/peers.js", get(|| async { js(JS_PEERS) }))
        .route("/js/mempool.js", get(|| async { js(JS_MEMPOOL) }))
        .route("/js/voting.js", get(|| async { js(JS_VOTING) }))
        .route("/js/moved-wallet.js", get(|| async { js(JS_MOVED_WALLET) }))
        .route("/js/miners.js", get(|| async { js(JS_MINERS) }))
        .route("/js/mining.js", get(|| async { js(JS_MINING) }))
        .route("/js/mining-work.js", get(|| async { js(JS_MINING_WORK) }))
        .route(
            "/js/mining-inspector.js",
            get(|| async { js(JS_MINING_INSPECTOR) }),
        )
        .route(
            "/js/mining-policy.js",
            get(|| async { js(JS_MINING_POLICY) }),
        )
        .route(
            "/js/mining-reward.js",
            get(|| async { js(JS_MINING_REWARD) }),
        )
        .route("/js/ws-client.js", get(|| async { js(JS_WS_CLIENT) }))
        .route("/swagger", get(swagger))
        .route("/swagger/native", get(swagger_native))
        .route("/swagger/v1", get(swagger_v1))
        .route(
            "/api-docs/openapi.yaml",
            get(move || openapi_yaml(allow_legacy_mining)),
        )
        .route(
            "/api-docs/openapi-scala.yaml",
            get(move || openapi_scala_yaml(allow_legacy_mining)),
        )
        .route("/api-docs/openapi-rust.yaml", get(openapi_rust_yaml))
        .route("/api-docs/openapi-rust.json", get(openapi_rust_json))
        .route("/api-docs/openapi-native.yaml", get(openapi_native_yaml))
        .route("/api-docs/openapi-native.json", get(openapi_native_json))
        .route("/api-docs/openapi-v1.yaml", get(openapi_v1_yaml_handler))
        .route("/api-docs/openapi-v1.json", get(openapi_v1_json))
        .route("/metrics", get(metrics_handler))
        .with_state(read.clone());
    let operator = route_registry::merge_family_router(
        operator,
        &mut inventory,
        rust_api::legacy_router(read.clone()),
    );

    let operator = route_registry::merge_family_router(
        operator,
        &mut inventory,
        rust_api::activity_router(read.clone(), security.clone()),
    );

    let operator = route_registry::merge_family_router(
        operator,
        &mut inventory,
        scala_api::admin_router(admin.clone(), security.clone()),
    );
    let operator = route_registry::merge_family_router(
        operator,
        &mut inventory,
        rust_api::admin_router(admin.clone(), security.clone()),
    );

    let compat_limits = compat_limits::CompatLimits {
        governor: compat_governor.unwrap_or_else(|| {
            crate::v1::Governor::new(
                crate::operator_control::ApiLimits::default().compat_governor_config(false),
            )
            .expect("the default compat budget is valid")
        }),
        reads: services.compat_reads.clone(),
        security: security.clone(),
        header_tip: {
            let read = read.clone();
            Arc::new(move || read.tip().best_header.height)
        },
    };
    let operator = if let Some(indexer) = indexer.clone() {
        let state = BlockchainState {
            read: read.clone(),
            indexer,
            network,
            chain: compat.clone(),
            mempool: mempool.clone(),
            chain_params: chain_params.clone(),
            resource_limits: resource_limits.clone(),
        };
        let operator = route_registry::merge_family_router(
            operator,
            &mut inventory,
            compat_limits.apply(scala_api::indexer_router(state.clone())),
        );
        route_registry::merge_family_router(
            operator,
            &mut inventory,
            compat_limits.apply(rust_api::indexer_router(state)),
        )
    } else {
        operator
    };

    let operator = route_registry::merge_family_router(
        operator,
        &mut inventory,
        scala_api::auxiliary_router(
            network,
            mining,
            emission,
            emission_scripts,
            security.clone(),
            services.compute.clone(),
            &compat_limits,
        ),
    );

    let assembled = match compat {
        Some(chain) => {
            let scala =
                compat_limits.apply(scala_api::compat_read_router(chain, utxo_reads_supported));
            let scala = match submit {
                Some(submit) => scala.merge(scala_api::compat_write_router(
                    submit,
                    security.clone(),
                    &compat_limits,
                )),
                None => scala,
            };
            route_registry::merge_family_router(operator, &mut inventory, scala)
        }
        None => operator,
    };
    let assembled = route_registry::merge_family_router(
        assembled,
        &mut inventory,
        rust_api::conditional_chain_router(v1_chain.clone(), network),
    );

    let assembled = route_registry::merge_family_router(
        assembled,
        &mut inventory,
        scala_api::wallet_router(security.clone(), wallet_moved),
    );
    // The v1 T1 (operator) auth config — the same api-key gate the wallet
    // surface uses, reused for the `webhooks/*` management routes below.
    // Captured before `security` is consumed by the native wallet mount.
    let v1_auth = crate::v1::auth::V1AuthConfig::new(security.clone())
        .with_local_reverse_proxy(local_reverse_proxy)
        .into_shared();
    let assembled = route_registry::merge_family_router(
        assembled,
        &mut inventory,
        rust_api::wallet_router(security, wallet_moved),
    );

    // Native `/api/v1/*` product API — the `chain/*` + `transactions/*` reads
    // group, the first consumer of the shared v1 primitives (error envelope,
    // cursor page builder, rate/cost governor). All routes are T0 (public),
    // fronted by the per-IP governor at route-class `HeavyRead`. The shared
    // governor is one per node, so later route groups reuse the same per-IP
    // budget.
    let v1_mempool_depth = services.mempool_depth.clone();
    let v1_realtime = services
        .realtime
        .bus
        .is_enabled()
        .then(|| services.realtime.clone());
    let v1_webhooks_state = crate::v1::WebhooksState {
        handle: services.webhooks.clone(),
        network,
    };
    let v1_blocking = services.reads.clone();
    let v1_state = crate::v1::V1State {
        blocking: v1_blocking.clone(),
        read: v1_read,
        chain: v1_chain,
        indexer: v1_indexer,
        submit: v1_submit,
        wallet_chain: v1_wallet_chain.clone(),
        // Keyless build stays honest-unavailable (route_unavailable) until the
        // extracted keyless TxBuilder core is wired in ergo-node.
        tx_builder: None,
        mempool: v1_mempool,
        mempool_depth: v1_mempool_depth,
        emission: v1_emission,
        realtime: v1_realtime,
        resource_limits: resource_limits.clone(),
        network,
    };
    let v1_governor = operator_governor.unwrap_or_else(|| {
        crate::v1::governor::Governor::new(crate::v1::governor::GovernorConfig {
            local_reverse_proxy,
            ..Default::default()
        })
        .expect("GovernorConfig is valid")
    });
    // The `script/*` playground shares the one per-node governor (bounded
    // at the `Compute` class — the load-bearing anti-DoS control) and the
    // one v1 auth config (so `[api.script] require_api_key` can flip the group
    // to T1). Clone both before they move into the reads router / webhooks
    // router below. The Scala oracle for `script/diff` is unconfigured here, so
    // `diff` answers `oracle_unavailable` until a transport is wired.
    let script_state = crate::v1::script::ScriptState {
        read: v1_script_read,
        chain: v1_script_chain,
        network,
        oracle: None,
        config: script_config,
        compute: services.compute.clone(),
    };
    let tx_check_state = crate::v1::tx_check::TxCheckState {
        node: services.tx_check(),
        compute: services.compute.clone(),
        limits: script_state.config.clone(),
    };
    // Operator/control group (`node/*`, `network/*`, `mining/*`, `voting/*`).
    // Mixed tiers over one `OperatorState`: T0 reads share the same
    // per-node governor (`CheapRead`); T1/T2 controls ride the v1 api-key gate
    // (`require_tier`), T2 (config-mutate) additionally loopback-preferred.
    // `node/shutdown` is NOT on this router's T2 gate — it stays on the frozen
    // compat admin mount (see the T2 note in `operator_router`).
    let v1_operator_state = crate::v1::OperatorState {
        blocking: v1_blocking,
        read: v1_op_read,
        chain: v1_op_chain,
        admin: v1_op_admin,
        mining: v1_op_mining,
        private_queue,
        network,
    };
    // `POST /api/v1/batch` — a bounded read-only multiplexer over
    // the SAME `chain/*`/`boxes/*`/`tokens/*`/`addresses/*`/`mempool/*`/
    // `transactions/*`(reads)/`stats/*`/`diagnostics`/`light/*`/`protocols/*`
    // handlers just mounted above, dispatched in-process (never HTTP-to-
    // itself) through a second, restricted router built from the same
    // `V1State` + the same shared per-node governor.
    let assembled = route_registry::merge_family_router(
        assembled,
        &mut inventory,
        rust_api::product_router(rust_api::ProductRouterState {
            script: script_state,
            tx_check: tx_check_state,
            api: v1_state,
            wallet_chain: v1_wallet_chain,
            operator: v1_operator_state,
            webhooks: v1_webhooks_state,
            governor: v1_governor,
            auth: v1_auth,
            wallet_moved: wallet_moved.map(str::to_string),
        }),
    );

    // INFO spans retain request correlation on failure events without
    // adding per-request INFO lines. Matched route templates are code-defined
    // and contain neither query strings nor user-supplied path values.
    // Unmatched requests use a fixed label.
    let router = assembled
        .fallback(unknown_endpoint)
        .layer(from_fn(body_limit::limit_body))
        .layer(from_fn(
            move |mut req: axum::extract::Request, next: axum::middleware::Next| {
                // An extension installed further out (an embedder wrapping
                // this router) takes precedence over the context value.
                if req
                    .extensions()
                    .get::<crate::batch_ids::BlockBatchLimits>()
                    .is_none()
                {
                    req.extensions_mut().insert(block_batch);
                }
                next.run(req)
            },
        ))
        .layer(from_fn(
            move |mut req: axum::extract::Request, next: axum::middleware::Next| {
                if req
                    .extensions()
                    .get::<crate::resource_limits::ApiResourceLimits>()
                    .is_none()
                {
                    req.extensions_mut()
                        .insert(crate::resource_limits::snapshot(&resource_limits));
                }
                next.run(req)
            },
        ))
        .layer(from_fn(delivery::deliver))
        .layer(from_fn(spa_security_headers))
        .layer(from_fn(answer_panic))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(make_http_span)
                // 503 is this API's expected-unavailability reply (e.g. the
                // tip-change gap on /mining/candidate, polled at 2 Hz by miners)
                // — operational, not a fault. Everything else keeps the
                // tower-http default ERROR. The closure cannot see the request
                // path (tower-http classify gives only the failure class), so
                // the demotion is status-scoped; the entered request span still
                // attaches req_id/method/path to the event either way.
                .on_failure(
                    |class: ServerErrorsFailureClass,
                     latency: std::time::Duration,
                     _span: &tracing::Span| {
                        log_http_response_failure(class, latency);
                    },
                ),
        );
    (router, inventory)
}

/// Answer `500` when a handler panics, where the client would otherwise see its
/// connection closed. The panic message goes to the log only.
async fn answer_panic(req: Request, next: Next) -> Response {
    use futures_util::FutureExt;
    let v1 = req.uri().path().starts_with("/api/v1/");
    let answered = std::panic::AssertUnwindSafe(next.run(req))
        .catch_unwind()
        .await;
    let panic = match answered {
        Ok(response) => return response,
        Err(panic) => panic,
    };
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied())
        .unwrap_or("no message");
    tracing::error!(message, "API handler panicked");
    if v1 {
        return crate::v1::v1_error(
            crate::v1::Reason::InternalError,
            "the request could not be completed",
            "an internal error occurred",
        );
    }
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({
            "error": 500,
            "reason": "internal-error",
            "detail": "an internal error occurred"
        })),
    )
        .into_response()
}

/// A path no route serves. The JSON body lets a caller tell an endpoint this
/// node does not have from one that answered "not found" for a value. The
/// reference node answers this case with 400 and the same detail
/// (`ApiRejectionHandler.scala:35`); the status here stays 404.
async fn unknown_endpoint() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": 404,
            "reason": "not-found",
            "detail": "The requested resource/endpoint could not be found."
        })),
    )
        .into_response()
}

/// Public `410 wallet_moved` routes for the retired `/wallet/ui*` paths: the
/// wallet UI is served by `ergo-walletd`. Kept as their own router merged
/// before the gated `/wallet/*` router so the static routes win over its
/// `/wallet/*rest` catch-all (otherwise these would ask for an API key).
fn wallet_ui_router(wallet_moved: Option<&str>) -> Router {
    let address: Option<Arc<str>> = wallet_moved.map(Arc::from);
    let moved = move || {
        let address = address.clone();
        async move { crate::wallet::wallet_moved_response(address.as_deref()) }
    };
    Router::new()
        .route("/wallet/ui", get(moved.clone()))
        .route("/wallet/ui/index.html", get(moved.clone()))
        .route("/wallet/ui/wallet.js", get(moved))
}

/// How long a browser may keep one of the dashboard's files.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StaticFile {
    /// The page. It holds what the operator typed, the API key included, so no
    /// copy of it is kept. `no-store` is a bfcache mitigation, not a hard
    /// guarantee: some browsers keep snapshots regardless.
    Document,
    /// Scripts and stylesheets, the same for every reader. A browser keeps them
    /// and asks before each use whether they changed (`delivery`), so an
    /// updated node never runs with the old ones.
    Code,
    /// Fonts never change under their name; the handler marks them immutable.
    Font,
}

/// Response headers of the dashboard's own files. The fonts are self-hosted
/// (see `web.rs`), so `default-src 'self'` does not block them.
fn apply_strict_static_headers(headers: &mut HeaderMap, file: StaticFile) {
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'",
        ),
    );
    match file {
        StaticFile::Document => {
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, no-cache, must-revalidate"),
            );
            headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
        }
        StaticFile::Code => {
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        }
        StaticFile::Font => {}
    }
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

/// The dashboard and its files carry strict headers. Scoped by path so the
/// `/swagger*` pages (which load Swagger-UI from a CDN), `/api/*` and `/metrics`
/// are unaffected.
async fn spa_security_headers(req: Request, next: Next) -> Response {
    let file = match req.uri().path() {
        "/" | "/index.html" => Some(StaticFile::Document),
        path if path.starts_with("/fonts/") => Some(StaticFile::Font),
        path if delivery::is_code_asset(path) => Some(StaticFile::Code),
        _ => None,
    };
    let mut resp = next.run(req).await;
    if let Some(file) = file {
        apply_strict_static_headers(resp.headers_mut(), file);
    }
    resp
}

#[cfg(test)]
mod logging_tests {
    use std::io;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::body::Body;
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    #[derive(Clone)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for SharedWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedBuf {
        type Writer = SharedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            SharedWriter(self.0.clone())
        }
    }

    #[test]
    fn api_failure_log_is_structured_correlated_and_secret_free() {
        let writer = SharedBuf(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_target(false)
            .with_current_span(true)
            .with_writer(writer.clone())
            .finish();
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/mempool/submit/wallet-seed?api_key=query-secret")
            .header("api_key", "header-secret")
            .body(Body::from("wallet-seed-and-full-transaction-payload"))
            .unwrap();

        tracing::subscriber::with_default(subscriber, || {
            let span = make_http_span(&request);
            let _entered = span.enter();
            log_http_response_failure(
                ServerErrorsFailureClass::StatusCode(StatusCode::INTERNAL_SERVER_ERROR),
                Duration::from_millis(17),
            );
        });

        let output = String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();
        assert!(!output.contains("query-secret"));
        assert!(!output.contains("header-secret"));
        assert!(!output.contains("wallet-seed"));
        assert!(!output.contains("full-transaction-payload"));

        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["fields"]["event"], "api_response_failure");
        assert_eq!(event["fields"]["subsystem"], "api");
        assert_eq!(event["fields"]["component"], "http_server");
        assert_eq!(event["fields"]["status"], 500);
        assert_eq!(event["fields"]["latency_ms"], 17);
        assert_eq!(event["span"]["method"], "POST");
        assert_eq!(event["span"]["path"], "<unmatched>");
        assert!(event["span"]["req_id"].is_number());
    }
}
