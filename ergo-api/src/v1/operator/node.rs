//! `node/*` handlers and the node's log page. Reads take
//! [`NodeReadState`](crate::traits::NodeReadState), the lock-free snapshot;
//! `shutdown`, `config` and `credentials` go through
//! [`NodeAdmin`](crate::traits::NodeAdmin).

use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::OperatorState;
use crate::operator_control::ProbeReport;
use crate::types::{
    ApiActivityPage, ApiFullBlockRef, ApiHeaderRef, ApiHealth, ApiHost, ApiIdentity, ApiInfo,
    ApiStatus,
};
use crate::v1::error::{v1_error, Reason, V1Error};
use crate::v1::routes::diagnostics::{chain_position, ChainPosition};
use crate::v1::routes::dto::Collection;
use crate::v1::routes::extract::V1Query;

/// What this node is: software, network, mode and features.
#[derive(Serialize, ToSchema)]
pub(crate) struct NodeInfo {
    #[serde(flatten)]
    info: ApiInfo,
    #[serde(flatten)]
    identity: ApiIdentity,
    /// The block version in force.
    activated_protocol_version: u8,
}

/// `GET /api/v1/node/info` — public.
#[utoipa::path(
    get, path = "/api/v1/node/info", tag = "node",
    responses((status = 200, description = "Software version, network, mode, features and start time", body = NodeInfo)),
)]
pub(crate) async fn info(State(s): State<OperatorState>) -> Response {
    let read = s.read.pinned().unwrap_or(s.read);
    Json(NodeInfo {
        info: read.info(),
        identity: read.identity(),
        activated_protocol_version: read.votes().block_version,
    })
    .into_response()
}

/// Where this node is on the chain, and how it gets on.
#[derive(Serialize, ToSchema)]
pub(crate) struct NodeSync {
    #[serde(flatten)]
    status: ApiStatus,
    best_header: ApiHeaderRef,
    best_full_block: ApiFullBlockRef,
    headers_chain_synced: bool,
    download_window: u32,
    pending_blocks: u32,
    recovery_done: bool,
    /// This node's height against its peers'.
    chain_position: ChainPosition,
}

/// `GET /api/v1/node/sync` — public.
#[utoipa::path(
    get, path = "/api/v1/node/sync", tag = "node",
    responses((status = 200, description = "Sync state, best header and best full block, download progress, block-apply and storage errors, position against the peers", body = NodeSync)),
)]
pub(crate) async fn sync(State(s): State<OperatorState>) -> Response {
    let read = s.read.pinned().unwrap_or(s.read);
    let tip = read.tip();
    let sync = read.sync();
    Json(NodeSync {
        status: read.status(),
        best_header: tip.best_header,
        best_full_block: tip.best_full_block,
        headers_chain_synced: sync.headers_chain_synced,
        download_window: sync.download_window,
        pending_blocks: sync.pending_blocks,
        recovery_done: sync.recovery_done,
        chain_position: chain_position(read.as_ref()),
    })
    .into_response()
}

/// `GET /api/v1/node/host` — public.
#[utoipa::path(
    get, path = "/api/v1/node/host", tag = "node",
    responses((status = 200, description = "Host info", body = ApiHost)),
)]
pub(crate) async fn host(State(s): State<OperatorState>) -> Response {
    Json(s.read.host()).into_response()
}

/// `GET /api/v1/node/config` — authenticated allowlisted effective settings.
#[utoipa::path(get, path = "/api/v1/node/config", tag = "node",
    responses((status = 200, description = "Redacted boot and live operational settings"),
        (status = 503, description = "Control bridge unavailable", body = V1Error)),
    security(("ApiKeyAuth" = [])))]
pub(crate) async fn config_get(State(s): State<OperatorState>) -> Response {
    match s.admin().and_then(|admin| {
        admin.effective_config().ok_or_else(|| {
            Box::new(v1_error(
                Reason::RouteUnavailable,
                "effective config is unavailable",
                "this node does not expose an operator configuration bridge",
            ))
        })
    }) {
        Ok(config) => ([(header::CACHE_CONTROL, "no-store")], Json(config)).into_response(),
        Err(error) => *error,
    }
}

/// `PATCH /api/v1/node/config` — validate all members before applying any.
#[utoipa::path(patch, path = "/api/v1/node/config", tag = "node",
    request_body = crate::operator_control::RuntimeConfigPatch,
    responses((status = 200, description = "Updated live operational settings"),
        (status = 400, description = "Invalid or restart-only setting", body = V1Error),
        (status = 409, description = "Revision conflict", body = V1Error)),
    security(("ApiKeyAuth" = [])))]
pub(crate) async fn config_patch(
    State(s): State<OperatorState>,
    body: axum::body::Bytes,
) -> Response {
    let admin = match s.admin() {
        Ok(admin) => admin,
        Err(error) => return *error,
    };
    let patch = match serde_json::from_slice(&body) {
        Ok(patch) => patch,
        Err(error) => {
            return v1_error(
                Reason::NotHotReloadable,
                "invalid runtime config patch",
                format!("only api_limits/readiness are reloadable: {error}"),
            )
        }
    };
    match admin.apply_config_patch(patch) {
        Ok(config) => ([(header::CACHE_CONTROL, "no-store")], Json(config)).into_response(),
        Err(error) => super::control_error(error),
    }
}

/// Whether the node can serve, with what the answer rests on.
#[derive(Serialize, ToSchema)]
pub(crate) struct NodeReadiness {
    #[serde(flatten)]
    probe: ProbeReport,
    /// The runtime has started; false only during boot and after shutdown.
    started: bool,
    /// How block progress looks. It stays `ok` while the node syncs, when
    /// `ready` is still false.
    health: ApiHealth,
}

fn probes(s: &OperatorState) -> Result<crate::operator_control::NodeProbes, Box<Response>> {
    s.read.probes().ok_or_else(|| {
        Box::new(v1_error(
            Reason::RouteUnavailable,
            "runtime probes are unavailable",
            "use a node with a runtime heartbeat bridge",
        ))
    })
}

fn probe_status(ready: bool) -> StatusCode {
    if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

#[utoipa::path(get, path = "/api/v1/node/liveness", tag = "node",
    responses((status = 200, description = "Runtime heartbeat fresh", body = ProbeReport),
        (status = 503, description = "Runtime stopped or heartbeat stale", body = ProbeReport)))]
pub(crate) async fn liveness(State(s): State<OperatorState>) -> Response {
    match probes(&s) {
        Ok(probes) => (probe_status(probes.liveness.ready), Json(probes.liveness)).into_response(),
        Err(error) => *error,
    }
}

#[utoipa::path(get, path = "/api/v1/node/readiness", tag = "node",
    responses((status = 200, description = "Started, synced and fresh", body = NodeReadiness),
        (status = 503, description = "Still starting or syncing, stale, or a dependency check failed: `reasons` says which", body = NodeReadiness)))]
pub(crate) async fn readiness(State(s): State<OperatorState>) -> Response {
    match probes(&s) {
        Ok(probes) => (
            probe_status(probes.readiness.ready),
            Json(NodeReadiness {
                probe: probes.readiness,
                started: probes.startup.ready,
                health: s.read.health(),
            }),
        )
            .into_response(),
        Err(error) => *error,
    }
}

/// The answer to an accepted shutdown.
#[derive(Serialize, ToSchema)]
pub(crate) struct ShutdownAccepted {
    status: &'static str,
}

/// `POST /api/v1/node/shutdown` — admin.
#[utoipa::path(
    post, path = "/api/v1/node/shutdown", tag = "node",
    responses(
        (status = 202, description = "Shutdown accepted; the node drains and stops", body = ShutdownAccepted),
        (status = 401, description = "Missing or invalid api_key", body = V1Error),
        (status = 503, description = "Control bridge unavailable", body = V1Error),
    ),
    security(("ApiKeyAuth" = [])),
)]
pub(crate) async fn shutdown(State(s): State<OperatorState>) -> Response {
    match s.admin() {
        Ok(admin) => {
            admin.request_shutdown();
            let accepted = ShutdownAccepted {
                status: "shutdown_requested",
            };
            (StatusCode::ACCEPTED, Json(accepted)).into_response()
        }
        Err(error) => *error,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActivityQuery {
    session: Option<String>,
    #[serde(default)]
    since: u64,
    limit: Option<usize>,
}

/// `GET /api/v1/diagnostics/activity` — operator: the log of this session.
#[utoipa::path(
    get, path = "/api/v1/diagnostics/activity", tag = "diagnostics",
    params(
        ("session" = Option<String>, Query, description = "`session_id` of the previous page; required with a nonzero `since`"),
        ("since" = Option<u64>, Query, description = "Only records with a greater sequence number (decimal); default 0"),
        ("limit" = Option<usize>, Query, minimum = 1, maximum = 500, description = "Records per page, 1..500; default 256"),
    ),
    responses(
        (status = 200, description = "Log records of this session, oldest first. Continue at `next_seq` while `has_more`; `gap`, `reset` and `dropped_total` say what is missing. Not the log files", body = ApiActivityPage),
        (status = 400, description = "Invalid session, sequence number or limit", body = V1Error),
        (status = 401, description = "Missing or invalid api_key", body = V1Error),
        (status = 503, description = "Capture unavailable or busy", body = V1Error),
    ),
    security(("ApiKeyAuth" = [])),
)]
pub(crate) async fn activity(
    State(s): State<OperatorState>,
    V1Query(query): V1Query<ActivityQuery>,
) -> Response {
    let limit = query.limit.unwrap_or(256);
    let session_ok = match query.session.as_deref() {
        Some(session) => !session.is_empty() && session.len() <= 128,
        None => query.since == 0,
    };
    if !(1..=500).contains(&limit) || !session_ok {
        return v1_error(
            Reason::InvalidParams,
            "invalid activity page",
            "use a session with since, and a limit from 1 to 500",
        );
    }
    match s
        .read
        .activity(query.session.as_deref(), query.since, limit)
    {
        Some(page) => ([(header::CACHE_CONTROL, "no-store")], Json(page)).into_response(),
        None => v1_error(
            Reason::StateUnavailable,
            "the log capture cannot answer right now",
            "retry shortly",
        ),
    }
}

#[derive(Serialize, ToSchema)]
pub(crate) struct CredentialCheck {
    authenticated: bool,
}

/// Check the supplied key without returning an id, scopes or key material.
#[utoipa::path(get, path = "/api/v1/node/credentials/self", tag = "node",
    responses((status = 200, description = "Active API key of any scope", body = CredentialCheck),
        (status = 401, description = "Missing, invalid, revoked or unconfigured key", body = V1Error),
        (status = 429, description = "Too many wrong keys", body = V1Error)),
    security(("ApiKeyAuth" = [])))]
pub(crate) async fn credential_self() -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(CredentialCheck {
            authenticated: true,
        }),
    )
        .into_response()
}

#[utoipa::path(get, path = "/api/v1/node/credentials", tag = "node",
    responses((status = 200, description = "Named credential scopes and revocation flags; no hashes", body = Collection<crate::auth::CredentialInfo>)),
    security(("ApiKeyAuth" = [])))]
pub(crate) async fn credentials(State(s): State<OperatorState>) -> Response {
    let admin = match s.admin() {
        Ok(admin) => admin,
        Err(error) => return *error,
    };
    match admin.credentials() {
        Some(keys) => (
            [(header::CACHE_CONTROL, "no-store")],
            Json(Collection::single_page(keys)),
        )
            .into_response(),
        None => v1_error(
            Reason::RouteUnavailable,
            "credential control unavailable",
            "configure API security on this node",
        ),
    }
}

#[utoipa::path(delete, path = "/api/v1/node/credentials/{id}", tag = "node",
    params(("id" = String, Path, description = "Named credential id; master key is not revocable through this endpoint")),
    responses((status = 204, description = "Credential revoked durably"),
        (status = 404, description = "Unknown credential id", body = V1Error),
        (status = 503, description = "Ledger could not be persisted", body = V1Error)),
    security(("ApiKeyAuth" = [])))]
pub(crate) async fn revoke_credential(
    State(s): State<OperatorState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let admin = match s.admin() {
        Ok(admin) => admin,
        Err(error) => return *error,
    };
    let admin = admin.clone();
    match tokio::task::spawn_blocking(move || admin.revoke_credential(&id)).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(error)) => super::control_error(error),
        Err(error) => v1_error(
            Reason::InternalError,
            "credential revoke failed",
            error.to_string(),
        ),
    }
}
