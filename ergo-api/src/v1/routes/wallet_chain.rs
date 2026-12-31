use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, FromRequest, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ergo_wallet_protocol::chain as wire;
use serde::Deserialize;
use utoipa::ToSchema;

use super::extract::{V1Json, V1Query};
use crate::traits::{WalletChain, WalletChainError};
use crate::v1::auth::{require_tier, Tier, V1AuthConfig};
use crate::v1::error::{v1_error, Reason, V1Error};
use crate::v1::governor::{governor_mw, Governor, RouteClass};
use crate::v1::query_names::known_names_only;

#[path = "wallet_chain_spending_schema.rs"]
mod spending_schema;
pub use spending_schema::*;

pub const DEFAULT_BLOCKS_SINCE_LIMIT: u32 = 100;
pub const MAX_BLOCKS_SINCE_LIMIT: u32 = 1024;
pub const MAX_BLOCKS_PER_RESPONSE: u32 = MAX_BLOCKS_SINCE_LIMIT;
pub const MAX_BLOCKS_PER_REQUEST: u32 = MAX_BLOCKS_PER_RESPONSE;
/// How long the spending-context `POST` body may take to arrive once the
/// request holds the single spending-context permit.
const SPENDING_REQUEST_READ_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Clone)]
pub struct WalletChainState {
    pub chain: Option<Arc<dyn WalletChain>>,
    spending_admission: Arc<tokio::sync::Semaphore>,
}

impl Default for WalletChainState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl WalletChainState {
    pub fn new(chain: Option<Arc<dyn WalletChain>>) -> Self {
        Self {
            chain,
            spending_admission: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }

    pub fn with_chain(chain: Arc<dyn WalletChain>) -> Self {
        Self::new(Some(chain))
    }

    fn chain(&self) -> Result<&Arc<dyn WalletChain>, Box<Response>> {
        self.chain.as_ref().ok_or_else(|| {
            Box::new(v1_error(
                Reason::RouteUnavailable,
                "the wallet chain API is not wired on this node",
                "configure a committed chain adapter before using this endpoint",
            ))
        })
    }
}

pub type V1ChainState = WalletChainState;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlocksSinceQuery {
    height: Option<u32>,
    id: Option<String>,
    limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxQuery {
    tip: Option<String>,
    height: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct SubmitBody {
    #[serde(alias = "bytes", alias = "transactionBytes", alias = "txBytes")]
    transaction: Option<String>,
    #[serde(
        rename = "snapshotId",
        alias = "snapshot_id",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    snapshot_id: Option<String>,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainTip {
    pub height: u32,
    pub header_id: String,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainHeader {
    pub height: u32,
    pub header_id: String,
    pub parent_id: String,
    pub timestamp_unix_ms: u64,
    /// The canonical serialized header, PoW solution included, as lowercase
    /// hex. `blake2b256(headerBytes)` is `headerId`, and the decoded header
    /// carries `height`, `parentId` and `timestampUnixMs`.
    pub header_bytes: String,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainReemissionInput {
    pub token_id: String,
    pub amount: String,
    pub box_ids: Option<Vec<String>>,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainSnapshot {
    pub tip: WalletChainTip,
    pub headers: Vec<WalletChainHeader>,
    pub active_parameters: serde_json::Value,
    pub reemission_inputs: Vec<WalletChainReemissionInput>,
    pub snapshot_id: String,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainAsset {
    pub token_id: String,
    pub amount: String,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainBox {
    pub box_id: String,
    pub bytes: String,
    pub value: String,
    pub assets: Vec<WalletChainAsset>,
    pub creation_tx_id: String,
    pub creation_output_index: u16,
    pub creation_height: u32,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainInput {
    pub box_id: String,
    pub index: u16,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainOutput {
    pub box_id: String,
    pub index: u16,
    pub bytes: String,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainTransaction {
    pub tx_id: String,
    pub inputs: Vec<WalletChainInput>,
    pub outputs: Vec<WalletChainOutput>,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainBlock {
    pub block_id: String,
    pub height: u32,
    pub parent_id: String,
    /// The canonical serialized header, PoW solution included, as lowercase
    /// hex. `blake2b256(headerBytes)` is `blockId`, and the decoded header
    /// carries `height` and `parentId`. Transactions are wallet-relevant parts
    /// and are not bound to the header's transactions root.
    pub header_bytes: String,
    pub transactions: Vec<WalletChainTransaction>,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainCursor {
    pub height: u32,
    pub header_id: String,
}

#[derive(Debug, ToSchema)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum WalletChainBlocksSinceResponse {
    Forward {
        tip: WalletChainTip,
        blocks: Vec<WalletChainBlock>,
    },
    Ancestor {
        tip: WalletChainTip,
        ancestor: WalletChainCursor,
    },
    Pruned {
        tip: WalletChainTip,
        #[schema(rename = "minimumHeight")]
        minimum_height: u32,
    },
}

#[derive(Debug, ToSchema)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum WalletChainPrunedBlocksSinceResponse {
    Pruned {
        tip: WalletChainTip,
        #[schema(rename = "minimumHeight")]
        minimum_height: u32,
    },
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainBoxLookupResponse {
    pub tip: WalletChainTip,
    #[serde(rename = "box")]
    pub box_info: WalletChainBox,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainSubmitRequest {
    pub transaction: String,
    pub snapshot_id: Option<String>,
}

#[derive(Debug, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum WalletChainSubmitReason {
    Duplicate,
    Invalid,
    Fee,
}

#[derive(Debug, ToSchema)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum WalletChainSubmitResponse {
    Accepted {
        tip: WalletChainTip,
        #[schema(rename = "txId")]
        tx_id: String,
    },
    Duplicate {
        tip: WalletChainTip,
        #[schema(rename = "txId")]
        tx_id: String,
    },
    Rejected {
        tip: WalletChainTip,
        reason: WalletChainSubmitReason,
        detail: Option<String>,
    },
}

#[derive(ToSchema)]
#[serde(untagged)]
pub enum WalletChainSubmitBadRequest {
    Error(V1Error),
    Rejected(WalletChainSubmitResponse),
}

fn invalid_params(message: impl Into<String>, detail: impl Into<String>) -> Response {
    v1_error(Reason::InvalidParams, message, detail)
}

fn invalid_hex(field: &str) -> Response {
    v1_error(
        Reason::InvalidHex,
        format!("{field} must be a 64-character lowercase hex string"),
        "supply an unprefixed lowercase hexadecimal identifier",
    )
}

fn invalid_box_id() -> Response {
    v1_error(
        Reason::InvalidBoxId,
        "box id must be a 64-character lowercase hex string",
        "supply an unprefixed lowercase hexadecimal box id",
    )
}

fn validate_id(value: &str, field: &str) -> Result<(), Box<Response>> {
    wire::validate_id32(value, field).map_err(|_| Box::new(invalid_hex(field)))
}

/// Cursor *identity* — the semantic half of the cursor contract that
/// [`wire::validate_id32`] cannot see, because a cursor id is a well-formed
/// 64-hex string on every wire that is semantically wrong.
///
/// Height `0` is the genesis sentinel: the only header id the chain can have
/// there is the all-zero [`wire::GENESIS_CURSOR_ID`]. Any positive height
/// must name the real committed header, so the all-zero id is meaningless
/// there. Both mismatches are client bugs, so they are answered with the
/// `invalid_params` 400 envelope here — before `WalletChain` is called — rather
/// than being reported by the adapter as a chain failure (a 500).
fn validate_cursor_identity(height: u32, id: &str) -> Result<(), Box<Response>> {
    let is_genesis_id = id == wire::GENESIS_CURSOR_ID;
    if height == 0 {
        if is_genesis_id {
            return Ok(());
        }
        return Err(Box::new(invalid_params(
            "height 0 requires the genesis cursor id",
            format!(
                "supply the all-zero genesis cursor id {}, or the real height with its header id",
                wire::GENESIS_CURSOR_ID
            ),
        )));
    }
    if is_genesis_id {
        return Err(Box::new(invalid_params(
            "a positive cursor height requires a non-zero header id",
            "supply the committed header id at this height, or height=0 with the all-zero genesis cursor id",
        )));
    }
    Ok(())
}

fn validate_box_id(value: &str) -> Result<(), Box<Response>> {
    wire::validate_id32(value, "box_id").map_err(|_| Box::new(invalid_box_id()))
}

async fn run_chain<T, F>(chain: Arc<dyn WalletChain>, operation: F) -> Result<T, WalletChainError>
where
    T: Send + 'static,
    F: FnOnce(&dyn WalletChain) -> Result<T, WalletChainError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || operation(chain.as_ref()))
        .await
        .map_err(|error| WalletChainError::Internal(format!("wallet chain task failed: {error}")))?
}

fn map_chain_error(error: WalletChainError) -> Response {
    match error {
        WalletChainError::Unsupported => v1_error(
            Reason::RouteUnavailable,
            "the wallet chain operation is not supported by this node",
            "configure a committed chain adapter before using this endpoint",
        ),
        WalletChainError::Overloaded(detail) => {
            v1_error(Reason::Overloaded, "the node is overloaded", detail)
        }
        WalletChainError::NotReady(detail) => {
            v1_error(Reason::NodeNotReady, "the node is not ready yet", detail)
        }
        WalletChainError::SpendingContextOverBudget(detail) => v1_error(
            Reason::SpendingContextOverBudget,
            "the spending context does not fit its wire budget",
            detail,
        ),
        WalletChainError::ShuttingDown(detail) => {
            v1_error(Reason::ShuttingDown, "the node is shutting down", detail)
        }
        WalletChainError::Timeout(detail) => v1_error(
            Reason::Timeout,
            "the node did not complete transaction admission in time",
            detail,
        ),
        WalletChainError::StaleTip { expected, actual } => v1_error(
            Reason::StaleTip,
            "the committed chain tip changed; retry from the new tip",
            format!(
                "expected height {} / {}, actual height {} / {}",
                expected.height, expected.header_id, actual.height, actual.header_id
            ),
        ),
        WalletChainError::StaleTipId {
            expected_header_id,
            actual,
        } => v1_error(
            Reason::StaleTip,
            "the committed chain tip changed; retry from the new tip",
            format!(
                "expected id {expected_header_id}, actual height {} / {}",
                actual.height, actual.header_id
            ),
        ),
        WalletChainError::HistoryPruned { minimum_height } => v1_error(
            Reason::HistoryPruned,
            "the requested chain history is no longer retained",
            format!("minimum available height: {minimum_height}"),
        ),
        WalletChainError::UnknownBlock(detail) => v1_error(
            Reason::UnknownBlock,
            "this node has never seen that block",
            detail,
        ),
        WalletChainError::BoxNotFound => v1_error(
            Reason::BoxNotFound,
            "the requested box is not in the committed UTXO set",
            "the box may be spent or unknown to this node",
        ),
        WalletChainError::Invalid(detail) => v1_error(
            Reason::InvalidParams,
            "the chain request is invalid",
            detail,
        ),
        WalletChainError::Failure(detail) | WalletChainError::Internal(detail) => v1_error(
            Reason::InternalError,
            "the wallet chain operation failed",
            detail,
        ),
    }
}

fn render_blocks_since(response: wire::BlocksSinceResponse) -> Response {
    match response {
        wire::BlocksSinceResponse::Pruned(_) => (StatusCode::GONE, Json(response)).into_response(),
        wire::BlocksSinceResponse::Forward(_) | wire::BlocksSinceResponse::Ancestor(_) => {
            Json(response).into_response()
        }
    }
}

fn render_submit(response: wire::SubmitResponse) -> Response {
    match response {
        wire::SubmitResponse::Accepted { .. } | wire::SubmitResponse::Duplicate { .. } => {
            Json(response).into_response()
        }
        wire::SubmitResponse::Rejected { .. } => {
            (StatusCode::BAD_REQUEST, Json(response)).into_response()
        }
    }
}

#[utoipa::path(
    get, path = "/api/v1/wallet-sync/tip", tag = "wallet-sync", operation_id = "wallet_chain_tip",
    responses(
        (status = 200, description = "Committed full-block tip", body = WalletChainTip),
        (status = 503, description = "Wallet chain adapter unavailable", body = V1Error),
        (status = 500, description = "Wallet chain adapter failure", body = V1Error),
    ),
    security(("ApiKeyAuth" = [])),
)]
pub(crate) async fn tip(State(state): State<WalletChainState>) -> Response {
    let chain = match state.chain() {
        Ok(chain) => chain.clone(),
        Err(response) => return *response,
    };
    match run_chain(chain, |chain| chain.committed_tip()).await {
        Ok(response) => Json(response).into_response(),
        Err(error) => map_chain_error(error),
    }
}

#[utoipa::path(
    get, path = "/api/v1/wallet-sync/snapshot", tag = "wallet-sync", operation_id = "wallet_chain_snapshot",
    responses(
        (status = 200, description = "Committed signing snapshot", body = WalletChainSnapshot),
        (status = 503, description = "Wallet chain adapter unavailable, or no block applied yet (reason node_not_ready)", body = V1Error),
        (status = 500, description = "Wallet chain adapter failure", body = V1Error),
    ),
    security(("ApiKeyAuth" = [])),
)]
pub(crate) async fn snapshot(State(state): State<WalletChainState>) -> Response {
    let chain = match state.chain() {
        Ok(chain) => chain.clone(),
        Err(response) => return *response,
    };
    match run_chain(chain, |chain| chain.chain_snapshot()).await {
        Ok(response) => Json(response).into_response(),
        Err(error) => map_chain_error(error),
    }
}

#[utoipa::path(
    get, path = "/api/v1/wallet-sync/boxes/{id}", tag = "wallet-sync", operation_id = "wallet_chain_box_lookup",
    params(("id" = String, Path, description = "64-character lowercase hex box id")),
    params(
        ("tip" = String, Query, description = "64-character lowercase hex committed tip id"),
        ("height" = Option<u32>, Query, description = "Height of that tip, named in a `stale_tip` answer"),
    ),
    responses(
        (status = 200, description = "Committed box", body = WalletChainBoxLookupResponse),
        (status = 400, description = "Malformed box id or missing tip", body = V1Error),
        (status = 404, description = "Box is not unspent", body = V1Error),
        (status = 409, description = "Committed tip changed", body = V1Error),
        (status = 503, description = "Wallet chain adapter unavailable", body = V1Error),
        (status = 500, description = "Wallet chain adapter failure", body = V1Error),
    ),
    security(("ApiKeyAuth" = [])),
)]
pub(crate) async fn box_lookup(
    State(state): State<WalletChainState>,
    Path(id): Path<String>,
    V1Query(query): V1Query<BoxQuery>,
) -> Response {
    if let Err(response) = validate_box_id(&id) {
        return *response;
    }
    let Some(tip) = query.tip else {
        return invalid_params(
            "tip is required",
            "supply the committed tip as a lowercase 64-hex query id",
        );
    };
    if let Err(response) = validate_id(&tip, "tip") {
        return *response;
    }
    let chain = match state.chain() {
        Ok(chain) => chain.clone(),
        Err(response) => return *response,
    };
    let request = wire::BoxLookupRequest {
        box_id: id,
        tip: Some(tip),
        height: query.height,
    };
    match run_chain(chain, move |chain| chain.lookup_box(request)).await {
        Ok(response) => Json(response).into_response(),
        Err(error) => map_chain_error(error),
    }
}

#[utoipa::path(
    get, path = "/api/v1/wallet-sync/blocks-since", tag = "wallet-sync", operation_id = "wallet_chain_blocks_since",
    params(
        ("height" = u32, Query, description = "Committed cursor height (0 is the genesis cursor)"),
        ("id" = String, Query, description = "64-character lowercase hex cursor header id (all-zero exactly at height 0)"),
        ("limit" = Option<u32>, Query, minimum = 1, maximum = 1024,
            description = "Maximum blocks to return (default 100, cap 1024)"),
    ),
    responses(
        (status = 200, description = "Forward or ancestor result", body = WalletChainBlocksSinceResponse),
        (status = 400, description = "Malformed cursor, cursor/height identity mismatch, or invalid limit", body = V1Error),
        (status = 404, description = "This node has never seen the cursor's block (unknown_block): go on from an earlier one", body = V1Error),
        (status = 409, description = "Committed tip changed", body = V1Error),
        (status = 410, description = "Requested history is pruned", body = WalletChainPrunedBlocksSinceResponse),
        (status = 503, description = "Wallet chain adapter unavailable", body = V1Error),
        (status = 500, description = "Wallet chain adapter failure", body = V1Error),
    ),
    security(("ApiKeyAuth" = [])),
)]
pub(crate) async fn blocks_since(
    State(state): State<WalletChainState>,
    V1Query(query): V1Query<BlocksSinceQuery>,
) -> Response {
    let Some(height) = query.height else {
        return invalid_params("height is required", "supply the cursor height");
    };
    let Some(id) = query.id else {
        return invalid_params("id is required", "supply the cursor header id");
    };
    if let Err(response) = validate_id(&id, "id") {
        return *response;
    }
    if let Err(response) = validate_cursor_identity(height, &id) {
        return *response;
    }
    let limit = match query.limit {
        None => DEFAULT_BLOCKS_SINCE_LIMIT,
        Some(0) => {
            return invalid_params("limit must be greater than zero", "supply a positive limit")
        }
        Some(limit) => limit.min(MAX_BLOCKS_PER_RESPONSE),
    };
    let chain = match state.chain() {
        Ok(chain) => chain.clone(),
        Err(response) => return *response,
    };
    let tip_chain = chain.clone();
    let request = wire::BlocksSinceRequest { height, id, limit };
    match run_chain(chain, move |chain| chain.blocks_since(request)).await {
        Ok(response) => render_blocks_since(response),
        Err(WalletChainError::HistoryPruned { minimum_height }) => {
            match run_chain(tip_chain, |chain| chain.committed_tip()).await {
                Ok(tip) => render_blocks_since(wire::BlocksSinceResponse::Pruned(
                    wire::PrunedBlocksSince {
                        tip,
                        minimum_height,
                    },
                )),
                Err(error) => map_chain_error(error),
            }
        }
        Err(error) => map_chain_error(error),
    }
}

#[utoipa::path(
    post, path = "/api/v1/wallet-sync/transactions", tag = "wallet-sync", operation_id = "wallet_chain_submit",
    request_body = WalletChainSubmitRequest,
    responses(
        (status = 200, description = "Accepted or duplicate transaction", body = WalletChainSubmitResponse),
        (status = 400, description = "Malformed request (V1Error) or typed transaction rejection", body = WalletChainSubmitBadRequest),
        (status = 409, description = "Snapshot tip changed", body = V1Error),
        (status = 503, description = "Wallet chain adapter unavailable", body = V1Error),
        (status = 504, description = "Node transaction admission timed out", body = V1Error),
        (status = 500, description = "Wallet chain adapter failure", body = V1Error),
    ),
    security(("ApiKeyAuth" = [])),
)]
pub(crate) async fn submit(
    State(state): State<WalletChainState>,
    V1Json(body): V1Json<SubmitBody>,
) -> Response {
    let Some(transaction) = body.transaction else {
        return invalid_params(
            "transaction is required",
            "supply lowercase hexadecimal bytes",
        );
    };
    if transaction.is_empty() {
        return v1_error(
            Reason::InvalidHex,
            "transaction bytes must be non-empty lowercase hex",
            "supply an even-length lowercase hexadecimal string",
        );
    }
    if let Err(error) = wire::validate_hex_bytes(&transaction, "transaction") {
        return v1_error(
            Reason::InvalidHex,
            "transaction bytes must be lowercase hexadecimal",
            error,
        );
    }
    if let Some(snapshot_id) = body.snapshot_id.as_deref() {
        if let Err(error) = wire::validate_snapshot_id(snapshot_id) {
            return invalid_params("snapshotId is invalid", error);
        }
    }
    let chain = match state.chain() {
        Ok(chain) => chain.clone(),
        Err(response) => return *response,
    };
    let request = wire::SubmitRequest {
        transaction,
        snapshot_id: body.snapshot_id,
    };
    match run_chain(chain, move |chain| chain.submit_transaction(request)).await {
        Ok(response) => render_submit(response),
        Err(error) => map_chain_error(error),
    }
}

pub fn wallet_chain_router(
    state: WalletChainState,
    governor: Arc<Governor>,
    auth: Arc<V1AuthConfig>,
) -> Router {
    let reads: Router<WalletChainState> = known_names_only(
        Router::new()
            .route("/api/v1/wallet-sync/tip", get(tip))
            .route("/api/v1/wallet-sync/snapshot", get(snapshot))
            .route(
                "/api/v1/wallet-sync/spending-context",
                get(spending_context)
                    .post(spending_context_for)
                    .layer(DefaultBodyLimit::max(
                        wire::MAX_SPENDING_CONTEXT_REQUEST_BYTES,
                    )),
            )
            .route("/api/v1/wallet-sync/boxes/{id}", get(box_lookup))
            .route("/api/v1/wallet-sync/blocks-since", get(blocks_since))
            .route("/api/v1/wallet-sync/wallet-blocks/{height}", get(block_at)),
    )
    .route_layer(axum::middleware::from_fn_with_state(
        governor.state(RouteClass::HeavyRead),
        governor_mw,
    ));
    let writes: Router<WalletChainState> = known_names_only(
        Router::new()
            .route("/api/v1/wallet-sync/transactions", post(submit))
            .route("/api/v1/wallet-sync/admission", post(admit_transaction)),
    )
    .route_layer(axum::middleware::from_fn_with_state(
        governor.state(RouteClass::Compute),
        governor_mw,
    ));
    reads
        .merge(writes)
        .route_layer(axum::middleware::from_fn_with_state(
            auth.state(Tier::Operator),
            require_tier,
        ))
        .with_state(state)
}

/// The owned signing view includes private input reservations and therefore
/// shares the chain router's operator authentication and heavy-read budget.
/// A context over the 8 MiB budget is refused with reason
/// `spending_context_over_budget`; the `POST` form may then list the part of
/// the pool that concerns the caller.
#[utoipa::path(
    get, path = "/api/v1/wallet-sync/spending-context", tag = "wallet-sync", operation_id = "wallet_spending_context",
    responses(
        (status = 200, description = "Versioned owned signing and complete mempool context, bounded to 8 MiB", body = WalletSpendingContext),
        (status = 503, description = "Context unavailable: over the 8 MiB budget (reason spending_context_over_budget), another spending-context request in progress (reason overloaded), or no block applied yet (reason node_not_ready)", body = V1Error),
        (status = 500, description = "Chain adapter failure", body = V1Error),
    ),
    security(("ApiKeyAuth" = [])),
)]
pub(crate) async fn spending_context(State(state): State<WalletChainState>) -> Response {
    let (chain, permit) = match spending_admission(&state) {
        Ok(admitted) => admitted,
        Err(response) => return *response,
    };
    serve_spending_context(chain, permit, |chain| chain.spending_context()).await
}

/// The same context, naming what the caller tracks. When the whole pool fits
/// the wire budget it is listed and the response matches the `GET` form.
/// Otherwise the pool transactions that spend a named box, create a named box
/// or an output to a named tree, or spend an output of such a transaction are
/// listed, and `mempoolComplete` is `false`. Every transaction spending a box
/// in `relevantBoxIds`, or a pool output to a tree in `relevantTrees`, is
/// listed with its relevant parents in the pool, or the context is
/// unavailable. The others, including every match of the scan fields, follow
/// in pool priority order: connected pool transactions relevant to the
/// request are listed as a whole group, or left out together when the group
/// does not fit. The body is limited to 4 MiB and must arrive within 10
/// seconds.
#[utoipa::path(
    post, path = "/api/v1/wallet-sync/spending-context", tag = "wallet-sync", operation_id = "wallet_spending_context_for",
    request_body = WalletSpendingContextRequest,
    responses(
        (status = 200, description = "Versioned owned signing context with the whole pool, or the relevant part of a pool over the 8 MiB budget", body = WalletSpendingContext),
        (status = 400, description = "Invalid request", body = V1Error),
        (status = 408, description = "The request body did not arrive within 10 seconds (reason idle_timeout)", body = V1Error),
        (status = 503, description = "Context unavailable: the pool spends of the named boxes and trees do not fit (reason spending_context_over_budget), another spending-context request in progress (reason overloaded), or no block applied yet (reason node_not_ready)", body = V1Error),
        (status = 500, description = "Chain adapter failure", body = V1Error),
    ),
    security(("ApiKeyAuth" = [])),
)]
pub(crate) async fn spending_context_for(
    State(state): State<WalletChainState>,
    request: axum::extract::Request,
) -> Response {
    // Admission comes before the body is read, so concurrent requests do not
    // each hold a body of up to 4 MiB while waiting to be refused. The read
    // has a deadline, so a body that stops arriving releases the permit.
    let (chain, permit) = match spending_admission(&state) {
        Ok(admitted) => admitted,
        Err(response) => return *response,
    };
    let read = V1Json::<wire::SpendingContextRequest>::from_request(request, &());
    let request = match tokio::time::timeout(SPENDING_REQUEST_READ_DEADLINE, read).await {
        Ok(Ok(V1Json(request))) => request,
        Ok(Err(response)) => return response,
        Err(_) => {
            return v1_error(
                Reason::IdleTimeout,
                "the spending context request body did not arrive in time",
                format!(
                    "the body must arrive within {} seconds",
                    SPENDING_REQUEST_READ_DEADLINE.as_secs()
                ),
            )
        }
    };
    if let Err(error) = request.validate() {
        return invalid_params("spending context request is invalid", error);
    }
    serve_spending_context(chain, permit, move |chain| {
        chain.spending_context_for(request)
    })
    .await
}

/// The chain and the single spending-context permit, or the response that
/// refuses the request.
fn spending_admission(
    state: &WalletChainState,
) -> Result<(Arc<dyn WalletChain>, tokio::sync::OwnedSemaphorePermit), Box<Response>> {
    let chain = state.chain()?.clone();
    let permit = state
        .spending_admission
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            Box::new(map_chain_error(WalletChainError::Overloaded(
                "another spending-context request is in progress".into(),
            )))
        })?;
    Ok((chain, permit))
}

async fn serve_spending_context<F>(
    chain: Arc<dyn WalletChain>,
    permit: tokio::sync::OwnedSemaphorePermit,
    capture: F,
) -> Response
where
    F: FnOnce(&dyn WalletChain) -> Result<wire::SpendingContext, WalletChainError> + Send + 'static,
{
    // Keep admission inside the blocking work and then attached to the bytes.
    // A disconnected caller cannot release it while capture still runs, and a
    // slow receiver cannot accumulate another full-pool allocation on this node.
    match tokio::task::spawn_blocking(move || {
        let response = capture(chain.as_ref())?;
        let mut buffer = BoundedContextBuffer(Vec::new());
        serde_json::to_writer(&mut buffer, &response).map_err(|_| {
            WalletChainError::SpendingContextOverBudget(
                "spending context exceeds its wire budget".into(),
            )
        })?;
        Ok::<_, WalletChainError>(AdmittedContextBytes {
            bytes: buffer.0,
            _permit: permit,
        })
    })
    .await
    {
        Ok(Ok(bytes)) => (
            [
                (axum::http::header::CACHE_CONTROL, "no-store"),
                (axum::http::header::CONTENT_TYPE, "application/json"),
            ],
            axum::body::Bytes::from_owner(bytes),
        )
            .into_response(),
        Ok(Err(error)) => map_chain_error(error),
        Err(_) => map_chain_error(WalletChainError::Internal(
            "spending context worker failed".into(),
        )),
    }
}

struct BoundedContextBuffer(Vec<u8>);
impl std::io::Write for BoundedContextBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.0.len().saturating_add(bytes.len()) > wire::MAX_SPENDING_CONTEXT_BYTES {
            return Err(std::io::Error::other("spending context exceeds byte cap"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct AdmittedContextBytes {
    bytes: Vec<u8>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
impl AsRef<[u8]> for AdmittedContextBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlockAtQuery {
    tip: String,
    tip_height: u32,
}

#[utoipa::path(
    get, path = "/api/v1/wallet-sync/wallet-blocks/{height}", tag = "wallet-sync", operation_id = "wallet_chain_block_at",
    params(("height" = u32, Path, description = "Committed block height"),
        ("tip" = String, Query, description = "Expected committed header id"),
        ("tipHeight" = u32, Query, description = "Expected committed tip height")),
    responses(
        (status = 200, description = "Block anchored to the expected committed tip", body = WalletChainBlockAtResponse),
        (status = 400, description = "Invalid request", body = V1Error),
        (status = 409, description = "Committed tip changed", body = V1Error),
        (status = 410, description = "Requested history pruned", body = WalletChainPrunedBlocksSinceResponse),
        (status = 503, description = "Chain adapter unavailable", body = V1Error),
    ),
    security(("ApiKeyAuth" = [])),
)]
pub(crate) async fn block_at(
    State(state): State<WalletChainState>,
    Path(height): Path<u32>,
    V1Query(query): V1Query<BlockAtQuery>,
) -> Response {
    if height == 0 || height > query.tip_height {
        return invalid_params(
            "block height is outside the committed range",
            "supply height 1..=tipHeight",
        );
    }
    if let Err(response) = validate_id(&query.tip, "tip") {
        return *response;
    }
    let chain = match state.chain() {
        Ok(chain) => chain.clone(),
        Err(response) => return *response,
    };
    let tip = wire::ChainTip {
        height: query.tip_height,
        header_id: query.tip,
    };
    let tip_chain = chain.clone();
    match run_chain(chain, move |chain| chain.block_at(height, tip)).await {
        Ok(response) => Json(response).into_response(),
        Err(WalletChainError::HistoryPruned { minimum_height }) => {
            match run_chain(tip_chain, |chain| chain.committed_tip()).await {
                Ok(tip) => render_blocks_since(wire::BlocksSinceResponse::Pruned(
                    wire::PrunedBlocksSince {
                        tip,
                        minimum_height,
                    },
                )),
                Err(error) => map_chain_error(error),
            }
        }
        Err(error) => map_chain_error(error),
    }
}

#[utoipa::path(
    post, path = "/api/v1/wallet-sync/admission", tag = "wallet-sync", operation_id = "wallet_chain_admission",
    request_body = WalletChainSubmitRequest,
    responses(
        (status = 200, description = "Exact node admission outcome with structured rejection reason", body = WalletChainAdmissionResponse),
        (status = 400, description = "Invalid request", body = V1Error),
        (status = 409, description = "Committed tip changed", body = V1Error),
        (status = 503, description = "Node unavailable or overloaded", body = V1Error),
        (status = 504, description = "Admission timed out", body = V1Error),
    ),
    security(("ApiKeyAuth" = [])),
)]
pub(crate) async fn admit_transaction(
    State(state): State<WalletChainState>,
    V1Json(request): V1Json<wire::SubmitRequest>,
) -> Response {
    if request.transaction.is_empty() {
        return v1_error(
            Reason::InvalidHex,
            "transaction bytes must be non-empty lowercase hex",
            "supply an even-length lowercase hexadecimal string",
        );
    }
    if let Err(error) = wire::validate_hex_bytes(&request.transaction, "transaction") {
        return v1_error(
            Reason::InvalidHex,
            "transaction bytes must be lowercase hexadecimal",
            error,
        );
    }
    if let Some(snapshot_id) = request.snapshot_id.as_deref() {
        if let Err(error) = wire::validate_snapshot_id(snapshot_id) {
            return invalid_params("snapshotId is invalid", error);
        }
    }
    let chain = match state.chain() {
        Ok(chain) => chain.clone(),
        Err(response) => return *response,
    };
    match run_chain(chain, move |chain| chain.admit_transaction(request)).await {
        Ok(response) => Json(response).into_response(),
        Err(error) => map_chain_error(error),
    }
}
