//! `/blockchain/*` surface — the Scala-compat extra-index router.
//!
//! Wire shape:
//! - `/blockchain/indexedHeight` → `200 {indexedHeight, fullHeight,
//!   status, haltReason?}`. Always 200 regardless of indexer status —
//!   the response body conveys the status so operators can poll this
//!   endpoint to observe sync progress without hitting a 503. Bypasses
//!   the status gate.
//! - `/blockchain/box/{byId,byIndex}/...` and
//!   `/blockchain/transaction/{byId,byIndex}/...` are gated. When the
//!   indexer is `Syncing` or `Halted`, the gate short-circuits before
//!   the handler runs and emits the pinned error envelope.
//! - On a hit, the box / tx handler renders the canonical wire shape
//!   from the persisted `IndexedErgoBox` / `IndexedErgoTransaction`
//!   record plus address / numConfirmations / blockId / timestamp
//!   enrichment per the openapi schema.
//!
//! Status / halt encoding on the wire:
//! - `status ∈ {"syncing", "caughtUp", "halted"}` (camelCase per Scala).
//! - `haltReason` is the kebab-case form of `IndexerHaltReason`
//!   (e.g. `"db-corruption"`, `"undo-missing"`). The same kebab form is
//!   spliced into the `503 indexer-halted` `detail` string.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use ergo_indexer_types::{
    IndexerHaltReason, IndexerQuery, IndexerReadError, IndexerStatus, Page, SortDir,
};
use ergo_ser::address::NetworkPrefix;
use serde::Serialize;

use crate::batch_ids::{json_bytes_response, BudgetedJsonArray};
use crate::compat::traits::NodeChainQuery;
use crate::resource_limits::{ApiResourceLimits, SharedApiResourceLimits};
use crate::traits::{ChainParamsView, MempoolView, NodeReadState};

mod balance;
mod blocks;
mod boxes;
mod byaddress;
mod byergotree;
mod bytemplate;
mod range;
pub(crate) mod storage_rent;
mod tokens;
mod transactions;
mod unspent_byaddress;
pub(crate) use balance::address_to_tree_hash;
use balance::invalid_address;
pub(crate) use balance::script_key;
pub(crate) use balance::unconfirmed_balance_for_tree;
pub use balance::{
    balance_for_address_handler, balance_post_handler, BalanceInfoEntry, BalanceResponse,
    TokenAmountEntry,
};
pub use blocks::{
    block_by_header_id_handler, blocks_by_header_ids_handler, IndexedBlockTransactionsResponse,
    IndexedFullBlockResponse,
};
pub(crate) use boxes::build_indexed_box_response;
pub use boxes::{
    box_by_id_handler, box_by_index_handler, AssetEntry, IndexedErgoBoxResponse, SpendingProofEntry,
};
pub use byaddress::{
    boxes_by_address_get_handler, boxes_by_address_post_handler, txs_by_address_get_handler,
    txs_by_address_post_handler,
};
pub use byergotree::{boxes_by_ergo_tree_post_handler, boxes_unspent_by_ergo_tree_post_handler};
pub(crate) use bytemplate::pool_unspent_for_template;
pub use bytemplate::{boxes_by_template_hash_handler, boxes_unspent_by_template_hash_handler};
pub use range::{
    box_range_get_handler, box_range_post_handler, transaction_range_get_handler,
    transaction_range_post_handler,
};
pub use storage_rent::{
    storage_rent_eligible_handler, storage_rent_matures_at_handler,
    storage_rent_matures_in_range_handler, StorageRentEligibleEntry, StorageRentEligibleResponse,
    StorageRentMaturesInRangeQuery,
};
pub(crate) use tokens::pool_unspent_for_token;
pub use tokens::{
    boxes_by_token_id_handler, boxes_unspent_by_token_id_handler, token_by_id_handler,
    tokens_by_ids_handler, IndexedTokenResponse,
};
pub(crate) use transactions::{build_indexed_tx_response, build_indexed_tx_responses};
pub use transactions::{
    tx_by_id_handler, tx_by_index_handler, DataInputEntry, IndexedErgoTransactionResponse,
};
pub(crate) use unspent_byaddress::pool_unspent_for_tree;
pub use unspent_byaddress::{
    boxes_unspent_by_address_get_handler, boxes_unspent_by_address_post_handler,
    UnspentByAddressQuery,
};
use unspent_byaddress::{render_unspent, render_unspent_for_tree, UnspentPage};

/// Combined router state for `/blockchain/*` handlers. Holds the chain
/// reader (for `fullHeight`, etc.), the indexer reader (for indexed
/// records and status), the network prefix used by the address encoder,
/// and an optional `chain` reader used by the tx handlers for
/// `blockId` / `timestamp` enrichment. `chain` is `Option`-typed because
/// the indexer surface can mount without the compat surface (the
/// status-gate middleware predicates `/blockchain/*` on `indexer`
/// presence alone), but the tx
/// `byId` / `byIndex` routes require the chain reader to fulfill their
/// openapi contract — they are mounted only when both are present.
#[derive(Clone)]
pub struct BlockchainState {
    pub read: Arc<dyn NodeReadState>,
    pub indexer: Arc<dyn IndexerQuery>,
    pub network: NetworkPrefix,
    pub chain: Option<Arc<dyn NodeChainQuery>>,
    /// Snapshot-read mempool overlay used by the unconfirmed surface on
    /// `/blockchain/balance`, `/blockchain/box/unspent/*`, and friends.
    /// Defaults to [`crate::traits::NoopMempoolView`] when the router is
    /// built via the no-overlay [`crate::server::router`] entry point;
    /// production hands the snapshot-backed implementation through
    /// [`crate::server::router_with_mempool`] /
    /// [`crate::server::serve_on_with_mempool`].
    pub mempool: Arc<dyn MempoolView>,
    /// Voted-protocol-parameter view used by the storage-rent
    /// eligibility endpoint to compute `rentOwed` etc. with
    /// consensus-correct math. `None` ⇒ the storage-rent route is not
    /// mounted; every other `/blockchain/*` route is unaffected.
    pub chain_params: Option<Arc<dyn ChainParamsView>>,
    pub resource_limits: SharedApiResourceLimits,
}

impl BlockchainState {
    fn limits(&self) -> ApiResourceLimits {
        crate::resource_limits::snapshot(&self.resource_limits)
    }
}

// ---------------------------------------------------------------------------
// /blockchain/indexedHeight
// ---------------------------------------------------------------------------

/// JSON wire shape for `GET /blockchain/indexedHeight`. Mirrors the
/// Scala route's `{indexedHeight, fullHeight}` body and adds the
/// observable indexer status fields.
#[derive(Debug, Serialize)]
pub struct IndexedHeightResponse {
    #[serde(rename = "indexedHeight")]
    pub indexed_height: u64,
    #[serde(rename = "fullHeight")]
    pub full_height: u32,
    pub status: IndexerStatusLabel,
    #[serde(rename = "haltReason", skip_serializing_if = "Option::is_none")]
    pub halt_reason: Option<&'static str>,
}

/// Wire-string variant of `IndexerStatus` for the indexedHeight body.
/// Encoded as camelCase to match the Scala wire convention (`caughtUp`).
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum IndexerStatusLabel {
    Migrating,
    Syncing,
    CaughtUp,
    Halted,
}

impl IndexerStatusLabel {
    fn from_status(status: &IndexerStatus) -> Self {
        match status {
            IndexerStatus::Migrating => Self::Migrating,
            IndexerStatus::Syncing => Self::Syncing,
            IndexerStatus::CaughtUp => Self::CaughtUp,
            IndexerStatus::Halted(_) => Self::Halted,
        }
    }
}

/// `GET /blockchain/indexedHeight`. Always 200; never gated.
pub async fn indexed_height_handler(State(state): State<BlockchainState>) -> Response {
    let status = state.indexer.status();
    let halt_reason = match &status {
        IndexerStatus::Halted(reason) => Some(reason.as_kebab_case()),
        _ => None,
    };
    let body = IndexedHeightResponse {
        indexed_height: state.indexer.indexed_height(),
        full_height: state.read.status().best_full_block_height,
        status: IndexerStatusLabel::from_status(&status),
        halt_reason,
    };
    Json(body).into_response()
}

// ---------------------------------------------------------------------------
// /api/v1/indexer/status — operator health surface
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Status gate middleware
// ---------------------------------------------------------------------------

/// Pinned error envelope.
///
/// Field order is `error`, `reason`, `detail` to match Scala's
/// `ErrorResponse.asJson` emission. Every route the gate fronts uses
/// this exact body — clients can match on `reason` to distinguish
/// `indexer-syncing` from `indexer-halted` without parsing `detail`.
#[derive(Debug, Serialize)]
pub(super) struct ErrorEnvelope {
    pub(super) error: u16,
    pub(super) reason: &'static str,
    pub(super) detail: String,
}

/// `enforce_status_gate` — axum middleware that fronts every gated
/// `/blockchain/*` route. Reads `indexer.status()` and short-circuits
/// to a `503 indexer-syncing` or `503 indexer-halted` envelope before
/// invoking the inner handler unless the status is `CaughtUp`, or the index
/// is only taking in the newest block.
///
/// While it does, "not found" is not an answer: what was asked for may be in
/// that block. Such a `404` becomes the `503` as well.
///
/// `/blockchain/indexedHeight` is mounted on a separate router that
/// does not carry this layer — see [`crate::server::router`] in `server.rs`.
pub async fn enforce_status_gate(
    State(mut state): State<BlockchainState>,
    mut req: Request,
    next: Next,
) -> Response {
    // The gate can be the first reader (repair status near the tip).
    // Give the handler the same view, even if a block arrives in between.
    if let Some(view) = state.indexer.request_view() {
        state.indexer = view;
    }
    if let Some(refusal) = not_caught_up(&state) {
        return refusal;
    }
    let behind = !state.indexer.is_caught_up();
    req.extensions_mut().insert(state.clone());
    let response = next.run(req).await;
    if response.status() == StatusCode::NOT_FOUND {
        // A health check or the handler itself may have pinned an older
        // height just before the live index reported that it caught up.
        let applied = u64::from(state.read.status().best_full_block_height);
        if behind || state.indexer.indexed_height() < applied {
            return syncing_envelope(&state);
        }
    }
    response
}

/// The `503` for an index that cannot answer.
pub(super) fn not_caught_up(state: &BlockchainState) -> Option<Response> {
    Some(match state.indexer.status() {
        IndexerStatus::CaughtUp => return None,
        IndexerStatus::Syncing if indexing_the_tip(state.indexer.as_ref(), state.read.as_ref()) => {
            return None
        }
        IndexerStatus::Migrating => unavailable(
            "indexer-migrating",
            "indexer schema migration in progress".to_string(),
            MIGRATION_RETRY_SECS,
        ),
        IndexerStatus::Syncing => syncing_envelope(state),
        IndexerStatus::Halted(reason) => halted_envelope(reason),
    })
}

/// How far the index may be from the applied tip, either way, and still
/// answer: it takes in a new block, or follows a short reorganization, within
/// a fraction of a second.
const MAX_SERVED_LAG: u64 = 2;

/// The index is `Syncing` only because a block has just arrived. Not so while
/// it rebuilds its lists, which it does at any height.
pub(crate) fn indexing_the_tip(
    indexer: &dyn IndexerQuery,
    read: &dyn crate::traits::NodeReadState,
) -> bool {
    let tip = u64::from(read.status().best_full_block_height);
    indexer.indexed_height().abs_diff(tip) <= MAX_SERVED_LAG
        && indexer.health().is_ok_and(|health| !health.repair_pending)
        // A file index that cannot pin this exact branch can have a
        // current height during a swap, restart or same-height fork.
        && indexer.indexed_tip().is_ok()
        // Reading health may have pinned a different tip than the cached
        // height, for example if the index just rolled back.
        && indexer.indexed_height().abs_diff(tip) <= MAX_SERVED_LAG
}

/// Longest way back to the block a replaced branch started from. The node
/// itself follows no deeper reorganization.
const MAX_BRANCH: u32 = 1_024;

/// The header id of the applied chain at `height`; `None` above its tip.
/// `Err(None)`: this node adapter does not say.
fn applied_id(
    chain: &dyn crate::compat::NodeChainQuery,
    height: u32,
) -> Result<Option<String>, Option<String>> {
    let found = chain
        .applied_chain_at_heights(&[height])
        .map_err(|error| Some(error.to_string()))?
        .ok_or(None)?;
    Ok(found.blocks.into_iter().next().and_then(|(_, id)| id))
}

/// Up to which height the index holds blocks of the applied chain. That is all
/// it holds (`u32::MAX`), except while it follows a reorganization: then the
/// blocks above are of the branch that was replaced, and so is what the index
/// says of them. Ask after reading from the index, not before.
pub(crate) fn agreed_height(
    indexer: &dyn IndexerQuery,
    chain: Option<&dyn crate::compat::NodeChainQuery>,
) -> Result<u32, String> {
    let Some(chain) = chain else {
        return Ok(u32::MAX);
    };
    let (height, id) = match indexer.indexed_tip() {
        Ok(Some(tip)) => tip,
        Ok(None) => return Ok(u32::MAX),
        // Then nothing was read from it either.
        Err(error) if error.is_store_unavailable() => return Ok(u32::MAX),
        Err(error) => return Err(error.to_string()),
    };
    let mut height = u32::try_from(height).unwrap_or(u32::MAX);
    let mut id = hex::encode(id.as_bytes());
    for walked in 0..MAX_BRANCH {
        match applied_id(chain, height) {
            Ok(Some(applied)) if applied == id => {
                return Ok(if walked == 0 { u32::MAX } else { height });
            }
            Ok(_) => {}
            Err(None) => return Ok(u32::MAX),
            Err(Some(error)) => return Err(error),
        }
        let header = chain.try_header_by_id(&id).map_err(|e| e.to_string())?;
        match header {
            Some(header) if height > 1 => {
                id = header.parent_id;
                height -= 1;
            }
            _ => break,
        }
    }
    Ok(0)
}

/// The refusal of what the index says of a block at `height` when that block
/// is of a replaced branch.
fn replaced(state: &BlockchainState, height: i32) -> Option<Response> {
    match agreed_height(state.indexer.as_ref(), state.chain.as_deref()) {
        Ok(agreed) if u32::try_from(height).unwrap_or(0) <= agreed => None,
        Ok(_) => Some(syncing_envelope(state)),
        Err(detail) => Some(internal_error(&detail)),
    }
}

/// Seconds after which a refused read is worth another try.
const SYNC_RETRY_SECS: u64 = 1;
const MIGRATION_RETRY_SECS: u64 = 30;

fn unavailable(reason: &'static str, detail: String, retry_after: u64) -> Response {
    let body = ErrorEnvelope {
        error: 503,
        reason,
        detail,
    };
    let mut response = (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response();
    response
        .headers_mut()
        .insert(axum::http::header::RETRY_AFTER, retry_after.into());
    response
}

fn syncing_envelope(state: &BlockchainState) -> Response {
    let n = state.indexer.indexed_height();
    let m = state.read.status().best_full_block_height;
    unavailable(
        "indexer-syncing",
        format!("indexer at height {n}, target {m}"),
        SYNC_RETRY_SECS,
    )
}

fn halted_envelope(reason: IndexerHaltReason) -> Response {
    let body = ErrorEnvelope {
        error: 503,
        reason: "indexer-halted",
        detail: format!("indexer halted: {}", reason.as_kebab_case()),
    };
    (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response()
}

/// Decode an unprefixed lowercase 64-char hex modifier id. Anything
/// else returns `None`; the handler converts that to 404 to match
/// Scala's `Option`-driven not-found pattern (parse failure is
/// indistinguishable from "no such id" on the wire).
pub(super) fn parse_modifier_id(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

// ---------------------------------------------------------------------------
// Error envelopes — local 404 / 500 helpers
// ---------------------------------------------------------------------------

pub(super) fn not_found(detail: &str) -> Response {
    let body = ErrorEnvelope {
        error: 404,
        reason: "not-found",
        detail: detail.to_string(),
    };
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec()),
    )
        .into_response()
}

pub(super) fn internal_error(detail: &str) -> Response {
    let body = ErrorEnvelope {
        error: 500,
        reason: "internal-error",
        detail: detail.to_string(),
    };
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec()),
    )
        .into_response()
}
// ---------------------------------------------------------------------------
// /blockchain/{transaction,box}/byAddress (POST + GET twin)
// ---------------------------------------------------------------------------

/// Per-route paging cap (`BlockchainApiRoute.scala:41`). Scala enforces
/// this at every byAddress / byTokenId / byTemplate call site; we mirror
/// the literal value so router-walk parity tests can pin the
/// 16384/16385 boundary.
const MAX_ITEMS: i64 = 16384;

/// Scala `paging` directive: `(offset: Int = 0, limit: Int = 5)`. Parsed
/// from `?offset=&limit=` on every paged route. Both fields are
/// `Option<i64>` so missing values fall through to the Scala defaults
/// rather than parse-failing.
#[derive(Debug, Default, serde::Deserialize)]
pub struct PagedQuery {
    #[serde(default)]
    pub offset: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Serialize `items` one at a time within the response budget: a bare array,
/// or `{"items": [..], "total": <int>}` when a total is given. `total` is the
/// owner-wide count, not the number of items on the page. Over budget the
/// answer is a 400 and no partial page.
pub(super) fn page_response<T: Serialize>(
    state: &BlockchainState,
    items: impl Iterator<Item = Result<T, String>>,
    total: Option<u64>,
) -> Response {
    indexed_page_response(
        state,
        items.map(|item| item.map_err(IndexerReadError::new)),
        total,
    )
}

fn indexed_page_response<T: Serialize>(
    state: &BlockchainState,
    items: impl Iterator<Item = Result<T, IndexerReadError>>,
    total: Option<u64>,
) -> Response {
    let budget = state.limits().max_index_response_bytes;
    let too_large = || {
        bad_request(&format!(
            "Response for the requested page exceeds {budget} bytes, the limit set by [api] \
             max_index_response_bytes; request a smaller limit"
        ))
    };
    // What surrounds the array counts toward the budget too.
    let (open, close) = match total {
        Some(total) => ("{\"items\":", format!(",\"total\":{total}}}")),
        None => ("", String::new()),
    };
    let mut out = BudgetedJsonArray::new(budget.saturating_sub(open.len() + close.len()));
    for item in items {
        match item {
            Ok(item) if out.push(&item).is_err() => return too_large(),
            Ok(_) => {}
            Err(error) => return index_error(&error),
        }
    }
    let Ok(mut items) = out.finish() else {
        return too_large();
    };
    if total.is_some() {
        items.reserve(open.len() + close.len());
        items.splice(0..0, open.bytes());
        items.extend_from_slice(close.as_bytes());
    }
    json_bytes_response(items)
}

/// A failed index read: a 400 when it stopped at the budget of the `setting`
/// named in the detail. A file that needs recovery gives a 503.
pub(super) fn index_read_failed(
    error: &IndexerReadError,
    what: &str,
    setting: &str,
    rows: u32,
) -> Response {
    if error.is_scan_limit() {
        return bad_request(&format!(
            "{what} covers more than {rows} index rows, the limit set by [api] {setting}"
        ));
    }
    index_error(error)
}

fn index_error(error: &IndexerReadError) -> Response {
    if error.is_temporary() {
        tracing::warn!(%error, "index data temporarily unavailable");
        return unavailable(
            "indexer-syncing",
            "the index cannot serve this request yet".into(),
            SYNC_RETRY_SECS,
        );
    }
    internal_error(&format!("indexer read failed: {error}"))
}

/// Validate the paged query and lower it to the trait `Page`. Mirrors
/// `compat::handlers::header_ids_paged_handler` behavior:
///   * missing → Scala defaults (`offset=0, limit=5`),
///   * negative → 400 `bad-request` "offset is negative" / "limit is
///     negative",
///   * `limit > 16384` → 400 `bad-request` "No more than 16384 {noun}
///     can be requested" (verbatim Scala error string).
///
/// Boxed `Err` is the clippy-friendly form: `axum::Response` is ~128 B
/// so a bare `Result<Page, Response>` trips `result_large_err`. Boxing
/// keeps the happy-path return small without changing call-site shape
/// beyond a `*` deref on the err branch.
pub(super) fn resolve_page(q: PagedQuery, noun: &str) -> Result<Page, Box<Response>> {
    let offset = q.offset.unwrap_or(0);
    let limit = q.limit.unwrap_or(5);
    if offset < 0 {
        return Err(Box::new(bad_request("offset is negative")));
    }
    if offset > i64::from(i32::MAX) {
        return Err(Box::new(bad_request(
            "offset exceeds the signed 32-bit range",
        )));
    }
    if limit < 0 {
        return Err(Box::new(bad_request("limit is negative")));
    }
    if limit > MAX_ITEMS {
        return Err(Box::new(bad_request(&format!(
            "No more than {MAX_ITEMS} {noun} can be requested"
        ))));
    }
    Ok(Page {
        offset: u32::try_from(offset).expect("validated nonnegative signed 32-bit offset"),
        limit: u32::try_from(limit).expect("validated nonnegative bounded limit"),
    })
}

/// A request body holding one string, as the reference node reads it
/// (`fromJsonOrPlain`): a JSON string, or the bare text, whatever the content
/// type. JSON of any other type is a 400.
pub struct JsonOrPlain(pub String);

impl<S: Send + Sync> axum::extract::FromRequest<S> for JsonOrPlain {
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Response> {
        let text = String::from_request(req, state)
            .await
            .map_err(IntoResponse::into_response)?;
        match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(serde_json::Value::String(value)) => Ok(Self(value)),
            Ok(_) => Err(bad_request("The request body must be a string")),
            Err(_) => Ok(Self(text.trim().to_string())),
        }
    }
}

pub(super) fn bad_request(detail: &str) -> Response {
    let body = ErrorEnvelope {
        error: 400,
        reason: "bad-request",
        detail: detail.to_string(),
    };
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec()),
    )
        .into_response()
}

/// Scala literal for the `sortDirection` parse failure
/// (`BlockchainApiRoute.scala`). Quoted exactly for parity.
const SORT_DIRECTION_INVALID_DETAIL: &str =
    "Invalid parameter for sort direction, valid values are 'ASC' and 'DESC'";

/// Case-insensitive `asc`/`desc` parser; default `desc` per Scala
/// (`BlockchainApiRoute.scala:50, 52, 57`). Returns the pinned 400
/// envelope on any other input. Boxed for the same `result_large_err`
/// reason as `resolve_page`.
pub(super) fn parse_sort_direction(s: Option<&str>) -> Result<SortDir, Box<Response>> {
    match s {
        None => Ok(SortDir::Desc),
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "asc" => Ok(SortDir::Asc),
            "desc" => Ok(SortDir::Desc),
            _ => Err(Box::new(bad_request(SORT_DIRECTION_INVALID_DETAIL))),
        },
    }
}
