//! `/api/v1/*` route groups mounted on the shared v1 primitives.
//!
//! This module mounts every native read group — `chain/*`, `transactions/*`,
//! `boxes/*`, `tokens/*`, `addresses/*`, `mempool/*`, and more. Everything here
//! consumes the shared primitives (`error` envelope + [`Reason`], `cursor`
//! page builder, `governor`, `auth` tiers) rather than inventing parallel
//! mechanisms; later groups copy this shape.
//!
//! Mounting: [`v1_router`] returns a state-erased `Router` the server merges
//! under `/api/v1`. Every route in this group is **T0 (public)** — bounded by
//! the [`governor`](crate::v1::governor), not by auth — so it carries the
//! governor layer (route-class `HeavyRead`) but no tier gate.

pub mod dto;

pub(crate) mod addresses;
pub(crate) mod boxes;
pub(crate) mod chain;
pub(crate) mod decode;
pub(crate) mod diagnostics;
pub(crate) mod extract;
pub(crate) mod mempool;
pub(crate) mod stats;
pub(crate) mod storage_rent;
pub(crate) mod tokens;
pub(crate) mod transactions;
pub(crate) mod tx_intel;
pub mod wallet_chain;

pub use wallet_chain::{wallet_chain_router, V1ChainState, WalletChainState};

use std::sync::Arc;
use utoipa::ToSchema;

use axum::{
    extract::State,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use ergo_indexer_types::{IndexerQuery, IndexerStatus};
use ergo_ser::address::NetworkPrefix;
use serde::{Deserialize, Serialize};

use crate::compat::NodeChainQuery;
use crate::traits::{MempoolView, NodeReadState, NodeSubmit, NodeTxBuilder};
use crate::v1::blocking::ReadLane;
use crate::v1::cursor::{decode_opt_cursor, encode_cursor, Page as CursorPage};
use crate::v1::error::{v1_error, Reason};
use crate::v1::governor::{governor_mw, Governor, RouteClass};
use crate::v1::query_names::known_names_only;

/// Shared state for the `chain/*` + `transactions/*` route group.
///
/// Every dependency is `Option` where the subsystem may be off, so a handler
/// can answer the honest `*_unavailable` / `*_disabled` reason (§1.4) instead
/// of a bare 404 — v1 mounts unconditionally and gates *inside* the handler.
#[derive(Clone)]
pub struct V1State {
    /// Shared per-node capacity for blocking chain reads.
    pub blocking: crate::v1::BlockingReads,
    /// Snapshot reader (tip heights for cursor walks + confirmation math).
    pub read: Arc<dyn NodeReadState>,
    /// Live-store chain reader — the hook for every `chain/*` route.
    pub chain: Option<Arc<dyn NodeChainQuery>>,
    /// Extra-index reader — the confirmed side of `transactions/{tx_id}`.
    pub indexer: Option<Arc<dyn IndexerQuery>>,
    /// Submit bridge — `transactions/submit`.
    pub submit: Option<Arc<dyn NodeSubmit>>,
    /// Keyless transaction builder — backs `POST /transactions/build`.
    /// `None` until the extracted keyless core is wired; the endpoint then
    /// answers the honest `route_unavailable` rather than fabricating a coin
    /// selection.
    pub tx_builder: Option<Arc<dyn NodeTxBuilder>>,
    pub wallet_chain: Option<Arc<dyn crate::traits::WalletChain>>,
    /// Mempool overlay — the unconfirmed side of `transactions/{tx_id}`.
    pub mempool: Arc<dyn MempoolView>,
    /// Shared mempool-depth sample ring — the source for
    /// `mempool/summary?history=`.
    pub mempool_depth: Arc<crate::v1::mempool_depth::MempoolDepthRing>,
    /// Per-height emission schedule — backs `stats/supply`. `None` on a node
    /// wired without it, where the series answers `state_unavailable`.
    pub emission: Option<Arc<dyn crate::emission::EmissionSchedule>>,
    /// Voted parameters by height — backs `boxes/storage-rent`.
    pub chain_params: Option<Arc<dyn crate::traits::ChainParamsView>>,
    /// Real-time subscriptions (`WS /api/v1/ws`) — the shared `RealtimeBus` +
    /// connection limiter. `None` ⇒ the WS route answers `realtime_disabled`
    /// (never a bare 404), per the subsystem-off rule (§4.1).
    pub realtime: Option<crate::v1::realtime::RealtimeHandle>,
    /// Node-local request, response, scan, and browser-origin budgets.
    pub resource_limits: crate::resource_limits::SharedApiResourceLimits,
    /// Address-encoding network prefix.
    pub network: NetworkPrefix,
}

pub(crate) use stats::FeesPoint;
pub(crate) use tokens::HolderScan;

impl V1State {
    /// The live chain reader, or the honest `503 chain_reader_unavailable`
    /// (§1.4) when the node was wired without one. The error is boxed to keep
    /// the `Ok` path small (repo convention — a rendered [`Response`] is large).
    fn chain(&self) -> Result<&Arc<dyn NodeChainQuery>, Box<Response>> {
        self.chain.as_ref().ok_or_else(|| {
            Box::new(v1_error(
                Reason::ChainReaderUnavailable,
                "the chain reader is not wired on this node",
                "chain reads require the live-store NodeChainQuery bridge",
            ))
        })
    }

    /// The extra-index reader, gated to `CaughtUp`, or a block short of it, per
    /// the §3.7 mounting rule: `None` → `409 indexer_disabled`, `Syncing` → `503 indexer_syncing`,
    /// `Halted` → `503 indexer_halted`. v1 mounts unconditionally and answers
    /// the honest reason instead of the compat bare-404 when the index is off.
    fn indexer(&self) -> Result<&Arc<dyn IndexerQuery>, Box<Response>> {
        let idx = self
            .indexer
            .as_ref()
            .ok_or_else(|| Box::new(indexer_disabled()))?;
        match idx.status() {
            IndexerStatus::CaughtUp => Ok(idx),
            // A new block has just arrived; see `indexing_the_tip`.
            IndexerStatus::Syncing if self.indexing_the_tip(idx.as_ref()) => Ok(idx),
            IndexerStatus::Migrating => Err(Box::new(v1_error(
                Reason::IndexerSyncing,
                "the extra index is migrating",
                "retry once GET /api/v1/indexer/status reports caught up",
            ))),
            IndexerStatus::Syncing => Err(Box::new(v1_error(
                Reason::IndexerSyncing,
                "the extra index is still syncing",
                "retry once GET /api/v1/indexer/status reports caught up",
            ))),
            IndexerStatus::Halted(reason) => Err(Box::new(v1_error(
                Reason::IndexerHalted,
                "the extra index is halted",
                format!("halt reason: {reason:?}"),
            ))),
        }
    }

    fn indexing_the_tip(&self, indexer: &dyn IndexerQuery) -> bool {
        crate::blockchain::indexing_the_tip(indexer, self.read.as_ref())
    }

    /// For a transaction neither the index nor the pool holds while the index
    /// takes in the newest block: that block may be where it went. `None` when
    /// the index is up to date, or too far behind to say.
    fn may_be_in_the_newest_block(&self) -> Option<Response> {
        let indexer = self.indexer.as_ref()?;
        // The index polls the chain, so it can call itself caught up for a
        // moment after a block; the pool and this height are one publication.
        let tip = u64::from(self.read.status().best_full_block_height);
        let indexing = matches!(
            indexer.status(),
            IndexerStatus::Syncing | IndexerStatus::CaughtUp
        ) && indexer.indexed_height() < tip
            && self.indexing_the_tip(indexer.as_ref());
        indexing.then(|| not_yet("the extra index is taking in the newest block"))
    }

    /// Up to which height the index holds the blocks this node has applied, see
    /// [`crate::blockchain::agreed_height`]. A database read, for a blocking
    /// thread, and after the reads it is about.
    fn agreed_height(&self, indexer: &dyn IndexerQuery) -> Result<u32, Box<Response>> {
        crate::blockchain::agreed_height(indexer, self.chain.as_deref()).map_err(|detail| {
            tracing::warn!(%detail, "v1 index and chain could not be compared");
            Box::new(v1_error(
                Reason::InternalError,
                "the chain store could not be read",
                "retry the request shortly",
            ))
        })
    }

    /// The refusal of a list while the index follows a reorganization: it holds
    /// boxes that a replaced block created and lacks those it spent.
    fn index_is_replaced(&self, indexer: &dyn IndexerQuery) -> Option<Response> {
        match self.agreed_height(indexer) {
            Ok(u32::MAX) => None,
            Ok(_) => Some(following_a_reorganization()),
            Err(response) => Some(*response),
        }
    }

    /// The per-height emission schedule, or `503 state_unavailable` when the
    /// node was wired without it. Backs `stats/supply`.
    fn emission(&self) -> Result<&Arc<dyn crate::emission::EmissionSchedule>, Box<Response>> {
        self.emission.as_ref().ok_or_else(|| {
            Box::new(v1_error(
                Reason::StateUnavailable,
                "the emission schedule is not wired on this node",
                "supply/emission series require the EmissionSchedule view",
            ))
        })
    }

    /// A `blockchain::BlockchainState` view over the same deps — lets the
    /// `addresses/{address}/transactions` handler reuse the shared
    /// `build_indexed_tx_response` builder (so confirmation math never drifts).
    fn blockchain_state(&self, idx: &Arc<dyn IndexerQuery>) -> crate::blockchain::BlockchainState {
        crate::blockchain::BlockchainState {
            read: self.read.clone(),
            indexer: idx.clone(),
            network: self.network,
            chain: self.chain.clone(),
            mempool: self.mempool.clone(),
            chain_params: self.chain_params.clone(),
            resource_limits: self.resource_limits.clone(),
        }
    }
}

/// Sort direction for cursor-paginated chain lists (`?order=desc|asc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    Desc,
    Asc,
}

/// Height-keyed opaque cursor payload (`{"h": <height>}`) for the chain
/// list endpoints. Opaque to clients; the field is an implementation detail
/// (§1.5).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
struct HeightCursor {
    h: u32,
}

/// Common `?limit=&cursor=&order=` query for the chain list endpoints.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    order: Option<String>,
}

/// A modifier / header / tx id on the wire is an unprefixed 64-char LOWERCASE
/// hex string — v1 is canonical-strict per the design doc (§ WS
/// `invalid_selector`: "must be 64 lowercase hex chars"; §1.4 lowercase
/// convention), stricter than the compat surfaces by design. Reject anything
/// else (wrong length, non-hex, or uppercase) *before* hitting the store so a
/// malformed id is a `400 invalid_*` (§1.4 rule 2), not a `404`.
fn valid_modifier_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn invalid_hex() -> Response {
    v1_error(
        Reason::InvalidHex,
        "id is not a 64-character lowercase hex string",
        "supply an unprefixed lowercase hex modifier id",
    )
}

fn parse_order(raw: Option<&str>) -> Result<Order, Box<Response>> {
    match raw {
        None | Some("desc") => Ok(Order::Desc),
        Some("asc") => Ok(Order::Asc),
        Some(_) => Err(Box::new(v1_error(
            Reason::InvalidSortDirection,
            "order must be `desc` or `asc`",
            "omit `order` for the default newest-first (desc)",
        ))),
    }
}

/// Descending or ascending candidate heights for a cursor page: at most `n`
/// heights (the caller passes `limit + 1` for overfetch-by-one), clamped to
/// `[1, tip]`.
fn candidate_heights(cursor_h: Option<u32>, order: Order, tip: u32, n: u32) -> Vec<u32> {
    let n = n as usize;
    let mut v = Vec::with_capacity(n);
    match order {
        Order::Desc => {
            let start = cursor_h
                .map(|c| c.saturating_sub(1))
                .unwrap_or(tip)
                .min(tip);
            let mut h = start;
            while v.len() < n && h >= 1 {
                v.push(h);
                h -= 1;
            }
        }
        Order::Asc => {
            let mut h = cursor_h.map(|c| c.saturating_add(1)).unwrap_or(1).max(1);
            while v.len() < n && h <= tip {
                v.push(h);
                h += 1;
            }
        }
    }
    v
}

// ----- shared box/token/address helpers -----------------------------------

/// Parse an unprefixed 64-char hex id to its 32 raw bytes. `None` (wrong
/// length or non-hex) lets a handler answer the typed `invalid_*` reason before
/// touching the store.
pub(super) fn parse_id32(s: &str) -> Option<[u8; 32]> {
    // Canonical ids are 64-char LOWERCASE hex. Reuse `valid_modifier_id` so the
    // shared box/token id parsing rejects uppercase/mixed-case consistently with
    // the tx routes — `hex::decode` alone accepts uppercase
    // (identical bytes), leaving `/boxes/*` and `/tokens/*` misaligned.
    if !valid_modifier_id(s) {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

/// `?order=asc|desc` (default `desc`) for the indexed lists. A malformed value is
/// `400 invalid_sort_direction` (§1.4).
pub(super) fn parse_direction(
    raw: Option<&str>,
) -> Result<ergo_indexer_types::SortDir, Box<Response>> {
    use ergo_indexer_types::SortDir;
    match raw {
        None | Some("desc") => Ok(SortDir::Desc),
        Some("asc") => Ok(SortDir::Asc),
        Some(_) => Err(Box::new(v1_error(
            Reason::InvalidSortDirection,
            "order must be `desc` or `asc`",
            "omit `order` for the default newest-first (desc)",
        ))),
    }
}

/// Resume key of the lists in chain order: the global index of the last entry
/// looked at. Rows that come or go before it do not move the next page.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct IndexCursor {
    i: u64,
}

pub(super) fn index_from_cursor(cursor: Option<&str>) -> Result<Option<u64>, Box<Response>> {
    Ok(decode_opt_cursor::<IndexCursor>(cursor)?.map(|c| c.i))
}

/// The `page` object that goes on after global index `next`, if there is one.
pub(super) fn index_page(limit: u32, next: Option<u64>) -> CursorPage {
    CursorPage {
        limit,
        next_cursor: next.map(|i| encode_cursor(&IndexCursor { i })),
        has_more: next.is_some(),
    }
}

/// Axum extracts `State<V1State>` once per request. Keep router clones
/// independent of request views, and share the extracted view with the
/// blocking worker and all helpers used by the handler.
#[derive(Clone)]
struct RouterState(V1State);

impl axum::extract::FromRef<RouterState> for V1State {
    fn from_ref(router: &RouterState) -> Self {
        let mut state = router.0.clone();
        if let Some(view) = state
            .indexer
            .as_ref()
            .and_then(|index| index.request_view())
        {
            state.indexer = Some(view);
        }
        state
    }
}

/// Build the router of the native read groups — `chain`, `transactions`,
/// `boxes`, `tokens`, `addresses`, `mempool`, `stats`, `diagnostics`, `events`
/// and `indexer` — state-erased for merging.
///
/// Single lookups are `CheapRead`; lists, scans, passes over the pool, whole
/// blocks and transactions with their inputs are `HeavyRead`; building, judging
/// and submitting transactions is `Compute`. What a request reads beyond that
/// is in `v1::budget`. One shared [`Governor`] charges them all to the
/// same per-IP budget. No key is needed:
/// the governor bounds these routes, not auth.
pub fn v1_router(state: V1State, governor: Arc<Governor>) -> Router {
    let cheap: Router<RouterState> = known_names_only(
        Router::new()
            .route("/api/v1/boxes/{box_id}", get(boxes::box_by_id))
            .route("/api/v1/tokens/{token_id}", get(tokens::token_by_id))
            .route("/api/v1/mempool/summary", get(mempool::summary))
            .route("/api/v1/diagnostics", get(diagnostics::composite))
            .route("/api/v1/diagnostics/reorgs", get(diagnostics::reorgs))
            .route("/api/v1/events", get(crate::v1::realtime::history::events))
            .route("/api/v1/indexer/status", get(indexer_status)),
    )
    .route_layer(axum::middleware::from_fn_with_state(
        governor.state(RouteClass::CheapRead),
        governor_mw,
    ));

    let heavy: Router<RouterState> = known_names_only(
        Router::new()
            .route(
                "/api/v1/events/replay",
                get(crate::v1::realtime::history::replay),
            )
            .route("/api/v1/chain/blocks", get(chain::list_blocks))
            .route("/api/v1/chain/blocks/by-ids", post(chain::blocks_by_ids))
            .route("/api/v1/chain/blocks/{header_id}", get(chain::block_by_id))
            .route(
                "/api/v1/chain/blocks/{header_id}/transactions",
                get(chain::block_transactions),
            )
            .route("/api/v1/chain/headers", get(chain::list_headers))
            .route(
                "/api/v1/chain/headers/{header_id}",
                get(chain::header_by_id),
            )
            .route(
                "/api/v1/chain/proofs/{header_id}",
                get(chain::block_ad_proofs),
            )
            .route(
                "/api/v1/chain/proofs/{header_id}/transactions/{tx_id}",
                get(chain::proof_for_tx),
            )
            .route("/api/v1/transactions/{tx_id}", get(transactions::tx_by_id))
            .route("/api/v1/transactions/{tx_id}/status", get(tx_intel::status))
            .route("/api/v1/mempool/transactions", get(mempool::transactions))
            .route(
                "/api/v1/mempool/transactions/{tx_id}",
                get(mempool::transaction_by_id),
            )
            .route("/api/v1/mempool/fee-histogram", get(mempool::fee_histogram))
            .route("/api/v1/mempool/fee-estimate", get(mempool::fee_estimate))
            .route("/api/v1/boxes/decode", post(decode::decode_off_chain_box))
            .route(
                "/api/v1/boxes/by-address/{address}",
                get(boxes::boxes_by_address),
            )
            .route(
                "/api/v1/boxes/by-ergo-tree",
                post(boxes::boxes_by_ergo_tree),
            )
            .route("/api/v1/boxes/proofs", post(boxes::box_proofs))
            .route(
                "/api/v1/boxes/by-template/{template_hash}",
                get(boxes::boxes_by_template),
            )
            .route(
                "/api/v1/boxes/by-token/{token_id}",
                get(boxes::boxes_by_token),
            )
            .route(
                "/api/v1/boxes/storage-rent",
                get(storage_rent::storage_rent),
            )
            .route(
                "/api/v1/tokens/{token_id}/holders",
                get(tokens::token_holders),
            )
            .route(
                "/api/v1/addresses/{address}/balance",
                get(addresses::balance),
            )
            .route(
                "/api/v1/addresses/{address}/transactions",
                get(addresses::transactions),
            )
            .route("/api/v1/stats/supply", get(stats::supply))
            .route("/api/v1/stats/difficulty", get(stats::difficulty))
            .route("/api/v1/stats/fees", get(stats::fees)),
    )
    .route_layer(axum::middleware::from_fn_with_state(
        governor.state(RouteClass::HeavyRead),
        governor_mw,
    ));

    let compute: Router<RouterState> = known_names_only(
        Router::new()
            .route("/api/v1/transactions/build", post(tx_intel::build))
            .route("/api/v1/transactions/submit", post(transactions::submit)),
    )
    .route_layer(axum::middleware::from_fn_with_state(
        governor.state(RouteClass::Compute),
        governor_mw,
    ));

    // A WebSocket is a long-lived connection, not a read: its cost is bounded
    // by the connection limits checked before the upgrade and by the limits of
    // each socket.
    let realtime: Router<RouterState> =
        known_names_only(Router::new().route("/api/v1/ws", get(crate::v1::realtime::ws_handler)));

    heavy
        .merge(cheap)
        .merge(compute)
        .merge(realtime)
        .with_state(RouterState(state))
}

/// `GET /api/v1/indexer/status` — how far the extra index is, and whether it is
/// complete.
#[utoipa::path(
    get, path = "/api/v1/indexer/status", tag = "indexer",
    responses(
        (status = 200, description = "Status (`migrating`, `syncing`, `caught_up` or `halted`), heights, repair state and totals", body = crate::types::ApiIndexerStatus),
        (status = 409, description = "Extra index disabled, syncing or halted", body = crate::v1::V1Error),
        (status = 500, description = "The index's own health could not be read", body = crate::v1::V1Error),
    ),
)]
pub(crate) async fn indexer_status(State(state): State<V1State>) -> Response {
    let Some(indexer) = state.indexer.clone() else {
        return indexer_disabled();
    };
    state
        .blocking
        .clone()
        .run(ReadLane::Point, move || {
            render_indexer_status(&state, &indexer)
        })
        .await
}

fn render_indexer_status(state: &V1State, indexer: &Arc<dyn IndexerQuery>) -> Response {
    let status = indexer.status();
    let health = match indexer.health() {
        Ok(health) => health,
        Err(error) => return indexer_read_failed(error),
    };
    let (name, halt_reason) = match &status {
        IndexerStatus::Migrating => ("migrating", None),
        IndexerStatus::Syncing => ("syncing", None),
        IndexerStatus::CaughtUp => ("caught_up", None),
        IndexerStatus::Halted(reason) => ("halted", Some(reason.as_kebab_case().to_string())),
    };
    Json(crate::types::ApiIndexerStatus {
        status: name.to_string(),
        halt_reason,
        indexed_height: indexer.indexed_height(),
        full_height: state.read.status().best_full_block_height,
        repair: crate::types::ApiIndexerRepair {
            pending: health.repair_pending,
            next_gi: health.repair_next_gi,
            skipped: health.repair_skipped,
            drift_skips: health.drift_skips,
        },
        totals: crate::types::ApiIndexerTotals {
            boxes: health.global_boxes,
            txs: health.global_txs,
        },
    })
    .into_response()
}

/// `503` that is over in a moment.
fn not_yet(message: &str) -> Response {
    let mut response = v1_error(Reason::Overloaded, message, "retry in a second");
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from_static("1"),
    );
    response
}

pub(super) fn following_a_reorganization() -> Response {
    not_yet("the extra index is following a reorganization")
}

fn indexer_disabled() -> Response {
    v1_error(
        Reason::IndexerDisabled,
        "this question needs the extra index",
        "start the node with [indexer] enabled = true",
    )
}

/// An indexer store read failed. `IndexerReadError` does not distinguish a
/// transient read failure from a corrupt record and v1 has no dedicated
/// indexer-unavailable reason, so this is `internal_error`; the store text is
/// logged, never returned.
pub(crate) fn indexer_read_failed(error: ergo_indexer_types::IndexerReadError) -> Response {
    tracing::warn!(%error, "v1 indexer read failed");
    v1_error(
        Reason::InternalError,
        "the indexer store could not be read",
        "the node logged the store error; check its indexer storage",
    )
}
