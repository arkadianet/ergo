//! `mempool/*` reads.
//!
//! Summary (utilization, the active weight function and the depth history), the
//! paged pool listing with its filters, one pooled transaction with resolved
//! boxes, the fee histogram and the fee estimate. Sending and checking
//! transactions is `transactions/{submit,check}`.
//!
//! Rows come from [`crate::traits::NodeReadState::mempool_transactions`], the
//! pre-projected snapshot list. A filter is a bounded scan of the pool for the
//! matching ids, which are then looked up in that list, so every row has the
//! one `mempool_tx` shape.

use std::collections::HashSet;
use utoipa::ToSchema;

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use ergo_indexer_types::{BoxId, TxId};
use ergo_primitives::digest::ModifierId;
use ergo_ser::address::{decode_address_to_tree_bytes, encode_address, NetworkPrefix};
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::transaction::{
    read_transaction_of_any_version, read_transaction_with_id, Transaction,
};

use super::dto::{
    mempool_tx_from_api, Collection, V1Asset, V1FeeHistogram, V1FeeHistogramBin, V1IoBox,
    V1MempoolDepthPoint, V1MempoolSummary, V1MempoolTx, V1MempoolTxDetail, V1MempoolUtilization,
};
use super::extract::V1Query;
use super::{parse_id32, Order as Direction, V1State};
use crate::blockchain::build_indexed_box_response;
use crate::compat::traits::{PoolScanOutcome, PoolTxFilter};
use crate::compat::NodeChainQuery;
use crate::types::ApiMempoolTransaction;
use crate::v1::blocking::ReadLane;
use crate::v1::cursor::{clamp_limit, decode_opt_cursor, Page};
use crate::v1::error::{v1_error, Reason, V1Error};

// ----- caps (§2.2) --------------------------------------------------------

/// `fee-histogram` bins.
const HIST_DEFAULT_BINS: u32 = 12;
const HIST_MAX_BINS: u32 = 64;
/// Depth `history` samples returnable through `mempool/summary`.
const HISTORY_MAX: u32 = crate::v1::mempool_depth::DEPTH_RING_CAP as u32;

const LIST_DEFAULT_LIMIT: u32 = 50;
const LIST_MAX_LIMIT: u32 = 200;

// ----- shared: ordering + keyset cursor -----------------------------------

/// What the listing is sorted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortBy {
    Weight,
    FeePerByte,
    FirstSeen,
}

fn parse_sort_by(raw: Option<&str>) -> Result<SortBy, Box<Response>> {
    match raw {
        None | Some("weight") => Ok(SortBy::Weight),
        Some("fee_per_byte") => Ok(SortBy::FeePerByte),
        Some("first_seen") => Ok(SortBy::FirstSeen),
        Some(_) => Err(Box::new(v1_error(
            Reason::InvalidParams,
            "sort_by must be `weight`, `fee_per_byte`, or `first_seen`",
            "omit `sort_by` for the default priority weight (the mining order)",
        ))),
    }
}

/// The value of the sort key.
fn sort_key(t: &ApiMempoolTransaction, sort_by: SortBy) -> u64 {
    match sort_by {
        SortBy::Weight => t.priority_weight,
        SortBy::FeePerByte => t.fee_per_byte_nano_erg,
        SortBy::FirstSeen => t.first_seen_unix_ms,
    }
}

/// Keyset cursor: resume strictly after `(w, t)`. `s` names the order and the
/// filters it was issued for, so a cursor cannot be replayed on another view.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
struct MempoolCursor {
    s: String,
    w: u64,
    t: String,
}

/// Short digest of the order and the filters of a listing.
fn scope_tag(parts: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    hex::encode(&h.finalize()[..8])
}

/// Sort by `(key, tx_id)`, resume after the cursor and cut one page.
fn render_mempool_page(
    mut rows: Vec<&ApiMempoolTransaction>,
    sort_by: SortBy,
    order: Direction,
    limit: u32,
    cursor: Option<&str>,
    scope: String,
) -> Response {
    let after = match decode_opt_cursor::<MempoolCursor>(cursor) {
        Ok(c) => c,
        Err(e) => return *e,
    };
    if after.as_ref().is_some_and(|cur| cur.s != scope) {
        return v1_error(
            Reason::InvalidCursor,
            "pagination cursor was issued for another order or filter",
            "restart from the first page (drop `cursor`) when changing them",
        );
    }
    let place = |key: u64, tx_id: &str, other_key: u64, other_id: &str| {
        let by_key = match order {
            Direction::Desc => other_key.cmp(&key),
            Direction::Asc => key.cmp(&other_key),
        };
        by_key.then_with(|| tx_id.cmp(other_id))
    };
    rows.sort_by(|a, b| {
        place(
            sort_key(a, sort_by),
            &a.tx_id,
            sort_key(b, sort_by),
            &b.tx_id,
        )
    });
    if let Some(cur) = after.as_ref() {
        rows.retain(|t| place(sort_key(t, sort_by), &t.tx_id, cur.w, &cur.t).is_gt());
    }
    rows.truncate(limit as usize + 1);
    let (rows, page) = Page::from_overfetch(rows, limit, |last| MempoolCursor {
        s: scope.clone(),
        w: sort_key(last, sort_by),
        t: last.tx_id.clone(),
    });
    let items: Vec<V1MempoolTx> = rows.into_iter().map(mempool_tx_from_api).collect();
    Json(Collection { items, page }).into_response()
}

/// Filter the rich pool list down to the `matched` tx ids (learned from a
/// `by-*` hook), preserving nothing but membership — ordering + pagination are
/// applied by [`render_mempool_page`]. A tx present in the hook result but
/// absent from the rich snapshot (a rare cross-read race) is simply dropped.
fn rehydrate<'a>(
    all: &'a [ApiMempoolTransaction],
    matched: &HashSet<String>,
) -> Vec<&'a ApiMempoolTransaction> {
    all.iter().filter(|t| matched.contains(&t.tx_id)).collect()
}

// ----- error helpers ------------------------------------------------------

fn mempool_view_disabled() -> Response {
    v1_error(
        Reason::MempoolViewDisabled,
        "mempool filtering is not wired on this node",
        "these views require the chain-reader mempool bridge",
    )
}

fn invalid_tx_id() -> Response {
    v1_error(
        Reason::InvalidTxId,
        "tx_id is not a 64-character lowercase hex string",
        "supply an unprefixed lowercase hex transaction id",
    )
}

/// The chain-reader bridge (carries the `by-*` filter hooks), or the honest
/// `409 mempool_view_disabled`. The error is boxed to keep the `Ok` path small
/// (repo convention — a rendered [`Response`] is large).
fn chain(state: &V1State) -> Result<&std::sync::Arc<dyn NodeChainQuery>, Box<Response>> {
    state
        .chain
        .as_ref()
        .ok_or_else(|| Box::new(mempool_view_disabled()))
}

fn matched_ids_bounded(
    state: &V1State,
    chain: &std::sync::Arc<dyn NodeChainQuery>,
    filter: PoolTxFilter<'_>,
) -> Result<HashSet<String>, Box<Response>> {
    let limits = crate::resource_limits::snapshot(&state.resource_limits);
    let mut matched = HashSet::new();
    let outcome = chain.pool_tx_ids_bounded(
        limits.max_mempool_result_items,
        limits.max_mempool_scan_rows,
        limits.max_mempool_scan_bytes,
        Some(&filter),
        &mut |id| {
            matched.insert(id);
            true
        },
    );
    match outcome {
        PoolScanOutcome::Complete => Ok(matched),
        PoolScanOutcome::ItemLimit => Err(Box::new(v1_error(
            Reason::QueryTooComplex,
            "mempool filter exceeds the configured result budget",
            "narrow the filter or increase the node's mempool result budget",
        ))),
        PoolScanOutcome::ScanLimit | PoolScanOutcome::Cancelled => Err(Box::new(v1_error(
            Reason::QueryTooComplex,
            "mempool filter exceeds the configured scan work budget",
            "narrow the filter or increase the node's mempool scan budget",
        ))),
    }
}

// ----- GET /mempool/summary -----------------------------------------------

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SummaryQuery {
    /// Number of trailing O4 depth samples to include as `history`
    /// (oldest-first). Absent/`0` ⇒ the field is omitted.
    #[serde(default)]
    history: Option<u32>,
}

/// `GET /api/v1/mempool/summary` — pool depth + capacity + derived utilization
/// + active weight-function, plus the optional O4 depth history.
#[utoipa::path(
    get, path = "/api/v1/mempool/summary", tag = "mempool",
    params(("history" = Option<u32>, Query, description = "Trailing depth samples to include (oldest-first); omitted/0 = field omitted")),
    responses(
        (status = 200, description = "Pool summary + derived utilization", body = V1MempoolSummary),
    ),
)]
pub async fn summary(State(state): State<V1State>, V1Query(q): V1Query<SummaryQuery>) -> Response {
    let s = state.read.mempool_summary();
    let count_pct = ratio(u64::from(s.size), u64::from(s.capacity_count));
    let bytes_pct = ratio(s.total_bytes, s.capacity_bytes);

    let history = match q.history {
        None | Some(0) => None,
        Some(n) => {
            let n = n.min(HISTORY_MAX) as usize;
            Some(
                state
                    .mempool_depth
                    .recent(n)
                    .iter()
                    .map(V1MempoolDepthPoint::from_sample)
                    .collect(),
            )
        }
    };

    Json(V1MempoolSummary {
        size: s.size,
        total_bytes: s.total_bytes,
        capacity_count: s.capacity_count,
        capacity_bytes: s.capacity_bytes,
        utilization: V1MempoolUtilization {
            count_pct,
            bytes_pct,
        },
        revalidation_pending: s.revalidation_pending,
        weight_function: state.read.mempool_weight_function(),
        history,
    })
    .into_response()
}

/// `used / cap` as a fraction in `[0, 1]`, or `0.0` when `cap == 0`.
fn ratio(used: u64, cap: u64) -> f64 {
    if cap == 0 {
        0.0
    } else {
        used as f64 / cap as f64
    }
}

// ----- GET /mempool/transactions ------------------------------------------

/// Query of the pool listing. Several filters narrow it together.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    address: Option<String>,
    ergo_tree: Option<String>,
    token: Option<String>,
    r#box: Option<String>,
    sort_by: Option<String>,
    order: Option<String>,
    limit: Option<u32>,
    cursor: Option<String>,
}

/// The filters of a listing, read.
#[derive(Default)]
struct Filters {
    trees: Vec<Vec<u8>>,
    box_id: Option<[u8; 32]>,
    token_id: Option<[u8; 32]>,
}

impl Filters {
    fn of(q: &ListQuery, network: NetworkPrefix) -> Result<Self, Box<Response>> {
        let mut filters = Self::default();
        if let Some(address) = &q.address {
            let tree = decode_address_to_tree_bytes(address, network).map_err(|e| {
                Box::new(v1_error(
                    Reason::InvalidAddress,
                    "address is not valid base58 for this network",
                    e.to_string(),
                ))
            })?;
            filters.trees.push(tree);
        }
        if let Some(ergo_tree) = &q.ergo_tree {
            let invalid = |detail: String| {
                Box::new(v1_error(
                    Reason::InvalidErgoTree,
                    "ergo_tree is not the hex of an ErgoTree",
                    detail,
                ))
            };
            let tree =
                hex::decode(ergo_tree.trim()).map_err(|e| invalid(format!("hex decode: {e}")))?;
            if tree.is_empty() {
                return Err(invalid("it is empty; drop the filter instead".to_owned()));
            }
            filters.trees.push(tree);
        }
        if let Some(box_id) = &q.r#box {
            let id = parse_id32(box_id).ok_or_else(|| {
                Box::new(v1_error(
                    Reason::InvalidBoxId,
                    "box is not a 64-character lowercase hex string",
                    "supply an unprefixed lowercase hex box id",
                ))
            })?;
            filters.box_id = Some(id);
        }
        if let Some(token_id) = &q.token {
            let id = parse_id32(token_id).ok_or_else(|| {
                Box::new(v1_error(
                    Reason::InvalidTokenId,
                    "token is not a 64-character lowercase hex string",
                    "supply an unprefixed lowercase hex token id",
                ))
            })?;
            filters.token_id = Some(id);
        }
        Ok(filters)
    }

    fn each(&self) -> impl Iterator<Item = PoolTxFilter<'_>> {
        let trees = self.trees.iter().map(|tree| PoolTxFilter::ErgoTree(tree));
        let boxes = self.box_id.iter().map(PoolTxFilter::BoxId);
        let tokens = self.token_id.iter().map(PoolTxFilter::TokenId);
        trees.chain(boxes).chain(tokens)
    }
}

/// The ids of the transactions every filter matches; `None` without a filter.
/// Each filter reads the whole pool.
fn filtered_ids(
    state: &V1State,
    filters: &Filters,
) -> Result<Option<HashSet<String>>, Box<Response>> {
    let mut matched: Option<HashSet<String>> = None;
    for filter in filters.each() {
        let ids = matched_ids_bounded(state, chain(state)?, filter)?;
        matched = Some(match matched.take() {
            Some(so_far) => so_far.intersection(&ids).cloned().collect(),
            None => ids,
        });
    }
    Ok(matched)
}

/// `GET /api/v1/mempool/transactions` — the pool, whole or filtered.
#[utoipa::path(
    get, path = "/api/v1/mempool/transactions",
    operation_id = "v1_mempool_transactions_get", tag = "mempool",
    params(
        ("address" = Option<String>, Query, description = "Only transactions paying this address"),
        ("ergo_tree" = Option<String>, Query, description = "Only transactions paying this ErgoTree (unprefixed hex)"),
        ("token" = Option<String>, Query, description = "Only transactions with this token id"),
        ("box" = Option<String>, Query, description = "Only transactions spending this box id (several are double-spend candidates)"),
        ("sort_by" = Option<String>, Query, description = "`weight` (default, the mining order), `fee_per_byte`, or `first_seen`"),
        ("order" = Option<String>, Query, description = "`desc` (default) or `asc`"),
        ("limit" = Option<u32>, Query, description = "Page size (default 50, cap 200)"),
        ("cursor" = Option<String>, Query, description = "Opaque page cursor from a prior response"),
    ),
    responses(
        (status = 200, description = "Pooled transactions matching every filter given", body = Collection<V1MempoolTx>),
        (status = 400, description = "Invalid filter, sort_by, order or cursor", body = V1Error),
        (status = 409, description = "Mempool filtering not wired on this node", body = V1Error),
        (status = 413, description = "Mempool filter scan or result budget exceeded", body = V1Error),
        (status = 503, description = "Read capacity busy (overloaded, Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn transactions(
    State(state): State<V1State>,
    V1Query(q): V1Query<ListQuery>,
) -> Response {
    let sort_by = match parse_sort_by(q.sort_by.as_deref()) {
        Ok(s) => s,
        Err(e) => return *e,
    };
    let order = match super::parse_order(q.order.as_deref()) {
        Ok(o) => o,
        Err(e) => return *e,
    };
    let filters = match Filters::of(&q, state.network) {
        Ok(filters) => filters,
        Err(e) => return *e,
    };
    let limit = clamp_limit(q.limit, LIST_DEFAULT_LIMIT, LIST_MAX_LIMIT);
    let scope = scope_tag(&[
        &format!("{sort_by:?} {order:?}"),
        q.address.as_deref().unwrap_or_default(),
        q.ergo_tree.as_deref().unwrap_or_default(),
        q.r#box.as_deref().unwrap_or_default(),
        q.token.as_deref().unwrap_or_default(),
    ]);
    // Without a filter the rows are in memory already; one reads every
    // transaction of the pool.
    let lane = match filters.each().next() {
        Some(_) => ReadLane::Scan,
        None => ReadLane::Point,
    };
    state
        .blocking
        .clone()
        .run(lane, move || {
            let matched = match filtered_ids(&state, &filters) {
                Ok(matched) => matched,
                Err(e) => return *e,
            };
            let pool = state.read.mempool_transactions_shared();
            let rows = match &matched {
                Some(matched) => rehydrate(&pool.transactions, matched),
                None => pool.transactions.iter().collect(),
            };
            render_mempool_page(rows, sort_by, order, limit, q.cursor.as_deref(), scope)
        })
        .await
}

// ----- GET /mempool/transactions/{tx_id} ----------------------------------

/// `GET /api/v1/mempool/transactions/{tx_id}` — one pooled tx: the `mempool_tx`
/// row plus resolved `io_box` inputs/outputs (best-effort, from the extra index
/// + the pool-output overlay). `404 tx_not_found` when not pooled.
#[utoipa::path(
    get, path = "/api/v1/mempool/transactions/{tx_id}",
    operation_id = "v1_mempool_transactions_tx_id_get", tag = "mempool",
    params(("tx_id" = String, Path, description = "64-char lowercase hex transaction id")),
    responses(
        (status = 200, description = "Pooled tx + resolved io_box inputs/outputs", body = V1MempoolTxDetail),
        (status = 400, description = "Malformed tx id", body = V1Error),
        (status = 404, description = "Not in this node's mempool", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 503, description = "Read capacity busy (overloaded, Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn transaction_by_id(
    State(state): State<V1State>,
    Path(tx_id_hex): Path<String>,
) -> Response {
    let Some(raw) = parse_id32(&tx_id_hex) else {
        return invalid_tx_id();
    };
    state
        .blocking
        .clone()
        .run(ReadLane::Point, move || {
            let Some(row) = state.read.mempool_transaction(&tx_id_hex) else {
                return v1_error(
                    Reason::TxNotFound,
                    "no pooled transaction with that id",
                    "the id is well-formed but not in this node's mempool",
                );
            };
            let tx = mempool_tx_from_api(&row);
            let tx_id = TxId::from_bytes(raw);

            // io resolution rides the coherent single-snapshot pool read; when the
            // overlay is a no-op view the row still returns with empty io.
            let (inputs, data_inputs, outputs) = match state.mempool.pool_tx_detail(&tx_id) {
                Some((bytes, pool_outputs)) => {
                    match resolve_io(&state, &tx_id, &bytes, &pool_outputs) {
                        Ok(io) => io,
                        Err(detail) => {
                            return v1_error(
                                Reason::InternalError,
                                "failed to resolve the pooled transaction io",
                                detail,
                            )
                        }
                    }
                }
                None => (Vec::new(), Vec::new(), Vec::new()),
            };

            Json(V1MempoolTxDetail {
                tx,
                inputs,
                data_inputs,
                outputs,
            })
            .into_response()
        })
        .await
}

/// Read the bytes of the pool transaction `tx_id` under the script version that
/// gives that id, or as [`read_transaction_of_any_version`] does if none does.
pub(super) fn read_pool_transaction(tx_id: &TxId, bytes: &[u8]) -> Result<Transaction, String> {
    read_transaction_with_id(bytes, tx_id.as_bytes())
        .or_else(|_| read_transaction_of_any_version(bytes).map(|(tx, _)| tx))
        .map_err(|e| format!("pool tx parse: {e}"))
}

type ResolvedIo = (Vec<V1IoBox>, Vec<String>, Vec<V1IoBox>);

/// Resolve a pooled tx's inputs/outputs into `io_box`es from its canonical wire
/// bytes + the same-snapshot pool-output overlay. Outputs come straight from
/// the tx's own candidates; inputs resolve against the extra index first, then
/// the pool overlay, then fall back to an id-only unresolved box (`null`
/// address/value/assets — never fabricated).
fn resolve_io(
    state: &V1State,
    tx_id: &TxId,
    bytes: &[u8],
    pool_outputs: &std::collections::HashMap<BoxId, ErgoBox>,
) -> Result<ResolvedIo, String> {
    let tx = read_pool_transaction(tx_id, bytes)?;
    let net = state.network;
    let self_tx_id = ModifierId::from_bytes(*tx_id.as_bytes());

    let outputs = tx
        .output_candidates
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let eb = ErgoBox {
                candidate: <ErgoBoxCandidate as Clone>::clone(c),
                transaction_id: self_tx_id,
                index: i as u16,
            };
            io_box_from_ergo_box(net, &eb)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let inputs = tx
        .inputs
        .iter()
        .map(|input| {
            if let Some(idx) = state.indexer.as_ref() {
                if let Some(b) = idx.try_box_by_id(&input.box_id).map_err(|error| {
                    tracing::warn!(%error, "v1 indexer input read failed");
                    "the indexer store could not be read".to_string()
                })? {
                    let resp = build_indexed_box_response(net, &b)?;
                    return Ok(V1IoBox {
                        box_id: Some(resp.box_id),
                        address: Some(resp.address),
                        value: Some(resp.value.to_string()),
                        assets: Some(
                            resp.assets
                                .into_iter()
                                .map(|a| V1Asset {
                                    token_id: a.token_id,
                                    amount: a.amount.to_string(),
                                })
                                .collect(),
                        ),
                    });
                }
            }
            if let Some(eb) = pool_outputs.get(&input.box_id) {
                return io_box_from_ergo_box(net, eb);
            }
            Ok(V1IoBox {
                box_id: Some(hex::encode(input.box_id.as_bytes())),
                address: None,
                value: None,
                assets: None,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    let data_inputs = tx
        .data_inputs
        .iter()
        .map(|d| hex::encode(d.box_id.as_bytes()))
        .collect();

    Ok((inputs, data_inputs, outputs))
}

fn io_box_from_ergo_box(net: NetworkPrefix, b: &ErgoBox) -> Result<V1IoBox, String> {
    let c = &b.candidate;
    let box_id = b.box_id().map_err(|e| format!("box_id: {e}"))?;
    Ok(V1IoBox {
        box_id: Some(hex::encode(box_id.as_bytes())),
        address: Some(encode_address(
            net,
            c.ergo_tree(),
            c.serialized_ergo_tree_bytes(),
        )),
        value: Some(c.value.to_string()),
        assets: Some(
            c.tokens
                .iter()
                .map(|t| V1Asset {
                    token_id: hex::encode(t.token_id.as_bytes()),
                    amount: t.amount.to_string(),
                })
                .collect(),
        ),
    })
}

// ----- GET /mempool/fee-histogram -----------------------------------------

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HistogramQuery {
    #[serde(default)]
    bins: Option<u32>,
    /// Wait-time horizon the bins span. `0` (default) = the whole pool.
    #[serde(default)]
    max_wait_ms: Option<u64>,
}

/// `GET /api/v1/mempool/fee-histogram` — the pool's wait-time histogram
/// (`{index, n_txns, total_fee}` per bin). The `fee_per_byte_min/max` band is
/// honestly `null`: the frozen hook is wait-time-keyed and carries no per-bin
/// fee-per-byte bounds (design correction — see the group report).
#[utoipa::path(
    get, path = "/api/v1/mempool/fee-histogram", tag = "mempool",
    params(
        ("bins" = Option<u32>, Query, description = "Number of bins (default 12, cap 64)"),
        ("max_wait_ms" = Option<u64>, Query, description = "Wait-time horizon the bins span; 0 (default) = whole pool"),
    ),
    responses(
        (status = 200, description = "Wait-time fee histogram", body = V1FeeHistogram),
        (status = 409, description = "Mempool filtering not wired on this node", body = V1Error),
        (status = 503, description = "Read capacity busy (overloaded, Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn fee_histogram(
    State(state): State<V1State>,
    V1Query(q): V1Query<HistogramQuery>,
) -> Response {
    let chain = match chain(&state) {
        Ok(c) => c.clone(),
        Err(e) => return *e,
    };
    let bins = clamp_limit(q.bins, HIST_DEFAULT_BINS, HIST_MAX_BINS);
    let max_wait_ms = q.max_wait_ms.unwrap_or(0);
    state
        .blocking
        .clone()
        .run(ReadLane::Point, move || {
            let bins = chain
                .pool_fee_histogram(bins, max_wait_ms)
                .into_iter()
                .enumerate()
                .map(|(i, b)| V1FeeHistogramBin {
                    index: i as u32,
                    n_txns: b.n_txns,
                    total_fee: b.total_fee.to_string(),
                    fee_per_byte_min: None,
                    fee_per_byte_max: None,
                })
                .collect();
            Json(V1FeeHistogram {
                weight_function: state.read.mempool_weight_function(),
                max_wait_ms,
                bins,
            })
            .into_response()
        })
        .await
}

// ----- GET /mempool/fee-estimate ------------------------------------------

/// The waits, in blocks, `tiers` always covers.
const FEE_TIERS: [u32; 3] = [1, 3, 10];
/// A wait past every fee bucket: its fee is the least the node relays.
const FLOOR_HORIZON_MINUTES: u32 = 24 * 60;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FeeEstimateQuery {
    target_wait_seconds: Option<u32>,
    tx_size_bytes: Option<u32>,
    tx_cost_units: Option<u64>,
}

/// The fee the pool's recent waits suggest for one number of blocks.
#[derive(Debug, Serialize, ToSchema)]
struct FeeTier {
    target_blocks: u32,
    recommended_fee: String,
    fee_per_byte: String,
}

/// The forecast for the wait asked for, and the pool's fee for the usual ones.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct FeeEstimate {
    /// Whether the node has seen enough blocks for a forecast.
    available: bool,
    confidence: String,
    /// Why there is no forecast, or what limits it.
    reason: Option<String>,
    sample_blocks: u32,
    confirmed_fee_paying_transactions: u32,
    observed_block_interval_ms: Option<u64>,
    block_byte_capacity: Option<u64>,
    block_cost_capacity: Option<u64>,
    observed_fee_per_byte_median: Option<String>,
    target_wait_ms: u64,
    target_feasible: bool,
    tx_size_bytes: u32,
    tx_cost_units: u64,
    recommended_fee: Option<String>,
    estimated_wait_ms: Option<u64>,
    estimate_capped: bool,
    /// Fees from the waits of recent pool transactions, for 1, 3 and 10
    /// blocks. Always there, also without a forecast.
    tiers: Vec<FeeTier>,
    /// The least fee per byte the node relays.
    floor_fee_per_byte: String,
    pool_size: u32,
}

/// `GET /api/v1/mempool/fee-estimate`.
#[utoipa::path(
    get, path = "/api/v1/mempool/fee-estimate", operation_id = "v1_mempool_fee_estimate_get", tag = "mempool",
    params(
        ("target_wait_seconds" = Option<u32>, Query, description = "Desired wait, default 120; 1..=86400"),
        ("tx_size_bytes" = Option<u32>, Query, description = "Signed transaction size, default 1000; 1..=1048576"),
        ("tx_cost_units" = Option<u64>, Query, description = "Optional validation cost, default 0 (unknown); pool competition still includes observed costs"),
    ),
    responses(
        (status = 200, description = "Forecast for the wait asked for (or `available: false` with the reason), and `tiers` for 1, 3 and 10 blocks", body = FeeEstimate),
        (status = 400, description = "Invalid query parameters", body = V1Error),
        (status = 503, description = "Chain reader or estimate capability unavailable", body = V1Error),
    ),
)]
pub(crate) async fn fee_estimate(
    State(s): State<V1State>,
    V1Query(q): V1Query<FeeEstimateQuery>,
) -> Response {
    let seconds = q.target_wait_seconds.unwrap_or(120);
    let size = q.tx_size_bytes.unwrap_or(1000);
    if !(1..=86400).contains(&seconds) || !(1..=1_048_576).contains(&size) {
        return v1_error(
            Reason::InvalidParams,
            "fee estimate parameters outside bounds",
            "target_wait_seconds must be 1..=86400 and tx_size_bytes 1..=1048576",
        );
    }
    let chain = match s.chain() {
        Ok(chain) => chain.clone(),
        Err(error) => return *error,
    };
    s.blocking
        .clone()
        .run(ReadLane::Scan, move || {
            let interval_ms = s.read.info().target_block_interval_ms.max(1);
            let mut waits: Vec<u32> = FEE_TIERS
                .iter()
                .map(|blocks| tier_minutes(*blocks, interval_ms))
                .collect();
            waits.push(FLOOR_HORIZON_MINUTES);
            match chain.pool_fee_forecast(
                u64::from(seconds) * 1000,
                size,
                q.tx_cost_units.unwrap_or(0),
                &waits,
            ) {
                Some((estimate, fees)) => {
                    let per_byte = |fee: u64| (fee / u64::from(size)).to_string();
                    let floor = fees.get(FEE_TIERS.len()).copied().unwrap_or_default();
                    let tiers = FEE_TIERS.iter().zip(&fees);
                    let tiers = tiers.map(|(target_blocks, fee)| FeeTier {
                        target_blocks: *target_blocks,
                        recommended_fee: fee.to_string(),
                        fee_per_byte: per_byte(*fee),
                    });
                    Json(FeeEstimate {
                        available: estimate.available,
                        confidence: estimate.confidence,
                        reason: estimate.reason,
                        sample_blocks: estimate.sample_blocks,
                        confirmed_fee_paying_transactions: estimate
                            .confirmed_fee_paying_transactions,
                        observed_block_interval_ms: estimate.observed_block_interval_ms,
                        block_byte_capacity: estimate.block_byte_capacity,
                        block_cost_capacity: estimate.block_cost_capacity,
                        observed_fee_per_byte_median: estimate
                            .observed_median_fee_per_byte_nano_erg,
                        target_wait_ms: estimate.target_wait_ms,
                        target_feasible: estimate.target_feasible,
                        tx_size_bytes: estimate.tx_size_bytes,
                        tx_cost_units: estimate.tx_cost_units,
                        recommended_fee: estimate.recommended_fee_nano_erg,
                        estimated_wait_ms: estimate.estimated_wait_ms,
                        estimate_capped: estimate.estimate_capped,
                        tiers: tiers.collect(),
                        floor_fee_per_byte: per_byte(floor),
                        pool_size: s.read.mempool_summary().size,
                    })
                    .into_response()
                }
                None => v1_error(
                    Reason::RouteUnavailable,
                    "fee estimate capability unavailable",
                    "this node adapter does not supply observed fee estimates",
                ),
            }
        })
        .await
}

/// Whole minutes for `target_blocks`, at least one.
fn tier_minutes(target_blocks: u32, interval_ms: u64) -> u32 {
    let minutes = (u64::from(target_blocks) * interval_ms).div_ceil(60_000);
    u32::try_from(minutes.max(1)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- helpers -----

    fn tx(id: &str, weight: u64, fpb: u64, first_seen: u64) -> ApiMempoolTransaction {
        ApiMempoolTransaction {
            tx_id: id.to_string(),
            fee_nano_erg: 1000,
            fee_per_byte_nano_erg: fpb,
            size_bytes: 100,
            validation_cost_units: 10,
            priority_weight: weight,
            source: crate::types::ApiTxSource::Api,
            input_count: 1,
            output_count: 1,
            parents_in_pool: 0,
            first_seen_unix_ms: first_seen,
            first_seen_age_ms: 0,
            last_checked_age_ms: 0,
        }
    }

    fn ids(resp_rows: &[ApiMempoolTransaction]) -> Vec<String> {
        resp_rows.iter().map(|t| t.tx_id.clone()).collect()
    }

    // ----- happy path -----

    #[test]
    fn parse_sort_by_maps_variants_and_rejects_unknown() {
        assert_eq!(parse_sort_by(None).unwrap(), SortBy::Weight);
        assert_eq!(parse_sort_by(Some("weight")).unwrap(), SortBy::Weight);
        assert_eq!(
            parse_sort_by(Some("fee_per_byte")).unwrap(),
            SortBy::FeePerByte
        );
        assert_eq!(
            parse_sort_by(Some("first_seen")).unwrap(),
            SortBy::FirstSeen
        );
        assert!(parse_sort_by(Some("bogus")).is_err());
    }

    #[test]
    fn ratio_guards_zero_capacity() {
        assert_eq!(ratio(5, 0), 0.0);
        assert_eq!(ratio(1, 4), 0.25);
    }

    #[test]
    fn rehydrate_keeps_only_matched_ids() {
        let all = vec![tx("aa", 3, 3, 3), tx("bb", 2, 2, 2), tx("cc", 1, 1, 1)];
        let matched: HashSet<String> = ["aa".to_string(), "cc".to_string()].into_iter().collect();
        let kept: Vec<ApiMempoolTransaction> =
            rehydrate(&all, &matched).into_iter().cloned().collect();
        assert_eq!(ids(&kept), vec!["aa".to_string(), "cc".to_string()]);
    }

    // ----- ordering / keyset -----

    #[test]
    fn sort_key_selects_the_active_field() {
        let t = tx("aa", 100, 50, 9);
        assert_eq!(sort_key(&t, SortBy::Weight), 100);
        assert_eq!(sort_key(&t, SortBy::FeePerByte), 50);
        assert_eq!(sort_key(&t, SortBy::FirstSeen), 9);
    }

    #[test]
    fn tier_minutes_rounds_up_and_floors_at_one() {
        assert_eq!(tier_minutes(1, 120_000), 2);
        assert_eq!(tier_minutes(3, 120_000), 6);
        assert_eq!(tier_minutes(10, 120_000), 20);
        assert_eq!(tier_minutes(1, 1_000), 1);
    }
}
