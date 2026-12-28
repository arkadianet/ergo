//! `tokens/*` reads — by-id, list, holders, stats.
//!
//! `by-id` is a cheap point lookup. `holders`/`stats` share ONE bounded
//! full-scan — walk the token's unspent boxes up to a hard cap, aggregate
//! per address, and surface `scan_capped` honestly rather than return a
//! silently-partial ranking. The mint-order `list` needs an enumeration
//! index that does not exist yet, so it answers an honest
//! `state_unavailable` instead of faking data.

use std::collections::HashMap;
use std::sync::Arc;
use utoipa::ToSchema;

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ergo_indexer_types::{IndexerQuery, Page as IdxPage, SortDir, TokenId};
use ergo_ser::address::{encode_address, NetworkPrefix};
use serde::Deserialize;

use super::dto::{
    token_from_dto, CollectionMeta, HoldersMeta, V1Token, V1TokenHolder, V1TokenStats,
};
use super::extract::V1Query;
use super::{offset_from_cursor, parse_id32, OffsetCursor, V1State};
use crate::v1::blocking::ReadLane;
use crate::v1::cursor::{clamp_limit, encode_cursor, Page};
use crate::v1::error::{v1_error, Reason, V1Error};

/// Hard cap on UNSPENT boxes walked per holder/stats scan (§2.2). When the
/// scan stops here with more unspent boxes pending, the ranking is
/// `scan_capped` (approximate) — never silently partial.
const HOLDER_SCAN_CAP: u32 = 50_000;
/// Per-batch page size for the bounded scan.
const SCAN_BATCH: u32 = 5_000;
const HOLDERS_DEFAULT_LIMIT: u32 = 50;
const HOLDERS_MAX_LIMIT: u32 = 500;

#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct HoldersQuery {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    cursor: Option<String>,
}

fn invalid_token_id() -> Response {
    v1_error(
        Reason::InvalidTokenId,
        "token_id is not a 64-character lowercase hex string",
        "supply an unprefixed hex token id",
    )
}

fn token_not_found() -> Response {
    v1_error(
        Reason::TokenNotFound,
        "no token with that id",
        "the id is well-formed but unknown to this node",
    )
}

// ----- tokens/{token_id} (cheap) ------------------------------------------

/// `GET /api/v1/tokens/{token_id}` — bare token object. `404` on miss.
#[utoipa::path(
    get, path = "/api/v1/tokens/{token_id}", tag = "tokens",
    params(("token_id" = String, Path, description = "64-char lowercase hex token id")),
    responses(
        (status = 200, description = "The token", body = V1Token),
        (status = 400, description = "Malformed token id", body = V1Error),
        (status = 404, description = "No token with that id", body = V1Error),
        (status = 409, description = "Extra index disabled", body = V1Error),
        (status = 503, description = "Extra index syncing/halted; overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn token_by_id(State(state): State<V1State>, Path(token_hex): Path<String>) -> Response {
    let idx = match state.indexer() {
        Ok(i) => i.clone(),
        Err(e) => return *e,
    };
    let Some(raw) = parse_id32(&token_hex) else {
        return invalid_token_id();
    };
    let tid = TokenId::from_bytes(raw);
    state
        .blocking
        .clone()
        .run(ReadLane::Point, move || match idx.try_token_by_id(&tid) {
            Err(error) => super::indexer_read_failed(error),
            Ok(Some(t)) => Json(token_from_dto(&t)).into_response(),
            Ok(None) => token_not_found(),
        })
        .await
}

// ----- tokens (list) — honest gap ------------------------------------------

/// `GET /api/v1/tokens` — mint-order list. `INDEXED_TOKEN`
/// is hash-keyed with no mint-sequence enumeration index, so there is no honest
/// way to enumerate every token in mint order today. Answers `503
/// state_unavailable` (never fabricated data) once the index is confirmed
/// present-but-disabled by the gate.
#[utoipa::path(
    get, path = "/api/v1/tokens", tag = "tokens",
    responses(
        (status = 409, description = "Extra index disabled", body = V1Error),
        (status = 503, description = "Mint-order enumeration not available on this node (design gap), or extra index syncing/halted", body = V1Error),
    ),
)]
pub async fn tokens_list(State(state): State<V1State>) -> Response {
    // Gate first so a disabled index reads `indexer_disabled`, not the
    // capability gap.
    if let Err(e) = state.indexer() {
        return *e;
    }
    v1_error(
        Reason::StateUnavailable,
        "token mint-order enumeration is not available on this node",
        "listing every minted token needs a mint-sequence index that is not \
         built; query a known token by id instead",
    )
}

// ----- tokens/{token_id}/holders + stats (bounded scan, O3) ---------------

/// Result of the bounded per-token unspent-box scan shared by holders + stats.
pub(crate) struct HolderScan {
    /// Aggregated `(address, amount)` pairs, sorted descending by amount then
    /// address (a stable tiebreak so the cursor page is deterministic).
    pub(super) holders: Vec<(String, u128)>,
    pub(super) scanned: u64,
    pub(super) capped: bool,
    pub(super) circulating: u128,
}

/// [`scan_token_holders`] within the node's index work budget, once for each
/// state of the index.
pub(super) fn holder_ranking(
    state: &V1State,
    idx: &dyn IndexerQuery,
    token_id: &TokenId,
) -> Result<Arc<HolderScan>, ergo_indexer_types::IndexerReadError> {
    let max_rows = crate::resource_limits::snapshot(&state.resource_limits).max_index_scan_rows;
    state.blocking.results().holders_of(idx, token_id, || {
        scan_token_holders(idx, token_id, state.network, max_rows)
    })
}

/// Each page examines at most `max_rows` index entries, spent boxes included.
/// A token with a longer history gets an approximate ranking, marked `capped`.
fn scan_token_holders(
    idx: &dyn IndexerQuery,
    token_id: &TokenId,
    network: NetworkPrefix,
    max_rows: u32,
) -> Result<HolderScan, ergo_indexer_types::IndexerReadError> {
    let page = |offset, limit| {
        let page = IdxPage { offset, limit };
        match idx.token_unspent_paged_with_budget(token_id, page, SortDir::Asc, max_rows) {
            Ok(rows) => Ok(Some(rows)),
            Err(error) if error.is_scan_limit() => Ok(None),
            Err(error) => Err(error),
        }
    };
    let mut capped = false;
    let mut acc: HashMap<String, u128> = HashMap::new();
    let mut circulating: u128 = 0;
    let mut scanned: u64 = 0;
    let mut offset: u32 = 0;
    loop {
        let scanned_u32 = scanned as u32;
        if scanned_u32 >= HOLDER_SCAN_CAP {
            // At the cap: probe ONE extra row before declaring the ranking
            // approximate — an unspent set of exactly HOLDER_SCAN_CAP rows is
            // a complete scan, not a truncated one.
            capped = page(offset, 1)?.is_none_or(|probe| !probe.is_empty());
            break;
        }
        // A page cannot hold more boxes than it may examine.
        let want = SCAN_BATCH
            .min(HOLDER_SCAN_CAP - scanned_u32)
            .min(max_rows.max(1));
        let Some(rows) = page(offset, want)? else {
            capped = true;
            break;
        };
        if rows.is_empty() {
            break;
        }
        let got = rows.len() as u32;
        for b in &rows {
            let cand = &b.box_data.candidate;
            let amount: u128 = cand
                .tokens
                .iter()
                .filter(|t| &t.token_id == token_id)
                .map(|t| u128::from(t.amount))
                .sum();
            scanned += 1;
            if amount == 0 {
                continue;
            }
            circulating = circulating.saturating_add(amount);
            let addr = encode_address(network, cand.ergo_tree(), cand.serialized_ergo_tree_bytes());
            let entry = acc.entry(addr).or_insert(0);
            *entry = entry.saturating_add(amount);
        }
        offset = offset.saturating_add(got);
        if got < want {
            break;
        }
    }
    let mut holders: Vec<(String, u128)> = acc.into_iter().collect();
    holders.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(HolderScan {
        holders,
        scanned,
        capped,
        circulating,
    })
}

/// `GET /api/v1/tokens/{token_id}/holders` — `{items, page, meta}` (Part D).
#[utoipa::path(
    get, path = "/api/v1/tokens/{token_id}/holders", tag = "tokens",
    params(
        ("token_id" = String, Path, description = "64-char lowercase hex token id"),
        ("limit" = Option<u32>, Query, description = "Page size (default 50, cap 500)"),
        ("cursor" = Option<String>, Query, description = "Opaque page cursor from a prior response"),
    ),
    responses(
        (status = 200, description = "Holder ranking + scan meta (scan_capped honesty flag)", body = CollectionMeta<V1TokenHolder, HoldersMeta>),
        (status = 400, description = "Malformed token id/cursor", body = V1Error),
        (status = 409, description = "Extra index disabled", body = V1Error),
        (status = 503, description = "Extra index syncing/halted; overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn token_holders(
    State(state): State<V1State>,
    Path(token_hex): Path<String>,
    V1Query(q): V1Query<HoldersQuery>,
) -> Response {
    let idx = match state.indexer() {
        Ok(i) => i.clone(),
        Err(e) => return *e,
    };
    let Some(raw) = parse_id32(&token_hex) else {
        return invalid_token_id();
    };
    let tid = TokenId::from_bytes(raw);
    let start = match offset_from_cursor(q.cursor.as_deref()) {
        Ok(o) => o,
        Err(e) => return *e,
    };
    let limit = clamp_limit(q.limit, HOLDERS_DEFAULT_LIMIT, HOLDERS_MAX_LIMIT);

    state
        .blocking
        .clone()
        .run(ReadLane::Scan, move || {
            let scan = match holder_ranking(&state, idx.as_ref(), &tid) {
                Ok(scan) => scan,
                Err(error) => return super::indexer_read_failed(error),
            };
            let mut items: Vec<V1TokenHolder> = scan
                .holders
                .iter()
                .skip(start as usize)
                .take(limit as usize + 1)
                .map(|(address, amount)| V1TokenHolder {
                    address: address.clone(),
                    amount: amount.to_string(),
                })
                .collect();
            let has_more = items.len() as u32 > limit;
            if has_more {
                items.truncate(limit as usize);
            }
            let next_cursor = has_more.then(|| {
                encode_cursor(&OffsetCursor {
                    off: start.saturating_add(limit),
                })
            });
            let page = Page {
                limit,
                next_cursor,
                has_more,
            };
            let meta = HoldersMeta {
                as_of_height: idx.indexed_height(),
                scanned_boxes: scan.scanned,
                scan_capped: scan.capped,
            };
            Json(CollectionMeta { items, page, meta }).into_response()
        })
        .await
}

/// `GET /api/v1/tokens/{token_id}/stats` — bare object; shares the holders
/// scan. `404 token_not_found` when the mint record is unknown.
#[utoipa::path(
    get, path = "/api/v1/tokens/{token_id}/stats", tag = "tokens",
    params(("token_id" = String, Path, description = "64-char lowercase hex token id")),
    responses(
        (status = 200, description = "Token stats (holder_count/circulating_supply inherit scan_capped honesty)", body = V1TokenStats),
        (status = 400, description = "Malformed token id", body = V1Error),
        (status = 404, description = "No token with that id", body = V1Error),
        (status = 409, description = "Extra index disabled", body = V1Error),
        (status = 503, description = "Extra index syncing/halted; overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn token_stats(State(state): State<V1State>, Path(token_hex): Path<String>) -> Response {
    let idx = match state.indexer() {
        Ok(i) => i.clone(),
        Err(e) => return *e,
    };
    let Some(raw) = parse_id32(&token_hex) else {
        return invalid_token_id();
    };
    let tid = TokenId::from_bytes(raw);
    state
        .blocking
        .clone()
        .run(ReadLane::Scan, move || {
            let token = match idx.try_token_by_id(&tid) {
                Ok(Some(token)) => token,
                Ok(None) => return token_not_found(),
                Err(error) => return super::indexer_read_failed(error),
            };
            let scan = match holder_ranking(&state, idx.as_ref(), &tid) {
                Ok(scan) => scan,
                Err(error) => return super::indexer_read_failed(error),
            };
            let stats = V1TokenStats {
                token_id: hex::encode(tid.as_bytes()),
                emission_amount: token.emission_amount.to_string(),
                circulating_supply: scan.circulating.to_string(),
                holder_count: scan.holders.len() as u64,
                box_count: match idx.token_total_boxes(&tid) {
                    Ok(count) => count,
                    Err(error) => return super::indexer_read_failed(error),
                },
                scan_capped: scan.capped,
            };
            Json(stats).into_response()
        })
        .await
}
