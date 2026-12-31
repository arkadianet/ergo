//! `stats/*` — chain series by height, oldest first.
//!
//! The height-keyed cursor stays valid while the chain grows. Where the data is
//! not wired (no emission view, no chain reader) the handler answers the
//! honest `*_unavailable` reason rather than make up a series.

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::chain::chain_read_failed;
use super::dto::unix_ms_to_iso;
use super::extract::V1Query;
use super::transactions::fee_from_hex_values;
use super::V1State;
use crate::compat::ChainReadError;
use crate::v1::blocking::ReadLane;
use crate::v1::cursor::{clamp_limit, decode_opt_cursor, encode_cursor, Page};
use crate::v1::error::{v1_error, Reason, V1Error};

/// Default points per series (~1 day at a 120 s block interval).
const SERIES_DEFAULT_LIMIT: u32 = 720;
/// Max points per series (the existing convention, `server.rs:1628,1666`).
const SERIES_MAX_LIMIT: u32 = 16_384;

/// Tighter point cap for `fees` — the one series whose per-point cost is a
/// full-block-transactions read, not a header fold.
const FEES_MAX_LIMIT: u32 = 1_024;

// ----- shared window + cursor ---------------------------------------------

/// The most heights one page of `difficulty` or `fees` may span: both read
/// every header between the first and the last.
const MAX_SPAN: u32 = 16_384;

/// Query shared by the height series.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SeriesQuery {
    from_height: Option<u32>,
    to_height: Option<u32>,
    limit: Option<u32>,
    cursor: Option<String>,
    resolution: Option<String>,
}

/// Query of `stats/supply`, which also takes any distance between points and
/// heights beyond the tip.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SupplyQuery {
    from_height: Option<u32>,
    to_height: Option<u32>,
    limit: Option<u32>,
    cursor: Option<String>,
    resolution: Option<String>,
    step: Option<u32>,
}

/// Blocks between two points for `resolution`.
fn resolution_stride(raw: Option<&str>, interval_ms: u64) -> Result<u32, Box<Response>> {
    let per = |ms: u64| ms.div_ceil(interval_ms.max(1)).max(1) as u32;
    match raw {
        None | Some("block") => Ok(1),
        Some("hour") => Ok(per(3_600_000)),
        Some("day") => Ok(per(86_400_000)),
        Some(other) => Err(Box::new(v1_error(
            Reason::InvalidParams,
            "resolution must be block, hour, or day",
            format!("unknown resolution `{other}`"),
        ))),
    }
}

fn check_range(from: Option<u32>, to: Option<u32>) -> Result<(), Box<Response>> {
    match (from, to) {
        (Some(from), Some(to)) if from > to => Err(Box::new(v1_error(
            Reason::InvalidRange,
            "to_height must be >= from_height",
            "the requested range is empty",
        ))),
        _ => Ok(()),
    }
}

/// The window of a series of recorded blocks: it ends at the tip at the latest
/// and spans at most [`MAX_SPAN`] heights.
fn resolve_window(
    q: &SeriesQuery,
    tip: u32,
    interval_ms: u64,
    max_limit: u32,
) -> Result<Window, Box<Response>> {
    check_range(q.from_height, q.to_height)?;
    let stride = resolution_stride(q.resolution.as_deref(), interval_ms)?;
    let end = q.to_height.unwrap_or(tip).min(tip);
    let limit = clamp_limit(q.limit, SERIES_DEFAULT_LIMIT, max_limit);
    walk_window(
        q.from_height,
        end,
        limit,
        q.cursor.as_deref(),
        stride,
        MAX_SPAN,
    )
}

/// Heights from the cursor, else `from`, else far enough back that the page
/// ends at `end`; `stride` apart, at most `limit` of them within `max_span`.
fn walk_window(
    from: Option<u32>,
    end: u32,
    limit: u32,
    cursor: Option<&str>,
    stride: u32,
    max_span: u32,
) -> Result<Window, Box<Response>> {
    let start = match (decode_opt_cursor::<SeriesCursor>(cursor)?, from) {
        (Some(c), _) => c.next_height,
        (None, Some(from)) => from.max(1),
        (None, None) => end
            .saturating_sub((limit - 1).saturating_mul(stride))
            .max(1),
    };
    // A start above the end is an empty page: the next block has not come yet.
    let mut heights = Vec::new();
    let mut next = (start <= end).then_some(start);
    while let Some(h) = next {
        if heights.len() as u32 >= limit || h - start >= max_span {
            break;
        }
        heights.push(h);
        next = h.checked_add(stride).filter(|h| *h <= end);
    }
    Ok(Window {
        heights,
        next_height: next,
        limit,
    })
}

/// Height-keyed opaque cursor: the next height to emit (ascending). Stable
/// under a growing chain (never an offset).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
struct SeriesCursor {
    next_height: u32,
}

/// A resolved walk: the exact heights to emit + paging state.
struct Window {
    heights: Vec<u32>,
    /// Height that resumes the next page, when `has_more`.
    next_height: Option<u32>,
    limit: u32,
}

/// Build the `{items, page}` envelope from a resolved window.
fn series_response<T: Serialize>(items: Vec<T>, w: &Window) -> Response {
    let next_cursor = w
        .next_height
        .map(|next_height| encode_cursor(&SeriesCursor { next_height }));
    Json(SeriesPage {
        items,
        page: Page {
            limit: w.limit,
            next_cursor: next_cursor.clone(),
            has_more: next_cursor.is_some(),
        },
    })
    .into_response()
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct SeriesPage<T> {
    items: Vec<T>,
    page: Page,
}

// ----- stats/supply (B1) --------------------------------------------------

/// One realized-supply point.
#[derive(Debug, Serialize, ToSchema)]
pub struct SupplyPoint {
    pub height: u32,
    pub timestamp_unix_ms: Option<u64>,
    pub timestamp_iso: Option<String>,
    pub emitted: String,
    pub remaining: String,
    pub block_reward: String,
    /// The height is above the tip: a figure of the schedule, not of a block.
    pub projected: bool,
}

/// `GET /api/v1/stats/supply` — coins issued by height, up to the tip or, with
/// a later `to_height`, on along the emission schedule.
#[utoipa::path(
    get, path = "/api/v1/stats/supply", tag = "stats",
    params(
        ("from_height" = Option<u32>, Query, description = "Start height (default: far enough back that the page ends at `to_height`)"),
        ("to_height" = Option<u32>, Query, description = "End height (default tip); above the tip the points are `projected`"),
        ("resolution" = Option<String>, Query, description = "`block` (default), `hour`, or `day`"),
        ("step" = Option<u32>, Query, minimum = 1, description = "Blocks between two points, instead of `resolution`"),
        ("limit" = Option<u32>, Query, description = "Page size (default 720, cap 16384)"),
        ("cursor" = Option<String>, Query, description = "Opaque page cursor from a prior response"),
    ),
    responses(
        (status = 200, description = "Supply series, oldest first (timestamps null for projected points and without a chain reader)", body = SeriesPage<SupplyPoint>),
        (status = 400, description = "Invalid resolution, step, range or cursor", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 503, description = "Emission schedule not wired on this node; chain_reader_unavailable on a failed header read; overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn supply(State(state): State<V1State>, V1Query(q): V1Query<SupplyQuery>) -> Response {
    let emission = match state.emission() {
        Ok(e) => e.clone(),
        Err(e) => return *e,
    };
    let interval_ms = state.read.info().target_block_interval_ms;
    let tip = state.read.sync().best_full_block_height;
    let stride = match (q.step, q.resolution.as_deref()) {
        (Some(0), _) => Err(Box::new(v1_error(
            Reason::InvalidParams,
            "step must be at least 1",
            "step is the number of blocks between two points",
        ))),
        (Some(_), Some(_)) => Err(Box::new(v1_error(
            Reason::InvalidParams,
            "step and resolution exclude each other",
            "send one of them",
        ))),
        (Some(step), None) => Ok(step),
        (None, resolution) => resolution_stride(resolution, interval_ms),
    };
    let limit = clamp_limit(q.limit, SERIES_DEFAULT_LIMIT, SERIES_MAX_LIMIT);
    let window = stride.and_then(|stride| {
        check_range(q.from_height, q.to_height)?;
        let end = q.to_height.unwrap_or(tip);
        let window = walk_window(
            q.from_height,
            end,
            limit,
            q.cursor.as_deref(),
            stride,
            u32::MAX,
        )?;
        Ok((window, stride))
    });
    let (window, stride) = match window {
        Ok(w) => w,
        Err(e) => return *e,
    };
    state
        .blocking
        .clone()
        .run(ReadLane::Scan, move || {
            let recorded: Vec<u32> = window
                .heights
                .iter()
                .copied()
                .filter(|h| *h <= tip)
                .collect();
            let timestamps = match timestamps_of(&state, &recorded, stride) {
                Ok(timestamps) => timestamps,
                Err(error) => return chain_read_failed(error),
            };
            let items: Vec<SupplyPoint> = window
                .heights
                .iter()
                .map(|&h| {
                    let info = emission.emission_info_at(h);
                    let t = timestamps.get(&h).copied();
                    SupplyPoint {
                        height: h,
                        timestamp_unix_ms: t,
                        timestamp_iso: t.map(unix_ms_to_iso),
                        emitted: info.total_coins_issued.to_string(),
                        remaining: info.total_remain_coins.to_string(),
                        block_reward: info.miner_reward.to_string(),
                        projected: h > tip,
                    }
                })
                .collect();
            series_response(items, &window)
        })
        .await
}

/// Block times of `heights`. Neighbouring heights are read as one range, points
/// further apart one by one. Empty without a chain reader.
fn timestamps_of(
    state: &V1State,
    heights: &[u32],
    stride: u32,
) -> Result<std::collections::HashMap<u32, u64>, ChainReadError> {
    let mut found = std::collections::HashMap::new();
    let (Some(&first), Some(&last), Some(chain)) =
        (heights.first(), heights.last(), state.chain.as_ref())
    else {
        return Ok(found);
    };
    if stride == 1 {
        let headers = headers_in_range(chain.as_ref(), first, last)?;
        found.extend(headers.into_iter().map(|h| (h.height, h.timestamp)));
        return Ok(found);
    }
    for &height in heights {
        if let Some(id) = chain.try_header_ids_at_height(height)?.first() {
            if let Some(header) = chain.try_header_by_id(id)? {
                found.insert(height, header.timestamp);
            }
        }
    }
    Ok(found)
}

/// Canonical headers for the inclusive height range `[first, last]`.
/// `chain_slice` excludes its lower bound (Scala `chainSlice` parity), so the
/// range is requested from one below `first`.
fn headers_in_range(
    chain: &dyn crate::compat::NodeChainQuery,
    first: u32,
    last: u32,
) -> Result<Vec<crate::compat::types::ScalaHeader>, ChainReadError> {
    chain.try_chain_slice(first.saturating_sub(1), last)
}

// ----- stats/difficulty (B3, O8 canonical) --------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct DifficultyPoint {
    pub height: u32,
    pub timestamp_unix_ms: u64,
    pub timestamp_iso: String,
    pub n_bits: u64,
    pub difficulty: String,
    pub hashrate: String,
}

/// `GET /api/v1/stats/difficulty` — per-block difficulty series (O8 canonical
/// home; supersedes the legacy bare-array `difficulty/history`). `hashrate` is
/// a server derivation (`difficulty / target_block_interval_s`).
#[utoipa::path(
    get, path = "/api/v1/stats/difficulty", tag = "stats",
    params(
        ("from_height" = Option<u32>, Query, description = "Start height"),
        ("to_height" = Option<u32>, Query, description = "End height (default tip)"),
        ("limit" = Option<u32>, Query, description = "Page size (default 720, cap 16384)"),
        ("cursor" = Option<String>, Query, description = "Opaque page cursor from a prior response"),
        ("resolution" = Option<String>, Query, description = "`block` (default), `hour`, or `day`"),
    ),
    responses(
        (status = 200, description = "Difficulty series with derived hashrate", body = SeriesPage<DifficultyPoint>),
        (status = 400, description = "Invalid resolution/cursor", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 503, description = "Chain reader unavailable; overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn difficulty(
    State(state): State<V1State>,
    V1Query(q): V1Query<SeriesQuery>,
) -> Response {
    let chain = match state.chain() {
        Ok(c) => c.clone(),
        Err(e) => return *e,
    };
    let interval_ms = state.read.info().target_block_interval_ms;
    let interval_s = (interval_ms / 1000).max(1) as u128;
    let tip = state.read.sync().best_full_block_height;
    let window = match resolve_window(&q, tip, interval_ms, SERIES_MAX_LIMIT) {
        Ok(w) => w,
        Err(e) => return *e,
    };
    state
        .blocking
        .clone()
        .run(ReadLane::Scan, move || {
            let (Some(&first), Some(&last)) = (window.heights.first(), window.heights.last())
            else {
                return series_response(Vec::<DifficultyPoint>::new(), &window);
            };
            let by_height: std::collections::HashMap<u32, _> =
                match headers_in_range(chain.as_ref(), first, last) {
                    Ok(headers) => headers,
                    Err(error) => return chain_read_failed(error),
                }
                .into_iter()
                .map(|h| (h.height, h))
                .collect();
            let items: Vec<DifficultyPoint> = window
                .heights
                .iter()
                .filter_map(|h| by_height.get(h))
                .map(|h| {
                    let hashrate = h
                        .difficulty
                        .parse::<u128>()
                        .map(|d| (d / interval_s).to_string())
                        .unwrap_or_else(|_| "0".to_string());
                    DifficultyPoint {
                        height: h.height,
                        timestamp_unix_ms: h.timestamp,
                        timestamp_iso: unix_ms_to_iso(h.timestamp),
                        n_bits: h.n_bits,
                        difficulty: h.difficulty.clone(),
                        hashrate,
                    }
                })
                .collect();
            series_response(items, &window)
        })
        .await
}

// ----- stats/fees (B4) ----------------------------------------------------

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FeesPoint {
    pub height: u32,
    pub timestamp_unix_ms: u64,
    pub timestamp_iso: String,
    pub tx_count: u32,
    pub total_fee: String,
    pub fee_per_byte_p10: String,
    pub fee_per_byte_median: String,
    pub fee_per_byte_p90: String,
    pub min_fee: String,
}

/// `GET /api/v1/stats/fees` — per-block fee statistics from confirmed blocks.
/// Fees are summed output-side over the fee-proposition outputs (the same
/// honest, input-free approach as `transactions/{id}`), so no input resolution
/// is needed. The per-point cost is a full-block read, so the cap is tighter.
#[utoipa::path(
    get, path = "/api/v1/stats/fees", tag = "stats",
    params(
        ("from_height" = Option<u32>, Query, description = "Start height"),
        ("to_height" = Option<u32>, Query, description = "End height (default tip)"),
        ("limit" = Option<u32>, Query, description = "Page size (default 720, cap 1024)"),
        ("cursor" = Option<String>, Query, description = "Opaque page cursor from a prior response"),
        ("resolution" = Option<String>, Query, description = "`block` (default), `hour`, or `day`"),
    ),
    responses(
        (status = 200, description = "Per-block fee statistics series", body = SeriesPage<FeesPoint>),
        (status = 400, description = "Invalid resolution/cursor", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 503, description = "Chain reader unavailable; overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn fees(State(state): State<V1State>, V1Query(q): V1Query<SeriesQuery>) -> Response {
    let chain = match state.chain() {
        Ok(c) => c.clone(),
        Err(e) => return *e,
    };
    let interval_ms = state.read.info().target_block_interval_ms;
    let tip = state.read.sync().best_full_block_height;
    let window = match resolve_window(&q, tip, interval_ms, FEES_MAX_LIMIT) {
        Ok(w) => w,
        Err(e) => return *e,
    };
    state
        .blocking
        .clone()
        .run(ReadLane::Scan, move || {
            let (Some(&first), Some(&last)) = (window.heights.first(), window.heights.last())
            else {
                return series_response(Vec::<FeesPoint>::new(), &window);
            };
            let headers: std::collections::HashMap<u32, (String, u64)> =
                match headers_in_range(chain.as_ref(), first, last) {
                    Ok(headers) => headers,
                    Err(error) => return chain_read_failed(error),
                }
                .into_iter()
                .map(|h| (h.height, (h.id, h.timestamp)))
                .collect();
            let items: Result<Vec<FeesPoint>, ChainReadError> = window
                .heights
                .iter()
                .filter_map(|h| headers.get(h).map(|hdr| (*h, hdr)))
                .map(|(height, (header_id, timestamp))| {
                    state.blocking.results().fees_of(header_id, || {
                        Ok(chain
                            .try_block_transactions_by_id(header_id)?
                            .map(|section| fees_point(height, *timestamp, &section)))
                    })
                })
                .filter_map(Result::transpose)
                .collect();
            match items {
                Ok(items) => series_response(items, &window),
                Err(error) => chain_read_failed(error),
            }
        })
        .await
}

fn fees_point(
    height: u32,
    timestamp: u64,
    section: &crate::compat::types::ScalaBlockTransactions,
) -> FeesPoint {
    let mut per_byte: Vec<u64> = Vec::with_capacity(section.transactions.len());
    let mut total_fee: u128 = 0;
    for tx in &section.transactions {
        let fee = fee_from_hex_values(tx.outputs.iter().map(|o| (o.ergo_tree.as_str(), o.value)));
        if fee == 0 {
            continue;
        }
        total_fee = total_fee.saturating_add(u128::from(fee));
        per_byte.push(fee / u64::from(tx.size.max(1)));
    }
    per_byte.sort_unstable();
    FeesPoint {
        height,
        timestamp_unix_ms: timestamp,
        timestamp_iso: unix_ms_to_iso(timestamp),
        tx_count: section.transactions.len() as u32,
        total_fee: total_fee.to_string(),
        fee_per_byte_p10: percentile(&per_byte, 10).to_string(),
        fee_per_byte_median: percentile(&per_byte, 50).to_string(),
        fee_per_byte_p90: percentile(&per_byte, 90).to_string(),
        min_fee: per_byte.first().copied().unwrap_or(0).to_string(),
    }
}

/// Nearest-rank percentile of a pre-sorted slice (`0` on empty).
fn percentile(sorted: &[u64], p: u32) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = ((u64::from(p) * (sorted.len() as u64)).div_ceil(100)).max(1) as usize;
    sorted[rank.min(sorted.len()) - 1]
}
