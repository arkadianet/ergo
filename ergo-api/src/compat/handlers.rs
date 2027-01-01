use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::{extract::State, response::IntoResponse, response::Response, Json};
use serde::Deserialize;

use crate::compat::traits::{PoolScanOutcome, PoolTxFilter};
use crate::compat::NodeChainQuery;
use crate::resource_limits::ApiResourceLimits;
use crate::types::ApiSubmitError;

pub async fn info_handler(State(q): State<Arc<dyn NodeChainQuery>>) -> Response {
    Json(q.info()).into_response()
}

/// `/blocks/at/{height}` — Scala emits a JSON array of hex header IDs.
/// Negative or non-numeric heights are rejected by axum's path parser
/// with 400. An out-of-range height yields 200 with an empty array,
/// matching Scala's behavior for unknown heights.
pub async fn block_ids_at_height_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(height): Path<u32>,
) -> Response {
    Json(q.header_ids_at_height(height)).into_response()
}

/// `/blocks/{header_id}` — full block reassembly. Returns 404 with a
/// minimal error body when the header is unknown, malformed-hex, or any
/// required section is missing. Scala emits a structured error here; we
/// match the status code and surface a brief message body.
///
/// A block the node HAS but cannot serialise is a 500, never a 404: a 404
/// asserts the node does not have the block, and a client walking the chain
/// over REST treats that as a permanent hole.
pub async fn block_by_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(header_id): Path<String>,
) -> Response {
    match q.try_full_block_by_id(&header_id) {
        Ok(Some(block)) => Json(block).into_response(),
        Ok(None) => not_found("block not found"),
        Err(detail) => internal_error(&format!("block could not be serialised: {detail}")),
    }
}

/// `/blocks/{headerId}/header` — single header DTO. 404 with the same
/// error envelope as `/blocks/{id}` when missing or the id is malformed.
pub async fn header_by_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(header_id): Path<String>,
) -> Response {
    match q.header_by_id(&header_id) {
        Some(h) => Json(h).into_response(),
        None => not_found("header not found"),
    }
}

/// `/blocks/{headerId}/transactions` — block-transactions section DTO.
/// 404 only when the section is genuinely absent; a stored section that
/// fails to serialise is a 500 (see [`block_by_id_handler`]).
pub async fn block_transactions_by_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(header_id): Path<String>,
) -> Response {
    match q.try_block_transactions_by_id(&header_id) {
        Ok(Some(bt)) => Json(bt).into_response(),
        Ok(None) => not_found("block transactions not found"),
        Err(detail) => internal_error(&format!(
            "block transactions could not be serialised: {detail}"
        )),
    }
}

/// `GET /blocks/{headerId}/proofFor/{txId}` — Merkle proof. 404 when
/// the header is unknown, the block_transactions section is pruned,
/// or the tx is not in the block.
pub async fn proof_for_tx_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path((header_id, tx_id)): Path<(String, String)>,
) -> Response {
    match q.proof_for_tx(&header_id, &tx_id) {
        Some(p) => Json(p).into_response(),
        None => not_found("proof not found"),
    }
}

/// 64 hex chars, either case — mirrors Scala's `modifierId` path
/// directive (Base16-decodable, 32 bytes). Failing this check maps to
/// Scala's `Wrong modifierId format` 400 on the `/nipopow/*` routes.
fn well_formed_modifier_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `GET /nipopow/popowHeaderById/{headerId}` (`NipopowApiRoute.scala:55-57`).
/// Oracle-probed: malformed id → 400 "Wrong modifierId format"; unknown
/// id → 404 with `detail: null`.
pub async fn nipopow_header_by_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(header_id): Path<String>,
) -> Response {
    if !well_formed_modifier_id(&header_id) {
        return bad_request("Wrong modifierId format");
    }
    match q.nipopow_header_by_id(&header_id) {
        Some(ph) => Json(ph).into_response(),
        None => not_found_null(),
    }
}

/// `GET /nipopow/popowHeaderByHeight/{height}` (`NipopowApiRoute.scala:62-64`).
/// Height 0 and past-tip heights 404 with `detail: null` (oracle-probed).
/// Non-numeric / negative heights are rejected by axum's path parser
/// with a plain 400 — same accepted deviation as `/blocks/at/{height}`.
pub async fn nipopow_header_by_height_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(height): Path<u32>,
) -> Response {
    match q.nipopow_header_at_height(height) {
        Some(ph) => Json(ph).into_response(),
        None => not_found_null(),
    }
}

/// `GET /nipopow/proof/{m}/{k}` (`NipopowApiRoute.scala:69-76`).
pub async fn nipopow_proof_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path((m, k)): Path<(u32, u32)>,
) -> Response {
    nipopow_proof_response(q, m, k, None)
}

/// `GET /nipopow/proof/{m}/{k}/{headerId}` (`NipopowApiRoute.scala:81-90`).
pub async fn nipopow_proof_at_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path((m, k, header_id)): Path<(u32, u32, String)>,
) -> Response {
    if !well_formed_modifier_id(&header_id) {
        return bad_request("Wrong modifierId format");
    }
    nipopow_proof_response(q, m, k, Some(&header_id))
}

// Defensive upper bound on `/nipopow/proof/{m}/{k}` params — same pattern
// as MAX_HEADERS on /blocks/headerIds (banner-flagged in openapi). Scala
// serves this route with NO cap, and `m` is the cost amplifier: measured
// against :9053, each unit of `m` adds ~50 KB and ~12 ms (m=100 -> 7 MB /
// 1.7 s; m=1000 -> 51 MB / 12 s), while `k` adds ~1.3 KB/unit. Real NiPoPoW
// params are m~6-30, k~10-50, so these leave an order-of-magnitude margin
// and reject only amplification. Diverges from Scala (which 200s) above
// the cap — an accepted defensive deviation on a non-consensus serve path.
const MAX_NIPOPOW_M: u32 = 100;
const MAX_NIPOPOW_K: u32 = 100;

/// Shared `/nipopow/proof/*` tail. Scala funnels every prover failure
/// into 400 (`onComplete Failure → ApiError.BadRequest`); status codes
/// are oracle-matched, but failure `detail` strings are JVM internals
/// ("None.get", "2") — ours carry meaningful messages instead, an
/// accepted deviation. The `k >= 1` requirement message is matched
/// verbatim ("requirement failed: 0 < 1", oracle-probed).
fn nipopow_proof_response(
    q: Arc<dyn NodeChainQuery>,
    m: u32,
    k: u32,
    header_id_hex: Option<&str>,
) -> Response {
    if k < 1 {
        return bad_request("requirement failed: 0 < 1");
    }
    if m < 1 {
        // Scala fails later inside bestArg with a bare "2"; same status.
        return bad_request("requirement failed: m must be >= 1");
    }
    if m > MAX_NIPOPOW_M || k > MAX_NIPOPOW_K {
        return bad_request(&format!(
            "nipopow proof params exceed cap: m={m} (max {MAX_NIPOPOW_M}), k={k} (max {MAX_NIPOPOW_K})"
        ));
    }
    match q.nipopow_proof(m, k, header_id_hex) {
        Ok(proof) => Json(proof).into_response(),
        Err(detail) => bad_request(&detail),
    }
}

/// `GET /blocks/modifier/{modifierId}` — generic-by-id lookup. Returns
/// 404 for unknown ids (V3 verification: `ApiResponse.scala:30-31`).
/// Body shape on hit is the variant's bare object — see `ScalaBlockSection`.
pub async fn modifier_by_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(modifier_id): Path<String>,
) -> Response {
    match q.modifier_by_id(&modifier_id) {
        Some(s) => Json(s).into_response(),
        None => not_found("modifier not found"),
    }
}

/// `POST /blocks/headerIds` — bulk full-block fetch.
///
/// Body is a JSON array of base16 modifier ids
/// (`ErgoBaseApiRoute.scala:31`). Behaviour mirrors Scala:
/// - any id with malformed hex → 400, entire request rejected
///   (`handleModifierIds` ValidationRejection)
/// - valid hex but not in storage → silently dropped from response
/// - response is `Vec<ScalaFullBlock>` in request order, with missing
///   ids gone (not nulled)
///
/// Repeated ids are answered once (first occurrence). At most
/// [`crate::batch_ids::BlockBatchLimits::max_blocks`] distinct ids are
/// accepted, and a response whose JSON would exceed
/// [`crate::batch_ids::BlockBatchLimits::max_response_bytes`] is refused;
/// both refusals are a 400. Blocks are read and serialized one at a time, so
/// an oversized request stops at the block that crosses the budget.
pub async fn block_by_ids_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    limits: Option<axum::Extension<crate::batch_ids::BlockBatchLimits>>,
    Json(ids): Json<Vec<String>>,
) -> Response {
    let limits = crate::batch_ids::BlockBatchLimits::from_extension(limits);
    let ids = match crate::batch_ids::dedupe_and_cap(ids, limits.max_blocks) {
        Ok(ids) => ids,
        Err(detail) => return bad_request(&detail),
    };
    for id in &ids {
        if !is_valid_modifier_hex(id) {
            return bad_request(&format!("Wrong modifierId format for: {id}"));
        }
    }
    let too_large = || {
        bad_request(&crate::batch_ids::response_too_large(
            limits.max_response_bytes,
        ))
    };
    let mut out = crate::batch_ids::BudgetedJsonArray::new(limits.max_response_bytes);
    for id in &ids {
        if let Some(block) = q.full_block_by_id(id) {
            if out.push(&block).is_err() {
                return too_large();
            }
        }
    }
    match out.finish() {
        Ok(bytes) => crate::batch_ids::json_bytes_response(bytes),
        Err(_) => too_large(),
    }
}

/// Validate that a string is a 64-char lowercase/uppercase hex modifier
/// id. Mirrors `Algos.decode` in `handleModifierIds` — Scala's path
/// directive accepts mixed-case hex, so we do too.
fn is_valid_modifier_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Cap shared by `/blocks`, `/blocks/chainSlice`, and `/blocks/lastHeaders`,
/// matching `BlocksApiRoute.MaxHeaders` (`BlocksApiRoute.scala:27`).
const MAX_HEADERS: i64 = 16_384;

/// `/blocks/lastHeaders/{count}` — Scala caps `count > 16384` with 400
/// (`BlocksApiRoute.scala:159-164`). Negative / non-numeric paths
/// short-circuit at the path extractor with 400.
pub async fn last_headers_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(count): Path<u32>,
) -> Response {
    if (count as i64) > MAX_HEADERS {
        return bad_request(&format!(
            "No more than {MAX_HEADERS} headers can be requested"
        ));
    }
    Json(q.last_headers(count)).into_response()
}

#[derive(Debug, Deserialize)]
pub struct ChainSliceQuery {
    #[serde(default, rename = "fromHeight")]
    pub from_height: Option<i64>,
    #[serde(default, rename = "toHeight")]
    pub to_height: Option<i64>,
}

/// `/blocks/chainSlice?fromHeight=&toHeight=` — Scala defaults
/// `fromHeight=1, toHeight=16384` (`BlocksApiRoute.scala:111-112`),
/// rejects `toHeight < fromHeight` with 400 (`:142-148`). Negative
/// `to_height` falls back to tip in `getChainSlice` (`:95-102`); we
/// pass `u32::MAX` as the sentinel so the bridge's chain-index lookup
/// misses and falls back to tip, identical to Scala's `orElse`.
pub async fn chain_slice_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Query(p): Query<ChainSliceQuery>,
) -> Response {
    let from = p.from_height.unwrap_or(1);
    let to = p.to_height.unwrap_or(MAX_HEADERS);
    if to < from {
        return bad_request("toHeight < fromHeight");
    }
    // Negative `from` is preserved as 0 in u32-land. Scala's predicate
    // `_.height <= fromHeight + 1` then never triggers on positive
    // heights for negative `from`, which collapses to "walk back the
    // 16384 cap from top". The bridge's `from + 1 = 1` predicate plus
    // the 16384 cap reaches the same lo for any tip, so 0 is correct.
    let from_u = from.max(0).min(u32::MAX as i64) as u32;
    let to_u = if to < 0 {
        u32::MAX
    } else {
        to.min(u32::MAX as i64) as u32
    };
    let headers = q.chain_slice(from_u, to_u);
    // A full answer that starts above the first height asked for lost its
    // beginning to the limit. Scala refuses such a range; a range that is only
    // written wide, up to a height above the tip, is answered.
    let first_wanted = i64::from(from_u.saturating_add(1));
    let cut_short = headers.len() as i64 >= MAX_HEADERS
        && headers
            .first()
            .is_some_and(|header| i64::from(header.height) > first_wanted);
    if cut_short {
        return bad_request(&format!(
            "No more than {MAX_HEADERS} headers can be requested"
        ));
    }
    Json(headers).into_response()
}

#[derive(Debug, Deserialize)]
pub struct HeaderIdsQuery {
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

/// `/blocks?limit=&offset=` — Scala defaults `offset=1, limit=50`
/// (`BlocksApiRoute.scala:31`), rejects `offset < 0`, `limit < 0`,
/// and `limit > 16384` with 400 (`:114-124`). `offset` is a **start
/// height**, not a tip-relative skip.
pub async fn header_ids_paged_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Query(p): Query<HeaderIdsQuery>,
) -> Response {
    let offset = p.offset.unwrap_or(1);
    let limit = p.limit.unwrap_or(50);
    if offset < 0 {
        return bad_request("offset is negative");
    }
    if limit < 0 {
        return bad_request("limit is negative");
    }
    if limit > MAX_HEADERS {
        return bad_request(&format!(
            "No more than {MAX_HEADERS} headers can be requested"
        ));
    }
    Json(q.header_ids_paged(limit as u32, offset as u32)).into_response()
}

/// 500 envelope mirroring the not_found shape. Used when the node HOLDS the
/// requested modifier but could not turn it into a response — a condition a
/// 404 would misreport as "the node does not have it".
fn internal_error(detail: &str) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({
            "error": 500,
            "reason": "internal-error",
            "detail": detail
        })),
    )
        .into_response()
}

fn not_found(detail: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": 404,
            "reason": "not-found",
            "detail": detail
        })),
    )
        .into_response()
}

/// 404 with `detail: null` — the exact envelope the Scala node emits on
/// the `/nipopow/*` routes (oracle-probed 2026-07-05: unknown id and
/// out-of-range height both return `{"error":404,"reason":"not-found",
/// "detail":null}`), unlike the `/blocks/*` routes where we surface a
/// brief message string.
fn not_found_null() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": 404,
            "reason": "not-found",
            "detail": serde_json::Value::Null
        })),
    )
        .into_response()
}

/// 400 envelope mirroring the not_found shape. The `detail` carries the
/// Scala-source error string verbatim so clients matching on error
/// substrings see the same surface.
fn bad_request(detail: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": 400,
            "reason": "bad-request",
            "detail": detail
        })),
    )
        .into_response()
}

/// `/peers/all` — every tracked peer.
pub async fn peers_all_handler(State(q): State<Arc<dyn NodeChainQuery>>) -> Response {
    Json(q.peers_all()).into_response()
}

/// `/peers/connected` — peers in `Connected` state (post-handshake).
pub async fn peers_connected_handler(State(q): State<Arc<dyn NodeChainQuery>>) -> Response {
    Json(q.peers_connected()).into_response()
}

/// `GET /peers/blacklisted` — `{"addresses": [...]}` host-only list.
pub async fn peers_blacklisted_handler(State(q): State<Arc<dyn NodeChainQuery>>) -> Response {
    Json(q.peers_blacklisted()).into_response()
}

/// `GET /peers/status` — `{lastIncomingMessage, currentSystemTime}`
/// freshness probe.
pub async fn peers_status_handler(State(q): State<Arc<dyn NodeChainQuery>>) -> Response {
    Json(q.peers_status()).into_response()
}

/// `GET /peers/syncInfo` — per-peer sync-state array.
pub async fn peers_sync_info_handler(State(q): State<Arc<dyn NodeChainQuery>>) -> Response {
    Json(q.peers_sync_info()).into_response()
}

/// `GET /peers/trackInfo` — `{numRequested, numReceived, numFailed}`
/// counters.
pub async fn peers_track_info_handler(State(q): State<Arc<dyn NodeChainQuery>>) -> Response {
    Json(q.peers_track_info()).into_response()
}

fn pool_budget_error(reason: &str, detail: String) -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        Json(ApiSubmitError {
            error: StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
            reason: reason.to_string(),
            detail: Some(detail),
        }),
    )
        .into_response()
}

fn finish_pool_array(
    out: crate::batch_ids::BudgetedJsonArray,
    outcome: PoolScanOutcome,
    budget: usize,
    item_limit_is_error: bool,
) -> Response {
    match outcome {
        PoolScanOutcome::Complete => match out.finish() {
            Ok(bytes) => crate::batch_ids::json_bytes_response(bytes),
            Err(_) => pool_budget_error(
                "response-too-large",
                format!("mempool response exceeds the configured {budget}-byte output budget"),
            ),
        },
        PoolScanOutcome::ItemLimit if !item_limit_is_error => match out.finish() {
            Ok(bytes) => crate::batch_ids::json_bytes_response(bytes),
            Err(_) => pool_budget_error(
                "response-too-large",
                format!("mempool response exceeds the configured {budget}-byte output budget"),
            ),
        },
        PoolScanOutcome::ItemLimit => pool_budget_error(
            "result-limit-exceeded",
            "mempool result exceeds the configured item budget".to_string(),
        ),
        PoolScanOutcome::Cancelled => pool_budget_error(
            "response-too-large",
            format!("mempool response exceeds the configured {budget}-byte output budget"),
        ),
        PoolScanOutcome::ScanLimit => pool_budget_error(
            "scan-budget-exceeded",
            "mempool scan exceeds the configured work budget".to_string(),
        ),
    }
}

fn render_pool_filtered(
    chain: Arc<dyn NodeChainQuery>,
    filter: PoolTxFilter<'_>,
    limits: ApiResourceLimits,
) -> Response {
    let mut out = crate::batch_ids::BudgetedJsonArray::new(limits.max_mempool_response_bytes);
    let outcome = chain.pool_txs_bounded(
        0,
        limits.max_mempool_result_items,
        limits.max_mempool_scan_rows,
        limits.max_mempool_scan_bytes,
        Some(&filter),
        &mut |tx| out.push(&tx).is_ok(),
    );
    finish_pool_array(out, outcome, limits.max_mempool_response_bytes, true)
}

/// `/transactions/unconfirmed/transactionIds` — array of pool tx ids.
pub async fn pool_tx_ids_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    limits: Option<axum::Extension<ApiResourceLimits>>,
) -> Response {
    let limits = ApiResourceLimits::from_extension(limits);
    let mut out = crate::batch_ids::BudgetedJsonArray::new(limits.max_mempool_response_bytes);
    let outcome = q.pool_tx_ids_bounded(
        limits.max_mempool_result_items,
        limits.max_mempool_scan_rows,
        limits.max_mempool_scan_bytes,
        None,
        &mut |id| out.push(&id).is_ok(),
    );
    finish_pool_array(out, outcome, limits.max_mempool_response_bytes, true)
}

/// `HEAD /transactions/unconfirmed/{txId}` — 200 if pooled else 404,
/// no body either way (HEAD semantics).
pub async fn pool_contains_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(tx_id): Path<String>,
) -> Response {
    let status = if q.pool_contains(&tx_id) {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    };
    (status, ()).into_response()
}

/// `GET /transactions/unconfirmed/{txId}` — returns 400 with the
/// standard `ApiSubmitError` envelope and a "use byTransactionId"
/// hint detail. Matches Scala 6.0.3RC1: the same path serves HEAD
/// as a presence probe; GET is rejected because the full-tx GET
/// lives at `/byTransactionId/{txId}`. Without this handler axum
/// would surface 405 on GET, which differs from Scala (parity probe
/// 2026-05-19).
pub async fn pool_contains_get_hint_handler(Path(_tx_id): Path<String>) -> Response {
    api_error_400(
        "deserialize",
        Some(
            "GET on /transactions/unconfirmed/{txId} is reserved for HEAD presence probes; \
             use /transactions/unconfirmed/byTransactionId/{txId} for the full transaction"
                .to_string(),
        ),
    )
}

/// `GET /transactions/unconfirmed?offset=&limit=` — paged list of
/// full unconfirmed transactions. Scala defaults: `offset=0,
/// limit=50`. This transport applies the node's result, scan, and output
/// budgets while preserving offset/limit ordering.
pub async fn pool_txs_paged_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    limits: Option<axum::Extension<ApiResourceLimits>>,
    axum::extract::Query(p): axum::extract::Query<PoolPagingParams>,
) -> Response {
    let limits = ApiResourceLimits::from_extension(limits);
    let offset = p.offset.unwrap_or(0);
    let limit = p.limit.unwrap_or(50);
    if limit == 0 {
        return Json(Vec::<crate::compat::types::ScalaUnconfirmedTransaction>::new())
            .into_response();
    }
    let item_cap = limit.min(limits.max_mempool_result_items);
    let mut out = crate::batch_ids::BudgetedJsonArray::new(limits.max_mempool_response_bytes);
    let outcome = q.pool_txs_bounded(
        offset,
        item_cap,
        limits.max_mempool_scan_rows,
        limits.max_mempool_scan_bytes,
        None,
        &mut |tx| out.push(&tx).is_ok(),
    );
    finish_pool_array(out, outcome, limits.max_mempool_response_bytes, false)
}

#[derive(serde::Deserialize, Default)]
pub struct PoolPagingParams {
    pub offset: Option<u32>,
    pub limit: Option<u32>,
}

/// `GET /transactions/unconfirmed/byTransactionId/{txId}` — full
/// `ScalaTransaction` for a single pooled tx. `None` → 404 with the
/// standard `ApiError` envelope.
pub async fn pool_tx_by_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    limits: Option<axum::Extension<ApiResourceLimits>>,
    Path(tx_id): Path<String>,
) -> Response {
    match q.pool_tx_by_id(&tx_id) {
        Some(tx) => {
            let limits = ApiResourceLimits::from_extension(limits);
            match crate::batch_ids::budgeted_json_bytes(&tx, limits.max_mempool_response_bytes) {
                Ok(bytes) => crate::batch_ids::json_bytes_response(bytes),
                Err(_) => pool_budget_error(
                    "response-too-large",
                    format!(
                        "mempool response exceeds the configured {}-byte output budget",
                        limits.max_mempool_response_bytes
                    ),
                ),
            }
        }
        None => not_found("unconfirmed transaction not found"),
    }
}

/// `POST /transactions/unconfirmed/byTransactionIds` — which requested ids
/// are pooled. Scala answers `pool.getAll.filter(tx => ids.contains(tx.id))
/// .map(_.id)`: a (possibly empty) array of matching ids in pool order, each
/// once, compared as exact strings.
pub async fn pool_txs_by_ids_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    limits: Option<axum::Extension<ApiResourceLimits>>,
    Json(ids): Json<Vec<String>>,
) -> Response {
    let requested: std::collections::HashSet<&str> = ids.iter().map(String::as_str).collect();
    let requested: std::collections::HashSet<String> =
        requested.into_iter().map(str::to_string).collect();
    let limits = ApiResourceLimits::from_extension(limits);
    let mut out = crate::batch_ids::BudgetedJsonArray::new(limits.max_mempool_response_bytes);
    let outcome = q.pool_tx_ids_bounded(
        limits.max_mempool_result_items,
        limits.max_mempool_scan_rows,
        limits.max_mempool_scan_bytes,
        Some(&PoolTxFilter::Ids(&requested)),
        &mut |id| out.push(&id).is_ok(),
    );
    finish_pool_array(out, outcome, limits.max_mempool_response_bytes, true)
}

/// `GET /transactions/unconfirmed/size` — bare JSON integer.
pub async fn pool_size_handler(State(q): State<Arc<dyn NodeChainQuery>>) -> Response {
    Json(q.pool_size()).into_response()
}

/// Parse a Scala `fromJsonOrPlain`-style hex body into bytes.
///
/// Algorithm (matches Scala's `fromJsonOrPlain` semantics):
/// 1. Try to parse the body as JSON.
/// 2. If parse succeeds AND the value is a JSON string → use it.
/// 3. If parse succeeds AND the value is any other JSON type
///    (number, array, object, bool, null) → 400 `deserialize`.
/// 4. If parse fails → treat the body as raw plain hex.
///
/// The strict middle branch matters: a body like `1234` is BOTH
/// valid JSON (a number) AND valid hex (`[0x12, 0x34]`). Scala
/// rejects it because the route contract is "JSON-quoted hex
/// string OR plain hex"; an unquoted-but-JSON-parseable number is
/// ambiguous and the strict path matches Scala's behavior.
///
/// Both JSON-shape failures (non-string JSON) and hex-decode
/// failures surface as 400 with the standard `ApiSubmitError`
/// envelope so the whole `/transactions/*` parse-failure surface
/// stays uniform.
fn parse_hex_body(body: &[u8], field_name: &str) -> Result<Vec<u8>, Box<Response>> {
    let trimmed: &[u8] = {
        let s = body
            .iter()
            .position(|c| !c.is_ascii_whitespace())
            .unwrap_or(body.len());
        let e = body
            .iter()
            .rposition(|c| !c.is_ascii_whitespace())
            .map(|p| p + 1)
            .unwrap_or(s);
        &body[s..e]
    };
    let hex_str: String = match serde_json::from_slice::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(other) => {
            let actual = match other {
                serde_json::Value::Null => "null",
                serde_json::Value::Bool(_) => "bool",
                serde_json::Value::Number(_) => "number",
                serde_json::Value::Array(_) => "array",
                serde_json::Value::Object(_) => "object",
                serde_json::Value::String(_) => unreachable!(),
            };
            return Err(Box::new(api_error_400(
                "deserialize",
                Some(format!(
                    "{field_name} must be a JSON-quoted hex string or raw hex; got JSON {actual}",
                )),
            )));
        }
        Err(_) => match std::str::from_utf8(trimmed) {
            Ok(s) => s.to_string(),
            Err(e) => {
                return Err(Box::new(api_error_400(
                    "deserialize",
                    Some(format!("{field_name} body is not valid UTF-8 hex: {e}")),
                )));
            }
        },
    };
    hex::decode(hex_str.trim()).map_err(|e| {
        Box::new(api_error_400(
            "deserialize",
            Some(format!("{field_name} hex decode failed: {e}")),
        ))
    })
}

/// Same as [`parse_hex_body`] but additionally requires the decoded
/// bytes to be exactly 32 bytes — used by `byBoxId` / `byTokenId`
/// which take a 32-byte modifier id.
fn parse_id_body(body: &[u8], field_name: &str) -> Result<[u8; 32], Box<Response>> {
    let bytes = parse_hex_body(body, field_name)?;
    bytes.as_slice().try_into().map_err(|_| {
        Box::new(api_error_400(
            "deserialize",
            Some(format!(
                "{field_name} must decode to exactly 32 bytes, got {} bytes",
                bytes.len(),
            )),
        ))
    })
}

fn api_error_400(reason: &str, detail: Option<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(ApiSubmitError {
            error: StatusCode::BAD_REQUEST.as_u16(),
            reason: reason.to_string(),
            detail,
        }),
    )
        .into_response()
}

/// `POST /transactions/unconfirmed/byErgoTree` — pool txs whose
/// outputs include a box paying to the supplied ergoTree. Body is
/// hex (`fromJsonOrPlain` — accepts either JSON-quoted or
/// unquoted), matching the broader `/transactions/*` parse
/// convention. Returns a bare JSON array; bad hex maps to 400
/// `deserialize` before reaching the bridge.
pub async fn pool_txs_by_ergo_tree_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    limits: Option<axum::Extension<ApiResourceLimits>>,
    body: Bytes,
) -> Response {
    let bytes = match parse_hex_body(&body, "ergoTree") {
        Ok(b) => b,
        Err(resp) => return *resp,
    };
    render_pool_filtered(
        q,
        PoolTxFilter::ErgoTree(&bytes),
        ApiResourceLimits::from_extension(limits),
    )
}

/// `POST /transactions/unconfirmed/byBoxId` — pool txs that spend
/// the supplied 32-byte box id (input-side match). Wallets use
/// this to detect that a known unspent box has been picked up by
/// a pending tx.
pub async fn pool_txs_by_box_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    limits: Option<axum::Extension<ApiResourceLimits>>,
    body: Bytes,
) -> Response {
    let id = match parse_id_body(&body, "boxId") {
        Ok(b) => b,
        Err(resp) => return *resp,
    };
    render_pool_filtered(
        q,
        PoolTxFilter::BoxId(&id),
        ApiResourceLimits::from_extension(limits),
    )
}

/// A box id path segment: 64 hex characters. Anything else is 400 with
/// the reference node's message (`TransactionsApiRoute.scala:39-46`).
fn parse_path_box_id(value: &str) -> Result<[u8; 32], Box<Response>> {
    hex::decode(value)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| {
            Box::new(bad_request(&format!(
                "boxId {value} is invalid, it should be 64 chars long hex string"
            )))
        })
}

/// `GET /transactions/unconfirmed/inputs/byBoxId/{boxId}` — the pool input
/// spending the box, its `boxId` and `spendingProof` followed by the spent
/// box's fields. 404 when no pool transaction spends a committed box with
/// that id; 500 when the store or a stored record cannot be read.
pub async fn pool_input_by_box_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(box_id): Path<String>,
) -> Response {
    let id = match parse_path_box_id(&box_id) {
        Ok(id) => id,
        Err(response) => return *response,
    };
    match q.pool_input_by_box_id(&id) {
        Ok(Some((input, spent))) => match input_with_box(&input, &spent) {
            Some(body) => Json(body).into_response(),
            None => internal_error("pool input could not be encoded"),
        },
        Ok(None) => not_found_null(),
        Err(error) => internal_error(&format!("pool input could not be read: {error}")),
    }
}

/// The input's fields, then the box's (the box's value wins on a shared
/// key, as circe's `deepMerge` does).
fn input_with_box(
    input: &crate::compat::types::ScalaInput,
    spent: &crate::compat::types::ScalaOutput,
) -> Option<serde_json::Value> {
    let serde_json::Value::Object(mut merged) = serde_json::to_value(input).ok()? else {
        return None;
    };
    let serde_json::Value::Object(fields) = serde_json::to_value(spent).ok()? else {
        return None;
    };
    for (key, value) in fields {
        merged.insert(key, value);
    }
    Some(serde_json::Value::Object(merged))
}

/// `GET /transactions/unconfirmed/outputs/byBoxId/{boxId}` — the pool output
/// with that id. 404 when no pool transaction creates it; 500 when the
/// pool box cannot be encoded.
pub async fn pool_output_by_box_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(box_id): Path<String>,
) -> Response {
    let id = match parse_path_box_id(&box_id) {
        Ok(id) => id,
        Err(response) => return *response,
    };
    match q.pool_output_by_box_id(&id) {
        Ok(Some(output)) => Json(output).into_response(),
        Ok(None) => not_found_null(),
        Err(error) => internal_error(&format!("pool output could not be read: {error}")),
    }
}

/// Query of the paged pool-output routes: `offset` default 0, `limit`
/// default 50, both signed 32-bit as in `txPaging`
/// (`TransactionsApiRoute.scala:36`). Other values are rejected with 400.
#[derive(Deserialize, Default)]
pub struct PoolOutputPaging {
    pub offset: Option<i32>,
    pub limit: Option<i32>,
}

impl PoolOutputPaging {
    /// Scala's `slice(offset, offset + limit)`: a negative offset counts as 0,
    /// and an end before the start leaves nothing.
    fn page<T>(&self, items: Vec<T>) -> Vec<T> {
        let offset = i64::from(self.offset.unwrap_or(0));
        let limit = i64::from(self.limit.unwrap_or(50));
        let from = offset.max(0);
        let to = (offset + limit).max(0);
        if to <= from {
            return Vec::new();
        }
        let skip = usize::try_from(from).unwrap_or(usize::MAX);
        let take = usize::try_from(to - from).unwrap_or(usize::MAX);
        items.into_iter().skip(skip).take(take).collect()
    }
}

/// The pool boxes passing `keep`, or the 500 for a pool that cannot be read.
fn pool_boxes_where(
    q: &dyn NodeChainQuery,
    keep: impl Fn(&crate::compat::types::ScalaOutput) -> bool,
) -> Result<Vec<crate::compat::types::ScalaOutput>, Box<Response>> {
    match q.pool_output_boxes() {
        Ok(boxes) => Ok(boxes.into_iter().filter(|b| keep(b)).collect()),
        Err(error) => Err(Box::new(internal_error(&format!(
            "pool outputs could not be read: {error}"
        )))),
    }
}

/// `POST /transactions/unconfirmed/outputs/byErgoTree` — pool outputs whose
/// script hex equals the body, a JSON string (`TransactionsApiRoute.scala:
/// 366-378`). Paged by `offset` and `limit`. A body that is not a JSON string
/// is 400; a string that is no script of the pool is an empty list.
pub async fn pool_outputs_by_ergo_tree_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    axum::extract::Query(paging): axum::extract::Query<PoolOutputPaging>,
    body: Bytes,
) -> Response {
    let tree = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(serde_json::Value::String(tree)) => tree,
        Ok(_) => return bad_request("Got value in the body with wrong type, expecting string"),
        Err(e) => return bad_request(&format!("invalid JSON body: {e}")),
    };
    match pool_boxes_where(q.as_ref(), |b| b.ergo_tree == tree) {
        Ok(boxes) => Json(paging.page(boxes)).into_response(),
        Err(response) => *response,
    }
}

/// `GET /transactions/unconfirmed/outputs/byTokenId/{tokenId}` — every pool
/// output that holds the token, unpaged (`TransactionsApiRoute.scala:381-387`).
/// A token id that is not 64 hex characters is 400.
pub async fn pool_outputs_by_token_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(token_id): Path<String>,
) -> Response {
    let Some(id) = hex::decode(&token_id)
        .ok()
        .filter(|bytes| bytes.len() == 32)
    else {
        return bad_request(&format!(
            "tokenId {token_id} is invalid, it should be 64 chars long hex string"
        ));
    };
    let id = hex::encode(id);
    match pool_boxes_where(q.as_ref(), |b| {
        b.assets
            .iter()
            .any(|a| a.token_id.eq_ignore_ascii_case(&id))
    }) {
        Ok(boxes) => Json(boxes).into_response(),
        Err(response) => *response,
    }
}

/// `POST /transactions/unconfirmed/outputs/byRegisters` — pool outputs that
/// hold every register of the body, `{"R4": "<hex>", ...}`
/// (`TransactionsApiRoute.scala:390-405`). Paged by `offset` and `limit`. A body
/// that is no map of `R4..R9` to hex, or an empty map, is 400. Values are
/// compared as the bytes the register is stored with.
pub async fn pool_outputs_by_registers_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    axum::extract::Query(paging): axum::extract::Query<PoolOutputPaging>,
    body: Bytes,
) -> Response {
    let registers: BTreeMap<String, String> = match serde_json::from_slice(&body) {
        Ok(m) => m,
        Err(e) => return bad_request(&format!("invalid registers map: {e}")),
    };
    if registers.is_empty() {
        return bad_request("Registers filter cannot be empty");
    }
    let mut wanted = Vec::with_capacity(registers.len());
    for (name, value) in &registers {
        if !matches!(name.as_str(), "R4" | "R5" | "R6" | "R7" | "R8" | "R9") {
            return bad_request(&format!("{name} is not a non-mandatory register id"));
        }
        match hex::decode(value) {
            Ok(bytes) if !bytes.is_empty() => wanted.push((name.as_str(), hex::encode(bytes))),
            _ => return bad_request(&format!("register {name} is not a hex serialized value")),
        }
    }
    let held = |b: &crate::compat::types::ScalaOutput| {
        wanted.iter().all(|(name, hex)| {
            b.additional_registers
                .get(*name)
                .is_some_and(|actual| actual.eq_ignore_ascii_case(hex))
        })
    };
    match pool_boxes_where(q.as_ref(), held) {
        Ok(boxes) => Json(paging.page(boxes)).into_response(),
        Err(response) => *response,
    }
}

/// `POST /transactions/unconfirmed/byTokenId` — pool txs whose
/// outputs include the supplied 32-byte token id (either as a new
/// asset entry or carried through from an input). DEX UIs use
/// this to track pending swaps for a specific token.
pub async fn pool_txs_by_token_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    limits: Option<axum::Extension<ApiResourceLimits>>,
    body: Bytes,
) -> Response {
    let id = match parse_id_body(&body, "tokenId") {
        Ok(b) => b,
        Err(resp) => return *resp,
    };
    render_pool_filtered(
        q,
        PoolTxFilter::TokenId(&id),
        ApiResourceLimits::from_extension(limits),
    )
}

/// `POST /transactions/unconfirmed/byRegisters` — pool txs with
/// at least one output whose `additionalRegisters` map contains
/// every (name, hex) pair in the request. Body shape:
/// `{"R4": "0e2010..", "R5": "..."}`. Protocol indexers use this
/// to track pending txs that touch a specific register value
/// (e.g. an oracle box update).
pub async fn pool_txs_by_registers_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    limits: Option<axum::Extension<ApiResourceLimits>>,
    body: Bytes,
) -> Response {
    let registers: BTreeMap<String, String> = match serde_json::from_slice(&body) {
        Ok(m) => m,
        Err(e) => {
            return api_error_400("deserialize", Some(format!("invalid registers map: {e}")));
        }
    };
    let Some(filter) = crate::compat::traits::parse_pool_register_filter(&registers) else {
        return Json(Vec::<crate::compat::types::ScalaUnconfirmedTransaction>::new())
            .into_response();
    };
    render_pool_filtered(
        q,
        PoolTxFilter::Registers(&filter),
        ApiResourceLimits::from_extension(limits),
    )
}

#[derive(Deserialize)]
pub struct PoolHistogramParams {
    pub bins: Option<u32>,
    pub maxtime: Option<u64>,
}

/// `GET /transactions/poolHistogram?bins=&maxtime=` — wait-time
/// histogram of the pool. Bare JSON array of `ScalaFeeHistogramBin`.
/// OpenAPI defaults: `bins=10`, `maxtime=60000` (ms).
pub async fn pool_fee_histogram_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Query(p): Query<PoolHistogramParams>,
) -> Response {
    let bins = p.bins.unwrap_or(10);
    let maxtime = p.maxtime.unwrap_or(60_000);
    Json(q.pool_fee_histogram(bins, maxtime)).into_response()
}

#[derive(Deserialize)]
pub struct PoolFeeParams {
    #[serde(rename = "waitTime")]
    pub wait_time: Option<u32>,
    #[serde(rename = "txSize")]
    pub tx_size: Option<u32>,
}

/// `GET /transactions/getFee?waitTime=<minutes>&txSize=<bytes>` —
/// recommended fee in nanoErgs. Bare JSON integer response.
/// Defaults match the Scala OpenAPI: `waitTime=1`, `txSize=100`.
pub async fn pool_recommended_fee_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Query(p): Query<PoolFeeParams>,
) -> Response {
    let wait = p.wait_time.unwrap_or(1);
    let size = p.tx_size.unwrap_or(100);
    Json(q.pool_recommended_fee(wait, size)).into_response()
}

#[derive(Deserialize)]
pub struct PoolWaitParams {
    pub fee: Option<u64>,
    #[serde(rename = "txSize")]
    pub tx_size: Option<u32>,
}

/// `GET /transactions/waitTime?fee=<nanoErgs>&txSize=<bytes>` —
/// expected wait in milliseconds. Bare JSON integer response.
/// Defaults match the Scala OpenAPI: `fee=1`, `txSize=100`.
pub async fn pool_wait_time_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Query(p): Query<PoolWaitParams>,
) -> Response {
    let fee = p.fee.unwrap_or(1);
    let size = p.tx_size.unwrap_or(100);
    Json(q.pool_expected_wait_time_ms(fee, size)).into_response()
}

/// `/utxo/byId/{boxId}` — single UTXO by id. Scala wraps the lookup in
/// `ApiResponse(Option)` (`UtxoApiRoute.scala:65-71`), so `None` →
/// 404 with the standard error envelope. Malformed-hex ids fail
/// `parse_box_id` upstream and surface as 404 too — matching Scala's
/// `Base16.decode(id).get` which throws on bad hex and bubbles up as a
/// not-found, not a 400.
pub async fn utxo_box_by_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(box_id): Path<String>,
) -> Response {
    match q.utxo_box_by_id(&box_id) {
        Some(out) => Json(out).into_response(),
        None => not_found("utxo box not found"),
    }
}

/// `/utxo/byIdBinary/{boxId}` — `{boxId, bytes}` envelope.
/// Same `Option` semantics as `byId` (`UtxoApiRoute.scala:73-85`).
pub async fn utxo_box_bytes_by_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(box_id): Path<String>,
) -> Response {
    match q.utxo_box_bytes_by_id(&box_id) {
        Some(env) => Json(env).into_response(),
        None => not_found("utxo box not found"),
    }
}

/// `/utxo/genesis` — the genesis state boxes. Scala returns a non-Optional
/// `Seq[ErgoBox]` (`UtxoApiRoute.scala:87-89`,
/// `ErgoState.scala:262-264`); the route always emits 200, even for an
/// (unreachable in practice) empty vector.
pub async fn utxo_genesis_handler(State(q): State<Arc<dyn NodeChainQuery>>) -> Response {
    Json(q.utxo_genesis_boxes()).into_response()
}

/// `/utxo/withPool/byId/{boxId}` — committed UTXO + mempool overlay.
/// Same `Option`/404 envelope as `/utxo/byId`; the bridge consults the
/// chain store first, then falls back to the snapshot's pool overlay.
pub async fn utxo_with_pool_box_by_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(box_id): Path<String>,
) -> Response {
    match q.utxo_with_pool_box_by_id(&box_id) {
        Some(out) => Json(out).into_response(),
        None => not_found("utxo box not found"),
    }
}

/// `/utxo/withPool/byIdBinary/{boxId}` — `{boxId, bytes}` envelope with
/// mempool overlay. Same `None` rules as `byIdBinary`.
pub async fn utxo_with_pool_box_bytes_by_id_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Path(box_id): Path<String>,
) -> Response {
    match q.utxo_with_pool_box_bytes_by_id(&box_id) {
        Some(env) => Json(env).into_response(),
        None => not_found("utxo box not found"),
    }
}

/// `POST /utxo/withPool/byIds` — batch overlay lookup. Always 200 with a
/// JSON array of resolved boxes; misses are silently dropped to match
/// Scala's `flatMap`-based filtering (`UtxoApiRoute.scala:41-48`).
///
/// Repeated ids are answered once; at most
/// [`crate::batch_ids::MAX_LOOKUP_IDS`] distinct ids per request (400 above).
pub async fn utxo_with_pool_boxes_by_ids_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    Json(ids): Json<Vec<String>>,
) -> Response {
    let ids = match crate::batch_ids::dedupe_and_cap(ids, crate::batch_ids::MAX_LOOKUP_IDS) {
        Ok(ids) => ids,
        Err(detail) => return bad_request(&detail),
    };
    Json(q.utxo_with_pool_boxes_by_ids(&ids)).into_response()
}

/// The block whose state root a box proof belongs to. The body has no field
/// for it, as in the Scala node.
pub const PROOF_HEADER_ID: HeaderName = HeaderName::from_static("x-ergo-header-id");

/// `POST /utxo/getBoxesBinaryProof` — the batch proof that each box is, or is
/// not, in the UTXO set, as a hex string (`UtxoApiRoute.scala`,
/// `UtxoStateReader.generateBatchProofForBoxes`).
///
/// Scala leaves out an id it cannot look up (wrong length, or an end of the key
/// space) without a word, and the proof then fails at the client; here that is
/// a 400.
pub async fn utxo_boxes_binary_proof_handler(
    State(q): State<Arc<dyn NodeChainQuery>>,
    ids: Result<Json<Vec<String>>, JsonRejection>,
) -> Response {
    use crate::batch_ids::{provable_box_id, too_many, MAX_BOX_PROOF_IDS};
    let ids = match ids {
        Ok(Json(ids)) => ids,
        Err(rejection) => return bad_request(&rejection.body_text()),
    };
    if ids.len() > MAX_BOX_PROOF_IDS {
        return bad_request(&too_many(MAX_BOX_PROOF_IDS));
    }
    let mut keys = Vec::with_capacity(ids.len());
    for (index, id) in ids.iter().enumerate() {
        let mut key = [0; 32];
        if hex::decode_to_slice(id, &mut key).is_err() || !provable_box_id(&key) {
            return bad_request(&format!("Item {index} of the list is not a box id"));
        }
        keys.push(key);
    }
    let detail = match q.prove_boxes(&keys) {
        Ok(Some(found)) => {
            let header_id = HeaderValue::from_str(&hex::encode(found.header_id));
            return (
                [(PROOF_HEADER_ID, header_id.expect("hex is a header value"))],
                Json(hex::encode(found.proof)),
            )
                .into_response();
        }
        Ok(None) => "the node has no UTXO set yet",
        Err(crate::compat::ChainReadError::BoxProofReadLimit) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": 422,
                    "reason": "box-proof-read-limit",
                    "detail": "This proof needs too many state reads. Request fewer boxes or use another node."
                })),
            )
                .into_response();
        }
        Err(error) => {
            tracing::warn!(%error, "box proof failed");
            "the state could not be read; retry shortly"
        }
    };
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": 503,
            "reason": "state-unavailable",
            "detail": detail
        })),
    )
        .into_response()
}
