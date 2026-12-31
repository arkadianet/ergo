//! `boxes/*` reads — by-id, by-address, by-ergo-tree, by-template and by-token;
//! `state=unspent` selects the unspent boxes of a list.
//!
//! This group OWNS the canonical box shape: every response converges on the ONE
//! [`V1Box`](super::dto::V1Box) the transactions group defined. Handlers adapt
//! the existing indexer readers
//! (`address_boxes_paged`, `token_unspent_paged`, …) and pool overlays
//! (`pool_unspent_for_*`) into the v1 envelope + cursor, gating every read on
//! the extra index (`indexer_disabled` / `_syncing` / `_halted`).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ergo_indexer_types::types::IndexedErgoBox;
use ergo_indexer_types::{BoxId, BoxOwner, IndexerQuery, Slice, SortDir, TemplateHash, TokenId};
use ergo_ser::address::decode_address_to_tree_bytes;
use ergo_ser::ergo_tree::tree_hash_from_bytes;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::dto::{v1box_from_indexed_box, Collection, V1Box};
use super::extract::{V1Json, V1Query};
use super::{index_from_cursor, index_page, parse_direction, parse_id32, V1State};
use crate::batch_ids::{provable_box_id, too_many, MAX_BOX_PROOF_IDS};
use crate::blockchain::{
    pool_unspent_for_template, pool_unspent_for_token, pool_unspent_for_tree, script_key,
};
use crate::v1::blocking::ReadLane;
use crate::v1::cursor::{clamp_limit, decode_opt_cursor, encode_cursor, Page};
use crate::v1::error::{v1_error, Reason, V1Error};

/// Default page size and hard cap for this group (§2.2 — a deliberate
/// tightening vs the compat `MAX_ITEMS = 16384`).
const DEFAULT_LIMIT: u32 = 20;
const MAX_LIMIT: u32 = 500;

// ----- query payloads -----------------------------------------------------

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SingleBoxQuery {
    #[serde(default)]
    decode: Option<bool>,
}

/// POST body for the by-ergo-tree routes (a tree is too long for a path
/// segment — Scala made the same call).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ErgoTreeBody {
    ergo_tree: String,
}

/// Query of the box lists. `state=unspent` answers from the unspent index and
/// alone accepts the two mempool options.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxListQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    order: Option<String>,
    decode: Option<bool>,
    state: Option<String>,
    include_unconfirmed: Option<bool>,
    exclude_mempool_spent: Option<bool>,
}

impl BoxListQuery {
    /// Whether only unspent boxes are asked for.
    fn unspent_only(&self) -> Result<bool, Box<Response>> {
        let unspent = match self.state.as_deref() {
            None | Some("all") => false,
            Some("unspent") => true,
            Some(_) => {
                return Err(Box::new(v1_error(
                    Reason::InvalidParams,
                    "state must be `all` or `unspent`",
                    "omit `state` for every box, spent ones included",
                )))
            }
        };
        if !unspent && (self.include_unconfirmed.is_some() || self.exclude_mempool_spent.is_some())
        {
            return Err(Box::new(v1_error(
                Reason::InvalidParams,
                "include_unconfirmed and exclude_mempool_spent need state=unspent",
                "add `state=unspent`, or drop the mempool options",
            )));
        }
        Ok(unspent)
    }
}

// ----- error helpers ------------------------------------------------------

fn invalid_box_id() -> Response {
    v1_error(
        Reason::InvalidBoxId,
        "box_id is not a 64-character lowercase hex string",
        "supply an unprefixed hex box id",
    )
}

fn invalid_token_id() -> Response {
    v1_error(
        Reason::InvalidTokenId,
        "token_id is not a 64-character lowercase hex string",
        "supply an unprefixed hex token id",
    )
}

fn invalid_template_hash() -> Response {
    v1_error(
        Reason::InvalidHex,
        "template_hash is not a 64-character lowercase hex string",
        "supply the blake2b256 template hash as unprefixed hex",
    )
}

fn invalid_ergo_tree(detail: impl Into<String>) -> Response {
    v1_error(
        Reason::InvalidErgoTree,
        "ergo_tree is not valid hex or not a parseable tree",
        detail,
    )
}

fn invalid_address(detail: &str) -> Response {
    v1_error(
        Reason::InvalidAddress,
        "address is not valid base58 for this network",
        detail.to_string(),
    )
}

fn box_not_found() -> Response {
    v1_error(
        Reason::BoxNotFound,
        "no box with that id",
        "the id is well-formed but unknown to this node",
    )
}

fn assemble_failed(detail: String) -> Response {
    v1_error(
        Reason::InternalError,
        "failed to assemble the box response",
        detail,
    )
}

/// The bytes of a hex-encoded ErgoTree that parses; `400 invalid_ergo_tree`
/// otherwise.
fn decode_ergo_tree(hex_str: &str) -> Result<Vec<u8>, Box<Response>> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| Box::new(invalid_ergo_tree(format!("hex decode: {e}"))))?;
    match tree_hash_from_bytes(&bytes) {
        Ok(_) => Ok(bytes),
        Err(e) => Err(Box::new(invalid_ergo_tree(e.to_string()))),
    }
}

// ----- shared render paths ------------------------------------------------

/// Project a fetched page of indexer boxes into the canonical [`V1Box`] shape,
/// reading the tip once for the confirmation math.
fn project_boxes(
    state: &V1State,
    rows: Vec<IndexedErgoBox>,
    decode: bool,
) -> Result<Vec<V1Box>, String> {
    let best = state.read.sync().best_full_block_height;
    rows.iter()
        .map(|b| v1box_from_indexed_box(state.network, b, best, decode))
        .collect()
}

/// The boxes a list holds, resolved off the runtime: the key of a script is
/// looked up in the index.
type OwnerOf = Box<dyn FnOnce(&dyn IndexerQuery) -> BoxOwner + Send>;

fn script_owner(script: Vec<u8>) -> OwnerOf {
    Box::new(move |indexer| BoxOwner::Address(script_key(indexer, &script)))
}

/// One page of a box list, whole or with `state=unspent`.
async fn render_boxes(
    state: &V1State,
    idx: Arc<dyn IndexerQuery>,
    q: &BoxListQuery,
    owner: OwnerOf,
) -> Response {
    match q.unspent_only() {
        Err(e) => *e,
        Ok(true) => render_unspent_page(state, idx, q, owner).await,
        Ok(false) => render_box_page(state, idx, q, owner).await,
    }
}

async fn render_box_page(
    state: &V1State,
    idx: Arc<dyn IndexerQuery>,
    q: &BoxListQuery,
    owner: OwnerOf,
) -> Response {
    let dir = match parse_direction(q.order.as_deref()) {
        Ok(d) => d,
        Err(e) => return *e,
    };
    let after = match index_from_cursor(q.cursor.as_deref()) {
        Ok(after) => after,
        Err(e) => return *e,
    };
    let limit = clamp_limit(q.limit, DEFAULT_LIMIT, MAX_LIMIT);
    let decode = q.decode.unwrap_or(false);
    let state = state.clone();
    state
        .blocking
        .clone()
        .run(ReadLane::Scan, move || {
            let owner = owner(idx.as_ref());
            let part = match idx.boxes_after(owner, false, after, limit, dir, u32::MAX) {
                Ok(part) => part,
                Err(error) => return super::indexer_read_failed(error),
            };
            if let Some(refusal) = state.index_is_replaced(idx.as_ref()) {
                return refusal;
            }
            match project_boxes(&state, part.rows, decode) {
                Ok(items) => Json(Collection {
                    items,
                    page: index_page(limit, part.next),
                })
                .into_response(),
                Err(d) => assemble_failed(d),
            }
        })
        .await
}

/// Resume key of an unspent list with the pool overlay: `c` is the global
/// index of the last confirmed entry looked at, `p` the id of the last pool box
/// shown. A box that leaves either side moves no other.
#[derive(Debug, Default, Serialize, Deserialize, ToSchema)]
struct UnspentCursor {
    c: Option<u64>,
    p: Option<String>,
}

/// Reject `sort=asc` on the listings whose reader has ONE fixed (DESC-keyed)
/// order — accepting it and answering desc data would silently mislabel the
/// result. `desc`/absent passes; malformed values keep the shared
/// `invalid_sort_direction` answer.
fn reject_asc_fixed_order(order: Option<&str>) -> Result<(), Box<Response>> {
    match parse_direction(order)? {
        SortDir::Desc => Ok(()),
        SortDir::Asc => Err(Box::new(v1_error(
            Reason::InvalidParams,
            "this listing only supports order=desc",
            "the by-template / by-token box index is stored newest-first; `asc` is not available",
        ))),
    }
}

#[derive(Debug)]
enum SurvivorScanError {
    Read(ergo_indexer_types::IndexerReadError),
    WorkLimit,
}

/// Up to `limit` rows after `after` that `keep` lets through, from as many
/// reads as that takes, within `scan_budget` inspected entries. `next` resumes
/// after the last row. It is there when another row follows, or when the budget
/// ended before that was known.
fn confirmed_survivors<T>(
    mut after: Option<u64>,
    limit: u32,
    scan_budget: u32,
    fetch: impl Fn(Option<u64>, u32, u32) -> Result<Slice<T>, ergo_indexer_types::IndexerReadError>,
    index: impl Fn(&T) -> u64,
    keep: impl Fn(&T) -> bool,
) -> Result<(Vec<T>, Option<u64>), SurvivorScanError> {
    let mut kept: Vec<T> = Vec::new();
    // Never less than the rows of one page, and the entry behind it.
    let mut work = scan_budget.max(limit.saturating_add(1));
    let mut ask = limit;
    loop {
        let full = kept.len() as u64 == u64::from(limit);
        let part = match fetch(after, ask, work) {
            Ok(part) => part,
            Err(error) if error.is_scan_limit() && full => return Ok((kept, after)),
            Err(error) if error.is_scan_limit() => return Err(SurvivorScanError::WorkLimit),
            Err(error) => return Err(SurvivorScanError::Read(error)),
        };
        for row in part.rows {
            if !keep(&row) {
                continue;
            }
            if kept.len() as u64 == u64::from(limit) {
                let last = kept.last().map(&index);
                return Ok((kept, last));
            }
            kept.push(row);
        }
        let Some(next) = part.next else {
            return Ok((kept, None));
        };
        after = Some(next);
        work = work.saturating_sub(part.scanned);
        if work == 0 {
            let full = kept.len() as u64 == u64::from(limit);
            return if full {
                Ok((kept, after))
            } else {
                Err(SurvivorScanError::WorkLimit)
            };
        }
        // Many dropped rows in a row are not worth a read each.
        ask = ask.saturating_mul(2).min(work);
    }
}

fn scan_budget_exceeded() -> Response {
    v1_error(
        Reason::QueryTooComplex,
        "filtered page exceeds the configured scan work budget",
        "reduce limit or increase the node's filtered scan budget",
    )
}

/// The unspent lists: confirmed boxes, without those the pool spends if asked,
/// and the pool's own outputs if asked, in the Scala order: newest first has
/// the pool's before the confirmed ones, oldest first after them. The pool's
/// are in the order of their ids.
async fn render_unspent_page(
    state: &V1State,
    idx: Arc<dyn IndexerQuery>,
    q: &BoxListQuery,
    owner: OwnerOf,
) -> Response {
    let dir = match parse_direction(q.order.as_deref()) {
        Ok(d) => d,
        Err(e) => return *e,
    };
    let after = match decode_opt_cursor::<UnspentCursor>(q.cursor.as_deref()) {
        Ok(after) => after.unwrap_or_default(),
        Err(e) => return *e,
    };
    let limit = clamp_limit(q.limit, DEFAULT_LIMIT, MAX_LIMIT);
    let include_unconfirmed = q.include_unconfirmed.unwrap_or(false);
    let exclude_spent = q.exclude_mempool_spent.unwrap_or(false);
    let scan_budget =
        crate::resource_limits::snapshot(&state.resource_limits).max_filtered_scan_rows;
    if exclude_spent && scan_budget < limit + 1 {
        return scan_budget_exceeded();
    }
    let decode = q.decode.unwrap_or(false);
    let state = state.clone();
    state
        .blocking
        .clone()
        .run(ReadLane::Scan, move || {
            let owner = owner(idx.as_ref());
            let mut pool = if include_unconfirmed {
                match pool_boxes(&state, owner, exclude_spent, after.p.as_deref()) {
                    Ok(pool) => pool,
                    Err(d) => return assemble_failed(d),
                }
            } else {
                Vec::new()
            };
            let size = limit as usize;
            let pool_first = dir == SortDir::Desc;
            let mut more = false;
            if pool_first && pool.len() > size {
                pool.truncate(size);
                more = true;
            }
            let room = if pool_first { size - pool.len() } else { size };
            let mut next_c = after.c;
            let mut confirmed = Vec::new();
            // A page full of pool boxes needs the confirmed ones only to say
            // whether any follow.
            let found = if room == 0 && more {
                Ok((Vec::new(), after.c))
            } else {
                confirmed_survivors(
                    after.c,
                    room.max(1) as u32,
                    scan_budget,
                    |after, rows, work| idx.boxes_after(owner, true, after, rows, dir, work),
                    |b| b.global_index.unsigned_abs(),
                    |b| match b.box_data.box_id() {
                        Ok(id) => !exclude_spent || !state.mempool.is_spent_by_pool(&id),
                        // Kept, so that the projection answers for it.
                        Err(_) => true,
                    },
                )
            };
            match found {
                Ok((rows, next)) if room > 0 => {
                    let last = rows.last().map(|b| b.global_index.unsigned_abs());
                    next_c = next.or(last).or(after.c);
                    more |= next.is_some();
                    confirmed = rows;
                }
                Ok((rows, _)) => more |= !rows.is_empty(),
                // The next page finds out.
                Err(SurvivorScanError::WorkLimit) if room == 0 => more = true,
                Err(SurvivorScanError::WorkLimit) => return scan_budget_exceeded(),
                Err(SurvivorScanError::Read(error)) => return super::indexer_read_failed(error),
            }
            if !pool_first {
                // The pool's follow the last confirmed one.
                let room = if more { 0 } else { size - confirmed.len() };
                more |= pool.len() > room;
                pool.truncate(room);
            }
            let next_p = pool.last().map(|(id, _)| id.clone()).or(after.p);
            let pool = pool.into_iter().map(|(_, b)| b);
            let rows = if pool_first {
                pool.chain(confirmed).collect()
            } else {
                confirmed.into_iter().chain(pool).collect()
            };
            if let Some(refusal) = state.index_is_replaced(idx.as_ref()) {
                return refusal;
            }
            match project_boxes(&state, rows, decode) {
                Ok(items) => {
                    let next_cursor = more.then(|| {
                        encode_cursor(&UnspentCursor {
                            c: next_c,
                            p: next_p,
                        })
                    });
                    let page = Page {
                        limit,
                        has_more: more,
                        next_cursor,
                    };
                    Json(Collection { items, page }).into_response()
                }
                Err(d) => assemble_failed(d),
            }
        })
        .await
}

/// The pool's unspent outputs of `owner` with an id after `after`, by id.
fn pool_boxes(
    state: &V1State,
    owner: BoxOwner,
    exclude_spent: bool,
    after: Option<&str>,
) -> Result<Vec<(String, IndexedErgoBox)>, String> {
    let mempool = state.mempool.as_ref();
    let mut boxes = match owner {
        BoxOwner::Address(id) => pool_unspent_for_tree(mempool, &id, exclude_spent),
        BoxOwner::Template(id) => pool_unspent_for_template(mempool, &id, exclude_spent),
        BoxOwner::Token(id) => pool_unspent_for_token(mempool, &id, exclude_spent),
    }
    .into_iter()
    .map(|b| {
        let id = b.box_data.box_id().map_err(|e| format!("box_id: {e}"))?;
        Ok((hex::encode(id.as_bytes()), b))
    })
    .collect::<Result<Vec<_>, String>>()?;
    boxes.retain(|(id, _)| after.is_none_or(|after| id.as_str() > after));
    boxes.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(boxes)
}

// ----- boxes/{box_id} (cheap) ---------------------------------------------

/// `GET /api/v1/boxes/{box_id}` — a single box. `404 box_not_found` on miss (a
/// real absent resource, not a disabled subsystem).
#[utoipa::path(
    get, path = "/api/v1/boxes/{box_id}",
    operation_id = "v1_boxes_box_id_get", tag = "boxes",
    params(
        ("box_id" = String, Path, description = "64-char lowercase hex box id"),
        ("decode" = Option<bool>, Query, description = "Semantic-decode the box contract"),
    ),
    responses(
        (status = 200, description = "The box", body = V1Box),
        (status = 400, description = "Malformed box id", body = V1Error),
        (status = 404, description = "No box with that id", body = V1Error),
        (status = 409, description = "Extra index disabled, syncing or halted", body = V1Error),
        (status = 500, description = "Failed to assemble the box response; internal_error on read failure", body = V1Error),
        (status = 503, description = "Overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn box_by_id(
    State(state): State<V1State>,
    Path(box_id_hex): Path<String>,
    V1Query(q): V1Query<SingleBoxQuery>,
) -> Response {
    let idx = match state.indexer() {
        Ok(i) => i.clone(),
        Err(e) => return *e,
    };
    let Some(raw) = parse_id32(&box_id_hex) else {
        return invalid_box_id();
    };
    let box_id = BoxId::from_bytes(raw);
    state
        .blocking
        .clone()
        .run(ReadLane::Point, move || match idx.try_box_by_id(&box_id) {
            Err(error) => super::indexer_read_failed(error),
            Ok(Some(b)) => {
                let newest = b.inclusion_height.max(b.spending_height.unwrap_or(0));
                match state.agreed_height(idx.as_ref()) {
                    Ok(agreed) if u32::try_from(newest).unwrap_or(0) <= agreed => {}
                    Ok(_) => return super::following_a_reorganization(),
                    Err(response) => return *response,
                }
                let best = state.read.sync().best_full_block_height;
                match v1box_from_indexed_box(state.network, &b, best, q.decode.unwrap_or(false)) {
                    Ok(v) => Json(v).into_response(),
                    Err(d) => assemble_failed(d),
                }
            }
            Ok(None) => box_not_found(),
        })
        .await
}

// ----- boxes/by-* ---------------------------------------------------------

#[utoipa::path(
    get, path = "/api/v1/boxes/by-address/{address}", tag = "boxes",
    params(
        ("address" = String, Path, description = "Base58 address"),
        ("state" = Option<String>, Query, description = "`all` (default, spent boxes included) or `unspent`"),
        ("order" = Option<String>, Query, description = "`desc` (default, newest first) or `asc`"),
        ("limit" = Option<u32>, Query, description = "Page size (default 20, cap 500)"),
        ("cursor" = Option<String>, Query, description = "Opaque page cursor from a prior response"),
        ("decode" = Option<bool>, Query, description = "Semantic-decode each box's contract"),
        ("include_unconfirmed" = Option<bool>, Query, description = "With `state=unspent`: merge in unspent mempool outputs"),
        ("exclude_mempool_spent" = Option<bool>, Query, description = "With `state=unspent`: drop confirmed boxes already spent in the mempool"),
    ),
    responses(
        (status = 200, description = "Boxes at this address", body = Collection<V1Box>),
        (status = 400, description = "Invalid address, state, order or cursor", body = V1Error),
        (status = 409, description = "Extra index disabled, syncing or halted", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 503, description = "Overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn boxes_by_address(
    State(state): State<V1State>,
    Path(address): Path<String>,
    V1Query(q): V1Query<BoxListQuery>,
) -> Response {
    let idx = match state.indexer() {
        Ok(i) => i.clone(),
        Err(e) => return *e,
    };
    let script = match decode_address_to_tree_bytes(&address, state.network) {
        Ok(script) => script,
        Err(e) => return invalid_address(&e.to_string()),
    };
    render_boxes(&state, idx, &q, script_owner(script)).await
}

#[utoipa::path(
    post, path = "/api/v1/boxes/by-ergo-tree", tag = "boxes",
    params(
        ("state" = Option<String>, Query, description = "`all` (default, spent boxes included) or `unspent`"),
        ("order" = Option<String>, Query, description = "`desc` (default, newest first) or `asc`"),
        ("limit" = Option<u32>, Query, description = "Page size (default 20, cap 500)"),
        ("cursor" = Option<String>, Query, description = "Opaque page cursor from a prior response"),
        ("decode" = Option<bool>, Query, description = "Semantic-decode each box's contract"),
        ("include_unconfirmed" = Option<bool>, Query, description = "With `state=unspent`: merge in unspent mempool outputs"),
        ("exclude_mempool_spent" = Option<bool>, Query, description = "With `state=unspent`: drop confirmed boxes already spent in the mempool"),
    ),
    request_body = ErgoTreeBody,
    responses(
        (status = 200, description = "Boxes with this ErgoTree", body = Collection<V1Box>),
        (status = 400, description = "Invalid ergo_tree, state, order or cursor", body = V1Error),
        (status = 409, description = "Extra index disabled, syncing or halted", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 503, description = "Overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn boxes_by_ergo_tree(
    State(state): State<V1State>,
    V1Query(q): V1Query<BoxListQuery>,
    V1Json(body): V1Json<ErgoTreeBody>,
) -> Response {
    let idx = match state.indexer() {
        Ok(i) => i.clone(),
        Err(e) => return *e,
    };
    let script = match decode_ergo_tree(&body.ergo_tree) {
        Ok(script) => script,
        Err(e) => return *e,
    };
    render_boxes(&state, idx, &q, script_owner(script)).await
}

/// Body of `boxes/proofs`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxProofsBody {
    /// At most 200 box ids.
    #[schema(max_items = 200)]
    box_ids: Vec<String>,
}

/// A batch proof against the state after one block.
#[derive(Debug, Serialize, ToSchema)]
pub struct V1BoxProofs {
    /// The block whose state root the proof belongs to.
    header_id: String,
    height: u32,
    state_root: String,
    /// Serialized AVL+ proof: one lookup per id, in the order of `boxes`.
    proof: String,
    boxes: Vec<V1BoxPresence>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct V1BoxPresence {
    box_id: String,
    /// Whether the box is in the UTXO set.
    present: bool,
}

/// `POST /api/v1/boxes/proofs` — prove that boxes are, or are not, in the UTXO
/// set. The proof is the one `POST /utxo/getBoxesBinaryProof` answers.
#[utoipa::path(
    post, path = "/api/v1/boxes/proofs", tag = "boxes",
    request_body = BoxProofsBody,
    responses(
        (status = 200, description = "The proof, the state it belongs to and what it shows", body = V1BoxProofs),
        (status = 400, description = "Malformed box id", body = V1Error),
        (status = 413, description = "More than 200 ids (too_many_ids)", body = V1Error),
        (status = 422, description = "The proof exceeds the state read limit (box_proof_read_limit)", body = V1Error),
        (status = 503, description = "No UTXO set on this node (state_unavailable), chain reader unavailable; overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn box_proofs(
    State(state): State<V1State>,
    V1Json(BoxProofsBody { box_ids }): V1Json<BoxProofsBody>,
) -> Response {
    let chain = match state.chain() {
        Ok(chain) => chain.clone(),
        Err(e) => return *e,
    };
    if box_ids.len() > MAX_BOX_PROOF_IDS {
        return v1_error(
            Reason::TooManyIds,
            too_many(MAX_BOX_PROOF_IDS),
            "split the request",
        );
    }
    let keys: Option<Vec<_>> = box_ids
        .iter()
        .map(|id| parse_id32(id).filter(provable_box_id))
        .collect();
    let Some(keys) = keys else {
        return invalid_box_id();
    };
    state
        .blocking
        .clone()
        .run(ReadLane::Scan, move || match chain.prove_boxes(&keys) {
            Ok(Some(found)) => Json(V1BoxProofs {
                header_id: hex::encode(found.header_id),
                height: found.height,
                state_root: hex::encode(found.state_root),
                proof: hex::encode(found.proof),
                boxes: box_ids
                    .into_iter()
                    .zip(found.present)
                    .map(|(box_id, present)| V1BoxPresence { box_id, present })
                    .collect(),
            })
            .into_response(),
            Ok(None) => v1_error(
                Reason::StateUnavailable,
                "this node has no UTXO set",
                "it runs in digest mode, or its state is not there yet",
            ),
            Err(error) => super::chain::chain_read_failed(error),
        })
        .await
}

#[utoipa::path(
    get, path = "/api/v1/boxes/by-template/{template_hash}", tag = "boxes",
    params(
        ("template_hash" = String, Path, description = "64-char lowercase hex blake2b256 template hash"),
        ("state" = Option<String>, Query, description = "`all` (default, spent boxes included) or `unspent`"),
        ("order" = Option<String>, Query, description = "`desc` (default, newest first); `asc` only with `state=unspent`"),
        ("limit" = Option<u32>, Query, description = "Page size (default 20, cap 500)"),
        ("cursor" = Option<String>, Query, description = "Opaque page cursor from a prior response"),
        ("decode" = Option<bool>, Query, description = "Semantic-decode each box's contract"),
        ("include_unconfirmed" = Option<bool>, Query, description = "With `state=unspent`: merge in unspent mempool outputs"),
        ("exclude_mempool_spent" = Option<bool>, Query, description = "With `state=unspent`: drop confirmed boxes already spent in the mempool"),
    ),
    responses(
        (status = 200, description = "Boxes matching this template (empty page if unknown)", body = Collection<V1Box>),
        (status = 400, description = "Invalid template_hash, state, order or cursor", body = V1Error),
        (status = 409, description = "Extra index disabled, syncing or halted", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 503, description = "Overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn boxes_by_template(
    State(state): State<V1State>,
    Path(hash_hex): Path<String>,
    V1Query(q): V1Query<BoxListQuery>,
) -> Response {
    let idx = match state.indexer() {
        Ok(i) => i.clone(),
        Err(e) => return *e,
    };
    let Some(raw) = parse_id32(&hash_hex) else {
        return invalid_template_hash();
    };
    let th = TemplateHash::from_bytes(raw);
    // This index is stored newest first and has no other direction.
    if matches!(q.unspent_only(), Ok(false)) {
        if let Err(e) = reject_asc_fixed_order(q.order.as_deref()) {
            return *e;
        }
    }
    render_boxes(&state, idx, &q, Box::new(move |_| BoxOwner::Template(th))).await
}

#[utoipa::path(
    get, path = "/api/v1/boxes/by-token/{token_id}", tag = "boxes",
    params(
        ("token_id" = String, Path, description = "64-char lowercase hex token id"),
        ("state" = Option<String>, Query, description = "`all` (default, spent boxes included) or `unspent`"),
        ("order" = Option<String>, Query, description = "`desc` (default, newest first); `asc` only with `state=unspent`"),
        ("limit" = Option<u32>, Query, description = "Page size (default 20, cap 500)"),
        ("cursor" = Option<String>, Query, description = "Opaque page cursor from a prior response"),
        ("decode" = Option<bool>, Query, description = "Semantic-decode each box's contract"),
        ("include_unconfirmed" = Option<bool>, Query, description = "With `state=unspent`: merge in unspent mempool outputs"),
        ("exclude_mempool_spent" = Option<bool>, Query, description = "With `state=unspent`: drop confirmed boxes already spent in the mempool"),
    ),
    responses(
        (status = 200, description = "Boxes holding this token (empty page if unknown)", body = Collection<V1Box>),
        (status = 400, description = "Invalid token_id, state, order or cursor", body = V1Error),
        (status = 409, description = "Extra index disabled, syncing or halted", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 503, description = "Overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn boxes_by_token(
    State(state): State<V1State>,
    Path(token_hex): Path<String>,
    V1Query(q): V1Query<BoxListQuery>,
) -> Response {
    let idx = match state.indexer() {
        Ok(i) => i.clone(),
        Err(e) => return *e,
    };
    let Some(raw) = parse_id32(&token_hex) else {
        return invalid_token_id();
    };
    let tid = TokenId::from_bytes(raw);
    // This index is stored newest first and has no other direction.
    if matches!(q.unspent_only(), Ok(false)) {
        if let Err(e) = reject_asc_fixed_order(q.order.as_deref()) {
            return *e;
        }
    }
    render_boxes(&state, idx, &q, Box::new(move |_| BoxOwner::Token(tid))).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list of entries `1..=n` read as the index does it: work is charged for
    /// each entry inspected, `spent` ones are passed over and `unreadable` ones
    /// left out of the rows.
    struct List {
        n: u64,
        spent: fn(u64) -> bool,
        unreadable: fn(u64) -> bool,
    }

    impl List {
        fn after(
            &self,
            after: Option<u64>,
            limit: u32,
            work: u32,
        ) -> Result<Slice<u64>, ergo_indexer_types::IndexerReadError> {
            let mut found = Vec::new();
            let mut scanned = 0;
            let mut more = false;
            for entry in after.unwrap_or(0) + 1..=self.n {
                if scanned == work {
                    return Err(ergo_indexer_types::IndexerReadError::scan_limit_exceeded());
                }
                scanned += 1;
                if (self.spent)(entry) {
                    continue;
                }
                if found.len() as u32 == limit {
                    more = true;
                    break;
                }
                found.push(entry);
            }
            Ok(Slice {
                next: found.last().copied().filter(|_| more),
                rows: found
                    .into_iter()
                    .filter(|n| !(self.unreadable)(*n))
                    .collect(),
                scanned,
            })
        }

        fn page(
            &self,
            after: Option<u64>,
            limit: u32,
            budget: u32,
            keep: fn(&u64) -> bool,
        ) -> Result<(Vec<u64>, Option<u64>), SurvivorScanError> {
            let read = |after, rows, work| self.after(after, rows, work);
            confirmed_survivors(after, limit, budget, read, |n| *n, keep)
        }
    }

    const PLAIN: List = List {
        n: 100,
        spent: |_| false,
        unreadable: |_| false,
    };

    #[test]
    fn a_page_resumes_after_its_last_row() {
        let (rows, next) = PLAIN.page(None, 3, 100, |_| true).unwrap();
        assert_eq!((rows, next), (vec![1, 2, 3], Some(3)));
        let (rows, next) = PLAIN.page(Some(97), 3, 100, |_| true).unwrap();
        assert_eq!((rows, next), (vec![98, 99, 100], None));
    }

    #[test]
    fn a_page_needs_no_budget_beyond_its_own_rows() {
        let (rows, _) = PLAIN.page(Some(50), 3, 0, |_| true).unwrap();
        assert_eq!(rows, [51, 52, 53]);
    }

    #[test]
    fn rows_the_pool_spends_are_replaced_by_later_ones() {
        let (rows, next) = PLAIN.page(None, 3, 100, |n| n % 2 == 0).unwrap();
        assert_eq!((rows, next), (vec![2, 4, 6], Some(6)));
        let (rows, next) = PLAIN.page(Some(96), 3, 100, |n| n % 2 == 0).unwrap();
        assert_eq!((rows, next), (vec![98, 100], None));
    }

    /// Behind a full page only rows the pool spends are left.
    #[test]
    fn no_cursor_leads_to_an_empty_page() {
        let (rows, next) = PLAIN.page(Some(90), 3, 100, |n| *n <= 93).unwrap();
        assert_eq!((rows, next), (vec![91, 92, 93], None));
        // The budget ends before that is known: the page is there all the same.
        let (rows, next) = PLAIN.page(None, 3, 20, |n| *n <= 3).unwrap();
        assert_eq!(rows, [1, 2, 3]);
        assert!(next.is_some());
    }

    #[test]
    fn a_box_that_does_not_read_does_not_end_the_list() {
        let list = List {
            unreadable: |n| n % 3 == 0,
            ..PLAIN
        };
        let (mut all, mut after) = (Vec::new(), None);
        loop {
            let (rows, next) = list.page(after, 3, 100, |_| true).unwrap();
            all.extend(rows);
            after = next;
            if after.is_none() {
                break;
            }
        }
        let expected: Vec<u64> = (1..=100).filter(|n| n % 3 != 0).collect();
        assert_eq!(all, expected);
    }

    #[test]
    fn dropped_and_spent_rows_are_paid_from_one_budget() {
        let refused = PLAIN.page(None, 3, 20, |_| false).unwrap_err();
        assert!(matches!(refused, SurvivorScanError::WorkLimit));
        let list = List {
            spent: |n| n > 1,
            ..PLAIN
        };
        let refused = list.page(None, 3, 20, |_| true).unwrap_err();
        assert!(matches!(refused, SurvivorScanError::WorkLimit));
    }
}
