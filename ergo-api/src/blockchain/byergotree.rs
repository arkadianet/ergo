//! `/blockchain/box/byErgoTree` (#24) and `/blockchain/box/unspent/byErgoTree` (#25).
//!
//! Both routes accept a hex-encoded ErgoTree as a JSON-string body. The
//! hex is decoded and structurally parsed, then the bytes a box is written
//! with are hashed (blake2b256), and the resulting tree_hash is dispatched into
//! the same address-keyed reader methods used by /box/byAddress and
//! /box/unspent/byAddress (extra-index parity doc lines 1553-1554).
//!
//! Wire shape:
//!   #24 byErgoTree          → {items, total} envelope (mirrors #9/#10)
//!   #25 unspent/byErgoTree  → bare [IndexedErgoBox] array (mirrors #11/#12)

use axum::extract::Query;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Extension;
use ergo_indexer_types::{IndexerQuery, SortDir, TreeHash};
use ergo_ser::ergo_tree::{tree_hash_from_bytes, TreeHashError};

use super::{
    build_indexed_box_response, page_response, render_unspent_for_tree, resolve_page, script_key,
    BlockchainState, ErrorEnvelope, JsonOrPlain, PagedQuery, UnspentByAddressQuery, UnspentPage,
};

/// `POST /blockchain/box/byErgoTree`. Body is a JSON-string holding the
/// hex-encoded ergotree. Dispatches into `address_boxes_paged` after
/// hashing the validated received tree bytes.
pub async fn boxes_by_ergo_tree_post_handler(
    Extension(state): Extension<BlockchainState>,
    Query(q): Query<PagedQuery>,
    JsonOrPlain(tree_hex): JsonOrPlain,
) -> Response {
    let page = match resolve_page(q, "boxes") {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let tree_hash = match decode_tree_hash(&*state.indexer, &tree_hex) {
        Ok(h) => h,
        Err(resp) => return *resp,
    };
    let boxes = match state
        .indexer
        .address_boxes_paged(&tree_hash, page, SortDir::Desc)
    {
        Ok(value) => value,
        Err(error) => {
            return crate::blockchain::internal_error(&format!("indexer read failed: {error}"))
        }
    };
    let total = match state.indexer.address_total_boxes(&tree_hash) {
        Ok(value) => value,
        Err(error) => {
            return crate::blockchain::internal_error(&format!("indexer read failed: {error}"))
        }
    };
    // Scala parity: `BlockchainApiRoute::getBoxesByErgoTree` fetches
    // the page in DESC order then `.reverse`s the resulting Seq
    // before responding, mirroring `getBoxesByAddress`. Same
    // semantics: page CONTENTS are the newest N for this tree, but
    // displayed oldest-first within the page.
    let items = boxes
        .iter()
        .rev()
        .map(|b| build_indexed_box_response(state.network, b));
    page_response(&state, items, Some(total))
}

/// `POST /blockchain/box/unspent/byErgoTree`. Same dispatch as #24 but
/// reads `address_unspent_paged`, supports `sortDirection` + the mempool
/// overlay flags, and emits a bare array per the openapi schema.
pub async fn boxes_unspent_by_ergo_tree_post_handler(
    Extension(state): Extension<BlockchainState>,
    Query(q): Query<UnspentByAddressQuery>,
    JsonOrPlain(tree_hex): JsonOrPlain,
) -> Response {
    let page = match UnspentPage::parse(q) {
        Ok(page) => page,
        Err(resp) => return *resp,
    };
    match decode_tree_hash(&*state.indexer, &tree_hex) {
        Ok(tree_hash) => render_unspent_for_tree(&state, &tree_hash, page),
        Err(resp) => *resp,
    }
}

/// Hex-decode and validate the ErgoTree, then find the key the index files its
/// boxes under ([`script_key`]).
/// Surfacing hex-decode and parse failures separately would let callers
/// distinguish them — Scala emits a generic 400 for either, so we
/// flatten both into the `invalid-ergo-tree` envelope.
pub(super) fn decode_tree_hash(
    indexer: &dyn IndexerQuery,
    tree_hex: &str,
) -> Result<TreeHash, Box<Response>> {
    let bytes = hex::decode(tree_hex.trim())
        .map_err(|e| Box::new(invalid_ergo_tree(&format!("hex decode: {e}"))))?;
    match tree_hash_from_bytes(&bytes) {
        Ok(_) => Ok(script_key(indexer, &bytes)),
        Err(e @ TreeHashError::Parse(_) | e @ TreeHashError::Write(_)) => {
            Err(Box::new(invalid_ergo_tree(&e.to_string())))
        }
    }
}

pub(super) fn invalid_ergo_tree(detail: &str) -> Response {
    let body = ErrorEnvelope {
        error: 400,
        reason: "invalid-ergo-tree",
        detail: detail.to_string(),
    };
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec()),
    )
        .into_response()
}
