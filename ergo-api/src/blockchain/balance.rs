//! `/blockchain/balance` (POST) and `/blockchain/balanceForAddress/{address}` (GET).
//!
//! Both routes resolve a base58 address to its `tree_hash` (the redb key
//! for `INDEXED_ADDRESS`), pull the confirmed balance from the indexer,
//! and overlay an additive unconfirmed view from the snapshot-backed
//! [`MempoolView`].
//!
//! `unconfirmed` semantics are strictly additive per Scala
//! `BlockchainApiRoute.scala:444-451`: pool outputs paying the address
//! add to `unconfirmed`, but pool inputs spending the user's confirmed
//! boxes do NOT subtract from `confirmed`. Wallets needing a true
//! spendable view should compose
//! `/blockchain/box/unspent/byAddress?excludeMempoolSpent=true&includeUnconfirmed=true`.
//!
//! `address_to_tree_hash` and `invalid_address` are exposed as
//! `pub(super)` so the byAddress / unspent-byAddress route families can
//! reuse them when those modules land.

use axum::extract::Path;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Extension;
use axum::Json;
use ergo_indexer_types::{BalanceDto, IndexerQuery, TokenId, TreeHash};
use ergo_primitives::digest::blake2b256;
use ergo_primitives::reader::VlqReader;
use ergo_ser::address::{decode_address_to_tree_bytes, NetworkPrefix};
use ergo_ser::ergo_box::ErgoBoxCandidate;
use ergo_ser::ergo_tree::read_ergo_tree;
use ergo_ser::register::AdditionalRegisters;
use serde::Serialize;

use crate::traits::MempoolView;

use super::{BlockchainState, ErrorEnvelope, JsonOrPlain};

/// JSON wire shape for `/blockchain/balance` and the GET twin per
/// `openapi.yaml`. `unconfirmed` is populated from the snapshot-backed
/// [`MempoolView`] overlay. When the router is wired with
/// [`crate::traits::NoopMempoolView`] the overlay yields all-zero —
/// same wire shape, no `warning` field either way.
///
/// `unconfirmed` semantics are strictly additive per Scala
/// `BlockchainApiRoute.scala:444-451`: pool outputs paying the address
/// add to `unconfirmed`, but pool inputs spending the user's confirmed
/// boxes do NOT subtract from `confirmed`. Wallets needing a true
/// spendable view should compose
/// `/blockchain/box/unspent/byAddress?excludeMempoolSpent=true&includeUnconfirmed=true`.
#[derive(Debug, Serialize)]
pub struct BalanceResponse {
    pub confirmed: BalanceInfoEntry,
    pub unconfirmed: BalanceInfoEntry,
}

#[derive(Debug, Default, Serialize)]
pub struct BalanceInfoEntry {
    #[serde(rename = "nanoErgs")]
    pub nano_ergs: i64,
    pub tokens: Vec<TokenAmountEntry>,
}

#[derive(Debug, Serialize)]
pub struct TokenAmountEntry {
    #[serde(rename = "tokenId")]
    pub token_id: String,
    pub amount: i64,
}

/// `POST /blockchain/balance`. Body is a JSON-encoded base58 address
/// string (Scala wire shape: `requestBody.application/json.schema =
/// type:string`). 400 on parse failure, 200 with all-zero confirmed
/// balance for an unindexed address.
pub async fn balance_post_handler(
    Extension(state): Extension<BlockchainState>,
    JsonOrPlain(address): JsonOrPlain,
) -> Response {
    render_balance(&state, &address)
}

/// `GET /blockchain/balanceForAddress/{address}`. Functionally identical
/// to the POST form; differs only in how the address arrives. 400 on
/// parse failure with the pinned error envelope.
pub async fn balance_for_address_handler(
    Extension(state): Extension<BlockchainState>,
    Path(address): Path<String>,
) -> Response {
    render_balance(&state, &address)
}

fn render_balance(state: &BlockchainState, address: &str) -> Response {
    let tree_hash = match address_to_tree_hash(&*state.indexer, address, state.network) {
        Ok(h) => h,
        Err(e) => return invalid_address(&e),
    };
    let confirmed = match state.indexer.address_balance(&tree_hash) {
        Ok(value) => value,
        Err(error) => {
            return crate::blockchain::internal_error(&format!("indexer read failed: {error}"))
        }
    }
    .map(balance_dto_to_entry)
    .unwrap_or_default();
    let unconfirmed = unconfirmed_balance_for_tree(state.mempool.as_ref(), &tree_hash);
    let body = BalanceResponse {
        confirmed,
        unconfirmed,
    };
    Json(body).into_response()
}

/// Sum value + tokens of the pool outputs whose `ergo_tree_bytes` hash to
/// `tree_hash`. Strictly additive —
/// see [`BalanceResponse`] for the spec rationale.
///
/// Token aggregation: outputs in iteration order seed the `tokens` vec,
/// later occurrences of the same `TokenId` accumulate into the existing
/// entry. The `tokens` vec is then sorted by `tokenId` hex so the wire
/// shape is stable across snapshot rebuilds (the underlying
/// pool outputs are a `HashMap`, so iteration order is not
/// deterministic). This diverges from Scala's first-touch
/// `ArrayBuffer` ordering on the confirmed path, but matches the spec's
/// "stable wire shape under snapshot rebuilds" requirement for the P5
/// overlay.
pub(crate) fn unconfirmed_balance_for_tree(
    mempool: &dyn MempoolView,
    tree_hash: &TreeHash,
) -> BalanceInfoEntry {
    let outputs = mempool.pool_output_index();
    let mut nano_ergs: i64 = 0;
    let mut token_index: std::collections::HashMap<TokenId, usize> =
        std::collections::HashMap::new();
    let mut tokens: Vec<TokenAmountEntry> = Vec::new();
    for (_, box_data) in outputs.with_tree(tree_hash) {
        nano_ergs = nano_ergs.saturating_add(box_data.candidate.value as i64);
        for token in &box_data.candidate.tokens {
            match token_index.get(&token.token_id) {
                Some(&i) => {
                    tokens[i].amount = tokens[i].amount.saturating_add(token.amount as i64);
                }
                None => {
                    token_index.insert(token.token_id, tokens.len());
                    tokens.push(TokenAmountEntry {
                        token_id: hex::encode(token.token_id.as_bytes()),
                        amount: token.amount as i64,
                    });
                }
            }
        }
    }
    tokens.sort_by(|a, b| a.token_id.cmp(&b.token_id));
    BalanceInfoEntry { nano_ergs, tokens }
}

/// The key the index files the boxes of a base58 address under (see
/// [`script_key`]). Errors are returned as `String` for the
/// `400 invalid-address` envelope's `detail` field.
pub(crate) fn address_to_tree_hash(
    indexer: &dyn IndexerQuery,
    s: &str,
    network: NetworkPrefix,
) -> Result<TreeHash, String> {
    let script = decode_address_to_tree_bytes(s, network).map_err(|e| e.to_string())?;
    Ok(script_key(indexer, &script))
}

/// The key the index files boxes with this script under: the hash of the bytes
/// such a box is written with, or that of the bytes given when the other has no
/// boxes.
pub(crate) fn script_key(indexer: &dyn IndexerQuery, script: &[u8]) -> TreeHash {
    let key = |bytes: &[u8]| TreeHash::from_bytes(*blake2b256(bytes).as_bytes());
    let named = key(script);
    let Some(written) = written_script(script).map(|bytes| key(&bytes)) else {
        return named;
    };
    let earlier = |total| matches!(total, Ok(boxes) if boxes > 0);
    if written != named
        && !earlier(indexer.address_total_boxes(&written))
        && earlier(indexer.address_total_boxes(&named))
    {
        return named;
    }
    written
}

/// The bytes a box with this script is written with. `None` when the script
/// does not parse.
fn written_script(script: &[u8]) -> Option<Vec<u8>> {
    let tree = read_ergo_tree(&mut VlqReader::new(script)).ok()?;
    let registers = AdditionalRegisters::empty();
    let holder = ErgoBoxCandidate::try_from_raw_parts(
        0,
        tree,
        script.to_vec(),
        0,
        vec![],
        registers,
        vec![0],
    );
    Some(holder.ok()?.serialized_ergo_tree_bytes().to_vec())
}

fn balance_dto_to_entry(dto: BalanceDto) -> BalanceInfoEntry {
    BalanceInfoEntry {
        nano_ergs: dto.nano_ergs,
        tokens: dto
            .tokens
            .into_iter()
            .map(|(id, amount)| TokenAmountEntry {
                token_id: hex::encode(id.as_bytes()),
                amount,
            })
            .collect(),
    }
}

pub(super) fn invalid_address(detail: &str) -> Response {
    let body = ErrorEnvelope {
        error: 400,
        reason: "invalid-address",
        detail: detail.to_string(),
    };
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec()),
    )
        .into_response()
}
