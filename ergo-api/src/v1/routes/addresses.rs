//! `addresses/*` reads. This group OWNS the `/api/v1/addresses/*` subtree.
//! `balance` and `transactions` are unique here; `boxes` / `unspent` are the
//! SAME resources as `boxes/{by-address,unspent/by-address}` — one handler
//! ([`super::boxes`]), dual-mounted in the router, never a second copy.

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ergo_ser::address::decode_address_to_tree_bytes;
use serde::Deserialize;
use utoipa::ToSchema;

use super::dto::{address_tx_summary_from_indexed, Collection, V1Asset, V1Balance, V1BalanceEntry};
use super::extract::V1Query;
use super::{index_from_cursor, index_page, parse_direction, V1State};
use crate::blockchain::{
    build_indexed_tx_response, script_key, unconfirmed_balance_for_tree, BalanceInfoEntry,
};
use crate::v1::blocking::ReadLane;
use crate::v1::cursor::clamp_limit;
use crate::v1::error::{v1_error, Reason, V1Error};
use crate::v1::routes::dto::V1AddressTxSummary;

const DEFAULT_LIMIT: u32 = 20;
const MAX_LIMIT: u32 = 500;

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AddressTxQuery {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    order: Option<String>,
}

fn invalid_address(detail: &str) -> Response {
    v1_error(
        Reason::InvalidAddress,
        "address is not valid base58 for this network",
        detail.to_string(),
    )
}

/// Map the compat balance entry (`nano_ergs: i64` + `tokens`) into the v1
/// entry: the nanoERG leaf is `value` (glossary C.2), a decimal string.
fn balance_entry_from_info(e: BalanceInfoEntry) -> V1BalanceEntry {
    V1BalanceEntry {
        value: e.nano_ergs.to_string(),
        assets: e
            .tokens
            .into_iter()
            .map(|t| V1Asset {
                token_id: t.token_id,
                amount: t.amount.to_string(),
            })
            .collect(),
    }
}

// ----- addresses/{address}/balance ----------------------------------------

/// `GET /api/v1/addresses/{address}/balance`. `unconfirmed` is strictly
/// additive (Scala parity) — pool outputs add; pool spends do NOT subtract from
/// `confirmed`.
#[utoipa::path(
    get, path = "/api/v1/addresses/{address}/balance",
    operation_id = "v1_addresses_address_balance_get", tag = "addresses",
    params(("address" = String, Path, description = "Base58 address")),
    responses(
        (status = 200, description = "Confirmed + unconfirmed balance", body = V1Balance),
        (status = 400, description = "Invalid address", body = V1Error),
        (status = 409, description = "Extra index disabled, syncing or halted", body = V1Error),
        (status = 503, description = "Overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn balance(State(state): State<V1State>, Path(address): Path<String>) -> Response {
    let idx = match state.indexer() {
        Ok(i) => i.clone(),
        Err(e) => return *e,
    };
    let script = match decode_address_to_tree_bytes(&address, state.network) {
        Ok(script) => script,
        Err(e) => return invalid_address(&e.to_string()),
    };
    state
        .blocking
        .clone()
        .run(ReadLane::Point, move || {
            let tree_hash = script_key(idx.as_ref(), &script);
            let confirmed = match idx.address_balance(&tree_hash) {
                Ok(Some(dto)) => V1BalanceEntry {
                    value: dto.nano_ergs.to_string(),
                    assets: dto
                        .tokens
                        .into_iter()
                        .map(|(id, amount)| V1Asset {
                            token_id: hex::encode(id.as_bytes()),
                            amount: amount.to_string(),
                        })
                        .collect(),
                },
                Ok(None) => V1BalanceEntry {
                    value: "0".to_string(),
                    assets: Vec::new(),
                },
                Err(error) => return super::indexer_read_failed(error),
            };
            if let Some(refusal) = state.index_is_replaced(idx.as_ref()) {
                return refusal;
            }
            let unconfirmed = balance_entry_from_info(unconfirmed_balance_for_tree(
                state.mempool.as_ref(),
                &tree_hash,
            ));
            Json(V1Balance {
                address,
                confirmed,
                unconfirmed,
            })
            .into_response()
        })
        .await
}

// ----- addresses/{address}/transactions -----------------------------------

/// `GET /api/v1/addresses/{address}/transactions` — a small tx summary
/// projected DOWN from the shared indexed-tx builder (never re-derives the
/// confirmation math).
#[utoipa::path(
    get, path = "/api/v1/addresses/{address}/transactions",
    operation_id = "v1_addresses_address_transactions_get", tag = "addresses",
    params(
        ("address" = String, Path, description = "Base58 address"),
        ("limit" = Option<u32>, Query, description = "Page size (default 20, cap 500)"),
        ("cursor" = Option<String>, Query, description = "Opaque page cursor from a prior response"),
        ("order" = Option<String>, Query, description = "`desc` (default) or `asc`"),
    ),
    responses(
        (status = 200, description = "Address transaction history", body = Collection<V1AddressTxSummary>),
        (status = 400, description = "Invalid address/order/cursor", body = V1Error),
        (status = 409, description = "Extra index disabled, syncing or halted", body = V1Error),
        (status = 500, description = "Failed to assemble the address transaction summary; internal_error on read failure", body = V1Error),
        (status = 503, description = "Chain reader unavailable; overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn transactions(
    State(state): State<V1State>,
    Path(address): Path<String>,
    V1Query(q): V1Query<AddressTxQuery>,
) -> Response {
    let idx = match state.indexer() {
        Ok(i) => i.clone(),
        Err(e) => return *e,
    };
    let script = match decode_address_to_tree_bytes(&address, state.network) {
        Ok(script) => script,
        Err(e) => return invalid_address(&e.to_string()),
    };
    let dir = match parse_direction(q.order.as_deref()) {
        Ok(d) => d,
        Err(e) => return *e,
    };
    let after = match index_from_cursor(q.cursor.as_deref()) {
        Ok(after) => after,
        Err(e) => return *e,
    };
    let limit = clamp_limit(q.limit, DEFAULT_LIMIT, MAX_LIMIT);
    state
        .blocking
        .clone()
        .run(ReadLane::Scan, move || {
            let tree_hash = script_key(idx.as_ref(), &script);
            let part = match idx.address_txs_after(&tree_hash, after, limit, dir) {
                Ok(part) => part,
                Err(error) => return crate::v1::routes::indexer_read_failed(error),
            };
            if let Some(refusal) = state.index_is_replaced(idx.as_ref()) {
                return refusal;
            }
            // Building tx summaries resolves inputs via the chain reader — but only when
            // there ARE txs; an empty result is authoritative from the index and needs
            // no chain. Guard the non-empty case so a missing reader is an honest
            // `chain_reader_unavailable`, not a 500 from the downstream
            // `build_indexed_tx_response`.
            if !part.rows.is_empty() {
                if let Err(e) = state.chain() {
                    return *e;
                }
            }
            let bstate = state.blockchain_state(&idx);
            let built: Result<Vec<_>, String> = part
                .rows
                .iter()
                .map(|tx| build_indexed_tx_response(&bstate, tx))
                .collect();
            let resps = match built {
                Ok(v) => v,
                Err(d) => {
                    return v1_error(
                        Reason::InternalError,
                        "failed to assemble the address transaction summary",
                        d,
                    )
                }
            };
            let items: Vec<_> = resps.iter().map(address_tx_summary_from_indexed).collect();
            let page = index_page(limit, part.next);
            Json(Collection { items, page }).into_response()
        })
        .await
}
