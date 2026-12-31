//! `GET /api/v1/boxes/storage-rent` — unspent boxes whose storage rent can be
//! collected, now or at a height to come. One address for what
//! `/blockchain/storageRent/{eligibleAt,maturesAt,maturesInRange}` answer.

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::dto::{CollectionMeta, V1Asset};
use super::extract::V1Query;
use super::{parse_direction, V1State};
use crate::blockchain::storage_rent::{
    rent_entries, ExpectedConsensusBranch, RentPageError, StorageRentEligibleEntry, STORAGE_PERIOD,
};
use crate::v1::blocking::ReadLane;
use crate::v1::cursor::{clamp_limit, decode_opt_cursor, encode_cursor, Page};
use crate::v1::error::{v1_error, Reason, V1Error};

const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 1_000;

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StorageRentQuery {
    from_height: Option<u32>,
    to_height: Option<u32>,
    order: Option<String>,
    limit: Option<u32>,
    cursor: Option<String>,
}

/// How a block would collect the rent of a box.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RentCollection {
    /// The value does not cover the fee: the collector takes the whole box.
    WholeBox,
    /// The box is created again with the fee taken off.
    RecreateWithFee,
    /// The fee does not fit 32 bits and turns negative, so nobody collects.
    OverflowInverted,
}

/// A box and its storage rent.
#[derive(Debug, Serialize, ToSchema)]
pub struct StorageRentBox {
    pub box_id: String,
    pub value: String,
    pub assets: Vec<V1Asset>,
    pub size_bytes: i32,
    pub creation_height: u32,
    /// First height at which a block may collect the rent.
    pub matures_at_height: u32,
    pub global_index: i64,
    /// The fee as the consensus rule computes it, in 32 bits.
    pub storage_fee: String,
    /// The fee without the 32-bit wrap.
    pub storage_fee_unwrapped: String,
    pub collection: RentCollection,
    pub collectable: bool,
    /// What a collector gets.
    pub rent_owed: String,
    /// Least value of the box created again; `"0"` when none is.
    pub min_recreated_value: String,
}

/// The range a page covers.
#[derive(Debug, Serialize, ToSchema)]
pub struct StorageRentMeta {
    /// Boxes in the whole range.
    pub total: u64,
    pub from_height: u32,
    pub to_height: u32,
    /// The voted storage fee per byte at `to_height`, used for every box.
    pub storage_fee_factor: i32,
}

/// Resume key: the last row looked at, and the range's end when the caller left
/// it to the node. A block that arrives between two pages does not move it.
#[derive(Debug, Serialize, Deserialize)]
struct RentCursor {
    to_height: u32,
    creation_height: u32,
    global_index: i64,
}

fn rent_box(entry: StorageRentEligibleEntry) -> StorageRentBox {
    StorageRentBox {
        box_id: entry.box_id,
        value: entry.box_value.to_string(),
        assets: entry
            .assets
            .into_iter()
            .map(|a| V1Asset {
                token_id: a.token_id,
                amount: a.amount.to_string(),
            })
            .collect(),
        size_bytes: entry.box_bytes_len,
        creation_height: entry.creation_height,
        matures_at_height: entry.creation_height.saturating_add(STORAGE_PERIOD),
        global_index: entry.global_box_index,
        storage_fee: entry.storage_fee_i32.to_string(),
        storage_fee_unwrapped: entry.mathematical_storage_fee.to_string(),
        collection: match entry.expected_consensus_branch {
            ExpectedConsensusBranch::WholeBoxTake => RentCollection::WholeBox,
            ExpectedConsensusBranch::RecreateWithFee => RentCollection::RecreateWithFee,
            ExpectedConsensusBranch::OverflowInverted => RentCollection::OverflowInverted,
        },
        collectable: entry.practically_collectable,
        rent_owed: entry.rent_owed.to_string(),
        min_recreated_value: entry.min_recreated_output_value.to_string(),
    }
}

/// `GET /api/v1/boxes/storage-rent`.
#[utoipa::path(
    get, path = "/api/v1/boxes/storage-rent", tag = "boxes",
    params(
        ("from_height" = Option<u32>, Query, description = "Only boxes whose rent matures at this height or later (default: every box already matured too)"),
        ("to_height" = Option<u32>, Query, description = "Only boxes whose rent has matured by this height (default: the next block). The same value for both lists what matures at exactly that height"),
        ("order" = Option<String>, Query, description = "`desc` (default, newest box first) or `asc`"),
        ("limit" = Option<u32>, Query, description = "Page size (default 100, cap 1000)"),
        ("cursor" = Option<String>, Query, description = "Opaque page cursor from a prior response"),
    ),
    responses(
        (status = 200, description = "Unspent boxes whose storage rent matures in the range, with the rent at `to_height`", body = CollectionMeta<StorageRentBox, StorageRentMeta>),
        (status = 400, description = "Invalid range, order or cursor", body = V1Error),
        (status = 409, description = "Extra index disabled, syncing or halted", body = V1Error),
        (status = 413, description = "The range holds more boxes than the node reads for one request", body = V1Error),
        (status = 500, description = "Internal read failure (internal_error)", body = V1Error),
        (status = 503, description = "Voted parameters unavailable; overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn storage_rent(
    State(state): State<V1State>,
    V1Query(q): V1Query<StorageRentQuery>,
) -> Response {
    let idx = match state.indexer() {
        Ok(i) => i.clone(),
        Err(e) => return *e,
    };
    let Some(chain_params) = state.chain_params.clone() else {
        return v1_error(
            Reason::ChainParamsUnavailable,
            "the voted parameters are not wired on this node",
            "storage rent needs the voted storage fee",
        );
    };
    let after = match decode_opt_cursor::<RentCursor>(q.cursor.as_deref()) {
        Ok(after) => after,
        Err(e) => return *e,
    };
    let next_block = state.read.sync().best_full_block_height.saturating_add(1);
    let to_height = match (&after, q.to_height) {
        (Some(after), Some(to_height)) if after.to_height != to_height => {
            return v1_error(
                Reason::InvalidCursor,
                "pagination cursor was issued for another to_height",
                "restart from the first page (drop `cursor`) when changing the range",
            )
        }
        (Some(after), _) => after.to_height,
        (None, to_height) => to_height.unwrap_or(next_block),
    };
    let after = after.map(|after| (after.creation_height, after.global_index));
    let from_height = q.from_height.unwrap_or(0);
    if from_height > to_height {
        return v1_error(
            Reason::InvalidRange,
            "to_height must be >= from_height",
            format!("without to_height the range ends at the next block, {next_block}"),
        );
    }
    let dir = match parse_direction(q.order.as_deref()) {
        Ok(d) => d,
        Err(e) => return *e,
    };
    let limit = clamp_limit(q.limit, DEFAULT_LIMIT, MAX_LIMIT);
    let max_rows = crate::resource_limits::snapshot(&state.resource_limits).max_storage_rent_rows;
    state
        .blocking
        .clone()
        .run(ReadLane::Scan, move || {
            let Some(factor) = chain_params.storage_fee_factor_for_validation_at(to_height.max(1))
            else {
                return v1_error(
                    Reason::VotedParamsUnavailable,
                    "no voted parameters are known for that height",
                    format!("to_height is {to_height}"),
                );
            };
            // No box is old enough before the first storage period has passed.
            let found = match to_height.checked_sub(STORAGE_PERIOD) {
                None => Ok((Vec::new(), 0, None)),
                Some(newest) => rent_entries(
                    idx.as_ref(),
                    (from_height.saturating_sub(STORAGE_PERIOD), newest),
                    (after, limit),
                    dir,
                    factor,
                    chain_params.as_ref(),
                    max_rows,
                ),
            };
            let (entries, total, last) = match found {
                Ok(found) => found,
                Err(RentPageError::Index(error)) if error.is_scan_limit() => {
                    return v1_error(
                        Reason::QueryTooComplex,
                        "the range holds more boxes than the node reads for one request",
                        format!("narrow it, or raise max_storage_rent_rows (now {max_rows})"),
                    )
                }
                Err(RentPageError::Index(error)) => return super::indexer_read_failed(error),
                Err(RentPageError::Box(detail)) => {
                    return v1_error(
                        Reason::InternalError,
                        "failed to assemble a box of the page",
                        detail,
                    )
                }
            };
            if let Some(refusal) = state.index_is_replaced(idx.as_ref()) {
                return refusal;
            }
            let items = entries.into_iter().map(rent_box).collect();
            let next_cursor = last.map(|(creation_height, global_index)| {
                encode_cursor(&RentCursor {
                    to_height,
                    creation_height,
                    global_index,
                })
            });
            let page = Page {
                limit,
                has_more: next_cursor.is_some(),
                next_cursor,
            };
            Json(CollectionMeta {
                items,
                page,
                meta: StorageRentMeta {
                    total,
                    from_height,
                    to_height,
                    storage_fee_factor: factor,
                },
            })
            .into_response()
        })
        .await
}
