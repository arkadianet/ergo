//! `POST /boxes/decode`: the stateless semantic decoder for a box that is not
//! on chain. The same decoder answers `?decode=true` on the box routes, wired in
//! `dto.rs`. Public and bounded.

use std::collections::BTreeMap;
use utoipa::ToSchema;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use ergo_ser::address::encode_address_from_tree_bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::extract::V1Json;
use super::V1State;
use crate::v1::error::{v1_error, Reason, V1Error};

// ----- POST /boxes/decode (stateless, off-chain) --------------------------

/// An asset on an off-chain box (`amount` a string per the glossary).
#[derive(Debug, Deserialize, ToSchema)]
pub struct AssetIn {
    token_id: String,
    amount: String,
}

/// `POST /api/v1/boxes/decode` body — a structured box (the shape `tx/build` and
/// `tx/simulate` emit). `value` and asset `amount`s are strings (§1.1).
///
/// Raw `box_bytes` decoding is intentionally not offered here: the box parser is
/// tree-boundary-dependent for non-size-delimited contract trees (the exact
/// trees these protocols use), so a bytes path would be unreliable — the
/// structured form is complete and honest.
#[derive(Debug, Deserialize, ToSchema)]
pub struct DecodeBoxBody {
    ergo_tree: String,
    value: String,
    #[serde(default)]
    assets: Vec<AssetIn>,
    #[serde(default)]
    registers: BTreeMap<String, String>,
}

/// The `POST /boxes/decode` response: the derived address + the shared `decoded`
/// object (identical shape to `boxes/{id}?decode=true`).
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct DecodeBoxResponse {
    address: Option<String>,
    decoded: Value,
}

fn invalid_amount(detail: impl Into<String>) -> Response {
    v1_error(
        Reason::BadRequest,
        "value/amount is not a base-10 unsigned integer string",
        detail,
    )
}

/// `POST /api/v1/boxes/decode` — decode an off-chain / not-yet-submitted box.
/// Stateless: works even when the indexer is disabled. Pure CPU, body-capped.
#[utoipa::path(
    post, path = "/api/v1/boxes/decode", tag = "decode",
    request_body = DecodeBoxBody,
    responses(
        (status = 200, description = "Derived address + decoded contract (null if unmatched)", body = DecodeBoxResponse),
        (status = 400, description = "Invalid ergo_tree/value/asset amount", body = V1Error),
    ),
)]
pub async fn decode_off_chain_box(
    State(state): State<V1State>,
    V1Json(body): V1Json<DecodeBoxBody>,
) -> Response {
    let value: u64 = match body.value.trim().parse() {
        Ok(v) => v,
        Err(e) => return invalid_amount(format!("value: {e}")),
    };
    let mut tokens: Vec<(String, u64)> = Vec::with_capacity(body.assets.len());
    for a in &body.assets {
        match a.amount.trim().parse::<u64>() {
            Ok(amt) => tokens.push((a.token_id.clone(), amt)),
            Err(e) => return invalid_amount(format!("asset {}: {e}", a.token_id)),
        }
    }
    // The tree must be hex; a parse-level tree failure is a malformed request.
    // Decoded ONCE — the same bytes derive the address and feed the decode seam.
    let tree_bytes = match hex::decode(body.ergo_tree.trim()) {
        Ok(bytes) => bytes,
        Err(e) => {
            return v1_error(
                Reason::InvalidErgoTree,
                "ergo_tree is not valid hex",
                format!("hex decode: {e}"),
            )
        }
    };
    let address = encode_address_from_tree_bytes(state.network, &tree_bytes).ok();
    let decoded =
        crate::v1::decode::decode_box_bytes(Some(&tree_bytes), value, &tokens, &body.registers);
    Json(DecodeBoxResponse { address, decoded }).into_response()
}
