//! Cache-only mutation endpoints — rescan + updateChangeAddress.
//!
//! Rescan needs no unlocked wallet per ErgoWalletActor.scala:340 and is
//! always served. updateChangeAddress requires an unlocked wallet and a
//! signing-owned address (ErgoWalletActor.scala:410); it answers
//! `wallet_locked` when the wallet is locked.

use std::sync::Arc;

use axum::extract::State;
use axum::Json;

use super::super::facade::WalletApi;
use super::extract::ScalaJson;
use super::lifecycle::{done, Done, Nothing};
use crate::scala_error::ScalaError;

/// `{ "fromHeight": u32 }`; without it the rescan starts at the first block.
/// The answer does not wait for the rescan. `noActivityBefore` (default false)
/// lets an invalidated scan restart at `fromHeight` on the caller's word that
/// the wallet had no activity before it.
#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RescanBody {
    from_height: u32,
    no_activity_before: bool,
}

pub(super) async fn rescan(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<RescanBody>,
) -> Result<Done, ScalaError> {
    admin
        .rescan_declaring(body.from_height, body.no_activity_before)
        .await?;
    Ok(done())
}

#[derive(serde::Deserialize)]
pub(super) struct UpdateChangeAddressBody {
    address: String,
}

pub(super) async fn update_change_address(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<UpdateChangeAddressBody>,
) -> Result<Json<Nothing>, ScalaError> {
    admin.update_change_address(body.address).await?;
    Ok(Json(Nothing {}))
}
