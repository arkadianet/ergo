use std::sync::Arc;

use axum::extract::State;
use axum::Json;

pub use ergo_wallet_protocol::scala::admin_advanced::*;

use super::super::facade::WalletApi;
use super::extract::{ScalaJson, ScalaQuery};
use crate::scala_error::ScalaError;

pub(crate) async fn derive_key(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<DeriveKeyRequest>,
) -> Result<Json<DeriveKeyResponse>, ScalaError> {
    Ok(Json(admin.derive_key(body).await?))
}

/// Optional query of `deriveNextKey`. `fresh=true` declares the new key never
/// used on chain; it is tracked from the current tip with no rescan.
#[derive(serde::Deserialize, Default)]
#[serde(default)]
pub(crate) struct DeriveNextKeyQuery {
    fresh: bool,
}

pub(crate) async fn derive_next_key(
    State(admin): State<Arc<WalletApi>>,
    ScalaQuery(query): ScalaQuery<DeriveNextKeyQuery>,
) -> Result<Json<DeriveNextKeyResponse>, ScalaError> {
    Ok(Json(admin.derive_next_key(query.fresh).await?))
}

/// The key as one hex string.
pub(crate) async fn get_private_key(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<GetPrivateKeyRequest>,
) -> Result<Json<String>, ScalaError> {
    Ok(Json(admin.get_private_key(body).await?.w))
}
