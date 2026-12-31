use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use ergo_wallet_protocol::password::weak_password_warning;
use ergo_wallet_protocol::scala::types;

pub(crate) use ergo_wallet_protocol::scala::lifecycle::{
    CheckBody, CheckResponse, InitBody, InitResponse, RestoreBody, UnlockBody,
};

use super::super::facade::WalletApi;
use super::extract::ScalaJson;
use crate::scala_error::ScalaError;

/// The answer of an operation that returns nothing: the JSON string `"OK"`.
pub(crate) type Done = Json<&'static str>;

pub(crate) fn done() -> Done {
    Json("OK")
}

/// The answer where Scala encodes its unit value: `{}`.
#[derive(serde::Serialize)]
pub(crate) struct Nothing {}

pub(crate) async fn status(
    State(admin): State<Arc<WalletApi>>,
) -> Result<Json<types::WalletStatus>, ScalaError> {
    let mut status = admin.status().await?;
    // A pass that runs or has ended for good is named already; one that waits
    // for the node is not.
    if let (Some(fault), false) = (admin.reads.tip.fault(), status.error.starts_with("rescan_")) {
        if !status.error.is_empty() {
            status.error.push_str("; ");
        }
        status.error.push_str(&fault);
    }
    Ok(Json(status))
}

pub(crate) async fn init(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<InitBody>,
) -> Result<Json<InitResponse>, ScalaError> {
    let warning = weak_password_warning(&body.pass);
    let mnemonic = admin
        .init(
            body.pass,
            body.mnemonic_pass.unwrap_or_default(),
            body.strength,
        )
        .await?;
    Ok(Json(InitResponse { mnemonic, warning }))
}

pub(crate) async fn restore(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<RestoreBody>,
) -> Result<Done, ScalaError> {
    admin
        .restore(
            body.mnemonic,
            body.mnemonic_pass.unwrap_or_default(),
            body.pass,
            body.use_pre_1627_key_derivation,
        )
        .await?;
    Ok(done())
}

pub(crate) async fn unlock(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<UnlockBody>,
) -> Result<Done, ScalaError> {
    admin.unlock(body.pass).await?;
    Ok(done())
}

pub(crate) async fn lock(State(admin): State<Arc<WalletApi>>) -> Result<Json<Nothing>, ScalaError> {
    admin.lock().await?;
    Ok(Json(Nothing {}))
}

pub(crate) async fn check(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<CheckBody>,
) -> Result<Json<CheckResponse>, ScalaError> {
    let matched = admin
        .check(body.mnemonic, body.mnemonic_pass.unwrap_or_default())
        .await?;
    Ok(Json(CheckResponse { matched }))
}
