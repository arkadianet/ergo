use std::sync::Arc;

use super::super::native::StrictJson;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use ergo_wallet_protocol::password::weak_password_warning;

pub(crate) use ergo_wallet_protocol::scala::lifecycle::{
    CheckBody, CheckResponse, InitBody, InitResponse, RestoreBody, UnlockBody,
};

use super::super::facade::WalletApi;
use ergo_wallet_protocol::scala::types;

pub(crate) fn map_err(
    e: ergo_wallet_protocol::WalletAdminError,
) -> (StatusCode, Json<serde_json::Value>) {
    let mapped = ergo_wallet_protocol::WalletErrorSurface::Scala.map(&e);
    let status = StatusCode::from_u16(mapped.status).expect("protocol wallet status is valid");
    super::super::native::error::log_server_error(status, mapped.reason, &e);
    let detail = if status.is_server_error() && !e.detail_is_public() {
        None
    } else {
        Some(e.to_string())
    };
    let body = serde_json::json!({ "reason": mapped.reason, "detail": detail });
    (status, Json(body))
}

pub(crate) async fn status(
    State(admin): State<Arc<WalletApi>>,
) -> Result<Json<types::WalletStatus>, (StatusCode, Json<serde_json::Value>)> {
    let s = admin.status().await.map_err(map_err)?;
    Ok(Json(s))
}

pub(crate) async fn init(
    State(admin): State<Arc<WalletApi>>,
    StrictJson(body): StrictJson<InitBody>,
) -> Result<Json<InitResponse>, (StatusCode, Json<serde_json::Value>)> {
    let warning = weak_password_warning(&body.pass);
    let mnemonic = admin
        .init(body.pass, body.mnemonic_pass, body.strength)
        .await
        .map_err(map_err)?;
    Ok(Json(InitResponse { mnemonic, warning }))
}

pub(crate) async fn restore(
    State(admin): State<Arc<WalletApi>>,
    StrictJson(body): StrictJson<RestoreBody>,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let warning = weak_password_warning(&body.pass);
    admin
        .restore(
            body.mnemonic,
            body.mnemonic_pass,
            body.pass,
            body.use_pre_1627_key_derivation,
        )
        .await
        .map_err(map_err)?;
    Ok(restored(warning))
}

/// `200` for a restored wallet: without a body, or with the advice about a
/// weak password.
pub(crate) fn restored(warning: Option<String>) -> Response {
    match warning {
        Some(warning) => Json(serde_json::json!({ "warning": warning })).into_response(),
        None => StatusCode::OK.into_response(),
    }
}

pub(crate) async fn unlock(
    State(admin): State<Arc<WalletApi>>,
    StrictJson(body): StrictJson<UnlockBody>,
) -> Result<StatusCode, (StatusCode, Json<serde_json::Value>)> {
    admin.unlock(body.pass).await.map_err(map_err)?;
    Ok(StatusCode::OK)
}

pub(crate) async fn lock(
    State(admin): State<Arc<WalletApi>>,
) -> Result<StatusCode, (StatusCode, Json<serde_json::Value>)> {
    admin.lock().await.map_err(map_err)?;
    Ok(StatusCode::OK)
}

pub(crate) async fn check(
    State(admin): State<Arc<WalletApi>>,
    StrictJson(body): StrictJson<CheckBody>,
) -> Result<Json<CheckResponse>, (StatusCode, Json<serde_json::Value>)> {
    let matched = admin
        .check(body.mnemonic, body.mnemonic_pass)
        .await
        .map_err(map_err)?;
    Ok(Json(CheckResponse { matched }))
}
