use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use ergo_wallet_protocol::WalletAdminError;

pub use ergo_wallet_protocol::scala::scan::*;

use super::super::facade::WalletApi;
use super::extract::{ScalaJson, ScalaQuery, ScanId};
use super::transactions::WalletBoxJson;
use crate::scala_error::ScalaError;

pub(crate) async fn register(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(request): ScalaJson<ScanRequestDto>,
) -> Result<Json<ScanIdJson>, ScalaError> {
    let scan_id = admin.register_scan(request).await?;
    Ok(Json(ScanIdJson { scan_id }))
}

pub(crate) async fn deregister(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<ScanIdJson>,
) -> Result<Json<ScanIdJson>, ScalaError> {
    admin.deregister_scan(body.scan_id).await?;
    Ok(Json(body))
}

pub(crate) async fn list_all(
    State(admin): State<Arc<WalletApi>>,
) -> Result<Json<Vec<ScanDto>>, ScalaError> {
    Ok(Json(admin.list_scans().await?))
}

pub(crate) async fn stop_tracking(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<ScanIdBoxIdDto>,
) -> Result<Json<ScanIdBoxIdDto>, ScalaError> {
    admin
        .scan_stop_tracking(body.scan_id, body.box_id.clone())
        .await?;
    Ok(Json(body))
}

pub(crate) async fn add_box(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<AddBoxRequestDto>,
) -> Result<Json<String>, ScalaError> {
    Ok(Json(
        admin.scan_add_box(body.scan_ids, body.box_json).await?,
    ))
}

pub(crate) async fn p2s_rule(
    State(admin): State<Arc<WalletApi>>,
    body: String,
) -> Result<Json<ScanIdJson>, ScalaError> {
    let p2s = serde_json::from_str::<String>(&body).unwrap_or_else(|_| body.trim().to_string());
    let scan_id = admin
        .scan_p2s_rule(p2s)
        .await
        .map_err(|error| match error {
            WalletAdminError::BadRequest(_) => ScalaError::bad_request("invalid P2S address"),
            error => error.into(),
        })?;
    Ok(Json(ScanIdJson { scan_id }))
}

pub(crate) async fn unspent_boxes(
    State(admin): State<Arc<WalletApi>>,
    ScanId(scan_id): ScanId,
    ScalaQuery(filter): ScalaQuery<ScanBoxFilter>,
) -> Result<Json<Vec<WalletBoxJson>>, ScalaError> {
    filter.validate()?;
    let entries = admin.scan_unspent_boxes(scan_id, filter).await?;
    admin.render_boxes(entries).await
}

pub(crate) async fn spent_boxes(
    State(admin): State<Arc<WalletApi>>,
    ScanId(scan_id): ScanId,
    ScalaQuery(filter): ScalaQuery<ScanBoxFilter>,
) -> Result<Json<Vec<WalletBoxJson>>, ScalaError> {
    filter.validate()?;
    let entries = admin.scan_spent_boxes(scan_id, filter).await?;
    admin.render_boxes(entries).await
}
