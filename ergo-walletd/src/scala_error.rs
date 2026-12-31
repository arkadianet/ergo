//! The error answer of the Scala-compatible routes: the Scala node's
//! `{error, reason, detail}` with its status as a number, and as an addition the
//! daemon's own `code`, which names the cause.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ergo_wallet_protocol::{WalletAdminError, WalletErrorSurface};

#[derive(Debug)]
pub(crate) struct ScalaError {
    status: StatusCode,
    code: &'static str,
    detail: Option<String>,
}

impl ScalaError {
    pub(crate) fn new(status: StatusCode, code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            code,
            detail: Some(detail.into()),
        }
    }

    pub(crate) fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", detail)
    }

    /// The same cause under another status.
    pub(crate) fn with_status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }

    pub(crate) fn unauthorized() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "unauthorized",
            "The supplied authentication is not authorized to access this resource",
        )
    }

    /// Whether a path belongs to the Scala-compatible API.
    pub(crate) fn applies_to(path: &str) -> bool {
        path.starts_with("/wallet/") || path.starts_with("/scan/")
    }

    /// The Scala node's name for a status.
    fn reason(&self) -> &'static str {
        match self.status {
            StatusCode::BAD_REQUEST => "bad.request",
            StatusCode::FORBIDDEN => "forbidden",
            StatusCode::NOT_FOUND => "not-found",
            StatusCode::INTERNAL_SERVER_ERROR => "internal.error",
            StatusCode::SERVICE_UNAVAILABLE => "service.unavailable",
            status => status.canonical_reason().unwrap_or("error"),
        }
    }
}

impl From<WalletAdminError> for ScalaError {
    fn from(error: WalletAdminError) -> Self {
        let mapped = WalletErrorSurface::Scala.map(&error);
        let status = StatusCode::from_u16(mapped.status).expect("protocol wallet status is valid");
        crate::full_api::log_server_error(status, mapped.reason, &error);
        // The detail of a server error can describe internals.
        let public = !status.is_server_error() || error.detail_is_public();
        Self {
            status,
            code: mapped.reason,
            detail: public.then(|| error.to_string()),
        }
    }
}

impl IntoResponse for ScalaError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": self.status.as_u16(),
            "reason": self.reason(),
            "detail": self.detail,
            "code": self.code,
        });
        let mut response = (self.status, Json(body)).into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}
