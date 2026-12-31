//! Request parts of the Scala-compatible routes, with errors in that shape.

use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::request::Parts;
use axum::http::StatusCode;
use serde::de::DeserializeOwned;

use crate::scala_error::ScalaError;

/// A JSON body. Unknown fields are ignored and no content type is needed; an
/// empty body reads as `{}`.
pub(crate) struct ScalaJson<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for ScalaJson<T> {
    type Rejection = ScalaError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ScalaError> {
        let bytes = axum::body::Bytes::from_request(request, state)
            .await
            .map_err(|rejection| {
                let error = ScalaError::bad_request("invalid request body");
                match rejection.status() {
                    StatusCode::PAYLOAD_TOO_LARGE => {
                        error.with_status(StatusCode::PAYLOAD_TOO_LARGE)
                    }
                    _ => error,
                }
            })?;
        let body: &[u8] = if bytes.is_empty() { b"{}" } else { &bytes };
        serde_json::from_slice(body).map(Self).map_err(|error| {
            // The message can quote the body, which may hold a password.
            let message = error.to_string();
            let what = match message.split(" at line").next() {
                Some(field) if field.starts_with("missing field") => field,
                _ => "not the expected JSON",
            };
            ScalaError::bad_request(format!(
                "The request content was malformed:\n{what} (line {}, column {})",
                error.line(),
                error.column()
            ))
        })
    }
}

/// A query string.
pub(crate) struct ScalaQuery<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for ScalaQuery<T> {
    type Rejection = ScalaError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ScalaError> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(query)| Self(query))
            .map_err(|error| ScalaError::bad_request(error.body_text()))
    }
}

/// The scan id at the end of a path.
pub(crate) struct ScanId(pub u16);

impl<S: Send + Sync> FromRequestParts<S> for ScanId {
    type Rejection = ScalaError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ScalaError> {
        let id = Path::<String>::from_request_parts(parts, state)
            .await
            .map(|Path(id)| id)
            .unwrap_or_default();
        id.parse()
            .map(Self)
            .map_err(|_| ScalaError::bad_request(format!("scanId {id} is invalid")))
    }
}

/// Read a member that may be missing or `null`, as circe's `Option` does.
pub(crate) fn nullable<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de> + Default,
{
    <Option<T> as serde::Deserialize>::deserialize(deserializer).map(Option::unwrap_or_default)
}
