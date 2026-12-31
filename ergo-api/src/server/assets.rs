//! Static-asset handlers for the operator dashboard SPA and the
//! Swagger/OpenAPI documents: index page, Swagger UIs, spec emitters,
//! self-hosted fonts, stylesheets, and JS modules. Route registration
//! stays in the parent module.

use axum::{
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};

use super::openapi::{native_openapi_yaml, scala_openapi_yaml};
use crate::web::{
    index_html, rust_swagger_html, scala_swagger_html, COMPONENTS_CSS, DASHBOARD_CSS,
    INTER_VARIABLE_WOFF2, JETBRAINS_MONO_WOFF2, OPENAPI_YAML, TOKENS_CSS,
};

pub(super) async fn index() -> Html<&'static str> {
    Html(index_html())
}

pub(super) async fn swagger() -> Html<&'static str> {
    Html(scala_swagger_html())
}

pub(super) async fn swagger_native() -> Html<&'static str> {
    Html(rust_swagger_html())
}

pub(super) async fn openapi_yaml(allow_legacy_mining: bool) -> Response {
    static LEGACY_MINING: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| super::openapi::mining_policy_openapi_yaml(OPENAPI_YAML));
    let yaml = if allow_legacy_mining {
        LEGACY_MINING.as_str()
    } else {
        OPENAPI_YAML
    };
    ([(header::CONTENT_TYPE, "application/yaml")], yaml).into_response()
}

pub(super) async fn openapi_scala_yaml(allow_legacy_mining: bool) -> Response {
    static LEGACY_MINING: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        super::openapi::mining_policy_openapi_yaml(scala_openapi_yaml())
    });
    let yaml = if allow_legacy_mining {
        LEGACY_MINING.as_str()
    } else {
        scala_openapi_yaml()
    };
    ([(header::CONTENT_TYPE, "application/yaml")], yaml).into_response()
}

/// The native API's document as YAML.
pub(super) async fn openapi_native_yaml() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/yaml")],
        native_openapi_yaml(),
    )
        .into_response()
}

/// The native API's document as JSON.
pub(super) async fn openapi_native_json() -> Response {
    Json(super::openapi::native_openapi_json()).into_response()
}

pub(super) async fn jetbrains_mono_woff2() -> Response {
    (
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        JETBRAINS_MONO_WOFF2,
    )
        .into_response()
}

pub(super) async fn inter_variable_woff2() -> Response {
    (
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        INTER_VARIABLE_WOFF2,
    )
        .into_response()
}

/// Serve a static JS module with the JavaScript content-type.
pub(super) fn js(body: &'static str) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

pub(super) async fn tokens_css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        TOKENS_CSS,
    )
        .into_response()
}

pub(super) async fn components_css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        COMPONENTS_CSS,
    )
        .into_response()
}

pub(super) async fn dashboard_css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        DASHBOARD_CSS,
    )
        .into_response()
}
