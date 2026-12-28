//! Node-local resource limits shared by the native and compatibility HTTP
//! surfaces. Embedders configure them through [`crate::server::ApiServices`]
//! before serving; requests read one snapshot so every handler in a request
//! applies the same policy.

use std::sync::{Arc, RwLock};

use axum::http::Uri;
use serde::{Deserialize, Serialize};

use crate::host_guard::{split_host_port, HostAllowlist};

/// Default serialized-output budget for compatibility mempool collections.
pub const DEFAULT_MAX_MEMPOOL_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Default number of pool rows examined by one compatibility collection.
pub const DEFAULT_MAX_MEMPOOL_SCAN_ROWS: u32 = 50_000;
/// Default aggregate raw transaction bytes examined by one compatibility scan.
pub const DEFAULT_MAX_MEMPOOL_SCAN_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum number of rows returned by a compatibility pool filter.
pub const DEFAULT_MAX_MEMPOOL_RESULT_ITEMS: u32 = 1_000;
/// Default number of indexer rows examined while filling a filtered page.
pub const DEFAULT_MAX_FILTERED_SCAN_ROWS: u32 = 10_000;
/// Default number of an owner's index entries examined for one unspent page of
/// the `/blockchain` routes. About 0.1 s of work once the pages are cached.
pub const DEFAULT_MAX_INDEX_SCAN_ROWS: u32 = 5_000_000;
/// Default number of boxes in the height range of one storage-rent request.
pub const DEFAULT_MAX_STORAGE_RENT_ROWS: u32 = 1_000_000;
/// Default serialized-output budget for one `/blockchain` page.
pub const DEFAULT_MAX_INDEX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Default aggregate request-body budget for `POST /api/v1/batch`.
pub const DEFAULT_MAX_BATCH_REQUEST_BYTES: usize = 1024 * 1024;
/// Default aggregate serialized-output budget for `POST /api/v1/batch`.
pub const DEFAULT_MAX_BATCH_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Default response-body budget for one batch sub-request.
pub const DEFAULT_MAX_BATCH_ITEM_RESPONSE_BYTES: usize = 1024 * 1024;

/// Resource budgets applied by one API node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiResourceLimits {
    /// Maximum serialized bytes returned by a compatibility mempool collection.
    pub max_mempool_response_bytes: usize,
    /// Maximum pool rows examined by one compatibility mempool collection.
    pub max_mempool_scan_rows: u32,
    /// Maximum aggregate raw transaction bytes examined by one compatibility scan.
    pub max_mempool_scan_bytes: u64,
    /// Maximum rows returned by a compatibility mempool filter or id list.
    pub max_mempool_result_items: u32,
    /// Maximum indexer rows examined while filling a filtered page.
    pub max_filtered_scan_rows: u32,
    /// Maximum index entries examined for one unspent page of the
    /// `/blockchain` routes (`[api] max_index_scan_rows`).
    pub max_index_scan_rows: u32,
    /// Maximum boxes in the height range of one storage-rent request
    /// (`[api] max_storage_rent_rows`).
    pub max_storage_rent_rows: u32,
    /// Maximum serialized bytes of one `/blockchain` page
    /// (`[api] max_index_response_bytes`).
    pub max_index_response_bytes: usize,
    /// Maximum aggregate request-body bytes accepted by one batch call.
    pub max_batch_request_bytes: usize,
    /// Maximum aggregate serialized-response bytes returned by one batch call.
    pub max_batch_response_bytes: usize,
    /// Maximum response-body bytes accepted from one batch sub-request.
    pub max_batch_item_response_bytes: usize,
    /// Additional browser origins permitted to open `/api/v1/ws`. Origins use
    /// the standard `http://host[:port]` or `https://host[:port]` form.
    pub websocket_allowed_origins: Vec<String>,
}

impl Default for ApiResourceLimits {
    fn default() -> Self {
        Self {
            max_mempool_response_bytes: DEFAULT_MAX_MEMPOOL_RESPONSE_BYTES,
            max_mempool_scan_rows: DEFAULT_MAX_MEMPOOL_SCAN_ROWS,
            max_mempool_scan_bytes: DEFAULT_MAX_MEMPOOL_SCAN_BYTES,
            max_mempool_result_items: DEFAULT_MAX_MEMPOOL_RESULT_ITEMS,
            max_filtered_scan_rows: DEFAULT_MAX_FILTERED_SCAN_ROWS,
            max_index_scan_rows: DEFAULT_MAX_INDEX_SCAN_ROWS,
            max_storage_rent_rows: DEFAULT_MAX_STORAGE_RENT_ROWS,
            max_index_response_bytes: DEFAULT_MAX_INDEX_RESPONSE_BYTES,
            max_batch_request_bytes: DEFAULT_MAX_BATCH_REQUEST_BYTES,
            max_batch_response_bytes: DEFAULT_MAX_BATCH_RESPONSE_BYTES,
            max_batch_item_response_bytes: DEFAULT_MAX_BATCH_ITEM_RESPONSE_BYTES,
            websocket_allowed_origins: Vec::new(),
        }
    }
}

/// Invalid resource-limit configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ApiResourceLimitsError {
    #[error("{field} must be greater than zero")]
    Zero { field: &'static str },
    #[error("websocket_allowed_origins[{index}] is not a valid HTTP(S) origin")]
    InvalidOrigin { index: usize },
}

impl ApiResourceLimits {
    /// Validate configuration before it reaches request handlers.
    pub fn validate(&self) -> Result<(), ApiResourceLimitsError> {
        for (field, value) in [
            (
                "max_mempool_response_bytes",
                self.max_mempool_response_bytes,
            ),
            ("max_mempool_scan_rows", self.max_mempool_scan_rows as usize),
            (
                "max_mempool_scan_bytes",
                usize::try_from(self.max_mempool_scan_bytes).unwrap_or(usize::MAX),
            ),
            (
                "max_mempool_result_items",
                self.max_mempool_result_items as usize,
            ),
            (
                "max_filtered_scan_rows",
                self.max_filtered_scan_rows as usize,
            ),
            ("max_index_scan_rows", self.max_index_scan_rows as usize),
            ("max_storage_rent_rows", self.max_storage_rent_rows as usize),
            ("max_index_response_bytes", self.max_index_response_bytes),
            ("max_batch_request_bytes", self.max_batch_request_bytes),
            ("max_batch_response_bytes", self.max_batch_response_bytes),
            (
                "max_batch_item_response_bytes",
                self.max_batch_item_response_bytes,
            ),
        ] {
            if value == 0 {
                return Err(ApiResourceLimitsError::Zero { field });
            }
        }
        for (index, origin) in self.websocket_allowed_origins.iter().enumerate() {
            if ParsedOrigin::parse(origin).is_none() {
                return Err(ApiResourceLimitsError::InvalidOrigin { index });
            }
        }
        Ok(())
    }

    /// The limits installed on this request, or the defaults for direct
    /// handler/router users that do not install the server extension.
    pub fn from_extension(ext: Option<axum::Extension<Self>>) -> Self {
        ext.map(|axum::Extension(limits)| limits)
            .unwrap_or_default()
    }
}

/// Shared, reconfigurable limits owned by one node's [`crate::server::ApiServices`].
pub type SharedApiResourceLimits = Arc<RwLock<ApiResourceLimits>>;

pub(crate) fn shared_defaults() -> SharedApiResourceLimits {
    Arc::new(RwLock::new(ApiResourceLimits::default()))
}

pub(crate) fn snapshot(shared: &SharedApiResourceLimits) -> ApiResourceLimits {
    shared.read().expect("API resource limits poisoned").clone()
}

/// Canonical browser origin. The authority is lowercase, has no trailing root
/// dot, and omits the scheme's default port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedOrigin {
    pub(crate) scheme: String,
    pub(crate) authority: String,
}

impl ParsedOrigin {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if raw.is_empty() || raw.eq_ignore_ascii_case("null") {
            return None;
        }
        let uri: Uri = raw.parse().ok()?;
        let scheme = uri.scheme_str()?.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        if uri.path() != "/" && !uri.path().is_empty() {
            return None;
        }
        if raw.contains('#') || uri.query().is_some() {
            return None;
        }
        let authority = uri.authority()?;
        if authority.as_str().contains('@') {
            return None;
        }
        let default_port = match scheme.as_str() {
            "http" => 80,
            _ => 443,
        };
        let (host, port) = split_host_port(authority.as_str());
        let host = host.to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        let port = port.filter(|port| *port != default_port);
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        let authority = match port {
            Some(port) => format!("{host}:{port}"),
            None => host,
        };
        Some(Self { scheme, authority })
    }

    fn same_authority_as_host(&self, host: &str) -> bool {
        ["http", "https"].iter().any(|scheme| {
            format!("{scheme}://{host}")
                .parse::<Uri>()
                .ok()
                .and_then(|uri| Self::parse(&uri.to_string()))
                .is_some_and(|candidate| candidate.authority == self.authority)
        })
    }
}

/// Whether a WebSocket upgrade's browser Origin is permitted. Requests without
/// Origin are non-browser clients and remain accepted. Browser origins must be
/// explicitly configured, covered by the listener's host policy, or same-origin
/// with the request Host.
pub(crate) fn websocket_origin_allowed(
    headers: &axum::http::HeaderMap,
    limits: &ApiResourceLimits,
    host_policy: Option<&HostAllowlist>,
) -> bool {
    let mut values = headers.get_all(axum::http::header::ORIGIN).iter();
    let Some(value) = values.next() else {
        return true;
    };
    if values.next().is_some() {
        return false;
    }
    let Some(origin) = value.to_str().ok().and_then(ParsedOrigin::parse) else {
        return false;
    };
    if limits
        .websocket_allowed_origins
        .iter()
        .filter_map(|raw| ParsedOrigin::parse(raw))
        .any(|allowed| allowed == origin)
    {
        return true;
    }
    if host_policy.is_some_and(|policy| policy.permits(&origin.authority)) {
        return true;
    }
    headers
        .get(axum::http::header::HOST)
        .and_then(|host| host.to_str().ok())
        .is_some_and(|host| origin.same_authority_as_host(host))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    #[test]
    fn defaults_are_valid() {
        assert_eq!(ApiResourceLimits::default().validate(), Ok(()));
    }

    #[test]
    fn rejects_zero_budgets_and_invalid_origins() {
        let limits = ApiResourceLimits {
            max_batch_response_bytes: 0,
            ..Default::default()
        };
        assert!(matches!(
            limits.validate(),
            Err(ApiResourceLimitsError::Zero {
                field: "max_batch_response_bytes"
            })
        ));
        let limits = ApiResourceLimits {
            websocket_allowed_origins: vec!["https://example.com/path".into()],
            ..Default::default()
        };
        assert!(matches!(
            limits.validate(),
            Err(ApiResourceLimitsError::InvalidOrigin { index: 0 })
        ));
    }

    #[test]
    fn origin_parser_canonicalizes_default_ports_and_rejects_non_origins() {
        assert_eq!(
            ParsedOrigin::parse("HTTP://Example.COM:80").unwrap(),
            ParsedOrigin {
                scheme: "http".into(),
                authority: "example.com".into()
            }
        );
        assert_eq!(
            ParsedOrigin::parse("https://example.com:443/").unwrap(),
            ParsedOrigin::parse("https://example.com").unwrap()
        );
        for raw in ["null", "file://example.com", "https://example.com/a"] {
            assert!(ParsedOrigin::parse(raw).is_none(), "accepted {raw}");
        }
    }

    #[test]
    fn websocket_policy_allows_non_browser_same_origin_and_configured_origin() {
        let mut headers = axum::http::HeaderMap::new();
        let limits = ApiResourceLimits::default();
        assert!(websocket_origin_allowed(&headers, &limits, None));

        headers.insert(
            axum::http::header::ORIGIN,
            "http://example.com".parse().unwrap(),
        );
        headers.insert(axum::http::header::HOST, "example.com".parse().unwrap());
        assert!(websocket_origin_allowed(&headers, &limits, None));

        headers.insert(
            axum::http::header::ORIGIN,
            "https://dashboard.example.com".parse().unwrap(),
        );
        assert!(!websocket_origin_allowed(&headers, &limits, None));
        let limits = ApiResourceLimits {
            websocket_allowed_origins: vec!["https://dashboard.example.com".into()],
            ..Default::default()
        };
        assert!(websocket_origin_allowed(&headers, &limits, None));
    }

    #[test]
    fn websocket_policy_uses_listener_host_policy_and_rejects_multiple_origins() {
        let bind: SocketAddr = "127.0.0.1:9053".parse().unwrap();
        let policy = HostAllowlist::new(bind, &["dashboard.example:9443".into()]);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::ORIGIN,
            "https://dashboard.example:9443".parse().unwrap(),
        );
        assert!(websocket_origin_allowed(
            &headers,
            &ApiResourceLimits::default(),
            Some(&policy)
        ));
        headers.append(
            axum::http::header::ORIGIN,
            "https://other.example".parse().unwrap(),
        );
        assert!(!websocket_origin_allowed(
            &headers,
            &ApiResourceLimits::default(),
            Some(&policy)
        ));
    }
}
